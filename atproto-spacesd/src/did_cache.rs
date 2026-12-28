//! Bounded remote owner key caching, negative caching, per-DID singleflight
//! deduplication, and global outbound concurrency limiting for `atproto-spacesd`.

use crate::auth::{OwnerVerifyingKey, ResolvedOwnerKey, MAX_DID_DOCUMENT_BYTES};
use crate::SpacesdError;
use atproto_spaces::did_resolver::{
    parse_ed25519_auth_keys, DidDocument, DEFAULT_PLC_DIRECTORY_URL,
};
use atproto_spaces::did_url::did_resolution_url;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Semaphore};

pub const DEFAULT_REMOTE_OWNER_KEY_CACHE_CAPACITY: usize = 1024;
pub const DEFAULT_REMOTE_OWNER_KEY_PROBATIONARY_CAPACITY: usize = 512;
pub const DEFAULT_REMOTE_OWNER_KEY_NEGATIVE_CAPACITY: usize = 2048;
pub const DEFAULT_REMOTE_OWNER_KEY_CACHE_TTL_SECS: u64 = 300;
pub const DEFAULT_REMOTE_OWNER_KEY_NEGATIVE_TTL_SECS: u64 = 30;
pub const DEFAULT_REMOTE_OWNER_KEY_REFRESH_COOLDOWN_SECS: u64 = 30;
pub const DEFAULT_DID_FETCH_MAX_CONCURRENCY: usize = 16;
pub const DEFAULT_DID_FETCH_ACQUIRE_TIMEOUT_MS: u64 = 2_000;
pub const DEFAULT_DID_FETCH_MAX_INFLIGHT: usize = 256;

/// Configuration for [`RemoteOwnerKeyResolver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteOwnerKeyResolverConfig {
    /// Maximum entries in the protected cache tier (verified Space owners).
    pub protected_capacity: usize,
    /// Maximum entries in the probationary cache tier (newly fetched, unverified DIDs).
    pub probationary_capacity: usize,
    /// Maximum entries in the negative cache (failed DID resolutions).
    pub negative_capacity: usize,
    /// Time-to-live for positive cache entries (protected and probationary).
    pub positive_ttl: Duration,
    /// Time-to-live for negative cache entries.
    pub negative_ttl: Duration,
    /// Minimum interval between forced refresh attempts for the same DID.
    pub refresh_cooldown: Duration,
    /// Maximum number of concurrent outbound DID HTTP fetches across all DIDs.
    pub max_concurrency: usize,
    /// Maximum time to wait for a global concurrency permit before failing fast.
    pub acquire_timeout: Duration,
    /// Maximum number of distinct DIDs allowed in the in-flight singleflight map.
    pub max_inflight: usize,
}

impl Default for RemoteOwnerKeyResolverConfig {
    fn default() -> Self {
        Self {
            protected_capacity: DEFAULT_REMOTE_OWNER_KEY_CACHE_CAPACITY,
            probationary_capacity: DEFAULT_REMOTE_OWNER_KEY_PROBATIONARY_CAPACITY,
            negative_capacity: DEFAULT_REMOTE_OWNER_KEY_NEGATIVE_CAPACITY,
            positive_ttl: Duration::from_secs(DEFAULT_REMOTE_OWNER_KEY_CACHE_TTL_SECS),
            negative_ttl: Duration::from_secs(DEFAULT_REMOTE_OWNER_KEY_NEGATIVE_TTL_SECS),
            refresh_cooldown: Duration::from_secs(DEFAULT_REMOTE_OWNER_KEY_REFRESH_COOLDOWN_SECS),
            max_concurrency: DEFAULT_DID_FETCH_MAX_CONCURRENCY,
            acquire_timeout: Duration::from_millis(DEFAULT_DID_FETCH_ACQUIRE_TIMEOUT_MS),
            max_inflight: DEFAULT_DID_FETCH_MAX_INFLIGHT,
        }
    }
}

#[derive(Debug, Clone)]
struct CachedOwnerKeys {
    keys: Arc<Vec<ResolvedOwnerKey>>,
    last_refresh_attempt: Instant,
    expires_at: Instant,
    last_accessed_seq: u64,
}

#[derive(Debug, Clone)]
struct NegativeCacheEntry {
    reason: String,
    expires_at: Instant,
    last_accessed_seq: u64,
}

struct PositiveCacheHit {
    keys: Arc<Vec<ResolvedOwnerKey>>,
    last_refresh_attempt: Instant,
}

/// Two-tier positive LRU cache (protected + probationary) paired with a bounded negative cache.
#[derive(Debug)]
pub(crate) struct RemoteOwnerKeyCache {
    protected_capacity: usize,
    probationary_capacity: usize,
    negative_capacity: usize,
    positive_ttl: Duration,
    negative_ttl: Duration,
    protected: HashMap<String, CachedOwnerKeys>,
    probationary: HashMap<String, CachedOwnerKeys>,
    negative: HashMap<String, NegativeCacheEntry>,
    access_seq: u64,
}

impl RemoteOwnerKeyCache {
    pub(crate) fn new(config: &RemoteOwnerKeyResolverConfig) -> Self {
        Self {
            protected_capacity: config.protected_capacity,
            probationary_capacity: config.probationary_capacity,
            negative_capacity: config.negative_capacity,
            positive_ttl: config.positive_ttl,
            negative_ttl: config.negative_ttl,
            protected: HashMap::new(),
            probationary: HashMap::new(),
            negative: HashMap::new(),
            access_seq: 0,
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.access_seq = self.access_seq.wrapping_add(1);
        self.access_seq
    }

    fn get_positive(&mut self, did: &str, now: Instant) -> Option<PositiveCacheHit> {
        let seq = self.next_seq();
        if let Some(entry) = self.protected.get_mut(did) {
            if now < entry.expires_at {
                entry.last_accessed_seq = seq;
                return Some(PositiveCacheHit {
                    keys: Arc::clone(&entry.keys),
                    last_refresh_attempt: entry.last_refresh_attempt,
                });
            }
            self.protected.remove(did);
        }
        if let Some(entry) = self.probationary.get_mut(did) {
            if now < entry.expires_at {
                entry.last_accessed_seq = seq;
                return Some(PositiveCacheHit {
                    keys: Arc::clone(&entry.keys),
                    last_refresh_attempt: entry.last_refresh_attempt,
                });
            }
            self.probationary.remove(did);
        }
        None
    }

    fn get_negative(&mut self, did: &str, now: Instant) -> Option<String> {
        let seq = self.next_seq();
        if let Some(entry) = self.negative.get_mut(did) {
            if now < entry.expires_at {
                entry.last_accessed_seq = seq;
                return Some(entry.reason.clone());
            }
            self.negative.remove(did);
        }
        None
    }

    fn evict_positive_tier(tier: &mut HashMap<String, CachedOwnerKeys>, cap: usize, now: Instant) {
        if cap == 0 {
            tier.clear();
            return;
        }
        tier.retain(|_, entry| now < entry.expires_at);
        while tier.len() >= cap {
            let Some(lru_key) = tier
                .iter()
                .min_by_key(|(_, entry)| entry.last_accessed_seq)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            tier.remove(&lru_key);
        }
    }

    fn evict_negative_tier(
        tier: &mut HashMap<String, NegativeCacheEntry>,
        cap: usize,
        now: Instant,
    ) {
        if cap == 0 {
            tier.clear();
            return;
        }
        tier.retain(|_, entry| now < entry.expires_at);
        while tier.len() >= cap {
            let Some(lru_key) = tier
                .iter()
                .min_by_key(|(_, entry)| entry.last_accessed_seq)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            tier.remove(&lru_key);
        }
    }

    /// Store newly fetched keys. If the DID is already in the protected tier (e.g. a
    /// verified owner undergoing a refresh), update it in place without demoting it;
    /// otherwise store it in the bounded probationary tier.
    pub(crate) fn insert_fetched(
        &mut self,
        did: &str,
        keys: Arc<Vec<ResolvedOwnerKey>>,
        now: Instant,
    ) {
        self.negative.remove(did);
        if self.positive_ttl.is_zero() {
            return;
        }
        let seq = self.next_seq();
        let entry = CachedOwnerKeys {
            keys,
            last_refresh_attempt: now,
            expires_at: now + self.positive_ttl,
            last_accessed_seq: seq,
        };

        if self.protected.contains_key(did) {
            if self.protected_capacity > 0 {
                self.protected.insert(did.to_string(), entry);
            } else {
                self.protected.remove(did);
            }
            self.probationary.remove(did);
            return;
        }

        if self.probationary_capacity == 0 {
            return;
        }
        if !self.probationary.contains_key(did) {
            Self::evict_positive_tier(&mut self.probationary, self.probationary_capacity, now);
        }
        self.probationary.insert(did.to_string(), entry);
    }

    /// Promote a DID to the protected tier after cryptographic signature verification succeeds.
    pub(crate) fn promote_to_protected(
        &mut self,
        did: &str,
        keys: Arc<Vec<ResolvedOwnerKey>>,
        now: Instant,
    ) {
        if self.protected_capacity == 0 || self.positive_ttl.is_zero() {
            return;
        }
        let seq = self.next_seq();
        if let Some(entry) = self.protected.get_mut(did) {
            if now < entry.expires_at {
                entry.last_accessed_seq = seq;
                return;
            }
            self.protected.remove(did);
        }

        let entry = match self.probationary.remove(did) {
            Some(mut existing) if now < existing.expires_at => {
                existing.last_accessed_seq = seq;
                existing
            }
            _ => CachedOwnerKeys {
                keys,
                last_refresh_attempt: now,
                expires_at: now + self.positive_ttl,
                last_accessed_seq: seq,
            },
        };

        if !self.protected.contains_key(did) {
            Self::evict_positive_tier(&mut self.protected, self.protected_capacity, now);
        }
        self.protected.insert(did.to_string(), entry);
    }

    /// Record a failed DID resolution.
    ///
    /// If an unexpired positive entry already exists for `did` (e.g. a forced refresh failed),
    /// preserve the cached keys and reset `last_refresh_attempt` so subsequent invalid-signature
    /// probes respect the refresh cooldown. Otherwise store the failure in the bounded negative
    /// cache.
    pub(crate) fn record_fetch_failure(&mut self, did: &str, reason: String, now: Instant) {
        if let Some(entry) = self.protected.get_mut(did) {
            if now < entry.expires_at {
                entry.last_refresh_attempt = now;
                return;
            }
            self.protected.remove(did);
        }
        if let Some(entry) = self.probationary.get_mut(did) {
            if now < entry.expires_at {
                entry.last_refresh_attempt = now;
                return;
            }
            self.probationary.remove(did);
        }

        if self.negative_capacity == 0 || self.negative_ttl.is_zero() {
            return;
        }
        let seq = self.next_seq();
        if !self.negative.contains_key(did) {
            Self::evict_negative_tier(&mut self.negative, self.negative_capacity, now);
        }
        self.negative.insert(
            did.to_string(),
            NegativeCacheEntry {
                reason,
                expires_at: now + self.negative_ttl,
                last_accessed_seq: seq,
            },
        );
    }

    #[cfg(test)]
    pub(crate) fn is_in_protected(&self, did: &str) -> bool {
        self.protected.contains_key(did)
    }

    #[cfg(test)]
    pub(crate) fn is_in_probationary(&self, did: &str) -> bool {
        self.probationary.contains_key(did)
    }

    #[cfg(test)]
    pub(crate) fn is_in_negative(&self, did: &str) -> bool {
        self.negative.contains_key(did)
    }

    #[cfg(test)]
    pub(crate) fn tier_lens(&self) -> (usize, usize, usize) {
        (
            self.protected.len(),
            self.probationary.len(),
            self.negative.len(),
        )
    }
}

pub(crate) type ResolvedOwnerKeys = Arc<Vec<ResolvedOwnerKey>>;
type ResolveResult = Result<(ResolvedOwnerKeys, bool), SpacesdError>;
type InflightOutcome = Result<ResolvedOwnerKeys, String>;
type InflightMap = Mutex<HashMap<String, watch::Receiver<Option<InflightOutcome>>>>;

struct InflightGuard<'a> {
    inflight: &'a InflightMap,
    did: String,
    active: bool,
}

impl<'a> InflightGuard<'a> {
    fn new(inflight: &'a InflightMap, did: String) -> Self {
        Self {
            inflight,
            did,
            active: true,
        }
    }

    fn finish(mut self, tx: watch::Sender<Option<InflightOutcome>>, outcome: InflightOutcome) {
        let _ = tx.send(Some(outcome));
        self.inflight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.did);
        self.active = false;
    }
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            self.inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.did);
        }
    }
}

/// Bounded remote owner key resolver with singleflight deduplication, global concurrency
/// limiting, negative caching, and a protected/probationary tiered positive cache.
pub(crate) struct RemoteOwnerKeyResolver {
    config: RemoteOwnerKeyResolverConfig,
    plc_directory_url: String,
    allow_insecure_http_did_web: AtomicBool,
    cache: Mutex<RemoteOwnerKeyCache>,
    inflight: InflightMap,
    semaphore: Arc<Semaphore>,
}

impl RemoteOwnerKeyResolver {
    pub(crate) fn new(config: RemoteOwnerKeyResolverConfig) -> Self {
        let permits = config.max_concurrency.max(1);
        let cache = RemoteOwnerKeyCache::new(&config);
        Self {
            config,
            plc_directory_url: DEFAULT_PLC_DIRECTORY_URL.to_string(),
            allow_insecure_http_did_web: AtomicBool::new(false),
            cache: Mutex::new(cache),
            inflight: Mutex::new(HashMap::new()),
            semaphore: Arc::new(Semaphore::new(permits)),
        }
    }

    pub(crate) fn set_allow_insecure_http_did_web(&self, allow: bool) {
        self.allow_insecure_http_did_web
            .store(allow, Ordering::Relaxed);
    }

    pub(crate) fn allow_insecure_http_did_web(&self) -> bool {
        self.allow_insecure_http_did_web.load(Ordering::Relaxed)
    }

    pub(crate) fn promote_verified(&self, did: &str, keys: Arc<Vec<ResolvedOwnerKey>>) {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.promote_to_protected(did, keys, Instant::now());
    }

    fn check_cache_locked(
        &self,
        cache: &mut RemoteOwnerKeyCache,
        did: &str,
        force_refresh: bool,
        now: Instant,
    ) -> Option<ResolveResult> {
        if let Some(hit) = cache.get_positive(did, now) {
            let within_cooldown = force_refresh
                && !self.config.refresh_cooldown.is_zero()
                && now.saturating_duration_since(hit.last_refresh_attempt)
                    < self.config.refresh_cooldown;
            if !force_refresh || within_cooldown {
                return Some(Ok((hit.keys, true)));
            }
            return None;
        }
        if let Some(reason) = cache.get_negative(did, now) {
            return Some(Err(SpacesdError::unauthorized("InvalidToken", reason)));
        }
        None
    }

    /// Resolve owner verification keys for `did` using the caller-supplied async byte fetcher.
    ///
    /// Returns `(keys, from_cache)` where `from_cache == true` iff the keys were served from
    /// cache without issuing an outbound HTTP fetch (including when a forced refresh was
    /// suppressed by `refresh_cooldown`).
    pub(crate) async fn resolve_with<F, Fut>(
        &self,
        did: &str,
        force_refresh: bool,
        fetch: F,
    ) -> ResolveResult
    where
        F: FnOnce(String) -> Fut,
        Fut: Future<Output = atproto_spaces::Result<Vec<u8>>>,
    {
        // Fast path: check positive/negative caches before acquiring inflight lock.
        {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(result) =
                self.check_cache_locked(&mut cache, did, force_refresh, Instant::now())
            {
                return result;
            }
        }

        // Validate resolution URL before taking an inflight slot or semaphore permit.
        let url = did_resolution_url(
            did,
            &self.plc_directory_url,
            self.allow_insecure_http_did_web.load(Ordering::Relaxed),
        )
        .map_err(|e| SpacesdError::unauthorized("InvalidToken", e.to_string()))?;

        // Singleflight registration with double-checked cache lookup (lock order: inflight -> cache).
        enum SingleflightRole {
            Waiter(watch::Receiver<Option<InflightOutcome>>),
            Leader(watch::Sender<Option<InflightOutcome>>),
        }

        let role = {
            let mut inflight = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(rx) = inflight.get(did).cloned() {
                SingleflightRole::Waiter(rx)
            } else {
                // Re-check cache in case a previous leader just finished and removed itself.
                {
                    let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(result) =
                        self.check_cache_locked(&mut cache, did, force_refresh, Instant::now())
                    {
                        return result;
                    }
                }
                if inflight.len() >= self.config.max_inflight {
                    return Err(SpacesdError::unauthorized(
                        "InvalidToken",
                        "DID resolution concurrency limit reached",
                    ));
                }
                let (tx, rx) = watch::channel(None);
                inflight.insert(did.to_string(), rx);
                SingleflightRole::Leader(tx)
            }
        };

        match role {
            SingleflightRole::Waiter(mut rx) => {
                let outcome = match rx.wait_for(|v| v.is_some()).await {
                    Ok(guard) => guard.clone().expect("wait_for guaranteed Some"),
                    Err(_) => Err("in-flight DID resolution cancelled".to_string()),
                };
                outcome
                    .map(|keys| (keys, false))
                    .map_err(|msg| SpacesdError::unauthorized("InvalidToken", msg))
            }
            SingleflightRole::Leader(tx) => {
                let guard = InflightGuard::new(&self.inflight, did.to_string());

                // Acquire global outbound concurrency permit with short timeout.
                // Local backpressure fails fast WITHOUT negatively caching the DID.
                let permit = match tokio::time::timeout(
                    self.config.acquire_timeout,
                    Arc::clone(&self.semaphore).acquire_owned(),
                )
                .await
                {
                    Ok(Ok(permit)) => permit,
                    Ok(Err(_)) => {
                        let msg = "DID resolution semaphore closed".to_string();
                        guard.finish(tx, Err(msg.clone()));
                        return Err(SpacesdError::unauthorized("InvalidToken", msg));
                    }
                    Err(_) => {
                        let msg = "DID resolution concurrency acquire timed out".to_string();
                        guard.finish(tx, Err(msg.clone()));
                        return Err(SpacesdError::unauthorized("InvalidToken", msg));
                    }
                };

                let fetch_result = fetch(url).await;
                drop(permit);

                let parsed: Result<Vec<ResolvedOwnerKey>, String> = match fetch_result {
                    Ok(bytes) => parse_owner_keys_from_did_doc(did, &bytes),
                    Err(err) => Err(err.to_string()),
                };

                match parsed {
                    Ok(keys) => {
                        let keys = Arc::new(keys);
                        {
                            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                            cache.insert_fetched(did, Arc::clone(&keys), Instant::now());
                        }
                        guard.finish(tx, Ok(Arc::clone(&keys)));
                        Ok((keys, false))
                    }
                    Err(reason) => {
                        {
                            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                            cache.record_fetch_failure(did, reason.clone(), Instant::now());
                        }
                        guard.finish(tx, Err(reason.clone()));
                        Err(SpacesdError::unauthorized("InvalidToken", reason))
                    }
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn is_in_protected(&self, did: &str) -> bool {
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_in_protected(did)
    }

    #[cfg(test)]
    pub(crate) fn is_in_probationary(&self, did: &str) -> bool {
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_in_probationary(did)
    }

    #[cfg(test)]
    pub(crate) fn is_in_negative(&self, did: &str) -> bool {
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_in_negative(did)
    }

    #[cfg(test)]
    pub(crate) fn inflight_len(&self) -> usize {
        self.inflight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }
}

fn parse_owner_keys_from_did_doc(did: &str, bytes: &[u8]) -> Result<Vec<ResolvedOwnerKey>, String> {
    if bytes.len() > MAX_DID_DOCUMENT_BYTES {
        return Err("DID document exceeds 256 KiB".to_string());
    }
    let ed25519_keys = parse_ed25519_auth_keys(did, bytes);
    let doc = match DidDocument::parse_json(did, bytes) {
        Ok(doc) => doc,
        Err(_) if !ed25519_keys.is_empty() => DidDocument {
            id: did.to_string(),
            atproto_key: None,
            atproto_kem_did_key: None,
            services: BTreeMap::new(),
        },
        Err(err) => return Err(err.to_string()),
    };

    let mut keys = Vec::new();
    if let Some(k) = doc.atproto_key {
        keys.push(ResolvedOwnerKey {
            kid: Some("#atproto".to_string()),
            key: OwnerVerifyingKey::Space(k),
        });
    }
    for (frag, vk) in ed25519_keys {
        keys.push(ResolvedOwnerKey {
            kid: Some(frag),
            key: OwnerVerifyingKey::Ed25519(vk),
        });
    }
    if keys.is_empty() {
        return Err("DID document contains no supported verification key".to_string());
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use atproto_spaces::kem::encode_p256_did_key;
    use atproto_spaces::tokens::{SpaceSigningKey, SpaceVerifyingKey};
    use atproto_spaces::SpacesError;
    use serde_json::json;
    use std::sync::atomic::AtomicUsize;

    fn sample_did_doc_bytes(did: &str, sk: &SpaceSigningKey) -> Vec<u8> {
        let pk_multibase = match sk.verifying_key() {
            SpaceVerifyingKey::P256(vk) => {
                let dk = encode_p256_did_key(&p256::PublicKey::from(&vk));
                dk.strip_prefix("did:key:").unwrap().to_string()
            }
            _ => unreachable!(),
        };
        serde_json::to_vec(&json!({
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#atproto"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": pk_multibase,
            }],
            "service": [],
        }))
        .unwrap()
    }

    fn sample_resolved_keys(sk: &SpaceSigningKey) -> Arc<Vec<ResolvedOwnerKey>> {
        Arc::new(vec![ResolvedOwnerKey {
            kid: Some("#atproto".to_string()),
            key: OwnerVerifyingKey::Space(sk.verifying_key()),
        }])
    }

    #[tokio::test]
    async fn singleflight_coalesces_50_concurrent_uncached_requests_to_one_fetch() {
        let resolver = Arc::new(RemoteOwnerKeyResolver::new(
            RemoteOwnerKeyResolverConfig::default(),
        ));
        let did = "did:web:burst.example";
        let sk = SpaceSigningKey::random_p256();
        let doc_bytes = Arc::new(sample_did_doc_bytes(did, &sk));
        let fetch_calls = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(tokio::sync::Barrier::new(50));

        let mut handles = Vec::with_capacity(50);
        for _ in 0..50 {
            let resolver = Arc::clone(&resolver);
            let doc_bytes = Arc::clone(&doc_bytes);
            let fetch_calls = Arc::clone(&fetch_calls);
            let barrier = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                resolver
                    .resolve_with(did, false, |_url| async move {
                        fetch_calls.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        Ok((*doc_bytes).clone())
                    })
                    .await
            }));
        }

        for h in handles {
            let (keys, from_cache) = h.await.unwrap().expect("resolution must succeed");
            assert_eq!(keys.len(), 1);
            assert!(!from_cache);
        }
        assert_eq!(
            fetch_calls.load(Ordering::SeqCst),
            1,
            "50 concurrent uncached requests must trigger exactly one outbound fetch"
        );
        assert_eq!(resolver.inflight_len(), 0);
        assert!(resolver.is_in_probationary(did));
        assert!(!resolver.is_in_protected(did));
    }

    #[tokio::test]
    async fn global_concurrency_limit_caps_active_fetches_and_fails_fast_on_timeout() {
        let config = RemoteOwnerKeyResolverConfig {
            max_concurrency: 3,
            acquire_timeout: Duration::from_millis(80),
            ..Default::default()
        };
        let resolver = Arc::new(RemoteOwnerKeyResolver::new(config));
        let active = Arc::new(AtomicUsize::new(0));
        let max_observed = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for i in 0..10 {
            let resolver = Arc::clone(&resolver);
            let active = Arc::clone(&active);
            let max_observed = Arc::clone(&max_observed);
            let did = format!("did:web:slow-{i}.example");
            let sk = SpaceSigningKey::random_p256();
            let doc_bytes = sample_did_doc_bytes(&did, &sk);
            handles.push(tokio::spawn(async move {
                let start = Instant::now();
                let res = resolver
                    .resolve_with(&did, false, |_url| async move {
                        let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                        max_observed.fetch_max(cur, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        active.fetch_sub(1, Ordering::SeqCst);
                        Ok(doc_bytes)
                    })
                    .await;
                (did, res.is_ok(), start.elapsed())
            }));
        }

        let mut succeeded = 0usize;
        let mut failed_fast = 0usize;
        for h in handles {
            let (did, ok, elapsed) = h.await.unwrap();
            if ok {
                succeeded += 1;
            } else {
                failed_fast += 1;
                assert!(
                    elapsed < Duration::from_millis(200),
                    "saturated request should fail fast near acquire_timeout, took {elapsed:?}"
                );
                assert!(
                    !resolver.is_in_negative(&did),
                    "local semaphore saturation must not pollute negative cache"
                );
            }
        }
        assert_eq!(succeeded, 3);
        assert_eq!(failed_fast, 7);
        assert!(
            max_observed.load(Ordering::SeqCst) <= 3,
            "active fetches must never exceed max_concurrency"
        );
        assert_eq!(resolver.inflight_len(), 0);
    }

    #[tokio::test]
    async fn negative_cache_blocks_repeated_fetches_for_all_failure_modes() {
        let config = RemoteOwnerKeyResolverConfig {
            negative_ttl: Duration::from_secs(30),
            ..Default::default()
        };
        let resolver = RemoteOwnerKeyResolver::new(config);

        // 1. Transport/timeout error
        let timeout_calls = Arc::new(AtomicUsize::new(0));
        let did_timeout = "did:web:timeout.example";
        for _ in 0..3 {
            let calls = Arc::clone(&timeout_calls);
            let res = resolver
                .resolve_with(did_timeout, false, |_| async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Err(SpacesError::DidResolution("request timed out".into()))
                })
                .await;
            assert!(res.is_err());
        }
        assert_eq!(timeout_calls.load(Ordering::SeqCst), 1);
        assert!(resolver.is_in_negative(did_timeout));

        // 2. Non-200 HTTP response
        let status_calls = Arc::new(AtomicUsize::new(0));
        let did_status = "did:web:notfound.example";
        for _ in 0..3 {
            let calls = Arc::clone(&status_calls);
            let res = resolver
                .resolve_with(did_status, false, |_| async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Err(SpacesError::DidResolution("DID resolution HTTP 404".into()))
                })
                .await;
            assert!(res.is_err());
        }
        assert_eq!(status_calls.load(Ordering::SeqCst), 1);
        assert!(resolver.is_in_negative(did_status));

        // 3. Invalid JSON
        let invalid_json_calls = Arc::new(AtomicUsize::new(0));
        let did_json = "did:web:badjson.example";
        for _ in 0..3 {
            let calls = Arc::clone(&invalid_json_calls);
            let res = resolver
                .resolve_with(did_json, false, |_| async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(b"{not-json".to_vec())
                })
                .await;
            assert!(res.is_err());
        }
        assert_eq!(invalid_json_calls.load(Ordering::SeqCst), 1);
        assert!(resolver.is_in_negative(did_json));

        // 4. Valid JSON missing verification keys
        let missing_key_calls = Arc::new(AtomicUsize::new(0));
        let did_nokey = "did:web:nokey.example";
        let nokey_doc = serde_json::to_vec(&json!({
            "id": did_nokey,
            "verificationMethod": [],
            "service": [],
        }))
        .unwrap();
        for _ in 0..3 {
            let calls = Arc::clone(&missing_key_calls);
            let body = nokey_doc.clone();
            let res = resolver
                .resolve_with(did_nokey, false, |_| async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(body)
                })
                .await;
            assert!(res.is_err());
        }
        assert_eq!(missing_key_calls.load(Ordering::SeqCst), 1);
        assert!(resolver.is_in_negative(did_nokey));
    }

    #[test]
    fn probationary_flood_of_2000_dids_does_not_evict_protected_verified_owner() {
        let config = RemoteOwnerKeyResolverConfig::default();
        let mut cache = RemoteOwnerKeyCache::new(&config);
        let t0 = Instant::now();

        let owner_did = "did:web:verified-owner.example";
        let owner_sk = SpaceSigningKey::random_p256();
        let owner_keys = sample_resolved_keys(&owner_sk);

        // Fetch owner -> lands in probationary, then promote after signature verification.
        cache.insert_fetched(owner_did, Arc::clone(&owner_keys), t0);
        assert!(cache.is_in_probationary(owner_did));
        assert!(!cache.is_in_protected(owner_did));

        cache.promote_to_protected(owner_did, Arc::clone(&owner_keys), t0);
        assert!(cache.is_in_protected(owner_did));
        assert!(!cache.is_in_probationary(owner_did));

        // Flood 2,000 distinct unauthenticated DIDs into probationary.
        let flood_sk = SpaceSigningKey::random_p256();
        let flood_keys = sample_resolved_keys(&flood_sk);
        for i in 0..2_000 {
            let did = format!("did:web:flood-{i}.example");
            cache.insert_fetched(&did, Arc::clone(&flood_keys), t0);
        }

        let (protected_len, probationary_len, _) = cache.tier_lens();
        assert_eq!(protected_len, 1);
        assert_eq!(probationary_len, config.probationary_capacity);
        assert!(
            cache.is_in_protected(owner_did),
            "verified owner in protected tier must not be evicted by probationary flood"
        );
        assert!(cache.get_positive(owner_did, t0).is_some());
    }

    #[tokio::test]
    async fn refresh_cooldown_resets_on_both_failed_and_unchanged_forced_refresh() {
        let config = RemoteOwnerKeyResolverConfig {
            refresh_cooldown: Duration::from_millis(80),
            ..Default::default()
        };
        let resolver = RemoteOwnerKeyResolver::new(config);
        let did = "did:web:cooldown.example";
        let sk = SpaceSigningKey::random_p256();
        let doc_bytes = sample_did_doc_bytes(did, &sk);
        let calls = Arc::new(AtomicUsize::new(0));

        // Initial fetch populates cache.
        let (keys, from_cache) = resolver
            .resolve_with(did, false, |_| {
                let calls = Arc::clone(&calls);
                let body = doc_bytes.clone();
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(body)
                }
            })
            .await
            .unwrap();
        assert!(!from_cache);
        resolver.promote_verified(did, keys);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Wait past cooldown, then force_refresh fails -> must reset cooldown and preserve protected entry.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let err = resolver
            .resolve_with(did, true, |_| {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Err(SpacesError::DidResolution("DID resolution HTTP 503".into()))
                }
            })
            .await;
        assert!(err.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(resolver.is_in_protected(did));

        // Immediate retry within reset cooldown -> 0 fetches, returns cached keys.
        let (_, from_cache) = resolver
            .resolve_with(did, true, |_| {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Err(SpacesError::DidResolution("should not be called".into()))
                }
            })
            .await
            .unwrap();
        assert!(from_cache);
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Wait past cooldown again, then force_refresh succeeds with unchanged keys -> resets cooldown.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (_, from_cache) = resolver
            .resolve_with(did, true, |_| {
                let calls = Arc::clone(&calls);
                let body = doc_bytes.clone();
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(body)
                }
            })
            .await
            .unwrap();
        assert!(!from_cache);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert!(resolver.is_in_protected(did));

        // Immediate retry within reset cooldown -> 0 fetches.
        let (_, from_cache) = resolver
            .resolve_with(did, true, |_| {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Err(SpacesError::DidResolution("should not be called".into()))
                }
            })
            .await
            .unwrap();
        assert!(from_cache);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn max_inflight_bounds_concurrent_distinct_dids_and_cleans_up_cancelled_leader() {
        let config = RemoteOwnerKeyResolverConfig {
            max_inflight: 2,
            max_concurrency: 2,
            acquire_timeout: Duration::from_secs(1),
            ..Default::default()
        };
        let resolver = Arc::new(RemoteOwnerKeyResolver::new(config));
        let started = Arc::new(tokio::sync::Notify::new());

        // Spawn 2 leaders that hang on a never-resolving future.
        let mut leaders = Vec::new();
        for i in 0..2 {
            let resolver = Arc::clone(&resolver);
            let started = Arc::clone(&started);
            let did = format!("did:web:hang-{i}.example");
            leaders.push(tokio::spawn(async move {
                let _ = resolver
                    .resolve_with(&did, false, |_| async move {
                        started.notify_one();
                        std::future::pending::<atproto_spaces::Result<Vec<u8>>>().await
                    })
                    .await;
            }));
        }
        started.notified().await;
        // Give the second task a moment to insert into inflight.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(resolver.inflight_len(), 2);

        // A 3rd distinct DID must be rejected immediately by max_inflight.
        let res = resolver
            .resolve_with("did:web:overflow.example", false, |_| async move {
                panic!("fetch must not run when max_inflight is reached");
            })
            .await;
        assert!(res.is_err());
        assert!(!resolver.is_in_negative("did:web:overflow.example"));

        // Aborting leaders must clean up the inflight map via RAII guard.
        for h in leaders {
            h.abort();
            let _ = h.await;
        }
        assert_eq!(resolver.inflight_len(), 0);
    }
}
