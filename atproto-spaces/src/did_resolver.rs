//! WASM-compatible `did:plc` and `did:web` DID document resolver for ATProto Spaces.
//!
//! Extracts `#atproto` signing keys (`ES256` / `ES256K`), `#atproto_kem` HPKE `did:key:zDn...`
//! keys, and `#atproto_pds` / `#atproto_space_host` / `#atproto_mls` service endpoints.

use crate::did_url::{did_resolution_url, validate_service_endpoint_url};
use crate::kem::{decode_p256_did_key, encode_p256_did_key};
use crate::sync_engine::SpaceTransport;
use crate::tokens::{SpaceKeyResolver, SpaceVerifyingKey};
use crate::{Result, SpacesError};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL, Engine as _};
use ed25519_dalek::VerifyingKey as EdVerifyingKey;
use http::{HeaderMap, Method};
use multibase::Base;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::sync::RwLock;
use web_time::{Duration, Instant};

pub const DEFAULT_PLC_DIRECTORY_URL: &str = "https://plc.directory";
pub const DEFAULT_DID_CACHE_TTL_SECS: u64 = 300;
pub const DEFAULT_DID_REFRESH_COOLDOWN_SECS: u64 = 30;
pub const DEFAULT_DID_CACHE_MAX_ENTRIES: usize = 1024;
const K256_MULTICODEC_PREFIX: [u8; 2] = [0xe7, 0x01];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DidDocument {
    pub id: String,
    pub atproto_key: Option<SpaceVerifyingKey>,
    pub atproto_kem_did_key: Option<String>,
    pub services: BTreeMap<String, String>, // fragment (e.g. "#atproto_pds") -> endpoint URL
}

impl DidDocument {
    pub fn with_keys(
        id: &str,
        atproto_key: SpaceVerifyingKey,
        atproto_kem_did_key: Option<String>,
        pds_endpoint: &str,
    ) -> Self {
        let mut services = BTreeMap::new();
        services.insert(
            "#atproto_pds".to_string(),
            pds_endpoint.trim_end_matches('/').to_string(),
        );
        Self {
            id: id.to_string(),
            atproto_key: Some(atproto_key),
            atproto_kem_did_key,
            services,
        }
    }

    pub fn pds_endpoint(&self) -> Result<&str> {
        self.services
            .get("#atproto_pds")
            .map(String::as_str)
            .ok_or_else(|| {
                SpacesError::DidResolution(format!("DID {} has no #atproto_pds service", self.id))
            })
    }

    pub fn space_host_endpoint(&self) -> Result<&str> {
        self.services
            .get("#atproto_space_host")
            .or_else(|| self.services.get("#atproto_pds"))
            .map(String::as_str)
            .ok_or_else(|| {
                SpacesError::DidResolution(format!(
                    "DID {} has neither #atproto_space_host nor #atproto_pds service",
                    self.id
                ))
            })
    }

    pub fn service_endpoint(&self, fragment: &str) -> Option<&str> {
        let normalized = if fragment.starts_with('#') {
            fragment.to_string()
        } else {
            format!("#{fragment}")
        };
        self.services.get(&normalized).map(String::as_str)
    }

    pub fn parse_json(expected_did: &str, bytes: &[u8]) -> Result<Self> {
        Self::parse_json_with_options(expected_did, bytes, false)
    }

    /// Parse a DID document JSON payload, optionally permitting `http://` loopback service
    /// endpoints (`localhost`, `127.0.0.0/8`, `[::1]`) for local integration tests.
    pub fn parse_json_with_options(
        expected_did: &str,
        bytes: &[u8],
        allow_insecure_loopback: bool,
    ) -> Result<Self> {
        if bytes.len() > 256 * 1024 {
            return Err(SpacesError::DidResolution(
                "DID document exceeds 256 KiB".into(),
            ));
        }
        let wire: WireDidDoc = serde_json::from_slice(bytes)
            .map_err(|e| SpacesError::DidResolution(format!("invalid DID document JSON: {e}")))?;
        if wire.id != expected_did {
            return Err(SpacesError::DidResolution(format!(
                "DID document id {:?} != expected {:?}",
                wire.id, expected_did
            )));
        }

        let mut atproto_key: Option<SpaceVerifyingKey> = None;
        let mut atproto_kem_did_key: Option<String> = None;

        for vm in wire.verification_method {
            let frag = extract_fragment(&wire.id, &vm.id);
            match frag {
                Some("#atproto") if atproto_key.is_none() => {
                    atproto_key = Some(parse_verification_key(&vm)?);
                }
                Some("#atproto_kem") if atproto_kem_did_key.is_none() => {
                    atproto_kem_did_key = Some(parse_kem_did_key(&vm)?);
                }
                _ => {}
            }
        }

        let mut services = BTreeMap::new();
        for svc in wire.service {
            if let Some(frag) = extract_fragment(&wire.id, &svc.id) {
                if let Some(endpoint) = svc.service_endpoint.as_str() {
                    if let Ok(validated) =
                        validate_service_endpoint_url(endpoint, allow_insecure_loopback)
                    {
                        services.insert(frag.to_string(), validated);
                    }
                }
            }
        }

        Ok(Self {
            id: wire.id,
            atproto_key,
            atproto_kem_did_key,
            services,
        })
    }
}

#[async_trait::async_trait(?Send)]
pub trait SpaceDidResolver: SpaceKeyResolver {
    async fn resolve_did(&self, did: &str, force_refresh: bool) -> Result<DidDocument>;
}

/// Deterministic in-memory DID resolver for unit and integration tests.
#[derive(Default)]
pub struct StaticDidResolver {
    docs: RwLock<BTreeMap<String, DidDocument>>,
}

impl StaticDidResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, doc: DidDocument) {
        self.docs
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(doc.id.clone(), doc);
    }
}

#[async_trait::async_trait(?Send)]
impl SpaceKeyResolver for StaticDidResolver {
    async fn resolve_atproto_key(
        &self,
        did_or_issuer: &str,
        _force_refresh: bool,
    ) -> Result<SpaceVerifyingKey> {
        let did = did_or_issuer.split('#').next().unwrap_or(did_or_issuer);
        let guard = self.docs.read().unwrap_or_else(|e| e.into_inner());
        let doc = guard.get(did).ok_or_else(|| {
            SpacesError::DidResolution(format!("DID not found in StaticDidResolver: {did}"))
        })?;
        doc.atproto_key
            .clone()
            .ok_or_else(|| SpacesError::DidResolution(format!("DID {did} has no #atproto key")))
    }
}

#[async_trait::async_trait(?Send)]
impl SpaceDidResolver for StaticDidResolver {
    async fn resolve_did(&self, did: &str, _force_refresh: bool) -> Result<DidDocument> {
        let guard = self.docs.read().unwrap_or_else(|e| e.into_inner());
        guard.get(did).cloned().ok_or_else(|| {
            SpacesError::DidResolution(format!("DID not found in StaticDidResolver: {did}"))
        })
    }
}

#[derive(Debug, Clone)]
struct CachedDidDocument {
    inserted_at: Instant,
    expires_at: Instant,
    doc: DidDocument,
    ed25519_auth_keys: Vec<(String, EdVerifyingKey)>,
}

/// HTTP-backed `did:plc` + `did:web` resolver over any `SpaceTransport` (WASM `fetch` or `reqwest`).
pub struct HttpDidResolver<T: SpaceTransport> {
    transport: T,
    plc_directory_url: String,
    allow_insecure_http_did_web: bool,
    ttl: Duration,
    refresh_cooldown: Duration,
    max_cache_entries: usize,
    cache: RwLock<BTreeMap<String, CachedDidDocument>>,
}

impl<T: SpaceTransport> HttpDidResolver<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            plc_directory_url: DEFAULT_PLC_DIRECTORY_URL.to_string(),
            allow_insecure_http_did_web: false,
            ttl: Duration::from_secs(DEFAULT_DID_CACHE_TTL_SECS),
            refresh_cooldown: Duration::from_secs(DEFAULT_DID_REFRESH_COOLDOWN_SECS),
            max_cache_entries: DEFAULT_DID_CACHE_MAX_ENTRIES,
            cache: RwLock::new(BTreeMap::new()),
        }
    }

    pub fn with_plc_directory_url(mut self, url: impl Into<String>) -> Self {
        self.plc_directory_url = url.into().trim_end_matches('/').to_string();
        self
    }

    pub fn with_allow_insecure_http_did_web(mut self, allow: bool) -> Self {
        self.allow_insecure_http_did_web = allow;
        self
    }

    pub fn set_allow_insecure_http_did_web(&mut self, allow: bool) {
        self.allow_insecure_http_did_web = allow;
    }

    pub fn set_plc_directory_url(&mut self, url: impl Into<String>) {
        self.plc_directory_url = url.into().trim_end_matches('/').to_string();
    }

    pub fn with_cache_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    pub fn with_refresh_cooldown(mut self, cooldown: Duration) -> Self {
        self.refresh_cooldown = cooldown;
        self
    }

    pub fn with_max_cache_entries(mut self, max_entries: usize) -> Self {
        self.max_cache_entries = max_entries;
        self
    }

    pub fn resolution_url(&self, did: &str) -> Result<String> {
        did_resolution_url(
            did,
            &self.plc_directory_url,
            self.allow_insecure_http_did_web,
        )
    }

    fn insert_cache_entry_with_ed25519(
        &self,
        did: &str,
        doc: DidDocument,
        ed25519_auth_keys: Vec<(String, EdVerifyingKey)>,
        now: Instant,
    ) {
        if self.max_cache_entries == 0 {
            return;
        }
        let mut guard = self.cache.write().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, entry| now < entry.expires_at);
        if !guard.contains_key(did) {
            while guard.len() >= self.max_cache_entries {
                let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, entry)| (entry.inserted_at, entry.expires_at))
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                guard.remove(&oldest_key);
            }
        }
        guard.insert(
            did.to_string(),
            CachedDidDocument {
                inserted_at: now,
                expires_at: now + self.ttl,
                doc,
                ed25519_auth_keys,
            },
        );
    }

    #[cfg(test)]
    fn insert_cache_entry(&self, did: &str, doc: DidDocument, now: Instant) {
        self.insert_cache_entry_with_ed25519(did, doc, Vec::new(), now);
    }

    fn get_cached_entry(
        &self,
        did: &str,
        force_refresh: bool,
        now: Instant,
    ) -> Option<CachedDidDocument> {
        let guard = self.cache.read().unwrap_or_else(|e| e.into_inner());
        let entry = guard.get(did)?;
        if now >= entry.expires_at {
            return None;
        }
        let within_cooldown = force_refresh
            && !self.refresh_cooldown.is_zero()
            && now.saturating_duration_since(entry.inserted_at) < self.refresh_cooldown;
        if !force_refresh || within_cooldown {
            Some(entry.clone())
        } else {
            None
        }
    }

    /// Resolve a DID document along with any Ed25519 verification keys authorized for
    /// `#atproto` or `authentication`, using a caller-supplied async byte fetcher.
    ///
    /// Preserves cache TTL, bounded eviction, and forced-refresh cooldown while remaining
    /// `Send` when `Fut: Send` (e.g. inside Axum handlers).
    pub async fn resolve_did_with_ed25519_using<F, Fut>(
        &self,
        did: &str,
        force_refresh: bool,
        fetch: F,
    ) -> Result<(DidDocument, Vec<(String, EdVerifyingKey)>, bool)>
    where
        F: FnOnce(String) -> Fut,
        Fut: Future<Output = Result<Vec<u8>>>,
    {
        if let Some(entry) = self.get_cached_entry(did, force_refresh, Instant::now()) {
            return Ok((entry.doc, entry.ed25519_auth_keys, true));
        }
        let url = self.resolution_url(did)?;
        let bytes = fetch(url).await?;
        let ed25519_auth_keys = parse_ed25519_auth_keys(did, &bytes);
        let doc = match DidDocument::parse_json_with_options(
            did,
            &bytes,
            self.allow_insecure_http_did_web,
        ) {
            Ok(doc) => doc,
            Err(_) if !ed25519_auth_keys.is_empty() => DidDocument {
                id: did.to_string(),
                atproto_key: None,
                atproto_kem_did_key: None,
                services: BTreeMap::new(),
            },
            Err(err) => return Err(err),
        };
        self.insert_cache_entry_with_ed25519(
            did,
            doc.clone(),
            ed25519_auth_keys.clone(),
            Instant::now(),
        );
        Ok((doc, ed25519_auth_keys, false))
    }
}

#[async_trait::async_trait(?Send)]
impl<T: SpaceTransport> SpaceKeyResolver for HttpDidResolver<T> {
    async fn resolve_atproto_key(
        &self,
        did_or_issuer: &str,
        force_refresh: bool,
    ) -> Result<SpaceVerifyingKey> {
        let did = did_or_issuer.split('#').next().unwrap_or(did_or_issuer);
        let doc = self.resolve_did(did, force_refresh).await?;
        doc.atproto_key.ok_or_else(|| {
            SpacesError::DidResolution(format!("DID {did} has no #atproto verification key"))
        })
    }
}

#[async_trait::async_trait(?Send)]
impl<T: SpaceTransport> SpaceDidResolver for HttpDidResolver<T> {
    async fn resolve_did(&self, did: &str, force_refresh: bool) -> Result<DidDocument> {
        if let Some(entry) = self.get_cached_entry(did, force_refresh, Instant::now()) {
            return Ok(entry.doc);
        }
        let url = self.resolution_url(did)?;
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::ACCEPT,
            http::HeaderValue::from_static("application/did+ld+json, application/json"),
        );
        let resp = self
            .transport
            .send_http(Method::GET, &url, &headers, None)
            .await?;
        if resp.status != 200 {
            return Err(SpacesError::DidResolution(format!(
                "DID resolution HTTP {} for {did}",
                resp.status
            )));
        }
        let doc = DidDocument::parse_json_with_options(
            did,
            &resp.body,
            self.allow_insecure_http_did_web,
        )?;
        let ed25519_auth_keys = parse_ed25519_auth_keys(did, &resp.body);
        self.insert_cache_entry_with_ed25519(did, doc.clone(), ed25519_auth_keys, Instant::now());
        Ok(doc)
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct WireDidDoc {
    id: String,
    #[serde(default)]
    verification_method: Vec<WireVerificationMethod>,
    #[serde(default)]
    service: Vec<WireService>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct WireVerificationMethod {
    id: String,
    #[serde(rename = "type")]
    method_type: String,
    #[serde(default)]
    controller: Option<String>,
    #[serde(default)]
    public_key_multibase: Option<String>,
    #[serde(default)]
    public_key_jwk: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct WireService {
    id: String,
    #[serde(rename = "type")]
    service_type: String,
    service_endpoint: serde_json::Value,
}

fn extract_fragment<'a>(did: &str, method_id: &'a str) -> Option<&'a str> {
    if method_id.starts_with('#') {
        Some(method_id)
    } else {
        method_id
            .strip_prefix(did)
            .filter(|rest| rest.starts_with('#'))
    }
}

/// Convert the two fixed-width coordinates of an EC JSON Web Key (RFC 7518
/// section 6.2.1) to uncompressed SEC1. The curve library validates the point.
fn jwk_point(jwk: &serde_json::Value, curve: &str) -> Result<[u8; 65]> {
    if jwk["kty"] != "EC" || jwk["crv"] != curve {
        return Err(SpacesError::DidResolution(format!(
            "expected an EC {curve} JWK"
        )));
    }
    let mut point = [0u8; 65];
    point[0] = 0x04;
    for (name, coord) in ["x", "y"]
        .into_iter()
        .zip(point[1..].as_chunks_mut::<32>().0)
    {
        let encoded = jwk[name].as_str().unwrap_or_default();
        if BASE64URL.decode_slice(encoded, coord) != Ok(32) {
            return Err(SpacesError::DidResolution(format!(
                "invalid {curve} JWK coordinate {name}"
            )));
        }
    }
    Ok(point)
}

fn parse_verification_key(vm: &WireVerificationMethod) -> Result<SpaceVerifyingKey> {
    if let Some(mb) = &vm.public_key_multibase {
        let (_, raw) = multibase::decode(mb).map_err(|e| {
            SpacesError::DidResolution(format!("invalid #atproto publicKeyMultibase: {e}"))
        })?;
        if raw.len() >= 35 && raw[..2] == [0x80, 0x24] {
            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&raw[2..]).map_err(|e| {
                SpacesError::DidResolution(format!("invalid P-256 #atproto key: {e}"))
            })?;
            return Ok(SpaceVerifyingKey::P256(vk));
        }
        if raw.len() >= 35 && raw[..2] == K256_MULTICODEC_PREFIX {
            let vk = k256::ecdsa::VerifyingKey::from_sec1_bytes(&raw[2..]).map_err(|e| {
                SpacesError::DidResolution(format!("invalid secp256k1 #atproto key: {e}"))
            })?;
            return Ok(SpaceVerifyingKey::K256(vk));
        }
        return Err(SpacesError::DidResolution(
            "unsupported multicodec prefix on #atproto key".into(),
        ));
    }
    if let Some(jwk_val) = &vm.public_key_jwk {
        let crv = jwk_val
            .get("crv")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        return match crv {
            "P-256" => {
                let pk = p256::PublicKey::from_sec1_bytes(&jwk_point(jwk_val, "P-256")?)
                    .map_err(|e| SpacesError::DidResolution(format!("invalid P-256 JWK: {e}")))?;
                Ok(SpaceVerifyingKey::P256(p256::ecdsa::VerifyingKey::from(
                    &pk,
                )))
            }
            "secp256k1" => {
                let pk = k256::PublicKey::from_sec1_bytes(&jwk_point(jwk_val, "secp256k1")?)
                    .map_err(|e| {
                        SpacesError::DidResolution(format!("invalid secp256k1 JWK: {e}"))
                    })?;
                Ok(SpaceVerifyingKey::K256(k256::ecdsa::VerifyingKey::from(
                    &pk,
                )))
            }
            other => Err(SpacesError::DidResolution(format!(
                "unsupported #atproto JWK curve: {other}"
            ))),
        };
    }
    Err(SpacesError::DidResolution(
        "#atproto verificationMethod lacks publicKeyMultibase and publicKeyJwk".into(),
    ))
}

fn parse_kem_did_key(vm: &WireVerificationMethod) -> Result<String> {
    if let Some(mb) = &vm.public_key_multibase {
        let did_key = format!("did:key:{mb}");
        let pk = decode_p256_did_key(&did_key)?;
        return Ok(encode_p256_did_key(&pk));
    }
    if let Some(jwk_val) = &vm.public_key_jwk {
        let pk = p256::PublicKey::from_sec1_bytes(&jwk_point(jwk_val, "P-256")?)
            .map_err(|e| SpacesError::DidResolution(format!("invalid P-256 KEM JWK: {e}")))?;
        return Ok(encode_p256_did_key(&pk));
    }
    if vm.id.starts_with("did:key:zDn") {
        let pk = decode_p256_did_key(&vm.id)?;
        return Ok(encode_p256_did_key(&pk));
    }
    let (_, raw) = multibase::decode(vm.public_key_multibase.as_deref().unwrap_or_default())
        .map_err(|_| SpacesError::DidResolution("missing #atproto_kem public key".into()))?;
    if raw.starts_with(&[0x80, 0x24]) {
        return Ok(format!(
            "did:key:{}",
            multibase::encode(Base::Base58Btc, raw)
        ));
    }
    Err(SpacesError::DidResolution(
        "invalid #atproto_kem verificationMethod".into(),
    ))
}

pub use crate::did_url::is_loopback_or_private_host;

fn push_ed25519_vm_keys(
    frag: &str,
    public_key_multibase: Option<&str>,
    public_key_jwk: Option<&serde_json::Value>,
    out: &mut Vec<(String, EdVerifyingKey)>,
) {
    if let Some(mb) = public_key_multibase {
        if let Ok((_, raw)) = multibase::decode(mb) {
            if raw.len() == 34 && raw[..2] == [0xed, 0x01] {
                if let Ok(arr) = <[u8; 32]>::try_from(&raw[2..]) {
                    if let Ok(vk) = EdVerifyingKey::from_bytes(&arr) {
                        out.push((frag.to_string(), vk));
                    }
                }
            }
        }
    }
    if let Some(jwk) = public_key_jwk {
        if jwk.get("crv").and_then(|v| v.as_str()) == Some("Ed25519") {
            if let Some(x) = jwk.get("x").and_then(|v| v.as_str()) {
                if let Ok(raw) = BASE64URL.decode(x) {
                    if let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice()) {
                        if let Ok(vk) = EdVerifyingKey::from_bytes(&arr) {
                            out.push((frag.to_string(), vk));
                        }
                    }
                }
            }
        }
    }
}

/// Extract Ed25519 verification keys authorized for `#atproto` or listed in `authentication`
/// (either by reference or embedded) from a DID document JSON payload.
pub fn parse_ed25519_auth_keys(expected_did: &str, bytes: &[u8]) -> Vec<(String, EdVerifyingKey)> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct WireEdDoc {
        id: String,
        #[serde(default)]
        verification_method: Vec<WireEdVm>,
        #[serde(default)]
        authentication: Vec<WireEdAuthEntry>,
    }
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum WireEdAuthEntry {
        Ref(String),
        Embedded(WireEdVm),
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct WireEdVm {
        id: String,
        #[serde(default)]
        public_key_multibase: Option<String>,
        #[serde(default)]
        public_key_jwk: Option<serde_json::Value>,
    }

    let mut out = Vec::new();
    let Ok(doc) = serde_json::from_slice::<WireEdDoc>(bytes) else {
        return out;
    };
    if doc.id != expected_did {
        return out;
    }

    let mut auth_fragments = HashSet::new();
    for entry in &doc.authentication {
        match entry {
            WireEdAuthEntry::Ref(reference) => {
                if let Some(frag) = extract_fragment(expected_did, reference) {
                    if frag.len() > 1 {
                        auth_fragments.insert(frag.to_string());
                    }
                }
            }
            WireEdAuthEntry::Embedded(vm) => {
                if let Some(frag) = extract_fragment(expected_did, &vm.id) {
                    if frag.len() > 1 {
                        push_ed25519_vm_keys(
                            frag,
                            vm.public_key_multibase.as_deref(),
                            vm.public_key_jwk.as_ref(),
                            &mut out,
                        );
                    }
                }
            }
        }
    }

    for vm in &doc.verification_method {
        let Some(frag) = extract_fragment(expected_did, &vm.id).filter(|f| f.len() > 1) else {
            continue;
        };
        if frag != "#atproto" && !auth_fragments.contains(frag) {
            continue;
        }
        push_ed25519_vm_keys(
            frag,
            vm.public_key_multibase.as_deref(),
            vm.public_key_jwk.as_ref(),
            &mut out,
        );
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync_engine::HttpResponse;

    struct DummyTransport;

    #[async_trait::async_trait(?Send)]
    impl SpaceTransport for DummyTransport {
        async fn send_http(
            &self,
            _method: Method,
            _url: &str,
            _headers: &HeaderMap,
            _body: Option<&[u8]>,
        ) -> Result<HttpResponse> {
            Err(SpacesError::DidResolution("dummy transport".into()))
        }
    }

    #[test]
    fn http_did_resolver_cache_enforces_max_entries_and_evicts_oldest() {
        let resolver = HttpDidResolver::new(DummyTransport)
            .with_max_cache_entries(2)
            .with_cache_ttl(Duration::from_secs(60));
        let t0 = Instant::now();
        let doc_for = |id: &str| DidDocument {
            id: id.to_string(),
            atproto_key: None,
            atproto_kem_did_key: None,
            services: BTreeMap::new(),
        };

        resolver.insert_cache_entry("did:web:a.example", doc_for("did:web:a.example"), t0);
        resolver.insert_cache_entry(
            "did:web:b.example",
            doc_for("did:web:b.example"),
            t0 + Duration::from_secs(1),
        );
        assert_eq!(resolver.cache.read().unwrap().len(), 2);

        // Inserting a third entry must evict the oldest (`a.example`) and stay at capacity 2.
        resolver.insert_cache_entry(
            "did:web:c.example",
            doc_for("did:web:c.example"),
            t0 + Duration::from_secs(2),
        );
        let guard = resolver.cache.read().unwrap();
        assert_eq!(guard.len(), 2);
        assert!(!guard.contains_key("did:web:a.example"));
        assert!(guard.contains_key("did:web:b.example"));
        assert!(guard.contains_key("did:web:c.example"));
        drop(guard);

        // Inserting after TTL elapses prunes expired entries before inserting.
        resolver.insert_cache_entry(
            "did:web:d.example",
            doc_for("did:web:d.example"),
            t0 + Duration::from_secs(120),
        );
        let guard = resolver.cache.read().unwrap();
        assert_eq!(guard.len(), 1);
        assert!(guard.contains_key("did:web:d.example"));
    }

    #[test]
    fn is_loopback_or_private_host_delegates_to_did_url() {
        assert!(is_loopback_or_private_host("[::1]"));
        assert!(is_loopback_or_private_host("[fc00::1]"));
        assert!(is_loopback_or_private_host("[fe80::1]"));
        assert!(is_loopback_or_private_host("[::ffff:169.254.169.254]"));
        assert!(is_loopback_or_private_host("169.254.169.254"));
        assert!(!is_loopback_or_private_host("example.com"));
    }

    /// `JsonWebKey2020` keys are read as JWK. A key's PEM-only `FromStr`
    /// rejects every JWK as "crypto error" (e2e federation_spaces_full_cutover
    /// `native_space_did_document`).
    #[test]
    fn json_web_key_2020_atproto_and_kem_keys_parse() {
        let did = "did:plc:alicesdkfederated24chars";
        let signing = p256::SecretKey::from_slice(&[7; 32]).unwrap().public_key();
        let kem = p256::SecretKey::from_slice(&[9; 32]).unwrap().public_key();
        let k256 = k256::SecretKey::from_slice(&[5; 32]).unwrap().public_key();
        use p256::elliptic_curve::sec1::ToSec1Point;
        let jwk = |curve: &str, bytes: &[u8]| {
            serde_json::json!({
                "kty": "EC", "crv": curve,
                "x": BASE64URL.encode(&bytes[1..33]),
                "y": BASE64URL.encode(&bytes[33..]),
            })
        };
        let method = |fragment: &str, key: serde_json::Value| {
            serde_json::json!({
                "id": format!("{did}{fragment}"),
                "type": "JsonWebKey2020",
                "controller": did,
                "publicKeyJwk": key,
            })
        };
        let document = |atproto: serde_json::Value| {
            serde_json::to_vec(&serde_json::json!({
                "id": did,
                "verificationMethod": [
                    method("#atproto", atproto),
                    method("#atproto_kem", jwk("P-256", kem.to_sec1_point(false).as_bytes())),
                ],
                "service": [],
            }))
            .unwrap()
        };

        let parsed = DidDocument::parse_json(
            did,
            &document(jwk("P-256", signing.to_sec1_point(false).as_bytes())),
        )
        .unwrap();
        assert_eq!(
            parsed.atproto_key,
            Some(SpaceVerifyingKey::P256(p256::ecdsa::VerifyingKey::from(
                &signing
            )))
        );
        assert_eq!(parsed.atproto_kem_did_key, Some(encode_p256_did_key(&kem)));
        let parsed = DidDocument::parse_json(
            did,
            &document(jwk("secp256k1", k256.to_sec1_point(false).as_bytes())),
        )
        .unwrap();
        assert_eq!(
            parsed.atproto_key,
            Some(SpaceVerifyingKey::K256(k256::ecdsa::VerifyingKey::from(
                &k256
            )))
        );
    }

    #[test]
    fn jwk_coordinates_and_curve_are_checked_before_use() {
        let mut key = serde_json::json!({
            "kty": "EC", "crv": "P-256",
            "x": BASE64URL.encode([0; 32]), "y": BASE64URL.encode([0; 32]),
        });
        let parse_kem = |key| {
            parse_kem_did_key(&WireVerificationMethod {
                id: "#atproto_kem".into(),
                method_type: "JsonWebKey2020".into(),
                controller: None,
                public_key_multibase: None,
                public_key_jwk: Some(key),
            })
        };
        assert!(parse_kem(key.clone()).is_err()); // (0, 0) is off-curve
        assert!(jwk_point(&key, "secp256k1").is_err());
        key["kty"] = "OKP".into();
        assert!(jwk_point(&key, "P-256").is_err());
        key["kty"] = "EC".into();
        for invalid in [
            BASE64URL.encode([0; 31]),
            BASE64URL.encode([0; 33]),
            "+++".into(),
        ] {
            key["x"] = invalid.into();
            assert!(jwk_point(&key, "P-256").is_err());
        }
    }

    #[test]
    fn parse_json_omits_unsafe_service_endpoints_and_keeps_valid_public_https() {
        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";
        let unsafe_endpoints = [
            "http://pds.example.com",
            "http://127.0.0.1:4100",
            "https://127.0.0.1",
            "https://169.254.169.254",
            "https://10.0.0.1",
            "https://172.16.0.1",
            "https://192.168.1.1",
            "https://[fc00::1]",
            "https://[::ffff:127.0.0.1]",
            "https://[::ffff:169.254.169.254]",
            "https://db.internal",
            "https://router.local",
            "https://metadata",
            "https://user:pass@pds.example.com",
            "https://pds.example.com?foo=bar",
            "https://pds.example.com#frag",
            "https://pds.example.com:8443",
        ];

        for bad in unsafe_endpoints {
            let bytes = serde_json::to_vec(&serde_json::json!({
                "id": did,
                "service": [
                    {
                        "id": "#atproto_pds",
                        "type": "AtprotoPersonalDataServer",
                        "serviceEndpoint": bad,
                    },
                    {
                        "id": "#atproto_space_host",
                        "type": "AtprotoSpaceHost",
                        "serviceEndpoint": bad,
                    },
                ],
            }))
            .unwrap();
            let doc = DidDocument::parse_json(did, &bytes).unwrap();
            assert!(
                doc.service_endpoint("#atproto_pds").is_none(),
                "{bad} must be omitted from #atproto_pds"
            );
            assert!(
                doc.pds_endpoint().is_err(),
                "{bad} must cause pds_endpoint() to fail"
            );
            assert!(
                doc.space_host_endpoint().is_err(),
                "{bad} must cause space_host_endpoint() to fail"
            );
        }

        let valid_bytes = serde_json::to_vec(&serde_json::json!({
            "id": did,
            "service": [
                {
                    "id": "#atproto_pds",
                    "type": "AtprotoPersonalDataServer",
                    "serviceEndpoint": "https://pds.example.com:443///",
                },
                {
                    "id": "#atproto_space_host",
                    "type": "AtprotoSpaceHost",
                    "serviceEndpoint": "https://spaces.catbird.blue/",
                },
            ],
        }))
        .unwrap();
        let doc = DidDocument::parse_json(did, &valid_bytes).unwrap();
        assert_eq!(doc.pds_endpoint().unwrap(), "https://pds.example.com");
        assert_eq!(
            doc.space_host_endpoint().unwrap(),
            "https://spaces.catbird.blue"
        );
    }

    #[test]
    fn parse_json_with_options_allows_loopback_only_when_enabled() {
        let did = "did:web:127.0.0.1%3A4100";
        let bytes = serde_json::to_vec(&serde_json::json!({
            "id": did,
            "service": [
                {
                    "id": "#atproto_space_host",
                    "type": "AtprotoSpaceHost",
                    "serviceEndpoint": "http://127.0.0.1:4100/",
                },
                {
                    "id": "#atproto_pds",
                    "type": "AtprotoPersonalDataServer",
                    "serviceEndpoint": "http://169.254.169.254/latest/meta-data",
                },
            ],
        }))
        .unwrap();

        let strict = DidDocument::parse_json(did, &bytes).unwrap();
        assert!(strict.space_host_endpoint().is_err());
        assert!(strict.pds_endpoint().is_err());

        let loopback = DidDocument::parse_json_with_options(did, &bytes, true).unwrap();
        assert_eq!(
            loopback.space_host_endpoint().unwrap(),
            "http://127.0.0.1:4100"
        );
        assert!(
            loopback.pds_endpoint().is_err(),
            "metadata IP must still be omitted even with loopback opt-in"
        );
    }

    #[test]
    fn http_did_resolver_passes_allow_insecure_http_did_web_to_service_endpoint_parsing() {
        struct StaticBodyTransport(Vec<u8>);

        #[async_trait::async_trait(?Send)]
        impl SpaceTransport for StaticBodyTransport {
            async fn send_http(
                &self,
                _method: Method,
                _url: &str,
                _headers: &HeaderMap,
                _body: Option<&[u8]>,
            ) -> Result<HttpResponse> {
                Ok(HttpResponse {
                    status: 200,
                    headers: HeaderMap::new(),
                    body: self.0.clone(),
                })
            }
        }

        fn block_on_ready<F: Future>(fut: F) -> F::Output {
            use std::pin::pin;
            use std::task::{Context, Poll, Waker};
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            let mut fut = pin!(fut);
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(out) => out,
                Poll::Pending => panic!("expected immediately-ready future"),
            }
        }

        let did = "did:web:127.0.0.1%3A4100";
        let body = serde_json::to_vec(&serde_json::json!({
            "id": did,
            "service": [
                {
                    "id": "#atproto_space_host",
                    "type": "AtprotoSpaceHost",
                    "serviceEndpoint": "http://127.0.0.1:4100/",
                },
                {
                    "id": "#atproto_pds",
                    "type": "AtprotoPersonalDataServer",
                    "serviceEndpoint": "https://169.254.169.254/",
                },
            ],
        }))
        .unwrap();

        let resolver_loopback = HttpDidResolver::new(StaticBodyTransport(body.clone()))
            .with_allow_insecure_http_did_web(true);
        let doc = block_on_ready(resolver_loopback.resolve_did(did, false)).unwrap();
        assert_eq!(doc.space_host_endpoint().unwrap(), "http://127.0.0.1:4100");
        assert!(doc.pds_endpoint().is_err());

        // Strict resolver (default): public did:web with loopback serviceEndpoint omits it.
        let public_did = "did:web:spaces.catbird.blue";
        let public_body = serde_json::to_vec(&serde_json::json!({
            "id": public_did,
            "service": [
                {
                    "id": "#atproto_space_host",
                    "type": "AtprotoSpaceHost",
                    "serviceEndpoint": "http://127.0.0.1:4100/",
                },
            ],
        }))
        .unwrap();
        let resolver_strict = HttpDidResolver::new(StaticBodyTransport(public_body));
        let strict_doc = block_on_ready(resolver_strict.resolve_did(public_did, false)).unwrap();
        assert!(strict_doc.space_host_endpoint().is_err());
    }

    #[test]
    fn http_did_resolver_resolve_did_honors_refresh_cooldown() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct SequenceTransport {
            bodies: Vec<Vec<u8>>,
            calls: AtomicUsize,
        }

        #[async_trait::async_trait(?Send)]
        impl SpaceTransport for SequenceTransport {
            async fn send_http(
                &self,
                _method: Method,
                _url: &str,
                _headers: &HeaderMap,
                _body: Option<&[u8]>,
            ) -> Result<HttpResponse> {
                let idx = self.calls.fetch_add(1, Ordering::SeqCst);
                let body = self
                    .bodies
                    .get(idx)
                    .or_else(|| self.bodies.last())
                    .expect("non-empty bodies")
                    .clone();
                Ok(HttpResponse {
                    status: 200,
                    headers: HeaderMap::new(),
                    body,
                })
            }
        }

        fn block_on_ready<F: Future>(fut: F) -> F::Output {
            use std::pin::pin;
            use std::task::{Context, Poll, Waker};
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            let mut fut = pin!(fut);
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(out) => out,
                Poll::Pending => panic!("expected immediately-ready future"),
            }
        }

        let did = "did:web:writer.catbird.blue";
        let kem_v1 =
            encode_p256_did_key(&p256::SecretKey::from_slice(&[11; 32]).unwrap().public_key());
        let kem_v2 =
            encode_p256_did_key(&p256::SecretKey::from_slice(&[22; 32]).unwrap().public_key());
        let make_doc_body = |kem_did_key: &str| {
            let multibase_key = kem_did_key.strip_prefix("did:key:").unwrap();
            serde_json::to_vec(&serde_json::json!({
                "id": did,
                "verificationMethod": [
                    {
                        "id": format!("{did}#atproto_kem"),
                        "type": "Multikey",
                        "controller": did,
                        "publicKeyMultibase": multibase_key,
                    }
                ],
                "service": [
                    {
                        "id": "#atproto_pds",
                        "type": "AtprotoPersonalDataServer",
                        "serviceEndpoint": "https://pds.catbird.blue",
                    }
                ],
            }))
            .unwrap()
        };
        let body_v1 = make_doc_body(&kem_v1);
        let body_v2 = make_doc_body(&kem_v2);

        // 1. Default HttpDidResolver::new sets a non-zero refresh_cooldown and suppresses
        // immediate force_refresh HTTP fetches.
        let default_resolver = HttpDidResolver::new(SequenceTransport {
            bodies: vec![body_v1.clone(), body_v2.clone()],
            calls: AtomicUsize::new(0),
        });
        assert_eq!(
            default_resolver.refresh_cooldown,
            Duration::from_secs(DEFAULT_DID_REFRESH_COOLDOWN_SECS)
        );
        let first = block_on_ready(default_resolver.resolve_did(did, false)).unwrap();
        assert_eq!(first.atproto_kem_did_key.as_deref(), Some(kem_v1.as_str()));
        assert_eq!(default_resolver.transport.calls.load(Ordering::SeqCst), 1);

        let forced_within_default_cooldown =
            block_on_ready(default_resolver.resolve_did(did, true)).unwrap();
        assert_eq!(
            forced_within_default_cooldown
                .atproto_kem_did_key
                .as_deref(),
            Some(kem_v1.as_str())
        );
        assert_eq!(
            default_resolver.transport.calls.load(Ordering::SeqCst),
            1,
            "force_refresh within default cooldown must not issue an HTTP fetch"
        );

        // 2. Once refresh_cooldown elapses, force_refresh fetches the rotated DID document and
        // resets the cooldown window.
        let short_cooldown_resolver = HttpDidResolver::new(SequenceTransport {
            bodies: vec![body_v1.clone(), body_v2.clone()],
            calls: AtomicUsize::new(0),
        })
        .with_refresh_cooldown(Duration::from_millis(25));

        let d1 = block_on_ready(short_cooldown_resolver.resolve_did(did, false)).unwrap();
        assert_eq!(d1.atproto_kem_did_key.as_deref(), Some(kem_v1.as_str()));
        assert_eq!(
            short_cooldown_resolver
                .transport
                .calls
                .load(Ordering::SeqCst),
            1
        );

        let d1_cached = block_on_ready(short_cooldown_resolver.resolve_did(did, true)).unwrap();
        assert_eq!(
            d1_cached.atproto_kem_did_key.as_deref(),
            Some(kem_v1.as_str())
        );
        assert_eq!(
            short_cooldown_resolver
                .transport
                .calls
                .load(Ordering::SeqCst),
            1
        );

        std::thread::sleep(Duration::from_millis(35));

        let d2 = block_on_ready(short_cooldown_resolver.resolve_did(did, true)).unwrap();
        assert_eq!(d2.atproto_kem_did_key.as_deref(), Some(kem_v2.as_str()));
        assert_eq!(
            short_cooldown_resolver
                .transport
                .calls
                .load(Ordering::SeqCst),
            2
        );

        // Cooldown resets after the refresh.
        let d2_cached = block_on_ready(short_cooldown_resolver.resolve_did(did, true)).unwrap();
        assert_eq!(
            d2_cached.atproto_kem_did_key.as_deref(),
            Some(kem_v2.as_str())
        );
        assert_eq!(
            short_cooldown_resolver
                .transport
                .calls
                .load(Ordering::SeqCst),
            2
        );

        // 3. Explicit Duration::ZERO disables cooldown so force_refresh fetches immediately.
        let zero_cooldown_resolver = HttpDidResolver::new(SequenceTransport {
            bodies: vec![body_v1, body_v2],
            calls: AtomicUsize::new(0),
        })
        .with_refresh_cooldown(Duration::ZERO);
        let z1 = block_on_ready(zero_cooldown_resolver.resolve_did(did, false)).unwrap();
        assert_eq!(z1.atproto_kem_did_key.as_deref(), Some(kem_v1.as_str()));
        let z2 = block_on_ready(zero_cooldown_resolver.resolve_did(did, true)).unwrap();
        assert_eq!(z2.atproto_kem_did_key.as_deref(), Some(kem_v2.as_str()));
        assert_eq!(
            zero_cooldown_resolver
                .transport
                .calls
                .load(Ordering::SeqCst),
            2
        );
    }
}
