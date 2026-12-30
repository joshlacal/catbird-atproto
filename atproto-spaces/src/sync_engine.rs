//! Client & AppView ATProto Spaces sync engine (`SpaceSyncEngine`) for the November 12 Spaces alpha.
//!
//! Enforces strict MAC-before-parse ordering:
//! - Writer discovery (`list_writers` / `list_active_writers`): `com.atproto.space.listWriters`
//!   decoding `#repoWrite` and `#repoRemoved` entries in ascending `spaceRev` order.
//! - Cold-open (`fetch_newest_records_verified`): `listRecords(reverse=true, excludeValues=true)`
//!   followed by `getRecord` with `Accept-Signature` (`atproto-space-record`), verifying
//!   `Atproto-Space-Record` + `Signature-Input` + `Signature` BEFORE accepting or deserializing `value`.
//! - Incremental (`sync_writer_repo`): `listRepoOps(since)` with `Accept-Signature`
//!   (`atproto-space-commit`), requiring `commit` on every page and verifying
//!   `Atproto-Space-Commit` + `Signature-Input` + `Signature` FIRST BEFORE applying ops to a
//!   staged `LtHash` or inspecting record values; falls back to `getRepo` `STAR` v0.2 when
//!   `allow_star_recovery` is enabled.

use crate::credential_cache::{parse_xrpc_error, CredentialCache, DelegationMinter};
use crate::did_resolver::SpaceDidResolver;
use crate::kem::{
    decode_p256_did_key, encapsulate_p256, encapsulate_p256_public_key, P256PublicKey,
};
use crate::lthash::{compute_dagcbor_cid, compute_record_element_hash, LtHash};
use crate::mac::{
    format_accept_signature, verify_commit_mac, verify_record_mac, MacProfile,
    ACCEPT_SIGNATURE_HEADER,
};
use crate::star::{encode_validated_canonical_dagcbor_record, read_star_repo_authenticated};
use crate::{Result, SpaceUri, SpacesError};
use cid::Cid;
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use petrel_api::generated::com::atproto::space::list_records::Output as ListRecordsOutput;
use petrel_api::generated::com::atproto::space::list_repo_ops::Output as ListRepoOpsOutput;
use petrel_api::generated::com::atproto::space::list_writers::{
    Output as ListWritersOutput, OutputRepos as ListWritersOutputReposItem,
};
use std::collections::{BTreeMap, BTreeSet};
use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::Poll;
use url::Url;

/// Default maximum number of concurrent `com.atproto.space.getRecord` requests issued during
/// `SpaceSyncEngine::fetch_newest_records_verified`.
pub const DEFAULT_GET_RECORD_CONCURRENCY: usize = 8;

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

#[async_trait::async_trait(?Send)]
pub trait SpaceTransport {
    async fn send_http(
        &self,
        method: Method,
        url: &str,
        headers: &HeaderMap,
        body: Option<&[u8]>,
    ) -> Result<HttpResponse>;
}

#[async_trait::async_trait(?Send)]
impl<T: SpaceTransport + ?Sized> SpaceTransport for Rc<T> {
    async fn send_http(
        &self,
        method: Method,
        url: &str,
        headers: &HeaderMap,
        body: Option<&[u8]>,
    ) -> Result<HttpResponse> {
        (**self).send_http(method, url, headers, body).await
    }
}

#[async_trait::async_trait(?Send)]
impl<T: SpaceTransport + ?Sized> SpaceTransport for Arc<T> {
    async fn send_http(
        &self,
        method: Method,
        url: &str,
        headers: &HeaderMap,
        body: Option<&[u8]>,
    ) -> Result<HttpResponse> {
        (**self).send_http(method, url, headers, body).await
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncMode {
    Incremental,
    StarRecovery,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriterSyncState {
    pub latest_rev: Option<String>,
    pub lt_hash: LtHash,
    pub cid_by_path: BTreeMap<String, Cid>,
}

impl Default for WriterSyncState {
    fn default() -> Self {
        Self::empty()
    }
}

impl WriterSyncState {
    pub fn empty() -> Self {
        Self {
            latest_rev: None,
            lt_hash: LtHash::empty(),
            cid_by_path: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSpaceRecord {
    pub uri: String,
    pub collection: String,
    pub rkey: String,
    pub cid: Cid,
    pub record_dagcbor: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoCursorEntry {
    pub did: String,
    pub repo_rev: String,
    pub space_rev: String,
    pub data: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriterUpdateEntry {
    Write(RepoCursorEntry),
    Removed { did: String, space_rev: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncOutcome {
    pub mode: SyncMode,
    pub latest_rev: String,
    pub commitment: [u8; 32],
    pub upserts: Vec<VerifiedSpaceRecord>,
    pub deletes: Vec<(String, String)>,
}

pub struct SpaceSyncEngine<T, R, M> {
    transport: T,
    did_resolver: R,
    credential_cache: CredentialCacheRef<T, R, M>,
    get_record_concurrency: usize,
}

pub enum CredentialCacheRef<T, R, M> {
    Owned(CredentialCache<T, R, M>),
    Rc(Rc<CredentialCache<T, R, M>>),
    Arc(Arc<CredentialCache<T, R, M>>),
}

impl<T, R, M> CredentialCacheRef<T, R, M> {
    fn as_ref(&self) -> &CredentialCache<T, R, M> {
        match self {
            Self::Owned(c) => c,
            Self::Rc(c) => c,
            Self::Arc(c) => c,
        }
    }
}

impl<T, R, M> From<CredentialCache<T, R, M>> for CredentialCacheRef<T, R, M> {
    fn from(v: CredentialCache<T, R, M>) -> Self {
        Self::Owned(v)
    }
}

impl<T, R, M> From<Rc<CredentialCache<T, R, M>>> for CredentialCacheRef<T, R, M> {
    fn from(v: Rc<CredentialCache<T, R, M>>) -> Self {
        Self::Rc(v)
    }
}

impl<T, R, M> From<Arc<CredentialCache<T, R, M>>> for CredentialCacheRef<T, R, M> {
    fn from(v: Arc<CredentialCache<T, R, M>>) -> Self {
        Self::Arc(v)
    }
}

impl<T, R, M> SpaceSyncEngine<T, R, M>
where
    T: SpaceTransport,
    R: SpaceDidResolver,
    M: DelegationMinter,
{
    pub fn new(
        transport: T,
        did_resolver: R,
        credential_cache: impl Into<CredentialCacheRef<T, R, M>>,
    ) -> Self {
        Self {
            transport,
            did_resolver,
            credential_cache: credential_cache.into(),
            get_record_concurrency: DEFAULT_GET_RECORD_CONCURRENCY,
        }
    }

    /// Configure the maximum number of in-flight `com.atproto.space.getRecord` requests issued
    /// concurrently by `fetch_newest_records_verified`. Values less than 1 are clamped to 1.
    pub fn with_get_record_concurrency(mut self, max_concurrency: usize) -> Self {
        self.get_record_concurrency = max_concurrency.max(1);
        self
    }

    /// Query `com.atproto.space.listWriters` for `space_uri`, returning `#repoWrite` and
    /// `#repoRemoved` entries in ascending `spaceRev` order along with any pagination cursor.
    pub async fn list_writers(
        &self,
        space_uri: &str,
        cursor: Option<&str>,
        limit: Option<u32>,
        now_sec: u64,
    ) -> Result<(Vec<WriterUpdateEntry>, Option<String>)> {
        let space = SpaceUri::parse(space_uri)?;
        let canonical_space = space.as_str();
        let authority_doc = self
            .did_resolver
            .resolve_did(&space.authority, false)
            .await?;
        let host_endpoint = authority_doc.space_host_endpoint()?.to_string();

        let mut url = Url::parse(&format!(
            "{host_endpoint}/xrpc/com.atproto.space.listWriters"
        ))
        .map_err(|e| SpacesError::Sync(format!("bad listWriters URL: {e}")))?;
        {
            let mut qp = url.query_pairs_mut();
            qp.append_pair("space", canonical_space);
            if let Some(c) = cursor {
                qp.append_pair("cursor", c);
            }
            if let Some(l) = limit {
                qp.append_pair("limit", &l.to_string());
            }
        }

        let resp = self
            .send_authenticated_get(
                canonical_space,
                &space.authority,
                url.as_str(),
                None,
                now_sec,
            )
            .await?;
        let out: ListWritersOutput = serde_json::from_slice(&resp.body)
            .map_err(|e| SpacesError::Sync(format!("decode listWriters: {e}")))?;

        let mut entries = Vec::with_capacity(out.repos.len());
        for item in out.repos {
            match item {
                ListWritersOutputReposItem::RepoWrite(w) => {
                    let data: [u8; 32] = w.data.0.as_slice().try_into().map_err(|_| {
                        SpacesError::Sync("listWriters repoWrite data must be 32 bytes".into())
                    })?;
                    entries.push(WriterUpdateEntry::Write(RepoCursorEntry {
                        did: w.repo.as_str().to_string(),
                        repo_rev: w.repo_rev.as_str().to_string(),
                        space_rev: w.space_rev.as_str().to_string(),
                        data,
                    }));
                }
                ListWritersOutputReposItem::RepoRemoved(r) => {
                    entries.push(WriterUpdateEntry::Removed {
                        did: r.repo.as_str().to_string(),
                        space_rev: r.space_rev.as_str().to_string(),
                    });
                }
                ListWritersOutputReposItem::Unknown(_) => {
                    return Err(SpacesError::Sync(
                        "unknown union variant in listWriters.repos".into(),
                    ));
                }
            }
        }
        let next_cursor = out.cursor.map(|c| c.as_str().to_string());
        Ok((entries, next_cursor))
    }

    /// List active (`#repoWrite`) writer repos in `space_uri` in ascending `spaceRev` order.
    pub async fn list_active_writers(
        &self,
        space_uri: &str,
        cursor: Option<&str>,
        limit: Option<u32>,
        now_sec: u64,
    ) -> Result<Vec<RepoCursorEntry>> {
        let (items, _) = self.list_writers(space_uri, cursor, limit, now_sec).await?;
        Ok(items
            .into_iter()
            .filter_map(|item| match item {
                WriterUpdateEntry::Write(w) => Some(w),
                WriterUpdateEntry::Removed { .. } => None,
            })
            .collect())
    }

    /// Cold-open newest records in `collection` from `writer_did`:
    /// 1. `listRecords(reverse=true, excludeValues=true)`
    /// 2. `getRecord` per item with `Accept-Signature` (`atproto-space-record`)
    /// 3. Verifies `Atproto-Space-Record` + `Signature-Input` + `Signature` BEFORE accepting or deserializing `value`!
    pub async fn fetch_newest_records_verified(
        &self,
        space_uri: &str,
        writer_did: &str,
        collection: &str,
        limit: u32,
        now_sec: u64,
    ) -> Result<Vec<VerifiedSpaceRecord>> {
        let space = SpaceUri::parse(space_uri)?;
        let space_ref = &space;
        let canonical_space = space.as_str();

        self.with_writer_mac_retry(writer_did, |writer| async move {
            let mut list_url = Url::parse(&format!(
                "{}/xrpc/com.atproto.space.listRecords",
                writer.pds_endpoint
            ))
            .map_err(|e| SpacesError::Sync(format!("bad listRecords URL: {e}")))?;
            {
                let mut qp = list_url.query_pairs_mut();
                qp.append_pair("space", canonical_space);
                qp.append_pair("repo", writer_did);
                qp.append_pair("collection", collection);
                qp.append_pair("limit", &limit.to_string());
                qp.append_pair("reverse", "true");
                qp.append_pair("excludeValues", "true");
            }

            let list_resp = self
                .send_authenticated_get(
                    canonical_space,
                    writer_did,
                    list_url.as_str(),
                    None,
                    now_sec,
                )
                .await?;
            let listed: ListRecordsOutput = serde_json::from_slice(&list_resp.body)
                .map_err(|e| SpacesError::Sync(format!("decode listRecords: {e}")))?;

            if listed.records.is_empty() {
                return Ok(Vec::new());
            }

            // Decode the writer's #atproto_kem P-256 public key once before fan-out.
            let kem_public_key = decode_p256_did_key(&writer.kem_did_key)?;
            let rkeys: Vec<String> = listed
                .records
                .into_iter()
                .map(|stub| stub.rkey.as_str().to_string())
                .collect();

            let pds_endpoint_ref = writer.pds_endpoint.as_str();
            let kem_public_key_ref = &kem_public_key;

            run_bounded_ordered(rkeys, self.get_record_concurrency, move |rkey| async move {
                self.fetch_single_record_verified(
                    space_ref,
                    writer_did,
                    collection,
                    rkey,
                    pds_endpoint_ref,
                    kem_public_key_ref,
                    now_sec,
                )
                .await
            })
            .await
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_single_record_verified(
        &self,
        space: &SpaceUri,
        writer_did: &str,
        collection: &str,
        rkey: String,
        pds_endpoint: &str,
        kem_public_key: &P256PublicKey,
        now_sec: u64,
    ) -> Result<VerifiedSpaceRecord> {
        let canonical_space = space.as_str();
        let encap = encapsulate_p256_public_key(kem_public_key)?;
        let accept_sig = format_accept_signature(MacProfile::Record, &encap.key_share_did_key)?;

        let mut get_url = Url::parse(&format!("{pds_endpoint}/xrpc/com.atproto.space.getRecord"))
            .map_err(|e| SpacesError::Sync(format!("bad getRecord URL: {e}")))?;
        {
            let mut qp = get_url.query_pairs_mut();
            qp.append_pair("space", canonical_space);
            qp.append_pair("repo", writer_did);
            qp.append_pair("collection", collection);
            qp.append_pair("rkey", &rkey);
        }

        let resp = self
            .send_authenticated_get(
                canonical_space,
                writer_did,
                get_url.as_str(),
                Some(&accept_sig),
                now_sec,
            )
            .await?;

        let expected_uri = space.record_uri(writer_did, collection, &rkey)?;
        verify_and_decode_get_record_response(
            &resp.body,
            &resp.headers,
            &expected_uri,
            collection,
            rkey,
            &encap.shared_secret,
            &encap.key_share_did_key,
        )
    }

    /// Incrementally sync `writer_did`'s repo in `space_uri` via `listRepoOps`, verifying
    /// `Atproto-Space-Commit` MAC FIRST on every page and checking `LtHash` commitment BEFORE mutating `state`.
    /// When `allow_star_recovery` is `true`, falls back to `recover_writer_repo_via_star` on
    /// `SetHashMismatch` or oplog gap.
    pub async fn sync_writer_repo(
        &self,
        space_uri: &str,
        writer_did: &str,
        state: &mut WriterSyncState,
        allow_star_recovery: bool,
        now_sec: u64,
    ) -> Result<SyncOutcome> {
        match self
            .try_incremental_sync(space_uri, writer_did, state, now_sec)
            .await
        {
            Ok(outcome) => Ok(outcome),
            Err(err)
                if allow_star_recovery
                    && matches!(
                        err,
                        SpacesError::SetHashMismatch(_)
                            | SpacesError::Sync(_)
                            | SpacesError::InvalidCursor(_)
                            | SpacesError::FutureRev(_)
                    ) =>
            {
                self.recover_writer_repo_via_star(space_uri, writer_did, state, now_sec)
                    .await
            }
            Err(err) => Err(err),
        }
    }

    async fn try_incremental_sync(
        &self,
        space_uri: &str,
        writer_did: &str,
        state: &mut WriterSyncState,
        now_sec: u64,
    ) -> Result<SyncOutcome> {
        let space = SpaceUri::parse(space_uri)?;
        let space_ref = &space;
        let canonical_space = space.as_str();
        let initial_state: &WriterSyncState = state;

        let (head_rev, staged_lt, staged_cids, outcome) = self
            .with_writer_mac_retry(writer_did, |writer| async move {
                let mut staged_lt = initial_state.lt_hash.clone();
                let mut staged_cids = initial_state.cid_by_path.clone();
                let mut upserts_by_path: BTreeMap<String, VerifiedSpaceRecord> = BTreeMap::new();
                let mut deletes_by_path: BTreeMap<String, (String, String)> = BTreeMap::new();
                let mut unresolved_paths: BTreeSet<String> = BTreeSet::new();

                let mut cursor: Option<String> = None;
                let mut page_count = 0usize;

                loop {
                    page_count += 1;
                    if page_count > 50 {
                        return Err(SpacesError::Sync(
                            "listRepoOps pagination exceeded 50 pages".into(),
                        ));
                    }
                    let encap = encapsulate_p256(&writer.kem_did_key)?;
                    let accept_sig =
                        format_accept_signature(MacProfile::Commit, &encap.key_share_did_key)?;

                    let mut url = Url::parse(&format!(
                        "{}/xrpc/com.atproto.space.listRepoOps",
                        writer.pds_endpoint
                    ))
                    .map_err(|e| SpacesError::Sync(format!("bad listRepoOps URL: {e}")))?;
                    {
                        let mut qp = url.query_pairs_mut();
                        qp.append_pair("space", canonical_space);
                        qp.append_pair("repo", writer_did);
                        if let Some(since) = &initial_state.latest_rev {
                            qp.append_pair("since", since);
                        }
                        if let Some(c) = &cursor {
                            qp.append_pair("cursor", c);
                        }
                    }

                    let resp = self
                        .send_authenticated_get(
                            canonical_space,
                            writer_did,
                            url.as_str(),
                            Some(&accept_sig),
                            now_sec,
                        )
                        .await?;

                    // November 12 contract: every listRepoOps page MUST carry a commit authenticated by MAC
                    // BEFORE deserializing ops or applying anything to staged_lt!
                    let minimal_page: MinimalOpsPage = serde_json::from_slice(&resp.body)
                        .map_err(|e| {
                            SpacesError::Sync(format!("decode listRepoOps envelope: {e}"))
                        })?;
                    let Some(commit) = &minimal_page.commit else {
                        return Err(SpacesError::MacMismatch(
                            "listRepoOps page omitted required commit".into(),
                        ));
                    };
                    let data: [u8; 32] = commit
                        .data
                        .0
                        .as_slice()
                        .try_into()
                        .map_err(|_| {
                            SpacesError::MacMismatch("commit.data must be 32 bytes".into())
                        })?;
                    if commit.space != canonical_space
                        || commit.repo != writer_did
                        || commit.ver != 1
                    {
                        return Err(SpacesError::MacMismatch(
                            "commit space/repo/ver mismatch on listRepoOps".into(),
                        ));
                    }
                    // CRITICAL: Verify commit MAC BEFORE parsing or applying ops!
                    verify_commit_mac(
                        &encap.shared_secret,
                        &encap.key_share_did_key,
                        &resp.headers,
                        canonical_space,
                        writer_did,
                        &commit.rev,
                        &data,
                    )?;
                    let verified_head_commit = (commit.rev.clone(), data);

                    let out = decode_ops_page(&resp.body)?;

                    for op in out.ops {
                        let collection = op.collection.as_str().to_string();
                        let rkey = op.rkey.as_str().to_string();
                        let path = format!("{collection}/{rkey}");

                        if let Some(prev_cid_str) = &op.prev {
                            let prev_cid: Cid = prev_cid_str.as_str().parse().map_err(|e| {
                                SpacesError::SetHashMismatch(format!("invalid op.prev CID: {e}"))
                            })?;
                            staged_lt.remove(&compute_record_element_hash(
                                &collection,
                                &rkey,
                                &prev_cid,
                            ));
                            staged_cids.remove(&path);
                        }

                        if let Some(new_cid_str) = &op.cid {
                            let new_cid: Cid = new_cid_str.as_str().parse().map_err(|e| {
                                SpacesError::SetHashMismatch(format!("invalid op.cid CID: {e}"))
                            })?;
                            if let Some(val) = &op.value {
                                let dagcbor = encode_validated_canonical_dagcbor_record(val)?;
                                let computed_cid = compute_dagcbor_cid(&dagcbor);
                                if computed_cid != new_cid {
                                    return Err(SpacesError::SetHashMismatch(format!(
                                        "tampered op.value for {path}: computed CID {computed_cid} != op.cid {new_cid}"
                                    )));
                                }
                                deletes_by_path.remove(&path);
                                unresolved_paths.remove(&path);
                                upserts_by_path.insert(
                                    path.clone(),
                                    VerifiedSpaceRecord {
                                        uri: space_ref
                                            .record_uri(writer_did, &collection, &rkey)?,
                                        collection: collection.clone(),
                                        rkey: rkey.clone(),
                                        cid: computed_cid,
                                        record_dagcbor: dagcbor,
                                    },
                                );
                            } else {
                                deletes_by_path.remove(&path);
                                upserts_by_path.remove(&path);
                                unresolved_paths.insert(path.clone());
                            }
                            staged_lt.add(&compute_record_element_hash(
                                &collection,
                                &rkey,
                                &new_cid,
                            ));
                            staged_cids.insert(path, new_cid);
                        } else {
                            upserts_by_path.remove(&path);
                            unresolved_paths.remove(&path);
                            deletes_by_path.insert(path, (collection, rkey));
                        }
                    }

                    if let Some(next_cursor) = out.cursor {
                        cursor = Some(next_cursor.as_str().to_string());
                        continue;
                    }

                    let (head_rev, expected_commitment) = verified_head_commit;
                    let actual_commitment = staged_lt.commitment();
                    if actual_commitment != expected_commitment {
                        return Err(SpacesError::SetHashMismatch(
                            "staged LtHash commitment does not match authenticated commit.data"
                                .into(),
                        ));
                    }
                    if !unresolved_paths.is_empty() {
                        let missing: Vec<&str> =
                            unresolved_paths.iter().map(String::as_str).collect();
                        return Err(SpacesError::Sync(format!(
                            "incremental sync omitted record payload for live path(s): {}",
                            missing.join(", ")
                        )));
                    }

                    let outcome = SyncOutcome {
                        mode: SyncMode::Incremental,
                        latest_rev: head_rev.clone(),
                        commitment: actual_commitment,
                        upserts: upserts_by_path.into_values().collect(),
                        deletes: deletes_by_path.into_values().collect(),
                    };
                    return Ok((head_rev, staged_lt, staged_cids, outcome));
                }
            })
            .await?;

        // Atomically commit verified state
        state.latest_rev = Some(head_rev);
        state.lt_hash = staged_lt;
        state.cid_by_path = staged_cids;

        Ok(outcome)
    }

    /// Full repository recovery via `com.atproto.space.getRepo` (`STAR` v0.2),
    /// verifying commit MAC FIRST and recomputing `LtHash` over all records before mutating `state`.
    pub async fn recover_writer_repo_via_star(
        &self,
        space_uri: &str,
        writer_did: &str,
        state: &mut WriterSyncState,
        now_sec: u64,
    ) -> Result<SyncOutcome> {
        let space = SpaceUri::parse(space_uri)?;
        let canonical_space = space.as_str();

        let parsed = self
            .with_writer_mac_retry(writer_did, |writer| async move {
                let encap = encapsulate_p256(&writer.kem_did_key)?;
                let accept_sig =
                    format_accept_signature(MacProfile::Commit, &encap.key_share_did_key)?;

                let mut url = Url::parse(&format!(
                    "{}/xrpc/com.atproto.space.getRepo",
                    writer.pds_endpoint
                ))
                .map_err(|e| SpacesError::Sync(format!("bad getRepo URL: {e}")))?;
                {
                    let mut qp = url.query_pairs_mut();
                    qp.append_pair("space", canonical_space);
                    qp.append_pair("repo", writer_did);
                }

                let resp = self
                    .send_authenticated_get(
                        canonical_space,
                        writer_did,
                        url.as_str(),
                        Some(&accept_sig),
                        now_sec,
                    )
                    .await?;

                // Verify commit MAC BEFORE deserializing record frames, and verify LtHash before returning!
                read_star_repo_authenticated(&resp.body, canonical_space, writer_did, |meta| {
                    verify_commit_mac(
                        &encap.shared_secret,
                        &encap.key_share_did_key,
                        &resp.headers,
                        canonical_space,
                        writer_did,
                        &meta.rev,
                        &meta.data,
                    )
                })
            })
            .await?;

        let mut rebuilt_lt = LtHash::empty();
        let mut rebuilt_cids = BTreeMap::new();
        let mut upserts = Vec::with_capacity(parsed.records.len());

        for rec in parsed.records {
            rebuilt_lt.add(&compute_record_element_hash(
                &rec.collection,
                &rec.rkey,
                &rec.cid,
            ));
            rebuilt_cids.insert(rec.path.clone(), rec.cid);
            let uri = space.record_uri(writer_did, &rec.collection, &rec.rkey)?;
            upserts.push(VerifiedSpaceRecord {
                uri,
                collection: rec.collection,
                rkey: rec.rkey,
                cid: rec.cid,
                record_dagcbor: rec.record_dagcbor,
            });
        }

        let commitment = rebuilt_lt.commitment();
        let mut deletes = Vec::new();
        for old_path in state.cid_by_path.keys() {
            if !rebuilt_cids.contains_key(old_path) {
                if let Some((col, rk)) = old_path.split_once('/') {
                    deletes.push((col.to_string(), rk.to_string()));
                }
            }
        }

        state.latest_rev = Some(parsed.rev.clone());
        state.lt_hash = rebuilt_lt;
        state.cid_by_path = rebuilt_cids;

        Ok(SyncOutcome {
            mode: SyncMode::StarRecovery,
            latest_rev: parsed.rev,
            commitment,
            upserts,
            deletes,
        })
    }

    async fn resolve_writer(
        &self,
        writer_did: &str,
        force_refresh: bool,
    ) -> Result<ResolvedWriter> {
        let writer_doc = self
            .did_resolver
            .resolve_did(writer_did, force_refresh)
            .await?;
        let pds_endpoint = writer_doc.pds_endpoint()?.to_string();
        let kem_did_key = writer_doc.atproto_kem_did_key.ok_or_else(|| {
            SpacesError::Kem(format!("writer DID {writer_did} has no #atproto_kem key"))
        })?;
        Ok(ResolvedWriter {
            pds_endpoint,
            kem_did_key,
        })
    }

    /// Resolve `writer_did`'s PDS endpoint and `#atproto_kem` key, run `op`, and if `op` fails
    /// with `SpacesError::MacMismatch`, force-refresh the writer's DID document once and retry
    /// `op` only when `#atproto_kem` or `#atproto_pds` changed.
    async fn with_writer_mac_retry<O, F, Fut>(&self, writer_did: &str, mut op: F) -> Result<O>
    where
        F: FnMut(ResolvedWriter) -> Fut,
        Fut: Future<Output = Result<O>>,
    {
        let writer = self.resolve_writer(writer_did, false).await?;
        match op(writer.clone()).await {
            Ok(out) => Ok(out),
            Err(err @ SpacesError::MacMismatch(_)) => {
                let refreshed = self.resolve_writer(writer_did, true).await?;
                if refreshed == writer {
                    return Err(err);
                }
                op(refreshed).await
            }
            Err(err) => Err(err),
        }
    }

    async fn send_authenticated_get(
        &self,
        space_uri: &str,
        audience_did: &str,
        url: &str,
        accept_signature: Option<&str>,
        now_sec: u64,
    ) -> Result<HttpResponse> {
        for attempt in 0..2 {
            let signed = self
                .credential_cache
                .as_ref()
                .signed_headers_for_request(space_uri, audience_did, now_sec)
                .await?;
            let mut headers = signed.to_header_map()?;
            if let Some(accept_sig) = accept_signature {
                headers.insert(
                    HeaderName::from_static(ACCEPT_SIGNATURE_HEADER),
                    HeaderValue::from_str(accept_sig).map_err(|e| {
                        SpacesError::MacMismatch(format!("bad Accept-Signature: {e}"))
                    })?,
                );
            }
            let resp = self
                .transport
                .send_http(Method::GET, url, &headers, None)
                .await?;
            if resp.status == 200 {
                return Ok(resp);
            }
            let err = parse_xrpc_error(resp.status, &resp.body);
            if is_retryable_credential_error(&err) && attempt == 0 {
                self.credential_cache
                    .as_ref()
                    .evict_if_authorization(space_uri, &signed.authorization);
                continue;
            }
            return Err(err);
        }
        Err(SpacesError::CredentialRevoked)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedWriter {
    pds_endpoint: String,
    kem_did_key: String,
}

fn is_retryable_credential_error(err: &SpacesError) -> bool {
    matches!(
        err,
        SpacesError::CredentialRevoked
            | SpacesError::BadSpaceSignature(_)
            | SpacesError::Transport {
                status: Some(401),
                ..
            }
    )
}

#[derive(serde::Deserialize)]
struct RawGetRecordEnvelope<'a> {
    uri: String,
    cid: String,
    #[serde(borrow, default)]
    value: Option<&'a serde_json::value::RawValue>,
}

/// Single-pass outer JSON parse + strict MAC-before-parse verification + single-pass canonical
/// DAG-CBOR encoding for a `com.atproto.space.getRecord` response.
fn verify_and_decode_get_record_response(
    body: &[u8],
    headers: &HeaderMap,
    expected_uri: &str,
    collection: &str,
    rkey: String,
    shared_secret: &[u8; 32],
    key_share_did_key: &str,
) -> Result<VerifiedSpaceRecord> {
    // Single outer JSON pass: extract `uri`, `cid`, and an unparsed raw slice for `value`.
    let envelope: RawGetRecordEnvelope<'_> = serde_json::from_slice(body)
        .map_err(|e| SpacesError::Sync(format!("decode getRecord envelope: {e}")))?;
    let claimed_cid: Cid = envelope
        .cid
        .parse()
        .map_err(|e| SpacesError::MacMismatch(format!("invalid record CID: {e}")))?;
    let claimed_cid_str = claimed_cid.to_string();
    if claimed_cid_str != envelope.cid {
        return Err(SpacesError::MacMismatch(
            "non-canonical CID string in getRecord response".into(),
        ));
    }
    if envelope.uri != expected_uri {
        return Err(SpacesError::MacMismatch(format!(
            "getRecord URI {:?} != expected {:?}",
            envelope.uri, expected_uri
        )));
    }

    // CRITICAL: Verify record MAC BEFORE deserializing or accepting `value`!
    verify_record_mac(
        shared_secret,
        key_share_did_key,
        headers,
        expected_uri,
        &claimed_cid_str,
    )?;

    let raw_value = envelope
        .value
        .ok_or_else(|| SpacesError::Sync("decode getRecord value: missing field `value`".into()))?;
    let value: petrel_core::Value = petrel_core::from_json(raw_value.get().as_bytes())
        .map_err(|e| SpacesError::Sync(format!("decode getRecord value: {e}")))?;
    let dagcbor = encode_validated_canonical_dagcbor_record(&value)?;
    let computed_cid = compute_dagcbor_cid(&dagcbor);
    if computed_cid != claimed_cid {
        return Err(SpacesError::SetHashMismatch(format!(
            "getRecord value CID {computed_cid} != authenticated CID {claimed_cid}"
        )));
    }

    Ok(VerifiedSpaceRecord {
        uri: expected_uri.to_string(),
        collection: collection.to_string(),
        rkey,
        cid: computed_cid,
        record_dagcbor: dagcbor,
    })
}

/// Drive up to `max_concurrency` `?Send`-compatible futures concurrently while preserving the exact
/// input ordering in the returned `Vec<R>`. Fails fast on the first error, dropping all remaining
/// in-flight futures.
async fn run_bounded_ordered<T, R, F, Fut>(
    items: Vec<T>,
    max_concurrency: usize,
    mut make_future: F,
) -> Result<Vec<R>>
where
    F: FnMut(T) -> Fut,
    Fut: Future<Output = Result<R>>,
{
    let total = items.len();
    if total == 0 {
        return Ok(Vec::new());
    }
    let cap = max_concurrency.max(1);
    let mut iter = items.into_iter().enumerate();
    let mut in_flight: Vec<(usize, Pin<Box<Fut>>)> = Vec::with_capacity(cap.min(total));
    let mut results: Vec<Option<R>> = (0..total).map(|_| None).collect();

    poll_fn(move |cx| loop {
        while in_flight.len() < cap {
            let Some((idx, item)) = iter.next() else {
                break;
            };
            in_flight.push((idx, Box::pin(make_future(item))));
        }

        if in_flight.is_empty() {
            let ordered = results
                .iter_mut()
                .map(|slot| slot.take().expect("all bounded slots populated"))
                .collect();
            return Poll::Ready(Ok(ordered));
        }

        let mut made_progress = false;
        let mut i = 0;
        while i < in_flight.len() {
            match in_flight[i].1.as_mut().poll(cx) {
                Poll::Ready(Ok(val)) => {
                    let (idx, _) = in_flight.swap_remove(i);
                    results[idx] = Some(val);
                    made_progress = true;
                }
                Poll::Ready(Err(err)) => {
                    in_flight.clear();
                    return Poll::Ready(Err(err));
                }
                Poll::Pending => {
                    i += 1;
                }
            }
        }

        if !made_progress {
            return Poll::Pending;
        }
    })
    .await
}

// Pre-migration hosts omitted a null prev on creates and a null cid on deletes.
// Normalize those two fields only at this read boundary. The caller verifies
// the commit MAC first and still checks every resulting CID and the final set hash.
fn decode_ops_page(body: &[u8]) -> Result<ListRepoOpsOutput> {
    use petrel_core::{FromValue, Value};
    let decode_error = |e| SpacesError::Sync(format!("decode listRepoOps body: {e}"));
    let mut page: Value = petrel_core::from_json(body).map_err(decode_error)?;
    if let Value::Object(fields) = &mut page {
        if let Some(Value::Array(ops)) = fields.get_mut("ops") {
            for op in ops {
                if let Value::Object(fields) = op {
                    for key in ["cid", "prev"] {
                        if !fields.contains_key(key) {
                            fields.insert(key.to_owned(), Value::Null);
                        }
                    }
                }
            }
        }
    }
    ListRepoOpsOutput::from_value(page).map_err(decode_error)
}

#[derive(serde::Deserialize)]
struct MinimalOpsPage {
    commit: Option<MinimalCommit>,
}

#[derive(serde::Deserialize)]
struct MinimalCommit {
    ver: i64,
    repo: String,
    space: String,
    rev: String,
    data: petrel_core::Bytes,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem::{decapsulate_p256, encode_p256_did_key, P256SecretKey};
    use crate::mac::sign_record_mac;
    use p256::elliptic_curve::Generate;

    #[test]
    fn verify_and_decode_get_record_response_enforces_mac_before_parse_and_rejects_floats_and_malformed_values(
    ) {
        let writer_kem_sk = P256SecretKey::generate();
        let writer_kem_pk = decode_p256_did_key(&encode_p256_did_key(&writer_kem_sk.public_key()))
            .expect("decode kem pk");
        let encap = encapsulate_p256_public_key(&writer_kem_pk).expect("encap");
        let server_secret = decapsulate_p256(&writer_kem_sk, &encap.key_share_did_key).unwrap();

        let expected_uri = "at:space/did:web:mls.catbird.blue/blue.catbird.partridge.conversation/01980a11/did:plc:alice00000000000000000000/blue.catbird.partridge.batch/3l2aaaaaaaaab";
        let valid_value = petrel_core::from_json::<petrel_core::Value>(
            br#"{"$type":"blue.catbird.partridge.batch","seq":1}"#,
        )
        .unwrap();
        let valid_dagcbor = encode_validated_canonical_dagcbor_record(&valid_value).unwrap();
        let valid_cid = compute_dagcbor_cid(&valid_dagcbor);
        let valid_cid_str = valid_cid.to_string();

        let (mac_headers, _) = sign_record_mac(
            &server_secret,
            &encap.key_share_did_key,
            "atproto-space-record",
            expected_uri,
            &valid_cid_str,
        )
        .unwrap();
        let valid_headers = mac_headers.to_header_map().unwrap();

        // 1. Valid response succeeds in single outer JSON pass + single canonical DAG-CBOR encode.
        let ok_body = serde_json::to_vec(&serde_json::json!({
            "uri": expected_uri,
            "cid": valid_cid_str,
            "value": { "$type": "blue.catbird.partridge.batch", "seq": 1 },
        }))
        .unwrap();
        let verified = verify_and_decode_get_record_response(
            &ok_body,
            &valid_headers,
            expected_uri,
            "blue.catbird.partridge.batch",
            "3l2aaaaaaaaab".to_string(),
            &encap.shared_secret,
            &encap.key_share_did_key,
        )
        .expect("valid getRecord response succeeds");
        assert_eq!(verified.cid, valid_cid);
        assert_eq!(verified.record_dagcbor, valid_dagcbor);

        // 2. Float-containing value with valid MAC fails validation AFTER MAC verification.
        let float_body = format!(
            r#"{{"uri":"{expected_uri}","cid":"{valid_cid_str}","value":{{"$type":"blue.catbird.partridge.batch","score":3.14}}}}"#
        );
        let float_err = verify_and_decode_get_record_response(
            float_body.as_bytes(),
            &valid_headers,
            expected_uri,
            "blue.catbird.partridge.batch",
            "3l2aaaaaaaaab".to_string(),
            &encap.shared_secret,
            &encap.key_share_did_key,
        )
        .expect_err("float-containing value must fail validation");
        assert!(matches!(float_err, SpacesError::StarFormat(_)));

        // 3. Non-object value with valid MAC fails validation AFTER MAC verification.
        let array_body =
            format!(r#"{{"uri":"{expected_uri}","cid":"{valid_cid_str}","value":[1,2,3]}}"#);
        let array_err = verify_and_decode_get_record_response(
            array_body.as_bytes(),
            &valid_headers,
            expected_uri,
            "blue.catbird.partridge.batch",
            "3l2aaaaaaaaab".to_string(),
            &encap.shared_secret,
            &encap.key_share_did_key,
        )
        .expect_err("non-map value must fail validation");
        assert!(matches!(array_err, SpacesError::StarFormat(_)));

        // 4. Tampered MAC with float-containing or missing value MUST fail with MacMismatch FIRST.
        let mut bad_headers = valid_headers.clone();
        bad_headers.insert(
            HeaderName::from_static("signature"),
            HeaderValue::from_static(
                "atproto-space-record=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:",
            ),
        );
        let mac_err = verify_and_decode_get_record_response(
            float_body.as_bytes(),
            &bad_headers,
            expected_uri,
            "blue.catbird.partridge.batch",
            "3l2aaaaaaaaab".to_string(),
            &encap.shared_secret,
            &encap.key_share_did_key,
        )
        .expect_err("tampered MAC must fail before parsing value");
        assert!(matches!(mac_err, SpacesError::MacMismatch(_)));

        let missing_val_body = format!(r#"{{"uri":"{expected_uri}","cid":"{valid_cid_str}"}}"#);
        let mac_err_missing = verify_and_decode_get_record_response(
            missing_val_body.as_bytes(),
            &bad_headers,
            expected_uri,
            "blue.catbird.partridge.batch",
            "3l2aaaaaaaaab".to_string(),
            &encap.shared_secret,
            &encap.key_share_did_key,
        )
        .expect_err("tampered MAC with missing value must still fail with MacMismatch");
        assert!(matches!(mac_err_missing, SpacesError::MacMismatch(_)));

        // 5. Missing value with valid MAC fails after MAC verification.
        let missing_err = verify_and_decode_get_record_response(
            missing_val_body.as_bytes(),
            &valid_headers,
            expected_uri,
            "blue.catbird.partridge.batch",
            "3l2aaaaaaaaab".to_string(),
            &encap.shared_secret,
            &encap.key_share_did_key,
        )
        .expect_err("missing value fails after MAC verification");
        assert!(matches!(missing_err, SpacesError::Sync(_)));
    }
}
