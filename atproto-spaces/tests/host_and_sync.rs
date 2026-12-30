use atproto_spaces::credential_cache::{CredentialCache, DelegationMinter};
use atproto_spaces::did_resolver::{DidDocument, SpaceDidResolver, StaticDidResolver};
use atproto_spaces::host::{InMemorySpaceHostBackend, SpaceHost, SpaceRecordPolicy};
use atproto_spaces::kem::{decapsulate_p256, encode_p256_did_key, P256SecretKey};
use atproto_spaces::lthash::{compute_dagcbor_cid, compute_record_element_hash, LtHash};
use atproto_spaces::mac::{
    parse_accept_signature, sign_commit_mac, sign_record_mac, MacProfile, ACCEPT_SIGNATURE_HEADER,
};
use atproto_spaces::star::{write_star_repo, StarRecordEntry};
use atproto_spaces::sync_engine::{
    HttpResponse, SpaceSyncEngine, SpaceTransport, SyncMode, WriterSyncState, WriterUpdateEntry,
};
use atproto_spaces::tokens::{
    mint_space_token, SpaceKeyResolver, SpaceSigningKey, SpaceTokenClaims, SpaceTokenKind,
    SpaceVerifyingKey,
};
use atproto_spaces::SpacesError;
use http::{HeaderMap, HeaderValue, Method};
use p256::elliptic_curve::Generate;
use petrel_api::generated::com::atproto::space::authorize_space_sync::{
    Input as AuthorizeSpaceSync, Notify,
};
use petrel_api::generated::com::atproto::space::confirm_registration::Output as ConfirmRegistrationOutput;
use petrel_api::generated::com::atproto::space::list_writers::Parameters as ListWriters;
use petrel_api::generated::com::atproto::space::notify_repo_update::Input as NotifyRepoUpdate;
use petrel_api::generated::com::atproto::space::notify_space_update::InputUpdate as NotifySpaceUpdateUpdate;
use petrel_api::generated::com::atproto::space::remove_writer::Input as RemoveWriter;
use petrel_core::Bytes;
use petrel_core::SpaceRef;
use petrel_core::{Did, Tid, Uri};
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::rc::Rc;

struct StaticDelegationMinter {
    user_did: String,
    user_signing_key: SpaceSigningKey,
    fixed_jti: Option<String>,
    now_sec: u64,
}

#[async_trait::async_trait(?Send)]
impl DelegationMinter for StaticDelegationMinter {
    async fn mint_delegation_token(
        &self,
        space_uri: &str,
        authority_did: &str,
    ) -> atproto_spaces::Result<String> {
        let jti = self
            .fixed_jti
            .clone()
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let claims = SpaceTokenClaims {
            iss: self.user_did.clone(),
            sub: space_uri.to_string(),
            aud: Some(format!("{authority_did}#atproto_pds")),
            iat: self.now_sec,
            exp: self.now_sec + 60,
            jti,
            cnf_kid: None,
        };
        mint_space_token(SpaceTokenKind::Delegation, &self.user_signing_key, &claims)
    }
}

#[derive(Clone)]
struct StoredRecord {
    collection: String,
    rkey: String,
    _rev: String,
    dagcbor: Vec<u8>,
}

struct MockRepoHost {
    _repo_did: String,
    kem_secret: P256SecretKey,
    records: BTreeMap<String, StoredRecord>, // key: "{collection}/{rkey}"
    oplog: Vec<MockOp>,
    latest_rev: String,
    tamper_next_list_ops_value: bool,
    tamper_next_record_mac: bool,
    omit_next_list_ops_commit: bool,
    list_ops_page_size: Option<usize>,
    next_list_ops_error: Option<(u16, String, String)>,
}

#[derive(Clone)]
struct MockOp {
    rev: String,
    collection: String,
    rkey: String,
    cid: Option<cid::Cid>,
    prev: Option<cid::Cid>,
    dagcbor: Option<Vec<u8>>,
}

impl MockRepoHost {
    fn new(repo_did: &str, kem_secret: P256SecretKey) -> Self {
        Self {
            _repo_did: repo_did.to_string(),
            kem_secret,
            records: BTreeMap::new(),
            oplog: Vec::new(),
            latest_rev: "3l2aaaaaaaaaa".to_string(),
            tamper_next_list_ops_value: false,
            tamper_next_record_mac: false,
            omit_next_list_ops_commit: false,
            list_ops_page_size: None,
            next_list_ops_error: None,
        }
    }

    fn delete_record(&mut self, collection: &str, rkey: &str, rev: &str) -> [u8; 32] {
        let key = format!("{collection}/{rkey}");
        let prev = self
            .records
            .remove(&key)
            .map(|old| compute_dagcbor_cid(&old.dagcbor));
        self.oplog.push(MockOp {
            rev: rev.to_string(),
            collection: collection.to_string(),
            rkey: rkey.to_string(),
            cid: None,
            prev,
            dagcbor: None,
        });
        self.latest_rev = rev.to_string();
        self.current_commitment()
    }

    fn put_record(
        &mut self,
        collection: &str,
        rkey: &str,
        rev: &str,
        json_val: serde_json::Value,
    ) -> [u8; 32] {
        let dagcbor = serde_ipld_dagcbor::to_vec(&json_val).unwrap();
        let new_cid = compute_dagcbor_cid(&dagcbor);
        let key = format!("{collection}/{rkey}");
        let prev = self
            .records
            .get(&key)
            .map(|old| compute_dagcbor_cid(&old.dagcbor));
        self.records.insert(
            key,
            StoredRecord {
                collection: collection.to_string(),
                rkey: rkey.to_string(),
                _rev: rev.to_string(),
                dagcbor: dagcbor.clone(),
            },
        );
        self.oplog.push(MockOp {
            rev: rev.to_string(),
            collection: collection.to_string(),
            rkey: rkey.to_string(),
            cid: Some(new_cid),
            prev,
            dagcbor: Some(dagcbor),
        });
        self.latest_rev = rev.to_string();
        self.current_commitment()
    }

    fn current_commitment(&self) -> [u8; 32] {
        let mut lt = LtHash::empty();
        for rec in self.records.values() {
            let cid = compute_dagcbor_cid(&rec.dagcbor);
            lt.add(&compute_record_element_hash(
                &rec.collection,
                &rec.rkey,
                &cid,
            ));
        }
        lt.commitment()
    }
}

type InjectedErrorQueue = Rc<RefCell<VecDeque<(u16, Vec<u8>)>>>;

struct MockNetwork {
    space_host: Rc<SpaceHost<InMemorySpaceHostBackend, Rc<StaticDidResolver>>>,
    repos: Rc<RefCell<BTreeMap<String, MockRepoHost>>>,
    now_sec: u64,
    authorize_calls: Rc<RefCell<usize>>,
    next_list_writers_errors: InjectedErrorQueue,
}

#[async_trait::async_trait(?Send)]
impl SpaceTransport for MockNetwork {
    async fn send_http(
        &self,
        method: Method,
        url: &str,
        headers: &HeaderMap,
        body: Option<&[u8]>,
    ) -> atproto_spaces::Result<HttpResponse> {
        let parsed = url::Url::parse(url).unwrap();
        let path = parsed.path();
        let query: BTreeMap<String, String> = parsed.query_pairs().into_owned().collect();

        match (method, path) {
            (Method::POST, "/xrpc/com.atproto.space.authorizeSpaceSync") => {
                *self.authorize_calls.borrow_mut() += 1;
                let req: AuthorizeSpaceSync =
                    serde_json::from_slice(body.unwrap_or_default()).unwrap();
                match self
                    .space_host
                    .handle_authorize_space_sync(req, self.now_sec)
                    .await
                {
                    Ok(out) => Ok(HttpResponse {
                        status: 200,
                        headers: HeaderMap::new(),
                        body: serde_json::to_vec(&out).unwrap(),
                    }),
                    Err(err) => Ok(error_to_http(err)),
                }
            }
            (Method::GET, "/xrpc/com.atproto.space.listWriters") => {
                if let Some((status, body)) = self.next_list_writers_errors.borrow_mut().pop_front()
                {
                    return Ok(HttpResponse {
                        status,
                        headers: HeaderMap::new(),
                        body,
                    });
                }
                let req = ListWriters {
                    space: SpaceRef::parse(query.get("space").unwrap().as_str()).unwrap(),
                    cursor: query.get("cursor").map(|s| s.as_str().into()),
                    limit: query
                        .get("limit")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(100),
                };
                match self
                    .space_host
                    .handle_list_writers(headers, req, self.now_sec)
                    .await
                {
                    Ok(out) => Ok(HttpResponse {
                        status: 200,
                        headers: HeaderMap::new(),
                        body: serde_json::to_vec(&out).unwrap(),
                    }),
                    Err(err) => Ok(error_to_http(err)),
                }
            }
            (Method::GET, "/xrpc/com.atproto.space.listRecords") => {
                let space = query.get("space").unwrap().clone();
                self.space_host
                    .verify_presentation(headers, &space, query.get("repo").unwrap(), self.now_sec)
                    .await?;
                let repo_did = query.get("repo").unwrap();
                let collection_filter = query.get("collection").cloned();
                let reverse = query.get("reverse").map(|v| v == "true").unwrap_or(false);
                let exclude_values = query
                    .get("excludeValues")
                    .map(|v| v == "true")
                    .unwrap_or(false);
                let limit: usize = query
                    .get("limit")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(50);

                let repos = self.repos.borrow();
                let host = repos.get(repo_did).expect("mock repo exists");
                let mut recs: Vec<&StoredRecord> = host
                    .records
                    .values()
                    .filter(|r| {
                        collection_filter
                            .as_ref()
                            .map(|c| c == &r.collection)
                            .unwrap_or(true)
                    })
                    .collect();
                recs.sort_by(|a, b| a.rkey.cmp(&b.rkey));
                if reverse {
                    recs.reverse();
                }
                recs.truncate(limit);

                let items: Vec<serde_json::Value> = recs
                    .into_iter()
                    .map(|r| {
                        let cid = compute_dagcbor_cid(&r.dagcbor);
                        let mut obj = serde_json::json!({
                            "collection": r.collection,
                            "rkey": r.rkey,
                            "cid": cid.to_string(),
                        });
                        if !exclude_values {
                            let val: serde_json::Value =
                                serde_ipld_dagcbor::from_slice(&r.dagcbor).unwrap();
                            obj["value"] = val;
                        }
                        obj
                    })
                    .collect();
                Ok(HttpResponse {
                    status: 200,
                    headers: HeaderMap::new(),
                    body: serde_json::to_vec(&serde_json::json!({ "records": items })).unwrap(),
                })
            }
            (Method::GET, "/xrpc/com.atproto.space.getRecord") => {
                let space = query.get("space").unwrap().clone();
                let repo_did = query.get("repo").unwrap().clone();
                let collection = query.get("collection").unwrap().clone();
                let rkey = query.get("rkey").unwrap().clone();
                self.space_host
                    .verify_presentation(headers, &space, &repo_did, self.now_sec)
                    .await?;

                let accept_sig = headers
                    .get(ACCEPT_SIGNATURE_HEADER)
                    .unwrap()
                    .to_str()
                    .unwrap();
                let (label, key_share) = parse_accept_signature(accept_sig, MacProfile::Record)?;

                let mut repos = self.repos.borrow_mut();
                let host = repos.get_mut(&repo_did).unwrap();
                let rec = host
                    .records
                    .get(&format!("{collection}/{rkey}"))
                    .expect("record exists")
                    .clone();
                let cid = compute_dagcbor_cid(&rec.dagcbor);
                let uri = format!("{space}/{repo_did}/{collection}/{rkey}");
                let mut secret = decapsulate_p256(&host.kem_secret, &key_share)?;
                if host.tamper_next_record_mac {
                    host.tamper_next_record_mac = false;
                    secret[0] ^= 0xff;
                }
                let (mac_headers, _) =
                    sign_record_mac(&secret, &key_share, &label, &uri, &cid.to_string())?;
                let val: serde_json::Value = serde_ipld_dagcbor::from_slice(&rec.dagcbor).unwrap();
                let resp_headers = mac_headers.to_header_map()?;
                Ok(HttpResponse {
                    status: 200,
                    headers: resp_headers,
                    body: serde_json::to_vec(&serde_json::json!({
                        "uri": uri,
                        "cid": cid.to_string(),
                        "value": val,
                    }))
                    .unwrap(),
                })
            }
            (Method::GET, "/xrpc/com.atproto.space.listRepoOps") => {
                let space = query.get("space").unwrap().clone();
                let repo_did = query.get("repo").unwrap().clone();
                let since = query.get("since").cloned();
                let cursor_offset: usize = query
                    .get("cursor")
                    .and_then(|c| c.parse().ok())
                    .unwrap_or(0);
                self.space_host
                    .verify_presentation(headers, &space, &repo_did, self.now_sec)
                    .await?;

                let accept_sig = headers
                    .get(ACCEPT_SIGNATURE_HEADER)
                    .unwrap()
                    .to_str()
                    .unwrap();
                let (label, key_share) = parse_accept_signature(accept_sig, MacProfile::Commit)?;

                let mut repos = self.repos.borrow_mut();
                let host = repos.get_mut(&repo_did).unwrap();
                if let Some((status, error, message)) = host.next_list_ops_error.take() {
                    return Ok(HttpResponse {
                        status,
                        headers: HeaderMap::new(),
                        body: serde_json::to_vec(&serde_json::json!({
                            "error": error,
                            "message": message,
                        }))
                        .unwrap(),
                    });
                }
                let tamper = host.tamper_next_list_ops_value;
                host.tamper_next_list_ops_value = false;
                let omit_commit = host.omit_next_list_ops_commit;
                host.omit_next_list_ops_commit = false;

                let matching_ops: Vec<&MockOp> = host
                    .oplog
                    .iter()
                    .filter(|op| since.as_ref().map(|s| op.rev > *s).unwrap_or(true))
                    .collect();
                let (page_ops, next_cursor) = if let Some(page_size) = host.list_ops_page_size {
                    let end = (cursor_offset + page_size).min(matching_ops.len());
                    let next = if end < matching_ops.len() {
                        Some(end.to_string())
                    } else {
                        None
                    };
                    (
                        &matching_ops[cursor_offset.min(matching_ops.len())..end],
                        next,
                    )
                } else {
                    (matching_ops.as_slice(), None)
                };

                let ops_json: Vec<serde_json::Value> = page_ops
                    .iter()
                    .map(|op| {
                        let mut entry = serde_json::json!({
                            "rev": op.rev,
                            "collection": op.collection,
                            "rkey": op.rkey,
                        });
                        if let Some(cid) = &op.cid {
                            entry["cid"] = serde_json::Value::String(cid.to_string());
                        }
                        if let Some(prev) = &op.prev {
                            entry["prev"] = serde_json::Value::String(prev.to_string());
                        }
                        if let Some(dagcbor) = &op.dagcbor {
                            let mut val: serde_json::Value =
                                serde_ipld_dagcbor::from_slice(dagcbor).unwrap();
                            if tamper {
                                val["seq"] = serde_json::json!(999_999);
                            }
                            entry["value"] = val;
                        }
                        entry
                    })
                    .collect();

                let data = host.current_commitment();
                let secret = decapsulate_p256(&host.kem_secret, &key_share)?;
                let (mac_headers, _) = sign_commit_mac(
                    &secret,
                    &key_share,
                    &label,
                    &space,
                    &repo_did,
                    &host.latest_rev,
                    &data,
                )?;
                let mut resp_headers = mac_headers.to_header_map()?;
                let data_b64 =
                    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, data);
                let mut payload = if omit_commit {
                    resp_headers
                        .insert("content-type", HeaderValue::from_static("application/json"));
                    serde_json::json!({ "ops": ops_json })
                } else {
                    serde_json::json!({
                        "ops": ops_json,
                        "commit": {
                            "$type": "com.atproto.space.defs#commit",
                            "ver": 1,
                            "repo": repo_did,
                            "space": space,
                            "rev": host.latest_rev,
                            "data": { "$bytes": data_b64 },
                        }
                    })
                };
                if let Some(cursor) = next_cursor {
                    payload["cursor"] = serde_json::Value::String(cursor);
                }
                Ok(HttpResponse {
                    status: 200,
                    headers: resp_headers,
                    body: serde_json::to_vec(&payload).unwrap(),
                })
            }
            (Method::GET, "/xrpc/com.atproto.space.getRepo") => {
                let space = query.get("space").unwrap().clone();
                let repo_did = query.get("repo").unwrap().clone();
                self.space_host
                    .verify_presentation(headers, &space, &repo_did, self.now_sec)
                    .await?;

                let accept_sig = headers
                    .get(ACCEPT_SIGNATURE_HEADER)
                    .unwrap()
                    .to_str()
                    .unwrap();
                let (label, key_share) = parse_accept_signature(accept_sig, MacProfile::Commit)?;

                let repos = self.repos.borrow();
                let host = repos.get(&repo_did).unwrap();
                let data = host.current_commitment();
                let mut entries: Vec<StarRecordEntry> = host
                    .records
                    .iter()
                    .map(|(path, rec)| StarRecordEntry {
                        path: path.clone(),
                        record_dagcbor: rec.dagcbor.clone(),
                    })
                    .collect();
                entries.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
                let star_bytes =
                    write_star_repo(&space, &repo_did, &host.latest_rev, &data, &entries)?;

                let secret = decapsulate_p256(&host.kem_secret, &key_share)?;
                let (mac_headers, _) = sign_commit_mac(
                    &secret,
                    &key_share,
                    &label,
                    &space,
                    &repo_did,
                    &host.latest_rev,
                    &data,
                )?;
                Ok(HttpResponse {
                    status: 200,
                    headers: mac_headers.to_header_map()?,
                    body: star_bytes,
                })
            }
            (m, p) => panic!("unexpected mock HTTP route: {m} {p}"),
        }
    }
}

fn error_to_http(err: SpacesError) -> HttpResponse {
    let status = match &err {
        SpacesError::SpaceNotFound(_) => 404,
        SpacesError::SpaceDeleted(_) => 410,
        SpacesError::Forbidden(_) => 403,
        SpacesError::CredentialRevoked => 401,
        _ => 400,
    };
    HttpResponse {
        status,
        headers: HeaderMap::new(),
        body: serde_json::to_vec(&serde_json::json!({
            "error": err.atproto_error_name(),
            "message": err.to_string(),
        }))
        .unwrap(),
    }
}

#[test]
fn delegation_replay_and_confirm_registration_enforced_in_authorize_space_sync() {
    pollster_block_on(async {
        let now_sec = 1_762_000_000u64;
        let authority_did = "did:web:mls.catbird.blue";
        let alice_did = "did:plc:alice00000000000000000000";
        let space_uri =
            "at:space/did:web:mls.catbird.blue/blue.catbird.labyrinth.conversation/01980a11";

        let confirm_req = SpaceHost::<InMemorySpaceHostBackend>::build_confirm_registration(
            space_uri,
            "secret-token",
            "challenge-xyz",
        )
        .unwrap();
        SpaceHost::<InMemorySpaceHostBackend>::verify_confirm_registration_response(
            "challenge-xyz",
            &ConfirmRegistrationOutput {
                challenge: confirm_req.challenge,
            },
        )
        .expect("matching challenge verifies");
        assert!(matches!(
            SpaceHost::<InMemorySpaceHostBackend>::verify_confirm_registration_response(
                "challenge-xyz",
                &ConfirmRegistrationOutput {
                    challenge: "wrong".into(),
                },
            ),
            Err(SpacesError::RegistrationNotConfirmed(_))
        ));

        let authority_sk = SpaceSigningKey::random_p256();
        let alice_sk = SpaceSigningKey::random_p256();
        let alice_kem = P256SecretKey::generate();

        let did_resolver = StaticDidResolver::new();
        did_resolver.insert(DidDocument::with_keys(
            authority_did,
            authority_sk.verifying_key(),
            None,
            "https://mls.catbird.blue",
        ));
        did_resolver.insert(DidDocument::with_keys(
            alice_did,
            alice_sk.verifying_key(),
            Some(encode_p256_did_key(&alice_kem.public_key())),
            "https://pds-alice.example",
        ));
        let did_resolver = Rc::new(did_resolver);

        let backend = InMemorySpaceHostBackend::new();
        backend.create_space(
            space_uri,
            authority_did,
            SpaceRecordPolicy::Members(vec![alice_did.to_string()]),
        );
        let space_host = Rc::new(SpaceHost::new(
            authority_did.to_string(),
            authority_sk,
            did_resolver,
            backend,
        ));

        let minter = StaticDelegationMinter {
            user_did: alice_did.to_string(),
            user_signing_key: alice_sk,
            fixed_jti: Some("replayed-delegation-jti-001".to_string()),
            now_sec,
        };
        let delegation_jwt = minter
            .mint_delegation_token(space_uri, authority_did)
            .await
            .unwrap();
        let eph = P256SecretKey::generate();
        let req = AuthorizeSpaceSync {
            space: SpaceRef::parse(space_uri).unwrap(),
            credential_key: encode_p256_did_key(&eph.public_key()),
            delegation_token: Some(delegation_jwt.as_str().into()),
            client_attestation: None,
            notify: Some(Notify {
                endpoint: Uri::parse("https://syncer.catbird.blue").unwrap(),
                token: "syncer-token-01".into(),
                extra_data: None,
            }),
        };

        let minted = space_host
            .handle_authorize_space_sync(req.clone(), now_sec)
            .await
            .expect("first delegation exchange must succeed");
        assert!(!minted.credential.is_empty());
        assert!(minted.space_rev.is_none());

        let replay_err = space_host
            .handle_authorize_space_sync(req, now_sec + 1)
            .await
            .expect_err("replayed delegation jti must fail");
        assert!(matches!(replay_err, SpacesError::InvalidDelegationToken(_)));
    });
}

#[test]
fn nov12_cold_open_incremental_sync_notify_fanout_writer_removal_and_star_recovery() {
    pollster_block_on(async {
        let now_sec = 1_762_000_000u64;
        let authority_did = "did:web:mls.catbird.blue";
        let alice_did = "did:plc:alice00000000000000000000";
        let bob_did = "did:plc:bob0000000000000000000000";
        let space_uri =
            "at:space/did:web:mls.catbird.blue/blue.catbird.labyrinth.conversation/01980a11";

        let authority_sk = SpaceSigningKey::random_p256();
        let alice_sk = SpaceSigningKey::random_p256();
        let bob_sk = SpaceSigningKey::random_p256();
        let alice_kem = P256SecretKey::generate();
        let bob_kem = P256SecretKey::generate();

        let did_resolver = StaticDidResolver::new();
        did_resolver.insert(DidDocument::with_keys(
            authority_did,
            authority_sk.verifying_key(),
            None,
            "https://mls.catbird.blue",
        ));
        did_resolver.insert(DidDocument::with_keys(
            alice_did,
            alice_sk.verifying_key(),
            Some(encode_p256_did_key(&alice_kem.public_key())),
            "https://pds-alice.example",
        ));
        did_resolver.insert(DidDocument::with_keys(
            bob_did,
            bob_sk.verifying_key(),
            Some(encode_p256_did_key(&bob_kem.public_key())),
            "https://pds-bob.example",
        ));
        let did_resolver = Rc::new(did_resolver);

        let backend = InMemorySpaceHostBackend::new();
        backend.create_space(
            space_uri,
            authority_did,
            SpaceRecordPolicy::Members(vec![alice_did.to_string(), bob_did.to_string()]),
        );
        let space_host = Rc::new(SpaceHost::new(
            authority_did.to_string(),
            authority_sk,
            did_resolver.clone(),
            backend,
        ));

        let mut alice_repo = MockRepoHost::new(alice_did, alice_kem);
        let commit_1 = alice_repo.put_record(
            "blue.catbird.labyrinth.batch",
            "3l2aaaaaaaaab",
            "3l2aaaaaaaaab",
            serde_json::json!({ "$type": "blue.catbird.labyrinth.batch", "seq": 1 }),
        );
        let mut bob_repo = MockRepoHost::new(bob_did, bob_kem);
        let bob_commit_1 = bob_repo.put_record(
            "blue.catbird.labyrinth.batch",
            "3l2aaaaaaaaac",
            "3l2aaaaaaaaac",
            serde_json::json!({ "$type": "blue.catbird.labyrinth.batch", "seq": 1 }),
        );

        let mut repo_map = BTreeMap::new();
        repo_map.insert(alice_did.to_string(), alice_repo);
        repo_map.insert(bob_did.to_string(), bob_repo);
        let repos = Rc::new(RefCell::new(repo_map));

        let network = Rc::new(MockNetwork {
            space_host: space_host.clone(),
            repos: repos.clone(),
            now_sec,
            authorize_calls: Rc::new(RefCell::new(0)),
            next_list_writers_errors: Rc::new(RefCell::new(VecDeque::new())),
        });

        let bob_minter = Rc::new(StaticDelegationMinter {
            user_did: bob_did.to_string(),
            user_signing_key: bob_sk,
            fixed_jti: None,
            now_sec,
        });
        let bob_cred_cache = Rc::new(
            CredentialCache::new(network.clone(), did_resolver.clone(), bob_minter)
                .with_notify("https://syncer.catbird.blue", "bob-notify-token"),
        );
        let sync_engine = SpaceSyncEngine::new(
            network.clone(),
            did_resolver.clone(),
            bob_cred_cache.clone(),
        );

        // Trigger authorizeSpaceSync with inline notify registration before writes
        let (initial_writers, _) = sync_engine
            .list_writers(space_uri, None, Some(100), now_sec)
            .await
            .unwrap();
        assert!(initial_writers.is_empty());

        // Both Alice and Bob notifyRepoUpdate to SpaceHost -> Bob's notify endpoint gets #repoWrite
        let fanout_1 = space_host
            .handle_notify_repo_update(
                alice_did,
                NotifyRepoUpdate {
                    space: SpaceRef::parse(space_uri).unwrap(),
                    repo: Did::parse(String::from(alice_did)).unwrap(),
                    repo_rev: Tid::parse("3l2aaaaaaaaab").unwrap(),
                    data: Bytes(commit_1.to_vec()),
                },
                now_sec,
            )
            .await
            .expect("alice notifyRepoUpdate 1");
        assert_eq!(fanout_1.len(), 1);
        assert_eq!(fanout_1[0].0, "https://syncer.catbird.blue");
        assert_eq!(fanout_1[0].1.token.as_str(), "bob-notify-token");
        assert!(matches!(
            fanout_1[0].1.update,
            NotifySpaceUpdateUpdate::RepoWrite(_)
        ));

        space_host
            .handle_notify_repo_update(
                bob_did,
                NotifyRepoUpdate {
                    space: SpaceRef::parse(space_uri).unwrap(),
                    repo: Did::parse(String::from(bob_did)).unwrap(),
                    repo_rev: Tid::parse("3l2aaaaaaaaac").unwrap(),
                    data: Bytes(bob_commit_1.to_vec()),
                },
                now_sec,
            )
            .await
            .expect("bob notifyRepoUpdate 1");

        // 1. listWriters shows both Alice and Bob in ascending spaceRev order
        let listed = sync_engine
            .list_active_writers(space_uri, None, Some(100), now_sec)
            .await
            .unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].did, alice_did);
        assert_eq!(listed[1].did, bob_did);

        // 2. Cold-open newest record from Alice with structured record MAC check
        let cold_records = sync_engine
            .fetch_newest_records_verified(
                space_uri,
                alice_did,
                "blue.catbird.labyrinth.batch",
                10,
                now_sec,
            )
            .await
            .expect("cold open verified");
        assert_eq!(cold_records.len(), 1);
        assert_eq!(cold_records[0].rkey, "3l2aaaaaaaaab");

        // Tampering record MAC on getRecord MUST fail with MacMismatch BEFORE returning data
        repos
            .borrow_mut()
            .get_mut(alice_did)
            .unwrap()
            .tamper_next_record_mac = true;
        let bad_mac = sync_engine
            .fetch_newest_records_verified(
                space_uri,
                alice_did,
                "blue.catbird.labyrinth.batch",
                10,
                now_sec,
            )
            .await
            .expect_err("tampered record MAC must be rejected");
        assert!(matches!(bad_mac, SpacesError::MacMismatch(_)));

        // Omitting commit on listRepoOps MUST fail closed with MacMismatch!
        repos
            .borrow_mut()
            .get_mut(alice_did)
            .unwrap()
            .omit_next_list_ops_commit = true;
        let mut alice_state = WriterSyncState::empty();
        assert!(matches!(
            sync_engine
                .sync_writer_repo(space_uri, alice_did, &mut alice_state, false, now_sec)
                .await,
            Err(SpacesError::MacMismatch(_))
        ));

        // 3. Initial sync_writer_repo via listRepoOps
        let sync_1 = sync_engine
            .sync_writer_repo(space_uri, alice_did, &mut alice_state, false, now_sec)
            .await
            .expect("initial incremental sync");
        assert_eq!(sync_1.mode, SyncMode::Incremental);
        assert_eq!(sync_1.latest_rev, "3l2aaaaaaaaab");
        assert_eq!(sync_1.upserts.len(), 1);
        assert_eq!(alice_state.lt_hash.commitment(), commit_1);

        // Alice writes a second batch record
        let commit_2 = repos.borrow_mut().get_mut(alice_did).unwrap().put_record(
            "blue.catbird.labyrinth.batch",
            "3l2aaaaaaaaaf",
            "3l2aaaaaaaaaf",
            serde_json::json!({ "$type": "blue.catbird.labyrinth.batch", "seq": 2 }),
        );

        // Tamper next listRepoOps value: fails with SetHashMismatch when allow_star_recovery = false
        repos
            .borrow_mut()
            .get_mut(alice_did)
            .unwrap()
            .tamper_next_list_ops_value = true;
        let tamper_err = sync_engine
            .sync_writer_repo(space_uri, alice_did, &mut alice_state, false, now_sec)
            .await
            .expect_err("tampered record value must fail");
        assert!(matches!(tamper_err, SpacesError::SetHashMismatch(_)));
        assert_eq!(alice_state.latest_rev.as_deref(), Some("3l2aaaaaaaaab"));

        // With allow_star_recovery = true, tampered listRepoOps automatically recovers via getRepo STAR v0.2!
        repos
            .borrow_mut()
            .get_mut(alice_did)
            .unwrap()
            .tamper_next_list_ops_value = true;
        let recovered = sync_engine
            .sync_writer_repo(space_uri, alice_did, &mut alice_state, true, now_sec)
            .await
            .expect("STAR v0.2 fallback recovery must succeed");
        assert_eq!(recovered.mode, SyncMode::StarRecovery);
        assert_eq!(recovered.latest_rev, "3l2aaaaaaaaaf");
        assert_eq!(recovered.upserts.len(), 2);
        assert_eq!(alice_state.lt_hash.commitment(), commit_2);

        // 4. Removing Bob's writer repo emits #repoRemoved in both notifySpaceUpdate and listWriters,
        // and revoke_user_credentials_and_build_notice emits NotifyCredentialsRevoked!
        let (revocation, writer_targets) = space_host
            .revoke_user_credentials_and_build_notice(space_uri, bob_did, now_sec)
            .expect("build revocation notice");
        assert_eq!(revocation.credentials.len(), 1);
        assert_eq!(
            writer_targets,
            vec![alice_did.to_string(), bob_did.to_string()]
        );

        let remove_fanout = space_host
            .handle_remove_writer(
                authority_did,
                RemoveWriter {
                    space: SpaceRef::parse(space_uri).unwrap(),
                    repo: Did::parse(String::from(bob_did)).unwrap(),
                },
                now_sec,
            )
            .await
            .expect("removeWriter");
        assert!(matches!(
            remove_fanout[0].1.update,
            NotifySpaceUpdateUpdate::RepoRemoved(_)
        ));

        // Bob's cached credential was revoked -> CredentialCache evicts on 401 and mints fresh credential
        // (since Bob is still in InMemorySpaceHostBackend.members until remove_member is called), allowing
        // us to inspect listWriters's #repoRemoved tombstone!
        let (all_events, _) = sync_engine
            .list_writers(space_uri, None, Some(100), now_sec)
            .await
            .unwrap();
        assert_eq!(all_events.len(), 2);
        assert!(matches!(all_events[0], WriterUpdateEntry::Write(_)));
        assert!(matches!(
            &all_events[1],
            WriterUpdateEntry::Removed { did, .. } if did == bob_did
        ));
    });
}

struct SyncHarness {
    space_uri: &'static str,
    alice_did: &'static str,
    now_sec: u64,
    repos: Rc<RefCell<BTreeMap<String, MockRepoHost>>>,
    network: Rc<MockNetwork>,
    sync_engine:
        SpaceSyncEngine<Rc<MockNetwork>, Rc<StaticDidResolver>, Rc<StaticDelegationMinter>>,
}

fn build_sync_harness() -> SyncHarness {
    let now_sec = 1_762_000_000u64;
    let authority_did = "did:web:mls.catbird.blue";
    let alice_did = "did:plc:alice00000000000000000000";
    let bob_did = "did:plc:bob0000000000000000000000";
    let space_uri =
        "at:space/did:web:mls.catbird.blue/blue.catbird.partridge.conversation/01980a11";

    let authority_sk = SpaceSigningKey::random_p256();
    let alice_sk = SpaceSigningKey::random_p256();
    let bob_sk = SpaceSigningKey::random_p256();
    let alice_kem = P256SecretKey::generate();

    let did_resolver = StaticDidResolver::new();
    did_resolver.insert(DidDocument::with_keys(
        authority_did,
        authority_sk.verifying_key(),
        None,
        "https://mls.catbird.blue",
    ));
    did_resolver.insert(DidDocument::with_keys(
        alice_did,
        alice_sk.verifying_key(),
        Some(encode_p256_did_key(&alice_kem.public_key())),
        "https://pds-alice.example",
    ));
    did_resolver.insert(DidDocument::with_keys(
        bob_did,
        bob_sk.verifying_key(),
        None,
        "https://pds-bob.example",
    ));
    let did_resolver = Rc::new(did_resolver);

    let backend = InMemorySpaceHostBackend::new();
    backend.create_space(
        space_uri,
        authority_did,
        SpaceRecordPolicy::Members(vec![alice_did.to_string(), bob_did.to_string()]),
    );
    let space_host = Rc::new(SpaceHost::new(
        authority_did.to_string(),
        authority_sk,
        did_resolver.clone(),
        backend,
    ));

    let mut repo_map = BTreeMap::new();
    repo_map.insert(
        alice_did.to_string(),
        MockRepoHost::new(alice_did, alice_kem),
    );
    let repos = Rc::new(RefCell::new(repo_map));

    let network = Rc::new(MockNetwork {
        space_host,
        repos: repos.clone(),
        now_sec,
        authorize_calls: Rc::new(RefCell::new(0)),
        next_list_writers_errors: Rc::new(RefCell::new(VecDeque::new())),
    });

    let bob_minter = Rc::new(StaticDelegationMinter {
        user_did: bob_did.to_string(),
        user_signing_key: bob_sk,
        fixed_jti: None,
        now_sec,
    });
    let cred_cache = Rc::new(CredentialCache::new(
        network.clone(),
        did_resolver.clone(),
        bob_minter,
    ));
    let sync_engine = SpaceSyncEngine::new(network.clone(), did_resolver, cred_cache);

    SyncHarness {
        space_uri,
        alice_did,
        now_sec,
        repos,
        network,
        sync_engine,
    }
}

#[test]
fn incremental_sync_omitted_value_fails_closed_and_recovers_via_star() {
    pollster_block_on(async {
        let h = build_sync_harness();
        let commit_1 = h
            .repos
            .borrow_mut()
            .get_mut(h.alice_did)
            .unwrap()
            .put_record(
                "blue.catbird.partridge.batch",
                "3l2aaaaaaaaab",
                "3l2aaaaaaaaab",
                serde_json::json!({ "$type": "blue.catbird.partridge.batch", "seq": 1 }),
            );

        let mut state = WriterSyncState::empty();
        let sync_1 = h
            .sync_engine
            .sync_writer_repo(h.space_uri, h.alice_did, &mut state, false, h.now_sec)
            .await
            .expect("initial sync succeeds");
        assert_eq!(sync_1.mode, SyncMode::Incremental);
        assert_eq!(state.latest_rev.as_deref(), Some("3l2aaaaaaaaab"));
        assert_eq!(state.lt_hash.commitment(), commit_1);

        let commit_2 = h
            .repos
            .borrow_mut()
            .get_mut(h.alice_did)
            .unwrap()
            .put_record(
                "blue.catbird.partridge.batch",
                "3l2aaaaaaaaaf",
                "3l2aaaaaaaaaf",
                serde_json::json!({ "$type": "blue.catbird.partridge.batch", "seq": 2 }),
            );
        // Simulate server omitting `op.value` while still sending `op.cid`
        h.repos
            .borrow_mut()
            .get_mut(h.alice_did)
            .unwrap()
            .oplog
            .last_mut()
            .unwrap()
            .dagcbor = None;

        let state_before = state.clone();
        let err = h
            .sync_engine
            .sync_writer_repo(h.space_uri, h.alice_did, &mut state, false, h.now_sec)
            .await
            .expect_err("unresolved live record with omitted value must fail closed");
        match err {
            SpacesError::Sync(msg) => {
                assert!(
                    msg.contains("blue.catbird.partridge.batch/3l2aaaaaaaaaf"),
                    "error should name missing path, got: {msg}"
                );
            }
            other => panic!("expected SpacesError::Sync, got {other:?}"),
        }
        assert_eq!(state, state_before, "WriterSyncState must stay unmodified");

        // With allow_star_recovery = true, missing payload triggers STAR recovery
        let recovered = h
            .sync_engine
            .sync_writer_repo(h.space_uri, h.alice_did, &mut state, true, h.now_sec)
            .await
            .expect("STAR recovery must succeed for omitted op.value");
        assert_eq!(recovered.mode, SyncMode::StarRecovery);
        assert_eq!(recovered.latest_rev, "3l2aaaaaaaaaf");
        assert_eq!(recovered.upserts.len(), 2);
        assert_eq!(state.latest_rev.as_deref(), Some("3l2aaaaaaaaaf"));
        assert_eq!(state.lt_hash.commitment(), commit_2);
    });
}

#[test]
fn incremental_sync_allows_omitted_value_when_superseded_or_deleted() {
    pollster_block_on(async {
        let h = build_sync_harness();
        {
            let mut repos = h.repos.borrow_mut();
            let alice = repos.get_mut(h.alice_did).unwrap();
            // Paginate 2 ops per page to exercise cross-page unresolved path tracking
            alice.list_ops_page_size = Some(2);

            // Page 1: two creates whose values are omitted
            alice.put_record(
                "blue.catbird.partridge.batch",
                "3l2aaaaaaaaab",
                "3l2aaaaaaaaab",
                serde_json::json!({ "$type": "blue.catbird.partridge.batch", "seq": 1 }),
            );
            alice.oplog.last_mut().unwrap().dagcbor = None;

            alice.put_record(
                "blue.catbird.partridge.batch",
                "3l2aaaaaaaaac",
                "3l2aaaaaaaaac",
                serde_json::json!({ "$type": "blue.catbird.partridge.batch", "seq": 10 }),
            );
            alice.oplog.last_mut().unwrap().dagcbor = None;

            // Page 2: first path is superseded with a verified value; second path is deleted
            alice.put_record(
                "blue.catbird.partridge.batch",
                "3l2aaaaaaaaab",
                "3l2aaaaaaaaad",
                serde_json::json!({ "$type": "blue.catbird.partridge.batch", "seq": 2 }),
            );
            alice.delete_record(
                "blue.catbird.partridge.batch",
                "3l2aaaaaaaaac",
                "3l2aaaaaaaaae",
            );
        }

        let expected_commit = h
            .repos
            .borrow()
            .get(h.alice_did)
            .unwrap()
            .current_commitment();

        let mut state = WriterSyncState::empty();
        let outcome = h
            .sync_engine
            .sync_writer_repo(h.space_uri, h.alice_did, &mut state, false, h.now_sec)
            .await
            .expect("superseded and deleted omitted-value ops must succeed incrementally");
        assert_eq!(outcome.mode, SyncMode::Incremental);
        assert_eq!(outcome.latest_rev, "3l2aaaaaaaaae");
        assert_eq!(outcome.upserts.len(), 1);
        assert_eq!(outcome.upserts[0].rkey, "3l2aaaaaaaaab");
        assert_eq!(
            outcome.deletes,
            vec![(
                "blue.catbird.partridge.batch".to_string(),
                "3l2aaaaaaaaac".to_string()
            )]
        );
        assert_eq!(state.latest_rev.as_deref(), Some("3l2aaaaaaaaae"));
        assert_eq!(state.lt_hash.commitment(), expected_commit);
    });
}

#[test]
fn incremental_sync_invalid_cursor_and_future_rev_trigger_star_recovery() {
    pollster_block_on(async {
        let h = build_sync_harness();
        let commit_1 = h
            .repos
            .borrow_mut()
            .get_mut(h.alice_did)
            .unwrap()
            .put_record(
                "blue.catbird.partridge.batch",
                "3l2aaaaaaaaab",
                "3l2aaaaaaaaab",
                serde_json::json!({ "$type": "blue.catbird.partridge.batch", "seq": 1 }),
            );

        let mut state = WriterSyncState::empty();
        h.sync_engine
            .sync_writer_repo(h.space_uri, h.alice_did, &mut state, false, h.now_sec)
            .await
            .expect("initial sync");

        let commit_2 = h
            .repos
            .borrow_mut()
            .get_mut(h.alice_did)
            .unwrap()
            .put_record(
                "blue.catbird.partridge.batch",
                "3l2aaaaaaaaaf",
                "3l2aaaaaaaaaf",
                serde_json::json!({ "$type": "blue.catbird.partridge.batch", "seq": 2 }),
            );

        // 1. InvalidCursor: fails with InvalidCursor when allow_star_recovery = false
        h.repos
            .borrow_mut()
            .get_mut(h.alice_did)
            .unwrap()
            .next_list_ops_error = Some((
            400,
            "InvalidCursor".to_string(),
            "oplog window pruned".to_string(),
        ));
        let err = h
            .sync_engine
            .sync_writer_repo(h.space_uri, h.alice_did, &mut state, false, h.now_sec)
            .await
            .expect_err("InvalidCursor without STAR recovery must return original error");
        assert!(matches!(err, SpacesError::InvalidCursor(_)));
        assert_eq!(state.latest_rev.as_deref(), Some("3l2aaaaaaaaab"));
        assert_eq!(state.lt_hash.commitment(), commit_1);

        // InvalidCursor with allow_star_recovery = true recovers via STAR
        h.repos
            .borrow_mut()
            .get_mut(h.alice_did)
            .unwrap()
            .next_list_ops_error = Some((
            400,
            "InvalidCursor".to_string(),
            "oplog window pruned".to_string(),
        ));
        let recovered = h
            .sync_engine
            .sync_writer_repo(h.space_uri, h.alice_did, &mut state, true, h.now_sec)
            .await
            .expect("InvalidCursor with STAR recovery must succeed");
        assert_eq!(recovered.mode, SyncMode::StarRecovery);
        assert_eq!(recovered.latest_rev, "3l2aaaaaaaaaf");
        assert_eq!(recovered.upserts.len(), 2);
        assert_eq!(state.lt_hash.commitment(), commit_2);

        // 2. FutureRev: fails with FutureRev when allow_star_recovery = false
        let commit_3 = h
            .repos
            .borrow_mut()
            .get_mut(h.alice_did)
            .unwrap()
            .put_record(
                "blue.catbird.partridge.batch",
                "3l2aaaaaaaaag",
                "3l2aaaaaaaaag",
                serde_json::json!({ "$type": "blue.catbird.partridge.batch", "seq": 3 }),
            );
        h.repos
            .borrow_mut()
            .get_mut(h.alice_did)
            .unwrap()
            .next_list_ops_error = Some((
            400,
            "FutureRev".to_string(),
            "since ahead of server head".to_string(),
        ));
        let err = h
            .sync_engine
            .sync_writer_repo(h.space_uri, h.alice_did, &mut state, false, h.now_sec)
            .await
            .expect_err("FutureRev without STAR recovery must return original error");
        assert!(matches!(err, SpacesError::FutureRev(_)));
        assert_eq!(state.latest_rev.as_deref(), Some("3l2aaaaaaaaaf"));
        assert_eq!(state.lt_hash.commitment(), commit_2);

        // FutureRev with allow_star_recovery = true recovers via STAR
        h.repos
            .borrow_mut()
            .get_mut(h.alice_did)
            .unwrap()
            .next_list_ops_error = Some((
            400,
            "FutureRev".to_string(),
            "since ahead of server head".to_string(),
        ));
        let recovered = h
            .sync_engine
            .sync_writer_repo(h.space_uri, h.alice_did, &mut state, true, h.now_sec)
            .await
            .expect("FutureRev with STAR recovery must succeed");
        assert_eq!(recovered.mode, SyncMode::StarRecovery);
        assert_eq!(recovered.latest_rev, "3l2aaaaaaaaag");
        assert_eq!(recovered.upserts.len(), 3);
        assert_eq!(state.lt_hash.commitment(), commit_3);
    });
}

#[test]
fn send_authenticated_get_evicts_and_retries_once_on_retryable_401_errors() {
    pollster_block_on(async {
        let h = build_sync_harness();

        let xrpc_body = |code: &str, message: &str| {
            serde_json::to_vec(&serde_json::json!({
                "error": code,
                "message": message,
            }))
            .unwrap()
        };

        // Warm credential cache: exactly 1 authorizeSpaceSync call.
        h.sync_engine
            .list_writers(h.space_uri, None, Some(10), h.now_sec)
            .await
            .expect("initial list_writers warms cache");
        assert_eq!(*h.network.authorize_calls.borrow(), 1);
        let mut expected_auth_calls = 1usize;

        // 1. Retryable HTTP 401 rejections MUST evict the cached credential, re-auth once,
        // and succeed when the fresh credential works.
        let retryable_cases: &[(&str, Vec<u8>)] = &[
            (
                "CredentialRevoked",
                xrpc_body("CredentialRevoked", "credential was revoked"),
            ),
            (
                "InvalidSpaceSignature",
                xrpc_body("InvalidSpaceSignature", "clock skew or rotated host key"),
            ),
            (
                "BadSpaceSignature",
                xrpc_body("BadSpaceSignature", "invalid signature"),
            ),
            ("TokenExpired", xrpc_body("TokenExpired", "jwt expired")),
            ("InvalidToken", xrpc_body("InvalidToken", "bad token")),
            ("bare 401", Vec::new()),
        ];

        for (label, body) in retryable_cases {
            h.network
                .next_list_writers_errors
                .borrow_mut()
                .push_back((401, body.clone()));
            h.sync_engine
                .list_writers(h.space_uri, None, Some(10), h.now_sec)
                .await
                .unwrap_or_else(|e| {
                    panic!("{label} must evict cache, re-auth once, and succeed on retry: {e}")
                });
            expected_auth_calls += 1;
            assert_eq!(
                *h.network.authorize_calls.borrow(),
                expected_auth_calls,
                "{label} must trigger exactly one authorizeSpaceSync refresh"
            );
        }

        // 2. Non-retryable errors MUST NOT evict the cached credential or retry authorizeSpaceSync.
        let non_retryable_cases: &[(&str, u16, Vec<u8>)] = &[
            (
                "403 Forbidden (AccountNotAuthorized)",
                403,
                xrpc_body("AccountNotAuthorized", "not a member"),
            ),
            ("bare 403 Forbidden", 403, Vec::new()),
            (
                "401 InvalidDelegationToken",
                401,
                xrpc_body("InvalidDelegationToken", "bad delegation"),
            ),
            (
                "401 InvalidClientAttestation",
                401,
                xrpc_body("InvalidClientAttestation", "bad attestation"),
            ),
            (
                "404 SpaceNotFound",
                404,
                xrpc_body("SpaceNotFound", "missing space"),
            ),
            (
                "410 SpaceDeleted",
                410,
                xrpc_body("SpaceDeleted", "deleted space"),
            ),
            (
                "500 InternalServerError",
                500,
                xrpc_body("InternalServerError", "upstream error"),
            ),
        ];

        for (label, status, body) in non_retryable_cases {
            h.network
                .next_list_writers_errors
                .borrow_mut()
                .push_back((*status, body.clone()));
            let err = h
                .sync_engine
                .list_writers(h.space_uri, None, Some(10), h.now_sec)
                .await
                .expect_err(&format!("expected error for {label}"));
            match *status {
                403 => assert!(
                    matches!(err, SpacesError::Forbidden(_)),
                    "{label} must return Forbidden, got {err:?}"
                ),
                401 if label.contains("Delegation") => assert!(
                    matches!(err, SpacesError::InvalidDelegationToken(_)),
                    "{label} must return InvalidDelegationToken, got {err:?}"
                ),
                401 if label.contains("Attestation") => assert!(
                    matches!(err, SpacesError::InvalidClientAttestation(_)),
                    "{label} must return InvalidClientAttestation, got {err:?}"
                ),
                404 => assert!(
                    matches!(err, SpacesError::SpaceNotFound(_)),
                    "{label} must return SpaceNotFound, got {err:?}"
                ),
                410 => assert!(
                    matches!(err, SpacesError::SpaceDeleted(_)),
                    "{label} must return SpaceDeleted, got {err:?}"
                ),
                500 => assert!(
                    matches!(
                        err,
                        SpacesError::Transport {
                            status: Some(500),
                            ..
                        }
                    ),
                    "{label} must return 500 Transport error, got {err:?}"
                ),
                _ => unreachable!(),
            }
            assert_eq!(
                *h.network.authorize_calls.borrow(),
                expected_auth_calls,
                "{label} must not evict cache or retry authorizeSpaceSync"
            );
        }

        // 3. Two consecutive 401 failures MUST stop after one bounded retry and return the second error.
        {
            let mut q = h.network.next_list_writers_errors.borrow_mut();
            q.push_back((401, xrpc_body("TokenExpired", "first 401")));
            q.push_back((401, xrpc_body("InvalidSpaceSignature", "second 401")));
        }
        let second_err = h
            .sync_engine
            .list_writers(h.space_uri, None, Some(10), h.now_sec)
            .await
            .expect_err("two consecutive 401s must fail after one retry");
        assert_eq!(
            second_err,
            SpacesError::BadSpaceSignature("second 401".to_string())
        );
        expected_auth_calls += 1;
        assert_eq!(
            *h.network.authorize_calls.borrow(),
            expected_auth_calls,
            "two consecutive 401s must only re-auth once"
        );
    });
}

#[test]
fn authorize_space_sync_rejects_unsafe_notify_endpoints_before_registering() {
    pollster_block_on(async {
        let now_sec = 1_750_000_000u64;
        let auth_did = "did:web:spaces.catbird.blue";
        let alice_did = "did:plc:alicesubscribevalid24ch";
        let space_uri =
            "at:space/did:web:spaces.catbird.blue/blue.catbird.partridge.conversation/3l2notifyssrf";

        let auth_sk = SpaceSigningKey::random_p256();
        let alice_sk = SpaceSigningKey::random_p256();

        let did_resolver = Rc::new(StaticDidResolver::new());
        did_resolver.insert(DidDocument::with_keys(
            auth_did,
            auth_sk.verifying_key(),
            None,
            "https://spaces.catbird.blue",
        ));
        did_resolver.insert(DidDocument::with_keys(
            alice_did,
            alice_sk.verifying_key(),
            None,
            "https://pds-alice.example",
        ));

        let backend = InMemorySpaceHostBackend::new();
        backend.create_space(
            space_uri,
            auth_did,
            SpaceRecordPolicy::Members(vec![alice_did.to_string()]),
        );

        let host = SpaceHost::new(auth_did.to_string(), auth_sk, did_resolver, backend);
        let eph = P256SecretKey::generate();
        let cnf_kid = encode_p256_did_key(&eph.public_key());

        let unsafe_endpoints = [
            "http://syncer.catbird.blue",
            "http://127.0.0.1:4100",
            "https://127.0.0.1",
            "https://169.254.169.254",
            "https://10.0.0.1",
            "https://172.16.0.1",
            "https://192.168.1.1",
            "https://[fc00::1]",
            "https://[::ffff:127.0.0.1]",
            "https://[::ffff:169.254.169.254]",
            "https://localhost",
            "https://db.internal",
            "https://router.local",
            "https://metadata",
            "https://user:pass@syncer.catbird.blue",
            "https://syncer.catbird.blue?token=leak",
            "https://syncer.catbird.blue#frag",
            "https://syncer.catbird.blue:8443",
        ];

        for (idx, bad) in unsafe_endpoints.iter().enumerate() {
            let delegation = mint_space_token(
                SpaceTokenKind::Delegation,
                &alice_sk,
                &SpaceTokenClaims {
                    iss: alice_did.to_string(),
                    sub: space_uri.to_string(),
                    aud: Some(format!("{auth_did}#atproto_pds")),
                    iat: now_sec,
                    exp: now_sec + 60,
                    jti: format!("unsafe-notify-jti-{idx}"),
                    cnf_kid: None,
                },
            )
            .unwrap();

            let req = AuthorizeSpaceSync {
                space: SpaceRef::parse(space_uri).unwrap(),
                credential_key: cnf_kid.as_str().into(),
                delegation_token: Some(delegation.as_str().into()),
                client_attestation: None,
                notify: Some(Notify {
                    endpoint: Uri::parse(*bad).unwrap(),
                    token: "sub-token".into(),
                    extra_data: None,
                }),
            };

            let err = host
                .handle_authorize_space_sync(req, now_sec)
                .await
                .expect_err(&format!("{bad} must be rejected"));
            assert!(
                matches!(err, SpacesError::RegistrationNotConfirmed(_)),
                "{bad} must fail with RegistrationNotConfirmed, got {err:?}"
            );
        }

        // Verify none of the rejected endpoints were registered.
        let (_, notices) = host.build_notify_space_deleted(space_uri).unwrap();
        assert!(
            notices.is_empty(),
            "rejected notify endpoints must not be persisted as subscribers"
        );

        // Valid public HTTPS endpoint with explicit :443 and trailing slash succeeds and normalizes.
        let good_delegation = mint_space_token(
            SpaceTokenKind::Delegation,
            &alice_sk,
            &SpaceTokenClaims {
                iss: alice_did.to_string(),
                sub: space_uri.to_string(),
                aud: Some(format!("{auth_did}#atproto_pds")),
                iat: now_sec,
                exp: now_sec + 60,
                jti: "valid-notify-jti".to_string(),
                cnf_kid: None,
            },
        )
        .unwrap();
        host.handle_authorize_space_sync(
            AuthorizeSpaceSync {
                space: SpaceRef::parse(space_uri).unwrap(),
                credential_key: cnf_kid.as_str().into(),
                delegation_token: Some(good_delegation.as_str().into()),
                client_attestation: None,
                notify: Some(Notify {
                    endpoint: Uri::parse("https://syncer.catbird.blue:443/").unwrap(),
                    token: "good-sub-token".into(),
                    extra_data: None,
                }),
            },
            now_sec,
        )
        .await
        .expect("valid public HTTPS notify endpoint must succeed");

        let (_, notices) = host.build_notify_space_deleted(space_uri).unwrap();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].0, "https://syncer.catbird.blue");
    });
}

struct YieldPolls {
    remaining: usize,
}

impl std::future::Future for YieldPolls {
    type Output = ();

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        if self.remaining == 0 {
            std::task::Poll::Ready(())
        } else {
            self.remaining -= 1;
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    }
}

struct ParallelObservingTransport {
    inner: Rc<MockNetwork>,
    in_flight: Rc<RefCell<usize>>,
    max_in_flight: Rc<RefCell<usize>>,
    get_record_signatures: Rc<RefCell<Vec<String>>>,
    get_record_accept_signatures: Rc<RefCell<Vec<String>>>,
    tamper_rkey: Rc<RefCell<Option<String>>>,
    revoked_authorization: Rc<RefCell<Option<String>>>,
}

#[async_trait::async_trait(?Send)]
impl SpaceTransport for ParallelObservingTransport {
    async fn send_http(
        &self,
        method: Method,
        url: &str,
        headers: &HeaderMap,
        body: Option<&[u8]>,
    ) -> atproto_spaces::Result<HttpResponse> {
        let parsed = url::Url::parse(url).unwrap();
        if method == Method::GET && parsed.path() == "/xrpc/com.atproto.space.getRecord" {
            let rkey = parsed
                .query_pairs()
                .find(|(k, _)| k == "rkey")
                .map(|(_, v)| v.into_owned())
                .unwrap();

            let auth = headers
                .get(http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string();
            let sig = headers
                .get("signature")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string();
            let accept_sig = headers
                .get(ACCEPT_SIGNATURE_HEADER)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string();
            self.get_record_signatures.borrow_mut().push(sig);
            self.get_record_accept_signatures
                .borrow_mut()
                .push(accept_sig);

            let cur = {
                let mut g = self.in_flight.borrow_mut();
                *g += 1;
                let mut m = self.max_in_flight.borrow_mut();
                if *g > *m {
                    *m = *g;
                }
                *g
            };
            // Ensure completions happen out of order: higher numeric rkey suffixes yield longer
            // so earlier-listed (newest) records finish AFTER later-listed records.
            let suffix: usize = rkey
                .chars()
                .rev()
                .take(2)
                .collect::<String>()
                .chars()
                .rev()
                .collect::<String>()
                .parse()
                .unwrap_or(cur);
            YieldPolls {
                remaining: suffix.saturating_add(1),
            }
            .await;

            let is_revoked = self
                .revoked_authorization
                .borrow()
                .as_ref()
                .is_some_and(|revoked| revoked == &auth);
            if is_revoked {
                *self.in_flight.borrow_mut() -= 1;
                return Ok(HttpResponse {
                    status: 401,
                    headers: HeaderMap::new(),
                    body: serde_json::to_vec(&serde_json::json!({
                        "error": "CredentialRevoked",
                        "message": "credential was revoked during fan-out",
                    }))
                    .unwrap(),
                });
            }

            if self
                .tamper_rkey
                .borrow()
                .as_deref()
                .is_some_and(|target| target == rkey)
            {
                let mut resp = self.inner.send_http(method, url, headers, body).await?;
                resp.headers.insert(
                    http::header::HeaderName::from_static("signature"),
                    HeaderValue::from_static(
                        "atproto-space-record=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:",
                    ),
                );
                *self.in_flight.borrow_mut() -= 1;
                return Ok(resp);
            }

            let resp = self.inner.send_http(method, url, headers, body).await;
            *self.in_flight.borrow_mut() -= 1;
            return resp;
        }

        // Yield once on authorizeSpaceSync too so concurrent waiters exercise single-flight coalescing.
        if method == Method::POST && parsed.path() == "/xrpc/com.atproto.space.authorizeSpaceSync" {
            YieldPolls { remaining: 2 }.await;
        }

        self.inner.send_http(method, url, headers, body).await
    }
}

#[test]
fn parallel_get_record_fanout_respects_concurrency_cap_preserves_order_and_reuses_headers() {
    pollster_block_on(async {
        let now_sec = 1_762_000_000u64;
        let authority_did = "did:web:mls.catbird.blue";
        let alice_did = "did:plc:alice00000000000000000000";
        let bob_did = "did:plc:bob0000000000000000000000";
        let space_uri =
            "at:space/did:web:mls.catbird.blue/blue.catbird.partridge.conversation/01980a55";
        let collection = "blue.catbird.partridge.batch";

        let authority_sk = SpaceSigningKey::random_p256();
        let alice_sk = SpaceSigningKey::random_p256();
        let bob_sk = SpaceSigningKey::random_p256();
        let alice_kem = P256SecretKey::generate();

        let did_resolver = StaticDidResolver::new();
        did_resolver.insert(DidDocument::with_keys(
            authority_did,
            authority_sk.verifying_key(),
            None,
            "https://mls.catbird.blue",
        ));
        did_resolver.insert(DidDocument::with_keys(
            alice_did,
            alice_sk.verifying_key(),
            Some(encode_p256_did_key(&alice_kem.public_key())),
            "https://pds-alice.example",
        ));
        did_resolver.insert(DidDocument::with_keys(
            bob_did,
            bob_sk.verifying_key(),
            None,
            "https://pds-bob.example",
        ));
        let did_resolver = Rc::new(did_resolver);

        let backend = InMemorySpaceHostBackend::new();
        backend.create_space(
            space_uri,
            authority_did,
            SpaceRecordPolicy::Members(vec![alice_did.to_string(), bob_did.to_string()]),
        );
        let space_host = Rc::new(SpaceHost::new(
            authority_did.to_string(),
            authority_sk,
            did_resolver.clone(),
            backend,
        ));

        let mut alice_repo = MockRepoHost::new(alice_did, alice_kem);
        let mut expected_rkeys = Vec::new();
        for i in 1..=20u32 {
            let rkey = format!("3l2aaaaaaaa{i:02}");
            alice_repo.put_record(
                collection,
                &rkey,
                &rkey,
                serde_json::json!({ "$type": collection, "seq": i }),
            );
            expected_rkeys.push(rkey);
        }
        expected_rkeys.reverse(); // listRecords(reverse=true) returns newest-first

        let mut repo_map = BTreeMap::new();
        repo_map.insert(alice_did.to_string(), alice_repo);
        let repos = Rc::new(RefCell::new(repo_map));

        let inner_network = Rc::new(MockNetwork {
            space_host,
            repos,
            now_sec,
            authorize_calls: Rc::new(RefCell::new(0)),
            next_list_writers_errors: Rc::new(RefCell::new(VecDeque::new())),
        });

        let transport = Rc::new(ParallelObservingTransport {
            inner: inner_network.clone(),
            in_flight: Rc::new(RefCell::new(0)),
            max_in_flight: Rc::new(RefCell::new(0)),
            get_record_signatures: Rc::new(RefCell::new(Vec::new())),
            get_record_accept_signatures: Rc::new(RefCell::new(Vec::new())),
            tamper_rkey: Rc::new(RefCell::new(None)),
            revoked_authorization: Rc::new(RefCell::new(None)),
        });

        let bob_minter = Rc::new(StaticDelegationMinter {
            user_did: bob_did.to_string(),
            user_signing_key: bob_sk,
            fixed_jti: None,
            now_sec,
        });
        let cred_cache = Rc::new(CredentialCache::new(
            transport.clone(),
            did_resolver.clone(),
            bob_minter,
        ));
        let sync_engine = SpaceSyncEngine::new(transport.clone(), did_resolver, cred_cache)
            .with_get_record_concurrency(6);

        let records = sync_engine
            .fetch_newest_records_verified(space_uri, alice_did, collection, 20, now_sec)
            .await
            .expect("parallel cold-open succeeds");

        assert_eq!(
            *transport.max_in_flight.borrow(),
            6,
            "fan-out must reach and never exceed configured concurrency cap of 6"
        );
        let actual_rkeys: Vec<String> = records.iter().map(|r| r.rkey.clone()).collect();
        assert_eq!(
            actual_rkeys, expected_rkeys,
            "returned records must preserve exact listRecords order despite out-of-order HTTP completion"
        );
        assert_eq!(*inner_network.authorize_calls.borrow(), 1);

        let sigs = transport.get_record_signatures.borrow();
        assert_eq!(sigs.len(), 20);
        assert!(
            sigs.iter().all(|s| s == &sigs[0]),
            "all getRecord requests in the batch must reuse the cached RFC 9421 signature header"
        );

        let accept_sigs: std::collections::BTreeSet<String> = transport
            .get_record_accept_signatures
            .borrow()
            .iter()
            .cloned()
            .collect();
        assert_eq!(
            accept_sigs.len(),
            20,
            "each getRecord request must still use a fresh ephemeral P-256 key share"
        );
    });
}

#[test]
fn parallel_get_record_fanout_tampered_mac_fails_closed_and_credential_revoked_refreshes_once() {
    pollster_block_on(async {
        let now_sec = 1_762_000_000u64;
        let authority_did = "did:web:mls.catbird.blue";
        let alice_did = "did:plc:alice00000000000000000000";
        let bob_did = "did:plc:bob0000000000000000000000";
        let space_uri =
            "at:space/did:web:mls.catbird.blue/blue.catbird.partridge.conversation/01980a56";
        let collection = "blue.catbird.partridge.batch";

        let authority_sk = SpaceSigningKey::random_p256();
        let alice_sk = SpaceSigningKey::random_p256();
        let bob_sk = SpaceSigningKey::random_p256();
        let alice_kem = P256SecretKey::generate();

        let did_resolver = StaticDidResolver::new();
        did_resolver.insert(DidDocument::with_keys(
            authority_did,
            authority_sk.verifying_key(),
            None,
            "https://mls.catbird.blue",
        ));
        did_resolver.insert(DidDocument::with_keys(
            alice_did,
            alice_sk.verifying_key(),
            Some(encode_p256_did_key(&alice_kem.public_key())),
            "https://pds-alice.example",
        ));
        did_resolver.insert(DidDocument::with_keys(
            bob_did,
            bob_sk.verifying_key(),
            None,
            "https://pds-bob.example",
        ));
        let did_resolver = Rc::new(did_resolver);

        let backend = InMemorySpaceHostBackend::new();
        backend.create_space(
            space_uri,
            authority_did,
            SpaceRecordPolicy::Members(vec![alice_did.to_string(), bob_did.to_string()]),
        );
        let space_host = Rc::new(SpaceHost::new(
            authority_did.to_string(),
            authority_sk,
            did_resolver.clone(),
            backend,
        ));

        let mut alice_repo = MockRepoHost::new(alice_did, alice_kem);
        let mut expected_rkeys = Vec::new();
        for i in 1..=12u32 {
            let rkey = format!("3l2aaaaaaaa{i:02}");
            alice_repo.put_record(
                collection,
                &rkey,
                &rkey,
                serde_json::json!({ "$type": collection, "seq": i }),
            );
            expected_rkeys.push(rkey);
        }
        expected_rkeys.reverse();

        let mut repo_map = BTreeMap::new();
        repo_map.insert(alice_did.to_string(), alice_repo);
        let repos = Rc::new(RefCell::new(repo_map));

        let inner_network = Rc::new(MockNetwork {
            space_host,
            repos,
            now_sec,
            authorize_calls: Rc::new(RefCell::new(0)),
            next_list_writers_errors: Rc::new(RefCell::new(VecDeque::new())),
        });

        let transport = Rc::new(ParallelObservingTransport {
            inner: inner_network.clone(),
            in_flight: Rc::new(RefCell::new(0)),
            max_in_flight: Rc::new(RefCell::new(0)),
            get_record_signatures: Rc::new(RefCell::new(Vec::new())),
            get_record_accept_signatures: Rc::new(RefCell::new(Vec::new())),
            tamper_rkey: Rc::new(RefCell::new(None)),
            revoked_authorization: Rc::new(RefCell::new(None)),
        });

        let bob_minter = Rc::new(StaticDelegationMinter {
            user_did: bob_did.to_string(),
            user_signing_key: bob_sk,
            fixed_jti: None,
            now_sec,
        });
        let cred_cache = Rc::new(CredentialCache::new(
            transport.clone(),
            did_resolver.clone(),
            bob_minter,
        ));
        let sync_engine = SpaceSyncEngine::new(transport.clone(), did_resolver, cred_cache.clone())
            .with_get_record_concurrency(6);

        // 1. Warm credential cache and verify tampered MAC during parallel fan-out fails closed.
        let initial_headers = cred_cache
            .signed_headers_for_request(space_uri, alice_did, now_sec)
            .await
            .unwrap();
        assert_eq!(*inner_network.authorize_calls.borrow(), 1);

        *transport.tamper_rkey.borrow_mut() = Some("3l2aaaaaaaa05".to_string());
        let mac_err = sync_engine
            .fetch_newest_records_verified(space_uri, alice_did, collection, 12, now_sec)
            .await
            .expect_err("tampered MAC during parallel fan-out must fail closed");
        assert!(matches!(mac_err, SpacesError::MacMismatch(_)));
        *transport.tamper_rkey.borrow_mut() = None;

        // 2. Revoking the cached credential causes parallel getRecord calls to receive
        // CredentialRevoked; single-flight refresh must trigger exactly ONE authorizeSpaceSync
        // retry and return all 12 records in exact order.
        *transport.revoked_authorization.borrow_mut() = Some(initial_headers.authorization);
        let recovered = sync_engine
            .fetch_newest_records_verified(space_uri, alice_did, collection, 12, now_sec)
            .await
            .expect("CredentialRevoked during parallel fan-out must refresh once and succeed");

        assert_eq!(
            *inner_network.authorize_calls.borrow(),
            2,
            "concurrent CredentialRevoked retries must coalesce into a single authorizeSpaceSync refresh"
        );
        let actual_rkeys: Vec<String> = recovered.iter().map(|r| r.rkey.clone()).collect();
        assert_eq!(actual_rkeys, expected_rkeys);
    });
}

#[test]
fn writer_sync_paths_refresh_did_once_on_mac_mismatch() {
    struct RefreshableDidResolver {
        cached: RefCell<BTreeMap<String, DidDocument>>,
        upstream: RefCell<BTreeMap<String, DidDocument>>,
        force_refresh_calls: RefCell<BTreeMap<String, usize>>,
    }

    impl RefreshableDidResolver {
        fn new() -> Self {
            Self {
                cached: RefCell::new(BTreeMap::new()),
                upstream: RefCell::new(BTreeMap::new()),
                force_refresh_calls: RefCell::new(BTreeMap::new()),
            }
        }

        fn insert_both(&self, doc: DidDocument) {
            self.cached.borrow_mut().insert(doc.id.clone(), doc.clone());
            self.upstream.borrow_mut().insert(doc.id.clone(), doc);
        }

        fn update_upstream_only(&self, doc: DidDocument) {
            self.upstream.borrow_mut().insert(doc.id.clone(), doc);
        }

        fn force_refresh_count(&self, did: &str) -> usize {
            *self.force_refresh_calls.borrow().get(did).unwrap_or(&0)
        }
    }

    #[async_trait::async_trait(?Send)]
    impl SpaceKeyResolver for RefreshableDidResolver {
        async fn resolve_atproto_key(
            &self,
            did_or_issuer: &str,
            force_refresh: bool,
        ) -> atproto_spaces::Result<SpaceVerifyingKey> {
            let did = did_or_issuer.split('#').next().unwrap_or(did_or_issuer);
            let doc = self.resolve_did(did, force_refresh).await?;
            doc.atproto_key
                .ok_or_else(|| SpacesError::DidResolution(format!("DID {did} has no #atproto key")))
        }
    }

    #[async_trait::async_trait(?Send)]
    impl SpaceDidResolver for RefreshableDidResolver {
        async fn resolve_did(
            &self,
            did: &str,
            force_refresh: bool,
        ) -> atproto_spaces::Result<DidDocument> {
            if force_refresh {
                *self
                    .force_refresh_calls
                    .borrow_mut()
                    .entry(did.to_string())
                    .or_insert(0) += 1;
                if let Some(doc) = self.upstream.borrow().get(did).cloned() {
                    self.cached
                        .borrow_mut()
                        .insert(did.to_string(), doc.clone());
                    return Ok(doc);
                }
            }
            if let Some(doc) = self.cached.borrow().get(did).cloned() {
                return Ok(doc);
            }
            let doc = self
                .upstream
                .borrow()
                .get(did)
                .cloned()
                .ok_or_else(|| SpacesError::DidResolution(format!("DID not found: {did}")))?;
            self.cached
                .borrow_mut()
                .insert(did.to_string(), doc.clone());
            Ok(doc)
        }
    }

    struct CountingTransport {
        inner: Rc<MockNetwork>,
        path_counts: RefCell<BTreeMap<String, usize>>,
    }

    impl CountingTransport {
        fn new(inner: Rc<MockNetwork>) -> Self {
            Self {
                inner,
                path_counts: RefCell::new(BTreeMap::new()),
            }
        }

        fn count(&self, path: &str) -> usize {
            *self.path_counts.borrow().get(path).unwrap_or(&0)
        }
    }

    #[async_trait::async_trait(?Send)]
    impl SpaceTransport for CountingTransport {
        async fn send_http(
            &self,
            method: Method,
            url: &str,
            headers: &HeaderMap,
            body: Option<&[u8]>,
        ) -> atproto_spaces::Result<HttpResponse> {
            let path = url::Url::parse(url).unwrap().path().to_string();
            *self.path_counts.borrow_mut().entry(path).or_insert(0) += 1;
            self.inner.send_http(method, url, headers, body).await
        }
    }

    pollster_block_on(async {
        let now_sec = 1_762_000_000u64;
        let authority_did = "did:web:mls.catbird.blue";
        let alice_did = "did:plc:alice00000000000000000000";
        let bob_did = "did:plc:bob0000000000000000000000";
        let space_uri =
            "at:space/did:web:mls.catbird.blue/blue.catbird.partridge.conversation/01980a11";
        let collection = "blue.catbird.partridge.batch";

        let authority_sk = SpaceSigningKey::random_p256();
        let alice_sk = SpaceSigningKey::random_p256();
        let bob_sk = SpaceSigningKey::random_p256();
        let alice_kem_v1 = P256SecretKey::generate();

        let host_did_resolver = Rc::new(StaticDidResolver::new());
        let client_did_resolver = Rc::new(RefreshableDidResolver::new());

        let auth_doc = DidDocument::with_keys(
            authority_did,
            authority_sk.verifying_key(),
            None,
            "https://mls.catbird.blue",
        );
        let alice_doc_v1 = DidDocument::with_keys(
            alice_did,
            alice_sk.verifying_key(),
            Some(encode_p256_did_key(&alice_kem_v1.public_key())),
            "https://pds-alice.example",
        );
        let bob_doc = DidDocument::with_keys(
            bob_did,
            bob_sk.verifying_key(),
            None,
            "https://pds-bob.example",
        );
        for doc in [&auth_doc, &alice_doc_v1, &bob_doc] {
            host_did_resolver.insert(doc.clone());
            client_did_resolver.insert_both(doc.clone());
        }

        let backend = InMemorySpaceHostBackend::new();
        backend.create_space(
            space_uri,
            authority_did,
            SpaceRecordPolicy::Members(vec![alice_did.to_string(), bob_did.to_string()]),
        );
        let space_host = Rc::new(SpaceHost::new(
            authority_did.to_string(),
            authority_sk,
            host_did_resolver,
            backend,
        ));

        let mut alice_repo = MockRepoHost::new(alice_did, alice_kem_v1);
        alice_repo.put_record(
            collection,
            "3l2aaaaaaaa01",
            "3l2aaaaaaaaab",
            serde_json::json!({ "$type": collection, "seq": 1 }),
        );
        let mut repo_map = BTreeMap::new();
        repo_map.insert(alice_did.to_string(), alice_repo);
        let repos = Rc::new(RefCell::new(repo_map));

        let network = Rc::new(MockNetwork {
            space_host,
            repos: repos.clone(),
            now_sec,
            authorize_calls: Rc::new(RefCell::new(0)),
            next_list_writers_errors: Rc::new(RefCell::new(VecDeque::new())),
        });
        let transport = Rc::new(CountingTransport::new(network));

        let bob_minter = Rc::new(StaticDelegationMinter {
            user_did: bob_did.to_string(),
            user_signing_key: bob_sk,
            fixed_jti: None,
            now_sec,
        });
        let cred_cache = Rc::new(CredentialCache::new(
            transport.clone(),
            client_did_resolver.clone(),
            bob_minter,
        ));
        let sync_engine =
            SpaceSyncEngine::new(transport.clone(), client_did_resolver.clone(), cred_cache);

        // --- 1. fetch_newest_records_verified ---
        // (a) Writer rotates #atproto_kem on PDS and upstream DID doc, while client cache is stale.
        let alice_kem_v2 = P256SecretKey::generate();
        let alice_doc_v2 = DidDocument::with_keys(
            alice_did,
            alice_sk.verifying_key(),
            Some(encode_p256_did_key(&alice_kem_v2.public_key())),
            "https://pds-alice.example",
        );
        repos.borrow_mut().get_mut(alice_did).unwrap().kem_secret = alice_kem_v2;
        client_did_resolver.update_upstream_only(alice_doc_v2);

        let before_get_record = transport.count("/xrpc/com.atproto.space.getRecord");
        let before_refresh = client_did_resolver.force_refresh_count(alice_did);
        let recs = sync_engine
            .fetch_newest_records_verified(space_uri, alice_did, collection, 10, now_sec)
            .await
            .expect("fetch_newest_records_verified must heal after writer #atproto_kem rotation");
        assert_eq!(recs.len(), 1);
        assert_eq!(
            client_did_resolver.force_refresh_count(alice_did),
            before_refresh + 1
        );
        assert_eq!(
            transport.count("/xrpc/com.atproto.space.getRecord"),
            before_get_record + 2
        );

        // (b) When #atproto_kem did NOT change (tampered MAC), return MacMismatch with NO second HTTP fetch.
        repos
            .borrow_mut()
            .get_mut(alice_did)
            .unwrap()
            .tamper_next_record_mac = true;
        let before_get_record = transport.count("/xrpc/com.atproto.space.getRecord");
        let before_refresh = client_did_resolver.force_refresh_count(alice_did);
        let err = sync_engine
            .fetch_newest_records_verified(space_uri, alice_did, collection, 10, now_sec)
            .await
            .expect_err("unchanged #atproto_kem must return MacMismatch");
        assert!(matches!(err, SpacesError::MacMismatch(_)));
        assert_eq!(
            client_did_resolver.force_refresh_count(alice_did),
            before_refresh + 1
        );
        assert_eq!(
            transport.count("/xrpc/com.atproto.space.getRecord"),
            before_get_record + 1,
            "unchanged #atproto_kem must not issue a second getRecord HTTP fetch"
        );

        // --- 2. sync_writer_repo (incremental listRepoOps) ---
        // (a) Writer rotates #atproto_kem on PDS and upstream DID doc, while client cache is stale.
        let alice_kem_v3 = P256SecretKey::generate();
        let alice_doc_v3 = DidDocument::with_keys(
            alice_did,
            alice_sk.verifying_key(),
            Some(encode_p256_did_key(&alice_kem_v3.public_key())),
            "https://pds-alice.example",
        );
        repos.borrow_mut().get_mut(alice_did).unwrap().kem_secret = alice_kem_v3;
        client_did_resolver.update_upstream_only(alice_doc_v3);

        let mut inc_state = WriterSyncState::empty();
        let before_list_ops = transport.count("/xrpc/com.atproto.space.listRepoOps");
        let before_refresh = client_did_resolver.force_refresh_count(alice_did);
        let inc_outcome = sync_engine
            .sync_writer_repo(space_uri, alice_did, &mut inc_state, false, now_sec)
            .await
            .expect("sync_writer_repo must heal after writer #atproto_kem rotation");
        assert_eq!(inc_outcome.mode, SyncMode::Incremental);
        assert_eq!(inc_outcome.upserts.len(), 1);
        assert_eq!(
            client_did_resolver.force_refresh_count(alice_did),
            before_refresh + 1
        );
        assert_eq!(
            transport.count("/xrpc/com.atproto.space.listRepoOps"),
            before_list_ops + 2
        );

        // (b) When #atproto_kem did NOT change (server uses unannounced/mismatched key),
        // return MacMismatch without a second listRepoOps HTTP fetch and without mutating state.
        let saved_inc_state = inc_state.clone();
        repos.borrow_mut().get_mut(alice_did).unwrap().kem_secret = P256SecretKey::generate();
        let before_list_ops = transport.count("/xrpc/com.atproto.space.listRepoOps");
        let before_refresh = client_did_resolver.force_refresh_count(alice_did);
        let err = sync_engine
            .sync_writer_repo(space_uri, alice_did, &mut inc_state, false, now_sec)
            .await
            .expect_err("unchanged #atproto_kem must return MacMismatch on listRepoOps");
        assert!(matches!(err, SpacesError::MacMismatch(_)));
        assert_eq!(inc_state, saved_inc_state);
        assert_eq!(
            client_did_resolver.force_refresh_count(alice_did),
            before_refresh + 1
        );
        assert_eq!(
            transport.count("/xrpc/com.atproto.space.listRepoOps"),
            before_list_ops + 1,
            "unchanged #atproto_kem must not issue a second listRepoOps HTTP fetch"
        );

        // --- 3. recover_writer_repo_via_star (getRepo) ---
        // (a) Writer rotates #atproto_kem on PDS and upstream DID doc, while client cache is stale.
        let alice_kem_v4 = P256SecretKey::generate();
        let alice_doc_v4 = DidDocument::with_keys(
            alice_did,
            alice_sk.verifying_key(),
            Some(encode_p256_did_key(&alice_kem_v4.public_key())),
            "https://pds-alice.example",
        );
        repos.borrow_mut().get_mut(alice_did).unwrap().kem_secret = alice_kem_v4;
        client_did_resolver.update_upstream_only(alice_doc_v4);

        let mut star_state = WriterSyncState::empty();
        let before_get_repo = transport.count("/xrpc/com.atproto.space.getRepo");
        let before_refresh = client_did_resolver.force_refresh_count(alice_did);
        let star_outcome = sync_engine
            .recover_writer_repo_via_star(space_uri, alice_did, &mut star_state, now_sec)
            .await
            .expect("recover_writer_repo_via_star must heal after writer #atproto_kem rotation");
        assert_eq!(star_outcome.mode, SyncMode::StarRecovery);
        assert_eq!(star_outcome.upserts.len(), 1);
        assert_eq!(
            client_did_resolver.force_refresh_count(alice_did),
            before_refresh + 1
        );
        assert_eq!(
            transport.count("/xrpc/com.atproto.space.getRepo"),
            before_get_repo + 2
        );

        // (b) When #atproto_kem did NOT change, return MacMismatch without a second getRepo HTTP fetch
        // and without mutating state.
        let saved_star_state = star_state.clone();
        repos.borrow_mut().get_mut(alice_did).unwrap().kem_secret = P256SecretKey::generate();
        let before_get_repo = transport.count("/xrpc/com.atproto.space.getRepo");
        let before_refresh = client_did_resolver.force_refresh_count(alice_did);
        let err = sync_engine
            .recover_writer_repo_via_star(space_uri, alice_did, &mut star_state, now_sec)
            .await
            .expect_err("unchanged #atproto_kem must return MacMismatch on getRepo");
        assert!(matches!(err, SpacesError::MacMismatch(_)));
        assert_eq!(star_state, saved_star_state);
        assert_eq!(
            client_did_resolver.force_refresh_count(alice_did),
            before_refresh + 1
        );
        assert_eq!(
            transport.count("/xrpc/com.atproto.space.getRepo"),
            before_get_repo + 1,
            "unchanged #atproto_kem must not issue a second getRepo HTTP fetch"
        );
    });
}

fn pollster_block_on<F: std::future::Future>(mut fut: F) -> F::Output {
    use std::pin::Pin;
    use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    fn dummy_raw_waker() -> RawWaker {
        fn no_op(_: *const ()) {}
        fn clone(_: *const ()) -> RawWaker {
            dummy_raw_waker()
        }
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, no_op, no_op, no_op);
        RawWaker::new(std::ptr::null(), &VTABLE)
    }
    let waker = unsafe { Waker::from_raw(dummy_raw_waker()) };
    let mut cx = Context::from_waker(&waker);
    let mut fut = unsafe { Pin::new_unchecked(&mut fut) };
    loop {
        if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
            return out;
        }
        std::thread::yield_now();
    }
}
