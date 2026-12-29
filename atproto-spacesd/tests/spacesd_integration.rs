use atproto_spacesd::lthash::{compute_dagcbor_cid, compute_inventory_element_hash, LtHash};
use atproto_spacesd::{
    derive_space_read_capability_keypair, mint_space_read_cap_jwt, router, SpaceReadCapClaims,
    SpacesdServer, SpacesdState,
};
use p256::SecretKey as P256SecretKey;
use petrel_core::{Did, SpaceRef};
use petrel_crypto::ATProtoJWTVerificationKey;
use petrel_spaces::{
    encapsulate_p256, extract_kem_key, extract_signing_key, format_accept_signature,
    mint_credential_token, mint_delegation_token, sign_credential_request_minimal,
    verify_commit_mac as petrel_verify_commit_mac, verify_record_mac as petrel_verify_record_mac,
    MacProfile, SigningKeyPair, SpaceDidDocument,
};

fn sign_pop(eph: &SigningKeyPair, cred_jwt: &str, service_did: &str) -> HeaderMap {
    let mut hdrs = HeaderMap::new();
    sign_credential_request_minimal(cred_jwt, eph, service_did)
        .unwrap()
        .apply_to_header_map(&mut hdrs)
        .unwrap();
    hdrs
}

fn verifying_key_for(sk: &SigningKeyPair) -> ATProtoJWTVerificationKey {
    ATProtoJWTVerificationKey::from_public_key(&sk.public_key())
}

fn multibase_for(sk: &SigningKeyPair) -> String {
    let dk = sk.did_key().unwrap();
    dk.strip_prefix("did:key:").unwrap().to_string()
}

fn verify_commit_mac_hdrs(
    shared_secret: &[u8; 32],
    expected_key_share: &str,
    headers: &HeaderMap,
    expected_space: &str,
    expected_repo: &str,
    expected_rev: &str,
    expected_data: &[u8; 32],
) -> Result<(), String> {
    let covered = headers
        .get("atproto-space-commit")
        .ok_or("missing atproto-space-commit")?
        .to_str()
        .map_err(|e| e.to_string())?;
    let sig_input = headers
        .get("signature-input")
        .ok_or("missing signature-input")?
        .to_str()
        .map_err(|e| e.to_string())?;
    let sig = headers
        .get("signature")
        .ok_or("missing signature")?
        .to_str()
        .map_err(|e| e.to_string())?;
    let v = petrel_verify_commit_mac(shared_secret, covered, sig_input, sig)
        .map_err(|e| e.to_string())?;
    if v.keyid != expected_key_share
        || v.space.as_str() != expected_space
        || v.repo.as_str() != expected_repo
        || v.rev.as_str() != expected_rev
        || &v.data != expected_data
    {
        return Err("commit MAC field mismatch".into());
    }
    Ok(())
}

fn verify_record_mac_hdrs(
    shared_secret: &[u8; 32],
    expected_key_share: &str,
    headers: &HeaderMap,
    expected_uri: &str,
    expected_cid: &str,
) -> Result<(), String> {
    let covered = headers
        .get("atproto-space-record")
        .ok_or("missing atproto-space-record")?
        .to_str()
        .map_err(|e| e.to_string())?;
    let sig_input = headers
        .get("signature-input")
        .ok_or("missing signature-input")?
        .to_str()
        .map_err(|e| e.to_string())?;
    let sig = headers
        .get("signature")
        .ok_or("missing signature")?
        .to_str()
        .map_err(|e| e.to_string())?;
    let v = petrel_verify_record_mac(shared_secret, covered, sig_input, sig)
        .map_err(|e| e.to_string())?;
    if v.keyid != expected_key_share
        || v.uri.as_str() != expected_uri
        || v.cid.to_string() != expected_cid
    {
        return Err("record MAC field mismatch".into());
    }
    Ok(())
}
use axum::http::HeaderMap;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL, Engine as _};
use ed25519_dalek::{Signer as _, SigningKey};
use p256::elliptic_curve::Generate;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const ALICE: &str = "did:plc:alice00000000000000000000";
const BOB: &str = "did:plc:bob0000000000000000000000";
const MALLORY: &str = "did:plc:mallory000000000000000000";
const CONV_ID: &str = "conv-cb45-01";
const GENERATION: u64 = 1;

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn mint_owner_es256_bearer(sk: &SigningKeyPair, iss: &str, aud: &str, lxm: &str) -> String {
    let now = now_secs();
    let hdr = BASE64URL.encode(
        serde_json::to_vec(&json!({
            "alg": "ES256",
            "typ": "at+jwt",
            "kid": "#atproto",
        }))
        .unwrap(),
    );
    let claims = BASE64URL.encode(
        serde_json::to_vec(&json!({
            "iss": iss,
            "aud": aud,
            "lxm": lxm,
            "iat": now,
            "exp": now + 60,
            "jti": uuid::Uuid::new_v4().to_string(),
        }))
        .unwrap(),
    );
    let signing_input = format!("{hdr}.{claims}");
    let p256_sig = sk.sign(signing_input.as_bytes()).unwrap();
    format!("{signing_input}.{}", BASE64URL.encode(p256_sig))
}

fn mint_owner_ed25519_bearer(sk: &SigningKey, iss: &str, aud: &str, lxm: &str) -> String {
    let now = now_secs();
    let hdr = BASE64URL.encode(
        serde_json::to_vec(&json!({
            "alg": "EdDSA",
            "typ": "at+jwt",
        }))
        .unwrap(),
    );
    let claims = BASE64URL.encode(
        serde_json::to_vec(&json!({
            "iss": iss,
            "aud": aud,
            "lxm": lxm,
            "iat": now,
            "exp": now + 60,
            "jti": uuid::Uuid::new_v4().to_string(),
        }))
        .unwrap(),
    );
    let signing_input = format!("{hdr}.{claims}");
    let sig = sk.sign(signing_input.as_bytes()).to_bytes();
    format!("{signing_input}.{}", BASE64URL.encode(sig))
}

fn to_reqwest_headers(map: &HeaderMap) -> reqwest::header::HeaderMap {
    let mut out = reqwest::header::HeaderMap::new();
    for (k, v) in map {
        let name = reqwest::header::HeaderName::from_bytes(k.as_str().as_bytes()).unwrap();
        let val = reqwest::header::HeaderValue::from_bytes(v.as_bytes()).unwrap();
        out.insert(name, val);
    }
    out
}

fn to_http_headers(map: &reqwest::header::HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (k, v) in map {
        let name = http::header::HeaderName::from_bytes(k.as_str().as_bytes()).unwrap();
        let val = http::header::HeaderValue::from_bytes(v.as_bytes()).unwrap();
        out.insert(name, val);
    }
    out
}

#[tokio::test]
async fn spacesd_capability_grant_credential_mint_and_verified_record_read_without_roster() {
    let server = SpacesdServer::start_ephemeral("", ":memory:")
        .await
        .expect("start ephemeral spacesd");
    let client = reqwest::Client::new();

    // Verify /.well-known/did.json parses cleanly with atproto-spaces DidDocument
    let did_doc_bytes = client
        .get(format!("{}/.well-known/did.json", server.base_url()))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let did_doc =
        SpaceDidDocument::from_json_bytes(&did_doc_bytes).expect("parse spacesd DID document");
    assert_eq!(did_doc.id.as_str(), server.service_did());
    let host_signing_key = extract_signing_key(&did_doc, "#atproto").expect("serves #atproto");
    let (_kem_id, host_kem) = extract_kem_key(&did_doc).expect("spacesd serves #atproto_kem");
    let spaces_ep = did_doc
        .service("#atproto_spaces", Some("AtprotoSpaces"))
        .unwrap()
        .service_endpoint
        .as_deref()
        .unwrap();
    assert!(
        atproto_spacesd::did_url::validate_service_endpoint_url(spaces_ep, false).is_err(),
        "loopback HTTP service endpoint must be rejected without explicit opt-in"
    );
    assert_eq!(
        atproto_spacesd::did_url::validate_service_endpoint_url(spaces_ep, true).unwrap(),
        server.base_url()
    );
    let host_ep = did_doc
        .service("#atproto_space_host", Some("AtprotoSpaceHost"))
        .unwrap()
        .service_endpoint
        .as_deref()
        .unwrap();
    assert!(
        atproto_spacesd::did_url::validate_service_endpoint_url(host_ep, false).is_err(),
        "loopback HTTP space host endpoint must be rejected without explicit opt-in"
    );
    assert_eq!(
        atproto_spacesd::did_url::validate_service_endpoint_url(host_ep, true).unwrap(),
        server.base_url()
    );

    let alice_sk = SigningKeyPair::generate_p256().unwrap();
    server
        .state()
        .register_owner_space_key(ALICE, verifying_key_for(&alice_sk));

    let space_uri =
        format!("at:space/{ALICE}/blue.catbird.partridge.conversation/{CONV_ID}-{GENERATION}");
    let gen_secret = [0x99u8; 32];
    let (_cap_sk, cap_pk) = derive_space_read_capability_keypair(&gen_secret, CONV_ID, GENERATION);
    let cap_pubkey_hex = hex::encode(cap_pk);

    // Owner registers capability (no member DID list anywhere!)
    let reg_jwt = mint_owner_es256_bearer(
        &alice_sk,
        ALICE,
        server.service_did(),
        "com.atproto.space.registerCapability",
    );
    let reg_resp = client
        .post(format!(
            "{}/xrpc/com.atproto.space.registerCapability",
            server.base_url()
        ))
        .header("X-Space-Owner-Did", ALICE)
        .bearer_auth(&reg_jwt)
        .json(&json!({
            "space": space_uri,
            "capPubkeyHex": cap_pubkey_hex,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_resp.status(), 200);

    // Owner writes encrypted opaque batch record
    let put_jwt = mint_owner_es256_bearer(
        &alice_sk,
        ALICE,
        server.service_did(),
        "com.atproto.space.putRecord",
    );
    let record_val = json!({
        "$type": "blue.catbird.partridge.batch",
        "ciphertext": "opaque-sealed-payload",
        "seq": 1
    });
    let put_resp = client
        .post(format!(
            "{}/xrpc/com.atproto.space.putRecord",
            server.base_url()
        ))
        .header("X-Space-Owner-Did", ALICE)
        .bearer_auth(&put_jwt)
        .json(&json!({
            "space": space_uri,
            "repo": ALICE,
            "collection": "blue.catbird.partridge.batch",
            "rkey": "3l2aaaaaaaaaa",
            "record": record_val,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(put_resp.status(), 200);
    let put_body: Value = put_resp.json().await.unwrap();
    let expected_cid = put_body["cid"].as_str().unwrap().to_string();

    // Restoring member Bob derives capability keypair from gen_secret and exchanges cap proof
    let (bob_cap_sk, _) = derive_space_read_capability_keypair(&gen_secret, CONV_ID, GENERATION);
    let now = now_secs();
    let cap_proof = mint_space_read_cap_jwt(
        &bob_cap_sk,
        &SpaceReadCapClaims {
            iss: BOB.to_string(),
            aud: server.service_did().to_string(),
            sub: space_uri.clone(),
            jti: "cap-grant-001".to_string(),
            iat: now,
            exp: now + 60,
        },
    )
    .unwrap();

    let bob_ephemeral = SigningKeyPair::generate_p256().unwrap();
    let bob_cnf_kid = bob_ephemeral.did_key().unwrap();
    let auth_resp = client
        .post(format!(
            "{}/xrpc/com.atproto.space.authorizeSpaceSync",
            server.base_url()
        ))
        .json(&json!({
            "space": space_uri,
            "credentialKey": bob_cnf_kid,
            "capabilityProof": cap_proof,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), 200);
    let auth_body: Value = auth_resp.json().await.unwrap();
    let cred_jwt = auth_body["credential"].as_str().unwrap().to_string();

    // Verify minted credential signature and claims against host DID document #atproto key
    let cred_parts: Vec<&str> = cred_jwt.split('.').collect();
    assert_eq!(cred_parts.len(), 3);
    let cred_sig = BASE64URL.decode(cred_parts[2]).unwrap();
    let cred_input = format!("{}.{}", cred_parts[0], cred_parts[1]);
    assert!(host_signing_key
        .verify(&cred_sig, cred_input.as_bytes(), "ES256")
        .unwrap());
    let cred_claims: Value =
        serde_json::from_slice(&BASE64URL.decode(cred_parts[1]).unwrap()).unwrap();
    assert_eq!(cred_claims["iss"], server.service_did());
    assert_eq!(cred_claims["sub"], space_uri);
    assert_eq!(cred_claims["cnf"]["kid"], bob_cnf_kid);

    // Verify getSpace exposes zero member list
    let pop_space = sign_pop(&bob_ephemeral, &cred_jwt, server.service_did());
    let space_resp = client
        .get(format!(
            "{}/xrpc/com.atproto.space.getSpace",
            server.base_url()
        ))
        .query(&[("space", space_uri.as_str())])
        .headers(to_reqwest_headers(&pop_space))
        .send()
        .await
        .unwrap();
    assert_eq!(space_resp.status(), 200);
    let space_json: Value = space_resp.json().await.unwrap();
    assert_eq!(space_json["space"], space_uri);
    assert_eq!(
        space_json["policy"]["$type"],
        "com.atproto.personalspace.policy"
    );
    assert!(space_json["policy"].get("members").is_none());

    // Verify listWriters with Accept-Signature commit MAC
    let encap_commit = encapsulate_p256(&host_kem).unwrap();
    let mut pop_writers = sign_pop(&bob_ephemeral, &cred_jwt, server.service_did());
    pop_writers.insert(
        "accept-signature",
        format_accept_signature(MacProfile::Commit, &encap_commit.key_share)
            .unwrap()
            .parse()
            .unwrap(),
    );
    let writers_resp = client
        .get(format!(
            "{}/xrpc/com.atproto.space.listWriters",
            server.base_url()
        ))
        .query(&[("space", space_uri.as_str())])
        .headers(to_reqwest_headers(&pop_writers))
        .send()
        .await
        .unwrap();
    assert_eq!(writers_resp.status(), 200);
    let writers_hdrs = to_http_headers(writers_resp.headers());
    let writers_json: Value = writers_resp.json().await.unwrap();
    assert_eq!(writers_json["repos"][0]["repo"], ALICE);
    let commit = &writers_json["commit"];
    let commit_data_b64 = commit["data"]["$bytes"].as_str().unwrap();
    let commit_data: [u8; 32] =
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, commit_data_b64)
            .unwrap()
            .try_into()
            .unwrap();
    verify_commit_mac_hdrs(
        &encap_commit.shared_secret,
        &encap_commit.key_share,
        &writers_hdrs,
        &space_uri,
        server.service_did(),
        commit["rev"].as_str().unwrap(),
        &commit_data,
    )
    .expect("commit MAC verifies");

    // Verify listRecords & getRecord with Accept-Signature record MAC
    let pop_list = sign_pop(&bob_ephemeral, &cred_jwt, server.service_did());
    let list_resp = client
        .get(format!(
            "{}/xrpc/com.atproto.space.listRecords",
            server.base_url()
        ))
        .query(&[("space", space_uri.as_str()), ("repo", ALICE)])
        .headers(to_reqwest_headers(&pop_list))
        .send()
        .await
        .unwrap();
    assert_eq!(list_resp.status(), 200);
    let list_json: Value = list_resp.json().await.unwrap();
    assert_eq!(list_json["records"].as_array().unwrap().len(), 1);
    assert_eq!(list_json["records"][0]["cid"], expected_cid);

    let encap_rec = encapsulate_p256(&host_kem).unwrap();
    let mut pop_get = sign_pop(&bob_ephemeral, &cred_jwt, server.service_did());
    pop_get.insert(
        "accept-signature",
        format_accept_signature(MacProfile::Record, &encap_rec.key_share)
            .unwrap()
            .parse()
            .unwrap(),
    );
    let get_resp = client
        .get(format!(
            "{}/xrpc/com.atproto.space.getRecord",
            server.base_url()
        ))
        .query(&[
            ("space", space_uri.as_str()),
            ("repo", ALICE),
            ("collection", "blue.catbird.partridge.batch"),
            ("rkey", "3l2aaaaaaaaaa"),
        ])
        .headers(to_reqwest_headers(&pop_get))
        .send()
        .await
        .unwrap();
    assert_eq!(get_resp.status(), 200);
    let rec_hdrs = to_http_headers(get_resp.headers());
    let get_json: Value = get_resp.json().await.unwrap();
    let expected_uri = format!("{space_uri}/{ALICE}/blue.catbird.partridge.batch/3l2aaaaaaaaaa");
    assert_eq!(get_json["uri"], expected_uri);
    assert_eq!(get_json["value"], record_val);
    verify_record_mac_hdrs(
        &encap_rec.shared_secret,
        &encap_rec.key_share,
        &rec_hdrs,
        &expected_uri,
        &expected_cid,
    )
    .expect("record MAC verifies");
    let _ = compute_dagcbor_cid;
}

#[tokio::test]
async fn spacesd_rejects_jti_replay_and_wrong_audience_or_space() {
    let server = SpacesdServer::start_ephemeral("", ":memory:")
        .await
        .unwrap();
    let client = reqwest::Client::new();

    let alice_sk = SigningKeyPair::generate_p256().unwrap();
    server
        .state()
        .register_owner_space_key(ALICE, verifying_key_for(&alice_sk));

    let space_a = format!("at:space/{ALICE}/blue.catbird.partridge.conversation/{CONV_ID}-1");
    let space_b = format!("at:space/{ALICE}/blue.catbird.partridge.conversation/{CONV_ID}-2");
    let (cap_sk, cap_pk) = derive_space_read_capability_keypair(&[0x55u8; 32], CONV_ID, 1);

    for space in [&space_a, &space_b] {
        let reg_jwt = mint_owner_es256_bearer(
            &alice_sk,
            ALICE,
            server.service_did(),
            "com.atproto.space.registerCapability",
        );
        let resp = client
            .post(format!(
                "{}/xrpc/com.atproto.space.registerCapability",
                server.base_url()
            ))
            .bearer_auth(&reg_jwt)
            .json(&json!({
                "space": space,
                "capPubkeyHex": hex::encode(cap_pk),
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    }

    let bob_eph = SigningKeyPair::generate_p256().unwrap();
    let bob_kid = bob_eph.did_key().unwrap();
    let now = now_secs();

    // (b) JTI replay rejection
    let cap_proof = mint_space_read_cap_jwt(
        &cap_sk,
        &SpaceReadCapClaims {
            iss: BOB.to_string(),
            aud: server.service_did().to_string(),
            sub: space_a.clone(),
            jti: "single-use-jti-1".to_string(),
            iat: now,
            exp: now + 60,
        },
    )
    .unwrap();
    let first = client
        .post(format!(
            "{}/xrpc/com.atproto.space.authorizeSpaceSync",
            server.base_url()
        ))
        .json(&json!({
            "space": space_a,
            "credentialKey": bob_kid,
            "capabilityProof": cap_proof,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), 200);
    let cred_for_a = first.json::<Value>().await.unwrap()["credential"]
        .as_str()
        .unwrap()
        .to_string();

    let replay = client
        .post(format!(
            "{}/xrpc/com.atproto.space.authorizeSpaceSync",
            server.base_url()
        ))
        .json(&json!({
            "space": space_a,
            "credentialKey": bob_kid,
            "capabilityProof": cap_proof,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), 401);

    // (c) Wrong audience DID rejected
    let wrong_aud = mint_space_read_cap_jwt(
        &cap_sk,
        &SpaceReadCapClaims {
            iss: BOB.to_string(),
            aud: "did:web:wrong-spaces.example".to_string(),
            sub: space_a.clone(),
            jti: "fresh-jti-wrong-aud".to_string(),
            iat: now,
            exp: now + 60,
        },
    )
    .unwrap();
    let resp_wrong_aud = client
        .post(format!(
            "{}/xrpc/com.atproto.space.authorizeSpaceSync",
            server.base_url()
        ))
        .json(&json!({
            "space": space_a,
            "credentialKey": bob_kid,
            "capabilityProof": wrong_aud,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_wrong_aud.status(), 401);

    // (c) Wrong space sub rejected
    let wrong_sub = mint_space_read_cap_jwt(
        &cap_sk,
        &SpaceReadCapClaims {
            iss: BOB.to_string(),
            aud: server.service_did().to_string(),
            sub: space_b.clone(),
            jti: "fresh-jti-wrong-sub".to_string(),
            iat: now,
            exp: now + 60,
        },
    )
    .unwrap();
    let resp_wrong_sub = client
        .post(format!(
            "{}/xrpc/com.atproto.space.authorizeSpaceSync",
            server.base_url()
        ))
        .json(&json!({
            "space": space_a,
            "credentialKey": bob_kid,
            "capabilityProof": wrong_sub,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_wrong_sub.status(), 401);

    // (c) Credential minted for space_a rejected when presenting against space_b
    let pop_a = sign_pop(&bob_eph, &cred_for_a, server.service_did());
    let wrong_space_read = client
        .get(format!(
            "{}/xrpc/com.atproto.space.getSpace",
            server.base_url()
        ))
        .query(&[("space", space_b.as_str())])
        .headers(to_reqwest_headers(&pop_a))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_space_read.status(), 403);
}

#[tokio::test]
async fn spacesd_owner_revocation_blocks_subsequent_sync_and_reads() {
    let server = SpacesdServer::start_ephemeral("", ":memory:")
        .await
        .unwrap();
    let client = reqwest::Client::new();

    // Test Ed25519 owner auth path as well!
    let alice_ed = SigningKey::from_bytes(&[0x77u8; 32]);
    server
        .state()
        .register_owner_ed25519_key(ALICE, alice_ed.verifying_key());

    let space_uri = format!("at:space/{ALICE}/blue.catbird.partridge.conversation/{CONV_ID}-1");
    let (cap_sk, cap_pk) = derive_space_read_capability_keypair(&[0x66u8; 32], CONV_ID, 1);

    let reg_jwt = mint_owner_ed25519_bearer(
        &alice_ed,
        ALICE,
        server.service_did(),
        "com.atproto.space.registerCapability",
    );
    let reg = client
        .post(format!(
            "{}/xrpc/com.atproto.space.registerCapability",
            server.base_url()
        ))
        .header("X-Space-Owner-Did", ALICE)
        .bearer_auth(&reg_jwt)
        .json(&json!({
            "space": space_uri,
            "capPubkeyHex": hex::encode(cap_pk),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg.status(), 200);

    let put_jwt = mint_owner_ed25519_bearer(
        &alice_ed,
        ALICE,
        server.service_did(),
        "com.atproto.space.putRecord",
    );
    let put = client
        .post(format!(
            "{}/xrpc/com.atproto.space.putRecord",
            server.base_url()
        ))
        .header("X-Space-Owner-Did", ALICE)
        .bearer_auth(&put_jwt)
        .json(&json!({
            "space": space_uri,
            "repo": ALICE,
            "collection": "blue.catbird.partridge.batch",
            "rkey": "3l2aaaaaaaaaa",
            "record": { "cipher": "abc" },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(put.status(), 200);

    let bob_eph = SigningKeyPair::generate_p256().unwrap();
    let bob_kid = bob_eph.did_key().unwrap();
    let now = now_secs();
    let cap_1 = mint_space_read_cap_jwt(
        &cap_sk,
        &SpaceReadCapClaims {
            iss: BOB.to_string(),
            aud: server.service_did().to_string(),
            sub: space_uri.clone(),
            jti: "before-revoke-1".to_string(),
            iat: now,
            exp: now + 60,
        },
    )
    .unwrap();
    let auth_1 = client
        .post(format!(
            "{}/xrpc/com.atproto.space.authorizeSpaceSync",
            server.base_url()
        ))
        .json(&json!({
            "space": space_uri,
            "credentialKey": bob_kid,
            "capabilityProof": cap_1,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(auth_1.status(), 200);
    let cred_jwt = auth_1.json::<Value>().await.unwrap()["credential"]
        .as_str()
        .unwrap()
        .to_string();

    // Confirm read succeeds before revocation
    let pop_before = sign_pop(&bob_eph, &cred_jwt, server.service_did());
    let ok_read = client
        .get(format!(
            "{}/xrpc/com.atproto.space.getRecord",
            server.base_url()
        ))
        .query(&[
            ("space", space_uri.as_str()),
            ("repo", ALICE),
            ("collection", "blue.catbird.partridge.batch"),
            ("rkey", "3l2aaaaaaaaaa"),
        ])
        .headers(to_reqwest_headers(&pop_before))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_read.status(), 200);

    // Owner revokes capability
    let rev_jwt = mint_owner_ed25519_bearer(
        &alice_ed,
        ALICE,
        server.service_did(),
        "com.atproto.space.revokeCapability",
    );
    let rev_resp = client
        .post(format!(
            "{}/xrpc/com.atproto.space.revokeCapability",
            server.base_url()
        ))
        .header("X-Space-Owner-Did", ALICE)
        .bearer_auth(&rev_jwt)
        .json(&json!({
            "space": space_uri,
            "capPubkeyHex": hex::encode(cap_pk),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rev_resp.status(), 200);

    // Previously minted credential is blocked on subsequent reads (401 CredentialRevoked)
    let pop_after = sign_pop(&bob_eph, &cred_jwt, server.service_did());
    let blocked_read = client
        .get(format!(
            "{}/xrpc/com.atproto.space.getRecord",
            server.base_url()
        ))
        .query(&[
            ("space", space_uri.as_str()),
            ("repo", ALICE),
            ("collection", "blue.catbird.partridge.batch"),
            ("rkey", "3l2aaaaaaaaaa"),
        ])
        .headers(to_reqwest_headers(&pop_after))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_read.status(), 401);

    // Future authorizeSpaceSync with the revoked capability fails 403
    let cap_2 = mint_space_read_cap_jwt(
        &cap_sk,
        &SpaceReadCapClaims {
            iss: BOB.to_string(),
            aud: server.service_did().to_string(),
            sub: space_uri.clone(),
            jti: "after-revoke-2".to_string(),
            iat: now,
            exp: now + 60,
        },
    )
    .unwrap();
    let blocked_auth = client
        .post(format!(
            "{}/xrpc/com.atproto.space.authorizeSpaceSync",
            server.base_url()
        ))
        .json(&json!({
            "space": space_uri,
            "credentialKey": bob_kid,
            "capabilityProof": cap_2,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_auth.status(), 403);
}

#[tokio::test]
async fn spacesd_rejects_non_owner_writes_capability_mutations_oversize_and_non_monotonic_rev() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let server = SpacesdServer::start_ephemeral("", tmp.path())
        .await
        .unwrap();
    let client = reqwest::Client::new();

    let alice_sk = SigningKeyPair::generate_p256().unwrap();
    let mallory_sk = SigningKeyPair::generate_p256().unwrap();
    server
        .state()
        .register_owner_space_key(ALICE, verifying_key_for(&alice_sk));
    server
        .state()
        .register_owner_space_key(MALLORY, verifying_key_for(&mallory_sk));

    let space_uri = format!("at:space/{ALICE}/blue.catbird.partridge.conversation/{CONV_ID}-1");
    let (_, cap_pk) = derive_space_read_capability_keypair(&[0x33u8; 32], CONV_ID, 1);

    // (e) Non-owner Mallory cannot register capability for Alice's space
    let mallory_reg = mint_owner_es256_bearer(
        &mallory_sk,
        MALLORY,
        server.service_did(),
        "com.atproto.space.registerCapability",
    );
    let r1 = client
        .post(format!(
            "{}/xrpc/com.atproto.space.registerCapability",
            server.base_url()
        ))
        .header("X-Space-Owner-Did", MALLORY)
        .bearer_auth(&mallory_reg)
        .json(&json!({
            "space": space_uri,
            "capPubkeyHex": hex::encode(cap_pk),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 403);

    // Spoofed X-Space-Owner-Did without matching Bearer signature is rejected
    let r2 = client
        .post(format!(
            "{}/xrpc/com.atproto.space.registerCapability",
            server.base_url()
        ))
        .header("X-Space-Owner-Did", ALICE)
        .bearer_auth(&mallory_reg)
        .json(&json!({
            "space": space_uri,
            "capPubkeyHex": hex::encode(cap_pk),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 401);

    // Unauthenticated X-Space-Owner-Did alone is rejected
    let r3 = client
        .post(format!(
            "{}/xrpc/com.atproto.space.putRecord",
            server.base_url()
        ))
        .header("X-Space-Owner-Did", ALICE)
        .json(&json!({
            "space": space_uri,
            "repo": ALICE,
            "collection": "blue.catbird.partridge.batch",
            "rkey": "3l2aaaaaaaaaa",
            "record": { "cipher": "abc" },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), 401);

    // Non-owner Mallory cannot putRecord or deleteRecord in Alice's space
    let mallory_put = mint_owner_es256_bearer(
        &mallory_sk,
        MALLORY,
        server.service_did(),
        "com.atproto.space.putRecord",
    );
    let r4 = client
        .post(format!(
            "{}/xrpc/com.atproto.space.putRecord",
            server.base_url()
        ))
        .bearer_auth(&mallory_put)
        .json(&json!({
            "space": space_uri,
            "repo": ALICE,
            "collection": "blue.catbird.partridge.batch",
            "rkey": "3l2aaaaaaaaaa",
            "record": { "cipher": "abc" },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r4.status(), 403);

    // Owner writes a record with explicit rev, then non-monotonic rev is rejected, then >1 MiB rejected
    let alice_put = mint_owner_es256_bearer(
        &alice_sk,
        ALICE,
        server.service_did(),
        "com.atproto.space.putRecord",
    );
    let r5 = client
        .post(format!(
            "{}/xrpc/com.atproto.space.putRecord",
            server.base_url()
        ))
        .bearer_auth(&alice_put)
        .json(&json!({
            "space": space_uri,
            "repo": ALICE,
            "collection": "blue.catbird.partridge.batch",
            "rkey": "3l2aaaaaaaaab",
            "record": { "cipher": "v1" },
            "rev": "3l2zzzzzzzzzz",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r5.status(), 200);

    let alice_put_2 = mint_owner_es256_bearer(
        &alice_sk,
        ALICE,
        server.service_did(),
        "com.atproto.space.putRecord",
    );
    let r6 = client
        .post(format!(
            "{}/xrpc/com.atproto.space.putRecord",
            server.base_url()
        ))
        .bearer_auth(&alice_put_2)
        .json(&json!({
            "space": space_uri,
            "repo": ALICE,
            "collection": "blue.catbird.partridge.batch",
            "rkey": "3l2aaaaaaaaac",
            "record": { "cipher": "v2" },
            "rev": "3l2aaaaaaaaaa",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r6.status(), 400);

    let oversize = "x".repeat(1_048_600);
    let alice_put_3 = mint_owner_es256_bearer(
        &alice_sk,
        ALICE,
        server.service_did(),
        "com.atproto.space.putRecord",
    );
    let r7 = client
        .post(format!(
            "{}/xrpc/com.atproto.space.putRecord",
            server.base_url()
        ))
        .bearer_auth(&alice_put_3)
        .json(&json!({
            "space": space_uri,
            "repo": ALICE,
            "collection": "blue.catbird.partridge.batch",
            "rkey": "3l2aaaaaaaaad",
            "record": { "cipher": oversize },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r7.status(), 400);

    // Owner can deleteRecord and subsequent owner-authorized credential read returns 404
    let alice_del = mint_owner_es256_bearer(
        &alice_sk,
        ALICE,
        server.service_did(),
        "com.atproto.space.deleteRecord",
    );
    let del_resp = client
        .post(format!(
            "{}/xrpc/com.atproto.space.deleteRecord",
            server.base_url()
        ))
        .bearer_auth(&alice_del)
        .json(&json!({
            "space": space_uri,
            "repo": ALICE,
            "collection": "blue.catbird.partridge.batch",
            "rkey": "3l2aaaaaaaaab",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(del_resp.status(), 200);

    // Owner delegation token works on authorizeSpaceSync too
    let alice_eph = SigningKeyPair::generate_p256().unwrap();
    let alice_kid = alice_eph.did_key().unwrap();
    let now = now_secs();
    let alice_did = Did::parse(ALICE).unwrap();
    let space_ref = SpaceRef::parse(&space_uri).unwrap();
    let del_jwt = mint_delegation_token(
        &alice_sk,
        &alice_did,
        &alice_did,
        &space_ref,
        now,
        now + 60,
        Some("owner-del-001"),
        Some("#atproto"),
    )
    .unwrap();
    let owner_sync = client
        .post(format!(
            "{}/xrpc/com.atproto.space.authorizeSpaceSync",
            server.base_url()
        ))
        .json(&json!({
            "space": space_uri,
            "credentialKey": alice_kid,
            "delegationToken": del_jwt,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(owner_sync.status(), 200);
    let owner_cred = owner_sync.json::<Value>().await.unwrap()["credential"]
        .as_str()
        .unwrap()
        .to_string();

    let pop = sign_pop(&alice_eph, &owner_cred, server.service_did());
    let deleted_get = client
        .get(format!(
            "{}/xrpc/com.atproto.space.getRecord",
            server.base_url()
        ))
        .query(&[
            ("space", space_uri.as_str()),
            ("repo", ALICE),
            ("collection", "blue.catbird.partridge.batch"),
            ("rkey", "3l2aaaaaaaaab"),
        ])
        .headers(to_reqwest_headers(&pop))
        .send()
        .await
        .unwrap();
    assert_eq!(deleted_get.status(), 404);

    // Also confirm pure `router(state)` construction works directly
    let state = Arc::new(SpacesdState::new("did:web:direct.example", ":memory:").unwrap());
    let _app = router(state);
}

#[tokio::test]
async fn spacesd_persists_records_and_capabilities_across_restart_and_resolves_did_web_owners() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let db_path = tmp.path().to_path_buf();

    // Stand up a tiny did:web identity server for Alice so spacesd resolves her key over HTTP
    let alice_sk = SigningKeyPair::generate_p256().unwrap();
    let alice_pk_multibase = multibase_for(&alice_sk);
    let id_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let id_addr = id_listener.local_addr().unwrap();
    let alice_did = format!("did:web:127.0.0.1%3A{}", id_addr.port());
    let alice_did_doc = json!({
        "id": alice_did,
        "verificationMethod": [{
            "id": format!("{alice_did}#atproto"),
            "type": "Multikey",
            "controller": alice_did,
            "publicKeyMultibase": alice_pk_multibase,
        }],
        "service": [],
    });
    let id_app = axum::Router::new().route(
        "/.well-known/did.json",
        axum::routing::get(move || {
            let doc = alice_did_doc.clone();
            async move { axum::Json(doc) }
        }),
    );
    let id_handle = tokio::spawn(async move {
        let _ = axum::serve(id_listener, id_app).await;
    });

    let space_uri = format!("at:space/{alice_did}/blue.catbird.partridge.conversation/{CONV_ID}-1");
    let (cap_sk, cap_pk) = derive_space_read_capability_keypair(&[0xaa; 32], CONV_ID, 1);
    let client = reqwest::Client::new();

    {
        let server1 = SpacesdServer::start_ephemeral("did:web:persist.example", &db_path)
            .await
            .unwrap();
        let reg_jwt = mint_owner_es256_bearer(
            &alice_sk,
            &alice_did,
            server1.service_did(),
            "com.atproto.space.registerCapability",
        );
        assert_eq!(
            client
                .post(format!(
                    "{}/xrpc/com.atproto.space.registerCapability",
                    server1.base_url()
                ))
                .bearer_auth(&reg_jwt)
                .json(&json!({
                    "space": space_uri,
                    "capPubkeyHex": hex::encode(cap_pk),
                }))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );

        let put_jwt = mint_owner_es256_bearer(
            &alice_sk,
            &alice_did,
            server1.service_did(),
            "com.atproto.space.putRecord",
        );
        assert_eq!(
            client
                .post(format!(
                    "{}/xrpc/com.atproto.space.putRecord",
                    server1.base_url()
                ))
                .bearer_auth(&put_jwt)
                .json(&json!({
                    "space": space_uri,
                    "repo": alice_did,
                    "collection": "blue.catbird.partridge.batch",
                    "rkey": "3l2aaaaaaaaaa",
                    "record": { "persisted": true },
                }))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        server1.shutdown().await;
    }

    // Restart on same SQLite file and verify capability + record survived
    let server2 = SpacesdServer::start_ephemeral("did:web:persist.example", &db_path)
        .await
        .unwrap();
    let bob_eph = SigningKeyPair::generate_p256().unwrap();
    let bob_kid = bob_eph.did_key().unwrap();
    let now = now_secs();
    let cap_proof = mint_space_read_cap_jwt(
        &cap_sk,
        &SpaceReadCapClaims {
            iss: BOB.to_string(),
            aud: server2.service_did().to_string(),
            sub: space_uri.clone(),
            jti: "persist-jti-1".to_string(),
            iat: now,
            exp: now + 60,
        },
    )
    .unwrap();
    let auth_resp = client
        .post(format!(
            "{}/xrpc/com.atproto.space.authorizeSpaceSync",
            server2.base_url()
        ))
        .json(&json!({
            "space": space_uri,
            "credentialKey": bob_kid,
            "capabilityProof": cap_proof,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), 200);
    let cred_jwt = auth_resp.json::<Value>().await.unwrap()["credential"]
        .as_str()
        .unwrap()
        .to_string();

    let pop = sign_pop(&bob_eph, &cred_jwt, server2.service_did());
    let get_resp = client
        .get(format!(
            "{}/xrpc/com.atproto.space.getRecord",
            server2.base_url()
        ))
        .query(&[
            ("space", space_uri.as_str()),
            ("repo", alice_did.as_str()),
            ("collection", "blue.catbird.partridge.batch"),
            ("rkey", "3l2aaaaaaaaaa"),
        ])
        .headers(to_reqwest_headers(&pop))
        .send()
        .await
        .unwrap();
    assert_eq!(get_resp.status(), 200);
    let body: Value = get_resp.json().await.unwrap();
    assert_eq!(body["value"], json!({ "persisted": true }));

    server2.shutdown().await;
    id_handle.abort();
}

fn mint_custom_es256_jwt(sk: &SigningKeyPair, header: Value, claims: Value) -> String {
    let hdr = BASE64URL.encode(serde_json::to_vec(&header).unwrap());
    let payload = BASE64URL.encode(serde_json::to_vec(&claims).unwrap());
    let signing_input = format!("{hdr}.{payload}");
    let p256_sig = sk.sign(signing_input.as_bytes()).unwrap();
    format!("{signing_input}.{}", BASE64URL.encode(p256_sig))
}

fn mint_custom_ed25519_jwt(sk: &SigningKey, header: Value, claims: Value) -> String {
    let hdr = BASE64URL.encode(serde_json::to_vec(&header).unwrap());
    let payload = BASE64URL.encode(serde_json::to_vec(&claims).unwrap());
    let signing_input = format!("{hdr}.{payload}");
    let sig = sk.sign(signing_input.as_bytes()).to_bytes();
    format!("{signing_input}.{}", BASE64URL.encode(sig))
}

#[tokio::test]
async fn spacesd_enforces_strict_owner_jwt_claims_and_jti_replay_across_mutating_endpoints() {
    let server = SpacesdServer::start_ephemeral("", ":memory:")
        .await
        .unwrap();
    let client = reqwest::Client::new();

    let alice_sk = SigningKeyPair::generate_p256().unwrap();
    server
        .state()
        .register_owner_space_key(ALICE, verifying_key_for(&alice_sk));

    let space_uri = format!("at:space/{ALICE}/blue.catbird.partridge.conversation/{CONV_ID}-1");
    let (_, cap_pk) = derive_space_read_capability_keypair(&[0x44u8; 32], CONV_ID, 1);
    let now = now_secs();
    let std_hdr = json!({ "alg": "ES256", "typ": "at+jwt", "kid": "#atproto" });

    // Missing lxm -> 401 InvalidToken
    let no_lxm = mint_custom_es256_jwt(
        &alice_sk,
        std_hdr.clone(),
        json!({
            "iss": ALICE,
            "aud": server.service_did(),
            "iat": now,
            "exp": now + 60,
            "jti": uuid::Uuid::new_v4().to_string(),
        }),
    );
    let resp = client
        .post(format!(
            "{}/xrpc/com.atproto.space.registerCapability",
            server.base_url()
        ))
        .bearer_auth(&no_lxm)
        .json(&json!({ "space": space_uri, "capPubkeyHex": hex::encode(cap_pk) }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    assert_eq!(resp.json::<Value>().await.unwrap()["error"], "InvalidToken");

    // Wrong lxm -> 401 InvalidToken
    let wrong_lxm = mint_owner_es256_bearer(
        &alice_sk,
        ALICE,
        server.service_did(),
        "com.atproto.space.putRecord",
    );
    let resp = client
        .post(format!(
            "{}/xrpc/com.atproto.space.registerCapability",
            server.base_url()
        ))
        .bearer_auth(&wrong_lxm)
        .json(&json!({ "space": space_uri, "capPubkeyHex": hex::encode(cap_pk) }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    assert_eq!(resp.json::<Value>().await.unwrap()["error"], "InvalidToken");

    // Missing jti -> 401 InvalidToken
    let no_jti = mint_custom_es256_jwt(
        &alice_sk,
        std_hdr.clone(),
        json!({
            "iss": ALICE,
            "aud": server.service_did(),
            "lxm": "com.atproto.space.registerCapability",
            "iat": now,
            "exp": now + 60,
        }),
    );
    let resp = client
        .post(format!(
            "{}/xrpc/com.atproto.space.registerCapability",
            server.base_url()
        ))
        .bearer_auth(&no_jti)
        .json(&json!({ "space": space_uri, "capPubkeyHex": hex::encode(cap_pk) }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    assert_eq!(resp.json::<Value>().await.unwrap()["error"], "InvalidToken");

    // Lifetime > 60s -> 401 InvalidToken
    let too_long = mint_custom_es256_jwt(
        &alice_sk,
        std_hdr.clone(),
        json!({
            "iss": ALICE,
            "aud": server.service_did(),
            "lxm": "com.atproto.space.registerCapability",
            "iat": now,
            "exp": now + 61,
            "jti": uuid::Uuid::new_v4().to_string(),
        }),
    );
    let resp = client
        .post(format!(
            "{}/xrpc/com.atproto.space.registerCapability",
            server.base_url()
        ))
        .bearer_auth(&too_long)
        .json(&json!({ "space": space_uri, "capPubkeyHex": hex::encode(cap_pk) }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    assert_eq!(resp.json::<Value>().await.unwrap()["error"], "InvalidToken");

    // iat beyond allowed clock skew -> 401 InvalidToken
    let future_iat = mint_custom_es256_jwt(
        &alice_sk,
        std_hdr.clone(),
        json!({
            "iss": ALICE,
            "aud": server.service_did(),
            "lxm": "com.atproto.space.registerCapability",
            "iat": now + 45,
            "exp": now + 90,
            "jti": uuid::Uuid::new_v4().to_string(),
        }),
    );
    let resp = client
        .post(format!(
            "{}/xrpc/com.atproto.space.registerCapability",
            server.base_url()
        ))
        .bearer_auth(&future_iat)
        .json(&json!({ "space": space_uri, "capPubkeyHex": hex::encode(cap_pk) }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    assert_eq!(resp.json::<Value>().await.unwrap()["error"], "InvalidToken");

    // Replay protection across registerCapability, putRecord, deleteRecord, revokeCapability, authorizeSpaceSync
    let reg_jwt = mint_owner_es256_bearer(
        &alice_sk,
        ALICE,
        server.service_did(),
        "com.atproto.space.registerCapability",
    );
    let reg_body = json!({ "space": space_uri, "capPubkeyHex": hex::encode(cap_pk) });
    assert_eq!(
        client
            .post(format!(
                "{}/xrpc/com.atproto.space.registerCapability",
                server.base_url()
            ))
            .bearer_auth(&reg_jwt)
            .json(&reg_body)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .post(format!(
                "{}/xrpc/com.atproto.space.registerCapability",
                server.base_url()
            ))
            .bearer_auth(&reg_jwt)
            .json(&reg_body)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    let put_jwt = mint_owner_es256_bearer(
        &alice_sk,
        ALICE,
        server.service_did(),
        "com.atproto.space.putRecord",
    );
    let put_body = json!({
        "space": space_uri,
        "repo": ALICE,
        "collection": "blue.catbird.partridge.batch",
        "rkey": "3l2aaaaaaaaaa",
        "record": { "cipher": "v1" },
    });
    assert_eq!(
        client
            .post(format!(
                "{}/xrpc/com.atproto.space.putRecord",
                server.base_url()
            ))
            .bearer_auth(&put_jwt)
            .json(&put_body)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .post(format!(
                "{}/xrpc/com.atproto.space.putRecord",
                server.base_url()
            ))
            .bearer_auth(&put_jwt)
            .json(&put_body)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    let del_jwt = mint_owner_es256_bearer(
        &alice_sk,
        ALICE,
        server.service_did(),
        "com.atproto.space.deleteRecord",
    );
    let del_body = json!({
        "space": space_uri,
        "repo": ALICE,
        "collection": "blue.catbird.partridge.batch",
        "rkey": "3l2aaaaaaaaaa",
    });
    assert_eq!(
        client
            .post(format!(
                "{}/xrpc/com.atproto.space.deleteRecord",
                server.base_url()
            ))
            .bearer_auth(&del_jwt)
            .json(&del_body)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .post(format!(
                "{}/xrpc/com.atproto.space.deleteRecord",
                server.base_url()
            ))
            .bearer_auth(&del_jwt)
            .json(&del_body)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    let rev_jwt = mint_owner_es256_bearer(
        &alice_sk,
        ALICE,
        server.service_did(),
        "com.atproto.space.revokeCapability",
    );
    assert_eq!(
        client
            .post(format!(
                "{}/xrpc/com.atproto.space.revokeCapability",
                server.base_url()
            ))
            .bearer_auth(&rev_jwt)
            .json(&reg_body)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .post(format!(
                "{}/xrpc/com.atproto.space.revokeCapability",
                server.base_url()
            ))
            .bearer_auth(&rev_jwt)
            .json(&reg_body)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    let alice_eph = SigningKeyPair::generate_p256().unwrap();
    let alice_kid = alice_eph.did_key().unwrap();
    let sync_jwt = mint_owner_es256_bearer(
        &alice_sk,
        ALICE,
        server.service_did(),
        "com.atproto.space.authorizeSpaceSync",
    );
    let sync_body = json!({
        "space": space_uri,
        "credentialKey": alice_kid,
    });
    assert_eq!(
        client
            .post(format!(
                "{}/xrpc/com.atproto.space.authorizeSpaceSync",
                server.base_url()
            ))
            .bearer_auth(&sync_jwt)
            .json(&sync_body)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .post(format!(
                "{}/xrpc/com.atproto.space.authorizeSpaceSync",
                server.base_url()
            ))
            .bearer_auth(&sync_jwt)
            .json(&sync_body)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
}

#[tokio::test]
async fn spacesd_enforces_did_document_auth_key_filtering_and_kid_matching() {
    let auth_ref_sk = SigningKey::from_bytes(&[0x11u8; 32]);
    let auth_embed_sk = SigningKey::from_bytes(&[0x22u8; 32]);
    let unauth_sk = SigningKey::from_bytes(&[0x33u8; 32]);

    let encode_ed_mb = |sk: &SigningKey| -> String {
        let mut raw = Vec::with_capacity(34);
        raw.extend_from_slice(&[0xed, 0x01]);
        raw.extend_from_slice(sk.verifying_key().as_bytes());
        multibase::encode(multibase::Base::Base58Btc, raw)
    };

    let id_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let id_addr = id_listener.local_addr().unwrap();
    let alice_did = format!("did:web:127.0.0.1%3A{}", id_addr.port());
    let alice_did_doc = json!({
        "id": alice_did,
        "verificationMethod": [
            {
                "id": format!("{alice_did}#auth-ed"),
                "type": "Multikey",
                "controller": alice_did,
                "publicKeyMultibase": encode_ed_mb(&auth_ref_sk),
            },
            {
                "id": format!("{alice_did}#other-ed"),
                "type": "Multikey",
                "controller": alice_did,
                "publicKeyMultibase": encode_ed_mb(&unauth_sk),
            }
        ],
        "authentication": [
            format!("{alice_did}#auth-ed"),
            {
                "id": format!("{alice_did}#embed-auth"),
                "type": "Multikey",
                "controller": alice_did,
                "publicKeyMultibase": encode_ed_mb(&auth_embed_sk),
            }
        ],
        "service": [],
    });
    let id_app = axum::Router::new().route(
        "/.well-known/did.json",
        axum::routing::get(move || {
            let doc = alice_did_doc.clone();
            async move { axum::Json(doc) }
        }),
    );
    let id_handle = tokio::spawn(async move {
        let _ = axum::serve(id_listener, id_app).await;
    });

    let server = SpacesdServer::start_ephemeral("", ":memory:")
        .await
        .unwrap();
    let client = reqwest::Client::new();
    let space_uri = format!("at:space/{alice_did}/blue.catbird.partridge.conversation/{CONV_ID}-1");
    let (_, cap_pk) = derive_space_read_capability_keypair(&[0xab; 32], CONV_ID, 1);
    let cap_body = json!({ "space": space_uri, "capPubkeyHex": hex::encode(cap_pk) });
    let now = now_secs();

    // Key outside #atproto and authentication is rejected (even without kid)
    let unauth_jwt = mint_custom_ed25519_jwt(
        &unauth_sk,
        json!({ "alg": "EdDSA", "typ": "at+jwt" }),
        json!({
            "iss": alice_did,
            "aud": server.service_did(),
            "lxm": "com.atproto.space.registerCapability",
            "iat": now,
            "exp": now + 60,
            "jti": uuid::Uuid::new_v4().to_string(),
        }),
    );
    assert_eq!(
        client
            .post(format!(
                "{}/xrpc/com.atproto.space.registerCapability",
                server.base_url()
            ))
            .bearer_auth(&unauth_jwt)
            .json(&cap_body)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // Authorized key with mismatched kid is rejected
    let wrong_kid_jwt = mint_custom_ed25519_jwt(
        &auth_ref_sk,
        json!({ "alg": "EdDSA", "typ": "at+jwt", "kid": "#embed-auth" }),
        json!({
            "iss": alice_did,
            "aud": server.service_did(),
            "lxm": "com.atproto.space.registerCapability",
            "iat": now,
            "exp": now + 60,
            "jti": uuid::Uuid::new_v4().to_string(),
        }),
    );
    assert_eq!(
        client
            .post(format!(
                "{}/xrpc/com.atproto.space.registerCapability",
                server.base_url()
            ))
            .bearer_auth(&wrong_kid_jwt)
            .json(&cap_body)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // Authorized key with matching fragment kid succeeds
    let matching_kid_jwt = mint_custom_ed25519_jwt(
        &auth_ref_sk,
        json!({ "alg": "EdDSA", "typ": "at+jwt", "kid": "#auth-ed" }),
        json!({
            "iss": alice_did,
            "aud": server.service_did(),
            "lxm": "com.atproto.space.registerCapability",
            "iat": now,
            "exp": now + 60,
            "jti": uuid::Uuid::new_v4().to_string(),
        }),
    );
    assert_eq!(
        client
            .post(format!(
                "{}/xrpc/com.atproto.space.registerCapability",
                server.base_url()
            ))
            .bearer_auth(&matching_kid_jwt)
            .json(&cap_body)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // Embedded authentication key with full DID#fragment kid succeeds
    let embed_kid_jwt = mint_custom_ed25519_jwt(
        &auth_embed_sk,
        json!({ "alg": "EdDSA", "typ": "at+jwt", "kid": format!("{alice_did}#embed-auth") }),
        json!({
            "iss": alice_did,
            "aud": server.service_did(),
            "lxm": "com.atproto.space.putRecord",
            "iat": now,
            "exp": now + 60,
            "jti": uuid::Uuid::new_v4().to_string(),
        }),
    );
    assert_eq!(
        client
            .post(format!(
                "{}/xrpc/com.atproto.space.putRecord",
                server.base_url()
            ))
            .bearer_auth(&embed_kid_jwt)
            .json(&json!({
                "space": space_uri,
                "repo": alice_did,
                "collection": "blue.catbird.partridge.batch",
                "rkey": "3l2aaaaaaaaaa",
                "record": { "ok": true },
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    server.shutdown().await;
    id_handle.abort();
}

#[tokio::test]
async fn spacesd_persists_credential_revocation_and_fails_closed_across_restart_with_keys() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let db_path = tmp.path().to_path_buf();
    let service_did = "did:web:persistent-keys.example";
    let signing_key = SigningKeyPair::generate_p256().unwrap();
    let kem_key = P256SecretKey::generate();
    let alice_sk = SigningKeyPair::generate_p256().unwrap();
    let space_uri = format!("at:space/{ALICE}/blue.catbird.partridge.conversation/{CONV_ID}-1");
    let (cap_sk, cap_pk) = derive_space_read_capability_keypair(&[0xcd; 32], CONV_ID, 1);
    let client = reqwest::Client::new();

    let bob_eph = SigningKeyPair::generate_p256().unwrap();
    let bob_kid = bob_eph.did_key().unwrap();
    let alice_eph = SigningKeyPair::generate_p256().unwrap();
    let alice_kid = alice_eph.did_key().unwrap();

    // Start first daemon instance with persistent keys
    let (bob_cred_jwt, alice_cred_jwt) = {
        let state1 = Arc::new(
            SpacesdState::with_keys(service_did, signing_key.clone(), kem_key.clone(), &db_path)
                .unwrap(),
        );
        state1.register_owner_space_key(ALICE, verifying_key_for(&alice_sk));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router(state1))
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await;
        });

        let reg_jwt = mint_owner_es256_bearer(
            &alice_sk,
            ALICE,
            service_did,
            "com.atproto.space.registerCapability",
        );
        assert_eq!(
            client
                .post(format!(
                    "{base_url}/xrpc/com.atproto.space.registerCapability"
                ))
                .bearer_auth(&reg_jwt)
                .json(&json!({ "space": space_uri, "capPubkeyHex": hex::encode(cap_pk) }))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );

        let put_jwt =
            mint_owner_es256_bearer(&alice_sk, ALICE, service_did, "com.atproto.space.putRecord");
        assert_eq!(
            client
                .post(format!("{base_url}/xrpc/com.atproto.space.putRecord"))
                .bearer_auth(&put_jwt)
                .json(&json!({
                    "space": space_uri,
                    "repo": ALICE,
                    "collection": "blue.catbird.partridge.batch",
                    "rkey": "3l2aaaaaaaaaa",
                    "record": { "secret": "payload" },
                }))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );

        // Mint capability-backed credential for Bob
        let now = now_secs();
        let cap_proof = mint_space_read_cap_jwt(
            &cap_sk,
            &SpaceReadCapClaims {
                iss: BOB.to_string(),
                aud: service_did.to_string(),
                sub: space_uri.clone(),
                jti: "cap-before-restart-1".to_string(),
                iat: now,
                exp: now + 60,
            },
        )
        .unwrap();
        let bob_auth = client
            .post(format!(
                "{base_url}/xrpc/com.atproto.space.authorizeSpaceSync"
            ))
            .json(&json!({
                "space": space_uri,
                "credentialKey": bob_kid,
                "capabilityProof": cap_proof,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bob_auth.status(), 200);
        let bob_cred = bob_auth.json::<Value>().await.unwrap()["credential"]
            .as_str()
            .unwrap()
            .to_string();

        // Mint owner-issued credential for Alice
        let alice_sync_jwt = mint_owner_es256_bearer(
            &alice_sk,
            ALICE,
            service_did,
            "com.atproto.space.authorizeSpaceSync",
        );
        let alice_auth = client
            .post(format!(
                "{base_url}/xrpc/com.atproto.space.authorizeSpaceSync"
            ))
            .bearer_auth(&alice_sync_jwt)
            .json(&json!({
                "space": space_uri,
                "credentialKey": alice_kid,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(alice_auth.status(), 200);
        let alice_cred = alice_auth.json::<Value>().await.unwrap()["credential"]
            .as_str()
            .unwrap()
            .to_string();

        // Revoke Bob's capability before restart
        let rev_jwt = mint_owner_es256_bearer(
            &alice_sk,
            ALICE,
            service_did,
            "com.atproto.space.revokeCapability",
        );
        assert_eq!(
            client
                .post(format!(
                    "{base_url}/xrpc/com.atproto.space.revokeCapability"
                ))
                .bearer_auth(&rev_jwt)
                .json(&json!({ "space": space_uri, "capPubkeyHex": hex::encode(cap_pk) }))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );

        let _ = tx.send(());
        let _ = handle.await;
        (bob_cred, alice_cred)
    };

    // Restart daemon with the SAME persistent signing key and SQLite file
    let state2 = Arc::new(
        SpacesdState::with_keys(service_did, signing_key.clone(), kem_key, &db_path).unwrap(),
    );
    let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let base_url2 = format!("http://{addr2}");
    let (tx2, rx2) = tokio::sync::oneshot::channel::<()>();
    let handle2 = tokio::spawn(async move {
        let _ = axum::serve(listener2, router(state2))
            .with_graceful_shutdown(async move {
                let _ = rx2.await;
            })
            .await;
    });

    // Bob's previously issued capability-backed credential fails with 401 CredentialRevoked
    let bob_pop = sign_pop(&bob_eph, &bob_cred_jwt, service_did);
    let bob_read = client
        .get(format!("{base_url2}/xrpc/com.atproto.space.getRecord"))
        .query(&[
            ("space", space_uri.as_str()),
            ("repo", ALICE),
            ("collection", "blue.catbird.partridge.batch"),
            ("rkey", "3l2aaaaaaaaaa"),
        ])
        .headers(to_reqwest_headers(&bob_pop))
        .send()
        .await
        .unwrap();
    assert_eq!(bob_read.status(), 401);
    assert_eq!(
        bob_read.json::<Value>().await.unwrap()["error"],
        "CredentialRevoked"
    );

    // Alice's owner-issued credential (stored with NULL cap_pubkey_hex) still works after restart
    let alice_pop = sign_pop(&alice_eph, &alice_cred_jwt, service_did);
    let alice_read = client
        .get(format!("{base_url2}/xrpc/com.atproto.space.getRecord"))
        .query(&[
            ("space", space_uri.as_str()),
            ("repo", ALICE),
            ("collection", "blue.catbird.partridge.batch"),
            ("rkey", "3l2aaaaaaaaaa"),
        ])
        .headers(to_reqwest_headers(&alice_pop))
        .send()
        .await
        .unwrap();
    assert_eq!(alice_read.status(), 200);

    // Unknown cred_jti minted out-of-band with the same signing key fails closed with 401 CredentialRevoked
    let now_i64 = now_secs();
    let svc_did = Did::parse(service_did).unwrap();
    let sp_ref = SpaceRef::parse(&space_uri).unwrap();
    let unknown_cred = mint_credential_token(
        &signing_key,
        &svc_did,
        &sp_ref,
        &bob_kid,
        now_i64,
        now_i64 + 600,
        Some("unknown-unbound-jti"),
        Some("#atproto"),
    )
    .unwrap();
    let unknown_pop = sign_pop(&bob_eph, &unknown_cred, service_did);
    let unknown_read = client
        .get(format!("{base_url2}/xrpc/com.atproto.space.getRecord"))
        .query(&[
            ("space", space_uri.as_str()),
            ("repo", ALICE),
            ("collection", "blue.catbird.partridge.batch"),
            ("rkey", "3l2aaaaaaaaaa"),
        ])
        .headers(to_reqwest_headers(&unknown_pop))
        .send()
        .await
        .unwrap();
    assert_eq!(unknown_read.status(), 401);
    assert_eq!(
        unknown_read.json::<Value>().await.unwrap()["error"],
        "CredentialRevoked"
    );

    let _ = tx2.send(());
    let _ = handle2.await;
}

#[tokio::test]
async fn spacesd_rejects_did_web_http_redirects_without_following_location() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_clone = Arc::clone(&target_hits);
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_app = axum::Router::new().route(
        "/.well-known/did.json",
        axum::routing::get(move || {
            let hits = Arc::clone(&target_hits_clone);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                axum::Json(json!({ "id": "did:web:target.example" }))
            }
        }),
    );
    let target_handle = tokio::spawn(async move {
        let _ = axum::serve(target_listener, target_app).await;
    });

    let redirect_hits = Arc::new(AtomicUsize::new(0));
    let redirect_hits_clone = Arc::clone(&redirect_hits);
    let redirect_location = format!("http://{target_addr}/.well-known/did.json");
    let redirect_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirect_addr = redirect_listener.local_addr().unwrap();
    let redirect_app = axum::Router::new().route(
        "/.well-known/did.json",
        axum::routing::get(move || {
            let hits = Arc::clone(&redirect_hits_clone);
            let loc = redirect_location.clone();
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                (
                    axum::http::StatusCode::FOUND,
                    [(axum::http::header::LOCATION, loc)],
                )
            }
        }),
    );
    let redirect_handle = tokio::spawn(async move {
        let _ = axum::serve(redirect_listener, redirect_app).await;
    });

    let server = SpacesdServer::start_ephemeral("", ":memory:")
        .await
        .unwrap();
    let client = reqwest::Client::new();
    let owner_did = format!("did:web:127.0.0.1%3A{}", redirect_addr.port());
    let sk = SigningKeyPair::generate_p256().unwrap();
    let jwt = mint_owner_es256_bearer(
        &sk,
        &owner_did,
        server.service_did(),
        "com.atproto.space.registerCapability",
    );

    let resp = client
        .post(format!(
            "{}/xrpc/com.atproto.space.registerCapability",
            server.base_url()
        ))
        .bearer_auth(&jwt)
        .json(&json!({
            "space": format!("at:space/{owner_did}/blue.catbird.partridge.conversation/{CONV_ID}-1"),
            "capPubkeyHex": hex::encode([0x11u8; 32]),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    assert_eq!(redirect_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "redirect Location target must never be contacted"
    );

    server.shutdown().await;
    redirect_handle.abort();
    target_handle.abort();
}

#[tokio::test]
async fn spacesd_aborts_oversized_streaming_did_document_without_buffering_full_payload() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let chunks_written = Arc::new(AtomicUsize::new(0));
    let chunks_written_clone = Arc::clone(&chunks_written);
    let stream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stream_addr = stream_listener.local_addr().unwrap();
    let total_chunks: usize = 512; // 512 * 16 KiB = 8 MiB

    let stream_handle = tokio::spawn(async move {
        if let Ok((mut socket, _)) = stream_listener.accept().await {
            let mut req_buf = [0u8; 2048];
            let _ = socket.read(&mut req_buf).await;
            let header = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            if socket.write_all(header).await.is_err() {
                return;
            }
            let chunk_payload = vec![b'a'; 16 * 1024];
            let chunk_header = format!("{:x}\r\n", chunk_payload.len());
            for _ in 0..total_chunks {
                if socket.write_all(chunk_header.as_bytes()).await.is_err()
                    || socket.write_all(&chunk_payload).await.is_err()
                    || socket.write_all(b"\r\n").await.is_err()
                    || socket.flush().await.is_err()
                {
                    break;
                }
                chunks_written_clone.fetch_add(1, Ordering::SeqCst);
                tokio::task::yield_now().await;
            }
        }
    });

    let server = SpacesdServer::start_ephemeral("", ":memory:")
        .await
        .unwrap();
    let client = reqwest::Client::new();
    let owner_did = format!("did:web:127.0.0.1%3A{}", stream_addr.port());
    let sk = SigningKeyPair::generate_p256().unwrap();
    let jwt = mint_owner_es256_bearer(
        &sk,
        &owner_did,
        server.service_did(),
        "com.atproto.space.registerCapability",
    );

    let resp = client
        .post(format!(
            "{}/xrpc/com.atproto.space.registerCapability",
            server.base_url()
        ))
        .bearer_auth(&jwt)
        .json(&json!({
            "space": format!("at:space/{owner_did}/blue.catbird.partridge.conversation/{CONV_ID}-1"),
            "capPubkeyHex": hex::encode([0x22u8; 32]),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);

    let written = chunks_written.load(Ordering::SeqCst);
    assert!(
        written < total_chunks,
        "stream should abort early instead of sending all {total_chunks} chunks (wrote {written})"
    );

    server.shutdown().await;
    stream_handle.abort();
}

#[tokio::test]
async fn spacesd_limits_unauthenticated_invalid_signature_to_single_did_fetch_on_cache_miss() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let real_owner_sk = SigningKeyPair::generate_p256().unwrap();
    let forged_sk = SigningKeyPair::generate_p256().unwrap();
    let real_pk_multibase = multibase_for(&real_owner_sk);

    let fetch_count = Arc::new(AtomicUsize::new(0));
    let fetch_count_clone = Arc::clone(&fetch_count);
    let id_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let id_addr = id_listener.local_addr().unwrap();
    let owner_did = format!("did:web:127.0.0.1%3A{}", id_addr.port());
    let did_doc = json!({
        "id": owner_did,
        "verificationMethod": [{
            "id": format!("{owner_did}#atproto"),
            "type": "Multikey",
            "controller": owner_did,
            "publicKeyMultibase": real_pk_multibase,
        }],
        "service": [],
    });
    let id_app = axum::Router::new().route(
        "/.well-known/did.json",
        axum::routing::get(move || {
            let count = Arc::clone(&fetch_count_clone);
            let doc = did_doc.clone();
            async move {
                count.fetch_add(1, Ordering::SeqCst);
                axum::Json(doc)
            }
        }),
    );
    let id_handle = tokio::spawn(async move {
        let _ = axum::serve(id_listener, id_app).await;
    });

    let server = SpacesdServer::start_ephemeral("", ":memory:")
        .await
        .unwrap();
    let client = reqwest::Client::new();
    let forged_jwt = mint_owner_es256_bearer(
        &forged_sk,
        &owner_did,
        server.service_did(),
        "com.atproto.space.registerCapability",
    );

    // First forged request (cache miss): must trigger at most 1 outbound DID fetch.
    let resp1 = client
        .post(format!(
            "{}/xrpc/com.atproto.space.registerCapability",
            server.base_url()
        ))
        .bearer_auth(&forged_jwt)
        .json(&json!({
            "space": format!("at:space/{owner_did}/blue.catbird.partridge.conversation/{CONV_ID}-1"),
            "capPubkeyHex": hex::encode([0x33u8; 32]),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp1.status(), 401);
    assert_eq!(
        fetch_count.load(Ordering::SeqCst),
        1,
        "cache miss with invalid signature must perform at most one DID fetch"
    );

    // Immediate second forged request (within cooldown): must perform 0 additional fetches.
    let resp2 = client
        .post(format!(
            "{}/xrpc/com.atproto.space.registerCapability",
            server.base_url()
        ))
        .bearer_auth(&forged_jwt)
        .json(&json!({
            "space": format!("at:space/{owner_did}/blue.catbird.partridge.conversation/{CONV_ID}-1"),
            "capPubkeyHex": hex::encode([0x33u8; 32]),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.status(), 401);
    assert_eq!(
        fetch_count.load(Ordering::SeqCst),
        1,
        "repeated invalid signature within cooldown must not refetch"
    );

    server.shutdown().await;
    id_handle.abort();
}

#[tokio::test]
async fn spacesd_blocks_loopback_did_web_by_default() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let id_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let id_addr = id_listener.local_addr().unwrap();
    let id_app = axum::Router::new().route(
        "/.well-known/did.json",
        axum::routing::get(move || {
            let hits = Arc::clone(&hits_clone);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                axum::Json(json!({ "id": "did:web:blocked" }))
            }
        }),
    );
    let id_handle = tokio::spawn(async move {
        let _ = axum::serve(id_listener, id_app).await;
    });

    // Default SpacesdState has allow_insecure_http_did_web = false.
    let state = Arc::new(SpacesdState::new("did:web:prod.example", ":memory:").unwrap());
    let app_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app_addr = app_listener.local_addr().unwrap();
    let app_handle = tokio::spawn(async move {
        let _ = axum::serve(app_listener, router(state)).await;
    });

    let client = reqwest::Client::new();
    let owner_did = format!("did:web:127.0.0.1%3A{}", id_addr.port());
    let sk = SigningKeyPair::generate_p256().unwrap();
    let jwt = mint_owner_es256_bearer(
        &sk,
        &owner_did,
        "did:web:prod.example",
        "com.atproto.space.registerCapability",
    );

    let resp = client
        .post(format!(
            "http://{app_addr}/xrpc/com.atproto.space.registerCapability"
        ))
        .bearer_auth(&jwt)
        .json(&json!({
            "space": format!("at:space/{owner_did}/blue.catbird.partridge.conversation/{CONV_ID}-1"),
            "capPubkeyHex": hex::encode([0x44u8; 32]),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "loopback did:web target must not be contacted when allow_insecure_http_did_web is false"
    );

    app_handle.abort();
    id_handle.abort();
}

#[tokio::test]
async fn spacesd_sql_pagination_exclude_values_and_commitments_across_lifecycle() {
    let server = SpacesdServer::start_ephemeral("", ":memory:")
        .await
        .unwrap();
    let client = reqwest::Client::new();

    let did_doc_bytes = client
        .get(format!("{}/.well-known/did.json", server.base_url()))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let did_doc = SpaceDidDocument::from_json_bytes(&did_doc_bytes).unwrap();
    let (_, host_kem) = extract_kem_key(&did_doc).unwrap();

    let alice_sk = SigningKeyPair::generate_p256().unwrap();
    server
        .state()
        .register_owner_space_key(ALICE, verifying_key_for(&alice_sk));

    let space_uri = format!("at:space/{ALICE}/blue.catbird.partridge.conversation/{CONV_ID}-page");
    let (cap_sk, cap_pk) = derive_space_read_capability_keypair(&[0x42u8; 32], CONV_ID, 7);

    let reg_jwt = mint_owner_es256_bearer(
        &alice_sk,
        ALICE,
        server.service_did(),
        "com.atproto.space.registerCapability",
    );
    assert_eq!(
        client
            .post(format!(
                "{}/xrpc/com.atproto.space.registerCapability",
                server.base_url()
            ))
            .bearer_auth(&reg_jwt)
            .json(&json!({
                "space": space_uri,
                "capPubkeyHex": hex::encode(cap_pk),
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    let put_record = |col: &'static str, rkey: &'static str, seq: i64| {
        let client = client.clone();
        let base = server.base_url().to_string();
        let jwt = mint_owner_es256_bearer(
            &alice_sk,
            ALICE,
            server.service_did(),
            "com.atproto.space.putRecord",
        );
        let space = space_uri.clone();
        async move {
            let resp = client
                .post(format!("{base}/xrpc/com.atproto.space.putRecord"))
                .bearer_auth(&jwt)
                .json(&json!({
                    "space": space,
                    "repo": ALICE,
                    "collection": col,
                    "rkey": rkey,
                    "record": { "$type": col, "seq": seq },
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
            let body: Value = resp.json().await.unwrap();
            (
                body["cid"].as_str().unwrap().to_string(),
                body["rev"].as_str().unwrap().to_string(),
            )
        }
    };

    let del_record = |col: &'static str, rkey: &'static str| {
        let client = client.clone();
        let base = server.base_url().to_string();
        let jwt = mint_owner_es256_bearer(
            &alice_sk,
            ALICE,
            server.service_did(),
            "com.atproto.space.deleteRecord",
        );
        let space = space_uri.clone();
        async move {
            let resp = client
                .post(format!("{base}/xrpc/com.atproto.space.deleteRecord"))
                .bearer_auth(&jwt)
                .json(&json!({
                    "space": space,
                    "repo": ALICE,
                    "collection": col,
                    "rkey": rkey,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
        }
    };

    // Write 5 records across 2 collections, update one, delete one, double-delete it, then re-create.
    let (cid_a1, _) = put_record("app.bsky.feed.like", "3l2aaaaaaaaa1", 1).await;
    let (_cid_a2_old, _) = put_record("app.bsky.feed.like", "3l2aaaaaaaaa2", 2).await;
    let (cid_a2, _) = put_record("app.bsky.feed.like", "3l2aaaaaaaaa2", 20).await;
    let (cid_b1, _) = put_record("app.bsky.feed.post", "3l2aaaaaaaaa1", 3).await;
    let (_cid_b2_del, _) = put_record("app.bsky.feed.post", "3l2aaaaaaaaa2", 4).await;
    del_record("app.bsky.feed.post", "3l2aaaaaaaaa2").await;
    del_record("app.bsky.feed.post", "3l2aaaaaaaaa2").await;
    let (cid_b3, last_rev) = put_record("app.bsky.feed.post", "3l2aaaaaaaaa3", 5).await;

    // Authorize sync and verify spaceRev matches latest_rev.
    let bob_eph = SigningKeyPair::generate_p256().unwrap();
    let bob_kid = bob_eph.did_key().unwrap();
    let now = now_secs();
    let cap_proof = mint_space_read_cap_jwt(
        &cap_sk,
        &SpaceReadCapClaims {
            iss: BOB.to_string(),
            aud: server.service_did().to_string(),
            sub: space_uri.clone(),
            jti: "page-jti-1".to_string(),
            iat: now,
            exp: now + 60,
        },
    )
    .unwrap();
    let auth_resp = client
        .post(format!(
            "{}/xrpc/com.atproto.space.authorizeSpaceSync",
            server.base_url()
        ))
        .json(&json!({
            "space": space_uri,
            "credentialKey": bob_kid,
            "capabilityProof": cap_proof,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), 200);
    let auth_body: Value = auth_resp.json().await.unwrap();
    assert_eq!(auth_body["spaceRev"].as_str(), Some(last_rev.as_str()));
    let cred_jwt = auth_body["credential"].as_str().unwrap().to_string();

    // Expected live records in (collection, rkey) ASC order:
    let expected_asc = vec![
        ("app.bsky.feed.like", "3l2aaaaaaaaa1", cid_a1.clone()),
        ("app.bsky.feed.like", "3l2aaaaaaaaa2", cid_a2.clone()),
        ("app.bsky.feed.post", "3l2aaaaaaaaa1", cid_b1.clone()),
        ("app.bsky.feed.post", "3l2aaaaaaaaa3", cid_b3.clone()),
    ];

    // Paginate forward with limit=2 and excludeValues=true
    let mut got_asc = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let pop = sign_pop(&bob_eph, &cred_jwt, server.service_did());
        let mut query = vec![
            ("space", space_uri.clone()),
            ("repo", ALICE.to_string()),
            ("limit", "2".to_string()),
            ("excludeValues", "true".to_string()),
        ];
        if let Some(c) = &cursor {
            query.push(("cursor", c.clone()));
        }
        let resp = client
            .get(format!(
                "{}/xrpc/com.atproto.space.listRecords",
                server.base_url()
            ))
            .query(&query)
            .headers(to_reqwest_headers(&pop))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: Value = resp.json().await.unwrap();
        for rec in body["records"].as_array().unwrap() {
            assert!(rec.get("value").is_none());
            got_asc.push((
                rec["collection"].as_str().unwrap().to_string(),
                rec["rkey"].as_str().unwrap().to_string(),
                rec["cid"].as_str().unwrap().to_string(),
            ));
        }
        cursor = body["cursor"].as_str().map(str::to_string);
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(
        got_asc,
        expected_asc
            .iter()
            .map(|(c, r, cid)| (c.to_string(), r.to_string(), cid.clone()))
            .collect::<Vec<_>>()
    );

    // Paginate reverse with limit=2 and collection filter
    let mut got_post_desc = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let pop = sign_pop(&bob_eph, &cred_jwt, server.service_did());
        let mut query = vec![
            ("space", space_uri.clone()),
            ("repo", ALICE.to_string()),
            ("collection", "app.bsky.feed.post".to_string()),
            ("limit", "1".to_string()),
            ("reverse", "true".to_string()),
        ];
        if let Some(c) = &cursor {
            query.push(("cursor", c.clone()));
        }
        let resp = client
            .get(format!(
                "{}/xrpc/com.atproto.space.listRecords",
                server.base_url()
            ))
            .query(&query)
            .headers(to_reqwest_headers(&pop))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: Value = resp.json().await.unwrap();
        for rec in body["records"].as_array().unwrap() {
            assert!(rec.get("value").is_some());
            got_post_desc.push((
                rec["rkey"].as_str().unwrap().to_string(),
                rec["cid"].as_str().unwrap().to_string(),
            ));
        }
        cursor = body["cursor"].as_str().map(str::to_string);
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(
        got_post_desc,
        vec![
            ("3l2aaaaaaaaa3".to_string(), cid_b3.clone()),
            ("3l2aaaaaaaaa1".to_string(), cid_b1.clone()),
        ]
    );

    // Verify listWriters snapshot commitment matches manual LtHash recomputation
    let mut expected_alice_lt = LtHash::empty();
    for (col, rkey, cid_str) in &expected_asc {
        let cid: cid::Cid = cid_str.parse().unwrap();
        expected_alice_lt.add_record(col, rkey, &cid);
    }
    let expected_alice_commit = expected_alice_lt.commitment();
    let mut expected_inv_lt = LtHash::empty();
    let inv_elem =
        compute_inventory_element_hash(ALICE, &last_rev, &last_rev, &expected_alice_commit)
            .unwrap();
    expected_inv_lt.add(&inv_elem);
    let expected_inv_commit = expected_inv_lt.commitment();

    let encap_commit = encapsulate_p256(&host_kem).unwrap();
    let mut pop_writers = sign_pop(&bob_eph, &cred_jwt, server.service_did());
    pop_writers.insert(
        "accept-signature",
        format_accept_signature(MacProfile::Commit, &encap_commit.key_share)
            .unwrap()
            .parse()
            .unwrap(),
    );
    let writers_resp = client
        .get(format!(
            "{}/xrpc/com.atproto.space.listWriters",
            server.base_url()
        ))
        .query(&[("space", space_uri.as_str())])
        .headers(to_reqwest_headers(&pop_writers))
        .send()
        .await
        .unwrap();
    assert_eq!(writers_resp.status(), 200);
    let writers_hdrs = to_http_headers(writers_resp.headers());
    let writers_json: Value = writers_resp.json().await.unwrap();
    assert_eq!(writers_json["complete"], true);
    let writer_data_b64 = writers_json["repos"][0]["data"]["$bytes"].as_str().unwrap();
    let writer_data =
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, writer_data_b64)
            .unwrap();
    assert_eq!(writer_data.as_slice(), expected_alice_commit.as_slice());

    let inv_data_b64 = writers_json["commit"]["data"]["$bytes"].as_str().unwrap();
    let inv_data: [u8; 32] =
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, inv_data_b64)
            .unwrap()
            .try_into()
            .unwrap();
    assert_eq!(inv_data, expected_inv_commit);
    verify_commit_mac_hdrs(
        &encap_commit.shared_secret,
        &encap_commit.key_share,
        &writers_hdrs,
        &space_uri,
        server.service_did(),
        writers_json["commit"]["rev"].as_str().unwrap(),
        &inv_data,
    )
    .expect("commit MAC verifies");

    server.shutdown().await;
}

#[tokio::test]
async fn spacesd_upgrades_pre_migration_db_and_serves_paginated_writers_across_restart() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let db_path = tmp.path().to_path_buf();
    let space_uri = format!("at:space/{ALICE}/blue.catbird.partridge.conversation/{CONV_ID}-mig");
    let (cap_sk, cap_pk) = derive_space_read_capability_keypair(&[0x71u8; 32], CONV_ID, 9);

    let carol = "did:plc:carol00000000000000000000";
    // Seed a pre-migration v0 SQLite database with 3 writers (Alice, Bob, Carol).
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE space_records (
                 space_uri TEXT NOT NULL,
                 writer_did TEXT NOT NULL,
                 collection TEXT NOT NULL,
                 rkey TEXT NOT NULL,
                 record_json TEXT NOT NULL,
                 rev TEXT NOT NULL,
                 deleted INTEGER NOT NULL DEFAULT 0,
                 updated_at INTEGER NOT NULL,
                 PRIMARY KEY (space_uri, writer_did, collection, rkey)
             );
             CREATE INDEX idx_space_records_list
                 ON space_records (space_uri, writer_did, collection, rkey);
             CREATE INDEX idx_space_records_rev
                 ON space_records (space_uri, writer_did, rev);
             CREATE TABLE space_capabilities (
                 space_uri TEXT NOT NULL,
                 owner_did TEXT NOT NULL,
                 cap_pubkey_hex TEXT NOT NULL,
                 revoked INTEGER NOT NULL DEFAULT 0,
                 created_at INTEGER NOT NULL,
                 PRIMARY KEY (space_uri, cap_pubkey_hex)
             );
             CREATE TABLE space_used_jtis (
                 jti TEXT PRIMARY KEY,
                 expires_at INTEGER NOT NULL
             );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO space_capabilities (space_uri, owner_did, cap_pubkey_hex, revoked, created_at)
             VALUES (?1, ?2, ?3, 0, 1000)",
            rusqlite::params![space_uri, ALICE, hex::encode(cap_pk)],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO space_records (space_uri, writer_did, collection, rkey, record_json, rev, deleted, updated_at)
             VALUES (?1, ?2, 'app.bsky.feed.post', '3l2aaaaaaaaa1', '{\"n\":1}', '3l2aaaaaaaaa1', 0, 1000)",
            rusqlite::params![space_uri, ALICE],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO space_records (space_uri, writer_did, collection, rkey, record_json, rev, deleted, updated_at)
             VALUES (?1, ?2, 'app.bsky.feed.post', '3l2aaaaaaaaa2', '{\"n\":2}', '3l2aaaaaaaaa3', 0, 1001)",
            rusqlite::params![space_uri, BOB],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO space_records (space_uri, writer_did, collection, rkey, record_json, rev, deleted, updated_at)
             VALUES (?1, ?2, 'app.bsky.feed.post', '3l2aaaaaaaaa3', '{\"n\":3}', '3l2aaaaaaaaa2', 0, 1002)",
            rusqlite::params![space_uri, carol],
        )
        .unwrap();
    }

    let client = reqwest::Client::new();

    // First boot runs migration; second boot verifies cold-start serves materialized state directly.
    let mut prev_inv_commit: Option<String> = None;
    for boot in 0..2 {
        let server = SpacesdServer::start_ephemeral("did:web:mig.example", &db_path)
            .await
            .unwrap();
        let did_doc_bytes = client
            .get(format!("{}/.well-known/did.json", server.base_url()))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        let did_doc = SpaceDidDocument::from_json_bytes(&did_doc_bytes).unwrap();
        let (_, host_kem) = extract_kem_key(&did_doc).unwrap();

        let eph = SigningKeyPair::generate_p256().unwrap();
        let kid = eph.did_key().unwrap();
        let now = now_secs();
        let cap_proof = mint_space_read_cap_jwt(
            &cap_sk,
            &SpaceReadCapClaims {
                iss: BOB.to_string(),
                aud: server.service_did().to_string(),
                sub: space_uri.clone(),
                jti: format!("mig-boot-{boot}"),
                iat: now,
                exp: now + 60,
            },
        )
        .unwrap();
        let auth_resp = client
            .post(format!(
                "{}/xrpc/com.atproto.space.authorizeSpaceSync",
                server.base_url()
            ))
            .json(&json!({
                "space": space_uri,
                "credentialKey": kid,
                "capabilityProof": cap_proof,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(auth_resp.status(), 200);
        let auth_body: Value = auth_resp.json().await.unwrap();
        assert_eq!(auth_body["spaceRev"].as_str(), Some("3l2aaaaaaaaa3"));
        let cred = auth_body["credential"].as_str().unwrap().to_string();

        // Snapshot mode paginated (limit=2 -> 2 pages for 3 writers, ordered by DID ASC)
        let mut snap_dids = Vec::new();
        let mut snap_cursor: Option<String> = None;
        let commit_b64 = loop {
            let encap = encapsulate_p256(&host_kem).unwrap();
            let mut pop = sign_pop(&eph, &cred, server.service_did());
            pop.insert(
                "accept-signature",
                format_accept_signature(MacProfile::Commit, &encap.key_share)
                    .unwrap()
                    .parse()
                    .unwrap(),
            );
            let mut query = vec![("space", space_uri.clone()), ("limit", "2".to_string())];
            if let Some(c) = &snap_cursor {
                query.push(("cursor", c.clone()));
            }
            let resp = client
                .get(format!(
                    "{}/xrpc/com.atproto.space.listWriters",
                    server.base_url()
                ))
                .query(&query)
                .headers(to_reqwest_headers(&pop))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
            let body: Value = resp.json().await.unwrap();
            let page_commit_b64 = body["commit"]["data"]["$bytes"]
                .as_str()
                .unwrap()
                .to_string();
            for r in body["repos"].as_array().unwrap() {
                snap_dids.push(r["repo"].as_str().unwrap().to_string());
            }
            snap_cursor = body["cursor"].as_str().map(str::to_string);
            if body["complete"] == true {
                assert!(snap_cursor.is_none());
                break page_commit_b64;
            }
        };
        assert_eq!(snap_dids, vec![ALICE, BOB, carol]);
        if let Some(prev) = &prev_inv_commit {
            assert_eq!(prev, &commit_b64);
        } else {
            prev_inv_commit = Some(commit_b64);
        }

        // Incremental mode paginated (limit=2 -> ordered by spaceRev ASC: Alice(1), Carol(2), Bob(3))
        let mut inc_dids = Vec::new();
        let mut inc_cursor: Option<String> = None;
        loop {
            let pop = sign_pop(&eph, &cred, server.service_did());
            let mut query = vec![("space", space_uri.clone()), ("limit", "2".to_string())];
            if let Some(c) = &inc_cursor {
                query.push(("cursor", c.clone()));
            }
            let resp = client
                .get(format!(
                    "{}/xrpc/com.atproto.space.listWriters",
                    server.base_url()
                ))
                .query(&query)
                .headers(to_reqwest_headers(&pop))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
            let body: Value = resp.json().await.unwrap();
            for r in body["repos"].as_array().unwrap() {
                inc_dids.push(r["repo"].as_str().unwrap().to_string());
            }
            inc_cursor = body["cursor"].as_str().map(str::to_string);
            if inc_cursor.is_none() {
                break;
            }
        }
        assert_eq!(inc_dids, vec![ALICE, carol, BOB]);

        server.shutdown().await;
    }
}

#[tokio::test]
async fn spacesd_authorize_space_sync_kid_indexed_and_legacy_fallback_with_multiple_keys() {
    let server = SpacesdServer::start_ephemeral("", ":memory:")
        .await
        .expect("start ephemeral spacesd");
    let client = reqwest::Client::new();

    let alice_sk = SigningKeyPair::generate_p256().unwrap();
    server
        .state()
        .register_owner_space_key(ALICE, verifying_key_for(&alice_sk));
    let space_uri =
        format!("at:space/{ALICE}/blue.catbird.partridge.conversation/conv-kid-multi-1");

    // Register 4 capability keys (gen 1..=4), then revoke gen 1 and gen 2.
    let mut keys = Vec::new();
    for gen in 1u64..=4 {
        let (sk, pk) = derive_space_read_capability_keypair(&[0x42; 32], "conv-kid-multi", gen);
        let pk_hex = hex::encode(pk);
        let reg_jwt = mint_owner_es256_bearer(
            &alice_sk,
            ALICE,
            server.service_did(),
            "com.atproto.space.registerCapability",
        );
        let resp = client
            .post(format!(
                "{}/xrpc/com.atproto.space.registerCapability",
                server.base_url()
            ))
            .bearer_auth(&reg_jwt)
            .json(&json!({ "space": space_uri, "capPubkeyHex": pk_hex }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        keys.push((sk, pk, pk_hex));
    }

    for (_, _, pk_hex) in &keys[0..2] {
        let rev_jwt = mint_owner_es256_bearer(
            &alice_sk,
            ALICE,
            server.service_did(),
            "com.atproto.space.revokeCapability",
        );
        let resp = client
            .post(format!(
                "{}/xrpc/com.atproto.space.revokeCapability",
                server.base_url()
            ))
            .bearer_auth(&rev_jwt)
            .json(&json!({ "space": space_uri, "capPubkeyHex": pk_hex }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    }

    // Write a record so spaceRev is populated.
    let put_jwt = mint_owner_es256_bearer(
        &alice_sk,
        ALICE,
        server.service_did(),
        "com.atproto.space.putRecord",
    );
    let put_resp = client
        .post(format!(
            "{}/xrpc/com.atproto.space.putRecord",
            server.base_url()
        ))
        .bearer_auth(&put_jwt)
        .json(&json!({
            "space": space_uri,
            "repo": ALICE,
            "collection": "blue.catbird.partridge.batch",
            "rkey": "rec-1",
            "record": { "$type": "blue.catbird.partridge.batch", "seq": 1 },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(put_resp.status(), 200);
    let expected_rev = put_resp.json::<Value>().await.unwrap()["rev"]
        .as_str()
        .unwrap()
        .to_string();

    let eph = SigningKeyPair::generate_p256().unwrap();
    let cred_key = eph.did_key().unwrap();
    let now = now_secs();

    // 1. kid-indexed active key (gen 4) succeeds and returns credential + spaceRev.
    let cap_with_kid = mint_space_read_cap_jwt(
        &keys[3].0,
        &SpaceReadCapClaims {
            iss: BOB.into(),
            aud: server.service_did().into(),
            sub: space_uri.clone(),
            jti: "kid-jti-1".into(),
            iat: now,
            exp: now + 60,
        },
    )
    .unwrap();
    let resp = client
        .post(format!(
            "{}/xrpc/com.atproto.space.authorizeSpaceSync",
            server.base_url()
        ))
        .json(&json!({
            "space": space_uri,
            "credentialKey": cred_key,
            "capabilityProof": cap_with_kid,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["spaceRev"], expected_rev);
    let cred_jwt = body["credential"].as_str().unwrap().to_string();

    // Credential binding was persisted and allows authenticated reads.
    let pop = sign_pop(&eph, &cred_jwt, server.service_did());
    let get_resp = client
        .get(format!(
            "{}/xrpc/com.atproto.space.getRecord",
            server.base_url()
        ))
        .query(&[
            ("space", space_uri.as_str()),
            ("repo", ALICE),
            ("collection", "blue.catbird.partridge.batch"),
            ("rkey", "rec-1"),
        ])
        .headers(to_reqwest_headers(&pop))
        .send()
        .await
        .unwrap();
    assert_eq!(get_resp.status(), 200);

    // 2. Replaying the same capability JTI is rejected with 401 InvalidDelegationToken.
    let replay_resp = client
        .post(format!(
            "{}/xrpc/com.atproto.space.authorizeSpaceSync",
            server.base_url()
        ))
        .json(&json!({
            "space": space_uri,
            "credentialKey": cred_key,
            "capabilityProof": cap_with_kid,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), 401);
    assert_eq!(
        replay_resp.json::<Value>().await.unwrap()["error"],
        "InvalidDelegationToken"
    );

    // 3. Revoked key (gen 1, with kid) is rejected with 403 AccountNotAuthorized.
    let revoked_cap = mint_space_read_cap_jwt(
        &keys[0].0,
        &SpaceReadCapClaims {
            iss: BOB.into(),
            aud: server.service_did().into(),
            sub: space_uri.clone(),
            jti: "kid-jti-revoked".into(),
            iat: now,
            exp: now + 60,
        },
    )
    .unwrap();
    let rev_resp = client
        .post(format!(
            "{}/xrpc/com.atproto.space.authorizeSpaceSync",
            server.base_url()
        ))
        .json(&json!({
            "space": space_uri,
            "credentialKey": cred_key,
            "capabilityProof": revoked_cap,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rev_resp.status(), 403);
    assert_eq!(
        rev_resp.json::<Value>().await.unwrap()["error"],
        "AccountNotAuthorized"
    );

    // 4. Legacy token WITHOUT `kid` header signed by active key (gen 3) still succeeds via fallback.
    let legacy_hdr = BASE64URL.encode(
        serde_json::to_vec(&json!({
            "alg": "EdDSA",
            "typ": "catbird-space-read-cap+jwt",
        }))
        .unwrap(),
    );
    let legacy_claims = BASE64URL.encode(
        serde_json::to_vec(&SpaceReadCapClaims {
            iss: BOB.into(),
            aud: server.service_did().into(),
            sub: space_uri.clone(),
            jti: "legacy-jti-1".into(),
            iat: now,
            exp: now + 60,
        })
        .unwrap(),
    );
    let signing_input = format!("{legacy_hdr}.{legacy_claims}");
    let sig = SigningKey::from_bytes(&keys[2].0)
        .sign(signing_input.as_bytes())
        .to_bytes();
    let legacy_cap = format!("{signing_input}.{}", BASE64URL.encode(sig));

    let legacy_resp = client
        .post(format!(
            "{}/xrpc/com.atproto.space.authorizeSpaceSync",
            server.base_url()
        ))
        .json(&json!({
            "space": space_uri,
            "credentialKey": cred_key,
            "capabilityProof": legacy_cap,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(legacy_resp.status(), 200);
    let legacy_body: Value = legacy_resp.json().await.unwrap();
    assert_eq!(legacy_body["spaceRev"], expected_rev);
    assert!(legacy_body["credential"].as_str().is_some());

    server.shutdown().await;
}

#[tokio::test]
async fn spacesd_list_records_byte_budget_pagination_and_exclude_values() {
    let server = SpacesdServer::start_ephemeral("", ":memory:")
        .await
        .expect("start ephemeral spacesd");
    let client = reqwest::Client::new();

    let alice_sk = SigningKeyPair::generate_p256().unwrap();
    server
        .state()
        .register_owner_space_key(ALICE, verifying_key_for(&alice_sk));

    let space_uri =
        format!("at:space/{ALICE}/blue.catbird.partridge.conversation/conv-list-budget");
    let (cap_sk, cap_pk) = derive_space_read_capability_keypair(&[0x42; 32], "conv-list-budget", 1);

    let reg_jwt = mint_owner_es256_bearer(
        &alice_sk,
        ALICE,
        server.service_did(),
        "com.atproto.space.registerCapability",
    );
    assert_eq!(
        client
            .post(format!(
                "{}/xrpc/com.atproto.space.registerCapability",
                server.base_url()
            ))
            .bearer_auth(&reg_jwt)
            .json(&json!({
                "space": space_uri,
                "capPubkeyHex": hex::encode(cap_pk),
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // Put 5 large records (~950 KiB each) plus 1 record near MAX_RECORD_BYTES (~1 MiB),
    // totaling ~5.7 MiB (> 4 MiB response byte budget).
    let collection = "blue.catbird.partridge.batch";
    let mut expected: Vec<(String, String, usize)> = Vec::new();
    let payload_sizes = [
        950 * 1024,
        950 * 1024,
        950 * 1024,
        950 * 1024,
        950 * 1024,
        1024 * 1024 - 64,
    ];
    for (idx, &pad_len) in payload_sizes.iter().enumerate() {
        let rkey = format!("3l2budget000{}", idx + 1);
        let pad = "z".repeat(pad_len);
        let jwt = mint_owner_es256_bearer(
            &alice_sk,
            ALICE,
            server.service_did(),
            "com.atproto.space.putRecord",
        );
        let resp = client
            .post(format!(
                "{}/xrpc/com.atproto.space.putRecord",
                server.base_url()
            ))
            .bearer_auth(&jwt)
            .json(&json!({
                "space": space_uri,
                "repo": ALICE,
                "collection": collection,
                "rkey": rkey,
                "record": { "$type": collection, "seq": idx as i64, "pad": pad },
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: Value = resp.json().await.unwrap();
        expected.push((rkey, body["cid"].as_str().unwrap().to_string(), pad_len));
    }

    let bob_eph = SigningKeyPair::generate_p256().unwrap();
    let bob_kid = bob_eph.did_key().unwrap();
    let now = now_secs();
    let cap_proof = mint_space_read_cap_jwt(
        &cap_sk,
        &SpaceReadCapClaims {
            iss: BOB.to_string(),
            aud: server.service_did().to_string(),
            sub: space_uri.clone(),
            jti: "budget-jti-1".to_string(),
            iat: now,
            exp: now + 60,
        },
    )
    .unwrap();
    let auth_resp = client
        .post(format!(
            "{}/xrpc/com.atproto.space.authorizeSpaceSync",
            server.base_url()
        ))
        .json(&json!({
            "space": space_uri,
            "credentialKey": bob_kid,
            "capabilityProof": cap_proof,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), 200);
    let auth_body: Value = auth_resp.json().await.unwrap();
    let cred_jwt = auth_body["credential"].as_str().unwrap().to_string();

    // Paginate with limit=1000 and values included: must split across multiple pages under 4 MiB.
    let mut got: Vec<(String, String, usize)> = Vec::new();
    let mut page_count = 0usize;
    let mut cursor: Option<String> = None;
    loop {
        let pop = sign_pop(&bob_eph, &cred_jwt, server.service_did());
        let mut query = vec![
            ("space", space_uri.clone()),
            ("repo", ALICE.to_string()),
            ("limit", "1000".to_string()),
        ];
        if let Some(c) = &cursor {
            query.push(("cursor", c.clone()));
        }
        let resp = client
            .get(format!(
                "{}/xrpc/com.atproto.space.listRecords",
                server.base_url()
            ))
            .query(&query)
            .headers(to_reqwest_headers(&pop))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let raw_bytes = resp.bytes().await.unwrap();
        assert!(
            raw_bytes.len() <= 4 * 1024 * 1024 + 1024,
            "listRecords page exceeded 4 MiB byte budget: {} bytes",
            raw_bytes.len()
        );
        let body: Value = serde_json::from_slice(&raw_bytes).unwrap();
        let recs = body["records"].as_array().unwrap();
        assert!(!recs.is_empty());
        for rec in recs {
            got.push((
                rec["rkey"].as_str().unwrap().to_string(),
                rec["cid"].as_str().unwrap().to_string(),
                rec["value"]["pad"].as_str().unwrap().len(),
            ));
        }
        page_count += 1;
        cursor = body["cursor"].as_str().map(str::to_string);
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(
        page_count, 2,
        "6 large records should paginate into 2 pages"
    );
    assert_eq!(got, expected);

    // With excludeValues=true, all 6 records fit in a single page with no cursor and no value.
    let pop = sign_pop(&bob_eph, &cred_jwt, server.service_did());
    let resp = client
        .get(format!(
            "{}/xrpc/com.atproto.space.listRecords",
            server.base_url()
        ))
        .query(&[
            ("space", space_uri.as_str()),
            ("repo", ALICE),
            ("limit", "1000"),
            ("excludeValues", "true"),
        ])
        .headers(to_reqwest_headers(&pop))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert!(body.get("cursor").is_none());
    let recs = body["records"].as_array().unwrap();
    assert_eq!(recs.len(), expected.len());
    for (rec, (exp_rkey, exp_cid, _)) in recs.iter().zip(expected.iter()) {
        assert_eq!(rec["rkey"].as_str(), Some(exp_rkey.as_str()));
        assert_eq!(rec["cid"].as_str(), Some(exp_cid.as_str()));
        assert!(rec.get("value").is_none());
    }

    server.shutdown().await;
}

fn p256_multibase(sk: &SigningKeyPair) -> String {
    multibase_for(sk)
}

fn valid_cap_pubkey_hex(seed: u8) -> String {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    hex::encode(sk.verifying_key().to_bytes())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spacesd_singleflight_coalesces_50_concurrent_uncached_requests_to_one_http_fetch() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    let owner_sk = Arc::new(SigningKeyPair::generate_p256().unwrap());
    let pk_multibase = p256_multibase(&owner_sk);

    let fetch_count = Arc::new(AtomicUsize::new(0));
    let fetch_count_clone = Arc::clone(&fetch_count);
    let id_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let id_addr = id_listener.local_addr().unwrap();
    let owner_did = format!("did:web:127.0.0.1%3A{}", id_addr.port());
    let did_doc = json!({
        "id": owner_did,
        "verificationMethod": [{
            "id": format!("{owner_did}#atproto"),
            "type": "Multikey",
            "controller": owner_did,
            "publicKeyMultibase": pk_multibase,
        }],
        "service": [],
    });
    let id_app = axum::Router::new().route(
        "/.well-known/did.json",
        axum::routing::get(move || {
            let count = Arc::clone(&fetch_count_clone);
            let doc = did_doc.clone();
            async move {
                count.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(80)).await;
                axum::Json(doc)
            }
        }),
    );
    let id_handle = tokio::spawn(async move {
        let _ = axum::serve(id_listener, id_app).await;
    });

    let server = SpacesdServer::start_ephemeral("", ":memory:")
        .await
        .unwrap();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let base_url = server.base_url().to_string();
    let service_did = server.service_did().to_string();
    let space_uri =
        format!("at:space/{owner_did}/blue.catbird.partridge.conversation/{CONV_ID}-sf");
    let barrier = Arc::new(tokio::sync::Barrier::new(50));

    let mut handles = Vec::with_capacity(50);
    for i in 0..50usize {
        let client = client.clone();
        let owner_sk = Arc::clone(&owner_sk);
        let owner_did = owner_did.clone();
        let base_url = base_url.clone();
        let service_did = service_did.clone();
        let space_uri = space_uri.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            let jwt = mint_owner_es256_bearer(
                &owner_sk,
                &owner_did,
                &service_did,
                "com.atproto.space.registerCapability",
            );
            barrier.wait().await;
            client
                .post(format!(
                    "{base_url}/xrpc/com.atproto.space.registerCapability"
                ))
                .bearer_auth(&jwt)
                .json(&json!({
                    "space": space_uri,
                    "capPubkeyHex": valid_cap_pubkey_hex((i + 1) as u8),
                }))
                .send()
                .await
                .unwrap()
                .status()
        }));
    }

    for h in handles {
        assert_eq!(h.await.unwrap(), 200);
    }
    assert_eq!(
        fetch_count.load(Ordering::SeqCst),
        1,
        "50 concurrent uncached requests for the same DID must trigger exactly one HTTP fetch"
    );

    server.shutdown().await;
    id_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spacesd_caps_global_did_fetch_concurrency_and_fails_fast_on_acquire_timeout() {
    use atproto_spacesd::RemoteOwnerKeyResolverConfig;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    let max_concurrency = 3usize;
    let config = RemoteOwnerKeyResolverConfig {
        max_concurrency,
        acquire_timeout: Duration::from_millis(120),
        ..Default::default()
    };
    let server = SpacesdServer::start_ephemeral_with_config("", ":memory:", config, None)
        .await
        .unwrap();

    let active = Arc::new(AtomicUsize::new(0));
    let max_observed = Arc::new(AtomicUsize::new(0));
    let mut id_handles = Vec::new();
    let mut targets = Vec::new();

    for i in 0..8usize {
        let sk = SigningKeyPair::generate_p256().unwrap();
        let pk_multibase = p256_multibase(&sk);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let did = format!("did:web:127.0.0.1%3A{}", addr.port());
        let doc = json!({
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#atproto"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": pk_multibase,
            }],
            "service": [],
        });
        let active_clone = Arc::clone(&active);
        let max_clone = Arc::clone(&max_observed);
        let app = axum::Router::new().route(
            "/.well-known/did.json",
            axum::routing::get(move || {
                let active = Arc::clone(&active_clone);
                let max_observed = Arc::clone(&max_clone);
                let doc = doc.clone();
                async move {
                    let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                    max_observed.fetch_max(cur, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    active.fetch_sub(1, Ordering::SeqCst);
                    axum::Json(doc)
                }
            }),
        );
        id_handles.push(tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        }));
        targets.push((i, did, sk));
    }

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let base_url = server.base_url().to_string();
    let service_did = server.service_did().to_string();
    let barrier = Arc::new(tokio::sync::Barrier::new(targets.len()));

    let mut req_handles = Vec::new();
    for (i, did, sk) in targets {
        let client = client.clone();
        let base_url = base_url.clone();
        let service_did = service_did.clone();
        let barrier = Arc::clone(&barrier);
        req_handles.push(tokio::spawn(async move {
            let jwt = mint_owner_es256_bearer(
                &sk,
                &did,
                &service_did,
                "com.atproto.space.registerCapability",
            );
            let space_uri = format!("at:space/{did}/blue.catbird.partridge.conversation/slow-{i}");
            barrier.wait().await;
            let start = Instant::now();
            let status = client
                .post(format!(
                    "{base_url}/xrpc/com.atproto.space.registerCapability"
                ))
                .bearer_auth(&jwt)
                .json(&json!({
                    "space": space_uri,
                    "capPubkeyHex": valid_cap_pubkey_hex((i + 10) as u8),
                }))
                .send()
                .await
                .unwrap()
                .status();
            (status, start.elapsed())
        }));
    }

    let mut ok_count = 0usize;
    let mut fast_fail_count = 0usize;
    for h in req_handles {
        let (status, elapsed) = h.await.unwrap();
        if status == 200 {
            ok_count += 1;
        } else {
            assert_eq!(status, 401);
            assert!(
                elapsed < Duration::from_millis(320),
                "excess request should fail fast on acquire timeout, took {elapsed:?}"
            );
            fast_fail_count += 1;
        }
    }

    assert_eq!(ok_count, max_concurrency);
    assert_eq!(fast_fail_count, 5);
    assert!(
        max_observed.load(Ordering::SeqCst) <= max_concurrency,
        "concurrent outbound DID fetches must never exceed configured limit"
    );

    server.shutdown().await;
    for h in id_handles {
        h.abort();
    }
}

#[tokio::test]
async fn spacesd_negatively_caches_timeout_non200_invalid_json_and_missing_key_did_fetches() {
    use atproto_spacesd::RemoteOwnerKeyResolverConfig;
    use axum::http::StatusCode;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    let config = RemoteOwnerKeyResolverConfig {
        negative_ttl: Duration::from_secs(30),
        ..Default::default()
    };
    let server = SpacesdServer::start_ephemeral_with_config(
        "",
        ":memory:",
        config,
        Some(Duration::from_millis(150)),
    )
    .await
    .unwrap();

    // Helper to spawn a failing did:web host and verify 3 requests issue only 1 HTTP call.
    async fn spawn_host<F, Fut>(
        handler: F,
    ) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>)
    where
        F: Fn() -> Fut + Clone + Send + Sync + 'static,
        Fut: std::future::Future<Output = (StatusCode, String)> + Send + 'static,
    {
        let count = Arc::new(AtomicUsize::new(0));
        let count_clone = Arc::clone(&count);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let did = format!("did:web:127.0.0.1%3A{}", addr.port());
        let app = axum::Router::new().route(
            "/.well-known/did.json",
            axum::routing::get(move || {
                let count = Arc::clone(&count_clone);
                let handler = handler.clone();
                async move {
                    count.fetch_add(1, Ordering::SeqCst);
                    handler().await
                }
            }),
        );
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (did, count, handle)
    }

    let (timeout_did, timeout_count, h1) = spawn_host(|| async {
        tokio::time::sleep(Duration::from_millis(450)).await;
        (StatusCode::OK, "{}".to_string())
    })
    .await;
    let (status_did, status_count, h2) =
        spawn_host(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "boom".to_string()) }).await;
    let (badjson_did, badjson_count, h3) =
        spawn_host(|| async { (StatusCode::OK, "{not-valid-json".to_string()) }).await;

    let nokey_count = Arc::new(AtomicUsize::new(0));
    let nokey_count_clone = Arc::clone(&nokey_count);
    let nokey_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nokey_addr = nokey_listener.local_addr().unwrap();
    let nokey_did = format!("did:web:127.0.0.1%3A{}", nokey_addr.port());
    let nokey_doc = json!({
        "id": nokey_did,
        "verificationMethod": [],
        "service": [],
    });
    let nokey_app = axum::Router::new().route(
        "/.well-known/did.json",
        axum::routing::get(move || {
            let count = Arc::clone(&nokey_count_clone);
            let doc = nokey_doc.clone();
            async move {
                count.fetch_add(1, Ordering::SeqCst);
                axum::Json(doc)
            }
        }),
    );
    let h4 = tokio::spawn(async move {
        let _ = axum::serve(nokey_listener, nokey_app).await;
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let sk = SigningKeyPair::generate_p256().unwrap();

    for (label, did, count) in [
        ("timeout", timeout_did, timeout_count),
        ("non-200", status_did, status_count),
        ("invalid-json", badjson_did, badjson_count),
        ("missing-key", nokey_did, nokey_count),
    ] {
        for _ in 0..3 {
            let jwt = mint_owner_es256_bearer(
                &sk,
                &did,
                server.service_did(),
                "com.atproto.space.registerCapability",
            );
            let resp = client
                .post(format!(
                    "{}/xrpc/com.atproto.space.registerCapability",
                    server.base_url()
                ))
                .bearer_auth(&jwt)
                .json(&json!({
                    "space": format!("at:space/{did}/blue.catbird.partridge.conversation/neg"),
                    "capPubkeyHex": valid_cap_pubkey_hex(0x55),
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 401, "{label} must return 401");
        }
        assert_eq!(
            count.load(Ordering::SeqCst),
            1,
            "{label} failure must be negatively cached so subsequent requests issue 0 HTTP calls"
        );
    }

    server.shutdown().await;
    h1.abort();
    h2.abort();
    h3.abort();
    h4.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spacesd_probationary_flood_of_2000_unauthenticated_dids_does_not_evict_protected_owner() {
    use atproto_spacesd::RemoteOwnerKeyResolverConfig;
    use axum::extract::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let config = RemoteOwnerKeyResolverConfig {
        protected_capacity: 16,
        probationary_capacity: 64,
        max_concurrency: 32,
        max_inflight: 64,
        ..Default::default()
    };
    let server = SpacesdServer::start_ephemeral_with_config("", ":memory:", config, None)
        .await
        .unwrap();

    // Legitimate owner DID host.
    let owner_sk = SigningKeyPair::generate_p256().unwrap();
    let owner_pk_multibase = p256_multibase(&owner_sk);
    let owner_fetch_count = Arc::new(AtomicUsize::new(0));
    let owner_fetch_clone = Arc::clone(&owner_fetch_count);
    let owner_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let owner_addr = owner_listener.local_addr().unwrap();
    let owner_did = format!("did:web:127.0.0.1%3A{}", owner_addr.port());
    let owner_doc = json!({
        "id": owner_did,
        "verificationMethod": [{
            "id": format!("{owner_did}#atproto"),
            "type": "Multikey",
            "controller": owner_did,
            "publicKeyMultibase": owner_pk_multibase,
        }],
        "service": [],
    });
    let owner_app = axum::Router::new().route(
        "/.well-known/did.json",
        axum::routing::get(move || {
            let count = Arc::clone(&owner_fetch_clone);
            let doc = owner_doc.clone();
            async move {
                count.fetch_add(1, Ordering::SeqCst);
                axum::Json(doc)
            }
        }),
    );
    let owner_handle = tokio::spawn(async move {
        let _ = axum::serve(owner_listener, owner_app).await;
    });

    // Single attacker DID host serving 2,000 distinct path-scoped did:web documents.
    let flood_doc_sk = SigningKeyPair::generate_p256().unwrap();
    let flood_doc_pk = Arc::new(p256_multibase(&flood_doc_sk));
    let flood_forged_sk = Arc::new(SigningKeyPair::generate_p256().unwrap());
    let flood_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let flood_addr = flood_listener.local_addr().unwrap();
    let flood_port = flood_addr.port();
    let flood_pk_clone = Arc::clone(&flood_doc_pk);
    let flood_app = axum::Router::new().route(
        "/{segment}/did.json",
        axum::routing::get(move |Path(segment): Path<String>| {
            let pk = Arc::clone(&flood_pk_clone);
            async move {
                let did = format!("did:web:127.0.0.1%3A{flood_port}:{segment}");
                axum::Json(json!({
                    "id": did,
                    "verificationMethod": [{
                        "id": format!("{did}#atproto"),
                        "type": "Multikey",
                        "controller": did,
                        "publicKeyMultibase": *pk,
                    }],
                    "service": [],
                }))
            }
        }),
    );
    let flood_handle = tokio::spawn(async move {
        let _ = axum::serve(flood_listener, flood_app).await;
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let space_uri = format!("at:space/{owner_did}/blue.catbird.partridge.conversation/protected-1");

    // 1. Legitimate owner authenticates -> promoted to protected tier.
    let owner_jwt_1 = mint_owner_es256_bearer(
        &owner_sk,
        &owner_did,
        server.service_did(),
        "com.atproto.space.registerCapability",
    );
    let resp = client
        .post(format!(
            "{}/xrpc/com.atproto.space.registerCapability",
            server.base_url()
        ))
        .bearer_auth(&owner_jwt_1)
        .json(&json!({
            "space": space_uri,
            "capPubkeyHex": valid_cap_pubkey_hex(0x11),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(owner_fetch_count.load(Ordering::SeqCst), 1);

    // 2. Flood 2,000 distinct unauthenticated DIDs (valid DID docs, invalid JWT signatures).
    let base_url = server.base_url().to_string();
    let service_did = server.service_did().to_string();
    let sem = Arc::new(tokio::sync::Semaphore::new(16));
    let mut flood_tasks = Vec::with_capacity(2_000);
    for i in 0..2_000usize {
        let permit = Arc::clone(&sem).acquire_owned().await.unwrap();
        let client = client.clone();
        let base_url = base_url.clone();
        let service_did = service_did.clone();
        let forged_sk = Arc::clone(&flood_forged_sk);
        flood_tasks.push(tokio::spawn(async move {
            let _permit = permit;
            let did = format!("did:web:127.0.0.1%3A{flood_port}:flood-{i}");
            let jwt = mint_owner_es256_bearer(
                &forged_sk,
                &did,
                &service_did,
                "com.atproto.space.registerCapability",
            );
            let resp = client
                .post(format!(
                    "{base_url}/xrpc/com.atproto.space.registerCapability"
                ))
                .bearer_auth(&jwt)
                .json(&json!({
                    "space": format!("at:space/{did}/blue.catbird.partridge.conversation/flood"),
                    "capPubkeyHex": valid_cap_pubkey_hex(0x22),
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 401);
        }));
    }
    for t in flood_tasks {
        t.await.unwrap();
    }

    // 3. Legitimate owner authenticates again -> must succeed from protected cache with 0 refetches.
    let owner_jwt_2 = mint_owner_es256_bearer(
        &owner_sk,
        &owner_did,
        server.service_did(),
        "com.atproto.space.registerCapability",
    );
    let resp2 = client
        .post(format!(
            "{}/xrpc/com.atproto.space.registerCapability",
            server.base_url()
        ))
        .bearer_auth(&owner_jwt_2)
        .json(&json!({
            "space": space_uri,
            "capPubkeyHex": valid_cap_pubkey_hex(0x12),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.status(), 200);
    assert_eq!(
        owner_fetch_count.load(Ordering::SeqCst),
        1,
        "verified owner in protected tier must not be evicted by 2,000 probationary DID insertions"
    );

    server.shutdown().await;
    owner_handle.abort();
    flood_handle.abort();
}

#[tokio::test]
async fn spacesd_invalid_signature_after_cooldown_triggers_one_refresh_and_resets_cooldown_on_success_and_failure(
) {
    use atproto_spacesd::RemoteOwnerKeyResolverConfig;
    use axum::http::StatusCode;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    let config = RemoteOwnerKeyResolverConfig {
        refresh_cooldown: Duration::from_millis(120),
        ..Default::default()
    };
    let server = SpacesdServer::start_ephemeral_with_config("", ":memory:", config, None)
        .await
        .unwrap();

    let owner_sk = SigningKeyPair::generate_p256().unwrap();
    let forged_sk = SigningKeyPair::generate_p256().unwrap();
    let owner_pk_multibase = p256_multibase(&owner_sk);

    let fetch_count = Arc::new(AtomicUsize::new(0));
    let fail_mode = Arc::new(AtomicBool::new(false));
    let fetch_count_clone = Arc::clone(&fetch_count);
    let fail_mode_clone = Arc::clone(&fail_mode);

    let id_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let id_addr = id_listener.local_addr().unwrap();
    let owner_did = format!("did:web:127.0.0.1%3A{}", id_addr.port());
    let did_doc = json!({
        "id": owner_did,
        "verificationMethod": [{
            "id": format!("{owner_did}#atproto"),
            "type": "Multikey",
            "controller": owner_did,
            "publicKeyMultibase": owner_pk_multibase,
        }],
        "service": [],
    });
    let id_app = axum::Router::new().route(
        "/.well-known/did.json",
        axum::routing::get(move || {
            let count = Arc::clone(&fetch_count_clone);
            let fail = Arc::clone(&fail_mode_clone);
            let doc = did_doc.clone();
            async move {
                count.fetch_add(1, Ordering::SeqCst);
                if fail.load(Ordering::SeqCst) {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "temporarily down".to_string(),
                    )
                } else {
                    (StatusCode::OK, doc.to_string())
                }
            }
        }),
    );
    let id_handle = tokio::spawn(async move {
        let _ = axum::serve(id_listener, id_app).await;
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let space_uri = format!("at:space/{owner_did}/blue.catbird.partridge.conversation/cooldown");

    let send_reg = |jwt: String, cap_byte: u8| {
        let client = client.clone();
        let base = server.base_url().to_string();
        let space_uri = space_uri.clone();
        async move {
            client
                .post(format!("{base}/xrpc/com.atproto.space.registerCapability"))
                .bearer_auth(&jwt)
                .json(&json!({
                    "space": space_uri,
                    "capPubkeyHex": valid_cap_pubkey_hex(cap_byte),
                }))
                .send()
                .await
                .unwrap()
                .status()
        }
    };

    // 1. Valid owner request seeds protected cache (1 fetch).
    let valid_jwt_1 = mint_owner_es256_bearer(
        &owner_sk,
        &owner_did,
        server.service_did(),
        "com.atproto.space.registerCapability",
    );
    assert_eq!(send_reg(valid_jwt_1, 0x01).await, 200);
    assert_eq!(fetch_count.load(Ordering::SeqCst), 1);

    // 2. After cooldown expires, forged request triggers 1 refresh that FAILS (503).
    tokio::time::sleep(Duration::from_millis(150)).await;
    fail_mode.store(true, Ordering::SeqCst);
    let forged_1 = mint_owner_es256_bearer(
        &forged_sk,
        &owner_did,
        server.service_did(),
        "com.atproto.space.registerCapability",
    );
    assert_eq!(send_reg(forged_1, 0x02).await, 401);
    assert_eq!(fetch_count.load(Ordering::SeqCst), 2);

    // 3. Immediate consecutive forged request must NOT refetch (cooldown reset on failure).
    let forged_2 = mint_owner_es256_bearer(
        &forged_sk,
        &owner_did,
        server.service_did(),
        "com.atproto.space.registerCapability",
    );
    assert_eq!(send_reg(forged_2, 0x03).await, 401);
    assert_eq!(fetch_count.load(Ordering::SeqCst), 2);

    // 4. Legitimate owner still authenticates from protected cache with 0 fetches despite failed refresh.
    let valid_jwt_2 = mint_owner_es256_bearer(
        &owner_sk,
        &owner_did,
        server.service_did(),
        "com.atproto.space.registerCapability",
    );
    assert_eq!(send_reg(valid_jwt_2, 0x04).await, 200);
    assert_eq!(fetch_count.load(Ordering::SeqCst), 2);

    // 5. After cooldown expires again, forged request triggers 1 refresh that SUCCEEDS with unchanged keys.
    tokio::time::sleep(Duration::from_millis(150)).await;
    fail_mode.store(false, Ordering::SeqCst);
    let forged_3 = mint_owner_es256_bearer(
        &forged_sk,
        &owner_did,
        server.service_did(),
        "com.atproto.space.registerCapability",
    );
    assert_eq!(send_reg(forged_3, 0x05).await, 401);
    assert_eq!(fetch_count.load(Ordering::SeqCst), 3);

    // 6. Immediate consecutive forged request must NOT refetch (cooldown reset on unchanged-key success).
    let forged_4 = mint_owner_es256_bearer(
        &forged_sk,
        &owner_did,
        server.service_did(),
        "com.atproto.space.registerCapability",
    );
    assert_eq!(send_reg(forged_4, 0x06).await, 401);
    assert_eq!(fetch_count.load(Ordering::SeqCst), 3);

    server.shutdown().await;
    id_handle.abort();
}
