use catbird_atproto::blue_catbird::chat::request_leaf_recovery::RequestLeafRecoveryError;
use catbird_atproto::blue_catbird::chat::{
    DeviceView, LeafRecoveryRequestBody, LeafRecoveryRequestBodyAdmissionProof, LeafRecoveryView,
    LeafRecoveryViewAdmissionProof,
};
use catbird_atproto::blue_catbird::partridge::get_chat_device_keys::{
    ChatDeviceKey, ChatDeviceKeyStatus, ChatDeviceKeyVerificationTier,
};
use catbird_atproto::blue_catbird::partridge::get_recovery_share::{
    GetRecoveryShare, GetRecoveryShareOutput,
};
use catbird_atproto::blue_catbird::partridge::get_recovery_share_capabilities::GetRecoveryShareCapabilitiesOutput;
use catbird_atproto::blue_catbird::partridge::publish_epoch_head::PublishEpochHead;
use catbird_atproto::blue_catbird::partridge::virtual_device::VirtualDevice;
use catbird_atproto::blue_catbird::partridge::SpaceBatchView;

const GENERATION: &str = "a4c334f4-1581-4f8c-9767-e6e7e23e70e2";
const DEV_ID: &str = "22222222-3333-4444-8555-666666666666";
const APPROVER_DEV_ID: &str = "11111111-2222-4333-8444-555555555555";
const SPACE: &str = "at:space/did:plc:authority/blue.catbird.partridge.conversation/conv-0";

fn decode<T: serde::de::DeserializeOwned>(value: &serde_json::Value) -> serde_json::Result<T> {
    serde_json::from_str(&value.to_string())
}

fn base64_std(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
        for _ in chunk.len()..3 {
            out.push('=');
        }
    }
    out
}

#[test]
fn immutable_reference_preserves_order_and_redaction_overlay() {
    let value = serde_json::json!({
        "author": "did:plc:author",
        "rkey": "e33325af1ea2ff20a2e4adb3bc57a67e603222f4202931345c9c1ff47187fa90",
        "space": SPACE,
        "generation": GENERATION,
        "itemCount": 1,
        "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
        "order": {"seq": 9, "chatSeq": 11, "receivedAt": "2026-10-23T12:00:00Z"},
        "redactions": [{
            "messageId": "message", "timestamp": 1792756800000_i64,
            "redaction": {"by": "did:web:chat.example", "reason": "accountDeleted", "redactedAt": "2026-10-23T12:01:00Z"}
        }]
    });
    let parsed: SpaceBatchView = decode(&value).unwrap();
    assert_eq!(parsed.order.seq, 9);
    assert_eq!(parsed.redactions.len(), 1);
    assert_eq!(serde_json::to_value(&parsed).unwrap(), value);
    let mut missing = value;
    missing.as_object_mut().unwrap().remove("redactions");
    let error = decode::<SpaceBatchView>(&missing).unwrap_err().to_string();
    assert!(error.contains("missing field `redactions`"), "{error}");
}

#[test]
fn publish_epoch_head_requires_promotion_sig() {
    let b32 = base64_std(&[0x11; 32]);
    let b64 = base64_std(&[0x22; 64]);
    let b1216 = base64_std(&[0x33; 1216]);
    let epoch = serde_json::json!({
        "epochNumber": 1,
        "authPubkey": {"$bytes": b32},
        "encryptionPubkey": {"$bytes": b1216},
        "signingPubkey": {"$bytes": b32},
        "membersHash": {"$bytes": b32},
        "epochHead": {"$bytes": b32},
        "selfSig": {"$bytes": b64},
        "attestation": {
            "transportPubkey": {"$bytes": b32},
            "sig": {"$bytes": b64}
        }
    });
    let missing_sig = serde_json::json!({"epoch": epoch});
    assert!(decode::<PublishEpochHead>(&missing_sig)
        .unwrap_err()
        .to_string()
        .contains("promotionSig"));
    let valid = serde_json::json!({
        "epoch": epoch,
        "promotionSig": {"$bytes": b64}
    });
    let parsed: PublishEpochHead = decode(&valid).unwrap();
    assert_eq!(parsed.promotion_sig.len(), 64);
}

#[test]
fn chat_device_key_requires_device_id_and_carries_optional_status_and_tier() {
    let b32 = base64_std(&[0x44; 32]);
    let missing_id = serde_json::json!({
        "keyId": "key-1",
        "signingPublicKey": {"$bytes": b32},
        "createdAt": "2026-12-14T10:00:00Z"
    });
    assert!(decode::<ChatDeviceKey>(&missing_id)
        .unwrap_err()
        .to_string()
        .contains("deviceId"));
    let valid = serde_json::json!({
        "deviceId": DEV_ID,
        "keyId": "key-1",
        "signingPublicKey": {"$bytes": b32},
        "createdAt": "2026-12-14T10:00:00Z",
        "status": "active",
        "verificationTier": "verified"
    });
    let parsed: ChatDeviceKey = decode(&valid).unwrap();
    assert_eq!(parsed.device_id.as_str(), DEV_ID);
    assert_eq!(parsed.status, Some(ChatDeviceKeyStatus::Active));
    assert_eq!(
        parsed.verification_tier,
        Some(ChatDeviceKeyVerificationTier::Verified)
    );
}

#[test]
fn virtual_device_accepts_optional_rp_id() {
    let b16 = base64_std(&[0x01; 16]);
    let b32 = base64_std(&[0x02; 32]);
    let b64 = base64_std(&[0x03; 64]);
    let b1216 = base64_std(&[0x04; 1216]);
    let wire = serde_json::json!({
        "formatVersion": 2,
        "vdeviceId": {"$bytes": b16},
        "encryptedDeviceKeyPriv": {"$bytes": b64},
        "encryptedEpochStorageKeyPriv": {"$bytes": b64},
        "encryptedEpochRootKey": {"$bytes": b64},
        "encryptedEpochNumber": {"$bytes": b32},
        "deviceKeyPubkey": {"$bytes": b32},
        "epochStorageKeyPubkey": {"$bytes": b1216},
        "epochStorageKeySig": {"$bytes": b64},
        "mechanism": "passkey",
        "rpId": "passkey.catbird.blue",
        "createdAt": "2026-12-14T10:00:00Z"
    });
    let parsed: VirtualDevice = decode(&wire).unwrap();
    assert_eq!(parsed.rp_id.as_deref(), Some("passkey.catbird.blue"));
}

#[test]
fn recovery_share_v2_hybrid_pq_contract() {
    let caps: GetRecoveryShareCapabilitiesOutput = decode(&serde_json::json!({
        "supported": true,
        "version": 2,
        "hpkeSuite": "HYBRID_MLKEM768_X25519_HKDF_SHA256_AES_256_GCM",
        "keyId": "kek-v2"
    }))
    .unwrap();
    assert_eq!(caps.version, 2);
    assert_eq!(
        caps.hpke_suite.as_str(),
        "HYBRID_MLKEM768_X25519_HKDF_SHA256_AES_256_GCM"
    );

    let req: GetRecoveryShare = decode(&serde_json::json!({
        "vdeviceId": {"$bytes": base64_std(&[0x10; 16])},
        "fetchToken": {"$bytes": base64_std(&[0x20; 32])},
        "recipientPublicKey": {"$bytes": base64_std(&[0x30; 1216])}
    }))
    .unwrap();
    assert_eq!(req.recipient_public_key.len(), 1216);

    let resp: GetRecoveryShareOutput = decode(&serde_json::json!({
        "vdeviceId": {"$bytes": base64_std(&[0x10; 16])},
        "enc": {"$bytes": base64_std(&[0x40; 1120])},
        "sealedShare": {"$bytes": base64_std(&[0x50; 48])}
    }))
    .unwrap();
    assert_eq!(resp.enc.len(), 1120);
    assert_eq!(resp.sealed_share.len(), 48);
}

#[test]
fn device_view_verification_tier_and_leaf_recovery_admission_proofs() {
    let b32 = base64_std(&[0x55; 32]);
    let b64 = base64_std(&[0x66; 64]);
    let device_wire = serde_json::json!({
        "deviceId": DEV_ID,
        "keyId": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "signaturePublicKey": {"$bytes": b32},
        "authGeneration": 1,
        "status": "active",
        "verificationTier": "unattested",
        "createdAt": "2026-12-14T10:00:00.000Z",
        "updatedAt": "2026-12-14T10:00:00.000Z",
        "availablePackageCount": 5,
        "reservedPackageCount": 0
    });
    let dv: DeviceView = decode(&device_wire).unwrap();
    assert_eq!(dv.verification_tier.as_str(), "unattested");

    let mut missing_tier = device_wire;
    missing_tier
        .as_object_mut()
        .unwrap()
        .remove("verificationTier");
    assert!(decode::<DeviceView>(&missing_tier)
        .unwrap_err()
        .to_string()
        .contains("verificationTier"));

    let coords = serde_json::json!({
        "conversationId": GENERATION,
        "generation": 0,
        "stateVersion": 2,
        "groupId": {"$bytes": b32},
        "epoch": 1,
        "groupContextHash": {"$bytes": b32},
        "confirmationTag": {"$bytes": b32},
        "lifecycle": "active"
    });
    let sibling_proof = serde_json::json!({
        "$type": "blue.catbird.chat.defs#siblingLeafApproval",
        "approverDeviceId": APPROVER_DEV_ID,
        "approverKeyId": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        "approverSigningPublicKey": {"$bytes": b32},
        "requesterDeviceId": DEV_ID,
        "requesterSigningPublicKey": {"$bytes": b32},
        "requesterAuthGeneration": 1,
        "issuedAt": "2026-12-14T10:00:00.000Z",
        "signature": {"$bytes": b64}
    });
    let body_wire = serde_json::json!({
        "signatureDomain": "CATBIRD-CHAT-LEAF-RECOVERY-REQUEST\u{0000}",
        "recoveryRequestId": GENERATION,
        "actorDid": "did:plc:ewvi7nxzyoun6zhxrhs64oiz",
        "actorDeviceId": DEV_ID,
        "keyId": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "authGeneration": 1,
        "prior": coords,
        "recoveryKind": "add",
        "idempotencyKey": GENERATION,
        "signedAt": "2026-12-14T10:00:00.000Z",
        "admissionProof": sibling_proof
    });
    let body: LeafRecoveryRequestBody = decode(&body_wire).unwrap();
    assert!(matches!(
        body.admission_proof,
        Some(LeafRecoveryRequestBodyAdmissionProof::SiblingLeafApproval(
            _
        ))
    ));

    let recovery_proof = serde_json::json!({
        "$type": "blue.catbird.chat.defs#recoveryChainProof",
        "epochNumber": 3,
        "epochHead": {"$bytes": b32},
        "promotionSig": {"$bytes": b64}
    });
    let view_wire = serde_json::json!({
        "recoveryRequestId": GENERATION,
        "conversationId": GENERATION,
        "requesterDid": "did:plc:ewvi7nxzyoun6zhxrhs64oiz",
        "requesterDeviceId": DEV_ID,
        "recoveryKind": "add",
        "boundCoordinate": coords,
        "reservation": {
            "recoveryRequestId": GENERATION,
            "conversationId": GENERATION,
            "boundCoordinate": coords,
            "requesterDid": "did:plc:ewvi7nxzyoun6zhxrhs64oiz",
            "requesterDeviceId": DEV_ID,
            "requesterKeyId": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "requesterAuthGeneration": 1,
            "keyPackageRef": {"$bytes": b32},
            "cipherSuite": "MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519",
            "purpose": "leafRecovery",
            "status": "active",
            "expiresAt": "2026-12-14T10:05:00.000Z",
            "keyPackage": {
                "framing": "mlsMessage",
                "contentType": "keyPackage",
                "bytes": {"$bytes": b64},
                "sha256": {"$bytes": b32},
                "keyPackageRef": {"$bytes": b32}
            }
        },
        "status": "open",
        "requestedAt": "2026-12-14T10:00:00.000Z",
        "expiresAt": "2026-12-14T10:05:00.000Z",
        "admissionProof": recovery_proof
    });
    let view: LeafRecoveryView = decode(&view_wire).unwrap();
    assert!(matches!(
        view.admission_proof,
        Some(LeafRecoveryViewAdmissionProof::RecoveryChainProof(_))
    ));

    let err_wire = serde_json::json!({"error": "DeviceUnattested", "message": "unattested device"});
    let err: RequestLeafRecoveryError = decode(&err_wire).unwrap();
    assert!(matches!(err, RequestLeafRecoveryError::DeviceUnattested(_)));
}
