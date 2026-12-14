//! Verify all clean-slate + November 12 Spaces, Partridge PQ, Encrypted Circles,
//! Chat pruning/relay, and Push Gateway lexicon bindings are generated in `catbird-atproto`.

use catbird_atproto::blue_catbird::chat::{
    acknowledge_entries::AcknowledgeEntries, approve_device::ApproveDevice,
    create_conversation::CreateConversationError, register_push_gateway::RegisterPushGateway,
    relay_space_credential::RelaySpaceCredential, relay_space_read::RelaySpaceRead,
    AccountDeletedEntry, ApplicationAad, ApplicationEntry, ConversationEntry, DeviceApprovalBody,
    DeviceVerificationTier, DeviceView, RecoveryChainProof, SequencerReceipt, SiblingLeafApproval,
    SignedDeviceApproval,
};
use catbird_atproto::blue_catbird::circle::encrypted as circle_encrypted;
use catbird_atproto::blue_catbird::partridge::{
    attachment_manifest::AttachmentManifest, author_redaction::AuthorRedaction, batch::Batch,
    circle_owner_state::CircleOwnerState, conversation, conversation_policy::ConversationPolicy,
    device::Device, epoch::Epoch, epoch_member::EpochMember, invite_link_secret::InviteLinkSecret,
    mailbox, otc_session::OtcSession, read_state::ReadState, virtual_device::VirtualDevice,
    DeviceRevocation, EpochPublic, OriginalSenderArchiveAttestation, SealedMessage,
};
use catbird_atproto::blue_catbird::push::{deliver::Deliver, register_key::RegisterKey};
use catbird_atproto::com_atproto::space::{
    apply_writes::ApplyWrites, authorize_space_sync::AuthorizeSpaceSync,
    confirm_registration::ConfirmRegistration, get_blob::GetBlob, get_repo::GetRepo,
    list_repo_ops::ListRepoOps, list_writers::ListWriters,
    notify_credentials_revoked::NotifyCredentialsRevoked, notify_repo_update::NotifyRepoUpdate,
    notify_space_update::NotifySpaceUpdate, remove_writer::RemoveWriter,
};

#[test]
fn atproto_space_and_partridge_space_declarations_are_present() {
    let _ = core::mem::size_of::<ApplyWrites>();
    let _ = core::mem::size_of::<AuthorizeSpaceSync>();
    let _ = core::mem::size_of::<ConfirmRegistration>();
    let _ = core::mem::size_of::<ListRepoOps>();
    let _ = core::mem::size_of::<ListWriters>();
    let _ = core::mem::size_of::<GetRepo>();
    let _ = core::mem::size_of::<GetBlob>();
    let _ = core::mem::size_of::<NotifyCredentialsRevoked>();
    let _ = core::mem::size_of::<NotifyRepoUpdate>();
    let _ = core::mem::size_of::<NotifySpaceUpdate>();
    let _ = core::mem::size_of::<RemoveWriter>();

    assert_eq!(mailbox::NSID, "blue.catbird.partridge.mailbox");
    assert_eq!(mailbox::KEY_TYPE, "literal:self");
    assert_eq!(
        mailbox::COLLECTIONS,
        &[
            "blue.catbird.partridge.device",
            "blue.catbird.partridge.virtualDevice",
            "blue.catbird.partridge.epoch",
            "blue.catbird.partridge.epochMember",
            "blue.catbird.partridge.otcSession",
            "blue.catbird.partridge.ownerBatch",
            "blue.catbird.partridge.attachmentManifest",
            "blue.catbird.partridge.readState",
            "blue.catbird.partridge.circleOwnerState",
            "blue.catbird.partridge.inviteLinkSecret",
        ]
    );

    assert_eq!(conversation::NSID, "blue.catbird.partridge.conversation");
    assert_eq!(conversation::KEY_TYPE, "any");
    assert_eq!(
        conversation::COLLECTIONS,
        &[
            "blue.catbird.partridge.batch",
            "blue.catbird.partridge.mek",
            "blue.catbird.partridge.attachmentManifest",
            "blue.catbird.partridge.authorRedaction",
        ]
    );

    assert_eq!(circle_encrypted::NSID, "blue.catbird.circle.encrypted");
}

#[test]
fn clean_slate_partridge_chat_and_push_types_roundtrip() {
    let _ = core::mem::size_of::<ConversationPolicy>();
    let _ = core::mem::size_of::<AttachmentManifest>();
    let _ = core::mem::size_of::<AuthorRedaction>();
    let _ = core::mem::size_of::<OtcSession>();
    let _ = core::mem::size_of::<Batch>();
    let _ = core::mem::size_of::<Device>();
    let _ = core::mem::size_of::<EpochMember>();
    let _ = core::mem::size_of::<VirtualDevice>();
    let _ = core::mem::size_of::<EpochPublic>();
    let _ = core::mem::size_of::<SealedMessage>();

    let _ = core::mem::size_of::<AcknowledgeEntries>();
    let _ = core::mem::size_of::<RegisterPushGateway>();
    let _ = core::mem::size_of::<RelaySpaceCredential>();
    let _ = core::mem::size_of::<RelaySpaceRead>();
    let _ = core::mem::size_of::<AccountDeletedEntry>();
    let _ = core::mem::size_of::<ApplicationAad>();
    let _ = core::mem::size_of::<ApplicationEntry>();
    let _ = core::mem::size_of::<ConversationEntry>();
    let _ = core::mem::size_of::<OriginalSenderArchiveAttestation>();
    let _ = core::mem::size_of::<SequencerReceipt>();
    let _ = CreateConversationError::SignedOperationExpired(None);
    let _check_receipt_fields = |r: &SequencerReceipt| {
        let _: &catbird_atproto::jacquard_common::deps::bytes::Bytes = &r.archive_commitment;
        let _: &catbird_atproto::jacquard_common::deps::bytes::Bytes = &r.group_id;
        let _: i64 = r.epoch;
        let _: &str = r.entry_id.as_ref();
        let _: i64 = r.issued_at_ms;
    };

    let _ = core::mem::size_of::<RegisterKey>();
    let _ = core::mem::size_of::<Deliver>();

    let _ = core::mem::size_of::<ApproveDevice>();
    let _ = core::mem::size_of::<DeviceApprovalBody>();
    let _ = core::mem::size_of::<SignedDeviceApproval>();
    let _ = core::mem::size_of::<DeviceRevocation>();
    let _ = core::mem::size_of::<Epoch>();
    let _ = core::mem::size_of::<ReadState>();
    let _ = core::mem::size_of::<CircleOwnerState>();
    let _ = core::mem::size_of::<InviteLinkSecret>();
    let _check_multi_device_fields = |dv: &DeviceView,
                                      rs: &ReadState,
                                      cos: &CircleOwnerState,
                                      ils: &InviteLinkSecret,
                                      dev: &Device,
                                      ep: &Epoch,
                                      vd: &VirtualDevice| {
        let _ = &dv.device_name;
        let _ = &dv.last_active_at;
        let _ = &dv.dormant_at;
        let _: &DeviceVerificationTier = &dv.verification_tier;
        let _ = core::mem::size_of::<SiblingLeafApproval>();
        let _ = core::mem::size_of::<RecoveryChainProof>();
        let _: i64 = rs.epoch;
        let _: i64 = cos.epoch;
        let _: i64 = ils.epoch;
        let _ = &dev.revocation;
        let _ = &ep.revocations;
        let _ = &ep.revocations_sig;
        let _ = &vd.metadata_sig;
        let _ = &vd.rp_id;
    };
}
