//! AT Protocol Spaces host, synchronization, credential and cryptography support
//! for native Rust and `wasm32-unknown-unknown`. This crate uses Petrel's
//! protocol types. Check out `Petrel/` beside `catbird-atproto/` to resolve
//! its Cargo path dependencies.
//!
//! Space references use `at:space/{authority}/{space_type}/{skey}`. Use
//! [`from_legacy_space_uri`] to translate an older `at://` space URI before
//! validating it.

#![forbid(unsafe_code)]

pub mod capability;
pub mod credential_cache;
pub mod did_resolver;
pub mod did_url;
pub mod host;
pub mod http_signature;
pub mod kem;
pub mod lthash;
pub mod mac;
pub mod signature_replay;
pub mod star;
pub mod sync_engine;
pub mod tokens;
pub mod vectors;

pub use capability::{
    derive_space_read_capability_keypair, mint_space_read_cap_jwt, parse_space_read_cap_jwt,
    verify_space_read_cap_jwt, ParsedSpaceReadCapJwt, SpaceReadCapClaims,
    SPACE_READ_CAP_MAX_LIFETIME_SECS, SPACE_READ_CAP_SALT, SPACE_READ_CAP_TYP,
};

use cid::Cid;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;
use thiserror::Error;

/// Unified error type for `atproto-spaces` cryptographic, token, sync, and Space-host operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SpacesError {
    #[error("invalid space URI: {0}")]
    InvalidSpaceUri(String),

    #[error("invalid space blob locator: {0}")]
    InvalidBlobLocator(String),

    #[error("invalid DID: {0}")]
    InvalidDid(String),

    #[error("invalid did:key: {0}")]
    InvalidDidKey(String),

    #[error("HPKE KEM error: {0}")]
    Kem(String),

    #[error("Space MAC mismatch or malformed header: {0}")]
    MacMismatch(String),

    #[error("LtHash set-hash mismatch: {0}")]
    SetHashMismatch(String),

    #[error("RFC 9421 HTTP signature error: {0}")]
    BadSpaceSignature(String),

    #[error("invalid delegation token: {0}")]
    InvalidDelegationToken(String),

    #[error("invalid space credential: {0}")]
    InvalidSpaceCredential(String),

    #[error("invalid client attestation: {0}")]
    InvalidClientAttestation(String),

    #[error("registration not confirmed: {0}")]
    RegistrationNotConfirmed(String),

    #[error("invalid pagination cursor: {0}")]
    InvalidCursor(String),

    #[error("credential revoked")]
    CredentialRevoked,

    #[error("space not found: {0}")]
    SpaceNotFound(String),

    #[error("space deleted: {0}")]
    SpaceDeleted(String),

    #[error("future or non-monotonic repo revision: {0}")]
    FutureRev(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("storage limit exceeded: {0}")]
    StorageLimitExceeded(String),

    #[error("host storage full: {0}")]
    HostStorageFull(String),

    #[error("STAR archive error: {0}")]
    StarFormat(String),

    #[error("DID resolution error: {0}")]
    DidResolution(String),

    #[error("transport error (status={status:?}, code={code:?}): {message}")]
    Transport {
        status: Option<u16>,
        code: Option<String>,
        message: String,
    },

    #[error("sync error: {0}")]
    Sync(String),
}

impl SpacesError {
    /// Canonical November 12 `com.atproto.space.*` XRPC error code name.
    pub fn atproto_error_name(&self) -> &'static str {
        match self {
            Self::MacMismatch(_) => "InvalidSpaceMac",
            Self::BadSpaceSignature(_) | Self::InvalidSpaceCredential(_) => "InvalidSpaceSignature",
            Self::Forbidden(_) => "AccountNotAuthorized",
            Self::CredentialRevoked => "CredentialRevoked",
            Self::SpaceNotFound(_) => "SpaceNotFound",
            Self::SpaceDeleted(_) => "SpaceDeleted",
            Self::InvalidDelegationToken(_) => "InvalidDelegationToken",
            Self::InvalidClientAttestation(_) => "InvalidClientAttestation",
            Self::RegistrationNotConfirmed(_) => "RegistrationNotConfirmed",
            Self::FutureRev(_) => "FutureRev",
            Self::InvalidCursor(_) => "InvalidCursor",
            Self::StorageLimitExceeded(_) => "StorageLimitExceeded",
            Self::HostStorageFull(_) => "HostStorageFull",
            Self::InvalidSpaceUri(_)
            | Self::InvalidBlobLocator(_)
            | Self::InvalidDid(_)
            | Self::InvalidDidKey(_)
            | Self::Kem(_)
            | Self::SetHashMismatch(_)
            | Self::StarFormat(_)
            | Self::DidResolution(_)
            | Self::Transport { .. }
            | Self::Sync(_) => "InvalidRequest",
        }
    }
}

pub type Result<T> = std::result::Result<T, SpacesError>;

/// Prefix of every Space URI (`at:space/{spaceDid}/{spaceType}/{skey}`), as in the
/// reference `@atproto/syntax` `SPACE_URI_PREFIX`.
pub const SPACE_URI_PREFIX: &str = "at:space/";

/// Rewrites a Space URI in its spaces alpha form, `at://{spaceDid}/space/{rest}`, as
/// `at:space/{spaceDid}/{rest}`. Returns `None` for any other input (including a URI
/// already in the current form). Purely textual, mirroring the reference
/// `fromLegacySpaceUri()`; the result still has to be validated.
///
/// Only for lenient validation of record VALUES written during the alpha (their CIDs
/// cover the old bytes). Request params, credential `sub`s and MAC headers stay strict.
///
/// TODO: remove before beta, along with support for the old form.
pub fn from_legacy_space_uri(input: &str) -> Option<String> {
    let rest = input.strip_prefix("at://")?;
    let (authority, tail) = rest.split_once("/space/")?;
    if authority.is_empty()
        || authority
            .bytes()
            .any(|b| matches!(b, b'/' | b'?' | b'#') || b.is_ascii_whitespace())
    {
        return None;
    }
    Some(format!("{SPACE_URI_PREFIX}{authority}/{tail}"))
}

/// Parsed canonical `at:space/{authority}/{space_type}/{skey}` Space URI (space ref).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SpaceUri {
    pub raw: String,
    pub authority: String,
    pub space_type: String,
    pub rkey: String,
}

impl SpaceUri {
    pub const MAILBOX_SPACE_TYPE: &'static str = "blue.catbird.partridge.mailbox";
    pub const MAILBOX_SKEY: &'static str = "self";
    pub const CONVERSATION_SPACE_TYPE: &'static str = "blue.catbird.partridge.conversation";
    pub const LEGACY_SPACE_COLLECTION: &'static str = "com.atproto.space.space";

    pub fn new(authority: &str, space_type: &str, skey: &str) -> Result<Self> {
        Self::parse(&format!(
            "{SPACE_URI_PREFIX}{authority}/{space_type}/{skey}"
        ))
    }

    /// Canonical personal mailbox Space (`at:space/{did}/blue.catbird.partridge.mailbox/self`).
    pub fn mailbox(did: &str) -> Result<Self> {
        Self::new(did, Self::MAILBOX_SPACE_TYPE, Self::MAILBOX_SKEY)
    }

    /// Canonical conversation Space (`at:space/{authority_did}/blue.catbird.partridge.conversation/{skey}`).
    pub fn conversation(authority_did: &str, skey: &str) -> Result<Self> {
        Self::new(authority_did, Self::CONVERSATION_SPACE_TYPE, skey)
    }

    /// Strictly parse a space ref, `at:space/{did}/{type}/{skey}`. The spaces alpha form
    /// (`at://{did}/space/...`), handle authorities, record URIs, queries and fragments
    /// are rejected.
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty()
            || raw.len() > 8192
            || raw.bytes().any(|b| b <= 0x20 || b == 0x7f)
            || raw.contains('?')
            || raw.contains('#')
        {
            return Err(SpacesError::InvalidSpaceUri(raw.to_string()));
        }
        let Some(rest) = raw.strip_prefix(SPACE_URI_PREFIX) else {
            return Err(SpacesError::InvalidSpaceUri(raw.to_string()));
        };
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
            return Err(SpacesError::InvalidSpaceUri(raw.to_string()));
        }
        let authority = parts[0];
        let space_type = parts[1];
        let rkey = parts[2];
        if !is_valid_did(authority) || !is_valid_nsid(space_type) || !is_valid_rkey(rkey) {
            return Err(SpacesError::InvalidSpaceUri(raw.to_string()));
        }
        Ok(Self {
            raw: raw.to_string(),
            authority: authority.to_string(),
            space_type: space_type.to_string(),
            rkey: rkey.to_string(),
        })
    }

    /// Lenient: identical to [`SpaceUri::parse_lenient`]. Kept under this name because
    /// labyrinth, catbird-mls, catbird-mls-web, nest and mls-ds call it for stored values
    /// and record contents. It accepts the current form and the spaces alpha form
    /// `at://{did}/space/...` (normalized to `at:space/...`); the older hedged
    /// `at://space/...` and `.../com.atproto.space.space/...` spellings are no longer
    /// accepted. Request params, credential `sub`s and MAC headers use
    /// [`SpaceUri::parse`].
    ///
    /// TODO: remove before beta, along with support for the old form.
    pub fn parse_hedged(raw: &str) -> Result<Self> {
        Self::parse_lenient(raw)
    }

    /// Lenient: accept the current form, or the spaces alpha form `at://{did}/space/...`
    /// normalized to `at:space/{did}/...` via [`from_legacy_space_uri`]. Only for
    /// validating record values read back from storage or the network.
    ///
    /// TODO: remove before beta, along with support for the old form.
    pub fn parse_lenient(raw: &str) -> Result<Self> {
        match from_legacy_space_uri(raw) {
            Some(current) => Self::parse(&current),
            None => Self::parse(raw),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Emit `at:space/{authority}/{space_type}/{rkey}` (now the canonical form; same as
    /// [`SpaceUri::as_str`]).
    pub fn to_hedged_uri(&self) -> String {
        format!(
            "{SPACE_URI_PREFIX}{}/{}/{}",
            self.authority, self.space_type, self.rkey
        )
    }

    /// Emit the AT-URI record-collection spelling (`at://{authority}/com.atproto.space.space/...`).
    pub fn to_legacy_space_record_uri(&self) -> String {
        if self.space_type == Self::LEGACY_SPACE_COLLECTION {
            format!(
                "at://{}/{}/{}",
                self.authority,
                Self::LEGACY_SPACE_COLLECTION,
                self.rkey
            )
        } else {
            format!(
                "at://{}/{}/{}:{}",
                self.authority,
                Self::LEGACY_SPACE_COLLECTION,
                self.space_type,
                self.rkey
            )
        }
    }

    /// Canonical `SpaceRecordURI` (`at:space/{authority}/{space_type}/{skey}/{author_did}/{collection}/{rkey}`).
    pub fn record_uri(&self, author_did: &str, collection: &str, rkey: &str) -> Result<String> {
        if !is_valid_did(author_did) || !is_valid_nsid(collection) || !is_valid_rkey(rkey) {
            return Err(SpacesError::InvalidSpaceUri(format!(
                "{}/{author_did}/{collection}/{rkey}",
                self.raw
            )));
        }
        Ok(format!("{}/{author_did}/{collection}/{rkey}", self.raw))
    }
}

impl fmt::Display for SpaceUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl FromStr for SpaceUri {
    type Err = SpacesError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl Serialize for SpaceUri {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for SpaceUri {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Application-local locator for fetching an encrypted Space blob via `com.atproto.space.getBlob`.
///
/// Canonical encoding uses pipe delimiters (`{spaceURI}|{repoDID}|{cid}`). Locators are stored in
/// record values, so parsing is lenient: it also accepts the transitional `{spaceURI}/{repoDID}#{cid}`
/// encoding and a Space URI in the spaces alpha form (`at://{did}/space/...`, normalized to
/// `at:space/...`; TODO: remove before beta). Encoding always emits the current form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceBlobLocator {
    pub space: SpaceUri,
    pub repo: String,
    pub cid: Cid,
}

impl SpaceBlobLocator {
    pub fn new(space: SpaceUri, repo: impl Into<String>, cid: Cid) -> Result<Self> {
        let repo = repo.into();
        if !is_atproto_did(&repo) {
            return Err(SpacesError::InvalidBlobLocator(format!(
                "invalid ATProto repo DID in blob locator: {repo}"
            )));
        }
        Ok(Self { space, repo, cid })
    }

    pub fn parse(raw: &str) -> Result<Self> {
        if raw.contains('|') {
            if raw.contains('#') {
                return Err(SpacesError::InvalidBlobLocator(raw.to_string()));
            }
            let parts: Vec<&str> = raw.split('|').collect();
            if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
                return Err(SpacesError::InvalidBlobLocator(raw.to_string()));
            }
            let space = SpaceUri::parse_lenient(parts[0])
                .map_err(|_| SpacesError::InvalidBlobLocator(raw.to_string()))?;
            let repo = parts[1];
            let cid = parse_canonical_cid(parts[2])
                .ok_or_else(|| SpacesError::InvalidBlobLocator(raw.to_string()))?;
            return Self::new(space, repo, cid);
        }

        let Some((before_hash, raw_cid)) = raw.split_once('#') else {
            return Err(SpacesError::InvalidBlobLocator(raw.to_string()));
        };
        if raw_cid.is_empty() || raw_cid.contains('#') {
            return Err(SpacesError::InvalidBlobLocator(raw.to_string()));
        }
        let Some((raw_space, repo)) = before_hash.rsplit_once('/') else {
            return Err(SpacesError::InvalidBlobLocator(raw.to_string()));
        };
        if raw_space.is_empty() || repo.is_empty() {
            return Err(SpacesError::InvalidBlobLocator(raw.to_string()));
        }
        let space = SpaceUri::parse_lenient(raw_space)
            .map_err(|_| SpacesError::InvalidBlobLocator(raw.to_string()))?;
        let cid = parse_canonical_cid(raw_cid)
            .ok_or_else(|| SpacesError::InvalidBlobLocator(raw.to_string()))?;
        Self::new(space, repo, cid)
    }

    pub fn encoded(&self) -> String {
        format!("{}|{}|{}", self.space.raw, self.repo, self.cid)
    }
}

impl fmt::Display for SpaceBlobLocator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}|{}|{}", self.space.raw, self.repo, self.cid)
    }
}

impl FromStr for SpaceBlobLocator {
    type Err = SpacesError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl Serialize for SpaceBlobLocator {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.encoded())
    }
}

impl<'de> Deserialize<'de> for SpaceBlobLocator {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

fn parse_canonical_cid(raw: &str) -> Option<Cid> {
    let cid: Cid = raw.parse().ok()?;
    if cid.to_string() == raw {
        Some(cid)
    } else {
        None
    }
}

pub fn is_atproto_did(did: &str) -> bool {
    is_valid_did(did) && (did.starts_with("did:plc:") || did.starts_with("did:web:"))
}

/// AT Protocol DID syntax: `did:` + a lowercase ASCII method + `:` + a method-specific
/// identifier of ASCII `[A-Za-z0-9._:%-]` that does not end in `:` or `%`, at most
/// 2048 characters in all. Method-specific rules (did:plc, did:web) are not checked here.
pub fn is_valid_did(did: &str) -> bool {
    if did.len() < 8 || did.len() > 2048 || !did.is_ascii() {
        return false;
    }
    let Some(rest) = did.strip_prefix("did:") else {
        return false;
    };
    let Some((method, specific)) = rest.split_once(':') else {
        return false;
    };
    !method.is_empty()
        && method.bytes().all(|b| b.is_ascii_lowercase())
        && !specific.is_empty()
        && !specific.ends_with(':')
        && !specific.ends_with('%')
        && specific
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'%' | b'-'))
}

/// AT Protocol NSID syntax: ASCII, at most 317 characters, at least three
/// `.`-separated segments. The domain authority (every segment but the last) is at
/// most 253 characters; each of its segments is 1-63 characters of `[A-Za-z0-9-]`,
/// neither starting nor ending with `-`, and the first one must not start with a digit.
/// The name (last segment) is 1-63 ASCII letters and digits starting with a letter.
pub fn is_valid_nsid(nsid: &str) -> bool {
    if nsid.is_empty() || nsid.len() > 317 || !nsid.is_ascii() {
        return false;
    }
    let Some((authority, name)) = nsid.rsplit_once('.') else {
        return false;
    };
    if authority.len() > 253 {
        return false;
    }
    let segments: Vec<&str> = authority.split('.').collect();
    if segments.len() < 2 {
        return false;
    }
    let authority_ok = segments.iter().enumerate().all(|(index, seg)| {
        !seg.is_empty()
            && seg.len() <= 63
            && !seg.starts_with('-')
            && !seg.ends_with('-')
            && !(index == 0 && seg.as_bytes()[0].is_ascii_digit())
            && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    authority_ok
        && !name.is_empty()
        && name.len() <= 63
        && name.as_bytes()[0].is_ascii_alphabetic()
        && name.bytes().all(|b| b.is_ascii_alphanumeric())
}

pub fn is_valid_rkey(rkey: &str) -> bool {
    !rkey.is_empty()
        && rkey.len() <= 512
        && rkey != "."
        && rkey != ".."
        && rkey
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'~' | b':'))
}
