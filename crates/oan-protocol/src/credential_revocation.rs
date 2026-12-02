// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use chrono::{DateTime, Utc};
use oan_core::{DataIntegrityProof, DidDocument};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const PURPOSE_CREDENTIAL_REVOCATION_PUBLISH: &str = "credential-revocation-publish";
pub const PATH_ROOT_CREDENTIAL_REVOCATIONS_PUBLISH: &str = "/root/credential-revocations/publish";
pub const PURPOSE_REGISTRATION_CREDENTIAL_REVOCATION: &str = "credential-revocation";
pub const PATH_REGISTRATION_CREDENTIAL_REVOCATION_PREFIX: &str = "/credentials/";
pub const PATH_REGISTRATION_CREDENTIAL_REVOCATION_SUFFIX: &str = "/revoke";
pub const REGISTRATION_CREDENTIAL_REVOCATION_MAX_CLOCK_SKEW_SECONDS: i64 = 300;
pub const REGISTRATION_CREDENTIAL_REVOCATION_REASONS: [&str; 6] = [
    "controller_request",
    "key_compromise",
    "policy_violation",
    "operator_action",
    "subject_decommissioned",
    "issuance_error",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegistrationCredentialRevokeChallenge {
    pub credential_id: String,
    pub controller_did: String,
    pub verification_method: String,
    pub purpose: String,
    pub audience: String,
    pub reason_code: String,
    pub idempotency_key: String,
    pub nonce: String,
    pub created: DateTime<Utc>,
}

impl RegistrationCredentialRevokeChallenge {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.credential_id.is_empty() || self.credential_id.len() > 512 {
            return Err("credential_revocation_identifier_invalid");
        }
        if !self.controller_did.starts_with("did:oan:")
            || self.controller_did.len() > 256
            || !self
                .verification_method
                .starts_with(&format!("{}#", self.controller_did))
            || self.verification_method.len() > 512
        {
            return Err("credential_revocation_controller_invalid");
        }
        if self.purpose != PURPOSE_REGISTRATION_CREDENTIAL_REVOCATION {
            return Err("credential_revocation_purpose_invalid");
        }
        if !self.audience.starts_with("did:oan:") || self.audience.len() > 256 {
            return Err("credential_revocation_audience_invalid");
        }
        if !REGISTRATION_CREDENTIAL_REVOCATION_REASONS.contains(&self.reason_code.as_str()) {
            return Err("credential_revocation_reason_invalid");
        }
        if !(16..=256).contains(&self.idempotency_key.len())
            || self.idempotency_key.trim() != self.idempotency_key
            || !(16..=256).contains(&self.nonce.len())
            || self.nonce.trim() != self.nonce
        {
            return Err("credential_revocation_replay_binding_invalid");
        }
        Ok(())
    }

    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, &'static str> {
        self.validate()?;
        let value =
            serde_json::to_value(self).map_err(|_| "credential_revocation_encoding_invalid")?;
        Ok(oan_core::oan_canonical_json(&value).into_bytes())
    }

    pub fn validate_at(
        &self,
        expected_audience: &str,
        now: DateTime<Utc>,
    ) -> Result<(), &'static str> {
        self.validate()?;
        if self.audience != expected_audience {
            return Err("credential_revocation_audience_invalid");
        }
        let skew =
            chrono::Duration::seconds(REGISTRATION_CREDENTIAL_REVOCATION_MAX_CLOCK_SKEW_SECONDS);
        if self.created > now + skew || now > self.created + skew {
            return Err("credential_revocation_timestamp_invalid");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegistrationCredentialRevokeRequest {
    pub challenge: RegistrationCredentialRevokeChallenge,
    pub controller_did_document: DidDocument,
    pub proof: DataIntegrityProof,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegistrationCredentialRevokeResponse {
    pub status: String,
    pub credential_id: String,
    pub request_id: String,
    pub delivery_status: CredentialRevocationDeliveryStatus,
}

pub const ACTION_ROOT_REVOCATION_ADDRESS_SET: u8 = 61;
pub const ACTION_ROOT_REVOCATION_ADDRESS_DISABLE: u8 = 62;
pub const ACTION_ROOT_ISSUER_STATE_CREATE: u8 = 63;
pub const ACTION_ISSUER_ROOT_PROXY: u8 = 71;
pub const ACTION_ISSUER_ROOT_OR_ISSUER: u8 = 72;
pub const ACTION_ISSUER_DIRECT: u8 = 73;
pub const ACTION_ISSUER_REVOCATION_DISABLE: u8 = 74;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialRevocationPublishMode {
    #[default]
    RootProxy,
    RootOrIssuer,
    IssuerDirect,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialRevocationDeliveryStatus {
    #[default]
    Ready,
    Leased,
    Confirmed,
    Retry,
    DeadLetter,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialRevocationConfigPayload {
    pub action_type: u8,
    pub subject_type: u8,
    pub target_did: String,
    pub issuer_authorization_version: u64,
    pub expected_config_version: u64,
}

impl CredentialRevocationConfigPayload {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !matches!(
            self.action_type,
            ACTION_ROOT_REVOCATION_ADDRESS_SET
                | ACTION_ROOT_REVOCATION_ADDRESS_DISABLE
                | ACTION_ROOT_ISSUER_STATE_CREATE
                | ACTION_ISSUER_ROOT_PROXY
                | ACTION_ISSUER_ROOT_OR_ISSUER
                | ACTION_ISSUER_DIRECT
                | ACTION_ISSUER_REVOCATION_DISABLE
        ) {
            return Err("credential_revocation_action_invalid");
        }
        if self.target_did.is_empty() || self.target_did.len() > 256 {
            return Err("credential_revocation_target_did_invalid");
        }
        if self.issuer_authorization_version == 0 {
            return Err("credential_revocation_authorization_version_invalid");
        }
        Ok(())
    }

    pub fn bcs_bytes(&self) -> Result<Vec<u8>, &'static str> {
        self.validate()?;
        let did = self.target_did.as_bytes();
        let mut output = Vec::with_capacity(2 + 5 + did.len() + 16);
        output.push(self.action_type);
        output.push(self.subject_type);
        encode_uleb128(did.len() as u64, &mut output);
        output.extend_from_slice(did);
        output.extend_from_slice(&self.issuer_authorization_version.to_le_bytes());
        output.extend_from_slice(&self.expected_config_version.to_le_bytes());
        Ok(output)
    }

    pub fn params_hash(&self) -> Result<String, &'static str> {
        Ok(hex_lower(&Sha256::digest(self.bcs_bytes()?)))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialRevokedEvent {
    pub issuer_state_id: String,
    pub credential_id_digest: String,
    pub issuer_sequence: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialRevocationPublishPayload {
    pub issuer_did: String,
    pub issuer_state_id: String,
    pub credential_id_digest: String,
    pub idempotency_key: String,
    pub publish_config_version: u64,
}

impl CredentialRevocationPublishPayload {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.issuer_did.is_empty() || self.issuer_did.len() > 256 {
            return Err("credential_revocation_issuer_invalid");
        }
        validate_hex_32(
            &self.issuer_state_id,
            "credential_revocation_state_id_invalid",
        )?;
        validate_hex_32(
            &self.credential_id_digest,
            "credential_revocation_digest_invalid",
        )?;
        if !(16..=256).contains(&self.idempotency_key.len())
            || self.idempotency_key.trim() != self.idempotency_key
        {
            return Err("credential_revocation_idempotency_key_invalid");
        }
        if self.publish_config_version == 0 {
            return Err("credential_revocation_config_version_invalid");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialRevocationPublishRequest {
    pub payload: CredentialRevocationPublishPayload,
    pub envelope: crate::SignedRequestEnvelope,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialRevocationPublishResultStatus {
    Accepted,
    Pending,
    Confirmed,
    Rejected,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialRevocationPublishResponse {
    pub status: CredentialRevocationPublishResultStatus,
    pub request_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transaction_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer_sequence: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialRevocationOutboxRecord {
    pub request_id: String,
    pub issuer_did: String,
    pub issuer_state_id: String,
    pub credential_id_digest: String,
    pub publish_mode: CredentialRevocationPublishMode,
    pub publish_config_version: u64,
    pub reason_code: String,
    pub status: CredentialRevocationDeliveryStatus,
    #[serde(default)]
    pub attempts: u32,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_attempt_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transaction_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer_sequence: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirmed_at: Option<DateTime<Utc>>,
}

pub fn issuer_key(issuer_did: &str) -> [u8; 32] {
    Sha256::digest(issuer_did.as_bytes()).into()
}

pub fn credential_id_digest(issuer_did: &str, credential_id: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(issuer_did.as_bytes());
    hasher.update([0]);
    hasher.update(credential_id.as_bytes());
    hasher.finalize().into()
}

pub fn credential_id_digest_hex(issuer_did: &str, credential_id: &str) -> String {
    hex_lower(&credential_id_digest(issuer_did, credential_id))
}

pub fn canonical_hex_32(value: &str) -> Result<String, &'static str> {
    let value = value.strip_prefix("0x").unwrap_or(value);
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("credential_revocation_hex_32_invalid");
    }
    Ok(value.to_ascii_lowercase())
}

fn validate_hex_32(value: &str, error: &'static str) -> Result<(), &'static str> {
    canonical_hex_32(value).map(|_| ()).map_err(|_| error)
}

fn encode_uleb128(mut value: u64, output: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        output.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

