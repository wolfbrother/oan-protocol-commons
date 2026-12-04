// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use std::collections::HashSet;

use chrono::{DateTime, Utc};
use oan_core::MLDSA44_JCS_2024;
use oan_crypto::{
    mldsa44::{prepare_mldsa44_jcs_2024, verify_mldsa44_prepared, MlDsa44KeyPair},
    presentation::{
        presentation_cryptosuite, presentation_sha256_digest,
        sign_presentation as sign_presentation_bytes,
        verify_presentation as verify_presentation_bytes, EDDSA_JCS_2022, OAN_SM2_SM3_JCS_2026,
    },
    CryptoError, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::presentation_request::{
    is_sha256_digest, OanPresentationRequest, PresentationRequestError,
};
use crate::strict_json::reject_duplicate_json_keys;

pub const OAN_VP_PROFILE: &str = "oan-vp";
pub const OAN_VP_CONTEXT: &str = "https://www.openagenet.xyz/ns/credentials";
pub const MAX_PRESENTATION_BYTES: usize = 1_048_576;
pub const MAX_PRESENTED_CREDENTIALS: usize = 32;
pub const MAX_VP_JSON_DEPTH: usize = 64;
pub const MAX_VP_CONTAINER_ENTRIES: usize = 256;
pub const MAX_VP_STRING_BYTES: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OanVpErrorCode {
    VpMalformed,
    VpProfileUnsupported,
    VpRequestUnknown,
    VpRequestExpired,
    VpRequestSignatureInvalid,
    VpChallengeMismatch,
    VpReplayDetected,
    VpAudienceMismatch,
    VpSessionMismatch,
    VpRequestBindingMismatch,
    VpHolderProofInvalid,
    VpHolderKeyVersionUnknown,
    VpHolderRelationshipInvalid,
    VpCredentialMissing,
    VpCredentialInvalid,
    VpCredentialExpired,
    VpCredentialRevoked,
    VpCredentialStatusUnknown,
    VpIssuerUntrusted,
    VpIssuerAuthorizationTimeInvalid,
    VpGovernanceRejected,
    VpPolicyDenied,
    VpTooLarge,
    VpCryptoTimeout,
    VpCryptoBudgetExceeded,
}

pub const ALL_OAN_VP_ERROR_CODES: [OanVpErrorCode; 25] = [
    OanVpErrorCode::VpMalformed,
    OanVpErrorCode::VpProfileUnsupported,
    OanVpErrorCode::VpRequestUnknown,
    OanVpErrorCode::VpRequestExpired,
    OanVpErrorCode::VpRequestSignatureInvalid,
    OanVpErrorCode::VpChallengeMismatch,
    OanVpErrorCode::VpReplayDetected,
    OanVpErrorCode::VpAudienceMismatch,
    OanVpErrorCode::VpSessionMismatch,
    OanVpErrorCode::VpRequestBindingMismatch,
    OanVpErrorCode::VpHolderProofInvalid,
    OanVpErrorCode::VpHolderKeyVersionUnknown,
    OanVpErrorCode::VpHolderRelationshipInvalid,
    OanVpErrorCode::VpCredentialMissing,
    OanVpErrorCode::VpCredentialInvalid,
    OanVpErrorCode::VpCredentialExpired,
    OanVpErrorCode::VpCredentialRevoked,
    OanVpErrorCode::VpCredentialStatusUnknown,
    OanVpErrorCode::VpIssuerUntrusted,
    OanVpErrorCode::VpIssuerAuthorizationTimeInvalid,
    OanVpErrorCode::VpGovernanceRejected,
    OanVpErrorCode::VpPolicyDenied,
    OanVpErrorCode::VpTooLarge,
    OanVpErrorCode::VpCryptoTimeout,
    OanVpErrorCode::VpCryptoBudgetExceeded,
];

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OanVerifiablePresentation {
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    pub id: String,
    #[serde(rename = "type")]
    pub presentation_type: Vec<String>,
    pub holder: String,
    pub verifiable_credential: Vec<Value>,
    pub presentation_context: OanPresentationContext,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof: Option<OanPresentationProof>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OanPresentationContext {
    pub profile: String,
    pub request_id: String,
    pub verifier: String,
    pub purpose: String,
    pub session_id: String,
    pub protocol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    pub operation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_binding_digest: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OanPresentationProof {
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    #[serde(rename = "type")]
    pub proof_type: String,
    pub cryptosuite: String,
    pub created: DateTime<Utc>,
    pub verification_method: String,
    pub proof_purpose: String,
    pub challenge: String,
    pub domain: String,
    pub proof_value: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OanPresentationProofOptions<'a> {
    #[serde(rename = "@context")]
    pub context: &'a [String],
    #[serde(rename = "type")]
    pub proof_type: &'a str,
    pub cryptosuite: &'a str,
    pub created: DateTime<Utc>,
    pub verification_method: &'a str,
    pub proof_purpose: &'a str,
    pub challenge: &'a str,
    pub domain: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PresentationDecision {
    Allow,
    Deny,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationCheckState {
    Valid,
    Invalid,
    Unknown,
    NotChecked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayCheckState {
    Fresh,
    Replayed,
    Unknown,
    NotChecked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialStatusState {
    Active,
    Suspended,
    Revoked,
    Expired,
    Unknown,
    Stale,
    NotChecked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimsPolicyState {
    Satisfied,
    Unsatisfied,
    NotChecked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GovernanceState {
    Active,
    Suspended,
    Revoked,
    Unknown,
    Stale,
    NotChecked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FreshnessState {
    Current,
    Stale,
    Unknown,
    NotChecked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PresentationVerificationChecks {
    pub structure: VerificationCheckState,
    pub holder_proof: VerificationCheckState,
    pub request_binding: VerificationCheckState,
    pub replay: ReplayCheckState,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PresentationCryptographicVerification {
    pub structure: VerificationCheckState,
    pub holder_proof: VerificationCheckState,
    pub credential_proofs: VerificationCheckState,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PresentationBusinessValidation {
    pub request_binding: VerificationCheckState,
    pub replay: ReplayCheckState,
    pub credential_status: VerificationCheckState,
    pub issuer_authorization: VerificationCheckState,
    pub governance: VerificationCheckState,
    pub policy: VerificationCheckState,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialVerificationResult {
    #[serde(rename = "type")]
    pub credential_type: String,
    pub issuer: String,
    pub subject: String,
    pub cryptosuite: String,
    #[serde(rename = "verificationMethod")]
    pub verification_method: String,
    pub signature: VerificationCheckState,
    pub status: CredentialStatusState,
    pub issuer_authorization: VerificationCheckState,
    pub claims_policy: ClaimsPolicyState,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GovernanceVerificationResult {
    pub state: GovernanceState,
    pub freshness: FreshnessState,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EffectiveClaims {
    pub subject_did: String,
    pub credential_types: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OanPresentationVerificationResult {
    pub schema_version: String,
    pub contract_digest: String,
    pub decision: PresentationDecision,
    pub error_code: Option<OanVpErrorCode>,
    pub representation: String,
    pub cryptosuite: String,
    pub media_type: String,
    pub verifier_version: String,
    pub caller: String,
    pub tenant: String,
    pub holder: String,
    pub verifier: String,
    pub request_id: String,
    pub session_id: String,
    pub operation: String,
    pub request_binding_digest: Option<String>,
    pub presentation_digest: String,
    pub presentation: PresentationVerificationChecks,
    pub verification: PresentationCryptographicVerification,
    pub validation: PresentationBusinessValidation,
    pub credentials: Vec<CredentialVerificationResult>,
    pub governance: GovernanceVerificationResult,
    pub effective_claims: EffectiveClaims,
    pub receipt_id: String,
    pub verified_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum PresentationError {
    #[error("vp_malformed")]
    Malformed,
    #[error("vp_profile_unsupported")]
    UnsupportedProfile,
    #[error("vp_request_expired")]
    Expired,
    #[error("vp_audience_mismatch")]
    AudienceMismatch,
    #[error("vp_challenge_mismatch")]
    ChallengeMismatch,
    #[error("vp_session_mismatch")]
    SessionMismatch,
    #[error("vp_request_binding_mismatch")]
    RequestBindingMismatch,
    #[error("vp_holder_proof_invalid")]
    HolderProofInvalid,
    #[error("vp_credential_invalid")]
    CredentialInvalid,
    #[error("vp_too_large")]
    TooLarge,
    #[error("vp_malformed")]
    Serialization,
}

impl PresentationError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Malformed => "vp_malformed",
            Self::UnsupportedProfile => "vp_profile_unsupported",
            Self::Expired => "vp_request_expired",
            Self::AudienceMismatch => "vp_audience_mismatch",
            Self::ChallengeMismatch => "vp_challenge_mismatch",
            Self::SessionMismatch => "vp_session_mismatch",
            Self::RequestBindingMismatch => "vp_request_binding_mismatch",
            Self::HolderProofInvalid => "vp_holder_proof_invalid",
            Self::CredentialInvalid => "vp_credential_invalid",
            Self::TooLarge => "vp_too_large",
            Self::Serialization => "vp_malformed",
        }
    }
}

impl From<CryptoError> for PresentationError {
    fn from(_: CryptoError) -> Self {
        Self::HolderProofInvalid
    }
}

impl From<PresentationRequestError> for PresentationError {
    fn from(error: PresentationRequestError) -> Self {
        match error {
            PresentationRequestError::UnsupportedProfile => Self::UnsupportedProfile,
            PresentationRequestError::AudienceMismatch => Self::AudienceMismatch,
            PresentationRequestError::InvalidLifetime => Self::Expired,
            PresentationRequestError::TooLarge => Self::TooLarge,
            PresentationRequestError::Serialization => Self::Serialization,
            _ => Self::Malformed,
        }
    }
}

impl OanVerifiablePresentation {
    pub fn validate_structure(&self) -> Result<(), PresentationError> {
        if self.context != [crate::VC_CONTEXT.to_owned(), OAN_VP_CONTEXT.to_owned()]
            || self.presentation_type
                != [
                    "VerifiablePresentation".to_owned(),
                    "OanAgentPresentation".to_owned(),
                ]
            || self.presentation_context.profile != OAN_VP_PROFILE
        {
            return Err(PresentationError::UnsupportedProfile);
        }
        if !bounded(&self.id, 1, 256)
            || !bounded(&self.holder, 1, 512)
            || !bounded(&self.presentation_context.request_id, 1, 256)
            || !bounded(&self.presentation_context.verifier, 1, 512)
            || !bounded(&self.presentation_context.purpose, 1, 128)
            || !bounded(&self.presentation_context.session_id, 1, 256)
            || !bounded(&self.presentation_context.protocol, 1, 64)
            || !bounded(&self.presentation_context.operation, 1, 256)
            || self
                .presentation_context
                .protocol_version
                .as_ref()
                .is_some_and(|value| !bounded(value, 1, 64))
            || self
                .presentation_context
                .request_binding_digest
                .as_ref()
                .is_some_and(|digest| !is_sha256_digest(digest))
        {
            return Err(PresentationError::Malformed);
        }
        if self.verifiable_credential.len() > MAX_PRESENTED_CREDENTIALS {
            return Err(PresentationError::TooLarge);
        }
        if serde_json::to_vec(self)
            .map_err(|_| PresentationError::Serialization)?
            .len()
            > MAX_PRESENTATION_BYTES
        {
            return Err(PresentationError::TooLarge);
        }
        let mut digests = HashSet::new();
        for credential in &self.verifiable_credential {
            if !credential.is_object() || !json_value_within_limits(credential, 0) {
                return Err(PresentationError::CredentialInvalid);
            }
            let digest = presentation_sha256_digest(credential)
                .map_err(|_| PresentationError::Serialization)?;
            if !digests.insert(digest) {
                return Err(PresentationError::CredentialInvalid);
            }
        }
        if self.presentation_context.created_at >= self.presentation_context.expires_at {
            return Err(PresentationError::Expired);
        }
        if let Some(proof) = &self.proof {
            if proof.context != [crate::VC_CONTEXT.to_owned(), OAN_VP_CONTEXT.to_owned()]
                || proof.proof_type != "DataIntegrityProof"
                || !matches!(
                    proof.cryptosuite.as_str(),
                    EDDSA_JCS_2022 | OAN_SM2_SM3_JCS_2026 | MLDSA44_JCS_2024
                )
                || proof.proof_purpose != "authentication"
                || proof.created != self.presentation_context.created_at
                || !proof
                    .verification_method
                    .starts_with(&format!("{}#", self.holder))
                || !bounded(&proof.verification_method, 1, 1024)
                || !bounded(&proof.challenge, 16, 512)
                || !bounded(&proof.domain, 1, 2048)
                || !valid_proof_value(&proof.cryptosuite, &proof.proof_value)
            {
                return Err(PresentationError::HolderProofInvalid);
            }
        }
        Ok(())
    }

    pub fn digest(&self) -> Result<String, PresentationError> {
        presentation_sha256_digest(self).map_err(|_| PresentationError::Serialization)
    }

    pub fn validate_signed_structure(&self) -> Result<(), PresentationError> {
        self.validate_structure()?;
        if self.proof.is_none() {
            return Err(PresentationError::HolderProofInvalid);
        }
        Ok(())
    }
}

fn bounded(value: &str, min: usize, max: usize) -> bool {
    let len = value.len();
    (min..=max).contains(&len)
}

fn valid_proof_value(cryptosuite: &str, proof_value: &str) -> bool {
    if cryptosuite == MLDSA44_JCS_2024 {
        return proof_value.len() == oan_core::MLDSA44_PROOF_VALUE_LENGTH
            && proof_value.starts_with('u')
            && oan_core::decode_mldsa44_proof_value(proof_value).is_ok();
    }
    bounded(proof_value, 2, 1024) && proof_value.starts_with('z')
}

fn json_value_within_limits(value: &Value, depth: usize) -> bool {
    if depth > MAX_VP_JSON_DEPTH {
        return false;
    }
    match value {
        Value::String(value) => value.len() <= MAX_VP_STRING_BYTES,
        Value::Array(values) => {
            values.len() <= MAX_VP_CONTAINER_ENTRIES
                && values
                    .iter()
                    .all(|value| json_value_within_limits(value, depth + 1))
        }
        Value::Object(values) => {
            values.len() <= MAX_VP_CONTAINER_ENTRIES
                && values.iter().all(|(key, value)| {
                    key.len() <= MAX_VP_STRING_BYTES && json_value_within_limits(value, depth + 1)
                })
        }
        _ => true,
    }
}

pub fn parse_presentation_json(
    input: &str,
) -> Result<OanVerifiablePresentation, PresentationError> {
    if input.len() > MAX_PRESENTATION_BYTES {
        return Err(PresentationError::TooLarge);
    }
    reject_duplicate_json_keys(input).map_err(|_| PresentationError::Malformed)?;
    let presentation: OanVerifiablePresentation =
        serde_json::from_str(input).map_err(|_| PresentationError::Malformed)?;
    presentation.validate_signed_structure()?;
    Ok(presentation)
}

#[allow(clippy::too_many_arguments)]
pub fn create_presentation_payload(
    id: String,
    request: &OanPresentationRequest,
    holder: String,
    credentials: Vec<Value>,
    created_at: DateTime<Utc>,
) -> Result<OanVerifiablePresentation, PresentationError> {
    request.validate()?;
    if holder != request.expected_holder {
        return Err(PresentationError::AudienceMismatch);
    }
    if created_at < request.created_at || created_at > request.expires_at {
        return Err(PresentationError::Expired);
    }
    let presentation = OanVerifiablePresentation {
        context: vec![crate::VC_CONTEXT.to_owned(), OAN_VP_CONTEXT.to_owned()],
        id,
        presentation_type: vec![
            "VerifiablePresentation".to_owned(),
            "OanAgentPresentation".to_owned(),
        ],
        holder,
        verifiable_credential: credentials,
        presentation_context: OanPresentationContext {
            profile: OAN_VP_PROFILE.to_owned(),
            request_id: request.request_id.clone(),
            verifier: request.verifier.clone(),
            purpose: request.purpose.clone(),
            session_id: request.session_id.clone(),
            protocol: request.protocol.clone(),
            protocol_version: request.protocol_version.clone(),
            operation: request.operation.clone(),
            request_binding_digest: request.binding_digest()?,
            created_at,
            expires_at: request.expires_at,
        },
        proof: None,
    };
    presentation.validate_structure()?;
    Ok(presentation)
}

pub fn sign_presentation(
    mut presentation: OanVerifiablePresentation,
    request: &OanPresentationRequest,
    verification_method: String,
    signing_key: &SigningKey,
    created: DateTime<Utc>,
) -> Result<OanVerifiablePresentation, PresentationError> {
    if presentation.proof.is_some()
        || !verification_method.starts_with(&format!("{}#", presentation.holder))
        || created != presentation.presentation_context.created_at
    {
        return Err(PresentationError::HolderProofInvalid);
    }
    verify_presentation_bindings(&presentation, request)?;
    let cryptosuite = presentation_cryptosuite(&signing_key.crypto_suite());
    let context = vec![crate::VC_CONTEXT.to_owned(), OAN_VP_CONTEXT.to_owned()];
    let options = OanPresentationProofOptions {
        context: &context,
        proof_type: "DataIntegrityProof",
        cryptosuite,
        created,
        verification_method: &verification_method,
        proof_purpose: "authentication",
        challenge: &request.challenge,
        domain: &request.domain,
    };
    let proof_value = sign_presentation_bytes(&presentation, &options, signing_key)?;
    presentation.proof = Some(OanPresentationProof {
        context: context.clone(),
        proof_type: options.proof_type.to_owned(),
        cryptosuite: options.cryptosuite.to_owned(),
        created: options.created,
        verification_method: verification_method.clone(),
        proof_purpose: options.proof_purpose.to_owned(),
        challenge: options.challenge.to_owned(),
        domain: options.domain.to_owned(),
        proof_value,
    });
    Ok(presentation)
}

pub fn verify_presentation_proof(
    presentation: &OanVerifiablePresentation,
    verifying_key: &VerifyingKey,
) -> Result<(), PresentationError> {
    presentation.validate_structure()?;
    let proof = presentation
        .proof
        .as_ref()
        .ok_or(PresentationError::HolderProofInvalid)?;
    if proof.proof_type != "DataIntegrityProof"
        || proof.proof_purpose != "authentication"
        || proof.cryptosuite != presentation_cryptosuite(&verifying_key.crypto_suite())
        || !proof
            .verification_method
            .starts_with(&format!("{}#", presentation.holder))
        || proof.created != presentation.presentation_context.created_at
        || proof.challenge.len() < 16
        || proof.domain.is_empty()
        || !proof.proof_value.starts_with('z')
    {
        return Err(PresentationError::HolderProofInvalid);
    }
    let unsigned = OanVerifiablePresentation {
        proof: None,
        ..presentation.clone()
    };
    let options = OanPresentationProofOptions {
        context: &proof.context,
        proof_type: &proof.proof_type,
        cryptosuite: &proof.cryptosuite,
        created: proof.created,
        verification_method: &proof.verification_method,
        proof_purpose: &proof.proof_purpose,
        challenge: &proof.challenge,
        domain: &proof.domain,
    };
    verify_presentation_bytes(&unsigned, &options, &proof.proof_value, verifying_key)
        .map_err(|_| PresentationError::HolderProofInvalid)
}

pub fn sign_presentation_mldsa44(
    mut presentation: OanVerifiablePresentation,
    request: &OanPresentationRequest,
    signing_key: &MlDsa44KeyPair,
    created: DateTime<Utc>,
) -> Result<OanVerifiablePresentation, PresentationError> {
    if presentation.proof.is_some()
        || !signing_key
            .verification_method()
            .starts_with(&format!("{}#", presentation.holder))
        || created != presentation.presentation_context.created_at
    {
        return Err(PresentationError::HolderProofInvalid);
    }
    verify_presentation_bindings(&presentation, request)?;
    let context = vec![crate::VC_CONTEXT.to_owned(), OAN_VP_CONTEXT.to_owned()];
    let mut proof = OanPresentationProof {
        context,
        proof_type: "DataIntegrityProof".to_owned(),
        cryptosuite: MLDSA44_JCS_2024.to_owned(),
        created,
        verification_method: signing_key.verification_method().to_owned(),
        proof_purpose: "authentication".to_owned(),
        challenge: request.challenge.clone(),
        domain: request.domain.clone(),
        proof_value: String::new(),
    };
    let prepared = prepare_mldsa44_jcs_2024(
        &serde_json::to_value(&presentation).map_err(|_| PresentationError::Serialization)?,
        &serde_json::to_value(&proof).map_err(|_| PresentationError::Serialization)?,
    )
    .map_err(|_| PresentationError::HolderProofInvalid)?;
    proof.proof_value = signing_key
        .sign_prepared(&prepared.verify_data)
        .map_err(|_| PresentationError::HolderProofInvalid)?;
    presentation.proof = Some(proof);
    presentation.validate_signed_structure()?;
    Ok(presentation)
}

pub fn verify_presentation_proof_mldsa44(
    presentation: &OanVerifiablePresentation,
    public_key: &[u8],
) -> Result<(), PresentationError> {
    presentation.validate_signed_structure()?;
    let proof = presentation
        .proof
        .as_ref()
        .ok_or(PresentationError::HolderProofInvalid)?;
    if proof.cryptosuite != MLDSA44_JCS_2024 {
        return Err(PresentationError::HolderProofInvalid);
    }
    let unsigned = OanVerifiablePresentation {
        proof: None,
        ..presentation.clone()
    };
    let prepared = prepare_mldsa44_jcs_2024(
        &serde_json::to_value(unsigned).map_err(|_| PresentationError::Serialization)?,
        &serde_json::to_value(proof).map_err(|_| PresentationError::Serialization)?,
    )
    .map_err(|_| PresentationError::HolderProofInvalid)?;
    verify_mldsa44_prepared(&prepared.verify_data, &proof.proof_value, public_key)
        .map_err(|_| PresentationError::HolderProofInvalid)
}

pub fn verify_presentation_bindings(
    presentation: &OanVerifiablePresentation,
    request: &OanPresentationRequest,
) -> Result<(), PresentationError> {
    request.validate()?;
    presentation.validate_structure()?;
    let context = &presentation.presentation_context;
    if presentation.holder != request.expected_holder || context.verifier != request.verifier {
        return Err(PresentationError::AudienceMismatch);
    }
    if context.request_id != request.request_id
        || context.purpose != request.purpose
        || context.operation != request.operation
        || context.protocol != request.protocol
        || context.protocol_version != request.protocol_version
        || context.request_binding_digest != request.binding_digest()?
    {
        return Err(PresentationError::RequestBindingMismatch);
    }
    if context.session_id != request.session_id {
        return Err(PresentationError::SessionMismatch);
    }
    if context.created_at < request.created_at || context.expires_at > request.expires_at {
        return Err(PresentationError::Expired);
    }
    if let Some(proof) = &presentation.proof {
        if proof.challenge != request.challenge {
            return Err(PresentationError::ChallengeMismatch);
        }
        if proof.domain != request.domain {
            return Err(PresentationError::AudienceMismatch);
        }
    }
    Ok(())
}

