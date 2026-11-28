// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

//! OAN Presentation Request v1 wire model and deterministic validation.

use chrono::{DateTime, Duration, Utc};
use oan_crypto::presentation::presentation_sha256_digest;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use thiserror::Error;

use crate::strict_json::reject_duplicate_json_keys;

pub const OAN_VP_REQUEST_PROFILE_V1: &str = "oan-vp-request-v1";
pub const DEFAULT_REQUEST_LIFETIME_SECONDS: i64 = 60;
pub const MAX_PRESENTATION_REQUEST_BYTES: usize = 65_536;
pub const MAX_CREDENTIAL_REQUIREMENTS: usize = 32;
pub const MAX_REQUIRED_CLAIMS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OanPresentationRequest {
    pub profile: String,
    pub request_id: String,
    pub verifier: String,
    pub expected_holder: String,
    pub audience: String,
    pub purpose: String,
    pub challenge: String,
    pub domain: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub session_id: String,
    pub protocol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    pub operation: String,
    #[serde(default)]
    pub required_credentials: Vec<OanCredentialRequirementItem>,
    #[serde(default)]
    pub optional_credentials: Vec<OanCredentialRequirementItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_binding: Option<OanRequestBinding>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OanCredentialRequirement {
    #[serde(rename = "type")]
    pub credential_type: String,
    #[serde(default)]
    pub trusted_issuers: Vec<String>,
    #[serde(default)]
    pub required_claims: Vec<String>,
}

/// One independently satisfiable request item. Top-level items are combined
/// with AND; alternatives inside `oneOf` are combined with OR. Nested `oneOf`
/// groups are intentionally not part of Profile v1.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OanCredentialRequirementItem {
    Requirement(OanCredentialRequirement),
    OneOf(OanCredentialRequirementOneOf),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OanCredentialRequirementOneOf {
    pub one_of: Vec<OanCredentialRequirement>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OanRequestBinding {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_method: Option<String>,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub business_payload_digest: Option<String>,
    pub service_ref: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum PresentationRequestError {
    #[error("vp_profile_unsupported")]
    UnsupportedProfile,
    #[error("vp_malformed")]
    Malformed,
    #[error("vp_audience_mismatch")]
    AudienceMismatch,
    #[error("vp_request_expired")]
    InvalidLifetime,
    #[error("vp_too_large")]
    TooLarge,
    #[error("vp_malformed")]
    InvalidCredentialRequirement,
    #[error("vp_malformed")]
    InvalidBinding,
    #[error("vp_malformed")]
    Serialization,
}

impl PresentationRequestError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedProfile => "vp_profile_unsupported",
            Self::Malformed => "vp_malformed",
            Self::AudienceMismatch => "vp_audience_mismatch",
            Self::InvalidLifetime => "vp_request_expired",
            Self::TooLarge => "vp_too_large",
            Self::InvalidCredentialRequirement | Self::InvalidBinding | Self::Serialization => {
                "vp_malformed"
            }
        }
    }
}

impl OanPresentationRequest {
    pub fn validate(&self) -> Result<(), PresentationRequestError> {
        if self.profile != OAN_VP_REQUEST_PROFILE_V1 {
            return Err(PresentationRequestError::UnsupportedProfile);
        }
        if !bounded(&self.request_id, 1, 256)
            || !bounded(&self.verifier, 1, 512)
            || !bounded(&self.expected_holder, 1, 512)
            || !bounded(&self.audience, 1, 512)
            || !bounded(&self.purpose, 1, 128)
            || !bounded(&self.challenge, 16, 512)
            || !bounded(&self.domain, 1, 2048)
            || !bounded(&self.session_id, 1, 256)
            || !bounded(&self.protocol, 1, 64)
            || !bounded(&self.operation, 1, 256)
            || self
                .protocol_version
                .as_ref()
                .is_some_and(|value| !bounded(value, 1, 64))
        {
            return Err(PresentationRequestError::Malformed);
        }
        if self.audience != self.expected_holder {
            return Err(PresentationRequestError::AudienceMismatch);
        }
        let lifetime = self.expires_at.signed_duration_since(self.created_at);
        if lifetime <= Duration::zero()
            || lifetime > Duration::seconds(DEFAULT_REQUEST_LIFETIME_SECONDS)
        {
            return Err(PresentationRequestError::InvalidLifetime);
        }
        if self.required_credentials.len() + self.optional_credentials.len()
            > MAX_CREDENTIAL_REQUIREMENTS
        {
            return Err(PresentationRequestError::InvalidCredentialRequirement);
        }
        for requirement in self
            .required_credentials
            .iter()
            .chain(self.optional_credentials.iter())
        {
            requirement.validate()?;
        }
        if let Some(binding) = &self.request_binding {
            binding.validate()?;
        }
        Ok(())
    }

    pub fn binding_digest(&self) -> Result<Option<String>, PresentationRequestError> {
        self.request_binding
            .as_ref()
            .map(|binding| {
                presentation_sha256_digest(binding)
                    .map_err(|_| PresentationRequestError::Serialization)
            })
            .transpose()
    }

    pub fn digest(&self) -> Result<String, PresentationRequestError> {
        self.validate()?;
        presentation_sha256_digest(self).map_err(|_| PresentationRequestError::Serialization)
    }
}

pub fn parse_presentation_request_json(
    input: &str,
) -> Result<OanPresentationRequest, PresentationRequestError> {
    if input.len() > MAX_PRESENTATION_REQUEST_BYTES {
        return Err(PresentationRequestError::TooLarge);
    }
    reject_duplicate_json_keys(input).map_err(|_| PresentationRequestError::Malformed)?;
    let request: OanPresentationRequest =
        serde_json::from_str(input).map_err(|_| PresentationRequestError::Malformed)?;
    request.validate()?;
    Ok(request)
}

impl OanCredentialRequirement {
    pub fn validate(&self) -> Result<(), PresentationRequestError> {
        let unique_issuers = self.trusted_issuers.iter().collect::<HashSet<_>>();
        let unique_claims = self.required_claims.iter().collect::<HashSet<_>>();
        if !bounded(&self.credential_type, 1, 256)
            || self.required_claims.len() > MAX_REQUIRED_CLAIMS
            || unique_issuers.len() != self.trusted_issuers.len()
            || unique_claims.len() != self.required_claims.len()
            || self
                .required_claims
                .iter()
                .any(|pointer| !is_restricted_json_pointer(pointer))
            || self
                .trusted_issuers
                .iter()
                .any(|issuer| !bounded(issuer, 1, 512))
        {
            return Err(PresentationRequestError::InvalidCredentialRequirement);
        }
        Ok(())
    }
}

impl OanCredentialRequirementItem {
    pub fn validate(&self) -> Result<(), PresentationRequestError> {
        match self {
            Self::Requirement(requirement) => requirement.validate(),
            Self::OneOf(group) => {
                if group.one_of.is_empty() || group.one_of.len() > MAX_CREDENTIAL_REQUIREMENTS {
                    return Err(PresentationRequestError::InvalidCredentialRequirement);
                }
                for requirement in &group.one_of {
                    requirement.validate()?;
                }
                Ok(())
            }
        }
    }

    fn alternatives(&self) -> &[OanCredentialRequirement] {
        match self {
            Self::Requirement(requirement) => std::slice::from_ref(requirement),
            Self::OneOf(group) => &group.one_of,
        }
    }
}

/// Evaluates only the deterministic request predicates. It does not establish
/// issuer trust or validate credential proofs/status; callers must do those
/// checks independently and pass only credentials that remain eligible.
/// A credential is consumed by at most one top-level required item in Profile
/// v1, preventing one multi-type credential from silently satisfying several
/// independent requirements.
pub fn required_credentials_satisfied(
    request: &OanPresentationRequest,
    credentials: &[Value],
) -> Result<bool, PresentationRequestError> {
    request.validate()?;
    let mut credential_owner = vec![None; credentials.len()];
    for item_index in 0..request.required_credentials.len() {
        let mut visited = vec![false; credentials.len()];
        if !assign_required_item(
            &request.required_credentials,
            credentials,
            item_index,
            &mut visited,
            &mut credential_owner,
        ) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn assign_required_item(
    items: &[OanCredentialRequirementItem],
    credentials: &[Value],
    item_index: usize,
    visited: &mut [bool],
    credential_owner: &mut [Option<usize>],
) -> bool {
    for (credential_index, credential) in credentials.iter().enumerate() {
        if visited[credential_index]
            || !items[item_index]
                .alternatives()
                .iter()
                .any(|requirement| credential_matches(requirement, credential))
        {
            continue;
        }
        visited[credential_index] = true;
        if credential_owner[credential_index].is_none_or(|previous_item| {
            assign_required_item(items, credentials, previous_item, visited, credential_owner)
        }) {
            credential_owner[credential_index] = Some(item_index);
            return true;
        }
    }
    false
}

fn credential_matches(requirement: &OanCredentialRequirement, credential: &Value) -> bool {
    let Some(object) = credential.as_object() else {
        return false;
    };
    let has_type = match object.get("type") {
        Some(Value::String(value)) => value == &requirement.credential_type,
        Some(Value::Array(values)) => values
            .iter()
            .any(|value| value.as_str() == Some(&requirement.credential_type)),
        _ => false,
    };
    if !has_type {
        return false;
    }
    let issuer = match object.get("issuer") {
        Some(Value::String(value)) => Some(value.as_str()),
        Some(Value::Object(value)) => value.get("id").and_then(Value::as_str),
        _ => None,
    };
    if !requirement.trusted_issuers.is_empty()
        && !issuer.is_some_and(|issuer| {
            requirement
                .trusted_issuers
                .iter()
                .any(|trusted| trusted == issuer)
        })
    {
        return false;
    }
    requirement
        .required_claims
        .iter()
        .all(|pointer| credential.pointer(pointer).is_some())
}

impl OanRequestBinding {
    pub fn validate(&self) -> Result<(), PresentationRequestError> {
        if !bounded(&self.target, 1, 4096)
            || !bounded(&self.service_ref, 1, 1024)
            || self
                .business_payload_digest
                .as_ref()
                .is_some_and(|digest| !is_sha256_digest(digest))
            || self.http_method.as_ref().is_some_and(|method| {
                !bounded(method, 1, 16) || !method.bytes().all(|byte| byte.is_ascii_uppercase())
            })
            || self
                .content_type
                .as_ref()
                .is_some_and(|content_type| !bounded(content_type, 1, 256))
        {
            return Err(PresentationRequestError::InvalidBinding);
        }
        Ok(())
    }
}

fn bounded(value: &str, min: usize, max: usize) -> bool {
    let len = value.len();
    (min..=max).contains(&len)
}

pub fn is_restricted_json_pointer(pointer: &str) -> bool {
    pointer.starts_with('/')
        && pointer.len() <= 512
        && pointer.split('/').skip(1).all(|segment| {
            !segment.is_empty()
                && !segment.contains('*')
                && !segment.contains("..")
                && valid_json_pointer_escapes(segment)
        })
}

fn valid_json_pointer_escapes(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'~' {
            if index + 1 >= bytes.len() || !matches!(bytes[index + 1], b'0' | b'1') {
                return false;
            }
            index += 2;
        } else {
            index += 1;
        }
    }
    true
}

pub fn is_sha256_digest(value: &str) -> bool {
    value
        .strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

