// Copyright (c) 2026 OpenAgenet contributors

//! Explicit boundary between existing OAN credentials and VCDM v2 credentials.
//!
//! Classification never rewrites signed material. Existing OAN-native credentials
//! require an explicit adapter that either reissues a VCDM v2 credential or wraps
//! the original secured representation in an enveloped credential.

use serde_json::Value;
use thiserror::Error;

use crate::{strict_json::reject_duplicate_json_keys, MAX_PRESENTATION_BYTES, VC_V2_CONTEXT};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialRepresentation {
    OanNativeJson,
    VcdmV2JsonLd,
    Enveloped,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PreservedCredential {
    pub representation: CredentialRepresentation,
    pub media_type: String,
    raw_json: String,
    parsed: Value,
}

impl PreservedCredential {
    pub fn raw_json(&self) -> &str {
        &self.raw_json
    }

    pub fn parsed(&self) -> &Value {
        &self.parsed
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum CredentialRepresentationError {
    #[error("vp_malformed")]
    Malformed,
    #[error("vp_too_large")]
    TooLarge,
    #[error("vp_policy_denied")]
    AdapterRequired,
    #[error("vp_credential_invalid")]
    InvalidAdapterOutput,
}

pub trait CredentialRepresentationAdapter {
    fn wrap_or_reissue(
        &self,
        credential: &PreservedCredential,
    ) -> Result<Value, CredentialRepresentationError>;
}

pub fn parse_preserved_credential(
    raw_json: &str,
    media_type: &str,
) -> Result<PreservedCredential, CredentialRepresentationError> {
    if raw_json.len() > MAX_PRESENTATION_BYTES {
        return Err(CredentialRepresentationError::TooLarge);
    }
    reject_duplicate_json_keys(raw_json).map_err(|_| CredentialRepresentationError::Malformed)?;
    let parsed: Value =
        serde_json::from_str(raw_json).map_err(|_| CredentialRepresentationError::Malformed)?;
    if !parsed.is_object() || media_type.is_empty() || media_type.len() > 256 {
        return Err(CredentialRepresentationError::Malformed);
    }
    let representation = classify(&parsed);
    Ok(PreservedCredential {
        representation,
        media_type: media_type.to_owned(),
        raw_json: raw_json.to_owned(),
        parsed,
    })
}

pub fn prepare_credential_for_presentation(
    credential: &PreservedCredential,
    adapter: Option<&dyn CredentialRepresentationAdapter>,
) -> Result<Value, CredentialRepresentationError> {
    match credential.representation {
        CredentialRepresentation::VcdmV2JsonLd | CredentialRepresentation::Enveloped => {
            Ok(credential.parsed.clone())
        }
        CredentialRepresentation::OanNativeJson => {
            let output = adapter
                .ok_or(CredentialRepresentationError::AdapterRequired)?
                .wrap_or_reissue(credential)?;
            if classify(&output) == CredentialRepresentation::OanNativeJson {
                return Err(CredentialRepresentationError::InvalidAdapterOutput);
            }
            Ok(output)
        }
    }
}

fn classify(value: &Value) -> CredentialRepresentation {
    let types = value
        .get("type")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str);
    if types
        .clone()
        .any(|value| value == "EnvelopedVerifiableCredential")
    {
        return CredentialRepresentation::Enveloped;
    }
    if value
        .get("@context")
        .and_then(Value::as_array)
        .is_some_and(|contexts| {
            contexts
                .iter()
                .any(|context| context.as_str() == Some(VC_V2_CONTEXT))
        })
    {
        return CredentialRepresentation::VcdmV2JsonLd;
    }
    CredentialRepresentation::OanNativeJson
}

