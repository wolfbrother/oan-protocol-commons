// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use serde_json::Value;
use thiserror::Error;

use crate::{strict_json::reject_duplicate_json_keys, MAX_PRESENTATION_BYTES, VC_CONTEXT};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialRepresentation {
    JsonLdDataIntegrity,
    Enveloped,
    Unsupported,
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
    #[error("vp_credential_format_unsupported")]
    Unsupported,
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
) -> Result<Value, CredentialRepresentationError> {
    match credential.representation {
        CredentialRepresentation::JsonLdDataIntegrity | CredentialRepresentation::Enveloped => {
            Ok(credential.parsed.clone())
        }
        CredentialRepresentation::Unsupported => Err(CredentialRepresentationError::Unsupported),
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
        && value
            .get("@context")
            .and_then(Value::as_array)
            .is_some_and(|contexts| contexts.first().and_then(Value::as_str) == Some(VC_CONTEXT))
    {
        return CredentialRepresentation::Enveloped;
    }
    if value
        .get("@context")
        .and_then(Value::as_array)
        .is_some_and(|contexts| {
            contexts
                .iter()
                .any(|context| context.as_str() == Some(VC_CONTEXT))
        })
    {
        return CredentialRepresentation::JsonLdDataIntegrity;
    }
    CredentialRepresentation::Unsupported
}

