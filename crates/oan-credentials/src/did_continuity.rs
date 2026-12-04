// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use oan_core::{DidDocument, VerificationMethod};
use oan_crypto::{mldsa44::verify_mldsa44_jcs_2024_object, verify_did_document_proof};
use serde_json::Value;

pub fn prepare_multikey_continuity_update(
    current: &DidDocument,
    public_key_multibase: &str,
    method_id: Option<&str>,
) -> Result<DidDocument, String> {
    let signing_method = current
        .proof
        .as_ref()
        .and_then(|proof| proof.verification_method.as_deref())
        .ok_or_else(|| "did_continuity_authorization_missing".to_owned())?;
    if !current
        .verification_method
        .iter()
        .any(|method| method.id == signing_method)
    {
        return Err("did_continuity_authorization_missing".to_owned());
    }
    let default_method = format!("{}#key-multikey", current.id);
    let method_id = method_id.unwrap_or(&default_method);
    if !method_id.starts_with(&format!("{}#", current.id))
        || current
            .verification_method
            .iter()
            .any(|method| method.id == method_id)
    {
        return Err("did_multikey_method_conflict".to_owned());
    }
    validate_multikey(public_key_multibase)?;
    let mut updated = current.clone();
    updated.proof = None;
    updated.verification_method.push(VerificationMethod {
        id: method_id.to_owned(),
        method_type: "Multikey".to_owned(),
        controller: current.id.clone(),
        crypto_suite: None,
        public_key_format: None,
        public_key_multibase: Some(public_key_multibase.to_owned()),
        public_key_jwk: None,
    });
    if !updated
        .authentication
        .iter()
        .any(|value| value == method_id)
    {
        updated.authentication.push(method_id.to_owned());
    }
    if !updated
        .assertion_method
        .iter()
        .any(|value| value == method_id)
    {
        updated.assertion_method.push(method_id.to_owned());
    }
    Ok(updated)
}

pub fn verify_did_document_continuity(
    previous: &DidDocument,
    current: &DidDocument,
) -> Result<(), String> {
    let previous_proof = previous
        .proof
        .as_ref()
        .ok_or_else(|| "did_continuity_binding_invalid".to_owned())?;
    let current_proof = current
        .proof
        .as_ref()
        .ok_or_else(|| "did_continuity_binding_invalid".to_owned())?;
    if previous.id != current.id
        || previous_proof.verification_method != current_proof.verification_method
    {
        return Err("did_continuity_binding_invalid".to_owned());
    }
    for method in &previous.verification_method {
        if !current
            .verification_method
            .iter()
            .any(|candidate| candidate == method)
        {
            return Err("did_continuity_method_removed_or_changed".to_owned());
        }
    }
    for (previous_relationship, current_relationship) in [
        (&previous.authentication, &current.authentication),
        (&previous.assertion_method, &current.assertion_method),
        (
            &previous.capability_invocation,
            &current.capability_invocation,
        ),
    ] {
        if previous_relationship
            .iter()
            .any(|value| !current_relationship.contains(value))
        {
            return Err("did_continuity_relationship_removed".to_owned());
        }
    }
    for method in current
        .verification_method
        .iter()
        .filter(|method| method.method_type == "Multikey")
    {
        let value = method
            .public_key_multibase
            .as_deref()
            .ok_or_else(|| "did_multikey_invalid".to_owned())?;
        if method.controller != current.id || validate_multikey(value).is_err() {
            return Err("did_multikey_invalid".to_owned());
        }
    }
    verify_did_document_proof(previous).map_err(|_| "did_continuity_proof_invalid".to_owned())?;
    verify_did_document_proof(current).map_err(|_| "did_continuity_proof_invalid".to_owned())?;
    Ok(())
}

fn validate_multikey(value: &str) -> Result<(), String> {
    if value.starts_with('u') {
        return oan_core::decode_mldsa44_public_key_multibase(value)
            .map(|_| ())
            .map_err(|_| "did_multikey_invalid".to_owned());
    }
    let encoded = value
        .strip_prefix('z')
        .ok_or_else(|| "did_multikey_invalid".to_owned())?;
    let key = bs58::decode(encoded)
        .into_vec()
        .map_err(|_| "did_multikey_invalid".to_owned())?;
    if key.len() != 34 || key[..2] != [0xed, 0x01] {
        return Err("did_multikey_invalid".to_owned());
    }
    Ok(())
}

pub fn verify_mldsa44_did_document_continuity(
    previous: &Value,
    current: &Value,
    previous_public_key: &[u8],
) -> Result<(), String> {
    let previous_id = previous
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| "did_continuity_binding_invalid".to_owned())?;
    let current_id = current
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| "did_continuity_binding_invalid".to_owned())?;
    let previous_proof = previous
        .get("proof")
        .and_then(Value::as_object)
        .ok_or_else(|| "did_continuity_binding_invalid".to_owned())?;
    let current_proof = current
        .get("proof")
        .and_then(Value::as_object)
        .ok_or_else(|| "did_continuity_binding_invalid".to_owned())?;
    if previous_id != current_id
        || previous_proof.get("verificationMethod") != current_proof.get("verificationMethod")
    {
        return Err("did_continuity_binding_invalid".to_owned());
    }
    let previous_methods = previous
        .get("verificationMethod")
        .and_then(Value::as_array)
        .ok_or_else(|| "did_continuity_method_removed_or_changed".to_owned())?;
    let current_methods = current
        .get("verificationMethod")
        .and_then(Value::as_array)
        .ok_or_else(|| "did_continuity_method_removed_or_changed".to_owned())?;
    if previous_methods
        .iter()
        .any(|method| !current_methods.contains(method))
    {
        return Err("did_continuity_method_removed_or_changed".to_owned());
    }
    for relationship in ["authentication", "assertionMethod", "capabilityInvocation"] {
        let old = previous
            .get(relationship)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let new = current
            .get(relationship)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if old.iter().any(|entry| !new.contains(entry)) {
            return Err("did_continuity_relationship_removed".to_owned());
        }
    }
    for document in [previous, current] {
        let mut unsigned = document.clone();
        let proof = unsigned
            .as_object_mut()
            .and_then(|object| object.remove("proof"))
            .ok_or_else(|| "did_continuity_proof_invalid".to_owned())?;
        let contexts = unsigned
            .get("@context")
            .and_then(Value::as_array)
            .ok_or_else(|| "did_continuity_proof_invalid".to_owned())?
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(ToOwned::to_owned)
                    .ok_or_else(|| "did_continuity_proof_invalid".to_owned())
            })
            .collect::<Result<Vec<_>, _>>()?;
        verify_mldsa44_jcs_2024_object(&unsigned, proof, previous_public_key, contexts)
            .map_err(|_| "did_continuity_proof_invalid".to_owned())?;
    }
    Ok(())
}

