// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use oan_crypto::{
    presentation::presentation_cryptosuite, sign_bytes_multibase, signature_input,
    verify_bytes_multibase, SigningKey, VerifyingKey,
};
use oan_protocol::infrastructure_admission::InfrastructureAdmissionDocument;
use oan_protocol::infrastructure_admission::InfrastructureAdmissionProof;
use serde::Serialize;
use serde_json::{json, Value};
use thiserror::Error;

pub const INFRASTRUCTURE_ADMISSION_SIGNATURE_PROFILE: &str =
    "oan-infrastructure-admission-signature-v1";
pub const MAX_INFRASTRUCTURE_ADMISSION_BYTES: usize = 1_048_576;

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum InfrastructureAdmissionSignatureError {
    #[error("admission_request_malformed")]
    Malformed,
    #[error("admission_node_signature_invalid")]
    InvalidSignature,
}

pub fn infrastructure_admission_signature_input<T: Serialize>(
    document: &T,
    suite: oan_core::CryptoSuite,
) -> Result<Vec<u8>, InfrastructureAdmissionSignatureError> {
    let unsigned = unsigned_document(document)?;
    signature_input(
        suite,
        &json!({
            "profile": INFRASTRUCTURE_ADMISSION_SIGNATURE_PROFILE,
            "document": unsigned,
        }),
    )
    .map_err(|_| InfrastructureAdmissionSignatureError::Malformed)
}

pub fn create_infrastructure_admission_proof<T: Serialize>(
    document: &T,
    verification_method: String,
    proof_purpose: String,
    signing_key: &SigningKey,
) -> Result<InfrastructureAdmissionProof, InfrastructureAdmissionSignatureError> {
    let input = infrastructure_admission_signature_input(document, signing_key.crypto_suite())?;
    let proof_value = sign_bytes_multibase(signing_key, &input)
        .map_err(|_| InfrastructureAdmissionSignatureError::InvalidSignature)?;
    Ok(InfrastructureAdmissionProof {
        proof_type: "DataIntegrityProof".to_owned(),
        cryptosuite: presentation_cryptosuite(&signing_key.crypto_suite()).to_owned(),
        verification_method,
        proof_purpose,
        proof_value,
    })
}

pub fn verify_infrastructure_admission_proof<T: Serialize>(
    document: &T,
    proof: &InfrastructureAdmissionProof,
    verifying_key: &VerifyingKey,
) -> Result<(), InfrastructureAdmissionSignatureError> {
    if proof.proof_type != "DataIntegrityProof"
        || proof.cryptosuite != presentation_cryptosuite(&verifying_key.crypto_suite())
        || !proof.proof_value.starts_with('z')
    {
        return Err(InfrastructureAdmissionSignatureError::InvalidSignature);
    }
    let input = infrastructure_admission_signature_input(document, verifying_key.crypto_suite())?;
    verify_bytes_multibase(verifying_key, &input, &proof.proof_value)
        .map_err(|_| InfrastructureAdmissionSignatureError::InvalidSignature)
}

pub fn parse_infrastructure_admission_json(
    input: &str,
    binding_subject_did: Option<&str>,
) -> Result<InfrastructureAdmissionDocument, InfrastructureAdmissionSignatureError> {
    if input.len() > MAX_INFRASTRUCTURE_ADMISSION_BYTES {
        return Err(InfrastructureAdmissionSignatureError::Malformed);
    }
    crate::strict_json::reject_duplicate_json_keys(input)
        .map_err(|_| InfrastructureAdmissionSignatureError::Malformed)?;
    let raw: Value = serde_json::from_str(input)
        .map_err(|_| InfrastructureAdmissionSignatureError::Malformed)?;
    let document: InfrastructureAdmissionDocument = serde_json::from_value(raw.clone())
        .map_err(|_| InfrastructureAdmissionSignatureError::Malformed)?;
    document
        .validate_shape(binding_subject_did)
        .map_err(|_| InfrastructureAdmissionSignatureError::Malformed)?;
    if serde_json::to_value(&document)
        .map_err(|_| InfrastructureAdmissionSignatureError::Malformed)?
        != raw
    {
        return Err(InfrastructureAdmissionSignatureError::Malformed);
    }
    Ok(document)
}

fn unsigned_document<T: Serialize>(
    document: &T,
) -> Result<Value, InfrastructureAdmissionSignatureError> {
    let mut value = serde_json::to_value(document)
        .map_err(|_| InfrastructureAdmissionSignatureError::Malformed)?;
    let object = value
        .as_object_mut()
        .ok_or(InfrastructureAdmissionSignatureError::Malformed)?;
    object.remove("proof");
    Ok(value)
}

