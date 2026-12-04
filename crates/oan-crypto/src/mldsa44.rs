// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use chrono::{DateTime, SecondsFormat, Utc};
use ml_dsa::{
    Keypair, MlDsa44, Signature, SignatureEncoding, Signer, SigningKey, Verifier, VerifyingKey,
};
use oan_core::{
    decode_mldsa44_proof_value, encode_mldsa44_proof_value, encode_mldsa44_public_key_multibase,
    MLDSA44_DATA_INTEGRITY_CONTEXT, MLDSA44_JCS_2024, MLDSA44_MULTIKEY_CONTEXT,
    MLDSA44_PUBLIC_KEY_LENGTH,
};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::mldsa44_contexts::verify_mldsa44_controlled_contexts;
use crate::CryptoError;

const MLDSA44_STEP1_CONTEXTS: [&str; 4] = [
    "https://www.w3.org/ns/did/v1",
    "https://openagenet.xyz/did-oan-specs/v1",
    MLDSA44_DATA_INTEGRITY_CONTEXT,
    MLDSA44_MULTIKEY_CONTEXT,
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mldsa44PreparedInput {
    pub proof_options_jcs: String,
    pub document_jcs: String,
    pub proof_hash_hex: String,
    pub document_hash_hex: String,
    pub verify_data: Vec<u8>,
}

pub struct MlDsa44KeyPair {
    verification_method: String,
    signing_key: SigningKey<MlDsa44>,
    public_key: Vec<u8>,
}

impl MlDsa44KeyPair {
    pub fn from_seed(verification_method: impl Into<String>, seed: [u8; 32]) -> Self {
        let signing_key = SigningKey::<MlDsa44>::from_seed(&seed.into());
        let public_key = signing_key.verifying_key().encode().to_vec();
        Self {
            verification_method: verification_method.into(),
            signing_key,
            public_key,
        }
    }

    pub fn verification_method(&self) -> &str {
        &self.verification_method
    }

    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key
    }

    pub fn public_key_multibase(&self) -> Result<String, CryptoError> {
        encode_mldsa44_public_key_multibase(self.public_key_bytes())
            .map_err(|_| CryptoError::InvalidPublicKeyEncoding)
    }

    pub fn sign_prepared(&self, input: &[u8]) -> Result<String, CryptoError> {
        let signature: Signature<MlDsa44> = self.signing_key.sign(input);
        encode_mldsa44_proof_value(signature.to_bytes().as_slice())
            .map_err(|_| CryptoError::InvalidSignature)
    }
}

pub fn verify_mldsa44_prepared(
    input: &[u8],
    proof_value: &str,
    public_key: &[u8],
) -> Result<(), CryptoError> {
    if public_key.len() != MLDSA44_PUBLIC_KEY_LENGTH {
        return Err(CryptoError::InvalidPublicKeyEncoding);
    }
    let signature_bytes =
        decode_mldsa44_proof_value(proof_value).map_err(|_| CryptoError::InvalidSignature)?;
    let signature = Signature::<MlDsa44>::try_from(signature_bytes.as_slice())
        .map_err(|_| CryptoError::InvalidSignature)?;
    let encoded_key = public_key
        .try_into()
        .map_err(|_| CryptoError::InvalidPublicKeyEncoding)?;
    VerifyingKey::<MlDsa44>::decode(encoded_key)
        .verify(input, &signature)
        .map_err(|_| CryptoError::InvalidSignature)
}

pub async fn sign_mldsa44_jcs_2024<T: Serialize>(
    document: &T,
    key_pair: &MlDsa44KeyPair,
    context: Vec<String>,
    created: DateTime<Utc>,
    proof_purpose: &str,
) -> Result<Value, CryptoError> {
    let document = serde_json::to_value(document)?;
    validate_context(&document, &context)?;
    verify_mldsa44_controlled_contexts(&context)?;
    let mut proof = json!({
        "@context": context,
        "type": "DataIntegrityProof",
        "cryptosuite": MLDSA44_JCS_2024,
        "created": created.to_rfc3339_opts(SecondsFormat::Secs, true),
        "verificationMethod": key_pair.verification_method(),
        "proofPurpose": proof_purpose,
    });
    let prepared = prepare_mldsa44_jcs_2024(&document, &proof)?;
    let signature: Signature<MlDsa44> = key_pair.signing_key.sign(&prepared.verify_data);
    proof["proofValue"] = Value::String(
        encode_mldsa44_proof_value(signature.to_bytes().as_slice())
            .map_err(|_| CryptoError::InvalidSignature)?,
    );
    Ok(proof)
}

pub fn sign_mldsa44_jcs_2024_object<T: Serialize>(
    document: &T,
    key_pair: &MlDsa44KeyPair,
    context: Vec<String>,
    created: DateTime<Utc>,
    proof_purpose: &str,
) -> Result<Value, CryptoError> {
    sign_mldsa44_jcs_2024_object_with_precision(
        document,
        key_pair,
        context,
        created,
        proof_purpose,
        SecondsFormat::Secs,
    )
}

pub fn sign_mldsa44_jcs_2024_object_millis<T: Serialize>(
    document: &T,
    key_pair: &MlDsa44KeyPair,
    context: Vec<String>,
    created: DateTime<Utc>,
    proof_purpose: &str,
) -> Result<Value, CryptoError> {
    sign_mldsa44_jcs_2024_object_with_precision(
        document,
        key_pair,
        context,
        created,
        proof_purpose,
        SecondsFormat::Millis,
    )
}

fn sign_mldsa44_jcs_2024_object_with_precision<T: Serialize>(
    document: &T,
    key_pair: &MlDsa44KeyPair,
    context: Vec<String>,
    created: DateTime<Utc>,
    proof_purpose: &str,
    precision: SecondsFormat,
) -> Result<Value, CryptoError> {
    let document = serde_json::to_value(document)?;
    validate_object_context(&document, &context)?;
    let mut proof = json!({
        "@context": context,
        "type": "DataIntegrityProof",
        "cryptosuite": MLDSA44_JCS_2024,
        "created": created.to_rfc3339_opts(precision, true),
        "verificationMethod": key_pair.verification_method(),
        "proofPurpose": proof_purpose,
    });
    let prepared = prepare_mldsa44_jcs_2024(&document, &proof)?;
    let signature: Signature<MlDsa44> = key_pair.signing_key.sign(&prepared.verify_data);
    proof["proofValue"] = Value::String(
        encode_mldsa44_proof_value(signature.to_bytes().as_slice())
            .map_err(|_| CryptoError::InvalidSignature)?,
    );
    Ok(proof)
}

pub fn verify_mldsa44_jcs_2024<T: Serialize>(
    document: &T,
    proof: Value,
    public_key: &[u8],
    expected_context: Vec<String>,
) -> Result<(), CryptoError> {
    if public_key.len() != MLDSA44_PUBLIC_KEY_LENGTH {
        return Err(CryptoError::InvalidPublicKeyEncoding);
    }
    let document = serde_json::to_value(document)?;
    validate_context(&document, &expected_context)?;
    verify_mldsa44_controlled_contexts(&expected_context)?;
    validate_proof(&proof, &expected_context, SecondsFormat::Secs)?;
    let signature_bytes = decode_mldsa44_proof_value(
        proof
            .get("proofValue")
            .and_then(Value::as_str)
            .ok_or(CryptoError::InvalidProof)?,
    )
    .map_err(|_| CryptoError::InvalidSignature)?;
    let signature = Signature::<MlDsa44>::try_from(signature_bytes.as_slice())
        .map_err(|_| CryptoError::InvalidSignature)?;
    let encoded_key = public_key
        .try_into()
        .map_err(|_| CryptoError::InvalidPublicKeyEncoding)?;
    let verifying_key = VerifyingKey::<MlDsa44>::decode(encoded_key);
    let prepared = prepare_mldsa44_jcs_2024(&document, &proof)?;
    verifying_key
        .verify(&prepared.verify_data, &signature)
        .map_err(|_| CryptoError::InvalidSignature)
}

pub fn verify_mldsa44_jcs_2024_object<T: Serialize>(
    document: &T,
    proof: Value,
    public_key: &[u8],
    expected_context: Vec<String>,
) -> Result<(), CryptoError> {
    verify_mldsa44_jcs_2024_object_with_precision(
        document,
        proof,
        public_key,
        expected_context,
        SecondsFormat::Secs,
    )
}

pub fn verify_mldsa44_jcs_2024_object_millis<T: Serialize>(
    document: &T,
    proof: Value,
    public_key: &[u8],
    expected_context: Vec<String>,
) -> Result<(), CryptoError> {
    verify_mldsa44_jcs_2024_object_with_precision(
        document,
        proof,
        public_key,
        expected_context,
        SecondsFormat::Millis,
    )
}

fn verify_mldsa44_jcs_2024_object_with_precision<T: Serialize>(
    document: &T,
    proof: Value,
    public_key: &[u8],
    expected_context: Vec<String>,
    precision: SecondsFormat,
) -> Result<(), CryptoError> {
    if public_key.len() != MLDSA44_PUBLIC_KEY_LENGTH {
        return Err(CryptoError::InvalidPublicKeyEncoding);
    }
    let document = serde_json::to_value(document)?;
    validate_object_context(&document, &expected_context)?;
    validate_proof(&proof, &expected_context, precision)?;
    let signature_bytes = decode_mldsa44_proof_value(
        proof
            .get("proofValue")
            .and_then(Value::as_str)
            .ok_or(CryptoError::InvalidProof)?,
    )
    .map_err(|_| CryptoError::InvalidSignature)?;
    let signature = Signature::<MlDsa44>::try_from(signature_bytes.as_slice())
        .map_err(|_| CryptoError::InvalidSignature)?;
    let encoded_key = public_key
        .try_into()
        .map_err(|_| CryptoError::InvalidPublicKeyEncoding)?;
    let verifying_key = VerifyingKey::<MlDsa44>::decode(encoded_key);
    let prepared = prepare_mldsa44_jcs_2024(&document, &proof)?;
    verifying_key
        .verify(&prepared.verify_data, &signature)
        .map_err(|_| CryptoError::InvalidSignature)
}

fn validate_object_context(document: &Value, expected: &[String]) -> Result<(), CryptoError> {
    let actual = document
        .get("@context")
        .and_then(Value::as_array)
        .ok_or(CryptoError::InvalidProof)?;
    if expected.is_empty()
        || actual.len() != expected.len()
        || actual
            .iter()
            .zip(expected)
            .any(|(left, right)| left.as_str() != Some(right))
        || expected
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != expected.len()
    {
        return Err(CryptoError::InvalidProof);
    }
    Ok(())
}

fn validate_context(document: &Value, expected: &[String]) -> Result<(), CryptoError> {
    let actual = document
        .get("@context")
        .and_then(Value::as_array)
        .ok_or(CryptoError::InvalidProof)?;
    if actual.len() != expected.len()
        || actual
            .iter()
            .zip(expected)
            .any(|(left, right)| left.as_str() != Some(right))
    {
        return Err(CryptoError::InvalidProof);
    }
    if expected.len() != MLDSA44_STEP1_CONTEXTS.len()
        || expected
            .iter()
            .zip(MLDSA44_STEP1_CONTEXTS)
            .any(|(actual, required)| actual != required)
        || expected
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != expected.len()
    {
        return Err(CryptoError::InvalidProof);
    }
    Ok(())
}

fn validate_proof(
    proof: &Value,
    expected_context: &[String],
    precision: SecondsFormat,
) -> Result<(), CryptoError> {
    let verification_method = proof
        .get("verificationMethod")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty());
    let proof_purpose = proof
        .get("proofPurpose")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty());
    let created = proof
        .get("created")
        .and_then(Value::as_str)
        .filter(|value| {
            DateTime::parse_from_rfc3339(value)
                .ok()
                .map(|parsed| parsed.with_timezone(&Utc).to_rfc3339_opts(precision, true) == *value)
                .unwrap_or(false)
        });
    if proof.get("type").and_then(Value::as_str) != Some("DataIntegrityProof")
        || proof.get("cryptosuite").and_then(Value::as_str) != Some(MLDSA44_JCS_2024)
        || verification_method.is_none()
        || proof_purpose.is_none()
        || created.is_none()
    {
        return Err(CryptoError::UnsupportedCryptoSuite);
    }
    let actual_context = proof
        .get("@context")
        .and_then(Value::as_array)
        .ok_or(CryptoError::InvalidProof)?;
    if actual_context.len() != expected_context.len()
        || actual_context
            .iter()
            .zip(expected_context)
            .any(|(left, right)| left.as_str() != Some(right))
    {
        return Err(CryptoError::InvalidProof);
    }
    Ok(())
}

pub fn prepare_mldsa44_jcs_2024(
    document: &Value,
    proof: &Value,
) -> Result<Mldsa44PreparedInput, CryptoError> {
    validate_ijson(document)?;
    validate_ijson(proof)?;
    let mut normalized_document = document.clone();
    normalized_document["@context"] = proof
        .get("@context")
        .cloned()
        .ok_or(CryptoError::InvalidProof)?;
    let mut proof_options = proof.clone();
    proof_options
        .as_object_mut()
        .ok_or(CryptoError::InvalidProof)?
        .remove("proofValue");
    let proof_jcs = serde_jcs::to_string(&proof_options).map_err(CryptoError::Serialization)?;
    let document_jcs =
        serde_jcs::to_string(&normalized_document).map_err(CryptoError::Serialization)?;
    let proof_hash = Sha256::digest(proof_jcs.as_bytes());
    let document_hash = Sha256::digest(document_jcs.as_bytes());
    let mut output = Vec::with_capacity(64);
    output.extend_from_slice(&proof_hash);
    output.extend_from_slice(&document_hash);
    Ok(Mldsa44PreparedInput {
        proof_options_jcs: proof_jcs,
        document_jcs,
        proof_hash_hex: hex::encode(proof_hash),
        document_hash_hex: hex::encode(document_hash),
        verify_data: output,
    })
}

fn validate_ijson(value: &Value) -> Result<(), CryptoError> {
    const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
    match value {
        Value::Number(number) => {
            let valid = number
                .as_i64()
                .map(|value| value.unsigned_abs() <= MAX_SAFE_INTEGER)
                .or_else(|| number.as_u64().map(|value| value <= MAX_SAFE_INTEGER))
                .or_else(|| {
                    number.as_f64().map(|value| {
                        value.is_finite()
                            && (!value.fract().eq(&0.0) || value.abs() <= MAX_SAFE_INTEGER as f64)
                    })
                })
                .unwrap_or(false);
            if !valid {
                return Err(CryptoError::InvalidProof);
            }
        }
        Value::Array(values) => {
            for value in values {
                validate_ijson(value)?;
            }
        }
        Value::Object(values) => {
            for value in values.values() {
                validate_ijson(value)?;
            }
        }
        _ => {}
    }
    Ok(())
}
