// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use oan_core::CryptoSuite;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{
    canonical_json, hash_hex, sign_bytes_multibase, signature_input, verify_bytes_multibase,
    CryptoError, SigningKey, VerifyingKey,
};

pub const EDDSA_JCS_2022: &str = "eddsa-jcs-2022";
pub const OAN_SM2_SM3_JCS_2026: &str = "oan-sm2-sm3-jcs-2026";
pub const OAN_PRESENTATION_REQUEST_SIGNATURE: &str = "oan-presentation-request-signature";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PresentationSignatureEnvelope<'a, T: Serialize, P: Serialize> {
    document: &'a T,
    proof_options: &'a P,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PresentationRequestSignatureEnvelope<'a, T: Serialize> {
    profile: &'static str,
    request: &'a T,
}

pub fn presentation_cryptosuite(suite: &CryptoSuite) -> &'static str {
    match suite {
        CryptoSuite::Ed25519Sha256Legacy | CryptoSuite::Ed25519Sha256 => EDDSA_JCS_2022,
        CryptoSuite::Sm2Sm3 => OAN_SM2_SM3_JCS_2026,
    }
}

pub fn presentation_signature_input<T: Serialize, P: Serialize>(
    document: &T,
    proof_options: &P,
    suite: CryptoSuite,
) -> Result<Vec<u8>, CryptoError> {
    match suite {
        CryptoSuite::Ed25519Sha256Legacy | CryptoSuite::Ed25519Sha256 => {
            let proof_hash = Sha256::digest(canonical_json(proof_options)?.as_bytes());
            let document_hash = Sha256::digest(canonical_json(document)?.as_bytes());
            let mut input = Vec::with_capacity(64);
            input.extend_from_slice(&proof_hash);
            input.extend_from_slice(&document_hash);
            Ok(input)
        }
        CryptoSuite::Sm2Sm3 => signature_input(
            suite,
            &PresentationSignatureEnvelope {
                document,
                proof_options,
            },
        ),
    }
}

pub fn presentation_request_signature_input<T: Serialize>(
    request: &T,
    suite: CryptoSuite,
) -> Result<Vec<u8>, CryptoError> {
    signature_input(
        suite,
        &PresentationRequestSignatureEnvelope {
            profile: OAN_PRESENTATION_REQUEST_SIGNATURE,
            request,
        },
    )
}

pub fn sign_presentation_request<T: Serialize>(
    request: &T,
    signing_key: &SigningKey,
) -> Result<String, CryptoError> {
    let input = presentation_request_signature_input(request, signing_key.crypto_suite())?;
    sign_bytes_multibase(signing_key, &input)
}

pub fn verify_presentation_request<T: Serialize>(
    request: &T,
    proof_value: &str,
    verifying_key: &VerifyingKey,
) -> Result<(), CryptoError> {
    let input = presentation_request_signature_input(request, verifying_key.crypto_suite())?;
    verify_bytes_multibase(verifying_key, &input, proof_value)
}

pub fn sign_presentation<T: Serialize, P: Serialize>(
    document: &T,
    proof_options: &P,
    signing_key: &SigningKey,
) -> Result<String, CryptoError> {
    let input = presentation_signature_input(document, proof_options, signing_key.crypto_suite())?;
    sign_bytes_multibase(signing_key, &input)
}

pub fn verify_presentation<T: Serialize, P: Serialize>(
    document: &T,
    proof_options: &P,
    proof_value: &str,
    verifying_key: &VerifyingKey,
) -> Result<(), CryptoError> {
    let input =
        presentation_signature_input(document, proof_options, verifying_key.crypto_suite())?;
    verify_bytes_multibase(verifying_key, &input, proof_value)
}

pub fn presentation_sha256_digest<T: Serialize>(value: &T) -> Result<String, CryptoError> {
    Ok(format!(
        "sha256:{}",
        hash_hex(CryptoSuite::Ed25519Sha256, canonical_json(value)?)
    ))
}

