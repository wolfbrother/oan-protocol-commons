// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, Verifier};
use oan_core::{decode_mldsa44_public_key_multibase, CryptoSuite, DidDocument, MLDSA44_JCS_2024};
use oan_crypto::{
    mldsa44::{
        sign_mldsa44_jcs_2024_object_millis, verify_mldsa44_jcs_2024_object_millis, MlDsa44KeyPair,
    },
    sign_bytes_multibase, verify_bytes_multibase, verifying_key_from_public_key_jwk, SigningKey,
    VerifyingKey,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{builtin_credential_policy, CredentialError, OAN_CREDENTIAL_CONTEXT, VC_CONTEXT};

pub const EDDSA_JCS_2022: &str = "eddsa-jcs-2022";
pub const OAN_SM2_SM3_JCS_2026: &str = "oan-sm2-sm3-jcs-2026";
pub const DATA_INTEGRITY_PROOF: &str = "DataIntegrityProof";
pub const ED25519_MULTIKEY_PREFIX: [u8; 2] = [0xed, 0x01];
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialDataIntegrityProof {
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    #[serde(rename = "type")]
    pub proof_type: String,
    pub cryptosuite: String,
    #[serde(with = "rfc3339_millis")]
    pub created: DateTime<Utc>,
    pub verification_method: String,
    pub proof_purpose: String,
    pub proof_value: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProofConfiguration<'a> {
    #[serde(rename = "@context")]
    context: &'a [String],
    #[serde(rename = "type")]
    proof_type: &'a str,
    cryptosuite: &'a str,
    #[serde(with = "rfc3339_millis")]
    created: DateTime<Utc>,
    verification_method: &'a str,
    proof_purpose: &'a str,
}

pub fn sign_eddsa_jcs_credential(
    unsecured_document: &Value,
    verification_method: String,
    created: DateTime<Utc>,
    signing_key: &SigningKey,
) -> Result<CredentialDataIntegrityProof, CredentialError> {
    let SigningKey::Ed25519 { key, .. } = signing_key else {
        return Err(CredentialError::UnsupportedCryptosuite);
    };
    let created = DateTime::from_timestamp_millis(created.timestamp_millis())
        .ok_or(CredentialError::InvalidSignature)?;
    let context = credential_context(unsecured_document)?;
    let proof_configuration = ProofConfiguration {
        context: &context,
        proof_type: DATA_INTEGRITY_PROOF,
        cryptosuite: EDDSA_JCS_2022,
        created,
        verification_method: &verification_method,
        proof_purpose: "assertionMethod",
    };
    let input = signature_input(unsecured_document, &proof_configuration)?;
    let signature = key.sign(&input).to_bytes();
    Ok(CredentialDataIntegrityProof {
        context,
        proof_type: DATA_INTEGRITY_PROOF.to_owned(),
        cryptosuite: EDDSA_JCS_2022.to_owned(),
        created,
        verification_method,
        proof_purpose: "assertionMethod".to_owned(),
        proof_value: format!("z{}", bs58::encode(signature).into_string()),
    })
}

pub fn verify_eddsa_jcs_credential(
    secured_document: &Value,
    verifying_key: &VerifyingKey,
) -> Result<(), CredentialError> {
    validate_current_credential_structure(secured_document)?;
    let proof: CredentialDataIntegrityProof = serde_json::from_value(
        secured_document
            .get("proof")
            .cloned()
            .ok_or(CredentialError::MissingProof)?,
    )?;
    if proof.proof_type != DATA_INTEGRITY_PROOF
        || proof.cryptosuite != EDDSA_JCS_2022
        || proof.proof_purpose != "assertionMethod"
        || proof.verification_method.is_empty()
    {
        return Err(CredentialError::InvalidSignature);
    }
    let VerifyingKey::Ed25519 { key, .. } = verifying_key else {
        return Err(CredentialError::UnsupportedCryptosuite);
    };
    let encoded = proof
        .proof_value
        .strip_prefix('z')
        .ok_or(CredentialError::InvalidSignature)?;
    let signature: [u8; 64] = bs58::decode(encoded)
        .into_vec()
        .map_err(|_| CredentialError::InvalidSignature)?
        .try_into()
        .map_err(|_| CredentialError::InvalidSignature)?;
    let proof_configuration = ProofConfiguration {
        context: &proof.context,
        proof_type: &proof.proof_type,
        cryptosuite: &proof.cryptosuite,
        created: proof.created,
        verification_method: &proof.verification_method,
        proof_purpose: &proof.proof_purpose,
    };
    let input = signature_input(secured_document, &proof_configuration)?;
    key.verify(&input, &Signature::from_bytes(&signature))
        .map_err(|_| CredentialError::InvalidSignature)
}

pub fn sign_sm2_jcs_credential(
    unsecured_document: &Value,
    verification_method: String,
    created: DateTime<Utc>,
    signing_key: &SigningKey,
) -> Result<CredentialDataIntegrityProof, CredentialError> {
    if !matches!(signing_key, SigningKey::Sm2 { .. }) {
        return Err(CredentialError::UnsupportedCryptosuite);
    }
    let created = DateTime::from_timestamp_millis(created.timestamp_millis())
        .ok_or(CredentialError::InvalidSignature)?;
    let context = credential_context(unsecured_document)?;
    let proof_configuration = ProofConfiguration {
        context: &context,
        proof_type: DATA_INTEGRITY_PROOF,
        cryptosuite: OAN_SM2_SM3_JCS_2026,
        created,
        verification_method: &verification_method,
        proof_purpose: "assertionMethod",
    };
    let input = signature_input(unsecured_document, &proof_configuration)?;
    Ok(CredentialDataIntegrityProof {
        context,
        proof_type: DATA_INTEGRITY_PROOF.to_owned(),
        cryptosuite: OAN_SM2_SM3_JCS_2026.to_owned(),
        created,
        verification_method,
        proof_purpose: "assertionMethod".to_owned(),
        proof_value: sign_bytes_multibase(signing_key, &input)?,
    })
}

pub fn verify_sm2_jcs_credential(
    secured_document: &Value,
    verifying_key: &VerifyingKey,
) -> Result<(), CredentialError> {
    validate_current_credential_structure(secured_document)?;
    let proof: CredentialDataIntegrityProof = serde_json::from_value(
        secured_document
            .get("proof")
            .cloned()
            .ok_or(CredentialError::MissingProof)?,
    )?;
    if proof.proof_type != DATA_INTEGRITY_PROOF
        || proof.cryptosuite != OAN_SM2_SM3_JCS_2026
        || proof.proof_purpose != "assertionMethod"
        || proof.verification_method.is_empty()
        || !matches!(verifying_key, VerifyingKey::Sm2 { .. })
    {
        return Err(CredentialError::UnsupportedCryptosuite);
    }
    let proof_configuration = ProofConfiguration {
        context: &proof.context,
        proof_type: &proof.proof_type,
        cryptosuite: &proof.cryptosuite,
        created: proof.created,
        verification_method: &proof.verification_method,
        proof_purpose: &proof.proof_purpose,
    };
    let input = signature_input(secured_document, &proof_configuration)?;
    verify_bytes_multibase(verifying_key, &input, &proof.proof_value)
        .map_err(CredentialError::Crypto)
}

pub fn sign_mldsa44_jcs_credential(
    unsecured_document: &Value,
    created: DateTime<Utc>,
    signing_key: &MlDsa44KeyPair,
) -> Result<Value, CredentialError> {
    if unsecured_document.get("proof").is_some() {
        return Err(CredentialError::UnsupportedCredentialFormat);
    }
    let context = credential_context(unsecured_document)?;
    sign_mldsa44_jcs_2024_object_millis(
        unsecured_document,
        signing_key,
        context,
        created,
        "assertionMethod",
    )
    .map_err(CredentialError::Crypto)
}

pub fn verify_mldsa44_jcs_credential(
    secured_document: &Value,
    public_key: &[u8],
) -> Result<(), CredentialError> {
    validate_current_credential_structure(secured_document)?;
    let proof = secured_document
        .get("proof")
        .cloned()
        .ok_or(CredentialError::MissingProof)?;
    if proof.get("cryptosuite").and_then(Value::as_str) != Some(MLDSA44_JCS_2024)
        || proof.get("type").and_then(Value::as_str) != Some(DATA_INTEGRITY_PROOF)
        || proof.get("proofPurpose").and_then(Value::as_str) != Some("assertionMethod")
    {
        return Err(CredentialError::UnsupportedCryptosuite);
    }
    let mut unsecured = secured_document.clone();
    unsecured
        .as_object_mut()
        .ok_or(CredentialError::UnsupportedCredentialFormat)?
        .remove("proof");
    verify_mldsa44_jcs_2024_object_millis(
        &unsecured,
        proof,
        public_key,
        credential_context(&unsecured)?,
    )
    .map_err(CredentialError::Crypto)
}

fn credential_context(document: &Value) -> Result<Vec<String>, CredentialError> {
    let context = document
        .get("@context")
        .and_then(Value::as_array)
        .ok_or(CredentialError::UnsupportedCredentialFormat)?
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(ToOwned::to_owned)
                .ok_or(CredentialError::UnsupportedCredentialFormat)
        })
        .collect::<Result<Vec<_>, _>>()?;
    if context != [VC_CONTEXT.to_owned(), OAN_CREDENTIAL_CONTEXT.to_owned()] {
        return Err(CredentialError::UnsupportedCredentialFormat);
    }
    Ok(context)
}

pub fn validate_current_credential_structure(document: &Value) -> Result<(), CredentialError> {
    validate_credential_context(document)?;
    let object = document
        .as_object()
        .ok_or(CredentialError::UnsupportedCredentialFormat)?;
    let types = object
        .get("type")
        .and_then(Value::as_array)
        .ok_or(CredentialError::InvalidType)?;
    if types.is_empty()
        || types.first().and_then(Value::as_str) != Some("VerifiableCredential")
        || types
            .iter()
            .any(|value| value.as_str().is_none_or(str::is_empty))
    {
        return Err(CredentialError::InvalidType);
    }
    let mut unique_types = std::collections::BTreeSet::new();
    if types
        .iter()
        .filter_map(Value::as_str)
        .any(|value| !unique_types.insert(value))
    {
        return Err(CredentialError::InvalidType);
    }
    let issuer = object
        .get("issuer")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or(CredentialError::InvalidSubject)?;
    object
        .get("id")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or(CredentialError::InvalidSubject)?;
    if object.contains_key("issuanceDate") || object.contains_key("expirationDate") {
        return Err(CredentialError::UnsupportedCredentialFormat);
    }
    let valid_from = parse_time(object.get("validFrom"))?;
    if let Some(valid_until) = object.get("validUntil") {
        if parse_time(Some(valid_until))? <= valid_from {
            return Err(CredentialError::InvalidValidityPeriod);
        }
    }
    if !object
        .get("credentialSubject")
        .is_some_and(Value::is_object)
    {
        return Err(CredentialError::InvalidSubject);
    }
    let proof: CredentialDataIntegrityProof = serde_json::from_value(
        object
            .get("proof")
            .cloned()
            .ok_or(CredentialError::MissingProof)?,
    )?;
    if proof.context != credential_context(document)? {
        return Err(CredentialError::InvalidSignature);
    }
    if !proof.verification_method.starts_with(&format!("{issuer}#")) {
        return Err(CredentialError::InvalidVerificationMethod);
    }
    Ok(())
}

pub fn validate_oan_credential_schema_bindings(document: &Value) -> Result<(), CredentialError> {
    validate_current_credential_structure(document)?;
    let object = document
        .as_object()
        .ok_or(CredentialError::UnsupportedCredentialFormat)?;
    let types = object
        .get("type")
        .and_then(Value::as_array)
        .ok_or(CredentialError::InvalidType)?;
    let policy = types
        .iter()
        .filter_map(Value::as_str)
        .find_map(builtin_credential_policy);
    let Some(policy) = policy else {
        return Ok(());
    };
    if types.len() != 2
        || object.keys().any(|field| {
            !matches!(
                field.as_str(),
                "@context"
                    | "id"
                    | "type"
                    | "issuer"
                    | "validFrom"
                    | "validUntil"
                    | "credentialSubject"
                    | "credentialStatus"
                    | "credentialSchema"
                    | "proof"
            )
        })
    {
        return Err(CredentialError::UnsupportedCredentialFormat);
    }
    let schema = object
        .get("credentialSchema")
        .and_then(Value::as_object)
        .ok_or(CredentialError::InvalidSchema)?;
    if schema.len() != 2
        || schema.get("id").and_then(Value::as_str) != Some(policy.schema.as_str())
        || schema.get("type").and_then(Value::as_str) != Some("JsonSchema")
    {
        return Err(CredentialError::InvalidSchema);
    }
    match object.get("credentialStatus") {
        Some(status)
            if status.as_object().is_some_and(|status| {
                status
                    .get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| !id.is_empty())
                    && status.get("type").and_then(Value::as_str) == Some("OANCredentialStatus")
                    && status.keys().all(|field| {
                        matches!(
                            field.as_str(),
                            "id" | "type" | "credentialId" | "subjectDid" | "issuerDid"
                        )
                    })
            }) => {}
        None if !policy.require_status => {}
        _ => return Err(CredentialError::InvalidStatus),
    }
    let credential_type = policy.credential_type.as_str();
    let subject = object
        .get("credentialSubject")
        .and_then(Value::as_object)
        .ok_or(CredentialError::InvalidSubject)?;
    let (allowed, required): (&[&str], &[&str]) = match credential_type {
        "OANInfrastructureAuthorizationCredential" => (
            &[
                "id",
                "role",
                "subjectType",
                "resourceType",
                "endpoint",
                "authorizedDomains",
                "didDocumentHash",
                "authorizedCredentialTypes",
                "credentialStatusEndpoint",
                "governancePolicyHash",
            ],
            &[
                "id",
                "role",
                "subjectType",
                "resourceType",
                "didDocumentHash",
            ],
        ),
        "OANVCIssuerAuthorizationCredential" => (
            &[
                "id",
                "role",
                "subjectType",
                "resourceType",
                "endpoint",
                "authorizedDomains",
                "didDocumentHash",
                "authorizedCredentialTypes",
                "credentialStatusEndpoint",
                "governancePolicyHash",
            ],
            &[
                "id",
                "role",
                "subjectType",
                "resourceType",
                "endpoint",
                "authorizedDomains",
                "didDocumentHash",
                "authorizedCredentialTypes",
                "credentialStatusEndpoint",
                "governancePolicyHash",
            ],
        ),
        "OANResourceRegistrationCredential" => (
            &[
                "id",
                "resourceType",
                "subjectType",
                "registrarDid",
                "didDocumentHash",
                "metadataHash",
                "packageHash",
                "packageVersion",
                "hashAlgorithm",
                "authorizedDomains",
                "externalIdentifiers",
                "lifecycleState",
            ],
            &[
                "id",
                "resourceType",
                "subjectType",
                "registrarDid",
                "didDocumentHash",
                "metadataHash",
                "packageHash",
                "packageVersion",
                "hashAlgorithm",
                "authorizedDomains",
                "externalIdentifiers",
                "lifecycleState",
            ],
        ),
        "OANBusinessFactCredential" => (
            &["id", "subjectType", "factType", "claim"],
            &["id", "subjectType", "factType", "claim"],
        ),
        "OANQualificationCredential" => (
            &["id", "subjectType", "qualificationType", "qualification"],
            &["id", "subjectType", "qualificationType", "qualification"],
        ),
        "OANAuditResultCredential" => (
            &["id", "subjectType", "auditType", "result", "auditedAt"],
            &["id", "subjectType", "auditType", "result", "auditedAt"],
        ),
        "OANSelfClaimedCapabilityCredential" => (
            &["id", "capability", "claim"],
            &["id", "capability", "claim"],
        ),
        _ => return Err(CredentialError::InvalidType),
    };
    if required.iter().any(|field| !subject.contains_key(*field))
        || subject
            .keys()
            .any(|field| !allowed.contains(&field.as_str()))
    {
        return Err(CredentialError::InvalidSubject);
    }
    Ok(())
}

pub fn verify_eddsa_jcs_credential_with_did_document(
    secured_document: &Value,
    did_document: &DidDocument,
) -> Result<(), CredentialError> {
    validate_current_credential_structure(secured_document)?;
    let issuer = secured_document
        .get("issuer")
        .and_then(Value::as_str)
        .ok_or(CredentialError::InvalidSubject)?;
    let method_id = secured_document
        .get("proof")
        .and_then(|proof| proof.get("verificationMethod"))
        .and_then(Value::as_str)
        .ok_or(CredentialError::InvalidVerificationMethod)?;
    if did_document.id != issuer
        || !did_document
            .assertion_method
            .iter()
            .any(|id| id == method_id)
    {
        return Err(CredentialError::InvalidVerificationMethod);
    }
    let method = did_document
        .verification_method
        .iter()
        .find(|method| method.id == method_id)
        .ok_or(CredentialError::InvalidVerificationMethod)?;
    if method.method_type != "Multikey"
        || method.controller != issuer
        || method.public_key_jwk.is_some()
    {
        return Err(CredentialError::InvalidVerificationMethod);
    }
    let key = ed25519_verifying_key_from_multibase(
        method
            .public_key_multibase
            .as_deref()
            .ok_or(CredentialError::InvalidVerificationMethod)?,
    )?;
    verify_eddsa_jcs_credential(
        secured_document,
        &VerifyingKey::Ed25519 {
            suite: CryptoSuite::Ed25519Sha256,
            key,
        },
    )
}

pub fn verify_mldsa44_jcs_credential_with_did_document(
    secured_document: &Value,
    did_document: &DidDocument,
) -> Result<(), CredentialError> {
    validate_current_credential_structure(secured_document)?;
    let issuer = secured_document
        .get("issuer")
        .and_then(Value::as_str)
        .ok_or(CredentialError::InvalidSubject)?;
    let method_id = secured_document
        .get("proof")
        .and_then(|proof| proof.get("verificationMethod"))
        .and_then(Value::as_str)
        .ok_or(CredentialError::InvalidVerificationMethod)?;
    if did_document.id != issuer
        || !did_document
            .assertion_method
            .iter()
            .any(|id| id == method_id)
    {
        return Err(CredentialError::InvalidVerificationMethod);
    }
    let method = did_document
        .verification_method
        .iter()
        .find(|method| method.id == method_id)
        .ok_or(CredentialError::InvalidVerificationMethod)?;
    if method.method_type != "Multikey"
        || method.controller != issuer
        || method.public_key_jwk.is_some()
    {
        return Err(CredentialError::InvalidVerificationMethod);
    }
    let public_key = decode_mldsa44_public_key_multibase(
        method
            .public_key_multibase
            .as_deref()
            .ok_or(CredentialError::InvalidVerificationMethod)?,
    )
    .map_err(|_| CredentialError::InvalidVerificationMethod)?;
    verify_mldsa44_jcs_credential(secured_document, &public_key)
}

pub fn verify_sm2_jcs_credential_with_did_document(
    secured_document: &Value,
    did_document: &DidDocument,
) -> Result<(), CredentialError> {
    validate_current_credential_structure(secured_document)?;
    let issuer = secured_document
        .get("issuer")
        .and_then(Value::as_str)
        .ok_or(CredentialError::InvalidSubject)?;
    let method_id = secured_document
        .get("proof")
        .and_then(|proof| proof.get("verificationMethod"))
        .and_then(Value::as_str)
        .ok_or(CredentialError::InvalidVerificationMethod)?;
    if did_document.id != issuer
        || !did_document
            .assertion_method
            .iter()
            .any(|id| id == method_id)
    {
        return Err(CredentialError::InvalidVerificationMethod);
    }
    let method = did_document
        .verification_method
        .iter()
        .find(|method| method.id == method_id)
        .ok_or(CredentialError::InvalidVerificationMethod)?;
    if method.method_type != "SM2VerificationKey2020"
        || method.controller != issuer
        || method.public_key_multibase.is_some()
    {
        return Err(CredentialError::InvalidVerificationMethod);
    }
    let public_key_jwk = method
        .public_key_jwk
        .as_ref()
        .ok_or(CredentialError::InvalidVerificationMethod)?;
    let key = verifying_key_from_public_key_jwk(CryptoSuite::Sm2Sm3, public_key_jwk)
        .map_err(|_| CredentialError::InvalidVerificationMethod)?;
    verify_sm2_jcs_credential(secured_document, &key)
}

fn parse_time(value: Option<&Value>) -> Result<DateTime<Utc>, CredentialError> {
    value
        .and_then(Value::as_str)
        .ok_or(CredentialError::InvalidValidityPeriod)?
        .parse::<DateTime<Utc>>()
        .map_err(|_| CredentialError::InvalidValidityPeriod)
}

pub fn ed25519_public_key_multibase(
    verifying_key: &VerifyingKey,
) -> Result<String, CredentialError> {
    let VerifyingKey::Ed25519 { key, .. } = verifying_key else {
        return Err(CredentialError::UnsupportedCryptosuite);
    };
    let mut value = Vec::with_capacity(34);
    value.extend_from_slice(&ED25519_MULTIKEY_PREFIX);
    value.extend_from_slice(key.as_bytes());
    Ok(format!("z{}", bs58::encode(value).into_string()))
}

pub fn ed25519_verifying_key_from_multibase(
    value: &str,
) -> Result<ed25519_dalek::VerifyingKey, CredentialError> {
    let bytes = bs58::decode(
        value
            .strip_prefix('z')
            .ok_or(CredentialError::InvalidVerificationMethod)?,
    )
    .into_vec()
    .map_err(|_| CredentialError::InvalidVerificationMethod)?;
    if bytes.len() != 34 || bytes[..2] != ED25519_MULTIKEY_PREFIX {
        return Err(CredentialError::InvalidVerificationMethod);
    }
    let key: [u8; 32] = bytes[2..]
        .try_into()
        .map_err(|_| CredentialError::InvalidVerificationMethod)?;
    ed25519_dalek::VerifyingKey::from_bytes(&key)
        .map_err(|_| CredentialError::InvalidVerificationMethod)
}

pub fn validate_credential_context(document: &Value) -> Result<(), CredentialError> {
    let contexts = document
        .get("@context")
        .and_then(Value::as_array)
        .ok_or(CredentialError::UnsupportedCredentialFormat)?;
    if contexts.len() != 2
        || contexts[0].as_str() != Some(VC_CONTEXT)
        || contexts[1].as_str() != Some(OAN_CREDENTIAL_CONTEXT)
    {
        return Err(CredentialError::UnsupportedCredentialFormat);
    }
    Ok(())
}

fn signature_input<T: Serialize>(
    document: &Value,
    proof_configuration: &T,
) -> Result<Vec<u8>, CredentialError> {
    let mut unsecured = document.clone();
    unsecured
        .as_object_mut()
        .ok_or(CredentialError::UnsupportedCredentialFormat)?
        .remove("proof");
    validate_credential_context(&unsecured)?;
    validate_jcs_value(&unsecured)?;
    let proof_value = serde_json::to_value(proof_configuration)?;
    validate_jcs_value(&proof_value)?;
    let proof_hash = Sha256::digest(serde_jcs::to_vec(&proof_value)?);
    let document_hash = Sha256::digest(serde_jcs::to_vec(&unsecured)?);
    let mut input = Vec::with_capacity(64);
    input.extend_from_slice(&proof_hash);
    input.extend_from_slice(&document_hash);
    Ok(input)
}

fn validate_jcs_value(value: &Value) -> Result<(), CredentialError> {
    match value {
        Value::Number(number) => {
            let valid = number
                .as_u64()
                .is_some_and(|value| value <= MAX_SAFE_INTEGER)
                || number
                    .as_i64()
                    .is_some_and(|value| value.unsigned_abs() <= MAX_SAFE_INTEGER)
                || number.as_f64().is_some_and(f64::is_finite);
            if !valid {
                return Err(CredentialError::InvalidJcsNumber);
            }
        }
        Value::Array(values) => {
            for value in values {
                validate_jcs_value(value)?;
            }
        }
        Value::Object(values) => {
            for value in values.values() {
                validate_jcs_value(value)?;
            }
        }
        _ => {}
    }
    Ok(())
}

mod rfc3339_millis {
    use chrono::{DateTime, SecondsFormat, Utc};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(value: &DateTime<Utc>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&value.to_rfc3339_opts(SecondsFormat::Millis, true))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<DateTime<Utc>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        value
            .parse::<DateTime<Utc>>()
            .map_err(serde::de::Error::custom)
    }
}

