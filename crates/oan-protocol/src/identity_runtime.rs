// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

//! Experimental edge context, carried in an existing signed envelope body.
//! Parsing this context does not authenticate a caller.
use oan_core::{
    CryptographicConfigurationError, DataIntegrityCryptosuite, IdentityKeyDescriptor,
    PublicKeyMaterial, SigningAlgorithm,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IdentityMessageContext {
    pub profile: IdentityMessageProfile,
    pub sender_did: String,
    pub audience_did: String,
    pub purpose: IdentityMessagePurpose,
    pub protocol: IdentityMessageProtocol,
    pub session_id: String,
    pub message_id: String,
    pub request_id: String,
    pub created_at: String,
    pub expires_at: String,
    pub nonce: String,
    pub payload_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdentityMessageProfile {
    #[serde(rename = "oan-message-v1")]
    V1,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IdentityMessagePurpose {
    Request,
    Response,
    Challenge,
    Event,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IdentityMessageProtocol {
    Http,
    Mcp,
    A2a,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OanVpCapability {
    pub schema_version: String,
    pub profiles: Vec<String>,
    pub cryptosuites: Vec<String>,
    pub max_presentation_bytes: u64,
    pub operations: Vec<OanVpOperation>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CryptographicCapabilitiesV2Draft {
    pub schema_version: String,
    pub identity_signing_algorithms: Vec<SigningAlgorithm>,
    pub credential_issuance_cryptosuites: Vec<DataIntegrityCryptosuite>,
    pub credential_verification_cryptosuites: Vec<DataIntegrityCryptosuite>,
    pub presentation_signing_cryptosuites: Vec<DataIntegrityCryptosuite>,
    pub presentation_verification_cryptosuites: Vec<DataIntegrityCryptosuite>,
    pub keys: Vec<IdentityKeyCapability>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IdentityKeyCapability {
    pub key_id: String,
    pub algorithm: SigningAlgorithm,
    pub public_key: PublicKeyMaterial,
    pub purposes: Vec<String>,
    pub can_sign: bool,
}

impl IdentityKeyCapability {
    pub fn validate(&self) -> Result<(), CryptographicConfigurationError> {
        IdentityKeyDescriptor {
            key_id: self.key_id.clone(),
            algorithm: self.algorithm,
            public_key: self.public_key.clone(),
            purposes: self.purposes.clone(),
            provider_ref: None,
        }
        .validate()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OanVpOperation {
    #[serde(rename = "presentation.capabilities")]
    Capabilities,
    #[serde(rename = "presentation.request.create")]
    RequestCreate,
    #[serde(rename = "presentation.request.verify")]
    RequestVerify,
    #[serde(rename = "presentation.create")]
    PresentationCreate,
    #[serde(rename = "presentation.verify")]
    PresentationVerify,
    #[serde(rename = "presentation.receipt.inspect")]
    ReceiptInspect,
}

