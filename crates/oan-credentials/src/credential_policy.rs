// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use serde::{Deserialize, Serialize};

use crate::{
    VC_AUDIT_RESULT, VC_BUSINESS_FACT, VC_INFRASTRUCTURE_AUTHORIZATION, VC_ISSUER_AUTHORIZATION,
    VC_ISSUER_AUTHORIZATION_SCHEMA, VC_QUALIFICATION, VC_RESOURCE_REGISTRATION,
    VC_SELF_CLAIMED_CAPABILITY,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IssuerAuthorizationMode {
    AtIssuance,
    Current,
    Both,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HolderRelationshipMode {
    Subject,
    SubjectOrController,
    SubjectControllerOrDelegated,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialTypePolicy {
    pub credential_type: String,
    pub schema: String,
    pub allowed_cryptosuites: Vec<String>,
    pub issuer_authorization: IssuerAuthorizationMode,
    pub require_status: bool,
    pub holder_relationship: HolderRelationshipMode,
    pub allowed_claims: Vec<String>,
    pub sensitive_claims: Vec<String>,
    pub max_presentation_seconds: u64,
    pub purposes: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorizationState {
    Valid,
    Invalid,
    Unknown,
}

pub fn evaluate_issuer_authorization(
    mode: &IssuerAuthorizationMode,
    at_issuance: AuthorizationState,
    current: AuthorizationState,
) -> AuthorizationState {
    use AuthorizationState::{Invalid, Unknown, Valid};
    let combine = |left, right| match (left, right) {
        (Invalid, _) | (_, Invalid) => Invalid,
        (Unknown, _) | (_, Unknown) => Unknown,
        (Valid, Valid) => Valid,
    };
    match mode {
        IssuerAuthorizationMode::AtIssuance => at_issuance,
        IssuerAuthorizationMode::Current => current,
        IssuerAuthorizationMode::Both => combine(at_issuance, current),
    }
}

pub fn evaluate_holder_relationship(
    mode: &HolderRelationshipMode,
    holder: &str,
    subject: &str,
    subject_binding_verified: bool,
    current_controllers: &[String],
    valid_delegation: bool,
) -> bool {
    if !subject_binding_verified {
        return false;
    }
    if holder == subject {
        return true;
    }
    match mode {
        HolderRelationshipMode::Subject => false,
        HolderRelationshipMode::SubjectOrController => current_controllers
            .iter()
            .any(|controller| controller == holder),
        HolderRelationshipMode::SubjectControllerOrDelegated => {
            current_controllers
                .iter()
                .any(|controller| controller == holder)
                || valid_delegation
        }
    }
}

pub fn builtin_credential_policy(credential_type: &str) -> Option<CredentialTypePolicy> {
    let common_claims = vec![
        "/credentialSubject/id".to_owned(),
        "/credentialStatus".to_owned(),
    ];
    let (mode, require_status, relationship, purposes) = match credential_type {
        VC_INFRASTRUCTURE_AUTHORIZATION | VC_ISSUER_AUTHORIZATION => (
            IssuerAuthorizationMode::Both,
            true,
            HolderRelationshipMode::SubjectControllerOrDelegated,
            vec!["infrastructure-admission".to_owned()],
        ),
        VC_RESOURCE_REGISTRATION => (
            IssuerAuthorizationMode::Current,
            true,
            HolderRelationshipMode::SubjectOrController,
            vec!["protected-resource-invocation".to_owned()],
        ),
        VC_AUDIT_RESULT | VC_QUALIFICATION | VC_BUSINESS_FACT => (
            IssuerAuthorizationMode::AtIssuance,
            true,
            HolderRelationshipMode::SubjectControllerOrDelegated,
            vec!["business-qualification".to_owned()],
        ),
        VC_SELF_CLAIMED_CAPABILITY => (
            IssuerAuthorizationMode::Current,
            false,
            HolderRelationshipMode::Subject,
            vec!["capability-description".to_owned()],
        ),
        _ => return None,
    };
    Some(CredentialTypePolicy {
        credential_type: credential_type.to_owned(),
        schema: if credential_type == VC_ISSUER_AUTHORIZATION {
            VC_ISSUER_AUTHORIZATION_SCHEMA.to_owned()
        } else {
            format!("https://www.openagenet.xyz/schemas/credentials/{credential_type}.json")
        },
        allowed_cryptosuites: vec![
            "eddsa-jcs-2022".to_owned(),
            "oan-sm2-sm3-jcs-2026".to_owned(),
            "mldsa44-jcs-2024".to_owned(),
        ],
        issuer_authorization: mode,
        require_status,
        holder_relationship: relationship,
        allowed_claims: common_claims,
        sensitive_claims: vec![],
        max_presentation_seconds: 60,
        purposes,
    })
}

