// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use chrono::{DateTime, Utc};
use oan_core::MLDSA44_JCS_2024;
use oan_did_oan::DidOan;
use serde::{Deserialize, Serialize};
use url::Url;

pub const INFRASTRUCTURE_ADMISSION_PROTOCOL: &str = "oan-infrastructure-admission";
pub const INFRASTRUCTURE_ADMISSION_PROTOCOL_VERSION: &str = "1.0";
pub const INFRASTRUCTURE_ADMISSION_CAPABILITY_PROFILE: &str =
    "oan-infrastructure-admission-capability-v1";
pub const INFRASTRUCTURE_ADMISSION_CHALLENGE_PROFILE: &str =
    "oan-infrastructure-admission-challenge-v1";
pub const INFRASTRUCTURE_ADMISSION_GRANT_PROFILE: &str = "oan-infrastructure-admission-grant-v1";
pub const INFRASTRUCTURE_ADMISSION_BINDING_PROFILE: &str =
    "oan-infrastructure-admission-binding-v1";
pub const INFRASTRUCTURE_ADMISSION_REQUEST_BINDING_PROFILE: &str =
    "oan-infrastructure-admission-request-binding-v1";
pub const MAX_ADMISSION_PRESENTATION_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_ADMISSION_CREDENTIALS: u32 = 256;
pub const ADMISSION_EDDSA_CRYPTOSUITE: &str = "eddsa-jcs-2022";
pub const ADMISSION_SM2_CRYPTOSUITE: &str = "oan-sm2-sm3-jcs-2026";
pub const ADMISSION_MLDSA44_CRYPTOSUITE: &str = MLDSA44_JCS_2024;

pub fn is_supported_admission_cryptosuite(value: &str) -> bool {
    matches!(
        value,
        ADMISSION_EDDSA_CRYPTOSUITE | ADMISSION_SM2_CRYPTOSUITE | ADMISSION_MLDSA44_CRYPTOSUITE
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InfrastructureNodeRole {
    Registrar,
    Discovery,
    VcIssuer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InfrastructureOperation {
    #[serde(rename = "infrastructure.admission.establish")]
    AdmissionEstablish,
    #[serde(rename = "infrastructure.admission.refresh")]
    AdmissionRefresh,
    #[serde(rename = "infrastructure.admission.disconnect")]
    AdmissionDisconnect,
    #[serde(rename = "root.resources.verify-and-publish")]
    RootResourcesVerifyAndPublish,
    #[serde(rename = "discovery.resources.sync-authorized")]
    DiscoveryResourcesSyncAuthorized,
    #[serde(rename = "discovery.resources.sync-confirm")]
    DiscoveryResourcesSyncConfirm,
    #[serde(rename = "vc-issuer.credentials.issue")]
    VcIssuerCredentialsIssue,
    #[serde(rename = "vc-issuer.status.sync")]
    VcIssuerStatusSync,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InfrastructureAdmissionProof {
    #[serde(rename = "type")]
    pub proof_type: String,
    pub cryptosuite: String,
    pub verification_method: String,
    pub proof_purpose: String,
    pub proof_value: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InfrastructureAdmissionCapabilities {
    pub profile: String,
    pub protocol: String,
    pub protocol_version: String,
    pub root_did: String,
    pub vp_profiles: Vec<String>,
    pub vp_cryptosuites: Vec<String>,
    pub credential_types: Vec<String>,
    pub credential_cryptosuites: Vec<String>,
    pub roles: Vec<InfrastructureNodeRole>,
    pub operations: Vec<InfrastructureOperation>,
    pub max_presentation_bytes: u64,
    pub max_credentials: u32,
    pub issued_at: String,
    pub expires_at: String,
    pub proof: InfrastructureAdmissionProof,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InfrastructureAdmissionChallengeRequest {
    pub profile: String,
    pub request_id: String,
    pub idempotency_key: String,
    pub subject_did: String,
    pub role: InfrastructureNodeRole,
    pub instance_id: String,
    pub boot_id: String,
    pub verification_method_id: String,
    pub endpoint: String,
    pub did_document_stable_hash: String,
    pub client_nonce: String,
    pub supported_vp_profiles: Vec<String>,
    pub supported_cryptosuites: Vec<String>,
    pub supported_protocol_versions: Vec<String>,
    pub proof: InfrastructureAdmissionProof,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InfrastructureAdmissionGrant {
    pub profile: String,
    pub grant_id: String,
    pub session_id: String,
    pub subject_did: String,
    pub role: InfrastructureNodeRole,
    pub instance_id: String,
    pub boot_id: String,
    pub verification_method_id: String,
    pub allowed_operations: Vec<InfrastructureOperation>,
    pub authorized_domains: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorized_credential_types: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_status_endpoint: Option<String>,
    pub endpoint: String,
    pub credential_digests: Vec<String>,
    pub governance_version: String,
    pub policy_version: String,
    pub credential_policy_version: String,
    pub admission_epoch: u64,
    pub issued_at: String,
    pub expires_at: String,
    pub reauthenticate_after: String,
    pub root_did: String,
    pub proof: InfrastructureAdmissionProof,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InfrastructureAdmissionBinding {
    pub profile: String,
    pub session_id: String,
    pub grant_digest: String,
    pub upstream_envelope_digest: String,
    pub method: String,
    pub path: String,
    pub signed_at: String,
    pub verification_method_id: String,
    pub proof: InfrastructureAdmissionProof,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InfrastructureAdmissionRequestBinding {
    pub profile: String,
    pub instance_id: String,
    pub boot_id: String,
    pub verification_method_id: String,
    pub role: InfrastructureNodeRole,
    pub challenge_request_digest: String,
    pub vp_cryptosuite: String,
    pub credential_cryptosuites: Vec<String>,
    pub max_presentation_bytes: u64,
    pub max_credentials: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InfrastructureAdmissionNegotiation {
    pub vp_profile: String,
    pub cryptosuite: String,
    pub protocol_version: String,
}

pub fn negotiate_infrastructure_admission(
    capabilities: &InfrastructureAdmissionCapabilities,
    request: &InfrastructureAdmissionChallengeRequest,
) -> Result<InfrastructureAdmissionNegotiation, String> {
    capabilities.validate_shape()?;
    request.validate_shape()?;
    if !capabilities.roles.contains(&request.role) {
        return Err("admission_role_scope_mismatch".to_owned());
    }
    let vp_profile = capabilities
        .vp_profiles
        .iter()
        .find(|value| request.supported_vp_profiles.contains(value))
        .cloned();
    let cryptosuite = capabilities
        .vp_cryptosuites
        .iter()
        .find(|value| request.supported_cryptosuites.contains(value))
        .cloned();
    let protocol_version = request
        .supported_protocol_versions
        .iter()
        .find(|value| value.as_str() == capabilities.protocol_version)
        .cloned();
    match (vp_profile, cryptosuite, protocol_version) {
        (Some(vp_profile), Some(cryptosuite), Some(protocol_version)) => {
            Ok(InfrastructureAdmissionNegotiation {
                vp_profile,
                cryptosuite,
                protocol_version,
            })
        }
        _ => Err("admission_protocol_unsupported".to_owned()),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum InfrastructureAdmissionDocument {
    Capabilities(InfrastructureAdmissionCapabilities),
    Challenge(InfrastructureAdmissionChallengeRequest),
    Grant(InfrastructureAdmissionGrant),
    Binding(InfrastructureAdmissionBinding),
}

impl InfrastructureAdmissionDocument {
    pub fn validate_shape(&self, binding_subject_did: Option<&str>) -> Result<(), String> {
        match self {
            Self::Capabilities(value) => value.validate_shape(),
            Self::Challenge(value) => value.validate_shape(),
            Self::Grant(value) => value.validate_shape(),
            Self::Binding(value) => value.validate_shape(
                binding_subject_did.ok_or_else(|| "admission_binding_invalid".to_owned())?,
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InfrastructureAdmissionErrorCode {
    AdmissionRequestMalformed,
    AdmissionProtocolUnsupported,
    AdmissionNodeSignatureInvalid,
    AdmissionChallengeExpired,
    AdmissionChallengeReplayed,
    AdmissionVpInvalid,
    AdmissionCredentialInvalid,
    AdmissionGovernanceInactive,
    AdmissionRoleScopeMismatch,
    AdmissionInstanceLimitExceeded,
    AdmissionStateUnavailable,
    AdmissionSessionExpired,
    AdmissionSessionRevoked,
    AdmissionRequired,
    AdmissionBindingInvalid,
    AdmissionIdempotencyConflict,
    AdmissionRuntimeUnavailable,
}

impl InfrastructureAdmissionCapabilities {
    pub fn validate_shape(&self) -> Result<(), String> {
        validate_common(
            &self.profile,
            INFRASTRUCTURE_ADMISSION_CAPABILITY_PROFILE,
            &self.protocol,
            &self.protocol_version,
            &self.root_did,
        )?;
        if self.vp_profiles.is_empty()
            || self.vp_cryptosuites.is_empty()
            || self.roles.is_empty()
            || self.operations.is_empty()
            || self.max_presentation_bytes == 0
            || self.max_presentation_bytes > MAX_ADMISSION_PRESENTATION_BYTES
            || self.max_credentials == 0
            || self.max_credentials > MAX_ADMISSION_CREDENTIALS
            || self.roles.len() > 3
            || has_duplicates(&self.roles)
            || self.operations.len() > 8
            || has_duplicates(&self.operations)
        {
            return Err("admission_request_malformed".to_owned());
        }
        let issued_at = parse_canonical_timestamp(&self.issued_at)?;
        let expires_at = parse_canonical_timestamp(&self.expires_at)?;
        if issued_at >= expires_at {
            return Err("admission_request_malformed".to_owned());
        }
        validate_unique_strings(&self.vp_profiles)?;
        validate_unique_strings(&self.vp_cryptosuites)?;
        validate_unique_strings(&self.credential_types)?;
        validate_unique_strings(&self.credential_cryptosuites)?;
        if self.credential_types.is_empty()
            || self.credential_cryptosuites.is_empty()
            || self
                .vp_cryptosuites
                .iter()
                .any(|suite| !is_supported_admission_cryptosuite(suite))
            || self
                .credential_cryptosuites
                .iter()
                .any(|suite| !is_supported_admission_cryptosuite(suite))
        {
            return Err("admission_request_malformed".to_owned());
        }
        validate_proof(&self.proof, &self.root_did, "assertionMethod")
    }
}

impl InfrastructureAdmissionChallengeRequest {
    pub fn validate_shape(&self) -> Result<(), String> {
        if self.profile != INFRASTRUCTURE_ADMISSION_CHALLENGE_PROFILE
            || !bounded(&self.request_id, 1, 256)
            || !bounded(&self.idempotency_key, 16, 256)
            || DidOan::parse(&self.subject_did).is_err()
            || !bounded(&self.instance_id, 1, 256)
            || !bounded(&self.boot_id, 16, 256)
            || !self
                .verification_method_id
                .starts_with(&format!("{}#", self.subject_did))
            || !is_sha256_digest(&self.did_document_stable_hash)
            || !bounded(&self.client_nonce, 16, 512)
            || self.supported_vp_profiles.is_empty()
            || self.supported_cryptosuites.is_empty()
            || self.supported_protocol_versions.is_empty()
            || normalize_https_endpoint(&self.endpoint).as_deref() != Ok(self.endpoint.as_str())
        {
            return Err("admission_request_malformed".to_owned());
        }
        validate_unique_strings(&self.supported_vp_profiles)?;
        validate_unique_strings(&self.supported_cryptosuites)?;
        validate_unique_strings(&self.supported_protocol_versions)?;
        if self
            .supported_cryptosuites
            .iter()
            .any(|suite| !is_supported_admission_cryptosuite(suite))
        {
            return Err("admission_request_malformed".to_owned());
        }
        validate_proof(&self.proof, &self.subject_did, "authentication")
    }
}

impl InfrastructureAdmissionGrant {
    pub fn validate_shape(&self) -> Result<(), String> {
        if self.profile != INFRASTRUCTURE_ADMISSION_GRANT_PROFILE
            || !bounded(&self.grant_id, 1, 256)
            || !bounded(&self.session_id, 1, 256)
            || DidOan::parse(&self.subject_did).is_err()
            || DidOan::parse(&self.root_did).is_err()
            || !bounded(&self.instance_id, 1, 256)
            || !bounded(&self.boot_id, 16, 256)
            || !self
                .verification_method_id
                .starts_with(&format!("{}#", self.subject_did))
            || self.allowed_operations.is_empty()
            || self.allowed_operations.len() > 8
            || has_duplicates(&self.allowed_operations)
            || normalize_https_endpoint(&self.endpoint).as_deref() != Ok(self.endpoint.as_str())
            || self
                .credential_digests
                .iter()
                .any(|value| !is_sha256_digest(value))
            || self.credential_digests.is_empty()
            || self.credential_digests.len() > 64
            || has_duplicates(&self.credential_digests)
            || !bounded(&self.governance_version, 1, 256)
            || !bounded(&self.policy_version, 1, 256)
            || !bounded(&self.credential_policy_version, 1, 256)
        {
            return Err("admission_request_malformed".to_owned());
        }
        let issued_at = parse_canonical_timestamp(&self.issued_at)?;
        let reauthenticate_after = parse_canonical_timestamp(&self.reauthenticate_after)?;
        let expires_at = parse_canonical_timestamp(&self.expires_at)?;
        if issued_at >= reauthenticate_after || reauthenticate_after >= expires_at {
            return Err("admission_request_malformed".to_owned());
        }
        validate_unique_strings(&self.authorized_domains)?;
        for domain in &self.authorized_domains {
            if normalize_domain(domain).as_deref() != Ok(domain.as_str()) {
                return Err("admission_request_malformed".to_owned());
            }
        }
        let issuer_scope_is_valid =
            self.authorized_credential_types
                .as_ref()
                .is_some_and(|values| {
                    !values.is_empty()
                        && values.len() <= 64
                        && values
                            .iter()
                            .all(|value| bounded(value, 1, 256) && value == value.trim())
                        && values.windows(2).all(|pair| pair[0] < pair[1])
                })
                && self
                    .credential_status_endpoint
                    .as_deref()
                    .is_some_and(|value| normalize_https_endpoint(value).as_deref() == Ok(value));
        let operations_match_role = self.allowed_operations.iter().all(|operation| {
            matches!(
                (&self.role, operation),
                (
                    InfrastructureNodeRole::Registrar,
                    InfrastructureOperation::RootResourcesVerifyAndPublish
                ) | (
                    InfrastructureNodeRole::Discovery,
                    InfrastructureOperation::DiscoveryResourcesSyncAuthorized
                        | InfrastructureOperation::DiscoveryResourcesSyncConfirm
                ) | (
                    InfrastructureNodeRole::VcIssuer,
                    InfrastructureOperation::VcIssuerCredentialsIssue
                        | InfrastructureOperation::VcIssuerStatusSync
                )
            )
        });
        if matches!(self.role, InfrastructureNodeRole::VcIssuer) != issuer_scope_is_valid
            || (matches!(self.role, InfrastructureNodeRole::VcIssuer)
                && !self.authorized_domains.is_empty())
            || !operations_match_role
        {
            return Err("admission_role_scope_mismatch".to_owned());
        }
        validate_proof(&self.proof, &self.root_did, "assertionMethod")
    }
}

impl InfrastructureAdmissionBinding {
    pub fn validate_shape(&self, subject_did: &str) -> Result<(), String> {
        if self.profile != INFRASTRUCTURE_ADMISSION_BINDING_PROFILE
            || !bounded(&self.session_id, 1, 256)
            || !is_sha256_digest(&self.grant_digest)
            || !is_sha256_digest(&self.upstream_envelope_digest)
            || !matches!(
                self.method.as_str(),
                "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
            )
            || normalize_admission_path(&self.path).as_deref() != Ok(self.path.as_str())
            || self.verification_method_id != self.proof.verification_method
            || parse_canonical_timestamp(&self.signed_at).is_err()
        {
            return Err("admission_binding_invalid".to_owned());
        }
        validate_proof(&self.proof, subject_did, "authentication")
            .map_err(|_| "admission_binding_invalid".to_owned())
    }
}

impl InfrastructureAdmissionRequestBinding {
    pub fn validate_shape(&self, expected_holder: &str) -> Result<(), String> {
        if self.profile != INFRASTRUCTURE_ADMISSION_REQUEST_BINDING_PROFILE
            || !bounded(&self.instance_id, 1, 256)
            || !bounded(&self.boot_id, 16, 256)
            || !self
                .verification_method_id
                .strip_prefix(&format!("{expected_holder}#"))
                .is_some_and(|fragment| !fragment.is_empty())
            || !bounded(&self.verification_method_id, 1, 1024)
            || !is_sha256_digest(&self.challenge_request_digest)
            || !is_supported_admission_cryptosuite(&self.vp_cryptosuite)
            || self.max_presentation_bytes == 0
            || self.max_presentation_bytes > MAX_ADMISSION_PRESENTATION_BYTES
            || self.max_credentials == 0
            || self.max_credentials > MAX_ADMISSION_CREDENTIALS
        {
            return Err("admission_request_malformed".to_owned());
        }
        validate_unique_strings(&self.credential_cryptosuites)?;
        if self.credential_cryptosuites.is_empty()
            || self
                .credential_cryptosuites
                .iter()
                .any(|suite| !is_supported_admission_cryptosuite(suite))
        {
            return Err("admission_request_malformed".to_owned());
        }
        Ok(())
    }
}

pub fn normalize_domain(input: &str) -> Result<String, String> {
    let url = if input.contains("://") {
        Url::parse(input).map_err(|_| "admission_request_malformed".to_owned())?
    } else {
        Url::parse(&format!("https://{input}"))
            .map_err(|_| "admission_request_malformed".to_owned())?
    };
    if url.scheme() != "https"
        || url.username() != ""
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || (url.path() != "" && url.path() != "/")
    {
        return Err("admission_request_malformed".to_owned());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "admission_request_malformed".to_owned())?;
    let host = host.trim_end_matches('.');
    if host.is_empty() {
        return Err("admission_request_malformed".to_owned());
    }
    Ok(match url.port_or_known_default() {
        Some(443) => host.to_ascii_lowercase(),
        Some(port) => format!("{}:{port}", host.to_ascii_lowercase()),
        None => return Err("admission_request_malformed".to_owned()),
    })
}

pub fn normalize_https_endpoint(input: &str) -> Result<String, String> {
    let lower = input.to_ascii_lowercase();
    if lower.contains("/../")
        || lower.ends_with("/..")
        || lower.contains("/./")
        || lower.ends_with("/.")
        || lower.contains("%2e")
    {
        return Err("admission_request_malformed".to_owned());
    }
    let mut url = Url::parse(input).map_err(|_| "admission_request_malformed".to_owned())?;
    if url.scheme() != "https"
        || url.username() != ""
        || url.password().is_some()
        || url.fragment().is_some()
        || url.query().is_some()
        || url.host_str().is_none()
    {
        return Err("admission_request_malformed".to_owned());
    }
    if url.port() == Some(443) {
        url.set_port(None)
            .map_err(|_| "admission_request_malformed".to_owned())?;
    }
    if let Some(host) = url.host_str().map(str::to_owned) {
        let normalized = host.trim_end_matches('.');
        if normalized.is_empty() {
            return Err("admission_request_malformed".to_owned());
        }
        url.set_host(Some(normalized))
            .map_err(|_| "admission_request_malformed".to_owned())?;
    }
    if url.path().is_empty() {
        url.set_path("/");
    }
    Ok(url.to_string())
}

pub fn normalize_admission_path(input: &str) -> Result<String, String> {
    let lower = input.to_ascii_lowercase();
    if !input.starts_with('/')
        || input.len() > 4096
        || input.contains(['?', '#', '\\', '%'])
        || input.contains("//")
        || lower.contains("/./")
        || lower.ends_with("/.")
        || lower.contains("/../")
        || lower.ends_with("/..")
        || input.chars().any(char::is_control)
    {
        return Err("admission_binding_invalid".to_owned());
    }
    Ok(input.to_owned())
}

fn validate_common(
    profile: &str,
    expected_profile: &str,
    protocol: &str,
    protocol_version: &str,
    did: &str,
) -> Result<(), String> {
    if profile != expected_profile
        || protocol != INFRASTRUCTURE_ADMISSION_PROTOCOL
        || protocol_version != INFRASTRUCTURE_ADMISSION_PROTOCOL_VERSION
        || DidOan::parse(did).is_err()
    {
        return Err("admission_protocol_unsupported".to_owned());
    }
    Ok(())
}

fn validate_proof(
    proof: &InfrastructureAdmissionProof,
    controller: &str,
    purpose: &str,
) -> Result<(), String> {
    if proof.proof_type != "DataIntegrityProof"
        || !matches!(
            proof.cryptosuite.as_str(),
            ADMISSION_EDDSA_CRYPTOSUITE | ADMISSION_SM2_CRYPTOSUITE
        )
        || proof.proof_purpose != purpose
        || !proof
            .verification_method
            .starts_with(&format!("{controller}#"))
        || !valid_admission_proof_value(&proof.cryptosuite, &proof.proof_value)
    {
        return Err("admission_node_signature_invalid".to_owned());
    }
    Ok(())
}

fn valid_admission_proof_value(cryptosuite: &str, proof_value: &str) -> bool {
    match cryptosuite {
        ADMISSION_EDDSA_CRYPTOSUITE | ADMISSION_SM2_CRYPTOSUITE => {
            proof_value.starts_with('z') && bounded(proof_value, 2, 1024)
        }
        _ => false,
    }
}

fn validate_unique_strings(values: &[String]) -> Result<(), String> {
    if values.len() > 64
        || values.iter().any(|value| !bounded(value, 1, 1024))
        || values
            .iter()
            .enumerate()
            .any(|(index, value)| values[..index].contains(value))
    {
        return Err("admission_request_malformed".to_owned());
    }
    Ok(())
}

fn has_duplicates<T: PartialEq>(values: &[T]) -> bool {
    values
        .iter()
        .enumerate()
        .any(|(index, value)| values[..index].contains(value))
}

fn bounded(value: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&value.len())
}

fn is_sha256_digest(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn parse_canonical_timestamp(value: &str) -> Result<DateTime<Utc>, String> {
    if !value.ends_with('Z') {
        return Err("admission_request_malformed".to_owned());
    }
    let parsed = DateTime::parse_from_rfc3339(value)
        .map_err(|_| "admission_request_malformed".to_owned())?
        .with_timezone(&Utc);
    let canonical = parsed.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
    let canonical_millis = parsed.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    if value != canonical && value != canonical_millis {
        return Err("admission_request_malformed".to_owned());
    }
    Ok(parsed)
}

