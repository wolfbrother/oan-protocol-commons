// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use chrono::{DateTime, Utc};
use oan_protocol::{CredentialIssueControl, CredentialIssueOperation};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialGenerationStatus {
    Active,
    Revoked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialIssuanceIntentStatus {
    Preparing,
    Stale,
    Failed,
    Completed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialGenerationRecord {
    pub generation: u64,
    pub credential_id: String,
    pub status_id: String,
    pub status: CredentialGenerationStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_credential_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replacement_credential_id: Option<String>,
    pub issued_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_updated_at: Option<DateTime<Utc>>,
    pub credential_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialIssuanceIntent {
    pub intent_id: String,
    pub operation: CredentialIssueOperation,
    pub idempotency_scope: String,
    pub request_digest: String,
    pub fact_digest: String,
    pub generation: u64,
    pub credential_id: String,
    pub status_id: String,
    pub status: CredentialIssuanceIntentStatus,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialIssuanceLedger {
    pub generation: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_credential_id: Option<String>,
    #[serde(default)]
    pub credentials: BTreeMap<String, CredentialGenerationRecord>,
    #[serde(default)]
    pub intents: BTreeMap<String, CredentialIssuanceIntent>,
    #[serde(default)]
    pub idempotency: BTreeMap<String, CredentialIssuanceResult>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialIssuanceResult {
    pub request_digest: String,
    pub credential_id: String,
    pub generation: u64,
    pub response_digest: String,
}

impl CredentialIssuanceLedger {
    pub fn revoke(
        &mut self,
        credential_id: &str,
        reason: &str,
        replacement_credential_id: Option<String>,
        updated_at: DateTime<Utc>,
    ) -> Result<CredentialGenerationRecord, &'static str> {
        if reason.trim().is_empty() {
            return Err("credential_revocation_reason_invalid");
        }
        let record = self
            .credentials
            .get_mut(credential_id)
            .ok_or("credential_revocation_credential_missing")?;
        if record.status == CredentialGenerationStatus::Revoked {
            if record.reason.as_deref() != Some(reason) {
                return Err("credential_revocation_reason_conflict");
            }
            if let Some(replacement) = replacement_credential_id {
                match record.replacement_credential_id.as_deref() {
                    Some(existing) if existing != replacement => {
                        return Err("credential_revocation_replacement_conflict");
                    }
                    None => record.replacement_credential_id = Some(replacement),
                    _ => {}
                }
            }
            return Ok(record.clone());
        }
        record.status = CredentialGenerationStatus::Revoked;
        record.reason = Some(reason.to_owned());
        record.replacement_credential_id = replacement_credential_id;
        record.status_updated_at = Some(updated_at);
        Ok(record.clone())
    }

    pub fn validate_operation(&self, control: &CredentialIssueControl) -> Result<(), &'static str> {
        control
            .validate()
            .map_err(|_| "credential_issue_operation_conflict")?;
        match control.operation {
            CredentialIssueOperation::InitialIssue if self.current_credential_id.is_some() => {
                Err("credential_initial_issue_conflict")
            }
            CredentialIssueOperation::Reissue if self.current_credential_id.is_none() => {
                Err("credential_reissue_missing_current")
            }
            CredentialIssueOperation::Reissue
                if self.current_credential_id.as_deref()
                    != control.current_credential_id.as_deref() =>
            {
                Err("credential_reissue_current_mismatch")
            }
            _ => Ok(()),
        }
    }

    pub fn complete(
        &mut self,
        intent_id: &str,
        credential_digest: String,
        response_digest: String,
        completed_at: DateTime<Utc>,
    ) -> Result<CredentialGenerationRecord, &'static str> {
        let intent = self
            .intents
            .get(intent_id)
            .ok_or("credential_issue_intent_missing")?;
        if intent.status != CredentialIssuanceIntentStatus::Preparing {
            return Err("credential_issue_intent_not_preparing");
        }
        if intent.generation != self.generation + 1 {
            return Err("credential_issue_generation_conflict");
        }
        match intent.operation {
            CredentialIssueOperation::InitialIssue if self.current_credential_id.is_some() => {
                return Err("credential_initial_issue_conflict");
            }
            CredentialIssueOperation::Reissue if self.current_credential_id.is_none() => {
                return Err("credential_reissue_missing_current");
            }
            _ => {}
        }
        if self.credentials.contains_key(&intent.credential_id)
            || self
                .credentials
                .values()
                .any(|record| record.status_id == intent.status_id)
        {
            return Err("credential_issue_identifier_conflict");
        }
        let intent = intent.clone();
        if let Some(previous_id) = self.current_credential_id.clone() {
            let previous = self
                .credentials
                .get_mut(&previous_id)
                .ok_or("credential_issue_current_missing")?;
            if previous.status == CredentialGenerationStatus::Active {
                previous.status = CredentialGenerationStatus::Revoked;
                previous.reason = Some("superseded".to_owned());
                previous.status_updated_at = Some(completed_at);
            }
            previous.replacement_credential_id = Some(intent.credential_id.clone());
        }
        let record = CredentialGenerationRecord {
            generation: intent.generation,
            credential_id: intent.credential_id.clone(),
            status_id: intent.status_id.clone(),
            status: CredentialGenerationStatus::Active,
            reason: None,
            previous_credential_id: self.current_credential_id.clone(),
            replacement_credential_id: None,
            issued_at: completed_at,
            status_updated_at: Some(completed_at),
            credential_digest,
        };
        self.generation = intent.generation;
        self.current_credential_id = Some(record.credential_id.clone());
        self.credentials
            .insert(record.credential_id.clone(), record.clone());
        self.idempotency.insert(
            intent.idempotency_scope.clone(),
            CredentialIssuanceResult {
                request_digest: intent.request_digest.clone(),
                credential_id: record.credential_id.clone(),
                generation: record.generation,
                response_digest,
            },
        );
        let completed_intent = self
            .intents
            .get_mut(intent_id)
            .ok_or("credential_issue_intent_missing")?;
        completed_intent.status = CredentialIssuanceIntentStatus::Completed;
        completed_intent.completed_at = Some(completed_at);
        Ok(record)
    }
}
