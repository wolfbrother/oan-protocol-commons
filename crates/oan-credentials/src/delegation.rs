// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

//! Deterministic OAN delegation credential subject and resolved-chain checks.

use std::collections::HashSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const VC_DELEGATION: &str = "OANDelegationCredential";
pub const DEFAULT_MAX_DELEGATION_DEPTH: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DelegationCredentialSubject {
    pub id: String,
    pub delegator: String,
    pub delegatee: String,
    #[serde(default)]
    pub resource_scopes: Vec<String>,
    #[serde(default)]
    pub operations: Vec<String>,
    pub purpose_digest: String,
    pub valid_from: DateTime<Utc>,
    pub valid_until: DateTime<Utc>,
    pub may_delegate: bool,
    pub max_depth: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_credential_digest: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedDelegationLink {
    pub credential_digest: String,
    pub subject: DelegationCredentialSubject,
    pub active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum DelegationError {
    #[error("delegation_chain_empty")]
    Empty,
    #[error("delegation_chain_too_deep")]
    TooDeep,
    #[error("delegation_chain_broken")]
    Broken,
    #[error("delegation_chain_cycle")]
    Cycle,
    #[error("delegation_expired_or_inactive")]
    Inactive,
    #[error("delegation_scope_expanded")]
    ScopeExpanded,
    #[error("delegation_operation_expanded")]
    OperationExpanded,
    #[error("delegation_not_permitted")]
    NotPermitted,
}

pub fn validate_delegation_chain(
    chain: &[ResolvedDelegationLink],
    expected_delegator: &str,
    expected_holder: &str,
    operation: &str,
    resource_scope: &str,
    now: DateTime<Utc>,
) -> Result<(), DelegationError> {
    if chain.is_empty() {
        return Err(DelegationError::Empty);
    }
    if chain.len() > DEFAULT_MAX_DELEGATION_DEPTH {
        return Err(DelegationError::TooDeep);
    }
    let mut principals = HashSet::new();
    let mut digests = HashSet::new();
    let mut previous: Option<&ResolvedDelegationLink> = None;
    for (index, link) in chain.iter().enumerate() {
        let subject = &link.subject;
        if !link.active
            || subject.valid_from >= subject.valid_until
            || now < subject.valid_from
            || now >= subject.valid_until
        {
            return Err(DelegationError::Inactive);
        }
        if subject.max_depth == 0
            || subject.max_depth as usize > DEFAULT_MAX_DELEGATION_DEPTH
            || chain.len() > subject.max_depth as usize
        {
            return Err(DelegationError::TooDeep);
        }
        if !digests.insert(link.credential_digest.clone())
            || !principals.insert(subject.delegator.clone())
            || subject.delegator == subject.delegatee
        {
            return Err(DelegationError::Cycle);
        }
        if index == 0 && subject.delegator != expected_delegator {
            return Err(DelegationError::Broken);
        }
        if let Some(parent) = previous {
            if parent.subject.delegatee != subject.delegator
                || subject.upstream_credential_digest.as_deref()
                    != Some(parent.credential_digest.as_str())
            {
                return Err(DelegationError::Broken);
            }
            if !parent.subject.may_delegate {
                return Err(DelegationError::NotPermitted);
            }
            if !is_subset(&subject.operations, &parent.subject.operations) {
                return Err(DelegationError::OperationExpanded);
            }
            if !is_subset(&subject.resource_scopes, &parent.subject.resource_scopes) {
                return Err(DelegationError::ScopeExpanded);
            }
        } else if subject.upstream_credential_digest.is_some() {
            return Err(DelegationError::Broken);
        }
        previous = Some(link);
    }
    let final_subject = &chain.last().unwrap().subject;
    if final_subject.delegatee != expected_holder {
        return Err(DelegationError::Broken);
    }
    if !final_subject
        .operations
        .iter()
        .any(|value| value == operation)
    {
        return Err(DelegationError::NotPermitted);
    }
    if !final_subject
        .resource_scopes
        .iter()
        .any(|value| value == resource_scope)
    {
        return Err(DelegationError::NotPermitted);
    }
    Ok(())
}

fn is_subset(child: &[String], parent: &[String]) -> bool {
    child.iter().all(|value| parent.contains(value))
}

