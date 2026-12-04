// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::CryptoError;

const MANIFEST: &str = include_str!("../../../contexts/mldsa44/manifest.json");

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContextManifest {
    entries: Vec<ContextEntry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContextEntry {
    url: String,
    file: String,
    canonical_sha256: String,
}

pub fn load_mldsa44_controlled_context(url: &str) -> Result<Value, CryptoError> {
    let manifest: ContextManifest = serde_json::from_str(MANIFEST)?;
    let entry = manifest
        .entries
        .iter()
        .find(|entry| entry.url == url)
        .ok_or_else(|| {
            CryptoError::StandardDataIntegrity("unknown controlled context".to_owned())
        })?;
    let source = match entry.file.as_str() {
        "did-v1.json" => include_str!("../../../contexts/mldsa44/did-v1.json"),
        "oan-v1.json" => include_str!("../../../contexts/mldsa44/oan-v1.json"),
        "data-integrity-v2.json" => {
            include_str!("../../../contexts/mldsa44/data-integrity-v2.json")
        }
        "multikey-v1.json" => include_str!("../../../contexts/mldsa44/multikey-v1.json"),
        _ => {
            return Err(CryptoError::StandardDataIntegrity(
                "unknown controlled context file".to_owned(),
            ))
        }
    };
    let value: Value = serde_json::from_str(source)?;
    verify_context_value(&value, &entry.canonical_sha256)?;
    Ok(value)
}

fn verify_context_value(value: &Value, expected_sha256: &str) -> Result<(), CryptoError> {
    let canonical = serde_jcs::to_string(&value).map_err(CryptoError::Serialization)?;
    let actual = hex::encode(Sha256::digest(canonical.as_bytes()));
    if actual != expected_sha256 {
        return Err(CryptoError::StandardDataIntegrity(
            "controlled context integrity mismatch".to_owned(),
        ));
    }
    Ok(())
}

pub fn verify_mldsa44_controlled_contexts(urls: &[String]) -> Result<(), CryptoError> {
    for url in urls {
        load_mldsa44_controlled_context(url)?;
    }
    Ok(())
}

