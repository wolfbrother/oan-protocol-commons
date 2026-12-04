// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use oan_protocol::identity_runtime::{OanVpCapability, OanVpOperation};
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
#[cfg(windows)]
use tokio::net::windows::named_pipe::ClientOptions;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::time::{timeout, Duration};
#[cfg(windows)]
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;

pub const IPC_VERSION: &str = "oan-runtime-ipc-v1";
pub const MAX_FRAME_BYTES: usize = 256 * 1024;

pub fn validate_capabilities(
    value: Value,
    required_operations: &[OanVpOperation],
) -> Result<OanVpCapability, String> {
    let object = value.as_object().ok_or("ipc_schema_invalid")?;
    let operations = object
        .get("operations")
        .and_then(Value::as_array)
        .ok_or("ipc_schema_invalid")?;
    if operations.iter().any(|operation| !operation.is_string()) {
        return Err("ipc_schema_invalid".into());
    }
    let supported_operations = operations
        .iter()
        .filter(|operation| {
            matches!(
                operation.as_str(),
                Some(
                    "presentation.capabilities"
                        | "presentation.request.create"
                        | "presentation.request.verify"
                        | "presentation.create"
                        | "presentation.verify"
                        | "presentation.receipt.inspect"
                )
            )
        })
        .cloned()
        .collect::<Vec<_>>();
    let capabilities: OanVpCapability = serde_json::from_value(serde_json::json!({
        "schemaVersion": object.get("schemaVersion").ok_or("ipc_schema_invalid")?,
        "profiles": object.get("profiles").ok_or("ipc_schema_invalid")?,
        "cryptosuites": object.get("cryptosuites").ok_or("ipc_schema_invalid")?,
        "maxPresentationBytes": object.get("maxPresentationBytes").ok_or("ipc_schema_invalid")?,
        "operations": supported_operations,
    }))
    .map_err(|_| "ipc_schema_invalid")?;
    if capabilities.schema_version != "1"
        || capabilities.profiles.is_empty()
        || capabilities.cryptosuites.is_empty()
        || capabilities.max_presentation_bytes == 0
        || required_operations
            .iter()
            .any(|required| !capabilities.operations.contains(required))
    {
        return Err("ipc_capability_unsupported".into());
    }
    Ok(capabilities)
}

pub trait RuntimeIpcTransport: Send + Sync {
    fn round_trip(
        &self,
        frame: Vec<u8>,
    ) -> impl std::future::Future<Output = Result<Vec<u8>, String>> + Send;
}

pub struct UnixRuntimeTransport {
    pub path: String,
    pub owner_uid: Option<u32>,
}

pub struct WindowsRuntimeTransport {
    pub path: String,
    pub owner_pid: Option<u32>,
}

pub enum LocalRuntimeTransport {
    Unix(UnixRuntimeTransport),
    Windows(WindowsRuntimeTransport),
}

impl RuntimeIpcTransport for LocalRuntimeTransport {
    async fn round_trip(&self, frame: Vec<u8>) -> Result<Vec<u8>, String> {
        match self {
            Self::Unix(value) => value.round_trip(frame).await,
            Self::Windows(value) => value.round_trip(frame).await,
        }
    }
}

pub fn local_runtime_transport(
    endpoint: &str,
    owner_uid: Option<u32>,
    owner_pid: Option<u32>,
) -> Result<LocalRuntimeTransport, String> {
    if let Some(path) = endpoint.strip_prefix("unix:") {
        if !cfg!(unix) || owner_uid.is_none() || !path.starts_with('/') {
            return Err("runtime_ipc_endpoint_invalid".into());
        }
        return Ok(LocalRuntimeTransport::Unix(UnixRuntimeTransport {
            path: path.into(),
            owner_uid,
        }));
    }
    if let Some(path) = endpoint.strip_prefix("pipe:") {
        if !cfg!(windows) || !path.starts_with(r"\\.\pipe\") || owner_pid.is_none() {
            return Err("runtime_ipc_endpoint_invalid".into());
        }
        return Ok(LocalRuntimeTransport::Windows(WindowsRuntimeTransport {
            path: path.into(),
            owner_pid,
        }));
    }
    Err("runtime_ipc_endpoint_invalid".into())
}

impl RuntimeIpcTransport for WindowsRuntimeTransport {
    #[cfg(windows)]
    async fn round_trip(&self, frame: Vec<u8>) -> Result<Vec<u8>, String> {
        if !self.path.starts_with(r"\\.\pipe\")
            || self.owner_pid.is_none()
            || frame.len() > MAX_FRAME_BYTES
        {
            return Err("runtime_ipc_endpoint_invalid".into());
        }
        let mut pipe = ClientOptions::new()
            .open(&self.path)
            .map_err(|_| "runtime_ipc_unavailable")?;
        let mut actual = 0_u32;
        let ok = unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut actual) };
        if ok == 0 || Some(actual) != self.owner_pid {
            return Err("runtime_ipc_owner_mismatch".into());
        }
        bounded_round_trip(&mut pipe, frame).await
    }

    #[cfg(not(windows))]
    async fn round_trip(&self, _frame: Vec<u8>) -> Result<Vec<u8>, String> {
        Err("runtime_ipc_unavailable_on_platform".into())
    }
}

impl RuntimeIpcTransport for UnixRuntimeTransport {
    #[cfg(unix)]
    async fn round_trip(&self, frame: Vec<u8>) -> Result<Vec<u8>, String> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if frame.len() > MAX_FRAME_BYTES {
            return Err("ipc_frame_too_large".into());
        }
        let metadata = std::fs::metadata(&self.path).map_err(|_| "runtime_ipc_unavailable")?;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err("runtime_ipc_acl_invalid".into());
        }
        if metadata.uid() != self.owner_uid.ok_or("runtime_ipc_endpoint_invalid")? {
            return Err("runtime_ipc_owner_mismatch".into());
        }
        let mut socket = UnixStream::connect(&self.path)
            .await
            .map_err(|_| "runtime_ipc_unavailable")?;
        bounded_round_trip(&mut socket, frame).await
    }

    #[cfg(not(unix))]
    async fn round_trip(&self, _frame: Vec<u8>) -> Result<Vec<u8>, String> {
        Err("runtime_ipc_unavailable_on_platform".into())
    }
}

async fn bounded_round_trip<S>(stream: &mut S, frame: Vec<u8>) -> Result<Vec<u8>, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if frame.len() > MAX_FRAME_BYTES {
        return Err("ipc_frame_too_large".into());
    }
    timeout(Duration::from_secs(5), async {
        stream
            .write_all(&frame)
            .await
            .map_err(|_| "runtime_ipc_write_failed")?;
        stream
            .write_all(b"\n")
            .await
            .map_err(|_| "runtime_ipc_write_failed")?;
        let mut line = Vec::new();
        BufReader::new(stream)
            .take((MAX_FRAME_BYTES + 1) as u64)
            .read_to_end(&mut line)
            .await
            .map_err(|_| "runtime_ipc_read_failed")?;
        if line.len() > MAX_FRAME_BYTES || line.last() != Some(&b'\n') {
            return Err("ipc_frame_too_large_or_incomplete".into());
        }
        if let Ok(value) = serde_json::from_slice::<Value>(&line) {
            if let Some(code) = value.get("code").and_then(Value::as_str) {
                return Err(code.into());
            }
        }
        Ok(line)
    })
    .await
    .map_err(|_| "runtime_ipc_timeout")?
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IpcPresentationRequest {
    version: String,
    operation: String,
    bearer: String,
    expected_caller_id: String,
    expected_tenant_id: Option<String>,
    frame: Value,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IpcPresentationResponse {
    version: String,
    caller_id: String,
    tenant_id: Option<String>,
    presentation: Value,
}

pub struct RuntimeClient<T> {
    transport: T,
    bearer: String,
    caller_id: String,
    tenant_id: Option<String>,
}

impl<T: RuntimeIpcTransport> RuntimeClient<T> {
    pub fn new(
        transport: T,
        bearer: String,
        caller_id: String,
        tenant_id: Option<String>,
    ) -> Result<Self, String> {
        if !(32..=512).contains(&bearer.len())
            || caller_id.is_empty()
            || caller_id.len() > 256
            || tenant_id
                .as_ref()
                .is_some_and(|value| value.is_empty() || value.len() > 256)
        {
            return Err("invalid_ipc_credentials".into());
        }
        Ok(Self {
            transport,
            bearer,
            caller_id,
            tenant_id,
        })
    }

    pub async fn presentation(&self, operation: &str, frame: Value) -> Result<Value, String> {
        if operation.is_empty() || operation.len() > 128 {
            return Err("ipc_schema_invalid".into());
        }
        let request = IpcPresentationRequest {
            version: IPC_VERSION.into(),
            operation: operation.into(),
            bearer: self.bearer.clone(),
            expected_caller_id: self.caller_id.clone(),
            expected_tenant_id: self.tenant_id.clone(),
            frame,
        };
        let encoded = serde_json::to_vec(&request).map_err(|_| "ipc_schema_invalid")?;
        if encoded.len() > MAX_FRAME_BYTES {
            return Err("ipc_frame_too_large".into());
        }
        let raw = self.transport.round_trip(encoded).await?;
        if raw.len() > MAX_FRAME_BYTES {
            return Err("ipc_frame_too_large".into());
        }
        let response: IpcPresentationResponse =
            serde_json::from_slice(&raw).map_err(|_| "ipc_schema_invalid")?;
        if response.version != IPC_VERSION
            || response.caller_id != self.caller_id
            || response.tenant_id != self.tenant_id
        {
            return Err("ipc_result_binding_mismatch".into());
        }
        Ok(response.presentation)
    }

    pub async fn presentation_frame(&self, frame: Value) -> Result<Value, String> {
        let object = frame.as_object().ok_or("ipc_schema_invalid")?;
        let schema_version = object
            .get("schemaVersion")
            .and_then(Value::as_str)
            .ok_or("ipc_schema_invalid")?;
        let request_id = object
            .get("requestId")
            .and_then(Value::as_str)
            .ok_or("ipc_schema_invalid")?;
        let operation = object
            .get("operation")
            .and_then(Value::as_str)
            .ok_or("ipc_schema_invalid")?;
        if schema_version != "1"
            || request_id.is_empty()
            || request_id.len() > 128
            || !matches!(
                operation,
                "presentation.capabilities"
                    | "presentation.request.create"
                    | "presentation.request.verify"
                    | "presentation.create"
                    | "presentation.verify"
                    | "presentation.receipt.inspect"
            )
        {
            return Err("ipc_schema_invalid".into());
        }
        self.presentation("presentation", frame).await
    }

    pub async fn capabilities(&self, request_id: &str) -> Result<Value, String> {
        let response = self
            .presentation_frame(serde_json::json!({
                "schemaVersion": "1",
                "requestId": request_id,
                "operation": "presentation.capabilities"
            }))
            .await?;
        if response.get("schemaVersion").and_then(Value::as_str) != Some("1")
            || response.get("requestId").and_then(Value::as_str) != Some(request_id)
            || response.get("decision").and_then(Value::as_str) != Some("allow")
        {
            return Err("ipc_schema_invalid".into());
        }
        response
            .get("result")
            .cloned()
            .ok_or_else(|| "ipc_schema_invalid".into())
    }
}

