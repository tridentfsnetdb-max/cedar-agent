//! Authorization-only framed protocol over a Unix domain socket.
//!
//! The socket is deliberately a small local transport adapter. Authorization
//! is still performed by Rocket's authenticated HTTP route, so policy,
//! entities, diagnostics, and statistics cannot diverge between transports.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use log::{info, warn};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixListener, UnixStream};

const MAX_FRAME: usize = 1024 * 1024;

#[derive(Clone)]
pub struct UnixSocketConfig {
    pub path: PathBuf,
    pub authentication: Option<String>,
    pub addr: String,
    pub port: u16,
}

pub async fn serve(config: UnixSocketConfig) {
    if config.authentication.is_none() {
        warn!("Refusing to start Cedar Agent Unix socket without authentication");
        return;
    }
    if let Err(err) = prepare_socket(&config.path) {
        warn!("Unable to prepare Cedar Agent Unix socket: {}", err);
        return;
    }
    let listener = match UnixListener::bind(&config.path) {
        Ok(listener) => listener,
        Err(err) => {
            warn!("Unable to bind Cedar Agent Unix socket: {}", err);
            return;
        }
    };
    // Owner-only access is the safe default. Administrators may grant group
    // access separately using filesystem permissions after startup.
    if let Err(err) = set_owner_only(&config.path) {
        warn!("Unable to restrict Cedar Agent Unix socket: {}", err);
        return;
    }
    info!("Cedar Agent Unix authorization socket: {:?}", config.path);
    let config = Arc::new(config);
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let config = Arc::clone(&config);
                tokio::spawn(async move {
                    if let Err(err) = handle(stream, config).await {
                        warn!("Cedar Agent Unix request failed: {}", err);
                    }
                });
            }
            Err(err) => warn!("Cedar Agent Unix socket accept failed: {}", err),
        }
    }
}

fn prepare_socket(path: &Path) -> std::io::Result<()> {
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        #[cfg(unix)]
        use std::os::unix::fs::FileTypeExt;
        #[cfg(unix)]
        if !metadata.file_type().is_socket() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "configured Unix socket path is not a socket",
            ));
        }
        #[cfg(not(unix))]
        let _ = metadata;
        std::fs::remove_file(path)?;
    }
    Ok(())
}

fn set_owner_only(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

async fn handle(mut stream: UnixStream, config: Arc<UnixSocketConfig>) -> std::io::Result<()> {
    let length = stream.read_u32().await? as usize;
    if length == 0 || length > MAX_FRAME {
        return write_error(&mut stream, "invalid request frame").await;
    }
    let mut bytes = vec![0u8; length];
    stream.read_exact(&mut bytes).await?;
    let request: Value = serde_json::from_slice(&bytes)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid JSON"))?;
    if request.get("authorization").and_then(Value::as_str) != config.authentication.as_deref() {
        return write_error(&mut stream, "unauthorized").await;
    }
    let path = request.get("path").and_then(Value::as_str).unwrap_or("");
    if path == "/" {
        return write_frame(&mut stream, json!({"status": "ok"})).await;
    }
    if path != "/is_authorized" || !request.get("payload").map(Value::is_object).unwrap_or(false) {
        return write_error(&mut stream, "unsupported Unix endpoint").await;
    }
    let response = proxy_authorization(&config, request.get("payload").unwrap()).await?;
    write_frame(&mut stream, response).await
}

async fn proxy_authorization(config: &UnixSocketConfig, payload: &Value) -> std::io::Result<Value> {
    let host = if config.addr == "0.0.0.0" || config.addr == "::" {
        "127.0.0.1".to_owned()
    } else {
        config.addr.clone()
    };
    let mut tcp = TcpStream::connect((host.as_str(), config.port)).await?;
    let body = serde_json::to_vec(payload).unwrap_or_default();
    let token = config.authentication.as_deref().unwrap_or("");
    if token.contains('\r') || token.contains('\n') {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid authentication token"));
    }
    let request = format!(
        "POST /v1/is_authorized HTTP/1.1\r\nHost: cedar-agent\r\nAuthorization: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        token, body.len()
    );
    tcp.write_all(request.as_bytes()).await?;
    tcp.write_all(&body).await?;
    let mut response = Vec::new();
    tcp.read_to_end(&mut response).await?;
    let separator = response.windows(4).position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "malformed HTTP response"))?;
    let status_ok = response.starts_with(b"HTTP/1.1 200") || response.starts_with(b"HTTP/1.0 200");
    if !status_ok {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "authorization request rejected"));
    }
    let body = &response[separator + 4..];
    if body.len() > MAX_FRAME {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "response too large"));
    }
    serde_json::from_slice(body)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid authorization response"))
}

async fn write_error(stream: &mut UnixStream, message: &str) -> std::io::Result<()> {
    write_frame(stream, json!({"error": message})).await
}

async fn write_frame(stream: &mut UnixStream, value: Value) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(&value)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "serialization failed"))?;
    if bytes.len() > MAX_FRAME {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "response too large"));
    }
    stream.write_u32(bytes.len() as u32).await?;
    stream.write_all(&bytes).await
}
