//! Owner-only local IPC fast-path HTTP/1.1 transport for MachDive.
//!
//! - On Windows: Named Pipe `\\.\pipe\machdive-<port>` restricted via SDDL `D:P(A;;GA;;;<USER_SID>)`
//!   and `reject_remote_clients(true)` so only the owning user on the local machine can connect.
//! - On Unix: Domain socket `~/.machdive/machdive-<port>.sock` with verified `0600` owner-only mode.
//!
//! Every request traverses the exact same Axum `Router`, `host_origin_guard`, RBAC, rate limiter,
//! privacy redaction, and strict-audit WAL middleware as loopback TCP.

use axum::body::Body;
use axum::Router;
use hyper::body::Incoming;
use hyper::Request;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Notify, Semaphore};
use tower::ServiceExt;

const MAX_IPC_CONNECTIONS: usize = 64;

fn serve_router_over_stream<S>(
    stream: S,
    app: Router,
    shutdown_notify: Arc<Notify>,
    conn_sem: Arc<Semaphore>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let Ok(permit) = conn_sem.try_acquire_owned() else {
        return;
    };
    tokio::spawn(async move {
        let _permit = permit;
        let svc = app.map_request(|req: Request<Incoming>| req.map(Body::new));
        let hyper_svc = TowerToHyperService::new(svc);
        let conn = hyper::server::conn::http1::Builder::new()
            .keep_alive(true)
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(Duration::from_secs(10))
            .serve_connection(TokioIo::new(stream), hyper_svc);
        tokio::pin!(conn);
        tokio::select! {
            _ = conn.as_mut() => {}
            _ = shutdown_notify.notified() => {
                conn.as_mut().graceful_shutdown();
                let _ = tokio::time::timeout(Duration::from_secs(2), conn.as_mut()).await;
            }
        }
    });
}

#[cfg(windows)]
struct LocalFreeGuard(usize);

#[cfg(windows)]
impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: `self.0` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`
            // and is freed exactly once on drop via `LocalFree`.
            unsafe {
                let _ = windows::Win32::Foundation::LocalFree(windows::Win32::Foundation::HLOCAL(
                    self.0 as *mut std::ffi::c_void,
                ));
            }
        }
    }
}

#[cfg(windows)]
fn build_owner_only_security_descriptor(
    sid: &str,
) -> Result<
    (
        windows::Win32::Security::PSECURITY_DESCRIPTOR,
        LocalFreeGuard,
    ),
    String,
> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::PSECURITY_DESCRIPTOR;

    let sddl = format!("D:P(A;;GA;;;{sid})");
    let sddl_w: Vec<u16> = std::ffi::OsStr::new(&sddl)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let mut psd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `sddl_w` is NUL-terminated UTF-16 and `psd` is a valid out-pointer.
    // On success, the OS allocates the descriptor with LocalAlloc and we wrap it in `LocalFreeGuard`.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_w.as_ptr()),
            SDDL_REVISION_1,
            &mut psd,
            None,
        )
        .map_err(|e| format!("ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {e}"))?;
    }
    Ok((psd, LocalFreeGuard(psd.0 as usize)))
}

#[cfg(windows)]
fn create_owner_pipe(
    pipe_name: &str,
    first: bool,
    psd: windows::Win32::Security::PSECURITY_DESCRIPTOR,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use tokio::net::windows::named_pipe::{PipeMode, ServerOptions};
    use windows::Win32::Security::SECURITY_ATTRIBUTES;

    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: psd.0,
        bInheritHandle: windows::Win32::Foundation::FALSE,
    };
    // SAFETY: `sa` and the security descriptor referenced by `psd` remain valid for the
    // synchronous duration of `create_with_security_attributes_raw`.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .pipe_mode(PipeMode::Byte)
            .reject_remote_clients(true)
            .in_buffer_size(262_144)
            .out_buffer_size(262_144)
            .create_with_security_attributes_raw(
                pipe_name,
                (&mut sa as *mut SECURITY_ATTRIBUTES).cast(),
            )
    }
}

/// Starts an owner-only local IPC listener serving the exact same Axum `Router`.
/// Returns `Some(ipc_path)` on success, or `None` if local IPC fails closed (loopback TCP stays active).
#[cfg(windows)]
pub fn spawn_local_ipc_server(
    port: u16,
    app: Router,
    shutdown_notify: Arc<Notify>,
) -> Option<String> {
    let sid = machdive_core::security::current_windows_sid().ok()?;
    let (psd, sd_guard) = build_owner_only_security_descriptor(&sid).ok()?;
    let pipe_name = format!(r"\\.\pipe\machdive-{port}");
    let first_server = create_owner_pipe(&pipe_name, true, psd).ok()?;
    let raw_sd_ptr = psd.0 as usize;

    let pipe_ret = pipe_name.clone();
    let conn_sem = Arc::new(Semaphore::new(MAX_IPC_CONNECTIONS));
    tokio::spawn(async move {
        let _keep_sd = sd_guard;
        let mut server = first_server;
        loop {
            tokio::select! {
                _ = shutdown_notify.notified() => break,
                res = server.connect() => {
                    if res.is_err() {
                        break;
                    }
                    let connected = server;
                    // Create the next listening instance BEFORE spawning the handler so
                    // concurrent clients do not hit ERROR_PIPE_BUSY.
                    let mut next_server = None;
                    for _attempt in 0..5 {
                        let next_psd =
                            windows::Win32::Security::PSECURITY_DESCRIPTOR(raw_sd_ptr as *mut _);
                        match create_owner_pipe(&pipe_name, false, next_psd) {
                            Ok(next_srv) => {
                                next_server = Some(next_srv);
                                break;
                            }
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(20)).await;
                            }
                        }
                    }
                    serve_router_over_stream(
                        connected,
                        app.clone(),
                        shutdown_notify.clone(),
                        conn_sem.clone(),
                    );
                    if let Some(next_srv) = next_server {
                        server = next_srv;
                    } else {
                        break;
                    }
                }
            }
        }
    });

    Some(pipe_ret)
}

#[cfg(unix)]
pub fn spawn_local_ipc_server(
    port: u16,
    app: Router,
    shutdown_notify: Arc<Notify>,
) -> Option<String> {
    let dir = crate::daemon::session::machdive_home_dir();
    if std::fs::create_dir_all(&dir).is_err() {
        return None;
    }
    if machdive_core::security::restrict_owner_only(&dir, true).is_err()
        || machdive_core::security::verify_owner_only_acl(&dir).is_err()
    {
        return None;
    }
    let path = dir.join(format!("machdive-{port}.sock"));
    if path.symlink_metadata().is_ok() {
        if machdive_core::security::is_reparse_or_symlink(&path) {
            return None;
        }
        let _ = std::fs::remove_file(&path);
    }
    let listener = tokio::net::UnixListener::bind(&path).ok()?;
    if machdive_core::security::restrict_owner_only(&path, false).is_err()
        || machdive_core::security::verify_owner_only_acl(&path).is_err()
    {
        drop(listener);
        let _ = std::fs::remove_file(&path);
        return None;
    }

    let path_str = path.to_string_lossy().to_string();
    let conn_sem = Arc::new(Semaphore::new(MAX_IPC_CONNECTIONS));
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_notify.notified() => break,
                res = listener.accept() => {
                    match res {
                        Ok((stream, _)) => serve_router_over_stream(
                            stream,
                            app.clone(),
                            shutdown_notify.clone(),
                            conn_sem.clone(),
                        ),
                        Err(_) => break,
                    }
                }
            }
        }
        drop(listener);
        let _ = std::fs::remove_file(&path);
    });

    Some(path_str)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use axum::Json;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn ipc_local_server_enforces_http_router_and_host_guard() {
        let port = 17941u16;
        let app = Router::new()
            .route("/health", get(|| async { Json(json!({ "ok": true })) }))
            .layer(axum::middleware::from_fn(
                move |req: axum::extract::Request, next: axum::middleware::Next| async move {
                    let host = req.headers().get("host").and_then(|v| v.to_str().ok());
                    if !machdive_core::security::validate_host_header(host, port) {
                        return axum::response::IntoResponse::into_response((
                            axum::http::StatusCode::FORBIDDEN,
                            Json(json!({ "ok": false })),
                        ));
                    }
                    next.run(req).await
                },
            ));

        let notify = Arc::new(Notify::new());
        let ipc_path =
            spawn_local_ipc_server(port, app, notify.clone()).expect("ipc server should start");

        #[cfg(windows)]
        let mut client = {
            use tokio::net::windows::named_pipe::ClientOptions;
            ClientOptions::new()
                .open(&ipc_path)
                .expect("connect to local named pipe")
        };
        #[cfg(unix)]
        let mut client = tokio::net::UnixStream::connect(&ipc_path)
            .await
            .expect("connect to local unix socket");

        let ok_req = format!(
            "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: keep-alive\r\n\r\n"
        );
        client.write_all(ok_req.as_bytes()).await.unwrap();
        let mut buf = vec![0u8; 1024];
        let n = client.read(&mut buf).await.unwrap();
        let resp = String::from_utf8_lossy(&buf[..n]);
        assert!(resp.contains("200 OK"), "unexpected resp: {resp}");
        assert!(resp.contains(r#"{"ok":true}"#), "unexpected body: {resp}");

        let bad_req = format!(
            "GET /health HTTP/1.1\r\nHost: evil.example:{port}\r\nConnection: close\r\n\r\n"
        );
        client.write_all(bad_req.as_bytes()).await.unwrap();
        let n2 = client.read(&mut buf).await.unwrap();
        let resp2 = String::from_utf8_lossy(&buf[..n2]);
        assert!(resp2.contains("403"), "expected 403 for bad host: {resp2}");

        notify.notify_waiters();
    }
}
