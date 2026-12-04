use crate::capture::CaptureStatus;
use crate::packet::IpProtocol;
use crate::tracker::{LiveSnapshot, WatchlistFilter, rows_from_endpoint_snapshots};
use crate::ui::TrafficView;
use crate::watchlist::{Label, RuleDirection, RuleTarget};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::num::NonZeroU32;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const IPC_READ_TIMEOUT: Duration = Duration::from_millis(10);
const IPC_WRITE_TIMEOUT: Duration = Duration::from_millis(100);
const IPC_REQUEST_DEADLINE: Duration = Duration::from_millis(50);
const MAX_CLIENTS_PER_TICK: usize = 8;
const MAX_IPC_REQUEST_BYTES: usize = 4 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcRequest {
    Snapshot,
    WatchlistSet {
        target_kind: String,
        target_value: String,
        label: Label,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        protocol: Option<IpProtocol>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        direction: Option<RuleDirection>,
    },
    WatchlistRemove {
        rule_id: NonZeroU32,
    },
}

pub enum IpcServerResponse {
    Snapshot(LiveSnapshot),
    Edit(IpcEditResponse),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcEditResponse {
    pub ok: bool,
    pub message: String,
}

pub struct IpcServer {
    listener: UnixListener,
}

#[must_use]
pub fn default_socket_path() -> PathBuf {
    PathBuf::from("/run/magnetar/magnetar.sock")
}

impl IpcServer {
    pub fn bind(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o750))?;
        }
        if path.exists() {
            if UnixStream::connect(path).is_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "magnetar daemon socket is already active",
                ));
            }
            fs::remove_file(path)?;
        }

        let listener = UnixListener::bind(path)?;
        listener.set_nonblocking(true)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;

        Ok(Self { listener })
    }

    #[must_use]
    pub fn raw_fd(&self) -> RawFd {
        self.listener.as_raw_fd()
    }

    pub fn serve_pending<F>(&self, mut handle_request: F) -> io::Result<()>
    where
        F: FnMut(IpcRequest) -> IpcServerResponse,
    {
        for _ in 0..MAX_CLIENTS_PER_TICK {
            match self.listener.accept() {
                Ok((mut stream, _)) => {
                    // A misbehaving or accidental client (empty request, stalled read,
                    // disconnect before the response is written) must not take down the
                    // daemon. Isolate per-connection errors: log and move to the next accept.
                    if let Err(err) = serve_connection(&mut stream, &mut handle_request) {
                        eprintln!("warn: dropping IPC connection: {err}");
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(err) => return Err(err),
            }
        }

        Ok(())
    }
}

fn serve_connection<F>(stream: &mut UnixStream, handle_request: &mut F) -> io::Result<()>
where
    F: FnMut(IpcRequest) -> IpcServerResponse,
{
    stream.set_read_timeout(Some(IPC_READ_TIMEOUT))?;
    stream.set_write_timeout(Some(IPC_WRITE_TIMEOUT))?;
    let request = read_request(stream)?;
    write_response(stream, &handle_request(request))
}

pub fn fetch_snapshot(path: &Path) -> io::Result<LiveSnapshot> {
    let line = send_request(path, &IpcRequest::Snapshot)?;
    serde_json::from_str(&line).map_err(invalid_data)
}

pub fn send_watchlist_set(
    path: &Path,
    target: &RuleTarget,
    label: Label,
    protocol: Option<IpProtocol>,
    direction: Option<RuleDirection>,
) -> io::Result<IpcEditResponse> {
    let line = send_request(
        path,
        &IpcRequest::WatchlistSet {
            target_kind: target.kind_str().to_string(),
            target_value: target.value_str(),
            label,
            protocol,
            direction,
        },
    )?;
    serde_json::from_str(&line).map_err(invalid_data)
}

pub fn send_watchlist_remove(path: &Path, rule_id: NonZeroU32) -> io::Result<IpcEditResponse> {
    let line = send_request(path, &IpcRequest::WatchlistRemove { rule_id })?;
    serde_json::from_str(&line).map_err(invalid_data)
}

#[must_use]
pub fn snapshot_to_view(
    snapshot: &LiveSnapshot,
    show_hidden: bool,
    watchlist_filter: WatchlistFilter,
    flow_filter: crate::tracker::FlowFilter,
    endpoint_query: &str,
    sort_mode: crate::tracker::SortMode,
) -> TrafficView {
    TrafficView {
        rows: rows_from_endpoint_snapshots(
            &snapshot.endpoints,
            show_hidden,
            watchlist_filter,
            flow_filter,
            endpoint_query,
            sort_mode,
        ),
        capture_status: snapshot.capture_status.clone(),
        metadata_events: snapshot.metadata_events.clone(),
        watchlist_rules: snapshot.watchlist_rules.clone(),
        flow_filter,
        watchlist_filter,
    }
}

#[must_use]
pub fn unavailable_view() -> TrafficView {
    TrafficView {
        rows: Vec::new(),
        capture_status: CaptureStatus::Reconnecting,
        metadata_events: Vec::new(),
        watchlist_rules: Vec::new(),
        flow_filter: crate::tracker::FlowFilter::All,
        watchlist_filter: WatchlistFilter::Default,
    }
}

fn send_request(path: &Path, request: &IpcRequest) -> io::Result<String> {
    let mut stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(Duration::from_secs(1)))?;
    stream.set_write_timeout(Some(Duration::from_secs(1)))?;
    serde_json::to_writer(&mut stream, request).map_err(invalid_data)?;
    stream.write_all(b"\n")?;
    stream.flush()?;

    let mut request = String::new();
    let read = BufReader::new(stream).read_line(&mut request)?;
    if read == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "empty IPC response",
        ));
    }
    Ok(request)
}

fn read_request(stream: &mut UnixStream) -> io::Result<IpcRequest> {
    let deadline = Instant::now() + IPC_REQUEST_DEADLINE;
    let mut line = Vec::new();
    let mut chunk = [0u8; 256];
    loop {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "IPC request deadline exceeded",
            ));
        }
        let read = match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => read,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        let received = chunk.get(..read).unwrap_or_default();
        let newline = received.iter().position(|&byte| byte == b'\n');
        let payload = received
            .get(..newline.unwrap_or(received.len()))
            .unwrap_or_default();
        if line.len().saturating_add(payload.len()) > MAX_IPC_REQUEST_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "IPC request exceeds size limit",
            ));
        }
        line.extend_from_slice(payload);
        if newline.is_some() {
            break;
        }
    }
    serde_json::from_slice::<IpcRequest>(&line).map_err(invalid_data)
}

fn write_response(stream: &mut UnixStream, response: &IpcServerResponse) -> io::Result<()> {
    // `serde_json::to_writer` issues one `write` call per JSON token and a `UnixStream` has
    // no buffer of its own, so an unbuffered snapshot costs ~224k syscalls (~270 ms for a
    // 640 KB snapshot). The daemon is single-threaded, so that is time the capture socket is
    // not being drained; buffering cuts it to ~80 syscalls and ~2 ms.
    let mut writer = BufWriter::new(stream);
    match response {
        IpcServerResponse::Snapshot(snapshot) => {
            serde_json::to_writer(&mut writer, snapshot).map_err(invalid_data)?;
        }
        IpcServerResponse::Edit(response) => {
            serde_json::to_writer(&mut writer, response).map_err(invalid_data)?;
        }
    }
    writer.write_all(b"\n")?;
    writer.flush()
}

fn invalid_data(err: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watchlist_set_request_uses_snake_case_type() {
        let request = IpcRequest::WatchlistSet {
            target_kind: "exact_domain".to_string(),
            target_value: "api.example.com".to_string(),
            label: Label::Trusted,
            protocol: None,
            direction: None,
        };

        let json = serde_json::to_string(&request).unwrap();

        assert!(json.contains(r#""type":"watchlist_set""#));
        assert!(json.contains(r#""label":"trusted""#));
        assert!(!json.contains("protocol"));
        assert_eq!(serde_json::from_str::<IpcRequest>(&json).unwrap(), request);
    }

    #[test]
    fn edit_response_round_trips() {
        let response = IpcEditResponse {
            ok: true,
            message: "Set trusted rule for api.example.com".to_string(),
        };

        let json = serde_json::to_string(&response).unwrap();

        assert_eq!(
            serde_json::from_str::<IpcEditResponse>(&json).unwrap(),
            response
        );
    }

    #[test]
    fn bind_sets_socket_dir_to_0750_and_socket_to_0660() {
        let dir = std::env::temp_dir().join(format!(
            "magnetar-ipc-perm-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let sock = dir.join("magnetar.sock");
        let _server = IpcServer::bind(&sock).unwrap();

        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o750
        );
        assert_eq!(
            fs::metadata(&sock).unwrap().permissions().mode() & 0o777,
            0o660
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_request_rejects_oversized_unterminated_input_and_slow_trickle() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        server.set_read_timeout(Some(IPC_READ_TIMEOUT)).unwrap();
        client.write_all(&vec![b'a'; 5 * 1024]).unwrap();
        let err = read_request(&mut server).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        drop(client);

        let (client, mut server) = UnixStream::pair().unwrap();
        server.set_read_timeout(Some(IPC_READ_TIMEOUT)).unwrap();
        let writer = std::thread::spawn(move || {
            let mut client = client;
            for _ in 0..100 {
                if client.write_all(b"{").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        let start = std::time::Instant::now();
        let result = read_request(&mut server);
        assert!(result.is_err());
        assert!(start.elapsed() < Duration::from_millis(150));
        drop(server);
        let _ = writer.join();
    }
}
