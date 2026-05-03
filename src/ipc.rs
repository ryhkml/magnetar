use crate::app::{LiveSnapshot, rows_from_endpoint_snapshots};
use crate::capture::CaptureStatus;
use crate::ui::TrafficView;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

const SNAPSHOT_REQUEST: &str = "snapshot";
const IPC_READ_TIMEOUT: Duration = Duration::from_millis(10);
const IPC_WRITE_TIMEOUT: Duration = Duration::from_millis(10);
const MAX_CLIENTS_PER_TICK: usize = 8;

#[derive(Debug, Serialize, Deserialize)]
struct IpcRequest {
    #[serde(rename = "type")]
    message_type: String,
}

pub struct IpcServer {
    listener: UnixListener,
}

pub fn default_socket_path() -> PathBuf {
    PathBuf::from("/run/magnetar/magnetar.sock")
}

impl IpcServer {
    pub fn bind(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o770))?;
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

    pub fn raw_fd(&self) -> RawFd {
        self.listener.as_raw_fd()
    }

    pub fn serve_pending<F>(&self, build_snapshot: F) -> io::Result<()>
    where
        F: FnOnce() -> LiveSnapshot,
    {
        let mut snapshot: Option<LiveSnapshot> = None;
        let mut build = Some(build_snapshot);
        for _ in 0..MAX_CLIENTS_PER_TICK {
            match self.listener.accept() {
                Ok((mut stream, _)) => {
                    if snapshot.is_none() {
                        snapshot = Some((build.take().expect("build_snapshot consumed once"))());
                    }
                    stream.set_read_timeout(Some(IPC_READ_TIMEOUT))?;
                    stream.set_write_timeout(Some(IPC_WRITE_TIMEOUT))?;
                    write_snapshot(&mut stream, snapshot.as_ref().unwrap())?;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(err) => return Err(err),
            }
        }

        Ok(())
    }
}

pub fn fetch_snapshot(path: &Path) -> io::Result<LiveSnapshot> {
    let mut stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(Duration::from_secs(1)))?;
    stream.write_all(br#"{"type":"snapshot"}"#)?;
    stream.write_all(b"\n")?;
    stream.flush()?;

    let mut line = String::new();
    let mut reader = BufReader::new(stream);
    reader.read_line(&mut line)?;
    serde_json::from_str(&line).map_err(invalid_data)
}

pub fn snapshot_to_view(
    snapshot: &LiveSnapshot,
    show_hidden: bool,
    sort_mode: crate::app::SortMode,
) -> TrafficView {
    TrafficView {
        rows: rows_from_endpoint_snapshots(&snapshot.endpoints, show_hidden, sort_mode),
        capture_status: snapshot.capture_status.clone(),
        metadata_events: snapshot.metadata_events.clone(),
    }
}

pub fn unavailable_view() -> TrafficView {
    TrafficView {
        rows: Vec::new(),
        capture_status: CaptureStatus::Reconnecting,
        metadata_events: Vec::new(),
    }
}

fn write_snapshot(stream: &mut UnixStream, snapshot: &LiveSnapshot) -> io::Result<()> {
    let mut request = String::new();
    BufReader::new(stream.try_clone()?).read_line(&mut request)?;
    let request = serde_json::from_str::<IpcRequest>(&request).map_err(invalid_data)?;
    if request.message_type != SNAPSHOT_REQUEST {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unknown IPC request",
        ));
    }

    serde_json::to_writer(&mut *stream, snapshot).map_err(invalid_data)?;
    stream.write_all(b"\n")?;
    stream.flush()
}

fn invalid_data(err: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, err)
}
