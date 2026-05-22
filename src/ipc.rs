use crate::capture::CaptureStatus;
use crate::packet::IpProtocol;
use crate::tracker::{AnomalyFilter, LiveSnapshot, WatchlistFilter, rows_from_endpoint_snapshots};
use crate::ui::TrafficView;
use crate::watchlist::{Label, RuleDirection, RuleTarget};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::num::NonZeroU32;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

const IPC_READ_TIMEOUT: Duration = Duration::from_millis(10);
const IPC_WRITE_TIMEOUT: Duration = Duration::from_millis(10);
const MAX_CLIENTS_PER_TICK: usize = 8;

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

    pub fn serve_pending<F>(&self, mut handle_request: F) -> io::Result<()>
    where
        F: FnMut(IpcRequest) -> IpcServerResponse,
    {
        for _ in 0..MAX_CLIENTS_PER_TICK {
            match self.listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_read_timeout(Some(IPC_READ_TIMEOUT))?;
                    stream.set_write_timeout(Some(IPC_WRITE_TIMEOUT))?;
                    let request = read_request(&mut stream)?;
                    write_response(&mut stream, &handle_request(request))?;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(err) => return Err(err),
            }
        }

        Ok(())
    }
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

pub fn snapshot_to_view(
    snapshot: &LiveSnapshot,
    show_hidden: bool,
    watchlist_filter: WatchlistFilter,
    flow_filter: crate::tracker::FlowFilter,
    anomaly_filter: AnomalyFilter,
    sort_mode: crate::tracker::SortMode,
) -> TrafficView {
    TrafficView {
        rows: rows_from_endpoint_snapshots(
            &snapshot.endpoints,
            show_hidden,
            watchlist_filter,
            flow_filter,
            anomaly_filter,
            sort_mode,
        ),
        capture_status: snapshot.capture_status.clone(),
        metadata_events: snapshot.metadata_events.clone(),
        watchlist_rules: snapshot.watchlist_rules.clone(),
        flow_filter,
        watchlist_filter,
        anomaly_filter,
    }
}

pub fn unavailable_view() -> TrafficView {
    TrafficView {
        rows: Vec::new(),
        capture_status: CaptureStatus::Reconnecting,
        metadata_events: Vec::new(),
        watchlist_rules: Vec::new(),
        flow_filter: crate::tracker::FlowFilter::All,
        watchlist_filter: WatchlistFilter::Default,
        anomaly_filter: AnomalyFilter::All,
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
    let mut request = String::new();
    BufReader::new(stream.try_clone()?).read_line(&mut request)?;
    serde_json::from_str::<IpcRequest>(&request).map_err(invalid_data)
}

fn write_response(stream: &mut UnixStream, response: &IpcServerResponse) -> io::Result<()> {
    match response {
        IpcServerResponse::Snapshot(snapshot) => {
            serde_json::to_writer(&mut *stream, snapshot).map_err(invalid_data)?;
        }
        IpcServerResponse::Edit(response) => {
            serde_json::to_writer(&mut *stream, response).map_err(invalid_data)?;
        }
    }
    stream.write_all(b"\n")?;
    stream.flush()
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
    fn snapshot_round_trips_anomaly_summary() {
        use crate::anomaly::{
            AnomalyAlert, AnomalyKey, AnomalyReason, AnomalySeverity, AnomalySummary,
        };
        use crate::attribution::{AttributionSource, Endpoint, EndpointKind};
        use crate::packet::TrafficDirection;
        use crate::tracker::EndpointUsageSnapshot;

        let endpoint = Endpoint {
            kind: EndpointKind::Domain,
            name: "api.example.com".to_string(),
            source: AttributionSource::TlsSni,
            protocol: IpProtocol::Tcp,
        };
        let alert = AnomalyAlert {
            key: AnomalyKey::new(endpoint.clone(), TrafficDirection::Download),
            window_start: 300,
            reason: AnomalyReason::VolumeSpike,
            severity: AnomalySeverity::High,
            score: 90,
            current_bytes: 1_000_000,
            baseline_bytes: Some(10_000),
            baseline_samples: Some(20),
            ratio: Some(100.0),
            mad_score: Some(50.0),
            observed_at: 600,
        };
        let snapshot = LiveSnapshot {
            capture_status: CaptureStatus::NoInterface,
            generated_at: 700,
            endpoints: vec![EndpointUsageSnapshot {
                endpoint,
                download_total: 1_000_000,
                upload_total: 0,
                download_rate: 0.0,
                upload_rate: 0.0,
                last_seen: 600,
                watchlist_label: None,
                watchlist_label_in: None,
                watchlist_label_out: None,
                anomaly_summary: Some(AnomalySummary {
                    max_severity: Some(AnomalySeverity::High),
                    alerts: vec![alert],
                    child_alert_count: 0,
                    latest_observed_at: Some(600),
                }),
            }],
            metadata_events: Vec::new(),
            watchlist_editing: false,
            watchlist_rules: Vec::new(),
        };

        let json = serde_json::to_string(&snapshot).unwrap();
        let decoded: LiveSnapshot = serde_json::from_str(&json).unwrap();
        let summary = decoded.endpoints[0]
            .anomaly_summary
            .as_ref()
            .expect("anomaly summary preserved");
        assert_eq!(summary.max_severity, Some(AnomalySeverity::High));
        assert_eq!(summary.alerts.len(), 1);
        assert_eq!(summary.latest_observed_at, Some(600));
    }

    #[test]
    fn snapshot_without_anomaly_fields_decodes_with_defaults() {
        let json = r#"{
            "capture_status": "NoInterface",
            "generated_at": 60,
            "endpoints": [{
                "endpoint": {
                    "kind": "Domain",
                    "name": "example.com",
                    "source": "TlsSni",
                    "protocol": "Tcp"
                },
                "download_total": 100,
                "upload_total": 20,
                "download_rate": 0.0,
                "upload_rate": 0.0,
                "last_seen": 120
            }],
            "metadata_events": []
        }"#;

        let snapshot: LiveSnapshot = serde_json::from_str(json).unwrap();
        assert!(snapshot.endpoints[0].anomaly_summary.is_none());
    }

    #[test]
    fn snapshot_to_view_propagates_anomaly_summary_to_rows() {
        use crate::anomaly::{AnomalySeverity, AnomalySummary};
        use crate::attribution::{AttributionSource, Endpoint, EndpointKind};
        use crate::tracker::{AnomalyFilter, EndpointUsageSnapshot, FlowFilter, SortMode};

        let endpoint = Endpoint {
            kind: EndpointKind::Domain,
            name: "api.example.com".to_string(),
            source: AttributionSource::TlsSni,
            protocol: IpProtocol::Tcp,
        };
        let snapshot = LiveSnapshot {
            capture_status: CaptureStatus::NoInterface,
            generated_at: 0,
            endpoints: vec![EndpointUsageSnapshot {
                endpoint: endpoint.clone(),
                download_total: 100,
                upload_total: 20,
                download_rate: 0.0,
                upload_rate: 0.0,
                last_seen: 120,
                watchlist_label: None,
                watchlist_label_in: None,
                watchlist_label_out: None,
                anomaly_summary: Some(AnomalySummary {
                    max_severity: Some(AnomalySeverity::Warning),
                    alerts: Vec::new(),
                    child_alert_count: 0,
                    latest_observed_at: Some(120),
                }),
            }],
            metadata_events: Vec::new(),
            watchlist_editing: false,
            watchlist_rules: Vec::new(),
        };

        let view = snapshot_to_view(
            &snapshot,
            false,
            WatchlistFilter::Default,
            FlowFilter::All,
            AnomalyFilter::All,
            SortMode::Name,
        );
        let child = view
            .rows
            .iter()
            .find(|row| !row.is_group && row.endpoint == endpoint)
            .expect("child row");
        assert_eq!(
            child.anomaly_summary.as_ref().and_then(|s| s.max_severity),
            Some(AnomalySeverity::Warning)
        );
        let group = view
            .rows
            .iter()
            .find(|row| row.is_group && row.display_name == "example.com")
            .expect("group row");
        assert_eq!(
            group.anomaly_summary.as_ref().and_then(|s| s.max_severity),
            Some(AnomalySeverity::Warning)
        );
    }
}
