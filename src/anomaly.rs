use crate::attribution::Endpoint;
use crate::packet::TrafficDirection;
use crate::watchlist::Label;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub const ANALYSIS_WINDOW_SECONDS: i64 = 300;
pub const BUCKETS_PER_WINDOW: usize = 5;

pub const SPIKE_MIN_BYTES: u64 = 256 * 1024;
pub const SPIKE_MIN_RATIO: f64 = 5.0;
pub const SPIKE_MIN_MAD_SCORE: f64 = 6.0;
pub const SPIKE_MIN_SAMPLES: u32 = 12;

pub const SCORE_WARNING_THRESHOLD: u32 = 40;
pub const SCORE_HIGH_THRESHOLD: u32 = 80;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AnomalySeverity {
    Info,
    Warning,
    High,
}

impl AnomalySeverity {
    pub fn storage_key(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::High => "high",
        }
    }

    pub fn display_label(self) -> &'static str {
        self.storage_key()
    }

    pub fn from_storage_key(value: &str) -> Option<Self> {
        match value {
            "info" => Some(Self::Info),
            "warning" => Some(Self::Warning),
            "high" => Some(Self::High),
            _ => None,
        }
    }

    pub fn from_score(score: u32) -> Self {
        if score >= SCORE_HIGH_THRESHOLD {
            Self::High
        } else if score >= SCORE_WARNING_THRESHOLD {
            Self::Warning
        } else {
            Self::Info
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyReason {
    FirstSeen,
    VolumeSpike,
}

impl AnomalyReason {
    pub fn storage_key(self) -> &'static str {
        match self {
            Self::FirstSeen => "first_seen",
            Self::VolumeSpike => "volume_spike",
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            Self::FirstSeen => "first-seen",
            Self::VolumeSpike => "spike",
        }
    }

    pub fn from_storage_key(value: &str) -> Option<Self> {
        match value {
            "first_seen" => Some(Self::FirstSeen),
            "volume_spike" => Some(Self::VolumeSpike),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AnomalyKey {
    pub endpoint: Endpoint,
    pub direction: TrafficDirection,
}

impl AnomalyKey {
    pub fn new(endpoint: Endpoint, direction: TrafficDirection) -> Self {
        Self {
            endpoint,
            direction,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AnomalyObservation {
    pub key: AnomalyKey,
    pub window_start: i64,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnomalyAlert {
    pub key: AnomalyKey,
    pub window_start: i64,
    pub reason: AnomalyReason,
    pub severity: AnomalySeverity,
    pub score: u32,
    pub current_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_samples: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ratio: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mad_score: Option<f64>,
    pub observed_at: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AnomalySummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_severity: Option<AnomalySeverity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alerts: Vec<AnomalyAlert>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub child_alert_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_observed_at: Option<i64>,
}

fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

impl AnomalySummary {
    pub fn is_empty(&self) -> bool {
        self.max_severity.is_none() && self.alerts.is_empty() && self.child_alert_count == 0
    }

    pub fn first_seen_count(&self) -> usize {
        self.alerts
            .iter()
            .filter(|a| a.reason == AnomalyReason::FirstSeen)
            .count()
    }

    pub fn spike_count(&self) -> usize {
        self.alerts
            .iter()
            .filter(|a| a.reason == AnomalyReason::VolumeSpike)
            .count()
    }
}

pub fn align_window_start(unix_seconds: i64) -> i64 {
    unix_seconds - unix_seconds.rem_euclid(ANALYSIS_WINDOW_SECONDS)
}

pub trait AnomalyHistory {
    fn is_first_seen(&self, key: &AnomalyKey) -> bool;
    fn baseline_samples(&self, key: &AnomalyKey) -> Vec<u64>;
}

#[derive(Debug, Clone, Default)]
pub struct InMemoryHistory {
    first_seen: HashSet<AnomalyKey>,
    samples: HashMap<AnomalyKey, Vec<u64>>,
}

impl InMemoryHistory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn mark_first_seen(&mut self, key: AnomalyKey) {
        self.first_seen.insert(key);
    }

    pub fn set_samples(&mut self, key: AnomalyKey, samples: Vec<u64>) {
        self.samples.insert(key, samples);
    }
}

impl AnomalyHistory for InMemoryHistory {
    fn is_first_seen(&self, key: &AnomalyKey) -> bool {
        self.first_seen.contains(key)
    }

    fn baseline_samples(&self, key: &AnomalyKey) -> Vec<u64> {
        self.samples.get(key).cloned().unwrap_or_default()
    }
}

pub fn detect_anomalies<L>(
    current: &[AnomalyObservation],
    history: &dyn AnomalyHistory,
    watchlist: L,
    now: i64,
) -> Vec<AnomalyAlert>
where
    L: Fn(&Endpoint) -> Option<Label>,
{
    let mut alerts: Vec<AnomalyAlert> = Vec::new();
    let mut emitted: HashSet<(AnomalyKey, AnomalyReason, i64)> = HashSet::new();

    for obs in current {
        let label = watchlist(&obs.key.endpoint);

        if history.is_first_seen(&obs.key) {
            let dedupe = (obs.key.clone(), AnomalyReason::FirstSeen, obs.window_start);
            if emitted.insert(dedupe) {
                let score = score_alert(AnomalyReason::FirstSeen, label, obs.bytes);
                alerts.push(AnomalyAlert {
                    key: obs.key.clone(),
                    window_start: obs.window_start,
                    reason: AnomalyReason::FirstSeen,
                    severity: AnomalySeverity::from_score(score),
                    score,
                    current_bytes: obs.bytes,
                    baseline_bytes: None,
                    baseline_samples: None,
                    ratio: None,
                    mad_score: None,
                    observed_at: now,
                });
            }
        }

        if obs.bytes < SPIKE_MIN_BYTES {
            continue;
        }
        let samples = history.baseline_samples(&obs.key);
        if (samples.len() as u32) < SPIKE_MIN_SAMPLES {
            continue;
        }
        let median_val = median(&samples);
        if median_val == 0 {
            continue;
        }
        let mad_val = mad(&samples, median_val);
        if mad_val == 0 {
            continue;
        }
        let ratio = obs.bytes as f64 / median_val as f64;
        if ratio < SPIKE_MIN_RATIO {
            continue;
        }
        let mad_score = (obs.bytes as f64 - median_val as f64).abs() / (1.4826 * mad_val as f64);
        if mad_score < SPIKE_MIN_MAD_SCORE {
            continue;
        }

        let dedupe = (
            obs.key.clone(),
            AnomalyReason::VolumeSpike,
            obs.window_start,
        );
        if !emitted.insert(dedupe) {
            continue;
        }

        let score = score_alert(AnomalyReason::VolumeSpike, label, obs.bytes);
        alerts.push(AnomalyAlert {
            key: obs.key.clone(),
            window_start: obs.window_start,
            reason: AnomalyReason::VolumeSpike,
            severity: AnomalySeverity::from_score(score),
            score,
            current_bytes: obs.bytes,
            baseline_bytes: Some(median_val),
            baseline_samples: Some(samples.len() as u32),
            ratio: Some(ratio),
            mad_score: Some(mad_score),
            observed_at: now,
        });
    }

    alerts
}

fn score_alert(reason: AnomalyReason, label: Option<Label>, current_bytes: u64) -> u32 {
    let base: i32 = match reason {
        AnomalyReason::FirstSeen => 30,
        AnomalyReason::VolumeSpike => 40,
    };
    let volume_bonus: i32 = if current_bytes >= 100 * 1024 * 1024 {
        30
    } else if current_bytes >= 10 * 1024 * 1024 {
        20
    } else if current_bytes >= 1024 * 1024 {
        10
    } else {
        0
    };
    let label_delta: i32 = match label {
        Some(Label::Watched) => 25,
        Some(Label::Trusted) => -20,
        Some(Label::Ignored) | None => 0,
    };
    (base + volume_bonus + label_delta).max(0) as u32
}

fn median(values: &[u64]) -> u64 {
    if values.is_empty() {
        return 0;
    }
    let mut sorted: Vec<u64> = values.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2
    }
}

fn mad(values: &[u64], center: u64) -> u64 {
    if values.is_empty() {
        return 0;
    }
    let mut devs: Vec<u64> = values.iter().map(|&v| v.abs_diff(center)).collect();
    devs.sort_unstable();
    median(&devs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attribution::{AttributionSource, EndpointKind};
    use crate::packet::IpProtocol;

    fn sample_endpoint() -> Endpoint {
        Endpoint {
            kind: EndpointKind::Domain,
            name: "example.com".to_string(),
            source: AttributionSource::TlsSni,
            protocol: IpProtocol::Tcp,
        }
    }

    fn endpoint_named(name: &str, protocol: IpProtocol) -> Endpoint {
        Endpoint {
            kind: EndpointKind::Domain,
            name: name.to_string(),
            source: AttributionSource::TlsSni,
            protocol,
        }
    }

    fn history_with_first_seen(key: AnomalyKey) -> InMemoryHistory {
        let mut h = InMemoryHistory::new();
        h.mark_first_seen(key);
        h
    }

    fn history_with_samples(key: AnomalyKey, samples: Vec<u64>) -> InMemoryHistory {
        let mut h = InMemoryHistory::new();
        h.set_samples(key, samples);
        h
    }

    fn no_watchlist() -> impl Fn(&Endpoint) -> Option<Label> {
        |_| None
    }

    fn stable_samples(value: u64, len: usize) -> Vec<u64> {
        vec![value; len]
    }

    fn varied_samples(median_target: u64, jitter: u64, len: usize) -> Vec<u64> {
        (0..len)
            .map(|i| {
                if i % 2 == 0 {
                    median_target.saturating_sub(jitter)
                } else {
                    median_target + jitter
                }
            })
            .collect()
    }

    #[test]
    fn severity_orders_info_below_warning_below_high() {
        assert!(AnomalySeverity::Info < AnomalySeverity::Warning);
        assert!(AnomalySeverity::Warning < AnomalySeverity::High);
    }

    #[test]
    fn severity_from_score_uses_thresholds() {
        assert_eq!(AnomalySeverity::from_score(0), AnomalySeverity::Info);
        assert_eq!(
            AnomalySeverity::from_score(SCORE_WARNING_THRESHOLD - 1),
            AnomalySeverity::Info
        );
        assert_eq!(
            AnomalySeverity::from_score(SCORE_WARNING_THRESHOLD),
            AnomalySeverity::Warning
        );
        assert_eq!(
            AnomalySeverity::from_score(SCORE_HIGH_THRESHOLD - 1),
            AnomalySeverity::Warning
        );
        assert_eq!(
            AnomalySeverity::from_score(SCORE_HIGH_THRESHOLD),
            AnomalySeverity::High
        );
        assert_eq!(AnomalySeverity::from_score(u32::MAX), AnomalySeverity::High);
    }

    #[test]
    fn severity_storage_key_round_trips() {
        for severity in [
            AnomalySeverity::Info,
            AnomalySeverity::Warning,
            AnomalySeverity::High,
        ] {
            assert_eq!(
                AnomalySeverity::from_storage_key(severity.storage_key()),
                Some(severity)
            );
        }
        assert_eq!(AnomalySeverity::from_storage_key("bogus"), None);
    }

    #[test]
    fn reason_storage_key_round_trips() {
        for reason in [AnomalyReason::FirstSeen, AnomalyReason::VolumeSpike] {
            assert_eq!(
                AnomalyReason::from_storage_key(reason.storage_key()),
                Some(reason)
            );
        }
        assert_eq!(AnomalyReason::from_storage_key("bogus"), None);
    }

    #[test]
    fn reason_display_labels_are_human_readable() {
        assert_eq!(AnomalyReason::FirstSeen.display_label(), "first-seen");
        assert_eq!(AnomalyReason::VolumeSpike.display_label(), "spike");
    }

    #[test]
    fn align_window_start_clamps_to_boundary() {
        assert_eq!(align_window_start(0), 0);
        assert_eq!(align_window_start(1), 0);
        assert_eq!(align_window_start(ANALYSIS_WINDOW_SECONDS - 1), 0);
        assert_eq!(
            align_window_start(ANALYSIS_WINDOW_SECONDS),
            ANALYSIS_WINDOW_SECONDS
        );
        assert_eq!(
            align_window_start(ANALYSIS_WINDOW_SECONDS + 1),
            ANALYSIS_WINDOW_SECONDS
        );
        assert_eq!(
            align_window_start(2 * ANALYSIS_WINDOW_SECONDS - 1),
            ANALYSIS_WINDOW_SECONDS
        );
        assert_eq!(align_window_start(-1), -ANALYSIS_WINDOW_SECONDS);
    }

    #[test]
    fn summary_default_is_empty() {
        let summary = AnomalySummary::default();
        assert!(summary.is_empty());
        assert_eq!(summary.first_seen_count(), 0);
        assert_eq!(summary.spike_count(), 0);
    }

    #[test]
    fn summary_counts_alerts_by_reason() {
        let key = AnomalyKey::new(sample_endpoint(), TrafficDirection::Download);
        let first_seen = AnomalyAlert {
            key: key.clone(),
            window_start: 0,
            reason: AnomalyReason::FirstSeen,
            severity: AnomalySeverity::Info,
            score: 30,
            current_bytes: 1024,
            baseline_bytes: None,
            baseline_samples: None,
            ratio: None,
            mad_score: None,
            observed_at: 10,
        };
        let spike = AnomalyAlert {
            reason: AnomalyReason::VolumeSpike,
            severity: AnomalySeverity::High,
            score: 90,
            baseline_bytes: Some(1_000_000),
            baseline_samples: Some(20),
            ratio: Some(12.0),
            mad_score: Some(15.0),
            ..first_seen.clone()
        };
        let summary = AnomalySummary {
            max_severity: Some(AnomalySeverity::High),
            alerts: vec![first_seen, spike],
            child_alert_count: 0,
            latest_observed_at: Some(20),
        };
        assert!(!summary.is_empty());
        assert_eq!(summary.first_seen_count(), 1);
        assert_eq!(summary.spike_count(), 1);
    }

    #[test]
    fn anomaly_key_equals_on_endpoint_and_direction() {
        let key_a = AnomalyKey::new(sample_endpoint(), TrafficDirection::Download);
        let key_b = AnomalyKey::new(sample_endpoint(), TrafficDirection::Download);
        let key_c = AnomalyKey::new(sample_endpoint(), TrafficDirection::Upload);
        assert_eq!(key_a, key_b);
        assert_ne!(key_a, key_c);
    }

    #[test]
    fn alert_json_round_trips_with_optional_spike_fields() {
        let key = AnomalyKey::new(sample_endpoint(), TrafficDirection::Upload);
        let alert = AnomalyAlert {
            key,
            window_start: 1_700_000_000,
            reason: AnomalyReason::VolumeSpike,
            severity: AnomalySeverity::Warning,
            score: 55,
            current_bytes: 5_000_000,
            baseline_bytes: Some(500_000),
            baseline_samples: Some(18),
            ratio: Some(10.0),
            mad_score: Some(7.5),
            observed_at: 1_700_000_120,
        };
        let json = serde_json::to_string(&alert).unwrap();
        let decoded: AnomalyAlert = serde_json::from_str(&json).unwrap();
        assert_eq!(alert, decoded);
    }

    #[test]
    fn first_seen_emitted_for_new_endpoint() {
        let key = AnomalyKey::new(sample_endpoint(), TrafficDirection::Download);
        let history = history_with_first_seen(key.clone());
        let obs = AnomalyObservation {
            key: key.clone(),
            window_start: 0,
            bytes: 4096,
        };
        let alerts = detect_anomalies(&[obs], &history, no_watchlist(), 100);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].reason, AnomalyReason::FirstSeen);
        assert_eq!(alerts[0].current_bytes, 4096);
        assert_eq!(alerts[0].observed_at, 100);
        assert!(alerts[0].baseline_bytes.is_none());
    }

    #[test]
    fn first_seen_skipped_for_existing_endpoint() {
        let key = AnomalyKey::new(sample_endpoint(), TrafficDirection::Download);
        let history = InMemoryHistory::new();
        let obs = AnomalyObservation {
            key,
            window_start: 0,
            bytes: 4096,
        };
        let alerts = detect_anomalies(&[obs], &history, no_watchlist(), 100);
        assert!(alerts.is_empty());
    }

    #[test]
    fn spike_skipped_without_baseline_samples() {
        let key = AnomalyKey::new(sample_endpoint(), TrafficDirection::Download);
        let history = InMemoryHistory::new();
        let obs = AnomalyObservation {
            key,
            window_start: 0,
            bytes: 10 * 1024 * 1024,
        };
        let alerts = detect_anomalies(&[obs], &history, no_watchlist(), 0);
        assert!(alerts.is_empty());
    }

    #[test]
    fn spike_skipped_with_insufficient_samples() {
        let key = AnomalyKey::new(sample_endpoint(), TrafficDirection::Download);
        let history = history_with_samples(
            key.clone(),
            varied_samples(1024, 100, (SPIKE_MIN_SAMPLES - 1) as usize),
        );
        let obs = AnomalyObservation {
            key,
            window_start: 0,
            bytes: 10 * 1024 * 1024,
        };
        let alerts = detect_anomalies(&[obs], &history, no_watchlist(), 0);
        assert!(alerts.is_empty());
    }

    #[test]
    fn spike_skipped_below_min_bytes() {
        let key = AnomalyKey::new(sample_endpoint(), TrafficDirection::Download);
        let history = history_with_samples(key.clone(), varied_samples(100, 10, 20));
        let obs = AnomalyObservation {
            key,
            window_start: 0,
            bytes: SPIKE_MIN_BYTES - 1,
        };
        let alerts = detect_anomalies(&[obs], &history, no_watchlist(), 0);
        assert!(alerts.is_empty());
    }

    #[test]
    fn spike_skipped_below_ratio() {
        let key = AnomalyKey::new(sample_endpoint(), TrafficDirection::Download);
        let baseline = 200 * 1024;
        let history = history_with_samples(key.clone(), varied_samples(baseline, 10 * 1024, 20));
        let obs = AnomalyObservation {
            key,
            window_start: 0,
            bytes: (baseline as f64 * (SPIKE_MIN_RATIO - 0.5)) as u64,
        };
        let alerts = detect_anomalies(&[obs], &history, no_watchlist(), 0);
        assert!(alerts.is_empty());
    }

    #[test]
    fn spike_skipped_below_mad_score() {
        let key = AnomalyKey::new(sample_endpoint(), TrafficDirection::Download);
        let baseline = 100 * 1024;
        let history = history_with_samples(key.clone(), varied_samples(baseline, 80 * 1024, 20));
        let obs = AnomalyObservation {
            key,
            window_start: 0,
            bytes: (baseline as f64 * (SPIKE_MIN_RATIO + 0.1)) as u64,
        };
        let alerts = detect_anomalies(&[obs], &history, no_watchlist(), 0);
        assert!(alerts.is_empty());
    }

    #[test]
    fn spike_skipped_when_mad_is_zero() {
        let key = AnomalyKey::new(sample_endpoint(), TrafficDirection::Download);
        let baseline = 200 * 1024;
        let history = history_with_samples(key.clone(), stable_samples(baseline, 20));
        let obs = AnomalyObservation {
            key,
            window_start: 0,
            bytes: baseline * 100,
        };
        let alerts = detect_anomalies(&[obs], &history, no_watchlist(), 0);
        assert!(alerts.is_empty());
    }

    #[test]
    fn spike_emitted_when_all_thresholds_met() {
        let key = AnomalyKey::new(sample_endpoint(), TrafficDirection::Download);
        let baseline = 200 * 1024;
        let history = history_with_samples(key.clone(), varied_samples(baseline, 2_000, 20));
        let obs = AnomalyObservation {
            key,
            window_start: 0,
            bytes: baseline * 50,
        };
        let alerts = detect_anomalies(&[obs], &history, no_watchlist(), 500);
        assert_eq!(alerts.len(), 1);
        let alert = &alerts[0];
        assert_eq!(alert.reason, AnomalyReason::VolumeSpike);
        assert!(alert.ratio.unwrap() >= SPIKE_MIN_RATIO);
        assert!(alert.mad_score.unwrap() >= SPIKE_MIN_MAD_SCORE);
        assert_eq!(alert.baseline_samples, Some(20));
        assert_eq!(alert.observed_at, 500);
    }

    #[test]
    fn spike_baselines_separate_download_and_upload() {
        let endpoint = sample_endpoint();
        let down_key = AnomalyKey::new(endpoint.clone(), TrafficDirection::Download);
        let up_key = AnomalyKey::new(endpoint, TrafficDirection::Upload);
        let baseline = 200 * 1024;
        let mut history = InMemoryHistory::new();
        history.set_samples(down_key.clone(), varied_samples(baseline, 2_000, 20));
        history.set_samples(up_key.clone(), stable_samples(baseline, 20));
        let obs = vec![
            AnomalyObservation {
                key: down_key.clone(),
                window_start: 0,
                bytes: baseline * 50,
            },
            AnomalyObservation {
                key: up_key.clone(),
                window_start: 0,
                bytes: baseline * 50,
            },
        ];
        let alerts = detect_anomalies(&obs, &history, no_watchlist(), 0);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].key, down_key);
    }

    #[test]
    fn spike_baselines_separate_tcp_and_udp() {
        let tcp = endpoint_named("api.example.com", IpProtocol::Tcp);
        let udp = endpoint_named("api.example.com", IpProtocol::Udp);
        let tcp_key = AnomalyKey::new(tcp, TrafficDirection::Download);
        let udp_key = AnomalyKey::new(udp, TrafficDirection::Download);
        let baseline = 200 * 1024;
        let mut history = InMemoryHistory::new();
        history.set_samples(tcp_key.clone(), varied_samples(baseline, 2_000, 20));
        history.set_samples(udp_key.clone(), stable_samples(baseline, 20));
        let obs = vec![
            AnomalyObservation {
                key: tcp_key.clone(),
                window_start: 0,
                bytes: baseline * 50,
            },
            AnomalyObservation {
                key: udp_key.clone(),
                window_start: 0,
                bytes: baseline * 50,
            },
        ];
        let alerts = detect_anomalies(&obs, &history, no_watchlist(), 0);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].key, tcp_key);
    }

    #[test]
    fn duplicate_observation_in_same_window_does_not_emit_twice() {
        let key = AnomalyKey::new(sample_endpoint(), TrafficDirection::Download);
        let history = history_with_first_seen(key.clone());
        let obs = AnomalyObservation {
            key,
            window_start: 0,
            bytes: 4096,
        };
        let alerts = detect_anomalies(&[obs.clone(), obs], &history, no_watchlist(), 0);
        assert_eq!(alerts.len(), 1);
    }

    #[test]
    fn watched_label_raises_first_seen_severity_to_warning() {
        let key = AnomalyKey::new(sample_endpoint(), TrafficDirection::Download);
        let history = history_with_first_seen(key.clone());
        let obs = AnomalyObservation {
            key,
            window_start: 0,
            bytes: 4096,
        };
        let alerts = detect_anomalies(&[obs], &history, |_| Some(Label::Watched), 0);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, AnomalySeverity::Warning);
    }

    #[test]
    fn trusted_label_lowers_spike_severity() {
        let key = AnomalyKey::new(sample_endpoint(), TrafficDirection::Download);
        let baseline = 200 * 1024;
        let history = history_with_samples(key.clone(), varied_samples(baseline, 2_000, 20));
        let obs = AnomalyObservation {
            key,
            window_start: 0,
            bytes: baseline * 50,
        };
        let without = detect_anomalies(std::slice::from_ref(&obs), &history, no_watchlist(), 0);
        let with_trusted = detect_anomalies(&[obs], &history, |_| Some(Label::Trusted), 0);
        assert_eq!(without.len(), 1);
        assert_eq!(with_trusted.len(), 1);
        assert!(with_trusted[0].score < without[0].score);
    }

    #[test]
    fn first_seen_alert_omits_optional_spike_fields_in_json() {
        let key = AnomalyKey::new(sample_endpoint(), TrafficDirection::Download);
        let alert = AnomalyAlert {
            key,
            window_start: 0,
            reason: AnomalyReason::FirstSeen,
            severity: AnomalySeverity::Info,
            score: 30,
            current_bytes: 4096,
            baseline_bytes: None,
            baseline_samples: None,
            ratio: None,
            mad_score: None,
            observed_at: 1,
        };
        let json = serde_json::to_string(&alert).unwrap();
        assert!(!json.contains("baseline_bytes"));
        assert!(!json.contains("ratio"));
        assert!(!json.contains("mad_score"));
    }
}
