use crate::anomaly::{
    ANALYSIS_WINDOW_SECONDS, AnomalyAlert, AnomalyKey, AnomalyObservation, AnomalyReason,
    AnomalySeverity, InMemoryHistory,
};
use crate::attribution::{AttributionSource, Endpoint, EndpointKind};
use crate::format::format_bytes;
use crate::packet::{IpProtocol, TrafficDirection};
use crate::tracker::{TrafficSnapshot, canonical_domain_group, ip_child_name, ip_group_name};
use crate::watchlist::{
    Label, Rule, RuleDirection, RuleTarget, WatchlistEngine, parse_protocol_storage,
    protocol_storage_key,
};
use rusqlite::{Connection, OptionalExtension, Row, params};
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{fs, io};

const BUCKET_SECONDS: i64 = 60;
const RETENTION_MONTHS: i64 = 13;
const MAX_BASELINE_WINDOWS: usize = 288;

pub struct Storage {
    conn: Connection,
    reports_dir: PathBuf,
}

impl Storage {
    pub fn open(path: Option<PathBuf>) -> rusqlite::Result<Self> {
        let path = match path {
            Some(path) => path,
            None => default_db_path()?,
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|err| rusqlite::Error::ToSqlConversionFailure(err.into()))?;
        }

        let conn = Connection::open(&path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;

        let reports_dir = path
            .parent()
            .map(|parent| parent.join("reports"))
            .unwrap_or_else(|| PathBuf::from("reports"));
        let storage = Self { conn, reports_dir };
        storage.migrate()?;
        storage.generate_monthly_reports()?;
        storage.prune()?;
        Ok(storage)
    }

    pub fn flush(&mut self, rows: &[TrafficSnapshot]) -> rusqlite::Result<()> {
        let tx = self.conn.transaction()?;
        for row in rows {
            tx.execute(
                "INSERT INTO traffic_buckets (
                    bucket_start, endpoint_kind, endpoint, attribution_source, protocol,
                    download_bytes, upload_bytes, first_seen, last_seen
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                ON CONFLICT(bucket_start, endpoint_kind, endpoint, attribution_source, protocol)
                DO UPDATE SET
                    download_bytes = download_bytes + excluded.download_bytes,
                    upload_bytes = upload_bytes + excluded.upload_bytes,
                    first_seen = MIN(first_seen, excluded.first_seen),
                    last_seen = MAX(last_seen, excluded.last_seen)",
                params![
                    bucket_start(row.last_seen),
                    endpoint_kind(row.endpoint.kind),
                    row.endpoint.name,
                    attribution_source(row.endpoint.source),
                    protocol(row.endpoint.protocol),
                    row.download_delta as i64,
                    row.upload_delta as i64,
                    epoch_seconds(row.first_seen),
                    epoch_seconds(row.last_seen),
                ],
            )?;
        }
        tx.commit()
    }

    pub fn load_since(&self, since: SystemTime) -> rusqlite::Result<Vec<TrafficSnapshot>> {
        let mut statement = self.conn.prepare(
            "SELECT
                endpoint_kind,
                endpoint,
                attribution_source,
                protocol,
                SUM(download_bytes),
                SUM(upload_bytes),
                MIN(first_seen),
                MAX(last_seen)
            FROM traffic_buckets
            WHERE bucket_start >= ?1
            GROUP BY endpoint_kind, endpoint, attribution_source, protocol",
        )?;
        let rows = statement.query_map(params![epoch_seconds(since)], map_traffic_snapshot)?;

        rows.collect()
    }

    pub fn load_current_month(&self) -> rusqlite::Result<Vec<TrafficSnapshot>> {
        let current_month =
            self.conn
                .query_row("SELECT strftime('%Y-%m', 'now', 'localtime')", [], |row| {
                    row.get::<_, String>(0)
                })?;
        self.load_month(&current_month)
    }

    pub fn prune(&self) -> rusqlite::Result<()> {
        let cutoff = format!("-{RETENTION_MONTHS} months");
        self.conn.execute(
            "DELETE FROM traffic_buckets
            WHERE strftime('%Y-%m', bucket_start, 'unixepoch', 'localtime')
                < strftime('%Y-%m', 'now', 'localtime', ?1)",
            params![cutoff],
        )?;
        self.conn.execute(
            "DELETE FROM anomaly_alerts
            WHERE strftime('%Y-%m', observed_at, 'unixepoch', 'localtime')
                < strftime('%Y-%m', 'now', 'localtime', ?1)",
            params![cutoff],
        )?;
        Ok(())
    }

    pub fn generate_monthly_reports(&self) -> rusqlite::Result<Vec<PathBuf>> {
        fs::create_dir_all(&self.reports_dir)
            .map_err(|err| rusqlite::Error::ToSqlConversionFailure(err.into()))?;

        let months = self.completed_months()?;
        let mut generated = Vec::new();
        for month in months {
            let path = self.reports_dir.join(format!("{month}.md"));
            if path.exists() {
                continue;
            }

            let markdown = self.monthly_report_markdown(&month)?;
            fs::write(&path, markdown)
                .map_err(|err| rusqlite::Error::ToSqlConversionFailure(err.into()))?;
            generated.push(path);
        }

        Ok(generated)
    }

    fn completed_months(&self) -> rusqlite::Result<Vec<String>> {
        let current_month =
            self.conn
                .query_row("SELECT strftime('%Y-%m', 'now', 'localtime')", [], |row| {
                    row.get::<_, String>(0)
                })?;
        let mut statement = self.conn.prepare(
            "SELECT DISTINCT strftime('%Y-%m', bucket_start, 'unixepoch', 'localtime') AS month
            FROM traffic_buckets
            WHERE strftime('%Y-%m', bucket_start, 'unixepoch', 'localtime') < ?1
            ORDER BY month",
        )?;
        let rows = statement.query_map(params![current_month], |row| row.get::<_, String>(0))?;

        rows.collect()
    }

    fn monthly_report_markdown(&self, month: &str) -> rusqlite::Result<String> {
        let domain_rows = self.monthly_rows(month, "domain")?;
        let ip_rows = self.monthly_rows(month, "ip")?;
        let domain_detail_rows = self.monthly_detail_rows(month, "domain")?;
        let ip_detail_rows = self.monthly_detail_rows(month, "ip")?;
        let attribution_rows = self.monthly_attribution_rows(month)?;
        let watchlist_rows = self.monthly_watchlist_rows(month)?;
        let anomaly_summary = AnomalyReportSummary::from_alerts(&self.monthly_alerts(month)?);
        let summary = ReportSummary::from_rows(month, &domain_rows, &ip_rows)?;
        let all_rows = all_report_rows(&domain_rows, &ip_rows);
        let mut markdown = format!("# Magnetar Monthly Usage - {month}\n\n");

        push_summary_table(&mut markdown, &summary);
        markdown.push_str("\n## Top Download\n\n");
        push_ranked_table(
            &mut markdown,
            &top_by_download(&all_rows),
            sum_download_refs(&all_rows),
        );
        markdown.push_str("\n## Top Upload\n\n");
        push_ranked_upload_table(
            &mut markdown,
            &top_by_upload(&all_rows),
            sum_upload_refs(&all_rows),
        );
        markdown.push_str("\n## Attribution Summary\n\n");
        push_attribution_table(&mut markdown, &attribution_rows);
        markdown.push_str("\n## Watchlist Summary\n\n");
        push_watchlist_table(&mut markdown, &watchlist_rows);
        if !anomaly_summary.is_empty() {
            markdown.push_str("\n## Anomaly Summary\n\n");
            push_anomaly_summary(&mut markdown, &anomaly_summary);
        }
        markdown.push_str("\n## Usage Notes\n\n");
        push_usage_notes(&mut markdown, &domain_rows, &ip_rows);
        markdown.push_str("## Grouped Traffic Detail\n\n");
        push_grouped_detail(&mut markdown, &domain_detail_rows, "domain");
        push_grouped_detail(&mut markdown, &ip_detail_rows, "ip");
        markdown.push('\n');
        markdown.push_str("## Domains\n\n");
        push_report_table(&mut markdown, &domain_rows);
        markdown.push_str("\n## IP Addresses\n\n");
        push_report_table(&mut markdown, &ip_rows);

        Ok(markdown)
    }

    fn load_month(&self, month: &str) -> rusqlite::Result<Vec<TrafficSnapshot>> {
        let mut statement = self.conn.prepare(
            "SELECT
                endpoint_kind,
                endpoint,
                attribution_source,
                protocol,
                SUM(download_bytes),
                SUM(upload_bytes),
                MIN(first_seen),
                MAX(last_seen)
            FROM traffic_buckets
            WHERE strftime('%Y-%m', bucket_start, 'unixepoch', 'localtime') = ?1
            GROUP BY endpoint_kind, endpoint, attribution_source, protocol",
        )?;
        let rows = statement.query_map(params![month], map_traffic_snapshot)?;

        rows.collect()
    }

    fn monthly_watchlist_rows(&self, month: &str) -> rusqlite::Result<Vec<WatchlistReportRow>> {
        let engine = WatchlistEngine::from_rules(self.list_watchlist_rules()?);
        let mut rows = Vec::<WatchlistReportRow>::new();

        for snapshot in self.load_month(month)? {
            if !matches!(
                snapshot.endpoint.kind,
                EndpointKind::Domain | EndpointKind::Ip
            ) {
                continue;
            }
            let in_match = (snapshot.download_delta > 0)
                .then(|| {
                    engine.match_endpoint_direction(
                        &snapshot.endpoint,
                        crate::packet::TrafficDirection::Download,
                    )
                })
                .flatten();
            let out_match = (snapshot.upload_delta > 0)
                .then(|| {
                    engine.match_endpoint_direction(
                        &snapshot.endpoint,
                        crate::packet::TrafficDirection::Upload,
                    )
                })
                .flatten();

            if in_match == out_match {
                if let Some(matched) = in_match {
                    add_watchlist_report_row(
                        &mut rows,
                        matched.label,
                        snapshot.download_delta,
                        snapshot.upload_delta,
                    );
                }
            } else {
                if let Some(matched) = in_match {
                    add_watchlist_report_row(&mut rows, matched.label, snapshot.download_delta, 0);
                }
                if let Some(matched) = out_match {
                    add_watchlist_report_row(&mut rows, matched.label, 0, snapshot.upload_delta);
                }
            }
        }

        rows.sort_by_key(|row| label_rank(row.label));
        Ok(rows)
    }

    fn monthly_attribution_rows(&self, month: &str) -> rusqlite::Result<Vec<AttributionReportRow>> {
        let mut statement = self.conn.prepare(
            "SELECT
                attribution_source,
                COUNT(DISTINCT endpoint_kind || ':' || endpoint),
                SUM(download_bytes),
                SUM(upload_bytes)
            FROM traffic_buckets
            WHERE endpoint_kind IN ('domain', 'ip')
              AND strftime('%Y-%m', bucket_start, 'unixepoch', 'localtime') = ?1
            GROUP BY attribution_source
            ORDER BY SUM(download_bytes + upload_bytes) DESC, attribution_source",
        )?;
        let rows = statement.query_map(params![month], |row| {
            Ok(AttributionReportRow {
                source: row.get(0)?,
                row_count: non_negative_bytes(row.get(1)?),
                download_bytes: non_negative_bytes(row.get(2)?),
                upload_bytes: non_negative_bytes(row.get(3)?),
            })
        })?;

        rows.collect()
    }

    fn monthly_rows(&self, month: &str, endpoint_kind: &str) -> rusqlite::Result<Vec<ReportRow>> {
        let mut statement = self.conn.prepare(
            "SELECT
                endpoint,
                SUM(download_bytes),
                SUM(upload_bytes),
                datetime(MAX(last_seen), 'unixepoch', 'localtime'),
                GROUP_CONCAT(DISTINCT attribution_source)
            FROM traffic_buckets
            WHERE endpoint_kind = ?1
              AND strftime('%Y-%m', bucket_start, 'unixepoch', 'localtime') = ?2
            GROUP BY endpoint
            ORDER BY SUM(download_bytes + upload_bytes) DESC, endpoint",
        )?;
        let rows = statement.query_map(params![endpoint_kind, month], |row| {
            Ok(ReportRow {
                endpoint: row.get(0)?,
                download_bytes: non_negative_bytes(row.get(1)?),
                upload_bytes: non_negative_bytes(row.get(2)?),
                last_seen: row.get(3)?,
                sources: row.get(4)?,
            })
        })?;

        rows.collect()
    }

    fn monthly_detail_rows(
        &self,
        month: &str,
        endpoint_kind: &str,
    ) -> rusqlite::Result<Vec<ReportRow>> {
        let mut statement = self.conn.prepare(
            "SELECT
                endpoint,
                SUM(download_bytes),
                SUM(upload_bytes),
                datetime(MAX(last_seen), 'unixepoch', 'localtime'),
                attribution_source
            FROM traffic_buckets
            WHERE endpoint_kind = ?1
              AND strftime('%Y-%m', bucket_start, 'unixepoch', 'localtime') = ?2
            GROUP BY endpoint, attribution_source
            ORDER BY SUM(download_bytes + upload_bytes) DESC, endpoint, attribution_source",
        )?;
        let rows = statement.query_map(params![endpoint_kind, month], |row| {
            Ok(ReportRow {
                endpoint: row.get(0)?,
                download_bytes: non_negative_bytes(row.get(1)?),
                upload_bytes: non_negative_bytes(row.get(2)?),
                last_seen: row.get(3)?,
                sources: row.get(4)?,
            })
        })?;

        rows.collect()
    }

    fn migrate(&self) -> rusqlite::Result<()> {
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS traffic_buckets (
                bucket_start INTEGER NOT NULL,
                endpoint_kind TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                attribution_source TEXT NOT NULL,
                protocol TEXT NOT NULL,
                download_bytes INTEGER NOT NULL,
                upload_bytes INTEGER NOT NULL,
                first_seen INTEGER NOT NULL,
                last_seen INTEGER NOT NULL,
                PRIMARY KEY (
                    bucket_start,
                    endpoint_kind,
                    endpoint,
                    attribution_source,
                    protocol
                )
            );
            CREATE TABLE IF NOT EXISTS watchlist_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_kind TEXT NOT NULL,
                target_value TEXT NOT NULL,
                label TEXT NOT NULL,
                protocol TEXT,
                direction TEXT,
                created_at INTEGER NOT NULL,
                UNIQUE(target_kind, target_value, protocol, direction)
            );
            CREATE TABLE IF NOT EXISTS anomaly_alerts (
                window_start INTEGER NOT NULL,
                endpoint_kind TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                attribution_source TEXT NOT NULL,
                protocol TEXT NOT NULL,
                direction TEXT NOT NULL,
                reason TEXT NOT NULL,
                severity TEXT NOT NULL,
                score INTEGER NOT NULL,
                current_bytes INTEGER NOT NULL,
                baseline_bytes INTEGER,
                baseline_samples INTEGER,
                ratio REAL,
                mad_score REAL,
                observed_at INTEGER NOT NULL,
                PRIMARY KEY (
                    window_start,
                    endpoint_kind,
                    endpoint,
                    attribution_source,
                    protocol,
                    direction,
                    reason
                )
            );
            CREATE INDEX IF NOT EXISTS idx_anomaly_alerts_observed_at
                ON anomaly_alerts(observed_at);",
        )?;
        self.migrate_watchlist_direction()
    }

    pub fn add_watchlist_rule(
        &self,
        target: &RuleTarget,
        label: Label,
        protocol: Option<IpProtocol>,
        direction: Option<RuleDirection>,
    ) -> rusqlite::Result<NonZeroU32> {
        let now = epoch_seconds(SystemTime::now());
        let protocol_value = protocol.map(protocol_storage_key);
        let direction_value = direction.map(RuleDirection::as_str);
        self.conn.execute(
            "INSERT INTO watchlist_rules (target_kind, target_value, label, protocol, direction, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                target.kind_str(),
                target.value_str(),
                label.as_str(),
                protocol_value,
                direction_value,
                now,
            ],
        )?;
        let id = self.conn.last_insert_rowid();
        u32::try_from(id)
            .ok()
            .and_then(NonZeroU32::new)
            .ok_or_else(|| rusqlite::Error::IntegralValueOutOfRange(0, id))
    }

    pub fn set_watchlist_rule(
        &self,
        target: &RuleTarget,
        label: Label,
        protocol: Option<IpProtocol>,
        direction: Option<RuleDirection>,
    ) -> rusqlite::Result<NonZeroU32> {
        let target_kind = target.kind_str();
        let target_value = target.value_str();
        let protocol_value = protocol.map(protocol_storage_key);
        let direction_value = direction.map(RuleDirection::as_str);
        let existing: Option<i64> = self
            .conn
            .query_row(
                "SELECT id
                 FROM watchlist_rules
                 WHERE target_kind = ?1
                   AND target_value = ?2
                   AND ((protocol IS NULL AND ?3 IS NULL) OR protocol = ?3)
                   AND ((direction IS NULL AND ?4 IS NULL) OR direction = ?4)",
                params![target_kind, target_value, protocol_value, direction_value],
                |row| row.get(0),
            )
            .optional()?;

        if let Some(id) = existing {
            self.conn.execute(
                "UPDATE watchlist_rules
                 SET label = ?1
                 WHERE id = ?2",
                params![label.as_str(), id],
            )?;
            return nonzero_id(id);
        }

        self.add_watchlist_rule(target, label, protocol, direction)
    }

    pub fn remove_watchlist_rule(&self, id: NonZeroU32) -> rusqlite::Result<bool> {
        let affected = self.conn.execute(
            "DELETE FROM watchlist_rules WHERE id = ?1",
            params![id.get()],
        )?;
        Ok(affected > 0)
    }

    pub fn list_watchlist_rules(&self) -> rusqlite::Result<Vec<Rule>> {
        let mut statement = self.conn.prepare(
            "SELECT id, target_kind, target_value, label, protocol, direction, created_at
             FROM watchlist_rules
             ORDER BY id",
        )?;
        let rows = statement.query_map([], |row| {
            let id: i64 = row.get(0)?;
            let target_kind: String = row.get(1)?;
            let target_value: String = row.get(2)?;
            let label_str: String = row.get(3)?;
            let protocol_value: Option<String> = row.get(4)?;
            let direction_value: Option<String> = row.get(5)?;
            let created_at: i64 = row.get(6)?;

            let id = u32::try_from(id)
                .ok()
                .and_then(NonZeroU32::new)
                .ok_or_else(|| rusqlite::Error::IntegralValueOutOfRange(0, id))?;
            let target = RuleTarget::from_storage(&target_kind, &target_value).map_err(|err| {
                rusqlite::Error::FromSqlConversionFailure(
                    1,
                    rusqlite::types::Type::Text,
                    err.into(),
                )
            })?;
            let label = Label::parse(&label_str).ok_or_else(|| {
                rusqlite::Error::FromSqlConversionFailure(
                    3,
                    rusqlite::types::Type::Text,
                    format!("unknown label '{label_str}'").into(),
                )
            })?;
            let protocol = match protocol_value {
                None => None,
                Some(value) => Some(parse_protocol_storage(&value).map_err(|err| {
                    rusqlite::Error::FromSqlConversionFailure(
                        4,
                        rusqlite::types::Type::Text,
                        err.into(),
                    )
                })?),
            };
            let direction = match direction_value {
                None => None,
                Some(value) => Some(RuleDirection::parse(&value).ok_or_else(|| {
                    rusqlite::Error::FromSqlConversionFailure(
                        5,
                        rusqlite::types::Type::Text,
                        format!("unknown direction '{value}'").into(),
                    )
                })?),
            };
            let created_at = UNIX_EPOCH
                .checked_add(Duration::from_secs(created_at.max(0) as u64))
                .unwrap_or(UNIX_EPOCH);

            Ok(Rule {
                id,
                target,
                label,
                protocol,
                direction,
                created_at,
            })
        })?;
        rows.collect()
    }

    pub fn insert_anomaly_alerts(&mut self, alerts: &[AnomalyAlert]) -> rusqlite::Result<()> {
        if alerts.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        for alert in alerts {
            tx.execute(
                "INSERT INTO anomaly_alerts (
                    window_start, endpoint_kind, endpoint, attribution_source, protocol,
                    direction, reason, severity, score, current_bytes,
                    baseline_bytes, baseline_samples, ratio, mad_score, observed_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
                ON CONFLICT(window_start, endpoint_kind, endpoint, attribution_source, protocol, direction, reason)
                DO UPDATE SET
                    severity = excluded.severity,
                    score = excluded.score,
                    baseline_bytes = excluded.baseline_bytes,
                    baseline_samples = excluded.baseline_samples,
                    ratio = excluded.ratio,
                    mad_score = excluded.mad_score,
                    current_bytes = MAX(current_bytes, excluded.current_bytes),
                    observed_at = MAX(observed_at, excluded.observed_at)",
                params![
                    alert.window_start,
                    endpoint_kind(alert.key.endpoint.kind),
                    alert.key.endpoint.name,
                    attribution_source(alert.key.endpoint.source),
                    protocol(alert.key.endpoint.protocol),
                    direction_storage_key(alert.key.direction),
                    alert.reason.storage_key(),
                    alert.severity.storage_key(),
                    alert.score as i64,
                    alert.current_bytes as i64,
                    alert.baseline_bytes.map(|b| b as i64),
                    alert.baseline_samples.map(|s| s as i64),
                    alert.ratio,
                    alert.mad_score,
                    alert.observed_at,
                ],
            )?;
        }
        tx.commit()
    }

    pub fn endpoint_has_history_before(
        &self,
        key: &AnomalyKey,
        window_start: i64,
    ) -> rusqlite::Result<bool> {
        let endpoint = &key.endpoint;
        self.conn.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM traffic_buckets
                WHERE endpoint_kind = ?1
                  AND endpoint = ?2
                  AND attribution_source = ?3
                  AND protocol = ?4
                  AND bucket_start < ?5
            )",
            params![
                endpoint_kind(endpoint.kind),
                endpoint.name,
                attribution_source(endpoint.source),
                protocol(endpoint.protocol),
                window_start,
            ],
            |row| row.get::<_, i64>(0).map(|v| v != 0),
        )
    }

    pub fn baseline_samples(
        &self,
        key: &AnomalyKey,
        window_start: i64,
        limit: usize,
    ) -> rusqlite::Result<Vec<u64>> {
        let endpoint = &key.endpoint;
        let bytes_column = match key.direction {
            TrafficDirection::Download => "download_bytes",
            TrafficDirection::Upload => "upload_bytes",
        };
        let sql = format!(
            "SELECT SUM({bytes_column}) AS window_bytes
             FROM traffic_buckets
             WHERE endpoint_kind = ?1
               AND endpoint = ?2
               AND attribution_source = ?3
               AND protocol = ?4
               AND bucket_start < ?5
             GROUP BY bucket_start / {ANALYSIS_WINDOW_SECONDS}
             HAVING window_bytes > 0
             ORDER BY bucket_start / {ANALYSIS_WINDOW_SECONDS} DESC
             LIMIT ?6"
        );
        let limit = limit.min(MAX_BASELINE_WINDOWS) as i64;
        let mut statement = self.conn.prepare(&sql)?;
        let rows = statement.query_map(
            params![
                endpoint_kind(endpoint.kind),
                endpoint.name,
                attribution_source(endpoint.source),
                protocol(endpoint.protocol),
                window_start,
                limit,
            ],
            |row| row.get::<_, i64>(0).map(non_negative_bytes),
        )?;
        rows.collect()
    }

    pub fn load_recent_alerts(&self, since: SystemTime) -> rusqlite::Result<Vec<AnomalyAlert>> {
        let mut statement = self.conn.prepare(
            "SELECT
                window_start, endpoint_kind, endpoint, attribution_source, protocol,
                direction, reason, severity, score, current_bytes,
                baseline_bytes, baseline_samples, ratio, mad_score, observed_at
             FROM anomaly_alerts
             WHERE observed_at >= ?1
             ORDER BY observed_at DESC",
        )?;
        let rows = statement.query_map(params![epoch_seconds(since)], map_anomaly_alert)?;
        rows.collect()
    }

    pub fn load_current_month_alerts(&self) -> rusqlite::Result<Vec<AnomalyAlert>> {
        let mut statement = self.conn.prepare(
            "SELECT
                window_start, endpoint_kind, endpoint, attribution_source, protocol,
                direction, reason, severity, score, current_bytes,
                baseline_bytes, baseline_samples, ratio, mad_score, observed_at
             FROM anomaly_alerts
             WHERE strftime('%Y-%m', observed_at, 'unixepoch', 'localtime')
                 = strftime('%Y-%m', 'now', 'localtime')
             ORDER BY observed_at DESC",
        )?;
        let rows = statement.query_map([], map_anomaly_alert)?;
        rows.collect()
    }

    fn monthly_alerts(&self, month: &str) -> rusqlite::Result<Vec<AnomalyAlert>> {
        let mut statement = self.conn.prepare(
            "SELECT
                window_start, endpoint_kind, endpoint, attribution_source, protocol,
                direction, reason, severity, score, current_bytes,
                baseline_bytes, baseline_samples, ratio, mad_score, observed_at
             FROM anomaly_alerts
             WHERE strftime('%Y-%m', observed_at, 'unixepoch', 'localtime') = ?1
             ORDER BY observed_at DESC",
        )?;
        let rows = statement.query_map(params![month], map_anomaly_alert)?;
        rows.collect()
    }

    pub fn observations_for_window(
        &self,
        window_start: i64,
    ) -> rusqlite::Result<Vec<AnomalyObservation>> {
        let window_end = window_start + ANALYSIS_WINDOW_SECONDS;
        let mut statement = self.conn.prepare(
            "SELECT endpoint_kind, endpoint, attribution_source, protocol,
                    SUM(download_bytes), SUM(upload_bytes)
             FROM traffic_buckets
             WHERE bucket_start >= ?1 AND bucket_start < ?2
             GROUP BY endpoint_kind, endpoint, attribution_source, protocol",
        )?;
        let rows = statement.query_map(params![window_start, window_end], |row| {
            let endpoint = Endpoint {
                kind: parse_endpoint_kind(row.get::<_, String>(0)?.as_str()),
                name: row.get(1)?,
                source: parse_attribution_source(row.get::<_, String>(2)?.as_str()),
                protocol: parse_protocol(row.get::<_, String>(3)?.as_str()),
            };
            let download = non_negative_bytes(row.get(4)?);
            let upload = non_negative_bytes(row.get(5)?);
            Ok((endpoint, download, upload))
        })?;

        let mut observations = Vec::new();
        for row in rows {
            let (endpoint, download, upload) = row?;
            if download > 0 {
                observations.push(AnomalyObservation {
                    key: AnomalyKey::new(endpoint.clone(), TrafficDirection::Download),
                    window_start,
                    bytes: download,
                });
            }
            if upload > 0 {
                observations.push(AnomalyObservation {
                    key: AnomalyKey::new(endpoint, TrafficDirection::Upload),
                    window_start,
                    bytes: upload,
                });
            }
        }
        Ok(observations)
    }

    pub fn collect_anomaly_history(
        &self,
        observations: &[AnomalyObservation],
        limit: usize,
    ) -> rusqlite::Result<InMemoryHistory> {
        let mut history = InMemoryHistory::new();
        let mut seen = std::collections::HashSet::<AnomalyKey>::new();
        for obs in observations {
            if !seen.insert(obs.key.clone()) {
                continue;
            }
            if !self.endpoint_has_history_before(&obs.key, obs.window_start)? {
                history.mark_first_seen(obs.key.clone());
            }
            let samples = self.baseline_samples(&obs.key, obs.window_start, limit)?;
            if !samples.is_empty() {
                history.set_samples(obs.key.clone(), samples);
            }
        }
        Ok(history)
    }

    fn migrate_watchlist_direction(&self) -> rusqlite::Result<()> {
        if table_has_column(&self.conn, "watchlist_rules", "direction")? {
            return Ok(());
        }

        self.conn.execute_batch(
            "BEGIN;
             ALTER TABLE watchlist_rules RENAME TO watchlist_rules_old;
             CREATE TABLE watchlist_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_kind TEXT NOT NULL,
                target_value TEXT NOT NULL,
                label TEXT NOT NULL,
                protocol TEXT,
                direction TEXT,
                created_at INTEGER NOT NULL,
                UNIQUE(target_kind, target_value, protocol, direction)
             );
             INSERT INTO watchlist_rules (
                id, target_kind, target_value, label, protocol, direction, created_at
             )
             SELECT id, target_kind, target_value, label, protocol, NULL, created_at
             FROM watchlist_rules_old;
             DROP TABLE watchlist_rules_old;
             COMMIT;",
        )
    }
}

struct ReportRow {
    endpoint: String,
    download_bytes: u64,
    upload_bytes: u64,
    last_seen: String,
    sources: String,
}

struct AttributionReportRow {
    source: String,
    row_count: u64,
    download_bytes: u64,
    upload_bytes: u64,
}

struct WatchlistReportRow {
    label: Label,
    row_count: u64,
    download_bytes: u64,
    upload_bytes: u64,
}

struct ReportSummary {
    period: String,
    attributed_download: u64,
    attributed_upload: u64,
    total_download: u64,
    total_upload: u64,
    average_daily_download: u64,
    average_daily_upload: u64,
    domain_rows: usize,
    ip_rows: usize,
    last_seen: String,
}

impl ReportSummary {
    fn from_rows(month: &str, domains: &[ReportRow], ips: &[ReportRow]) -> rusqlite::Result<Self> {
        let attributed_download = sum_download(domains);
        let attributed_upload = sum_upload(domains);
        let total_download = attributed_download + sum_download(ips);
        let total_upload = attributed_upload + sum_upload(ips);
        let days = days_in_month(month)?;

        Ok(Self {
            period: report_period(month, days),
            attributed_download,
            attributed_upload,
            total_download,
            total_upload,
            average_daily_download: total_download / u64::from(days),
            average_daily_upload: total_upload / u64::from(days),
            domain_rows: grouped_report_rows(domains, "domain").len(),
            ip_rows: ips.len(),
            last_seen: latest_seen(domains, ips).unwrap_or_else(|| "-".to_string()),
        })
    }

    fn total(&self) -> u64 {
        self.total_download + self.total_upload
    }

    fn average_daily_total(&self) -> u64 {
        self.average_daily_download + self.average_daily_upload
    }
}

fn push_summary_table(markdown: &mut String, summary: &ReportSummary) {
    markdown.push_str("## Monthly Summary\n\n");
    markdown.push_str("| Metric | Value |\n");
    markdown.push_str("| --- | ---: |\n");
    markdown.push_str(&format!(
        "| Report Period | {} |\n",
        escape_markdown_table_cell(&summary.period)
    ));
    if summary.total_download > summary.attributed_download {
        markdown.push_str(&format!(
            "| Total Downloaded (Attributed) | {} |\n",
            format_bytes(summary.attributed_download)
        ));
        markdown.push_str(&format!(
            "| Total Downloaded (incl. IP Fallback) | {} |\n",
            format_bytes(summary.total_download)
        ));
    } else {
        markdown.push_str(&format!(
            "| Total Downloaded | {} |\n",
            format_bytes(summary.total_download)
        ));
    }
    if summary.total_upload > summary.attributed_upload {
        markdown.push_str(&format!(
            "| Total Uploaded (Attributed) | {} |\n",
            format_bytes(summary.attributed_upload)
        ));
        markdown.push_str(&format!(
            "| Total Uploaded (incl. IP Fallback) | {} |\n",
            format_bytes(summary.total_upload)
        ));
    } else {
        markdown.push_str(&format!(
            "| Total Uploaded | {} |\n",
            format_bytes(summary.total_upload)
        ));
    }
    markdown.push_str(&format!(
        "| Total Traffic | {} |\n",
        format_bytes(summary.total())
    ));
    markdown.push_str(&format!(
        "| Average Daily Download | {} |\n",
        format_bytes(summary.average_daily_download)
    ));
    markdown.push_str(&format!(
        "| Average Daily Upload | {} |\n",
        format_bytes(summary.average_daily_upload)
    ));
    markdown.push_str(&format!(
        "| Average Daily Traffic | {} |\n",
        format_bytes(summary.average_daily_total())
    ));
    markdown.push_str(&format!(
        "| Active Domain Groups | {} |\n",
        summary.domain_rows
    ));
    markdown.push_str(&format!(
        "| Hidden IP Fallback Rows | {} |\n",
        summary.ip_rows
    ));
    markdown.push_str(&format!(
        "| Last Observed Traffic | {} |\n",
        escape_markdown_table_cell(&summary.last_seen)
    ));
}

fn push_report_table(markdown: &mut String, rows: &[ReportRow]) {
    if rows.is_empty() {
        markdown.push_str("_No data._\n");
        return;
    }

    markdown.push_str("| Endpoint | Downloaded | Uploaded | Total | Last Seen | Sources |\n");
    markdown.push_str("| --- | ---: | ---: | ---: | --- | --- |\n");
    for row in rows {
        let total = row.download_bytes + row.upload_bytes;
        markdown.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            escape_markdown_table_cell(&row.endpoint),
            format_bytes(row.download_bytes),
            format_bytes(row.upload_bytes),
            format_bytes(total),
            escape_markdown_table_cell(&row.last_seen),
            escape_markdown_table_cell(&row.sources),
        ));
    }
}

fn push_ranked_table(markdown: &mut String, rows: &[&ReportRow], total: u64) {
    push_ranked_table_by(markdown, rows, "Downloaded", total, |row| {
        row.download_bytes
    });
}

fn push_ranked_upload_table(markdown: &mut String, rows: &[&ReportRow], total: u64) {
    push_ranked_table_by(markdown, rows, "Uploaded", total, |row| row.upload_bytes);
}

fn push_ranked_table_by(
    markdown: &mut String,
    rows: &[&ReportRow],
    value_label: &str,
    total: u64,
    value: fn(&ReportRow) -> u64,
) {
    if rows.is_empty() {
        markdown.push_str("_No data._\n");
        return;
    }

    markdown.push_str(&format!(
        "| Rank | Endpoint | {value_label} | Share | Sources |\n"
    ));
    markdown.push_str("| ---: | --- | ---: | ---: | --- |\n");
    for (index, row) in rows.iter().enumerate() {
        markdown.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            index + 1,
            escape_markdown_table_cell(&row.endpoint),
            format_bytes(value(row)),
            format_share(value(row), total),
            escape_markdown_table_cell(&row.sources),
        ));
    }
}

fn push_grouped_detail(markdown: &mut String, rows: &[ReportRow], kind: &str) {
    let groups = grouped_report_rows(rows, kind);
    for group in groups.iter().take(20) {
        markdown.push_str(&format!(
            "### {}\n\n",
            escape_markdown_table_cell(&group.name)
        ));
        markdown.push_str("| Row | Sources | Downloaded | Uploaded | Total | Last Seen |\n");
        markdown.push_str("| --- | --- | ---: | ---: | ---: | --- |\n");
        markdown.push_str(&format!(
            "| Group: {} | Group | {} | {} | {} | {} |\n",
            escape_markdown_table_cell(&group.name),
            format_bytes(group.download_bytes),
            format_bytes(group.upload_bytes),
            format_bytes(group.total_bytes()),
            escape_markdown_table_cell(&group.last_seen),
        ));

        for (index, row) in group.rows.iter().enumerate() {
            let branch = if index + 1 == group.rows.len() {
                "└─"
            } else {
                "├─"
            };
            markdown.push_str(&format!(
                "| {} {} | {} | {} | {} | {} | {} |\n",
                branch,
                escape_markdown_table_cell(&group_child_name(row, kind)),
                escape_markdown_table_cell(&row.sources),
                format_bytes(row.download_bytes),
                format_bytes(row.upload_bytes),
                format_bytes(row.download_bytes + row.upload_bytes),
                escape_markdown_table_cell(&row.last_seen),
            ));
        }
        markdown.push('\n');
    }
}

fn grouped_report_rows<'a>(rows: &'a [ReportRow], kind: &str) -> Vec<GroupedReportRows<'a>> {
    let mut groups = Vec::<GroupedReportRows<'a>>::new();
    for row in rows {
        let name = group_name(row, kind);
        match groups.iter_mut().find(|group| group.name == name) {
            Some(group) => group.push(row),
            None => {
                let mut group = GroupedReportRows::new(name);
                group.push(row);
                groups.push(group);
            }
        }
    }

    for group in &mut groups {
        group.rows.sort_by(|left, right| {
            (right.download_bytes + right.upload_bytes)
                .cmp(&(left.download_bytes + left.upload_bytes))
                .then_with(|| left.endpoint.cmp(&right.endpoint))
        });
    }

    groups.sort_by(|left, right| {
        right
            .total_bytes()
            .cmp(&left.total_bytes())
            .then_with(|| left.name.cmp(&right.name))
    });
    groups
}

struct GroupedReportRows<'a> {
    name: String,
    rows: Vec<&'a ReportRow>,
    download_bytes: u64,
    upload_bytes: u64,
    last_seen: String,
}

impl<'a> GroupedReportRows<'a> {
    fn new(name: String) -> Self {
        Self {
            name,
            rows: Vec::new(),
            download_bytes: 0,
            upload_bytes: 0,
            last_seen: "-".to_string(),
        }
    }

    fn push(&mut self, row: &'a ReportRow) {
        self.download_bytes += row.download_bytes;
        self.upload_bytes += row.upload_bytes;
        if row.last_seen > self.last_seen {
            self.last_seen = row.last_seen.clone();
        }
        self.rows.push(row);
    }

    fn total_bytes(&self) -> u64 {
        self.download_bytes + self.upload_bytes
    }
}

fn group_name(row: &ReportRow, kind: &str) -> String {
    match kind {
        "domain" => canonical_domain_group(&row.endpoint),
        "ip" => ip_group_name(&row.endpoint),
        _ => row.endpoint.clone(),
    }
}

fn group_child_name(row: &ReportRow, kind: &str) -> String {
    match kind {
        "ip" => ip_child_name(&row.endpoint),
        _ => row.endpoint.clone(),
    }
}

fn push_attribution_table(markdown: &mut String, rows: &[AttributionReportRow]) {
    if rows.is_empty() {
        markdown.push_str("_No data._\n");
        return;
    }

    markdown.push_str("| Source | Rows | Downloaded | Uploaded | Notes |\n");
    markdown.push_str("| --- | ---: | ---: | ---: | --- |\n");
    for row in rows {
        markdown.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            escape_markdown_table_cell(&row.source),
            row.row_count,
            format_bytes(row.download_bytes),
            format_bytes(row.upload_bytes),
            attribution_note(&row.source),
        ));
    }
}

fn push_watchlist_table(markdown: &mut String, rows: &[WatchlistReportRow]) {
    if rows.is_empty() {
        markdown.push_str("_No watchlist matches._\n");
        return;
    }

    markdown.push_str("| Label | Rows | Downloaded | Uploaded | Total |\n");
    markdown.push_str("| --- | ---: | ---: | ---: | ---: |\n");
    for row in rows {
        markdown.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            row.label.as_str(),
            row.row_count,
            format_bytes(row.download_bytes),
            format_bytes(row.upload_bytes),
            format_bytes(row.download_bytes + row.upload_bytes),
        ));
    }
}

fn add_watchlist_report_row(
    rows: &mut Vec<WatchlistReportRow>,
    label: Label,
    download_bytes: u64,
    upload_bytes: u64,
) {
    let Some(existing) = rows.iter_mut().find(|row| row.label == label) else {
        rows.push(WatchlistReportRow {
            label,
            row_count: 1,
            download_bytes,
            upload_bytes,
        });
        return;
    };
    existing.row_count += 1;
    existing.download_bytes += download_bytes;
    existing.upload_bytes += upload_bytes;
}

fn label_rank(label: Label) -> u8 {
    match label {
        Label::Watched => 0,
        Label::Trusted => 1,
        Label::Ignored => 2,
    }
}

const ANOMALY_REPORT_TOP_LIMIT: usize = 10;

struct AnomalyEndpointRow {
    endpoint_kind: EndpointKind,
    endpoint: String,
    alert_count: u32,
    first_seen_count: u32,
    spike_count: u32,
    max_severity: AnomalySeverity,
    latest_observed_at: i64,
}

struct AnomalyReportSummary {
    total_alerts: u32,
    high_count: u32,
    warning_count: u32,
    info_count: u32,
    first_seen_count: u32,
    spike_count: u32,
    top_endpoints: Vec<AnomalyEndpointRow>,
}

impl AnomalyReportSummary {
    fn from_alerts(alerts: &[AnomalyAlert]) -> Self {
        let mut summary = Self {
            total_alerts: 0,
            high_count: 0,
            warning_count: 0,
            info_count: 0,
            first_seen_count: 0,
            spike_count: 0,
            top_endpoints: Vec::new(),
        };

        for alert in alerts {
            summary.total_alerts = summary.total_alerts.saturating_add(1);
            match alert.severity {
                AnomalySeverity::High => summary.high_count = summary.high_count.saturating_add(1),
                AnomalySeverity::Warning => {
                    summary.warning_count = summary.warning_count.saturating_add(1)
                }
                AnomalySeverity::Info => summary.info_count = summary.info_count.saturating_add(1),
            }
            match alert.reason {
                AnomalyReason::FirstSeen => {
                    summary.first_seen_count = summary.first_seen_count.saturating_add(1)
                }
                AnomalyReason::VolumeSpike => {
                    summary.spike_count = summary.spike_count.saturating_add(1)
                }
            }

            let endpoint_kind = alert.key.endpoint.kind;
            let endpoint_name = alert.key.endpoint.name.clone();
            let existing = summary
                .top_endpoints
                .iter_mut()
                .find(|row| row.endpoint_kind == endpoint_kind && row.endpoint == endpoint_name);
            if let Some(row) = existing {
                row.alert_count = row.alert_count.saturating_add(1);
                row.max_severity = row.max_severity.max(alert.severity);
                row.latest_observed_at = row.latest_observed_at.max(alert.observed_at);
                match alert.reason {
                    AnomalyReason::FirstSeen => {
                        row.first_seen_count = row.first_seen_count.saturating_add(1)
                    }
                    AnomalyReason::VolumeSpike => {
                        row.spike_count = row.spike_count.saturating_add(1)
                    }
                }
            } else {
                let (first_seen_count, spike_count) = match alert.reason {
                    AnomalyReason::FirstSeen => (1, 0),
                    AnomalyReason::VolumeSpike => (0, 1),
                };
                summary.top_endpoints.push(AnomalyEndpointRow {
                    endpoint_kind,
                    endpoint: endpoint_name,
                    alert_count: 1,
                    first_seen_count,
                    spike_count,
                    max_severity: alert.severity,
                    latest_observed_at: alert.observed_at,
                });
            }
        }

        summary.top_endpoints.sort_by(|a, b| {
            severity_rank(b.max_severity)
                .cmp(&severity_rank(a.max_severity))
                .then(b.alert_count.cmp(&a.alert_count))
                .then(b.latest_observed_at.cmp(&a.latest_observed_at))
                .then(a.endpoint.cmp(&b.endpoint))
        });
        summary.top_endpoints.truncate(ANOMALY_REPORT_TOP_LIMIT);
        summary
    }

    fn is_empty(&self) -> bool {
        self.total_alerts == 0
    }
}

fn severity_rank(severity: AnomalySeverity) -> u8 {
    match severity {
        AnomalySeverity::High => 2,
        AnomalySeverity::Warning => 1,
        AnomalySeverity::Info => 0,
    }
}

fn severity_label(severity: AnomalySeverity) -> &'static str {
    match severity {
        AnomalySeverity::High => "high",
        AnomalySeverity::Warning => "warning",
        AnomalySeverity::Info => "info",
    }
}

fn endpoint_kind_label(kind: EndpointKind) -> &'static str {
    match kind {
        EndpointKind::Domain => "domain",
        EndpointKind::Ip => "ip",
        EndpointKind::Dns => "dns",
    }
}

fn push_anomaly_summary(markdown: &mut String, summary: &AnomalyReportSummary) {
    markdown.push_str("| Metric | Value |\n");
    markdown.push_str("| --- | ---: |\n");
    markdown.push_str(&format!("| Total Alerts | {} |\n", summary.total_alerts));
    markdown.push_str(&format!("| High Severity | {} |\n", summary.high_count));
    markdown.push_str(&format!(
        "| Warning Severity | {} |\n",
        summary.warning_count
    ));
    markdown.push_str(&format!("| Info Severity | {} |\n", summary.info_count));
    markdown.push_str(&format!(
        "| First-Seen Alerts | {} |\n",
        summary.first_seen_count
    ));
    markdown.push_str(&format!(
        "| Volume Spike Alerts | {} |\n",
        summary.spike_count
    ));

    markdown.push_str("\n### Top Anomaly Endpoints\n\n");
    if summary.top_endpoints.is_empty() {
        markdown.push_str("_No data._\n");
        return;
    }
    markdown.push_str(
        "| Rank | Endpoint | Kind | Alerts | First-Seen | Spike | Max Severity | Last Observed |\n",
    );
    markdown.push_str("| ---: | --- | --- | ---: | ---: | ---: | --- | --- |\n");
    for (index, row) in summary.top_endpoints.iter().enumerate() {
        markdown.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} |\n",
            index + 1,
            escape_markdown_table_cell(&row.endpoint),
            endpoint_kind_label(row.endpoint_kind),
            row.alert_count,
            row.first_seen_count,
            row.spike_count,
            severity_label(row.max_severity),
            format_observed_at(row.latest_observed_at),
        ));
    }
}

fn format_observed_at(observed_at: i64) -> String {
    if observed_at <= 0 {
        return "-".to_string();
    }
    let seconds = observed_at;
    let days = seconds.div_euclid(86_400);
    let secs_of_day = seconds.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }

    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        year, month, day, hour, minute, second
    )
}

fn push_usage_notes(markdown: &mut String, domains: &[ReportRow], ips: &[ReportRow]) {
    let domain_groups = grouped_report_rows(domains, "domain");
    if let Some(top_domain) = domain_groups.first() {
        markdown.push_str(&format!(
            "- `{}` is the largest domain group with {} total traffic.\n",
            escape_markdown_table_cell(&top_domain.name),
            format_bytes(top_domain.total_bytes()),
        ));
    } else {
        markdown.push_str("- No domain traffic was recorded for this month.\n");
    }

    let all_rows = all_report_rows(domains, ips);
    if let Some(top_upload) = top_by_upload(&all_rows).first() {
        markdown.push_str(&format!(
            "- `{}` is the largest upload contributor with {} uploaded.\n",
            escape_markdown_table_cell(&top_upload.endpoint),
            format_bytes(top_upload.upload_bytes),
        ));
    }

    markdown.push_str(
        "- `Top Download` and `Top Upload` highlight dominant endpoints without opening the grouped detail.\n",
    );
    markdown.push_str(
        "- DNS-derived attribution is observability metadata, not cryptographic proof of origin.\n\n",
    );
}

fn top_by_download<'a>(rows: &[&'a ReportRow]) -> Vec<&'a ReportRow> {
    let mut rows = rows.to_vec();
    rows.sort_by(|left, right| {
        right
            .download_bytes
            .cmp(&left.download_bytes)
            .then_with(|| left.endpoint.cmp(&right.endpoint))
    });
    rows.truncate(5);
    rows
}

fn top_by_upload<'a>(rows: &[&'a ReportRow]) -> Vec<&'a ReportRow> {
    let mut rows = rows.to_vec();
    rows.sort_by(|left, right| {
        right
            .upload_bytes
            .cmp(&left.upload_bytes)
            .then_with(|| left.endpoint.cmp(&right.endpoint))
    });
    rows.truncate(5);
    rows
}

fn all_report_rows<'a>(domains: &'a [ReportRow], ips: &'a [ReportRow]) -> Vec<&'a ReportRow> {
    domains.iter().chain(ips).collect()
}

fn sum_download(rows: &[ReportRow]) -> u64 {
    rows.iter().map(|row| row.download_bytes).sum()
}

fn sum_upload(rows: &[ReportRow]) -> u64 {
    rows.iter().map(|row| row.upload_bytes).sum()
}

fn sum_download_refs(rows: &[&ReportRow]) -> u64 {
    rows.iter().map(|row| row.download_bytes).sum()
}

fn sum_upload_refs(rows: &[&ReportRow]) -> u64 {
    rows.iter().map(|row| row.upload_bytes).sum()
}

fn latest_seen(domains: &[ReportRow], ips: &[ReportRow]) -> Option<String> {
    domains
        .iter()
        .chain(ips)
        .map(|row| row.last_seen.as_str())
        .max()
        .map(str::to_string)
}

fn format_share(value: u64, total: u64) -> String {
    if total == 0 {
        return "0.0%".to_string();
    }

    format!("{:.1}%", value as f64 * 100.0 / total as f64)
}

fn attribution_note(source: &str) -> &'static str {
    match source {
        "tls_sni" => "Primary attribution for HTTPS traffic.",
        "dns_cache" => "Best-effort enrichment from observed DNS responses.",
        "http_host" => "Clear HTTP host header observed.",
        "dns_traffic" => "Direct DNS request or response traffic.",
        "raw_ip" => "Fallback rows without domain attribution.",
        _ => "Additional attribution source.",
    }
}

fn days_in_month(month: &str) -> rusqlite::Result<u32> {
    let Some((year, month_part)) = month.split_once('-') else {
        return Err(invalid_month(month));
    };
    let year = year.parse::<i32>().map_err(|_| invalid_month(month))?;
    let month_number = month_part
        .parse::<u32>()
        .map_err(|_| invalid_month(month))?;
    if !(1..=12).contains(&month_number) {
        return Err(invalid_month(month));
    }

    Ok(match month_number {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => unreachable!("month range is validated"),
    })
}

fn report_period(month: &str, days: u32) -> String {
    format!("{month}-01 to {month}-{days:02}")
}

fn is_leap_year(year: i32) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn invalid_month(month: &str) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid report month: {month}"),
        )
        .into(),
    )
}

fn escape_markdown_table_cell(value: &str) -> String {
    value
        .chars()
        .filter_map(|ch| match ch {
            '\n' | '\r' | '\t' => Some(' '),
            '\\' => Some('/'),
            '|' | '`' | '[' | ']' | '<' | '>' => None,
            ch if ch.is_control() => None,
            ch => Some(ch),
        })
        .take(253)
        .collect()
}

fn map_traffic_snapshot(row: &Row<'_>) -> rusqlite::Result<TrafficSnapshot> {
    let download_delta = non_negative_bytes(row.get(4)?);
    let upload_delta = non_negative_bytes(row.get(5)?);
    let endpoint = crate::attribution::Endpoint {
        kind: parse_endpoint_kind(row.get::<_, String>(0)?.as_str()),
        name: row.get(1)?,
        source: parse_attribution_source(row.get::<_, String>(2)?.as_str()),
        protocol: parse_protocol(row.get::<_, String>(3)?.as_str()),
    };
    let first_seen: i64 = row.get(6)?;
    let last_seen: i64 = row.get(7)?;

    Ok(TrafficSnapshot {
        endpoint,
        download_delta,
        upload_delta,
        first_seen: UNIX_EPOCH + Duration::from_secs(first_seen.max(0) as u64),
        last_seen: UNIX_EPOCH + Duration::from_secs(last_seen.max(0) as u64),
    })
}

fn non_negative_bytes(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

pub fn default_db_path() -> rusqlite::Result<PathBuf> {
    if let Some(data_home) = std::env::var_os("XDG_DATA_HOME") {
        return Ok(PathBuf::from(data_home)
            .join("magnetar")
            .join("magnetar.db"));
    }

    let Some(home) = std::env::var_os("HOME") else {
        return Err(rusqlite::Error::ToSqlConversionFailure(
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "no HOME or XDG_DATA_HOME set for default Magnetar database path",
            )
            .into(),
        ));
    };

    Ok(PathBuf::from(home)
        .join(".local")
        .join("share")
        .join("magnetar")
        .join("magnetar.db"))
}

fn bucket_start(time: SystemTime) -> i64 {
    let seconds = epoch_seconds(time);
    seconds - seconds.rem_euclid(BUCKET_SECONDS)
}

fn epoch_seconds(time: SystemTime) -> i64 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn endpoint_kind(kind: EndpointKind) -> &'static str {
    match kind {
        EndpointKind::Domain => "domain",
        EndpointKind::Ip => "ip",
        EndpointKind::Dns => "dns",
    }
}

fn attribution_source(source: AttributionSource) -> &'static str {
    source.storage_key()
}

fn protocol(protocol: IpProtocol) -> String {
    match protocol {
        IpProtocol::Tcp => "tcp".to_string(),
        IpProtocol::Udp => "udp".to_string(),
        IpProtocol::Other(value) => format!("ip-{value}"),
    }
}

fn parse_endpoint_kind(value: &str) -> EndpointKind {
    match value {
        "domain" => EndpointKind::Domain,
        "dns" => EndpointKind::Dns,
        _ => EndpointKind::Ip,
    }
}

fn parse_attribution_source(value: &str) -> AttributionSource {
    AttributionSource::from_storage_key(value)
}

fn direction_storage_key(direction: TrafficDirection) -> &'static str {
    match direction {
        TrafficDirection::Download => "in",
        TrafficDirection::Upload => "out",
    }
}

fn parse_direction(value: &str) -> TrafficDirection {
    match value {
        "out" => TrafficDirection::Upload,
        _ => TrafficDirection::Download,
    }
}

fn map_anomaly_alert(row: &Row<'_>) -> rusqlite::Result<AnomalyAlert> {
    let window_start: i64 = row.get(0)?;
    let endpoint = Endpoint {
        kind: parse_endpoint_kind(row.get::<_, String>(1)?.as_str()),
        name: row.get(2)?,
        source: parse_attribution_source(row.get::<_, String>(3)?.as_str()),
        protocol: parse_protocol(row.get::<_, String>(4)?.as_str()),
    };
    let direction = parse_direction(row.get::<_, String>(5)?.as_str());
    let reason = AnomalyReason::from_storage_key(row.get::<_, String>(6)?.as_str())
        .unwrap_or(AnomalyReason::FirstSeen);
    let severity = AnomalySeverity::from_storage_key(row.get::<_, String>(7)?.as_str())
        .unwrap_or(AnomalySeverity::Info);
    let score: i64 = row.get(8)?;
    let current_bytes: i64 = row.get(9)?;
    let baseline_bytes: Option<i64> = row.get(10)?;
    let baseline_samples: Option<i64> = row.get(11)?;
    let ratio: Option<f64> = row.get(12)?;
    let mad_score: Option<f64> = row.get(13)?;
    let observed_at: i64 = row.get(14)?;
    Ok(AnomalyAlert {
        key: AnomalyKey {
            endpoint,
            direction,
        },
        window_start,
        reason,
        severity,
        score: score.max(0) as u32,
        current_bytes: non_negative_bytes(current_bytes),
        baseline_bytes: baseline_bytes.map(non_negative_bytes),
        baseline_samples: baseline_samples.map(|s| s.max(0) as u32),
        ratio,
        mad_score,
        observed_at,
    })
}

fn parse_protocol(value: &str) -> IpProtocol {
    match value {
        "tcp" => IpProtocol::Tcp,
        "udp" => IpProtocol::Udp,
        other => other
            .strip_prefix("ip-")
            .and_then(|raw| raw.parse::<u8>().ok())
            .map(IpProtocol::Other)
            .unwrap_or(IpProtocol::Other(0)),
    }
}

fn nonzero_id(id: i64) -> rusqlite::Result<NonZeroU32> {
    u32::try_from(id)
        .ok()
        .and_then(NonZeroU32::new)
        .ok_or(rusqlite::Error::IntegralValueOutOfRange(0, id))
}

fn table_has_column(
    conn: &Connection,
    table_name: &str,
    column_name: &str,
) -> rusqlite::Result<bool> {
    let mut statement = conn.prepare(&format!("PRAGMA table_info({table_name})"))?;
    let columns = statement.query_map([], |row| row.get::<_, String>(1))?;
    for column in columns {
        if column? == column_name {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anomaly::AnomalyHistory;
    use crate::attribution::{Endpoint, EndpointKind};
    use crate::tracker::TrafficSnapshot;

    #[test]
    fn flush_upserts_bucket_rows() {
        let mut storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            reports_dir: temp_reports_dir("flush"),
        };
        storage.migrate().unwrap();

        let endpoint = Endpoint {
            kind: EndpointKind::Domain,
            name: "example.com".to_string(),
            source: AttributionSource::TlsSni,
            protocol: IpProtocol::Tcp,
        };
        let row = TrafficSnapshot {
            endpoint,
            download_delta: 10,
            upload_delta: 5,
            first_seen: UNIX_EPOCH + Duration::from_secs(60),
            last_seen: UNIX_EPOCH + Duration::from_secs(61),
        };

        storage.flush(std::slice::from_ref(&row)).unwrap();
        storage.flush(&[row]).unwrap();

        let total: i64 = storage
            .conn
            .query_row(
                "SELECT download_bytes + upload_bytes FROM traffic_buckets",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(total, 30);
    }

    #[test]
    fn load_since_restores_aggregated_rows() {
        let mut storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            reports_dir: temp_reports_dir("load"),
        };
        storage.migrate().unwrap();

        let endpoint = Endpoint {
            kind: EndpointKind::Domain,
            name: "example.com".to_string(),
            source: AttributionSource::TlsSni,
            protocol: IpProtocol::Tcp,
        };
        let row = TrafficSnapshot {
            endpoint,
            download_delta: 10,
            upload_delta: 5,
            first_seen: UNIX_EPOCH + Duration::from_secs(60),
            last_seen: UNIX_EPOCH + Duration::from_secs(61),
        };

        storage.flush(std::slice::from_ref(&row)).unwrap();
        storage.flush(&[row]).unwrap();

        let rows = storage.load_since(UNIX_EPOCH).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].download_delta, 20);
        assert_eq!(rows[0].upload_delta, 10);
    }

    #[test]
    fn monthly_report_is_generated_for_completed_month() {
        let storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            reports_dir: temp_reports_dir("report"),
        };
        storage.migrate().unwrap();
        storage
            .conn
            .execute(
                "INSERT INTO traffic_buckets (
                    bucket_start, endpoint_kind, endpoint, attribution_source, protocol,
                    download_bytes, upload_bytes, first_seen, last_seen
                ) VALUES (?1, 'domain', 'example.com', 'tls_sni', 'tcp', 125000, 250000, ?1, ?1)",
                params![1_704_067_200i64],
            )
            .unwrap();

        let generated = storage.generate_monthly_reports().unwrap();
        assert_eq!(generated.len(), 1);
        let report = fs::read_to_string(&generated[0]).unwrap();
        assert!(report.contains("# Magnetar Monthly Usage - 2024-01"));
        assert!(report.contains("## Monthly Summary"));
        assert!(report.contains("## Top Download"));
        assert!(report.contains("## Top Upload"));
        assert!(report.contains("## Attribution Summary"));
        assert!(report.contains("## Usage Notes"));
        assert!(report.contains("## Grouped Traffic Detail"));
        assert!(report.contains("example.com"));
        assert!(report.contains("125.0 KB"));
        assert!(report.contains("250.0 KB"));
    }

    #[test]
    fn ranked_upload_table_includes_ip_fallback_rows() {
        let domains = vec![ReportRow {
            endpoint: "example.com".to_string(),
            download_bytes: 100,
            upload_bytes: 10,
            last_seen: "2026-05-01 00:00:00".to_string(),
            sources: "tls_sni".to_string(),
        }];
        let ips = vec![ReportRow {
            endpoint: "192.0.2.1:443".to_string(),
            download_bytes: 0,
            upload_bytes: 90,
            last_seen: "2026-05-01 00:00:00".to_string(),
            sources: "raw_ip".to_string(),
        }];
        let all_rows = all_report_rows(&domains, &ips);
        let mut markdown = String::new();

        push_ranked_upload_table(
            &mut markdown,
            &top_by_upload(&all_rows),
            sum_upload_refs(&all_rows),
        );

        assert!(markdown.contains("| 1 | 192.0.2.1:443 | 90 B | 90.0% | raw_ip |"));
        assert!(markdown.contains("| 2 | example.com | 10 B | 10.0% | tls_sni |"));
    }

    #[test]
    fn monthly_summary_splits_totals_when_ip_fallback_present() {
        let storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            reports_dir: temp_reports_dir("summary-split"),
        };
        storage.migrate().unwrap();
        storage
            .conn
            .execute(
                "INSERT INTO traffic_buckets (
                    bucket_start, endpoint_kind, endpoint, attribution_source, protocol,
                    download_bytes, upload_bytes, first_seen, last_seen
                ) VALUES
                    (?1, 'domain', 'example.com', 'tls_sni', 'tcp', 100000, 50000, ?1, ?1),
                    (?1, 'ip',     '192.0.2.1:443', 'raw_ip', 'tcp', 25000, 10000, ?1, ?1)",
                params![1_704_067_200i64],
            )
            .unwrap();

        let generated = storage.generate_monthly_reports().unwrap();
        let report = fs::read_to_string(&generated[0]).unwrap();

        assert!(report.contains("| Total Downloaded (Attributed) | 100.0 KB |"));
        assert!(report.contains("| Total Downloaded (incl. IP Fallback) | 125.0 KB |"));
        assert!(report.contains("| Total Uploaded (Attributed) | 50.0 KB |"));
        assert!(report.contains("| Total Uploaded (incl. IP Fallback) | 60.0 KB |"));
        assert!(!report.contains("| Total Downloaded |"));
        assert!(!report.contains("| Total Uploaded |"));
    }

    #[test]
    fn monthly_report_scope_excludes_dns_rows() {
        let storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            reports_dir: temp_reports_dir("report-scope"),
        };
        storage.migrate().unwrap();
        storage
            .conn
            .execute(
                "INSERT INTO traffic_buckets (
                    bucket_start, endpoint_kind, endpoint, attribution_source, protocol,
                    download_bytes, upload_bytes, first_seen, last_seen
                ) VALUES
                    (?1, 'domain', 'example.com', 'tls_sni', 'tcp', 125000, 250000, ?1, ?1),
                    (?1, 'dns', 'example.com', 'dns_traffic', 'udp', 1000000, 1000000, ?1, ?1)",
                params![1_704_067_200i64],
            )
            .unwrap();

        let generated = storage.generate_monthly_reports().unwrap();
        let report = fs::read_to_string(&generated[0]).unwrap();

        assert!(report.contains("| Total Downloaded | 125.0 KB |"));
        assert!(report.contains("| Total Uploaded | 250.0 KB |"));
        assert!(!report.contains("dns_traffic"));
    }

    #[test]
    fn monthly_report_includes_watchlist_summary_without_changing_totals() {
        let storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            reports_dir: temp_reports_dir("watchlist-report"),
        };
        storage.migrate().unwrap();
        storage
            .add_watchlist_rule(
                &RuleTarget::DomainSuffix("example.com".to_string()),
                Label::Watched,
                None,
                None,
            )
            .unwrap();
        storage
            .conn
            .execute(
                "INSERT INTO traffic_buckets (
                    bucket_start, endpoint_kind, endpoint, attribution_source, protocol,
                    download_bytes, upload_bytes, first_seen, last_seen
                ) VALUES
                    (?1, 'domain', 'api.example.com', 'tls_sni', 'tcp', 125000, 250000, ?1, ?1),
                    (?1, 'domain', 'other.test', 'tls_sni', 'tcp', 1000, 2000, ?1, ?1)",
                params![1_704_067_200i64],
            )
            .unwrap();

        let generated = storage.generate_monthly_reports().unwrap();
        let report = fs::read_to_string(&generated[0]).unwrap();

        assert!(report.contains("## Watchlist Summary"));
        assert!(report.contains("| watched | 1 | 125.0 KB | 250.0 KB | 375.0 KB |"));
        assert!(report.contains("| Total Downloaded | 126.0 KB |"));
        assert!(report.contains("| Total Uploaded | 252.0 KB |"));
    }

    #[test]
    fn monthly_report_omits_anomaly_section_when_no_alerts() {
        let storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            reports_dir: temp_reports_dir("anomaly-report-empty"),
        };
        storage.migrate().unwrap();
        storage
            .conn
            .execute(
                "INSERT INTO traffic_buckets (
                    bucket_start, endpoint_kind, endpoint, attribution_source, protocol,
                    download_bytes, upload_bytes, first_seen, last_seen
                ) VALUES (?1, 'domain', 'example.com', 'tls_sni', 'tcp', 125000, 250000, ?1, ?1)",
                params![1_704_067_200i64],
            )
            .unwrap();

        let generated = storage.generate_monthly_reports().unwrap();
        let report = fs::read_to_string(&generated[0]).unwrap();
        assert!(!report.contains("## Anomaly Summary"));
        assert!(!report.contains("### Top Anomaly Endpoints"));
    }

    #[test]
    fn monthly_report_includes_anomaly_section_with_counts_and_top_endpoints() {
        let mut storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            reports_dir: temp_reports_dir("anomaly-report"),
        };
        storage.migrate().unwrap();
        storage
            .conn
            .execute(
                "INSERT INTO traffic_buckets (
                    bucket_start, endpoint_kind, endpoint, attribution_source, protocol,
                    download_bytes, upload_bytes, first_seen, last_seen
                ) VALUES (?1, 'domain', 'example.com', 'tls_sni', 'tcp', 125000, 250000, ?1, ?1)",
                params![1_704_067_200i64],
            )
            .unwrap();

        let observed_at = 1_704_067_200i64;
        let high_alert = AnomalyAlert {
            key: AnomalyKey::new(sample_endpoint(), TrafficDirection::Download),
            window_start: observed_at,
            reason: AnomalyReason::VolumeSpike,
            severity: AnomalySeverity::High,
            score: 90,
            current_bytes: 8_000_000,
            baseline_bytes: Some(500_000),
            baseline_samples: Some(18),
            ratio: Some(16.0),
            mad_score: Some(9.5),
            observed_at: observed_at + 30,
        };
        let info_alert = AnomalyAlert {
            key: AnomalyKey::new(
                Endpoint {
                    kind: EndpointKind::Ip,
                    name: "192.0.2.10:443".to_string(),
                    source: AttributionSource::RawIp,
                    protocol: IpProtocol::Tcp,
                },
                TrafficDirection::Upload,
            ),
            window_start: observed_at,
            reason: AnomalyReason::FirstSeen,
            severity: AnomalySeverity::Info,
            score: 10,
            current_bytes: 50_000,
            baseline_bytes: None,
            baseline_samples: None,
            ratio: None,
            mad_score: None,
            observed_at: observed_at + 60,
        };
        storage
            .insert_anomaly_alerts(&[high_alert, info_alert])
            .unwrap();

        let generated = storage.generate_monthly_reports().unwrap();
        let report = fs::read_to_string(&generated[0]).unwrap();

        assert!(report.contains("## Anomaly Summary"));
        assert!(report.contains("| Total Alerts | 2 |"));
        assert!(report.contains("| High Severity | 1 |"));
        assert!(report.contains("| Warning Severity | 0 |"));
        assert!(report.contains("| Info Severity | 1 |"));
        assert!(report.contains("| First-Seen Alerts | 1 |"));
        assert!(report.contains("| Volume Spike Alerts | 1 |"));
        assert!(report.contains("### Top Anomaly Endpoints"));
        let high_pos = report.find("| 1 | example.com").expect("high row");
        let info_pos = report.find("| 2 | 192.0.2.10:443").expect("info row");
        assert!(high_pos < info_pos);
        assert!(report.contains("| Total Downloaded | 125.0 KB |"));
        assert!(report.contains("| Total Uploaded | 250.0 KB |"));
    }

    #[test]
    fn set_watchlist_rule_inserts_and_updates_existing_rule() {
        let storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            reports_dir: temp_reports_dir("watchlist-set"),
        };
        storage.migrate().unwrap();
        let target = RuleTarget::ExactDomain("api.example.com".to_string());

        let id = storage
            .set_watchlist_rule(&target, Label::Watched, None, None)
            .unwrap();
        let updated = storage
            .set_watchlist_rule(&target, Label::Trusted, None, None)
            .unwrap();
        let rules = storage.list_watchlist_rules().unwrap();

        assert_eq!(updated, id);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].label, Label::Trusted);
    }

    #[test]
    fn set_watchlist_rule_keeps_protocol_specific_rules_separate() {
        let storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            reports_dir: temp_reports_dir("watchlist-set-protocol"),
        };
        storage.migrate().unwrap();
        let target = RuleTarget::ExactDomain("api.example.com".to_string());

        let tcp = storage
            .set_watchlist_rule(&target, Label::Watched, Some(IpProtocol::Tcp), None)
            .unwrap();
        let udp = storage
            .set_watchlist_rule(&target, Label::Ignored, Some(IpProtocol::Udp), None)
            .unwrap();

        assert_ne!(tcp, udp);
        assert_eq!(storage.list_watchlist_rules().unwrap().len(), 2);
    }

    #[test]
    fn set_watchlist_rule_keeps_direction_specific_rules_separate() {
        let storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            reports_dir: temp_reports_dir("watchlist-set-direction"),
        };
        storage.migrate().unwrap();
        let target = RuleTarget::ExactDomain("api.example.com".to_string());

        let inbound = storage
            .set_watchlist_rule(&target, Label::Trusted, None, Some(RuleDirection::In))
            .unwrap();
        let outbound = storage
            .set_watchlist_rule(&target, Label::Watched, None, Some(RuleDirection::Out))
            .unwrap();
        let rules = storage.list_watchlist_rules().unwrap();

        assert_ne!(inbound, outbound);
        assert_eq!(rules.len(), 2);
        assert!(
            rules
                .iter()
                .any(|rule| rule.direction == Some(RuleDirection::In))
        );
        assert!(
            rules
                .iter()
                .any(|rule| rule.direction == Some(RuleDirection::Out))
        );
    }

    fn sample_endpoint() -> Endpoint {
        Endpoint {
            kind: EndpointKind::Domain,
            name: "example.com".to_string(),
            source: AttributionSource::TlsSni,
            protocol: IpProtocol::Tcp,
        }
    }

    fn insert_bucket(
        storage: &Storage,
        endpoint: &Endpoint,
        bucket_start: i64,
        download_bytes: i64,
        upload_bytes: i64,
    ) {
        storage
            .conn
            .execute(
                "INSERT INTO traffic_buckets (
                    bucket_start, endpoint_kind, endpoint, attribution_source, protocol,
                    download_bytes, upload_bytes, first_seen, last_seen
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?1, ?1)",
                params![
                    bucket_start,
                    endpoint_kind(endpoint.kind),
                    endpoint.name,
                    attribution_source(endpoint.source),
                    protocol(endpoint.protocol),
                    download_bytes,
                    upload_bytes,
                ],
            )
            .unwrap();
    }

    fn alert_fixture(window_start: i64, observed_at: i64, score: u32) -> AnomalyAlert {
        AnomalyAlert {
            key: AnomalyKey::new(sample_endpoint(), TrafficDirection::Download),
            window_start,
            reason: AnomalyReason::VolumeSpike,
            severity: AnomalySeverity::from_score(score),
            score,
            current_bytes: 5_000_000,
            baseline_bytes: Some(500_000),
            baseline_samples: Some(18),
            ratio: Some(10.0),
            mad_score: Some(7.5),
            observed_at,
        }
    }

    #[test]
    fn migrate_creates_anomaly_alerts_table() {
        let storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            reports_dir: temp_reports_dir("anomaly-migrate"),
        };
        storage.migrate().unwrap();

        let count: i64 = storage
            .conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'table' AND name = 'anomaly_alerts'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);
        let index_count: i64 = storage
            .conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'index' AND name = 'idx_anomaly_alerts_observed_at'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(index_count, 1);
    }

    #[test]
    fn insert_anomaly_alerts_upserts_on_conflict() {
        let mut storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            reports_dir: temp_reports_dir("anomaly-upsert"),
        };
        storage.migrate().unwrap();

        let first = alert_fixture(300, 320, 55);
        let mut second = alert_fixture(300, 360, 90);
        second.current_bytes = 8_000_000;
        let mut third = alert_fixture(300, 350, 70);
        third.current_bytes = 1_000_000;

        storage.insert_anomaly_alerts(&[first]).unwrap();
        storage.insert_anomaly_alerts(&[second]).unwrap();
        storage.insert_anomaly_alerts(&[third]).unwrap();

        let count: i64 = storage
            .conn
            .query_row("SELECT COUNT(*) FROM anomaly_alerts", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 1);

        let (current_bytes, observed_at, score): (i64, i64, i64) = storage
            .conn
            .query_row(
                "SELECT current_bytes, observed_at, score FROM anomaly_alerts",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(current_bytes, 8_000_000);
        assert_eq!(observed_at, 360);
        assert_eq!(score, 70);
    }

    #[test]
    fn baseline_samples_aggregates_into_five_minute_windows() {
        let storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            reports_dir: temp_reports_dir("anomaly-baseline"),
        };
        storage.migrate().unwrap();
        let endpoint = sample_endpoint();

        for window in 0..6_i64 {
            let base = window * ANALYSIS_WINDOW_SECONDS;
            for offset in 0..5_i64 {
                insert_bucket(&storage, &endpoint, base + offset * 60, 1_000, 2_000);
            }
        }

        let key = AnomalyKey::new(endpoint, TrafficDirection::Download);
        let samples = storage
            .baseline_samples(&key, 6 * ANALYSIS_WINDOW_SECONDS, 24)
            .unwrap();
        assert_eq!(samples, vec![5_000; 6]);
    }

    #[test]
    fn baseline_samples_filters_by_direction() {
        let storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            reports_dir: temp_reports_dir("anomaly-baseline-direction"),
        };
        storage.migrate().unwrap();
        let endpoint = sample_endpoint();
        for window in 0..3_i64 {
            insert_bucket(
                &storage,
                &endpoint,
                window * ANALYSIS_WINDOW_SECONDS,
                7_000,
                11_000,
            );
        }
        let down_key = AnomalyKey::new(endpoint.clone(), TrafficDirection::Download);
        let up_key = AnomalyKey::new(endpoint, TrafficDirection::Upload);

        let down = storage
            .baseline_samples(&down_key, 3 * ANALYSIS_WINDOW_SECONDS, 24)
            .unwrap();
        let up = storage
            .baseline_samples(&up_key, 3 * ANALYSIS_WINDOW_SECONDS, 24)
            .unwrap();
        assert_eq!(down, vec![7_000, 7_000, 7_000]);
        assert_eq!(up, vec![11_000, 11_000, 11_000]);
    }

    #[test]
    fn baseline_samples_excludes_current_window() {
        let storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            reports_dir: temp_reports_dir("anomaly-baseline-exclude"),
        };
        storage.migrate().unwrap();
        let endpoint = sample_endpoint();
        for window in 0..4_i64 {
            insert_bucket(
                &storage,
                &endpoint,
                window * ANALYSIS_WINDOW_SECONDS,
                1_000,
                0,
            );
        }
        let key = AnomalyKey::new(endpoint, TrafficDirection::Download);

        let samples = storage
            .baseline_samples(&key, 3 * ANALYSIS_WINDOW_SECONDS, 24)
            .unwrap();
        assert_eq!(samples.len(), 3);
    }

    #[test]
    fn endpoint_has_history_before_detects_new_endpoint() {
        let storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            reports_dir: temp_reports_dir("anomaly-history-flag"),
        };
        storage.migrate().unwrap();
        let endpoint = sample_endpoint();
        let key = AnomalyKey::new(endpoint.clone(), TrafficDirection::Download);

        assert!(!storage.endpoint_has_history_before(&key, 600).unwrap());
        insert_bucket(&storage, &endpoint, 60, 100, 0);
        assert!(storage.endpoint_has_history_before(&key, 600).unwrap());
        assert!(!storage.endpoint_has_history_before(&key, 60).unwrap());
    }

    #[test]
    fn load_recent_alerts_orders_by_observed_at_desc() {
        let mut storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            reports_dir: temp_reports_dir("anomaly-load-recent"),
        };
        storage.migrate().unwrap();

        let older = alert_fixture(0, 100, 50);
        let mut newer = alert_fixture(300, 400, 80);
        newer.reason = AnomalyReason::FirstSeen;
        storage.insert_anomaly_alerts(&[older, newer]).unwrap();

        let loaded = storage
            .load_recent_alerts(UNIX_EPOCH + Duration::from_secs(50))
            .unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].observed_at, 400);
        assert_eq!(loaded[1].observed_at, 100);

        let filtered = storage
            .load_recent_alerts(UNIX_EPOCH + Duration::from_secs(200))
            .unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].observed_at, 400);
    }

    #[test]
    fn collect_anomaly_history_marks_first_seen_and_samples() {
        let storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            reports_dir: temp_reports_dir("anomaly-collect-history"),
        };
        storage.migrate().unwrap();

        let known = sample_endpoint();
        let unknown = Endpoint {
            kind: EndpointKind::Domain,
            name: "newsite.example".to_string(),
            source: AttributionSource::TlsSni,
            protocol: IpProtocol::Tcp,
        };
        for window in 0..3_i64 {
            insert_bucket(&storage, &known, window * ANALYSIS_WINDOW_SECONDS, 1_000, 0);
        }

        let observations = vec![
            AnomalyObservation {
                key: AnomalyKey::new(known.clone(), TrafficDirection::Download),
                window_start: 3 * ANALYSIS_WINDOW_SECONDS,
                bytes: 5_000,
            },
            AnomalyObservation {
                key: AnomalyKey::new(unknown.clone(), TrafficDirection::Download),
                window_start: 3 * ANALYSIS_WINDOW_SECONDS,
                bytes: 5_000,
            },
        ];
        let history = storage.collect_anomaly_history(&observations, 24).unwrap();

        assert!(!history.is_first_seen(&observations[0].key));
        assert!(history.is_first_seen(&observations[1].key));
        assert_eq!(history.baseline_samples(&observations[0].key).len(), 3);
        assert!(history.baseline_samples(&observations[1].key).is_empty());
    }

    #[test]
    fn observations_for_window_emits_per_direction_observations() {
        let storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            reports_dir: temp_reports_dir("anomaly-obs-window"),
        };
        storage.migrate().unwrap();

        let endpoint = sample_endpoint();
        let other = Endpoint {
            kind: EndpointKind::Domain,
            name: "other.example".to_string(),
            source: AttributionSource::TlsSni,
            protocol: IpProtocol::Tcp,
        };
        for offset in 0..5_i64 {
            insert_bucket(&storage, &endpoint, offset * 60, 1_000, 200);
        }
        insert_bucket(&storage, &other, 60, 7_000, 0);
        insert_bucket(&storage, &endpoint, ANALYSIS_WINDOW_SECONDS, 9_999, 9_999);

        let observations = storage.observations_for_window(0).unwrap();
        let mut by_key: std::collections::HashMap<(String, TrafficDirection), u64> =
            std::collections::HashMap::new();
        for obs in observations {
            assert_eq!(obs.window_start, 0);
            by_key.insert((obs.key.endpoint.name, obs.key.direction), obs.bytes);
        }
        assert_eq!(
            by_key.get(&("example.com".to_string(), TrafficDirection::Download)),
            Some(&5_000)
        );
        assert_eq!(
            by_key.get(&("example.com".to_string(), TrafficDirection::Upload)),
            Some(&1_000)
        );
        assert_eq!(
            by_key.get(&("other.example".to_string(), TrafficDirection::Download)),
            Some(&7_000)
        );
        assert!(!by_key.contains_key(&("other.example".to_string(), TrafficDirection::Upload)));
    }

    #[test]
    fn end_to_end_window_analysis_emits_first_seen_alert() {
        let mut storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            reports_dir: temp_reports_dir("anomaly-end-to-end"),
        };
        storage.migrate().unwrap();

        let endpoint = sample_endpoint();
        insert_bucket(&storage, &endpoint, 0, 4_096, 0);
        let observations = storage.observations_for_window(0).unwrap();
        assert_eq!(observations.len(), 1);

        let history = storage.collect_anomaly_history(&observations, 24).unwrap();
        let alerts = crate::anomaly::detect_anomalies(&observations, &history, |_| None, 100);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].reason, AnomalyReason::FirstSeen);

        storage.insert_anomaly_alerts(&alerts).unwrap();
        let loaded = storage.load_recent_alerts(UNIX_EPOCH).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].observed_at, 100);
    }

    #[test]
    fn prune_removes_anomaly_alerts_outside_retention() {
        let mut storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            reports_dir: temp_reports_dir("anomaly-prune"),
        };
        storage.migrate().unwrap();

        let now = epoch_seconds(SystemTime::now());
        let recent = alert_fixture(0, now, 50);
        let mut ancient = alert_fixture(60, now - 600 * 24 * 3600, 50);
        ancient.reason = AnomalyReason::FirstSeen;
        storage.insert_anomaly_alerts(&[recent, ancient]).unwrap();
        assert_eq!(
            storage.load_recent_alerts(UNIX_EPOCH).unwrap().len(),
            2,
            "both rows present before prune"
        );

        storage.prune().unwrap();
        let remaining = storage.load_recent_alerts(UNIX_EPOCH).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].observed_at, now);
    }

    fn temp_reports_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "magnetar-{name}-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }
}
