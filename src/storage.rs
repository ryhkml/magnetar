use crate::attribution::{AttributionSource, EndpointKind};
use crate::format::format_bytes;
use crate::packet::IpProtocol;
use crate::tracker::{TrafficSnapshot, canonical_domain_group, ip_child_name, ip_group_name};
use crate::watchlist::{
    Label, Rule, RuleDirection, RuleTarget, WatchlistEngine, label_rank, parse_protocol_storage,
    protocol_storage_key,
};
use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};
use std::ffi::OsStr;
use std::num::NonZeroU32;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{fs, io};

const BUCKET_SECONDS: i64 = 60;
const RETENTION_MONTHS: i64 = 13;

pub struct Storage {
    conn: Connection,
    reports_dir: PathBuf,
    /// The default per-user store, which holds browsing history and stays owner-only.
    /// An explicit `--db` path is the daemon's group-shared store, governed by systemd.
    private: bool,
}

impl Storage {
    pub fn open(path: Option<PathBuf>) -> rusqlite::Result<Self> {
        // The default (standalone) path holds sensitive browsing history and must stay
        // owner-only. An explicit `--db` path is the daemon's group-shared store, governed
        // by systemd (0750 state dir, UMask=0027), so leave its permissions untouched.
        let (path, private) = match path {
            Some(path) => (path, false),
            None => (default_db_path()?, true),
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|err| rusqlite::Error::ToSqlConversionFailure(err.into()))?;
            if private {
                set_owner_only(parent, 0o700)?;
            }
        }

        let conn = Connection::open(&path)?;
        if private {
            set_owner_only(&path, 0o600)?;
        }
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        // The daemon DB is shared with the daemon user; a direct `watchlist --db` CLI
        // invocation can contend with the daemon's 1 s flush. Wait instead of failing
        // immediately on lock.
        conn.busy_timeout(Duration::from_secs(5))?;

        let reports_dir = path
            .parent()
            .map_or_else(|| PathBuf::from("reports"), |parent| parent.join("reports"));
        let storage = Self {
            conn,
            reports_dir,
            private,
        };
        storage.migrate()?;
        Ok(storage)
    }

    /// Report generation and retention pruning, for a caller that owns the database.
    ///
    /// These used to run inside `open`, which made every read-only `magnetar watchlist`
    /// invocation write report files and DELETE retention-expired rows as a side effect.
    /// It also meant whichever process opened the store first created `reports/` with its own
    /// ownership and umask, so a `sudo magnetar watchlist … --db` before the daemon's first
    /// start left a root-owned directory the daemon could never write to.
    pub fn run_maintenance(&self) -> rusqlite::Result<()> {
        self.generate_monthly_reports()?;
        self.prune()
    }

    pub fn flush(&mut self, rows: &[TrafficSnapshot]) -> rusqlite::Result<()> {
        let tx = self.conn.transaction()?;
        {
            let mut statement = tx.prepare_cached(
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
            )?;
            for row in rows {
                statement.execute(params![
                    bucket_start(row.last_seen),
                    endpoint_kind(row.endpoint.kind),
                    row.endpoint.name,
                    attribution_source(row.endpoint.source),
                    protocol(row.endpoint.protocol),
                    i64::try_from(row.download_delta).unwrap_or(i64::MAX),
                    i64::try_from(row.upload_delta).unwrap_or(i64::MAX),
                    epoch_seconds(row.first_seen),
                    epoch_seconds(row.last_seen),
                ])?;
            }
        }
        tx.commit()
    }

    pub fn load_current_month(&self) -> rusqlite::Result<Vec<TrafficSnapshot>> {
        self.load_month(&self.current_month()?)
    }

    pub fn prune(&self) -> rusqlite::Result<()> {
        self.conn.execute(
            "DELETE FROM traffic_buckets
            WHERE bucket_start
                < strftime('%s', strftime('%Y-%m-01', 'now', 'localtime', ?1), 'utc')",
            params![format!("-{RETENTION_MONTHS} months")],
        )?;
        Ok(())
    }

    pub fn generate_monthly_reports(&self) -> rusqlite::Result<Vec<PathBuf>> {
        fs::create_dir_all(&self.reports_dir)
            .map_err(|err| rusqlite::Error::ToSqlConversionFailure(err.into()))?;
        if self.private {
            set_owner_only(&self.reports_dir, 0o700)?;
        }

        let months = self.completed_months()?;
        let mut generated = Vec::new();
        for month in months {
            let path = self.reports_dir.join(format!("{month}.md"));
            if path.exists() {
                continue;
            }

            let markdown = self.monthly_report_markdown(&month)?;
            let tmp_path = self
                .reports_dir
                .join(format!(".{month}.md.tmp.{}", std::process::id()));
            let written = fs::write(&tmp_path, markdown)
                .map_err(|err| rusqlite::Error::ToSqlConversionFailure(err.into()))
                .and_then(|()| {
                    if self.private {
                        set_owner_only(&tmp_path, 0o600)?;
                    }
                    fs::rename(&tmp_path, &path)
                        .map_err(|err| rusqlite::Error::ToSqlConversionFailure(err.into()))
                });
            if let Err(err) = written {
                let _ = fs::remove_file(&tmp_path);
                return Err(err);
            }
            generated.push(path);
        }

        Ok(generated)
    }

    /// Months with at least one bucket, oldest first, excluding the month still in progress.
    ///
    /// A `SELECT DISTINCT strftime(...)` over the whole table is a full scan (2.5 s at 1.8 M
    /// rows) and this runs on every open and every hour.
    /// The candidate months are a short, bounded list, so walk them and probe each with an
    /// indexed range instead.
    fn completed_months(&self) -> rusqlite::Result<Vec<String>> {
        let Some(first_month) = self.first_month()? else {
            return Ok(Vec::new());
        };
        let current_month = self.current_month()?;
        let mut probe = self.conn.prepare(
            "SELECT 1
            FROM traffic_buckets
            WHERE bucket_start >= strftime('%s', ?1 || '-01', 'utc')
              AND bucket_start < strftime('%s', ?1 || '-01', '+1 month', 'utc')
            LIMIT 1",
        )?;

        let mut months = Vec::new();
        let mut month = first_month;
        while month < current_month {
            if probe.exists(params![month])? {
                months.push(month.clone());
            }
            month = self.next_month(&month)?;
        }

        Ok(months)
    }

    pub fn current_month(&self) -> rusqlite::Result<String> {
        self.conn
            .query_row("SELECT strftime('%Y-%m', 'now', 'localtime')", [], |row| {
                row.get(0)
            })
    }

    /// Month of the oldest bucket, or `None` when the table is empty.
    fn first_month(&self) -> rusqlite::Result<Option<String>> {
        self.conn.query_row(
            "SELECT strftime('%Y-%m', MIN(bucket_start), 'unixepoch', 'localtime')
            FROM traffic_buckets",
            [],
            |row| row.get(0),
        )
    }

    fn next_month(&self, month: &str) -> rusqlite::Result<String> {
        self.conn.query_row(
            "SELECT strftime('%Y-%m', ?1 || '-01', '+1 month')",
            params![month],
            |row| row.get(0),
        )
    }

    fn monthly_report_markdown(&self, month: &str) -> rusqlite::Result<String> {
        let domain_rows = self.monthly_rows(month, "domain")?;
        let ip_rows = self.monthly_rows(month, "ip")?;
        let domain_detail_rows = self.monthly_detail_rows(month, "domain")?;
        let ip_detail_rows = self.monthly_detail_rows(month, "ip")?;
        let attribution_rows = self.monthly_attribution_rows(month)?;
        let watchlist_rows = self.monthly_watchlist_rows(month)?;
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
            WHERE bucket_start >= strftime('%s', ?1 || '-01', 'utc')
              AND bucket_start < strftime('%s', ?1 || '-01', '+1 month', 'utc')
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
              AND bucket_start >= strftime('%s', ?1 || '-01', 'utc')
              AND bucket_start < strftime('%s', ?1 || '-01', '+1 month', 'utc')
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
                GROUP_CONCAT(DISTINCT attribution_source ORDER BY attribution_source)
            FROM traffic_buckets
            WHERE endpoint_kind = ?1
              AND bucket_start >= strftime('%s', ?2 || '-01', 'utc')
              AND bucket_start < strftime('%s', ?2 || '-01', '+1 month', 'utc')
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
              AND bucket_start >= strftime('%s', ?2 || '-01', 'utc')
              AND bucket_start < strftime('%s', ?2 || '-01', '+1 month', 'utc')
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
            );",
        )?;
        self.migrate_watchlist_direction()?;
        self.migrate_watchlist_unique_index()
    }

    #[cfg(test)]
    fn add_watchlist_rule(
        &self,
        target: &RuleTarget,
        label: Label,
        protocol: Option<IpProtocol>,
        direction: Option<RuleDirection>,
    ) -> rusqlite::Result<NonZeroU32> {
        insert_watchlist_rule(&self.conn, target, label, protocol, direction)
    }

    pub fn set_watchlist_rule(
        &mut self,
        target: &RuleTarget,
        label: Label,
        protocol: Option<IpProtocol>,
        direction: Option<RuleDirection>,
    ) -> rusqlite::Result<NonZeroU32> {
        let target_kind = target.kind_str();
        let target_value = target.value_str();
        let protocol_value = protocol.map(protocol_storage_key);
        let direction_value = direction.map(RuleDirection::as_str);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<i64> = tx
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

        let id = if let Some(id) = existing {
            tx.execute(
                "UPDATE watchlist_rules
                 SET label = ?1
                 WHERE id = ?2",
                params![label.as_str(), id],
            )?;
            nonzero_id(id)?
        } else {
            insert_watchlist_rule(&tx, target, label, protocol, direction)?
        };
        tx.commit()?;
        Ok(id)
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

            let id = nonzero_id(id)?;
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
                .checked_add(Duration::from_secs(u64::try_from(created_at).unwrap_or(0)))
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

    fn migrate_watchlist_unique_index(&self) -> rusqlite::Result<()> {
        let index_exists: bool = self.conn.query_row(
            "SELECT EXISTS (
                SELECT 1 FROM sqlite_master
                WHERE type = 'index' AND name = 'idx_watchlist_rules_unique'
            )",
            [],
            |row| row.get(0),
        )?;
        if index_exists {
            return Ok(());
        }
        let tx = self.conn.unchecked_transaction()?;
        tx.execute_batch(
            "DELETE FROM watchlist_rules
             WHERE id NOT IN (
                SELECT MAX(id)
                FROM watchlist_rules
                GROUP BY target_kind, target_value, COALESCE(protocol, ''), COALESCE(direction, '')
             );
             CREATE UNIQUE INDEX IF NOT EXISTS idx_watchlist_rules_unique
                ON watchlist_rules (
                    target_kind, target_value, COALESCE(protocol, ''), COALESCE(direction, '')
                );",
        )?;
        tx.commit()
    }
}

fn insert_watchlist_rule(
    conn: &Connection,
    target: &RuleTarget,
    label: Label,
    protocol: Option<IpProtocol>,
    direction: Option<RuleDirection>,
) -> rusqlite::Result<NonZeroU32> {
    let now = epoch_seconds(SystemTime::now());
    let protocol_value = protocol.map(protocol_storage_key);
    let direction_value = direction.map(RuleDirection::as_str);
    conn.execute(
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
    nonzero_id(conn.last_insert_rowid())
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
    let mut rows = vec![format!(
        "| Report Period | {} |\n",
        escape_markdown_table_cell(&summary.period)
    )];
    if summary.total_download > summary.attributed_download {
        rows.push(format!(
            "| Total Downloaded (Attributed) | {} |\n",
            format_bytes(summary.attributed_download)
        ));
        rows.push(format!(
            "| Total Downloaded (incl. IP Fallback) | {} |\n",
            format_bytes(summary.total_download)
        ));
    } else {
        rows.push(format!(
            "| Total Downloaded | {} |\n",
            format_bytes(summary.total_download)
        ));
    }
    if summary.total_upload > summary.attributed_upload {
        rows.push(format!(
            "| Total Uploaded (Attributed) | {} |\n",
            format_bytes(summary.attributed_upload)
        ));
        rows.push(format!(
            "| Total Uploaded (incl. IP Fallback) | {} |\n",
            format_bytes(summary.total_upload)
        ));
    } else {
        rows.push(format!(
            "| Total Uploaded | {} |\n",
            format_bytes(summary.total_upload)
        ));
    }
    rows.push(format!(
        "| Total Traffic | {} |\n",
        format_bytes(summary.total())
    ));
    rows.push(format!(
        "| Average Daily Download | {} |\n",
        format_bytes(summary.average_daily_download)
    ));
    rows.push(format!(
        "| Average Daily Upload | {} |\n",
        format_bytes(summary.average_daily_upload)
    ));
    rows.push(format!(
        "| Average Daily Traffic | {} |\n",
        format_bytes(summary.average_daily_total())
    ));
    rows.push(format!(
        "| Active Domain Groups | {} |\n",
        summary.domain_rows
    ));
    rows.push(format!(
        "| Hidden IP Fallback Rows | {} |\n",
        summary.ip_rows
    ));
    rows.push(format!(
        "| Last Observed Traffic | {} |\n",
        escape_markdown_table_cell(&summary.last_seen)
    ));
    markdown.push_str(&rows.concat());
}

fn push_report_table(markdown: &mut String, rows: &[ReportRow]) {
    if rows.is_empty() {
        markdown.push_str("_No data._\n");
        return;
    }

    markdown.push_str("| Endpoint | Downloaded | Uploaded | Total | Last Seen | Sources |\n");
    markdown.push_str("| --- | ---: | ---: | ---: | --- | --- |\n");
    markdown.extend(rows.iter().map(|row| {
        let total = row.download_bytes + row.upload_bytes;
        format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            escape_markdown_table_cell(&row.endpoint),
            format_bytes(row.download_bytes),
            format_bytes(row.upload_bytes),
            format_bytes(total),
            escape_markdown_table_cell(&row.last_seen),
            escape_markdown_table_cell(&row.sources),
        )
    }));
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

    markdown.extend([format!(
        "| Rank | Endpoint | {value_label} | Share | Sources |\n"
    )]);
    markdown.push_str("| ---: | --- | ---: | ---: | --- |\n");
    markdown.extend(rows.iter().enumerate().map(|(index, row)| {
        format!(
            "| {} | {} | {} | {} | {} |\n",
            index + 1,
            escape_markdown_table_cell(&row.endpoint),
            format_bytes(value(row)),
            format_share(value(row), total),
            escape_markdown_table_cell(&row.sources),
        )
    }));
}

fn push_grouped_detail(markdown: &mut String, rows: &[ReportRow], kind: &str) {
    let groups = grouped_report_rows(rows, kind);
    for group in groups.iter().take(20) {
        markdown.extend([format!(
            "### {}\n\n",
            escape_markdown_table_cell(&group.name)
        )]);
        markdown.push_str("| Row | Sources | Downloaded | Uploaded | Total | Last Seen |\n");
        markdown.push_str("| --- | --- | ---: | ---: | ---: | --- |\n");
        markdown.extend([format!(
            "| Group: {} | Group | {} | {} | {} | {} |\n",
            escape_markdown_table_cell(&group.name),
            format_bytes(group.download_bytes),
            format_bytes(group.upload_bytes),
            format_bytes(group.total_bytes()),
            escape_markdown_table_cell(&group.last_seen),
        )]);

        markdown.extend(group.rows.iter().enumerate().map(|(index, row)| {
            let branch = if index + 1 == group.rows.len() {
                "└─"
            } else {
                "├─"
            };
            format!(
                "| {} {} | {} | {} | {} | {} | {} |\n",
                branch,
                escape_markdown_table_cell(&group_child_name(row, kind)),
                escape_markdown_table_cell(&row.sources),
                format_bytes(row.download_bytes),
                format_bytes(row.upload_bytes),
                format_bytes(row.download_bytes + row.upload_bytes),
                escape_markdown_table_cell(&row.last_seen),
            )
        }));
        markdown.push('\n');
    }
}

fn grouped_report_rows<'a>(rows: &'a [ReportRow], kind: &str) -> Vec<GroupedReportRows<'a>> {
    let mut groups = Vec::<GroupedReportRows<'a>>::new();
    for row in rows {
        let name = group_name(row, kind);
        if let Some(group) = groups.iter_mut().find(|group| group.name == name) {
            group.push(row);
        } else {
            let mut group = GroupedReportRows::new(name);
            group.push(row);
            groups.push(group);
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
            self.last_seen.clone_from(&row.last_seen);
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
    markdown.extend(rows.iter().map(|row| {
        format!(
            "| {} | {} | {} | {} | {} |\n",
            escape_markdown_table_cell(&row.source),
            row.row_count,
            format_bytes(row.download_bytes),
            format_bytes(row.upload_bytes),
            attribution_note(&row.source),
        )
    }));
}

fn push_watchlist_table(markdown: &mut String, rows: &[WatchlistReportRow]) {
    if rows.is_empty() {
        markdown.push_str("_No watchlist matches._\n");
        return;
    }

    markdown.push_str("| Label | Rows | Downloaded | Uploaded | Total |\n");
    markdown.push_str("| --- | ---: | ---: | ---: | ---: |\n");
    markdown.extend(rows.iter().map(|row| {
        format!(
            "| {} | {} | {} | {} | {} |\n",
            row.label.as_str(),
            row.row_count,
            format_bytes(row.download_bytes),
            format_bytes(row.upload_bytes),
            format_bytes(row.download_bytes + row.upload_bytes),
        )
    }));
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

fn push_usage_notes(markdown: &mut String, domains: &[ReportRow], ips: &[ReportRow]) {
    let domain_groups = grouped_report_rows(domains, "domain");
    if let Some(top_domain) = domain_groups.first() {
        markdown.extend([format!(
            "- `{}` is the largest domain group with {} total traffic.\n",
            escape_markdown_table_cell(&top_domain.name),
            format_bytes(top_domain.total_bytes()),
        )]);
    } else {
        markdown.push_str("- No domain traffic was recorded for this month.\n");
    }

    let all_rows = all_report_rows(domains, ips);
    if let Some(top_upload) = top_by_upload(&all_rows).first() {
        markdown.extend([format!(
            "- `{}` is the largest upload contributor with {} uploaded.\n",
            escape_markdown_table_cell(&top_upload.endpoint),
            format_bytes(top_upload.upload_bytes),
        )]);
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

#[allow(
    clippy::cast_precision_loss,
    reason = "the share is shown with one decimal, so f64 rounding past 2^53 bytes is invisible"
)]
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
        first_seen: system_time_from_epoch(first_seen),
        last_seen: system_time_from_epoch(last_seen),
    })
}

/// Stored epoch second as a `SystemTime`, clamped rather than added blindly: `UNIX_EPOCH + d`
/// panics on overflow, and these values come off disk.
fn system_time_from_epoch(seconds: i64) -> SystemTime {
    UNIX_EPOCH
        .checked_add(Duration::from_secs(u64::try_from(seconds).unwrap_or(0)))
        .unwrap_or(UNIX_EPOCH)
}

fn non_negative_bytes(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

fn set_owner_only(path: &std::path::Path, mode: u32) -> rusqlite::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|err| rusqlite::Error::ToSqlConversionFailure(err.into()))
}

fn default_db_path() -> rusqlite::Result<PathBuf> {
    resolve_db_path(
        std::env::var_os("XDG_DATA_HOME").as_deref(),
        std::env::var_os("HOME").as_deref(),
    )
}

fn resolve_db_path(
    xdg_data_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> rusqlite::Result<PathBuf> {
    if let Some(data_home) = xdg_data_home
        && Path::new(data_home).is_absolute()
    {
        return Ok(PathBuf::from(data_home)
            .join("magnetar")
            .join("magnetar.db"));
    }

    let Some(home) = home else {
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
    i64::try_from(
        time.duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
    .unwrap_or(i64::MAX)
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

fn parse_protocol(value: &str) -> IpProtocol {
    match value {
        "tcp" => IpProtocol::Tcp,
        "udp" => IpProtocol::Udp,
        other => other
            .strip_prefix("ip-")
            .and_then(|raw| raw.parse::<u8>().ok())
            .map_or(IpProtocol::Other(0), IpProtocol::Other),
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
    use crate::attribution::{Endpoint, EndpointKind};
    use crate::tracker::TrafficSnapshot;

    #[test]
    fn flush_upserts_bucket_rows() {
        let mut storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            private: false,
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
    fn load_month_restores_aggregated_rows() {
        let mut storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            private: false,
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
            first_seen: UNIX_EPOCH + Duration::from_secs(1_705_320_007),
            last_seen: UNIX_EPOCH + Duration::from_secs(1_705_320_008),
        };

        storage.flush(std::slice::from_ref(&row)).unwrap();
        storage.flush(&[row]).unwrap();

        let rows = storage.load_month("2024-01").unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].download_delta, 20);
        assert_eq!(rows[0].upload_delta, 10);
    }

    #[test]
    fn monthly_report_is_generated_for_completed_month() {
        let storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            private: false,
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
    fn generate_monthly_reports_writes_atomically_without_leaving_temp_files() {
        use std::os::unix::fs::PermissionsExt;

        let reports_dir = temp_reports_dir("report-atomic");
        let storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            private: true,
            reports_dir: reports_dir.clone(),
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
        assert!(report.contains("## Grouped Traffic Detail"));
        assert!(report.contains("example.com"));
        let mode = fs::metadata(&generated[0]).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        let leftovers: Vec<_> = fs::read_dir(&reports_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "temp files left: {leftovers:?}");
    }

    #[test]
    fn completed_months_skips_empty_months_and_the_current_month() {
        let storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            private: false,
            reports_dir: temp_reports_dir("completed-months"),
        };
        storage.migrate().unwrap();
        assert_eq!(storage.completed_months().unwrap(), Vec::<String>::new());

        // 2024-01 and 2024-03 carry traffic, 2024-02 does not, so the month walk has to skip
        // a gap and cross year boundaries on its way to the current month.
        // Timestamps sit mid-month so no timezone shifts them into a neighbouring month.
        let now = epoch_seconds(SystemTime::now());
        for bucket_start in [1_705_320_000i64, 1_710_504_000, now] {
            storage
                .conn
                .execute(
                    "INSERT INTO traffic_buckets (
                        bucket_start, endpoint_kind, endpoint, attribution_source, protocol,
                        download_bytes, upload_bytes, first_seen, last_seen
                    ) VALUES (?1, 'domain', 'example.com', 'tls_sni', 'tcp', 1, 1, ?1, ?1)",
                    params![bucket_start],
                )
                .unwrap();
        }

        // The in-progress month owns the `now` row and must stay out of the list.
        assert_eq!(storage.completed_months().unwrap(), ["2024-01", "2024-03"]);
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
            private: false,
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
            private: false,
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
            private: false,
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
    fn set_watchlist_rule_inserts_and_updates_existing_rule() {
        let mut storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            private: false,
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
        let mut storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            private: false,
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
        let mut storage = Storage {
            conn: Connection::open_in_memory().unwrap(),
            private: false,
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

    #[test]
    fn migrate_deduplicates_null_protocol_and_direction_watchlist_rules_and_enforces_uniqueness() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE watchlist_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_kind TEXT NOT NULL,
                target_value TEXT NOT NULL,
                label TEXT NOT NULL,
                protocol TEXT,
                direction TEXT,
                created_at INTEGER NOT NULL,
                UNIQUE(target_kind, target_value, protocol, direction)
            );
            INSERT INTO watchlist_rules (target_kind, target_value, label, protocol, direction, created_at)
            VALUES
                ('exact_domain', 'example.com', 'watched', NULL, NULL, 100),
                ('exact_domain', 'example.com', 'ignored', NULL, NULL, 200);",
        )
        .unwrap();
        let storage = Storage {
            conn,
            private: false,
            reports_dir: temp_reports_dir("dedup"),
        };

        storage.migrate().unwrap();

        let rules = storage.list_watchlist_rules().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].label, Label::Ignored);

        let duplicate = storage.add_watchlist_rule(
            &RuleTarget::ExactDomain("example.com".to_string()),
            Label::Trusted,
            None,
            None,
        );
        assert!(duplicate.is_err());

        storage.migrate().unwrap();
        assert_eq!(storage.list_watchlist_rules().unwrap().len(), 1);
    }

    #[test]
    fn migrate_succeeds_on_read_only_connection_once_schema_is_current() {
        let dir = temp_reports_dir("migrate-read-only");
        let db_path = dir.join("magnetar.db");
        let writable = Storage {
            conn: Connection::open(&db_path).unwrap(),
            private: false,
            reports_dir: dir.join("reports"),
        };
        writable.migrate().unwrap();

        let read_only = Storage {
            conn: Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .unwrap(),
            private: false,
            reports_dir: dir.join("reports"),
        };

        read_only.migrate().unwrap();
    }

    #[test]
    fn resolve_db_path_ignores_empty_or_relative_xdg_data_home() {
        use std::ffi::OsStr;
        assert_eq!(
            resolve_db_path(Some(OsStr::new("")), Some(OsStr::new("/home/alice"))).unwrap(),
            PathBuf::from("/home/alice/.local/share/magnetar/magnetar.db")
        );
        assert_eq!(
            resolve_db_path(
                Some(OsStr::new("relative/dir")),
                Some(OsStr::new("/home/alice"))
            )
            .unwrap(),
            PathBuf::from("/home/alice/.local/share/magnetar/magnetar.db")
        );
        assert_eq!(
            resolve_db_path(
                Some(OsStr::new("/data/xdg")),
                Some(OsStr::new("/home/alice"))
            )
            .unwrap(),
            PathBuf::from("/data/xdg/magnetar/magnetar.db")
        );
        assert!(resolve_db_path(Some(OsStr::new("")), None).is_err());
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
