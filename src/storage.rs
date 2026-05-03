use crate::app::{TrafficSnapshot, canonical_domain_group, ip_child_name, ip_group_name};
use crate::attribution::{AttributionSource, EndpointKind};
use crate::format::format_bits_from_bytes;
use crate::packet::IpProtocol;
use rusqlite::{Connection, Row, params};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{fs, io};

const BUCKET_SECONDS: i64 = 60;
const RETENTION_MONTHS: i64 = 13;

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
        self.conn.execute(
            "DELETE FROM traffic_buckets
            WHERE strftime('%Y-%m', bucket_start, 'unixepoch', 'localtime')
                < strftime('%Y-%m', 'now', 'localtime', ?1)",
            params![format!("-{RETENTION_MONTHS} months")],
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
            );",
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

struct ReportSummary {
    period: String,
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
        let total_download = sum_download(domains) + sum_download(ips);
        let total_upload = sum_upload(domains) + sum_upload(ips);
        let days = days_in_month(month)?;

        Ok(Self {
            period: report_period(month, days),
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
    markdown.push_str(&format!(
        "| Total Downloaded | {} |\n",
        format_bits_from_bytes(summary.total_download)
    ));
    markdown.push_str(&format!(
        "| Total Uploaded | {} |\n",
        format_bits_from_bytes(summary.total_upload)
    ));
    markdown.push_str(&format!(
        "| Total Traffic | {} |\n",
        format_bits_from_bytes(summary.total())
    ));
    markdown.push_str(&format!(
        "| Average Daily Download | {} |\n",
        format_bits_from_bytes(summary.average_daily_download)
    ));
    markdown.push_str(&format!(
        "| Average Daily Upload | {} |\n",
        format_bits_from_bytes(summary.average_daily_upload)
    ));
    markdown.push_str(&format!(
        "| Average Daily Traffic | {} |\n",
        format_bits_from_bytes(summary.average_daily_total())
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
            format_bits_from_bytes(row.download_bytes),
            format_bits_from_bytes(row.upload_bytes),
            format_bits_from_bytes(total),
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
            format_bits_from_bytes(value(row)),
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
            format_bits_from_bytes(group.download_bytes),
            format_bits_from_bytes(group.upload_bytes),
            format_bits_from_bytes(group.total_bytes()),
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
                format_bits_from_bytes(row.download_bytes),
                format_bits_from_bytes(row.upload_bytes),
                format_bits_from_bytes(row.download_bytes + row.upload_bytes),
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
            format_bits_from_bytes(row.download_bytes),
            format_bits_from_bytes(row.upload_bytes),
            attribution_note(&row.source),
        ));
    }
}

fn push_usage_notes(markdown: &mut String, domains: &[ReportRow], ips: &[ReportRow]) {
    let domain_groups = grouped_report_rows(domains, "domain");
    if let Some(top_domain) = domain_groups.first() {
        markdown.push_str(&format!(
            "- `{}` is the largest domain group with {} total traffic.\n",
            escape_markdown_table_cell(&top_domain.name),
            format_bits_from_bytes(top_domain.total_bytes()),
        ));
    } else {
        markdown.push_str("- No domain traffic was recorded for this month.\n");
    }

    let all_rows = all_report_rows(domains, ips);
    if let Some(top_upload) = top_by_upload(&all_rows).first() {
        markdown.push_str(&format!(
            "- `{}` is the largest upload contributor with {} uploaded.\n",
            escape_markdown_table_cell(&top_upload.endpoint),
            format_bits_from_bytes(top_upload.upload_bytes),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::TrafficSnapshot;
    use crate::attribution::{Endpoint, EndpointKind};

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
        assert!(report.contains("1.0 Mb"));
        assert!(report.contains("2.0 Mb"));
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

        assert!(markdown.contains("| 1 | 192.0.2.1:443 | 720 b | 90.0% | raw_ip |"));
        assert!(markdown.contains("| 2 | example.com | 80 b | 10.0% | tls_sni |"));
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

        assert!(report.contains("| Total Downloaded | 1.0 Mb |"));
        assert!(report.contains("| Total Uploaded | 2.0 Mb |"));
        assert!(!report.contains("dns_traffic"));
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
