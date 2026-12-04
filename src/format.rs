use std::time::{Duration, SystemTime};

#[must_use]
#[allow(
    clippy::cast_precision_loss,
    reason = "display values only need three significant digits, which f64 holds exactly"
)]
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;

    while value >= 1000.0 && unit + 1 < UNITS.len() {
        value /= 1000.0;
        unit += 1;
    }

    if unit == 0 {
        format!("{bytes} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[must_use]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "float to u64 saturates at the bounds, and a negative or NaN rate displays as 0"
)]
pub fn format_rate(bytes_per_second: f64) -> String {
    if bytes_per_second == 0.0 {
        return "0".to_string();
    }

    format!("{}/s", format_bytes(bytes_per_second as u64))
}

#[must_use]
pub fn format_age(time: SystemTime) -> String {
    let age = SystemTime::now()
        .duration_since(time)
        .unwrap_or_else(|_| Duration::from_secs(0));

    format_duration_age(age)
}

fn format_duration_age(age: Duration) -> String {
    let seconds = age.as_secs();
    if seconds < 60 {
        format!("{seconds}s")
    } else if seconds < 60 * 60 {
        format!("{}m", seconds / 60)
    } else if seconds < 60 * 60 * 24 {
        format!("{}h", seconds / (60 * 60))
    } else {
        format!("{}d", seconds / (60 * 60 * 24))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_decimal_bytes() {
        assert_eq!(format_bytes(999), "999 B");
        assert_eq!(format_bytes(1_000), "1.0 KB");
        assert_eq!(format_bytes(1_000_000), "1.0 MB");
        assert_eq!(format_bytes(1_000_000_000), "1.0 GB");
    }

    #[test]
    fn formats_rate_as_decimal_bytes_per_second() {
        assert_eq!(format_rate(1_000_000.0), "1.0 MB/s");
    }

    #[test]
    fn formats_zero_rate_without_unit() {
        assert_eq!(format_rate(0.0), "0");
    }

    #[test]
    #[allow(
        clippy::duration_suboptimal_units,
        reason = "Duration::from_hours needs Rust 1.91 and the crate declares no minimum rust-version"
    )]
    fn formats_age_units_from_seconds_to_days() {
        assert_eq!(format_duration_age(Duration::from_secs(59)), "59s");
        assert_eq!(format_duration_age(Duration::from_secs(60)), "1m");
        assert_eq!(format_duration_age(Duration::from_secs(3_599)), "59m");
        assert_eq!(format_duration_age(Duration::from_secs(3_600)), "1h");
        assert_eq!(format_duration_age(Duration::from_secs(86_399)), "23h");
        assert_eq!(format_duration_age(Duration::from_secs(86_400)), "1d");
        assert_eq!(format_duration_age(Duration::from_secs(172_800)), "2d");
    }
}
