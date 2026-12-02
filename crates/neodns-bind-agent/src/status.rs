//! Periodic BIND status collection for the control plane.

use chrono::{DateTime, NaiveDateTime, Utc};
use neodns_core::{EngineStatusReport, EngineZoneStatus};
use neodns_dns::FilePublisher;

use crate::bind::{command_output, parse_serial, rndc};
use crate::config::AgentConfig;

/// Maximum characters of raw `rndc status` kept in the report.
const MAX_RAW: usize = 4000;

/// Collects the engine version and the serial served per zone.
///
/// Failures are reported as missing fields; status collection never blocks a
/// publication and never returns an error.
pub(crate) async fn collect(publisher: &FilePublisher, agent: &AgentConfig) -> EngineStatusReport {
    let mut report = EngineStatusReport {
        collected_at: Utc::now(),
        version: None,
        raw: None,
        uptime_seconds: None,
        last_reload_at: None,
        zones: Vec::new(),
    };
    if let Ok(output) = rndc(agent, &["status"]).await
        && output.status.success()
    {
        let text = command_output(&output);
        report.version = text.lines().find_map(|line| {
            line.trim()
                .strip_prefix("version:")
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        });
        report.uptime_seconds = parse_uptime(&text);
        report.last_reload_at = parse_last_configured(&text);
        report.raw = Some(truncate(&text, MAX_RAW));
    }
    if let Ok(Some(snapshot)) = publisher.active_snapshot() {
        for zone in snapshot.zones {
            let serial = match rndc(agent, &["zonestatus", &zone.name]).await {
                Ok(output) if output.status.success() => parse_serial(&command_output(&output)),
                _ => None,
            };
            report.zones.push(EngineZoneStatus {
                name: zone.name,
                serial,
            });
        }
    }
    report
}

fn parse_uptime(text: &str) -> Option<u64> {
    let value = text
        .lines()
        .find_map(|line| line.trim().strip_prefix("uptime:"))?
        .trim();
    let mut total = 0_u64;
    let mut pending: Option<u64> = None;
    let mut seen_unit = false;
    for token in value.split_whitespace() {
        if let Ok(number) = token.parse::<u64>() {
            pending = Some(number);
            continue;
        }
        let Some(number) = pending.take() else {
            continue;
        };
        let multiplier = match token.trim_end_matches('s') {
            "year" => 31_536_000,
            "day" => 86_400,
            "hour" => 3_600,
            "minute" => 60,
            "second" => 1,
            _ => continue,
        };
        total = total.saturating_add(number.saturating_mul(multiplier));
        seen_unit = true;
    }
    seen_unit.then_some(total)
}

fn parse_last_configured(text: &str) -> Option<DateTime<Utc>> {
    let value = text
        .lines()
        .find_map(|line| line.trim().strip_prefix("last configured:"))?
        .trim();
    DateTime::parse_from_rfc2822(value)
        .ok()
        .map(|date| date.with_timezone(&Utc))
        .or_else(|| {
            DateTime::parse_from_rfc3339(value)
                .ok()
                .map(|date| date.with_timezone(&Utc))
        })
        .or_else(|| {
            NaiveDateTime::parse_from_str(value, "%d-%b-%Y %H:%M:%S")
                .ok()
                .map(|value| value.and_utc())
        })
}

fn truncate(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_uptime_and_last_reload() {
        let text = "version: BIND 9.20.0\nuptime: 1 day 2 hours 3 minutes 4 seconds\nlast configured: Wed, 02 Dec 2026 12:34:56 GMT\n";
        assert_eq!(parse_uptime(text), Some(93_784));
        let last = parse_last_configured(text).expect("last configured");
        assert_eq!(last.to_rfc3339(), "2026-12-02T12:34:56+00:00");
    }

    #[test]
    fn missing_status_fields_are_none() {
        assert_eq!(parse_uptime("version: BIND\n"), None);
        assert_eq!(parse_last_configured("version: BIND\n"), None);
    }

    #[test]
    fn truncation_is_character_safe() {
        assert_eq!(truncate("añbcd", 2), "añ");
        assert_eq!(truncate("abc", 10), "abc");
    }
}
