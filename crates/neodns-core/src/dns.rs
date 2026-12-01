//! DNS name and record validation.
//!
//! 0.2 accepts ASCII names only. IDNA conversion is deliberately deferred: a
//! punycode label entered by hand is accepted, Unicode is rejected so the
//! stored value always matches what a DNS server sees.

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::error::{DomainError, Result};

/// Maximum TTL accepted by NeoDNS (one week).
pub const MAX_TTL: u32 = 604_800;
/// Maximum TXT value length, in bytes.
pub const MAX_TXT_BYTES: usize = 4_096;

/// Record types supported by NeoDNS 0.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RecordType {
    /// IPv4 address.
    A,
    /// IPv6 address.
    Aaaa,
    /// Canonical name.
    Cname,
    /// Mail exchange.
    Mx,
    /// Name server.
    Ns,
    /// Service locator.
    Srv,
    /// Free-form text.
    Txt,
}

impl RecordType {
    /// Every supported record type.
    pub const ALL: [Self; 7] = [
        Self::A,
        Self::Aaaa,
        Self::Cname,
        Self::Mx,
        Self::Ns,
        Self::Srv,
        Self::Txt,
    ];

    /// Wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Cname => "CNAME",
            Self::Mx => "MX",
            Self::Ns => "NS",
            Self::Srv => "SRV",
            Self::Txt => "TXT",
        }
    }

    /// Parses a wire representation case-insensitively.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let upper = value.trim().to_ascii_uppercase();
        Self::ALL.into_iter().find(|kind| kind.as_str() == upper)
    }

    /// Whether the type is defined per record (SRV) instead of per name.
    #[must_use]
    pub const fn is_service(self) -> bool {
        matches!(self, Self::Srv)
    }
}

impl std::fmt::Display for RecordType {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Normalized record payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordData {
    /// Normalized rdata.
    pub value: String,
    /// MX or SRV priority.
    pub priority: Option<u16>,
    /// SRV weight.
    pub weight: Option<u16>,
    /// SRV port.
    pub port: Option<u16>,
}

/// A validated record name and payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedRecord {
    /// Relative owner name, `@` for the zone apex.
    pub name: String,
    /// Normalized rdata.
    pub data: RecordData,
}

/// Normalizes and validates an absolute zone name.
pub fn normalize_zone_name(input: &str) -> Result<String> {
    let value = input.trim().trim_end_matches('.').to_ascii_lowercase();
    if value.is_empty() {
        return Err(DomainError::validation("zone name is required"));
    }
    if value.len() > 253 {
        return Err(DomainError::validation(
            "zone name is longer than 253 characters",
        ));
    }
    if value == "@" || value == "*" {
        return Err(DomainError::validation("zone name cannot be @ or *"));
    }
    for label in value.split('.') {
        validate_label(label, false)?;
    }
    Ok(value)
}

/// Normalizes and validates a record owner name relative to its zone.
///
/// `_service` labels are only accepted for SRV records, matching RFC 2782.
pub fn normalize_record_name(input: &str, kind: RecordType) -> Result<String> {
    let value = input.trim().trim_end_matches('.').to_ascii_lowercase();
    if value.is_empty() || value == "." {
        return Ok("@".to_owned());
    }
    if value == "@" {
        return Ok("@".to_owned());
    }
    if value == "*" {
        return Err(DomainError::validation(
            "wildcard records need a suffix, for example *.apps",
        ));
    }
    if value.len() > 253 {
        return Err(DomainError::validation(
            "record name is longer than 253 characters",
        ));
    }
    let labels: Vec<&str> = value.split('.').collect();
    for (index, label) in labels.iter().enumerate() {
        if *label == "*" {
            if index != 0 {
                return Err(DomainError::validation(
                    "wildcard is only allowed as the first label",
                ));
            }
            continue;
        }
        validate_label(label, kind.is_service())?;
    }
    Ok(value)
}

fn validate_label(label: &str, allow_underscore: bool) -> Result<()> {
    if label.is_empty() {
        return Err(DomainError::validation(
            "DNS names cannot contain empty labels",
        ));
    }
    if label.len() > 63 {
        return Err(DomainError::validation(
            "each DNS label is limited to 63 characters",
        ));
    }
    if !label.is_ascii() {
        return Err(DomainError::validation(
            "only ASCII names are supported; use punycode for international names",
        ));
    }
    let bytes = label.as_bytes();
    if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
        return Err(DomainError::validation(
            "DNS labels cannot start or end with a hyphen",
        ));
    }
    for byte in bytes {
        let ok =
            byte.is_ascii_alphanumeric() || *byte == b'-' || (allow_underscore && *byte == b'_');
        if !ok {
            return Err(DomainError::validation(format!(
                "invalid character in DNS label {label:?}"
            )));
        }
    }
    Ok(())
}

fn normalize_hostname(input: &str) -> Result<String> {
    let value = input.trim().trim_end_matches('.').to_ascii_lowercase();
    if value.is_empty() {
        return Err(DomainError::validation("target hostname is required"));
    }
    if value.len() > 253 {
        return Err(DomainError::validation(
            "target hostname is longer than 253 characters",
        ));
    }
    if value == "@" || value == "*" || value.parse::<Ipv4Addr>().is_ok() {
        return Err(DomainError::validation("invalid target hostname"));
    }
    for label in value.split('.') {
        validate_label(label, false)?;
    }
    Ok(value)
}

/// Validates TTL bounds. `None` means "inherit the zone default".
pub fn validate_ttl(ttl: Option<u32>) -> Result<Option<u32>> {
    if ttl.is_some_and(|value| value > MAX_TTL) {
        return Err(DomainError::validation(format!(
            "TTL cannot exceed {MAX_TTL} seconds"
        )));
    }
    Ok(ttl)
}

/// Validates TXT rdata.
///
/// Policy: TXT values are printable text. Every C0 control byte (including CR,
/// LF, CRLF and tab) and DEL is rejected so the value can never introduce a new
/// line, directive or record in a zone file. Quotes and backslashes are allowed;
/// the engine adapters are responsible for escaping them.
pub fn validate_txt(value: &str) -> Result<()> {
    if value.len() > MAX_TXT_BYTES {
        return Err(DomainError::validation(format!(
            "TXT values are limited to {MAX_TXT_BYTES} bytes"
        )));
    }
    if let Some((offset, byte)) = value
        .as_bytes()
        .iter()
        .copied()
        .enumerate()
        .find(|(_, byte)| *byte < 0x20 || *byte == 0x7f)
    {
        return Err(DomainError::validation(format!(
            "TXT values cannot contain control characters (byte 0x{byte:02x} at offset {offset})"
        )));
    }
    Ok(())
}

/// Validates and normalizes the owner name and rdata of a record.
pub fn validate_record(
    kind: RecordType,
    name: &str,
    value: &str,
    priority: Option<u16>,
    weight: Option<u16>,
    port: Option<u16>,
) -> Result<ValidatedRecord> {
    let name = normalize_record_name(name, kind)?;
    let raw = if kind == RecordType::Txt {
        value
    } else {
        value.trim()
    };
    if raw.trim().is_empty() {
        return Err(DomainError::validation("record value is required"));
    }
    let data = match kind {
        RecordType::A => {
            let address: Ipv4Addr = raw
                .parse()
                .map_err(|_| DomainError::validation("A records need a valid IPv4 address"))?;
            RecordData {
                value: address.to_string(),
                priority: None,
                weight: None,
                port: None,
            }
        }
        RecordType::Aaaa => {
            let address: Ipv6Addr = raw
                .parse()
                .map_err(|_| DomainError::validation("AAAA records need a valid IPv6 address"))?;
            RecordData {
                value: address.to_string(),
                priority: None,
                weight: None,
                port: None,
            }
        }
        RecordType::Cname => {
            if name == "@" {
                return Err(DomainError::validation(
                    "a CNAME cannot live at the zone apex",
                ));
            }
            RecordData {
                value: normalize_hostname(raw)?,
                priority: None,
                weight: None,
                port: None,
            }
        }
        RecordType::Ns => RecordData {
            value: normalize_hostname(raw)?,
            priority: None,
            weight: None,
            port: None,
        },
        RecordType::Mx => RecordData {
            value: normalize_hostname(raw)?,
            priority: Some(
                priority.ok_or_else(|| DomainError::validation("MX records need a priority"))?,
            ),
            weight: None,
            port: None,
        },
        RecordType::Srv => RecordData {
            value: normalize_hostname(raw)?,
            priority: Some(
                priority.ok_or_else(|| DomainError::validation("SRV records need a priority"))?,
            ),
            weight: Some(
                weight.ok_or_else(|| DomainError::validation("SRV records need a weight"))?,
            ),
            port: Some(port.ok_or_else(|| DomainError::validation("SRV records need a port"))?),
        },
        RecordType::Txt => {
            validate_txt(raw)?;
            RecordData {
                value: raw.to_owned(),
                priority: None,
                weight: None,
                port: None,
            }
        }
    };
    Ok(ValidatedRecord { name, data })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zone_names_are_normalized() {
        assert_eq!(normalize_zone_name(" Home.Arpa. ").unwrap(), "home.arpa");
        assert!(normalize_zone_name("").is_err());
        assert!(normalize_zone_name("bad..arpa").is_err());
        assert!(normalize_zone_name("-bad.arpa").is_err());
        assert!(normalize_zone_name("münchen.arpa").is_err());
        assert!(normalize_zone_name(&"a".repeat(64)).is_err());
    }

    #[test]
    fn record_names_follow_type_rules() {
        assert_eq!(normalize_record_name("", RecordType::A).unwrap(), "@");
        assert_eq!(normalize_record_name("@", RecordType::A).unwrap(), "@");
        assert_eq!(
            normalize_record_name("WWW.Apps.", RecordType::A).unwrap(),
            "www.apps"
        );
        assert_eq!(
            normalize_record_name("*.apps", RecordType::Cname).unwrap(),
            "*.apps"
        );
        assert!(normalize_record_name("*", RecordType::A).is_err());
        assert!(normalize_record_name("a.*.b", RecordType::A).is_err());
        assert!(normalize_record_name("_http._tcp", RecordType::A).is_err());
        assert_eq!(
            normalize_record_name("_http._tcp", RecordType::Srv).unwrap(),
            "_http._tcp"
        );
    }

    #[test]
    fn record_values_are_canonical() {
        let record =
            validate_record(RecordType::A, "www", " 192.0.2.10 ", None, None, None).unwrap();
        assert_eq!(record.data.value, "192.0.2.10");
        let record =
            validate_record(RecordType::Aaaa, "www", "2001:db8::1", None, None, None).unwrap();
        assert_eq!(record.data.value, "2001:db8::1");
        assert!(validate_record(RecordType::A, "www", "300.1.1.1", None, None, None).is_err());
        assert!(
            validate_record(RecordType::Cname, "@", "target.example", None, None, None).is_err()
        );
        assert!(
            validate_record(RecordType::Cname, "www", "target.example", None, None, None).is_ok()
        );
        assert!(validate_record(RecordType::Mx, "@", "mail.example", None, None, None).is_err());
        assert!(validate_record(RecordType::Mx, "@", "mail.example", Some(10), None, None).is_ok());
        assert!(
            validate_record(
                RecordType::Srv,
                "_http._tcp",
                "host.example",
                Some(0),
                Some(5),
                None
            )
            .is_err()
        );
        let srv = validate_record(
            RecordType::Srv,
            "_http._tcp",
            "host.example",
            Some(0),
            Some(5),
            Some(443),
        )
        .unwrap();
        assert_eq!(srv.data.port, Some(443));
    }

    #[test]
    fn txt_and_ttl_limits_are_enforced() {
        assert!(validate_record(RecordType::Txt, "txt", "hello world", None, None, None).is_ok());
        assert!(
            validate_record(
                RecordType::Txt,
                "txt",
                &"x".repeat(MAX_TXT_BYTES + 1),
                None,
                None,
                None
            )
            .is_err()
        );
        assert!(validate_ttl(Some(MAX_TTL)).is_ok());
        assert!(validate_ttl(Some(MAX_TTL + 1)).is_err());
        assert!(validate_ttl(None).is_ok());
    }

    #[test]
    fn txt_rejects_control_characters_and_line_breaks() {
        for value in [
            "line\rbreak",
            "line\nbreak",
            "line\r\nbreak",
            "col\tumn",
            "nul\0byte",
            "escape\u{1b}[31m",
        ] {
            assert!(
                validate_record(RecordType::Txt, "txt", value, None, None, None).is_err(),
                "{value:?} should be rejected"
            );
        }
        assert!(validate_record(RecordType::Txt, "txt", "", None, None, None).is_err());
        assert!(validate_record(RecordType::Txt, "txt", "   ", None, None, None).is_err());
    }

    #[test]
    fn txt_allows_quotes_backslashes_and_boundaries() {
        for value in [
            "hello world",
            "say \"hi\"",
            "back\\slash",
            "ñandú",
            &"x".repeat(MAX_TXT_BYTES),
        ] {
            assert!(
                validate_record(RecordType::Txt, "txt", value, None, None, None).is_ok(),
                "{value:?} should be accepted"
            );
        }
    }

    #[test]
    fn txt_injection_is_rejected_before_the_adapter() {
        let value = "ok\"\n@ IN A 203.0.113.7\n;";
        assert!(validate_record(RecordType::Txt, "txt", value, None, None, None).is_err());
    }

    #[test]
    fn record_type_roundtrip() {
        for kind in RecordType::ALL {
            assert_eq!(RecordType::parse(kind.as_str()), Some(kind));
        }
        assert_eq!(RecordType::parse("aaaa"), Some(RecordType::Aaaa));
        assert_eq!(RecordType::parse("SOA"), None);
    }
}
