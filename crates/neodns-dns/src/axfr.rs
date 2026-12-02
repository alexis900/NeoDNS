//! Typed AXFR records and semantic comparison.
//!
//! Textual AXFR output is parsed into normalized records so equivalent DNS
//! presentations compare equal without hiding real differences.

use std::fmt::Write as _;

use neodns_core::{RecordType, SnapshotZone};

/// A DNS record with semantically normalized fields.
///
/// Textual AXFR output is parsed into this type so equivalent representations
/// (IPv6 compression, name case, TXT quoting) compare equal without hiding
/// real differences in owner, TTL, type or RDATA.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ZoneRecord {
    /// Owner name, lowercase and without a trailing dot.
    pub name: String,
    /// Record TTL in seconds.
    pub ttl: u32,
    /// Record class; NeoDNS only publishes `IN`.
    pub class: String,
    /// Upper-case record type.
    pub record_type: String,
    /// Semantically normalized RDATA.
    pub rdata: ZoneRdata,
}

/// Typed RDATA for the record types NeoDNS publishes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ZoneRdata {
    /// IPv4 address.
    A(std::net::Ipv4Addr),
    /// IPv6 address.
    Aaaa(std::net::Ipv6Addr),
    /// A single domain name (NS, CNAME, PTR).
    Name(String),
    /// MX preference and exchange.
    Mx(u16, String),
    /// SRV priority, weight, port and target.
    Srv(u16, u16, u16, String),
    /// SOA fields.
    Soa {
        /// Primary name server.
        mname: String,
        /// Responsible mailbox.
        rname: String,
        /// Zone serial.
        serial: u32,
        /// Refresh interval.
        refresh: u32,
        /// Retry interval.
        retry: u32,
        /// Expire interval.
        expire: u32,
        /// Negative TTL.
        minimum: u32,
    },
    /// TXT character-strings, preserving segment boundaries.
    Txt(Vec<Vec<u8>>),
    /// CAA flags, tag and value.
    Caa {
        /// CAA flags.
        flags: u8,
        /// CAA tag, lowercase.
        tag: String,
        /// CAA value bytes.
        value: Vec<u8>,
    },
    /// DS key tag, algorithm, digest type and digest.
    Ds {
        /// Key tag.
        key_tag: u16,
        /// Algorithm.
        algorithm: u8,
        /// Digest type.
        digest_type: u8,
        /// Lower-case hex digest.
        digest: String,
    },
    /// SSHFP algorithm, fingerprint type and fingerprint.
    Sshfp {
        /// Algorithm.
        algorithm: u8,
        /// Fingerprint type.
        fingerprint_type: u8,
        /// Lower-case hex fingerprint.
        fingerprint: String,
    },
    /// TLSA usage, selector, matching type and certificate association.
    Tlsa {
        /// Certificate usage.
        usage: u8,
        /// Selector.
        selector: u8,
        /// Matching type.
        matching_type: u8,
        /// Lower-case hex association data.
        certificate: String,
    },
}

impl ZoneRecord {
    /// Presentation-format representation, used by diagnostics and tests.
    #[must_use]
    pub fn to_zone_line(&self) -> String {
        let name = if self.name == "." {
            ".".to_owned()
        } else {
            format!("{}.", self.name)
        };
        let rdata = match &self.rdata {
            ZoneRdata::A(address) => address.to_string(),
            ZoneRdata::Aaaa(address) => address.to_string(),
            ZoneRdata::Name(target) => format!("{target}."),
            ZoneRdata::Mx(priority, exchange) => format!("{priority} {exchange}."),
            ZoneRdata::Srv(priority, weight, port, target) => {
                format!("{priority} {weight} {port} {target}.")
            }
            ZoneRdata::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => format!("{mname}. {rname}. {serial} {refresh} {retry} {expire} {minimum}"),
            ZoneRdata::Txt(segments) => segments
                .iter()
                .map(|segment| quote_bytes(segment))
                .collect::<Vec<_>>()
                .join(" "),
            ZoneRdata::Caa { flags, tag, value } => {
                format!("{flags} {tag} {}", quote_bytes(value))
            }
            ZoneRdata::Ds {
                key_tag,
                algorithm,
                digest_type,
                digest,
            } => format!("{key_tag} {algorithm} {digest_type} {digest}"),
            ZoneRdata::Sshfp {
                algorithm,
                fingerprint_type,
                fingerprint,
            } => format!("{algorithm} {fingerprint_type} {fingerprint}"),
            ZoneRdata::Tlsa {
                usage,
                selector,
                matching_type,
                certificate,
            } => format!("{usage} {selector} {matching_type} {certificate}"),
        };
        format!(
            "{name} {} {} {} {rdata}",
            self.ttl, self.class, self.record_type
        )
    }
}

impl std::fmt::Display for ZoneRecord {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.to_zone_line())
    }
}

fn quote_bytes(value: &[u8]) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for &byte in value {
        match byte {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(char::from(byte)),
            _ => {
                write!(&mut out, "\\{byte:03}").expect("write to string");
            }
        }
    }
    out.push('"');
    out
}

#[derive(Debug, Clone)]
enum Token {
    Bare(String),
    Quoted(Vec<u8>),
}

impl Token {
    fn bare(self) -> Result<String, String> {
        match self {
            Self::Bare(value) => Ok(value),
            Self::Quoted(_) => Err("expected an unquoted token".to_owned()),
        }
    }

    fn text(self) -> Vec<u8> {
        match self {
            Self::Bare(value) => value.into_bytes(),
            Self::Quoted(value) => value,
        }
    }
}

fn tokenize(line: &str) -> Result<Vec<Token>, String> {
    let mut tokens = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(character) = chars.next() {
        if character.is_whitespace() {
            continue;
        }
        if character == '"' {
            let mut value = Vec::new();
            loop {
                match chars.next() {
                    Some('"') => break,
                    Some('\\') => match chars.next() {
                        Some(digit @ '0'..='9') => {
                            let two: String = std::iter::once(digit)
                                .chain(chars.next())
                                .chain(chars.next())
                                .collect();
                            if two.len() != 3 {
                                return Err("truncated decimal escape".to_owned());
                            }
                            let byte = two
                                .parse::<u8>()
                                .map_err(|_| "invalid decimal escape".to_owned())?;
                            value.push(byte);
                        }
                        Some(escaped) => value.extend(escaped.to_string().as_bytes()),
                        None => return Err("unterminated escape".to_owned()),
                    },
                    Some(other) => {
                        let mut buffer = [0u8; 4];
                        value.extend(other.encode_utf8(&mut buffer).as_bytes());
                    }
                    None => return Err("unterminated quoted string".to_owned()),
                }
            }
            tokens.push(Token::Quoted(value));
            continue;
        }
        let mut value = String::new();
        value.push(character);
        while let Some(next) = chars.peek() {
            if next.is_whitespace() {
                break;
            }
            value.push(chars.next().expect("peeked character"));
        }
        tokens.push(Token::Bare(value));
    }
    Ok(tokens)
}

fn normalize_name(value: &str) -> String {
    if value == "." {
        return ".".to_owned();
    }
    value.trim_end_matches('.').to_ascii_lowercase()
}

fn parse_u8(value: &str, field: &str) -> Result<u8, String> {
    value
        .parse()
        .map_err(|_| format!("invalid {field}: {value:?}"))
}

fn parse_u16(value: &str, field: &str) -> Result<u16, String> {
    value
        .parse()
        .map_err(|_| format!("invalid {field}: {value:?}"))
}

fn parse_u32(value: &str, field: &str) -> Result<u32, String> {
    value
        .parse()
        .map_err(|_| format!("invalid {field}: {value:?}"))
}

fn parse_hex(value: &str) -> Result<String, String> {
    let value = value.to_ascii_lowercase();
    if !value.len().is_multiple_of(2) || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("invalid hex value: {value:?}"));
    }
    Ok(value)
}

fn require_fields(tokens: &[Token], expected: usize, record_type: &str) -> Result<(), String> {
    if tokens.len() != expected {
        return Err(format!(
            "{record_type} needs {expected} RDATA fields, got {}",
            tokens.len()
        ));
    }
    Ok(())
}

fn hex_fields(tokens: &[Token], skip: usize, record_type: &str) -> Result<String, String> {
    if tokens.len() <= skip {
        return Err(format!("{record_type} has no hex data"));
    }
    let mut value = String::new();
    for token in &tokens[skip..] {
        value.push_str(&token.clone().bare()?);
    }
    parse_hex(&value)
}

impl ZoneRecord {
    /// Parses one `dig` AXFR answer line.
    #[allow(clippy::too_many_lines)]
    pub fn parse_axfr_line(line: &str) -> Result<Self, String> {
        let tokens = tokenize(line)?;
        if tokens.len() < 5 {
            return Err(format!("record has too few fields: {line:?}"));
        }
        let mut tokens = tokens.into_iter();
        let name = normalize_name(
            &tokens
                .next()
                .ok_or_else(|| "missing owner".to_owned())?
                .bare()?,
        );
        let ttl = parse_u32(
            &tokens
                .next()
                .ok_or_else(|| "missing TTL".to_owned())?
                .bare()?,
            "TTL",
        )?;
        let class = tokens
            .next()
            .ok_or_else(|| "missing class".to_owned())?
            .bare()?
            .to_ascii_uppercase();
        if class != "IN" {
            return Err(format!("unsupported class {class:?}"));
        }
        let record_type = tokens
            .next()
            .ok_or_else(|| "missing type".to_owned())?
            .bare()?
            .to_ascii_uppercase();
        let rest: Vec<Token> = tokens.collect();
        let rdata = match record_type.as_str() {
            "A" => {
                require_fields(&rest, 1, "A")?;
                ZoneRdata::A(
                    rest.first()
                        .ok_or_else(|| "missing IPv4".to_owned())?
                        .clone()
                        .bare()?
                        .parse()
                        .map_err(|_| "invalid IPv4 address".to_owned())?,
                )
            }
            "AAAA" => {
                require_fields(&rest, 1, "AAAA")?;
                ZoneRdata::Aaaa(
                    rest.first()
                        .ok_or_else(|| "missing IPv6".to_owned())?
                        .clone()
                        .bare()?
                        .parse()
                        .map_err(|_| "invalid IPv6 address".to_owned())?,
                )
            }
            "NS" | "CNAME" | "PTR" => {
                require_fields(&rest, 1, &record_type)?;
                ZoneRdata::Name(normalize_name(
                    &rest
                        .first()
                        .ok_or_else(|| "missing target name".to_owned())?
                        .clone()
                        .bare()?,
                ))
            }
            "MX" => {
                require_fields(&rest, 2, "MX")?;
                ZoneRdata::Mx(
                    parse_u16(
                        &rest
                            .first()
                            .ok_or_else(|| "missing MX priority".to_owned())?
                            .clone()
                            .bare()?,
                        "MX priority",
                    )?,
                    normalize_name(
                        &rest
                            .get(1)
                            .ok_or_else(|| "missing MX exchange".to_owned())?
                            .clone()
                            .bare()?,
                    ),
                )
            }
            "SRV" => {
                require_fields(&rest, 4, "SRV")?;
                ZoneRdata::Srv(
                    parse_u16(
                        &rest
                            .first()
                            .ok_or_else(|| "missing SRV priority".to_owned())?
                            .clone()
                            .bare()?,
                        "SRV priority",
                    )?,
                    parse_u16(
                        &rest
                            .get(1)
                            .ok_or_else(|| "missing SRV weight".to_owned())?
                            .clone()
                            .bare()?,
                        "SRV weight",
                    )?,
                    parse_u16(
                        &rest
                            .get(2)
                            .ok_or_else(|| "missing SRV port".to_owned())?
                            .clone()
                            .bare()?,
                        "SRV port",
                    )?,
                    normalize_name(
                        &rest
                            .get(3)
                            .ok_or_else(|| "missing SRV target".to_owned())?
                            .clone()
                            .bare()?,
                    ),
                )
            }
            "SOA" => {
                require_fields(&rest, 7, "SOA")?;
                ZoneRdata::Soa {
                    mname: normalize_name(
                        &rest
                            .first()
                            .ok_or_else(|| "missing SOA mname".to_owned())?
                            .clone()
                            .bare()?,
                    ),
                    rname: normalize_name(
                        &rest
                            .get(1)
                            .ok_or_else(|| "missing SOA rname".to_owned())?
                            .clone()
                            .bare()?,
                    ),
                    serial: parse_u32(
                        &rest
                            .get(2)
                            .ok_or_else(|| "missing SOA serial".to_owned())?
                            .clone()
                            .bare()?,
                        "SOA serial",
                    )?,
                    refresh: parse_u32(
                        &rest
                            .get(3)
                            .ok_or_else(|| "missing SOA refresh".to_owned())?
                            .clone()
                            .bare()?,
                        "SOA refresh",
                    )?,
                    retry: parse_u32(
                        &rest
                            .get(4)
                            .ok_or_else(|| "missing SOA retry".to_owned())?
                            .clone()
                            .bare()?,
                        "SOA retry",
                    )?,
                    expire: parse_u32(
                        &rest
                            .get(5)
                            .ok_or_else(|| "missing SOA expire".to_owned())?
                            .clone()
                            .bare()?,
                        "SOA expire",
                    )?,
                    minimum: parse_u32(
                        &rest
                            .get(6)
                            .ok_or_else(|| "missing SOA minimum".to_owned())?
                            .clone()
                            .bare()?,
                        "SOA minimum",
                    )?,
                }
            }
            "TXT" => {
                let mut segments = Vec::new();
                for token in &rest {
                    let Token::Quoted(value) = token else {
                        return Err("TXT fields must be quoted".to_owned());
                    };
                    segments.push(value.clone());
                }
                if segments.is_empty() {
                    return Err("TXT has no character-strings".to_owned());
                }
                ZoneRdata::Txt(segments)
            }
            "CAA" => {
                require_fields(&rest, 3, "CAA")?;
                let flags = parse_u8(
                    &rest
                        .first()
                        .ok_or_else(|| "missing CAA flags".to_owned())?
                        .clone()
                        .bare()?,
                    "CAA flags",
                )?;
                let tag = rest
                    .get(1)
                    .ok_or_else(|| "missing CAA tag".to_owned())?
                    .clone()
                    .bare()?
                    .to_ascii_lowercase();
                let value = rest
                    .get(2)
                    .ok_or_else(|| "missing CAA value".to_owned())?
                    .clone()
                    .text();
                ZoneRdata::Caa { flags, tag, value }
            }
            "DS" => ZoneRdata::Ds {
                key_tag: parse_u16(
                    &rest
                        .first()
                        .ok_or_else(|| "missing DS key tag".to_owned())?
                        .clone()
                        .bare()?,
                    "DS key tag",
                )?,
                algorithm: parse_u8(
                    &rest
                        .get(1)
                        .ok_or_else(|| "missing DS algorithm".to_owned())?
                        .clone()
                        .bare()?,
                    "DS algorithm",
                )?,
                digest_type: parse_u8(
                    &rest
                        .get(2)
                        .ok_or_else(|| "missing DS digest type".to_owned())?
                        .clone()
                        .bare()?,
                    "DS digest type",
                )?,
                digest: hex_fields(&rest, 3, "DS")?,
            },
            "SSHFP" => ZoneRdata::Sshfp {
                algorithm: parse_u8(
                    &rest
                        .first()
                        .ok_or_else(|| "missing SSHFP algorithm".to_owned())?
                        .clone()
                        .bare()?,
                    "SSHFP algorithm",
                )?,
                fingerprint_type: parse_u8(
                    &rest
                        .get(1)
                        .ok_or_else(|| "missing SSHFP type".to_owned())?
                        .clone()
                        .bare()?,
                    "SSHFP fingerprint type",
                )?,
                fingerprint: hex_fields(&rest, 2, "SSHFP")?,
            },
            "TLSA" => ZoneRdata::Tlsa {
                usage: parse_u8(
                    &rest
                        .first()
                        .ok_or_else(|| "missing TLSA usage".to_owned())?
                        .clone()
                        .bare()?,
                    "TLSA usage",
                )?,
                selector: parse_u8(
                    &rest
                        .get(1)
                        .ok_or_else(|| "missing TLSA selector".to_owned())?
                        .clone()
                        .bare()?,
                    "TLSA selector",
                )?,
                matching_type: parse_u8(
                    &rest
                        .get(2)
                        .ok_or_else(|| "missing TLSA matching type".to_owned())?
                        .clone()
                        .bare()?,
                    "TLSA matching type",
                )?,
                certificate: hex_fields(&rest, 3, "TLSA")?,
            },
            other => return Err(format!("unsupported record type {other:?}")),
        };
        Ok(Self {
            name,
            ttl,
            class,
            record_type,
            rdata,
        })
    }
}

fn split_rdata(value: &str, fields: usize) -> Result<Vec<String>, String> {
    let tokens = tokenize(value)?;
    if tokens.len() < fields {
        return Err(format!("rdata has too few fields: {value:?}"));
    }
    let mut values = Vec::new();
    for token in tokens.into_iter().take(fields) {
        values.push(token.bare()?);
    }
    Ok(values)
}

/// Canonical records as BIND should serve them, for AXFR verification.
#[allow(clippy::too_many_lines)]
pub fn canonical_zone_records(
    zone: &SnapshotZone,
    primary_ns: &str,
    admin_email: &str,
) -> Result<Vec<ZoneRecord>, String> {
    let primary_ns = normalize_name(primary_ns);
    let admin_email = normalize_name(admin_email);
    let zone_name = normalize_name(&zone.name);
    let mut records = vec![
        ZoneRecord {
            name: zone_name.clone(),
            ttl: zone.default_ttl,
            class: "IN".to_owned(),
            record_type: "SOA".to_owned(),
            rdata: ZoneRdata::Soa {
                mname: primary_ns.clone(),
                rname: admin_email,
                serial: zone.soa_serial,
                refresh: 3600,
                retry: 600,
                expire: 86400,
                minimum: 300,
            },
        },
        ZoneRecord {
            name: zone_name.clone(),
            ttl: zone.default_ttl,
            class: "IN".to_owned(),
            record_type: "NS".to_owned(),
            rdata: ZoneRdata::Name(primary_ns),
        },
    ];
    for record in &zone.records {
        let owner = if record.name == "@" {
            zone_name.clone()
        } else {
            normalize_name(&format!("{}.{}", record.name, zone_name))
        };
        let record_type = record.record_type.as_str().to_ascii_uppercase();
        let rdata = match record.record_type {
            RecordType::A => ZoneRdata::A(
                record
                    .value
                    .parse()
                    .map_err(|_| format!("invalid IPv4 address {:?}", record.value))?,
            ),
            RecordType::Aaaa => ZoneRdata::Aaaa(
                record
                    .value
                    .parse()
                    .map_err(|_| format!("invalid IPv6 address {:?}", record.value))?,
            ),
            RecordType::Cname | RecordType::Ns | RecordType::Ptr => {
                ZoneRdata::Name(normalize_name(&record.value))
            }
            RecordType::Mx => {
                let values = split_rdata(&record.value, 1)?;
                ZoneRdata::Mx(record.priority.unwrap_or(0), normalize_name(&values[0]))
            }
            RecordType::Srv => ZoneRdata::Srv(
                record.priority.unwrap_or(0),
                record.weight.unwrap_or(0),
                record.port.unwrap_or(0),
                normalize_name(&record.value),
            ),
            RecordType::Txt => {
                let bytes = record.value.as_bytes();
                ZoneRdata::Txt(if bytes.is_empty() {
                    vec![Vec::new()]
                } else {
                    bytes.chunks(255).map(<[u8]>::to_vec).collect()
                })
            }
            RecordType::Caa => {
                let values = split_rdata(&record.value, 2)?;
                let rest = record
                    .value
                    .trim_start()
                    .strip_prefix(&values[0])
                    .and_then(|value| value.trim_start().strip_prefix(&values[1]))
                    .ok_or_else(|| format!("invalid CAA rdata {:?}", record.value))?
                    .trim_start();
                let value = tokenize(rest)?
                    .first()
                    .ok_or_else(|| "missing CAA value".to_owned())?
                    .clone()
                    .text();
                ZoneRdata::Caa {
                    flags: values[0]
                        .parse()
                        .map_err(|_| format!("invalid CAA flags {:?}", values[0]))?,
                    tag: values[1].to_ascii_lowercase(),
                    value,
                }
            }
            RecordType::Ds => {
                let values = split_rdata(&record.value, 4)?;
                ZoneRdata::Ds {
                    key_tag: values[0]
                        .parse()
                        .map_err(|_| format!("invalid DS key tag {:?}", values[0]))?,
                    algorithm: values[1]
                        .parse()
                        .map_err(|_| format!("invalid DS algorithm {:?}", values[1]))?,
                    digest_type: values[2]
                        .parse()
                        .map_err(|_| format!("invalid DS digest type {:?}", values[2]))?,
                    digest: parse_hex(&values[3])?,
                }
            }
            RecordType::Sshfp => {
                let values = split_rdata(&record.value, 3)?;
                ZoneRdata::Sshfp {
                    algorithm: values[0]
                        .parse()
                        .map_err(|_| format!("invalid SSHFP algorithm {:?}", values[0]))?,
                    fingerprint_type: values[1]
                        .parse()
                        .map_err(|_| format!("invalid SSHFP type {:?}", values[1]))?,
                    fingerprint: parse_hex(&values[2])?,
                }
            }
            RecordType::Tlsa => {
                let values = split_rdata(&record.value, 4)?;
                ZoneRdata::Tlsa {
                    usage: values[0]
                        .parse()
                        .map_err(|_| format!("invalid TLSA usage {:?}", values[0]))?,
                    selector: values[1]
                        .parse()
                        .map_err(|_| format!("invalid TLSA selector {:?}", values[1]))?,
                    matching_type: values[2]
                        .parse()
                        .map_err(|_| format!("invalid TLSA matching type {:?}", values[2]))?,
                    certificate: parse_hex(&values[3])?,
                }
            }
        };
        records.push(ZoneRecord {
            name: owner,
            ttl: record.ttl.unwrap_or(zone.default_ttl),
            class: "IN".to_owned(),
            record_type,
            rdata,
        });
    }
    Ok(records)
}
