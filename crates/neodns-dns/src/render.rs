//! BIND zone rendering and DNS presentation helpers.

use std::fmt::Write as _;

use neodns_core::RecordType;

pub(crate) fn render_record(record: &neodns_core::SnapshotRecord) -> String {
    let name = if record.name == "@" {
        "@"
    } else {
        &record.name
    };
    let ttl = record.ttl.map_or_else(String::new, |ttl| format!("{ttl} "));
    format!(
        "{name} {ttl}IN {} {}\n",
        record.record_type.as_str(),
        record_rdata(record)
    )
}

pub(crate) fn record_rdata(record: &neodns_core::SnapshotRecord) -> String {
    match record.record_type {
        RecordType::Txt => quote_txt(&record.value),
        RecordType::Mx => format!(
            "{} {}",
            record.priority.unwrap_or(0),
            finish_name(record.value.clone())
        ),
        RecordType::Srv => format!(
            "{} {} {} {}",
            record.priority.unwrap_or(0),
            record.weight.unwrap_or(0),
            record.port.unwrap_or(0),
            finish_name(record.value.clone())
        ),
        RecordType::Cname | RecordType::Ns | RecordType::Ptr => finish_name(record.value.clone()),
        RecordType::A
        | RecordType::Aaaa
        | RecordType::Caa
        | RecordType::Ds
        | RecordType::Sshfp
        | RecordType::Tlsa => record.value.clone(),
    }
}

pub(crate) fn finish_name(mut name: String) -> String {
    if !name.ends_with('.') {
        name.push('.');
    }
    name
}

/// Whether `child` is a proper subdomain of `parent`.
pub(crate) fn is_subdomain(child: &str, parent: &str) -> bool {
    child.len() > parent.len()
        && child.ends_with(parent)
        && child.as_bytes()[child.len() - parent.len() - 1] == b'.'
}

/// Quotes TXT rdata as one or more BIND character-strings.
///
/// Backslashes and quotes are escaped, control or non-ASCII bytes become
/// decimal escapes (`\DDD`) and long values are split into chunks of at most
/// 255 decoded bytes, the DNS character-string limit. No byte of the value can
/// terminate the string or start a new record.
pub(crate) fn quote_txt(value: &str) -> String {
    let bytes = value.as_bytes();
    if bytes.is_empty() {
        return "\"\"".to_owned();
    }
    let mut out = String::with_capacity(bytes.len() + 2);
    for (index, chunk) in bytes.chunks(255).enumerate() {
        if index > 0 {
            out.push(' ');
        }
        out.push('"');
        for &byte in chunk {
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
    }
    out
}
