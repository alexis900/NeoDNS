//! DNS name and record validation.
//!
//! 0.2 accepts ASCII names only. IDNA conversion is deliberately deferred: a
//! punycode label entered by hand is accepted, Unicode is rejected so the
//! stored value always matches what a DNS server sees.

mod types;
mod validation;

pub use types::{MAX_TTL, MAX_TXT_BYTES, RecordData, RecordType, ValidatedRecord};
pub use validation::{
    normalize_record_name, normalize_zone_name, validate_record, validate_ttl, validate_txt,
};
