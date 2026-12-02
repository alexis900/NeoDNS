//! Engine-neutral DNS snapshot.
//!
//! The snapshot is the contract between NeoDNS and any DNS engine. It contains
//! only zones and records; it never exposes tables or API details of BIND,
//! PowerDNS or a custom server. The `version` is a content hash so consumers can
//! use it as an ETag and as a reconciliation token.

mod service;
mod types;
mod version;

pub use service::SnapshotService;
pub use types::{Snapshot, SnapshotRecord, SnapshotZone};
pub use version::snapshot_version;
