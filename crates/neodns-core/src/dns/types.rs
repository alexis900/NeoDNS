//! Record type and validated payload types.

use serde::{Deserialize, Serialize};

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
    /// Certificate Authority Authorization.
    Caa,
    /// Canonical name.
    Cname,
    /// Delegation signer.
    Ds,
    /// Mail exchange.
    Mx,
    /// Name server.
    Ns,
    /// Reverse mapping.
    Ptr,
    /// Service locator.
    Srv,
    /// SSH public key fingerprint.
    Sshfp,
    /// TLS certificate association.
    Tlsa,
    /// Free-form text.
    Txt,
}

impl RecordType {
    /// Every supported record type.
    pub const ALL: [Self; 12] = [
        Self::A,
        Self::Aaaa,
        Self::Caa,
        Self::Cname,
        Self::Ds,
        Self::Mx,
        Self::Ns,
        Self::Ptr,
        Self::Srv,
        Self::Sshfp,
        Self::Tlsa,
        Self::Txt,
    ];

    /// Wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Caa => "CAA",
            Self::Cname => "CNAME",
            Self::Ds => "DS",
            Self::Mx => "MX",
            Self::Ns => "NS",
            Self::Ptr => "PTR",
            Self::Srv => "SRV",
            Self::Sshfp => "SSHFP",
            Self::Tlsa => "TLSA",
            Self::Txt => "TXT",
        }
    }

    /// Parses a wire representation case-insensitively.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let upper = value.trim().to_ascii_uppercase();
        Self::ALL.into_iter().find(|kind| kind.as_str() == upper)
    }

    /// Whether the owner name may contain `_service` labels.
    #[must_use]
    pub const fn allows_underscore(self) -> bool {
        matches!(self, Self::Srv | Self::Sshfp | Self::Tlsa)
    }

    /// Human-readable description used by the API and the console.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::A => "IPv4 address",
            Self::Aaaa => "IPv6 address",
            Self::Caa => "Certificate Authority Authorization",
            Self::Cname => "Canonical name",
            Self::Ds => "Delegation signer",
            Self::Mx => "Mail exchange",
            Self::Ns => "Name server",
            Self::Ptr => "Reverse mapping",
            Self::Srv => "Service locator",
            Self::Sshfp => "SSH public key fingerprint",
            Self::Tlsa => "TLS certificate association",
            Self::Txt => "Free-form text",
        }
    }

    /// Whether the editor must collect a priority.
    #[must_use]
    pub const fn uses_priority(self) -> bool {
        matches!(self, Self::Mx | Self::Srv)
    }

    /// Whether the editor must collect a weight.
    #[must_use]
    pub const fn uses_weight(self) -> bool {
        matches!(self, Self::Srv)
    }

    /// Whether the editor must collect a port.
    #[must_use]
    pub const fn uses_port(self) -> bool {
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
