//! Permission catalogue and role matrix for the `neodns` application.
//!
//! Permission keys are OAuth scopes with the same value. NeoID resolves them
//! from organization roles and returns them in the access token and UserInfo.

use serde::{Deserialize, Serialize};

/// A permission declared by the NeoDNS application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    /// List and read zones.
    ZoneRead,
    /// Create, update and delete zones.
    ZoneWrite,
    /// List and read records.
    RecordRead,
    /// Create, update and delete records.
    RecordWrite,
    /// Read application settings.
    SettingsRead,
    /// Change application settings.
    SettingsWrite,
    /// Open the services view and read its basic status.
    ServicesRead,
    /// Read publication state, drift and per-zone results.
    PublicationRead,
    /// Ask the engine agent to reapply the snapshot.
    PublicationRetry,
    /// Freeze, resume and control the engine agent.
    PublicationControl,
    /// Advanced application administration.
    Admin,
}

impl Permission {
    /// Every permission understood by NeoDNS.
    pub const ALL: [Self; 11] = [
        Self::ZoneRead,
        Self::ZoneWrite,
        Self::RecordRead,
        Self::RecordWrite,
        Self::SettingsRead,
        Self::SettingsWrite,
        Self::ServicesRead,
        Self::PublicationRead,
        Self::PublicationRetry,
        Self::PublicationControl,
        Self::Admin,
    ];

    /// Permission key, identical to its OAuth scope.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::ZoneRead => "neodns.zone.read",
            Self::ZoneWrite => "neodns.zone.write",
            Self::RecordRead => "neodns.record.read",
            Self::RecordWrite => "neodns.record.write",
            Self::SettingsRead => "neodns.settings.read",
            Self::SettingsWrite => "neodns.settings.write",
            Self::ServicesRead => "neodns.services.read",
            Self::PublicationRead => "neodns.publication.read",
            Self::PublicationRetry => "neodns.publication.retry",
            Self::PublicationControl => "neodns.publication.control",
            Self::Admin => "neodns.admin",
        }
    }

    /// Parses a permission key exactly. Unknown keys are ignored.
    #[must_use]
    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|permission| permission.key() == key)
    }
}

/// Returns whether the granted keys include `permission`.
#[must_use]
pub fn has_permission(granted: &[String], permission: Permission) -> bool {
    granted.iter().any(|key| key == permission.key())
}

/// Permissions granted by each documented organization role.
///
/// `neodns-admin` builds on `neodns-editor`, which builds on `neodns-viewer`.
/// The effective token permissions are resolved by NeoID; this matrix exists
/// for tests and documentation.
#[must_use]
pub fn role_permissions(role: &str) -> Option<&'static [Permission]> {
    const VIEWER: &[Permission] = &[
        Permission::ZoneRead,
        Permission::RecordRead,
        Permission::SettingsRead,
        Permission::ServicesRead,
        Permission::PublicationRead,
    ];
    const EDITOR: &[Permission] = &[
        Permission::ZoneRead,
        Permission::ZoneWrite,
        Permission::RecordRead,
        Permission::RecordWrite,
        Permission::SettingsRead,
        Permission::ServicesRead,
        Permission::PublicationRead,
    ];
    const ADMIN: &[Permission] = &[
        Permission::ZoneRead,
        Permission::ZoneWrite,
        Permission::RecordRead,
        Permission::RecordWrite,
        Permission::SettingsRead,
        Permission::SettingsWrite,
        Permission::ServicesRead,
        Permission::PublicationRead,
        Permission::PublicationRetry,
        Permission::PublicationControl,
        Permission::Admin,
    ];
    match role {
        "neodns-viewer" => Some(VIEWER),
        "neodns-editor" => Some(EDITOR),
        "neodns-admin" => Some(ADMIN),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_unique_and_parse_back() {
        for permission in Permission::ALL {
            assert_eq!(Permission::from_key(permission.key()), Some(permission));
        }
        let unique: std::collections::BTreeSet<_> =
            Permission::ALL.iter().map(|item| item.key()).collect();
        assert_eq!(unique.len(), Permission::ALL.len());
    }

    #[test]
    fn roles_are_cumulative() {
        let viewer = role_permissions("neodns-viewer").unwrap();
        let editor = role_permissions("neodns-editor").unwrap();
        let admin = role_permissions("neodns-admin").unwrap();
        assert!(viewer.iter().all(|item| editor.contains(item)));
        assert!(editor.iter().all(|item| admin.contains(item)));
        assert!(admin.contains(&Permission::SettingsWrite));
        assert!(admin.contains(&Permission::Admin));
        assert!(role_permissions("unknown").is_none());
    }

    #[test]
    fn unknown_permissions_do_not_match() {
        let granted = vec!["neodns.zone.read".to_owned(), "other.zone.write".to_owned()];
        assert!(has_permission(&granted, Permission::ZoneRead));
        assert!(!has_permission(&granted, Permission::ZoneWrite));
        assert_eq!(Permission::from_key("neodns.zone.delete"), None);
    }
}
