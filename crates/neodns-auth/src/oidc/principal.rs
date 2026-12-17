//! UserInfo to principal conversion.

use crate::error::{AuthError, Result};

use super::token::UserInfo;

/// Parses a UserInfo payload into a principal, rejecting a different tenant.
pub fn principal_from_userinfo(
    info: UserInfo,
    expected_organization: Option<&str>,
    expected_organization_id: Option<uuid::Uuid>,
) -> Result<crate::session::Principal> {
    let organization_id: uuid::Uuid = info
        .org_id
        .parse()
        .map_err(|_| AuthError::Oidc("UserInfo organization id is not a UUID".to_owned()))?;
    if let Some(expected) = expected_organization_id
        && organization_id != expected
    {
        return Err(AuthError::Oidc(
            "the token belongs to a different organization".to_owned(),
        ));
    }
    if expected_organization_id.is_none()
        && expected_organization.is_some_and(|expected| info.org != expected)
    {
        return Err(AuthError::Oidc(
            "the token belongs to a different organization".to_owned(),
        ));
    }
    let subject_id = info
        .sub
        .parse()
        .map_err(|_| AuthError::Oidc("UserInfo subject is not a UUID".to_owned()))?;
    Ok(crate::session::Principal {
        subject_id,
        organization_id,
        organization_slug: info.org,
        display_name: info.name,
        email: info.email,
        permissions: info.permissions,
        aal: info.aal.unwrap_or(1),
        amr: info.amr,
    })
}

/// Converts a NeoSDK normalized principal (claims + UserInfo) into NeoDNS's
/// UUID-based principal, applying the same organization checks.
pub(crate) fn principal_from_identity(
    identity: &neosdk::Principal,
    expected_organization: Option<&str>,
    expected_organization_id: Option<uuid::Uuid>,
) -> Result<crate::session::Principal> {
    let info = UserInfo {
        sub: identity.subject.as_str().to_owned(),
        name: identity.profile.name.clone(),
        email: identity.profile.email.clone(),
        org: identity.organization.slug.clone(),
        org_id: identity.organization.id.to_string(),
        permissions: identity.permissions.iter().map(str::to_owned).collect(),
        aal: (identity.assurance.aal > 0).then_some(identity.assurance.aal),
        amr: identity.assurance.amr.clone(),
    };
    principal_from_userinfo(info, expected_organization, expected_organization_id)
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::super::token::UserInfo;
    use super::*;

    fn userinfo(org: &str, org_id: Uuid) -> UserInfo {
        UserInfo {
            sub: Uuid::now_v7().to_string(),
            name: None,
            email: None,
            org: org.to_owned(),
            org_id: org_id.to_string(),
            permissions: Vec::new(),
            aal: Some(2),
            amr: Vec::new(),
        }
    }

    #[test]
    fn organization_id_is_authoritative_over_the_slug() {
        let organization_id = Uuid::now_v7();
        let principal = principal_from_userinfo(
            userinfo("renamed", organization_id),
            Some("old-slug"),
            Some(organization_id),
        )
        .expect("the stable id matches");
        assert_eq!(principal.organization_id, organization_id);
    }

    #[test]
    fn a_different_organization_id_is_rejected() {
        let expected = Uuid::now_v7();
        let error = principal_from_userinfo(
            userinfo("homelab", Uuid::now_v7()),
            Some("homelab"),
            Some(expected),
        )
        .expect_err("a different id must be rejected");
        assert!(error.to_string().contains("different organization"));
    }

    #[test]
    fn slug_is_only_used_as_a_legacy_fallback() {
        let organization_id = Uuid::now_v7();
        principal_from_userinfo(userinfo("homelab", organization_id), Some("homelab"), None)
            .expect("legacy slug match");
        assert!(
            principal_from_userinfo(userinfo("other", organization_id), Some("homelab"), None)
                .is_err()
        );
    }
}
