//! Validation harness for NeoDNS against the NeoSDK NeoServer v1 client.
//!
//! NeoDNS keeps its own domain model and storage; this crate compiles its
//! `Zone` type with the optional `neosdk::neoserver` client to validate the
//! cursor, capability, ETag and delegated bearer contract.

use std::sync::Arc;

use neodns_core::Zone;
use neosdk::neoserver::{
    BearerTokenSource, CursorPage, HttpClientConfig, HttpMethod, NeoServerClient, NeoServerConfig,
    PageRequest,
};
use neosdk::{SdkError, SecretString};
use serde_json::json;

struct HostTokenSource(Option<SecretString>);

impl BearerTokenSource for HostTokenSource {
    fn token(&self) -> Option<SecretString> {
        self.0.clone()
    }
}

/// NeoDNS-side consumer for the NeoServer zones capability.
pub struct ZoneConsumer {
    client: NeoServerClient,
}

impl ZoneConsumer {
    /// Builds a NeoServer client using a delegated NeoID access token.
    pub fn new(
        base_url: &str,
        token: SecretString,
        allow_loopback_http: bool,
    ) -> Result<Self, SdkError> {
        let config = NeoServerConfig::new(base_url)
            .with_http(HttpClientConfig {
                allow_loopback_http,
                user_agent_product: "neodns/0.5.1".to_owned(),
                ..HttpClientConfig::default()
            })
            .with_bearer(Arc::new(HostTokenSource(Some(token))));
        Ok(Self {
            client: NeoServerClient::new(config)?,
        })
    }

    /// Underlying SDK client, exposed for diagnostics and tests.
    #[must_use]
    pub fn client(&self) -> &NeoServerClient {
        &self.client
    }

    /// Fetches one page of zones, requiring the `zones` capability v2.
    pub async fn fetch_zones(
        &self,
        cursor: Option<String>,
        limit: u32,
    ) -> Result<CursorPage<Zone>, SdkError> {
        self.client.require_capability("zones", 2).await?;
        self.client
            .get_page(
                "/zones",
                &PageRequest {
                    cursor,
                    limit: Some(limit),
                },
            )
            .await
    }

    /// Fetches the first page of zones and its snapshot ETag for optimistic
    /// concurrency on later mutations.
    pub async fn fetch_zones_with_etag(
        &self,
        limit: u32,
    ) -> Result<(CursorPage<Zone>, Option<String>), SdkError> {
        let page = PageRequest::new().with_limit(limit);
        page.validate(self.client.config().max_page_size)?;
        let response = self
            .client
            .get("/zones")
            .query("limit", limit.to_string())
            .send()
            .await?;
        let etag = response.etag().map(str::to_owned);
        Ok((response.json()?, etag))
    }

    /// Disables a zone using `If-Match` and an idempotency key.
    pub async fn disable_zone(
        &self,
        zone_id: &str,
        etag: &str,
        idempotency_key: &str,
    ) -> Result<(), SdkError> {
        self.client
            .request(HttpMethod::Patch, format!("/zones/{zone_id}"))
            .if_match(etag)
            .idempotency_key(idempotency_key)
            .json(&json!({"enabled": false}))?
            .send()
            .await?;
        Ok(())
    }
}
