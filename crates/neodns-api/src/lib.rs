//! NeoDNS HTTP API.

pub mod auth;
pub mod dto;
pub mod error;
pub mod openapi;
pub mod preview;
pub mod publications;
pub mod rate_limit;
pub mod records;
pub mod routes;
pub mod service_auth;
pub mod services;
pub mod settings;
pub mod snapshot;
pub mod state;
pub mod system;
pub mod zones;

pub use error::ApiError;
pub use routes::router;
pub use state::{ApiConfig, AppState, ControlOrganization, RateLimitConfig};
