//! NeoDNS server binary.

mod config;

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use config::Config;
use neodns_api::{ApiConfig, AppState, router};
use neodns_auth::{
    LoginService, OidcClient, OidcSettings, SecretCipher, SessionService, SessionSettings,
};
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("neodns-server: {error:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    let command = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "serve".to_owned());
    match command.as_str() {
        "serve" => serve().await,
        "migrate" => migrate().await,
        "cleanup" => cleanup().await,
        "audit" => audit_command().await,
        "keygen" => {
            keygen();
            Ok(())
        }
        "openapi" => {
            println!(
                "{}",
                neodns_api::openapi::json().context("cannot render OpenAPI")?
            );
            Ok(())
        }
        other => anyhow::bail!(
            "unknown command {other:?}; expected serve, migrate, cleanup, audit, keygen or openapi"
        ),
    }
}

fn load_config() -> Result<Config> {
    let path = std::env::var("NEO_DNS_CONFIG").unwrap_or_else(|_| "neodns.toml".to_owned());
    Config::load(&path).with_context(|| format!("invalid configuration at {path}"))
}

fn init_tracing(filter: &str) {
    let env_filter = EnvFilter::try_new(filter)
        .unwrap_or_else(|_| EnvFilter::new("neodns=info,tower_http=info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .try_init();
}

async fn connect(config: &Config) -> Result<sqlx::PgPool> {
    PgPoolOptions::new()
        .max_connections(config.database.max_connections)
        .connect(&config.database.url)
        .await
        .context("cannot connect to PostgreSQL")
}

async fn serve() -> Result<()> {
    let config = load_config()?;
    init_tracing(&config.logging.filter);
    let pool = connect(&config).await?;
    ensure_migrated(&pool).await?;
    neodns_core::audit::ensure_chain(&pool)
        .await
        .context("cannot ensure the audit hash chain")?;
    let cipher =
        SecretCipher::new(&config.session_key()?).context("invalid session encryption key")?;
    let oidc = Arc::new(
        OidcClient::discover(OidcSettings {
            issuer: config.oidc.issuer.clone(),
            client_id: config.oidc.client_id.clone(),
            client_secret: config.client_secret()?,
            redirect_uri: config.oidc.redirect_uri.clone(),
            post_logout_redirect_uri: config.oidc.post_logout_redirect_uri.clone(),
            organization: config.oidc.organization.clone(),
            organization_id: config.oidc_organization_id()?,
            scopes: config.oidc.scopes.clone(),
            end_session_endpoint: config.oidc.end_session_endpoint.clone(),
            revocation_endpoint: config.oidc.revocation_endpoint.clone(),
        })
        .await
        .context("cannot discover the NeoID OpenID configuration")?,
    );
    let sessions = Arc::new(SessionService::new(
        pool.clone(),
        cipher.clone(),
        Some(oidc.clone()),
        SessionSettings {
            ttl: chrono::Duration::hours(config.sessions.ttl_hours),
            revalidate_after: chrono::Duration::seconds(config.sessions.revalidate_seconds),
        },
    ));
    let login = Arc::new(LoginService::new(pool.clone(), cipher, oidc));
    let api_config: ApiConfig = config.api_config()?;
    let state = AppState::new(pool, api_config, sessions, Some(login));
    let app = router(state);
    let listener = TcpListener::bind(&config.server.bind)
        .await
        .with_context(|| format!("cannot bind {}", config.server.bind))?;
    tracing::info!(
        address = %config.server.bind,
        public_url = %config.server.public_url,
        "NeoDNS listening"
    );
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .context("HTTP server failed")
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %error, "cannot listen for Ctrl-C");
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(error) => tracing::error!(error = %error, "cannot listen for SIGTERM"),
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    tracing::info!("shutdown signal received");
}

async fn migrate() -> Result<()> {
    let config = load_config()?;
    init_tracing(&config.logging.filter);
    let pool = connect(&config).await?;
    MIGRATOR.run(&pool).await.context("migration failed")?;
    neodns_core::audit::ensure_chain(&pool)
        .await
        .context("cannot ensure the audit hash chain")?;
    tracing::info!("migrations applied");
    Ok(())
}

async fn audit_command() -> Result<()> {
    let subcommand = std::env::args().nth(2).unwrap_or_default();
    if subcommand != "verify" {
        anyhow::bail!("usage: neodns-server audit verify");
    }
    let config = load_config()?;
    let pool = connect(&config).await?;
    ensure_migrated(&pool).await?;
    let report = neodns_core::audit::verify(&pool)
        .await
        .context("cannot verify the audit chain")?;
    if report.valid {
        println!("audit chain valid: {} events", report.events);
        Ok(())
    } else {
        anyhow::bail!(
            "audit chain INVALID at event {:?} after {} verified events",
            report.first_invalid,
            report.events
        )
    }
}

async fn ensure_migrated(pool: &sqlx::PgPool) -> Result<()> {
    let latest = MIGRATOR
        .iter()
        .map(|migration| migration.version)
        .max()
        .unwrap_or(0);
    let applied = sqlx::query_scalar::<_, Option<i64>>(
        "SELECT max(version) FROM _sqlx_migrations WHERE success",
    )
    .fetch_one(pool)
    .await
    .context("database is not initialized; run `neodns-server migrate`")?;
    match applied {
        Some(version) if version >= latest => Ok(()),
        _ => anyhow::bail!(
            "database schema is outdated (latest migration {latest}); run `neodns-server migrate`"
        ),
    }
}

async fn cleanup() -> Result<()> {
    let config = load_config()?;
    init_tracing(&config.logging.filter);
    let pool = connect(&config).await?;
    let login = sqlx::query("DELETE FROM login_requests WHERE expires_at < now()")
        .execute(&pool)
        .await?;
    let sessions = sqlx::query(
        "DELETE FROM auth_sessions
          WHERE expires_at < now() - interval '7 days'
             OR (revoked_at IS NOT NULL AND revoked_at < now() - interval '7 days')",
    )
    .execute(&pool)
    .await?;
    tracing::info!(
        login_requests = login.rows_affected(),
        sessions = sessions.rows_affected(),
        "cleanup complete"
    );
    Ok(())
}

fn keygen() {
    use rand::RngCore;
    let mut key = [0_u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    println!("{}", STANDARD.encode(key));
    eprintln!(
        "Store this key in sessions.key_file or NEO_DNS_SESSION_KEY_FILE. \
         Changing it invalidates every session."
    );
}
