mod config;
mod db;
mod handlers;
mod state;
mod auth;
mod errors;

use axum::{middleware, routing::{get, post, delete}, Router};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};
use tower_http::services::ServeDir;


#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();

    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::from_default_env())
        .with(tracing_subscriber::fmt::layer())
        .init();

    let cfg = config::Config::from_env();

    // Ensure directories exist
    tokio::fs::create_dir_all(&cfg.data_dir).await?;
    tokio::fs::create_dir_all(&cfg.upload_dir).await?;

    // DB connect + init schema
    let pool = db::connect(&cfg.database_url).await?;
    db::init(&pool).await?;

    let deleted = db::cleanup_refresh_tokens(&pool, cfg.cleanup_revoked_after_secs).await?;
    tracing::info!("Refresh token cleanup deleted {} rows", deleted);


    let app_state = state::AppState::new(pool, cfg);

    tracing::info!("Listening on http://{}", app_state.config.bind_addr);


    let protected = Router::new()
        .route("/me", get(handlers::me::me))
        .route("/file/upload", post(handlers::files::upload))
        .route("/file/:id", get(handlers::files::download))
        .route("/file/:id/share", post(handlers::files::share))
        .route("/file/:id/share/:username", delete(handlers::files::revoke_share))
        .route("/file/:id/public", post(handlers::files::set_public))
        .route("/file/:id/public", delete(handlers::files::unset_public))
        .route("/logout_all", post(handlers::auth::logout_all))
        .route_layer(middleware::from_fn_with_state(
            app_state.clone(),
            auth::middleware::require_auth,
        ));
    
    let public_files = Router::new()
        .route("/file/public/:id", get(handlers::files::public_download));

    let app = Router::new()
        .route("/health", get(handlers::health::health))
        .route("/register", post(handlers::auth::register))
        .route("/login", post(handlers::auth::login))
        .route("/token/refresh", post(handlers::auth::refresh))
        .route("/logout", post(handlers::auth::logout))
        .merge(public_files)
        .merge(protected)
        .with_state(app_state.clone());
    
    let app = app.fallback_service(
        ServeDir::new("static").append_index_html_on_directories(true)
    );

    let listener = tokio::net::TcpListener::bind(app_state.config.bind_addr).await?;
    axum::serve(listener, app).await?;

    Ok(())
}


