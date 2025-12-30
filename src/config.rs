use std::{net::SocketAddr, path::PathBuf};

#[derive(Debug, Clone)]
pub struct Config {
    pub database_url: String,
    pub bind_addr: SocketAddr,
    pub upload_dir: PathBuf,
    pub data_dir: PathBuf,
    pub jwt_secret: String,
    pub refresh_ttl_secs: i64,
    pub max_active_refresh_tokens: i64,
    pub cleanup_revoked_after_secs: i64,
}




impl Config {
    pub fn from_env() -> Self {
        let database_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "data/app.db".to_string());

        let bind_addr: SocketAddr = std::env::var("BIND_ADDR")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| "127.0.0.1:3000".parse().unwrap());

        let upload_dir = std::env::var("UPLOAD_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("data/uploads"));

        let data_dir = PathBuf::from("data");

        let jwt_secret = std::env::var("JWT_SECRET")
            .unwrap_or_else(|_| "dev-secret-change-me".to_string());

        let refresh_ttl_secs: i64 = std::env::var("REFRESH_TTL_SECS")
            .ok().and_then(|v| v.parse().ok())
            .unwrap_or(60 * 60 * 24 * 7); // 7 days

        let max_active_refresh_tokens: i64 = std::env::var("MAX_ACTIVE_REFRESH_TOKENS")
            .ok().and_then(|v| v.parse().ok())
            .unwrap_or(5);

        let cleanup_revoked_after_secs: i64 = std::env::var("CLEANUP_REVOKED_AFTER_SECS")
            .ok().and_then(|v| v.parse().ok())
            .unwrap_or(60 * 60 * 24 * 7); // keep revoked for 7 days


        Self {
            database_url,
            bind_addr,
            upload_dir,
            data_dir,
            jwt_secret,
            refresh_ttl_secs,
            max_active_refresh_tokens,
            cleanup_revoked_after_secs,
        }
    }
}
