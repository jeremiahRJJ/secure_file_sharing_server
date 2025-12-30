use sqlx::{
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
    SqlitePool,
};
use std::str::FromStr;

pub async fn connect(database_url: &str) -> Result<SqlitePool, sqlx::Error> {
    let pool = SqlitePoolOptions::new().max_connections(5);

    // If user provided a sqlite: URL, keep it.
    if database_url.starts_with("sqlite:") {
        return pool.connect(database_url).await;
    }

    // Otherwise treat it as a filesystem path (best on Windows).
    let opts = SqliteConnectOptions::from_str(database_url)?
        .create_if_missing(true);

    pool.connect_with(opts).await
}


pub async fn init(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    // Enforce FK constraints in SQLite
    sqlx::query("PRAGMA foreign_keys = ON;")
        .execute(pool)
        .await?;

    // users
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        "#,
    )
    .execute(pool)
    .await?;

    // files (metadata only; bytes go on disk)
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS files (
            id TEXT PRIMARY KEY,
            owner_id INTEGER NOT NULL,
            original_name TEXT NOT NULL,
            storage_path TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            mime TEXT,
            is_public INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
        );
        "#,
    )
    .execute(pool)
    .await?;

    // permissions (file shared to user)
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS file_permissions (
            file_id TEXT NOT NULL,
            user_id INTEGER NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            PRIMARY KEY (file_id, user_id),
            FOREIGN KEY (file_id) REFERENCES files(id) ON DELETE CASCADE,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        "#,
    )
    .execute(pool)
    .await?;

    // refresh tokens (store token hash later; scaffold now)
    // sqlx::query(
    //     r#"
    //     CREATE TABLE IF NOT EXISTS refresh_tokens (
    //         id INTEGER PRIMARY KEY AUTOINCREMENT,
    //         user_id INTEGER NOT NULL,
    //         token_hash TEXT NOT NULL,
    //         expires_at TEXT NOT NULL,
    //         revoked INTEGER NOT NULL DEFAULT 0,
    //         created_at TEXT NOT NULL DEFAULT (datetime('now')),
    //         FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    //     );
    //     "#,
    // )
    // .execute(pool)
    // .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS refresh_tokens (
            token_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            revoked_at INTEGER,
            created_at INTEGER NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query("CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user_id ON refresh_tokens(user_id);")
        .execute(pool)
        .await?;


    Ok(())
}

pub async fn create_user(
    pool: &SqlitePool,
    username: &str,
    password_hash: &str,
) -> Result<i64, sqlx::Error> {
    let result = sqlx::query(
        r#"
        INSERT INTO users (username, password_hash)
        VALUES (?, ?);
        "#,
    )
    .bind(username)
    .bind(password_hash)
    .execute(pool)
    .await?;

    Ok(result.last_insert_rowid())
}

use sqlx::FromRow;

#[derive(Debug, FromRow)]
pub struct DbUser {
    pub id: i64,
    pub username: String,
    pub password_hash: String,
}

pub async fn get_user_by_username(
    pool: &SqlitePool,
    username: &str,
) -> Result<Option<DbUser>, sqlx::Error> {
    let user = sqlx::query_as::<_, DbUser>(
        r#"
        SELECT id, username, password_hash
        FROM users
        WHERE username = ?;
        "#,
    )
    .bind(username)
    .fetch_optional(pool)
    .await?;

    Ok(user)
}
// pub async fn insert_refresh_token(
//     pool: &SqlitePool,
//     user_id: i64,
//     token_hash: &str,
//     expires_at_unix: i64,
// ) -> Result<i64, sqlx::Error> {
//     let result = sqlx::query(
//         r#"
//         INSERT INTO refresh_tokens (user_id, token_hash, expires_at, revoked)
//         VALUES (?, ?, ?, 0);
//         "#,
//     )
//     .bind(user_id)
//     .bind(token_hash)
//     .bind(expires_at_unix.to_string()) // stored as TEXT in our schema
//     .execute(pool)
//     .await?;

//     Ok(result.last_insert_rowid())
// }
pub async fn insert_refresh_token(
    pool: &SqlitePool,
    user_id: i64,
    token_hash: &str,
    expires_at: i64,
) -> Result<(), sqlx::Error> {
    let now = unix_now();

    sqlx::query(
        r#"
        INSERT INTO refresh_tokens (token_hash, user_id, expires_at, created_at)
        VALUES (?, ?, ?, ?);
        "#,
    )
    .bind(token_hash)
    .bind(user_id)
    .bind(expires_at)
    .bind(now)
    .execute(pool)
    .await?;

    Ok(())
}

pub async fn revoke_refresh_token_by_raw(
    pool: &SqlitePool,
    raw_refresh_token: &str,
) -> Result<u64, sqlx::Error> {
    let token_hash = sha256_hex(raw_refresh_token);

    let now = {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    };

    let res = sqlx::query(
        r#"
        UPDATE refresh_tokens
        SET revoked_at = ?
        WHERE token_hash = ? AND revoked_at IS NULL;
        "#,
    )
    .bind(now)
    .bind(token_hash)
    .execute(pool)
    .await?;

    Ok(res.rows_affected())
}


pub async fn get_user_basic_by_id(
    pool: &SqlitePool,
    user_id: i64,
) -> Result<Option<(i64, String)>, sqlx::Error> {
    let row = sqlx::query_as::<_, (i64, String)>(
        r#"
        SELECT id, username
        FROM users
        WHERE id = ?;
        "#,
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await?;

    Ok(row)
}
pub async fn insert_file(
    pool: &SqlitePool,
    id: &str,
    owner_id: i64,
    original_name: &str,
    storage_path: &str,
    size_bytes: i64,
    mime: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        INSERT INTO files (id, owner_id, original_name, storage_path, size_bytes, mime, is_public)
        VALUES (?, ?, ?, ?, ?, ?, 0);
        "#,
    )
    .bind(id)
    .bind(owner_id)
    .bind(original_name)
    .bind(storage_path)
    .bind(size_bytes)
    .bind(mime)
    .execute(pool)
    .await?;

    Ok(())
}


#[derive(Debug, FromRow)]
pub struct DbFile {
    pub id: String,
    pub owner_id: i64,
    pub original_name: String,
    pub storage_path: String,
    pub size_bytes: i64,
    pub mime: Option<String>,
    pub is_public: i64, // 0/1 in SQLite
}

pub async fn get_file_by_id(pool: &SqlitePool, file_id: &str) -> Result<Option<DbFile>, sqlx::Error> {
    let row = sqlx::query_as::<_, DbFile>(
        r#"
        SELECT id, owner_id, original_name, storage_path, size_bytes, mime, is_public
        FROM files
        WHERE id = ?;
        "#
    )
    .bind(file_id)
    .fetch_optional(pool)
    .await?;

    Ok(row)
}

pub async fn has_file_permission(
    pool: &SqlitePool,
    file_id: &str,
    user_id: i64,
) -> Result<bool, sqlx::Error> {
    let exists: Option<(i64,)> = sqlx::query_as(
        r#"
        SELECT 1
        FROM file_permissions
        WHERE file_id = ? AND user_id = ?
        LIMIT 1;
        "#
    )
    .bind(file_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?;

    Ok(exists.is_some())
}

pub async fn get_user_id_by_username(
    pool: &SqlitePool,
    username: &str,
) -> Result<Option<i64>, sqlx::Error> {
    let row: Option<(i64,)> = sqlx::query_as(
        r#"
        SELECT id
        FROM users
        WHERE username = ?;
        "#,
    )
    .bind(username)
    .fetch_optional(pool)
    .await?;

    Ok(row.map(|t| t.0))
}

pub async fn insert_permission(
    pool: &SqlitePool,
    file_id: &str,
    user_id: i64,
) -> Result<u64, sqlx::Error> {
    // Requires UNIQUE(file_id, user_id) or PK on that pair for OR IGNORE to work as intended.
    let res = sqlx::query(
        r#"
        INSERT OR IGNORE INTO file_permissions (file_id, user_id)
        VALUES (?, ?);
        "#,
    )
    .bind(file_id)
    .bind(user_id)
    .execute(pool)
    .await?;

    Ok(res.rows_affected())
}

pub async fn delete_permission(
    pool: &SqlitePool,
    file_id: &str,
    user_id: i64,
) -> Result<u64, sqlx::Error> {
    let res = sqlx::query(
        r#"
        DELETE FROM file_permissions
        WHERE file_id = ? AND user_id = ?;
        "#,
    )
    .bind(file_id)
    .bind(user_id)
    .execute(pool)
    .await?;

    Ok(res.rows_affected())
}

pub async fn set_file_public(
    pool: &SqlitePool,
    file_id: &str,
    is_public: bool,
) -> Result<u64, sqlx::Error> {
    let v = if is_public { 1 } else { 0 };

    let res = sqlx::query(
        r#"
        UPDATE files
        SET is_public = ?
        WHERE id = ?;
        "#,
    )
    .bind(v)
    .bind(file_id)
    .execute(pool)
    .await?;

    Ok(res.rows_affected())
}



use sha2::{Digest, Sha256};

fn unix_now() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let out = hasher.finalize();
    hex::encode(out)
}

#[derive(Debug, sqlx::FromRow)]
pub struct DbRefreshToken {
    pub token_hash: String,
    pub user_id: i64,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
    pub created_at: i64,
}

// pub async fn insert_refresh_token(
//     pool: &SqlitePool,
//     user_id: i64,
//     token_hash: &str,
//     expires_at: i64,
// ) -> Result<(), sqlx::Error> {
//     let now = unix_now();
//     sqlx::query(
//         r#"
//         INSERT INTO refresh_tokens (token_hash, user_id, expires_at, created_at)
//         VALUES (?, ?, ?, ?);
//         "#,
//     )
//     .bind(token_hash)
//     .bind(user_id)
//     .bind(expires_at)
//     .bind(now)
//     .execute(pool)
//     .await?;

//     Ok(())
// }

pub async fn get_refresh_token_by_hash(
    pool: &SqlitePool,
    token_hash: &str,
) -> Result<Option<DbRefreshToken>, sqlx::Error> {
    let row = sqlx::query_as::<_, DbRefreshToken>(
        r#"
        SELECT token_hash, user_id, expires_at, revoked_at, created_at
        FROM refresh_tokens
        WHERE token_hash = ?
        LIMIT 1;
        "#,
    )
    .bind(token_hash)
    .fetch_optional(pool)
    .await?;

    Ok(row)
}

pub async fn revoke_refresh_token(
    pool: &SqlitePool,
    token_hash: &str,
    revoked_at: i64,
) -> Result<u64, sqlx::Error> {
    let res = sqlx::query(
        r#"
        UPDATE refresh_tokens
        SET revoked_at = ?
        WHERE token_hash = ? AND revoked_at IS NULL;
        "#,
    )
    .bind(revoked_at)
    .bind(token_hash)
    .execute(pool)
    .await?;

    Ok(res.rows_affected())
}

pub async fn create_refresh_token(
    pool: &SqlitePool,
    user_id: i64,
    ttl_secs: i64,
) -> Result<String, sqlx::Error> {
    let token = uuid::Uuid::new_v4().to_string();
    let token_hash = sha256_hex(&token);
    let now = unix_now();
    let expires_at = now + ttl_secs;

    insert_refresh_token(pool, user_id, &token_hash, expires_at).await?;
    Ok(token)
}

pub async fn revoke_all_refresh_tokens_for_user(
    pool: &SqlitePool,
    user_id: i64,
) -> Result<u64, sqlx::Error> {
    let now = {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    };

    let res = sqlx::query(
        r#"
        UPDATE refresh_tokens
        SET revoked_at = ?
        WHERE user_id = ? AND revoked_at IS NULL;
        "#,
    )
    .bind(now)
    .bind(user_id)
    .execute(pool)
    .await?;

    Ok(res.rows_affected())
}

pub async fn cleanup_refresh_tokens(
    pool: &SqlitePool,
    cleanup_revoked_after_secs: i64,
) -> Result<u64, sqlx::Error> {
    let now = unix_now();
    let cutoff = now - cleanup_revoked_after_secs;

    let res = sqlx::query(
        r#"
        DELETE FROM refresh_tokens
        WHERE
            expires_at < ?
            OR (revoked_at IS NOT NULL AND revoked_at < ?);
        "#,
    )
    .bind(now)
    .bind(cutoff)
    .execute(pool)
    .await?;

    Ok(res.rows_affected())
}

pub async fn enforce_max_active_refresh_tokens(
    pool: &SqlitePool,
    user_id: i64,
    max_active: i64,
) -> Result<u64, sqlx::Error> {
    // revoke older active tokens beyond max_active
    let now = unix_now();

    // Find token_hash rows to revoke: active tokens sorted newest -> skip first N -> revoke rest
    let rows: Vec<(String,)> = sqlx::query_as(
        r#"
        SELECT token_hash
        FROM refresh_tokens
        WHERE user_id = ? AND revoked_at IS NULL
        ORDER BY created_at DESC
        LIMIT -1 OFFSET ?;
        "#,
    )
    .bind(user_id)
    .bind(max_active)
    .fetch_all(pool)
    .await?;

    if rows.is_empty() {
        return Ok(0);
    }

    // Revoke them
    let mut affected_total: u64 = 0;
    for (token_hash,) in rows {
        let res = sqlx::query(
            r#"
            UPDATE refresh_tokens
            SET revoked_at = ?
            WHERE token_hash = ? AND revoked_at IS NULL;
            "#,
        )
        .bind(now)
        .bind(token_hash)
        .execute(pool)
        .await?;

        affected_total += res.rows_affected();
    }

    Ok(affected_total)
}
