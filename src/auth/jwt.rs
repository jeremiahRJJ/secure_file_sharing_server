use jsonwebtoken::{encode, EncodingKey, Header};
use serde::Serialize;

use crate::errors::AppError;

const ACCESS_TTL_SECS: i64 = 15 * 60; // 15 minutes

#[derive(Debug, Serialize)]
struct Claims {
    sub: i64,
    exp: usize,
    iat: usize,
}

pub fn create_access_token(user_id: i64, secret: &str) -> Result<String, AppError> {
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;

    let claims = Claims {
        sub: user_id,
        iat: now as usize,
        exp: (now + ACCESS_TTL_SECS) as usize,
    };

    encode(&Header::default(), &claims, &EncodingKey::from_secret(secret.as_bytes()))
        .map_err(|_| AppError::BadRequest("failed to create access token".into()))
}
