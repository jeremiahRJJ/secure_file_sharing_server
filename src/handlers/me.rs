use axum::{extract::State, Extension, Json};
use serde::Serialize;

use crate::{auth::middleware::AuthContext, errors::AppError, state::AppState};

#[derive(Serialize)]
pub struct MeResponse {
    pub id: i64,
    pub username: String,
}

pub async fn me(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
) -> Result<Json<MeResponse>, AppError> {
    let (id, username) = crate::db::get_user_basic_by_id(&state.db, ctx.user_id)
        .await?
        .ok_or_else(|| AppError::Unauthorized("user not found".to_string()))?;

    Ok(Json(MeResponse { id, username }))
}
