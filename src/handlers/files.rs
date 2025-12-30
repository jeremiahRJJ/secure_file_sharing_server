use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::{auth::middleware::AuthContext, errors::AppError, state::AppState};
// use axum::{
//     extract::{Multipart, Path, State},
//     http::StatusCode,
//     Extension, Json,
// };

use axum::{
    body::Body,
    extract::{Multipart, State, Path},
    http::{header, HeaderValue, StatusCode},
    response::Response,
    Extension, Json,
};
use tokio_util::io::ReaderStream;
use std::path::PathBuf;

const MAX_UPLOAD_BYTES: u64 = 50 * 1024 * 1024; // 50MB 

#[derive(Serialize)]
pub struct UploadResponse {
    pub id: String,
    pub original_name: String,
    pub size_bytes: u64,
    pub mime: Option<String>,
    pub is_public: bool,
}

pub async fn upload(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    mut multipart: Multipart,
) -> Result<(StatusCode, Json<UploadResponse>), AppError> {
    // to fiind the first multipart field named "file"
    let mut field = loop {
        match multipart
            .next_field()
            .await
            .map_err(|e| AppError::BadRequest(format!("invalid multipart: {e}")))? 
        {
            Some(f) if f.name() == Some("file") => break f,
            Some(_) => continue,
            None => return Err(AppError::BadRequest("missing 'file' field".into())),
        }
    };

    let original_name = field
        .file_name()
        .map(|s| s.to_string())
        .unwrap_or_else(|| "upload.bin".to_string());

    let mime = field.content_type().map(|m| m.to_string());

    // Server-generated file id and disk name (never trust client filename for paths)
    let id = Uuid::new_v4().to_string();

    let tmp_path = state.config.upload_dir.join(format!("{id}.part"));
    let final_path = state.config.upload_dir.join(&id);

    let mut out = tokio::fs::File::create(&tmp_path)
        .await
        .map_err(|e| AppError::Internal(format!("create upload file failed: {e}")))?;

    let mut size: u64 = 0;

    while let Some(chunk) = field
        .chunk()
        .await
        .map_err(|e| AppError::BadRequest(format!("read upload chunk failed: {e}")))? 
    {
        size += chunk.len() as u64;
        if size > MAX_UPLOAD_BYTES {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(AppError::BadRequest(format!(
                "file too large (max {} bytes)",
                MAX_UPLOAD_BYTES
            )));
        }

        out.write_all(&chunk)
            .await
            .map_err(|e| AppError::Internal(format!("write upload failed: {e}")))?;
    }

    out.flush()
        .await
        .map_err(|e| AppError::Internal(format!("flush upload failed: {e}")))?;
    drop(out);

    tokio::fs::rename(&tmp_path, &final_path)
        .await
        .map_err(|e| AppError::Internal(format!("finalize upload failed: {e}")))?;

    let storage_path = final_path.to_string_lossy().to_string();

    // Insert metadata in DB; if DB fails, delete disk file to avoid orphan files
    if let Err(e) = crate::db::insert_file(
        &state.db,
        &id,
        ctx.user_id,
        &original_name,
        &storage_path,
        size as i64,
        mime.as_deref(),
    )
    .await
    {
        let _ = tokio::fs::remove_file(&final_path).await;
        return Err(AppError::Db(e));
    }

    Ok((
        StatusCode::CREATED,
        Json(UploadResponse {
            id,
            original_name,
            size_bytes: size,
            mime,
            is_public: false,
        }),
    ))
}

pub async fn download(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(file_id): Path<String>,
) -> Result<Response, AppError> {
    // 1) Load metadata
    let file = crate::db::get_file_by_id(&state.db, &file_id)
        .await?
        .ok_or(AppError::NotFound)?;

    let is_public = file.is_public == 1;

    // 2) Permission check (anti-leak: return NotFound if not allowed)
    let allowed = if file.owner_id == ctx.user_id || is_public {
        true
    } else {
        crate::db::has_file_permission(&state.db, &file_id, ctx.user_id).await?
    };

    if !allowed {
        return Err(AppError::NotFound);
    }

    // 3) Open file before starting response (fail early)
    let path = PathBuf::from(&file.storage_path);
    let f = tokio::fs::File::open(&path)
        .await
        .map_err(|_| AppError::NotFound)?;

    // 4) Stream with backpressure
    let stream = ReaderStream::new(f);
    let body = Body::from_stream(stream);

    // 5) Build response headers BEFORE streaming begins
    let content_type = file.mime.clone().unwrap_or_else(|| "application/octet-stream".to_string());

    // minimal filename sanitization for header safety
    let safe_name = file.original_name.replace('"', "").replace("\r", "").replace("\n", "");
    let disposition = format!("attachment; filename=\"{}\"", safe_name);

    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::OK;

    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&content_type).unwrap_or(HeaderValue::from_static("application/octet-stream")),
    );
    resp.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&disposition).unwrap_or(HeaderValue::from_static("attachment")),
    );
    resp.headers_mut().insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&file.size_bytes.to_string()).unwrap_or(HeaderValue::from_static("0")),
    );

    Ok(resp)
}


#[derive(Debug, Deserialize)]
pub struct ShareRequest {
    pub username: String,
}

#[derive(Debug, Serialize)]
pub struct ShareResponse {
    pub file_id: String,
    pub shared_with: String,
}

#[derive(Debug, Serialize)]
pub struct RevokeResponse {
    pub file_id: String,
    pub revoked_from: String,
}

pub async fn share(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(file_id): Path<String>,
    Json(payload): Json<ShareRequest>,
) -> Result<(StatusCode, Json<ShareResponse>), AppError> {
    // 1) File must exist
    let file = crate::db::get_file_by_id(&state.db, &file_id)
        .await?
        .ok_or(AppError::NotFound)?;

    // 2) Only owner can share
    if file.owner_id != ctx.user_id {
        return Err(AppError::Forbidden("only owner can share this file".into()));
    }

    // 3) Target user must exist
    let target_username = payload.username.trim().to_string();
    if target_username.is_empty() {
        return Err(AppError::BadRequest("username is required".into()));
    }

    let target_user_id = crate::db::get_user_id_by_username(&state.db, &target_username)
        .await?
        .ok_or_else(|| AppError::BadRequest("target user not found".into()))?;

    // 4) Optional: prevent sharing to yourself
    if target_user_id == ctx.user_id {
        return Err(AppError::BadRequest("cannot share file to yourself".into()));
    }

    // 5) Insert permission
    let affected = crate::db::insert_permission(&state.db, &file_id, target_user_id).await?;
    if affected == 0 {
        return Err(AppError::BadRequest("already shared with this user".into()));
    }

    Ok((
        StatusCode::OK,
        Json(ShareResponse {
            file_id,
            shared_with: target_username,
        }),
    ))
}

pub async fn revoke_share(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path((file_id, username)): Path<(String, String)>,
) -> Result<(StatusCode, Json<RevokeResponse>), AppError> {
    // 1) File must exist
    let file = crate::db::get_file_by_id(&state.db, &file_id)
        .await?
        .ok_or(AppError::NotFound)?;

    // 2) Only owner can revoke
    if file.owner_id != ctx.user_id {
        return Err(AppError::Forbidden("only owner can revoke sharing".into()));
    }

    // 3) Target user must exist
    let target_username = username.trim().to_string();
    if target_username.is_empty() {
        return Err(AppError::BadRequest("username is required".into()));
    }

    let target_user_id = crate::db::get_user_id_by_username(&state.db, &target_username)
        .await?
        .ok_or_else(|| AppError::BadRequest("target user not found".into()))?;

    // 4) Delete permission
    let affected = crate::db::delete_permission(&state.db, &file_id, target_user_id).await?;
    if affected == 0 {
        return Err(AppError::BadRequest("this user does not currently have access".into()));
    }

    Ok((
        StatusCode::OK,
        Json(RevokeResponse {
            file_id,
            revoked_from: target_username,
        }),
    ))
}

#[derive(Debug, Serialize)]
pub struct PublicToggleResponse {
    pub file_id: String,
    pub is_public: bool,
}

pub async fn set_public(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(file_id): Path<String>,
) -> Result<(StatusCode, Json<PublicToggleResponse>), AppError> {
    let file = crate::db::get_file_by_id(&state.db, &file_id)
        .await?
        .ok_or(AppError::NotFound)?;

    if file.owner_id != ctx.user_id {
        return Err(AppError::Forbidden("only owner can change public setting".into()));
    }

    crate::db::set_file_public(&state.db, &file_id, true).await?;

    Ok((
        StatusCode::OK,
        Json(PublicToggleResponse {
            file_id,
            is_public: true,
        }),
    ))
}

pub async fn unset_public(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(file_id): Path<String>,
) -> Result<(StatusCode, Json<PublicToggleResponse>), AppError> {
    let file = crate::db::get_file_by_id(&state.db, &file_id)
        .await?
        .ok_or(AppError::NotFound)?;

    if file.owner_id != ctx.user_id {
        return Err(AppError::Forbidden("only owner can change public setting".into()));
    }

    crate::db::set_file_public(&state.db, &file_id, false).await?;

    Ok((
        StatusCode::OK,
        Json(PublicToggleResponse {
            file_id,
            is_public: false,
        }),
    ))
}


pub async fn public_download(
    State(state): State<AppState>,
    Path(file_id): Path<String>,
) -> Result<Response, AppError> {
    let file = crate::db::get_file_by_id(&state.db, &file_id)
        .await?
        .ok_or(AppError::NotFound)?;

    // Only public files can be downloaded without auth
    if file.is_public != 1 {
        return Err(AppError::NotFound);
    }

    let path = std::path::PathBuf::from(&file.storage_path);
    let f = tokio::fs::File::open(&path)
        .await
        .map_err(|_| AppError::NotFound)?;

    let stream = ReaderStream::new(f);
    let body = Body::from_stream(stream);

    let content_type = file
        .mime
        .clone()
        .unwrap_or_else(|| "application/octet-stream".to_string());

    let safe_name = file.original_name.replace('"', "").replace("\r", "").replace("\n", "");
    let disposition = format!("attachment; filename=\"{}\"", safe_name);

    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::OK;

    use axum::http::header;
    use axum::http::HeaderValue;

    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&content_type)
            .unwrap_or(HeaderValue::from_static("application/octet-stream")),
    );
    resp.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&disposition).unwrap_or(HeaderValue::from_static("attachment")),
    );
    resp.headers_mut().insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&file.size_bytes.to_string()).unwrap_or(HeaderValue::from_static("0")),
    );

    Ok(resp)
}
