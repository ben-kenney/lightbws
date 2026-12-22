use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::get,
};
use serde::Serialize;
use uuid::Uuid;

use crate::{
    AppState,
    api::record_event,
    auth::{AuthenticatedSession, MutationSession, require_admin},
    domain::audit::AuditActor,
    domain::backups::{
        BackupJob, BackupRepository, BackupTarget, CreateBackupTarget, UpdateBackupTarget,
        run_backup, test_target,
    },
    error::AppError,
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/targets", get(list_targets).post(create_target))
        .route(
            "/targets/{id}",
            axum::routing::put(update_target).delete(delete_target),
        )
        .route("/targets/{id}/test", axum::routing::post(test))
        .route("/targets/{id}/run", axum::routing::post(run))
        .route("/jobs", get(list_jobs))
        .route("/capabilities", get(capabilities))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BackupCapabilities {
    plaintext_allowed: bool,
}

async fn capabilities(
    State(state): State<AppState>,
    session: AuthenticatedSession,
) -> Result<Json<BackupCapabilities>, AppError> {
    require_admin(&session.user)?;
    Ok(Json(BackupCapabilities {
        plaintext_allowed: state.allow_plaintext_backups,
    }))
}

async fn list_targets(
    State(state): State<AppState>,
    session: AuthenticatedSession,
) -> Result<Json<Vec<BackupTarget>>, AppError> {
    require_admin(&session.user)?;
    Ok(Json(repository(&state).list_targets().await?))
}

async fn create_target(
    State(state): State<AppState>,
    session: MutationSession,
    Json(input): Json<CreateBackupTarget>,
) -> Result<(StatusCode, Json<BackupTarget>), AppError> {
    require_admin(&session.0.user)?;
    let target = repository(&state).create_target(input).await?;
    record_admin(&state, &session, "backup.target.create", target.id).await?;
    Ok((StatusCode::CREATED, Json(target)))
}

async fn update_target(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    session: MutationSession,
    Json(input): Json<UpdateBackupTarget>,
) -> Result<Json<BackupTarget>, AppError> {
    require_admin(&session.0.user)?;
    let target = repository(&state).update_target(id, input).await?;
    record_admin(&state, &session, "backup.target.update", id).await?;
    Ok(Json(target))
}

async fn delete_target(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    session: MutationSession,
) -> Result<StatusCode, AppError> {
    require_admin(&session.0.user)?;
    repository(&state).delete_target(id).await?;
    record_admin(&state, &session, "backup.target.delete", id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn test(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    session: MutationSession,
) -> Result<StatusCode, AppError> {
    require_admin(&session.0.user)?;
    test_target(&state, id).await?;
    record_event(
        &state,
        AuditActor::User(session.0.user_id),
        "backup.target.test",
        "backup_target",
        Some(id),
        "allowed",
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn run(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    session: MutationSession,
) -> Result<Json<BackupJob>, AppError> {
    require_admin(&session.0.user)?;
    let job = run_backup(&state, id, "manual").await?;
    record_admin(&state, &session, "backup.run", id).await?;
    Ok(Json(job))
}

async fn list_jobs(
    State(state): State<AppState>,
    session: AuthenticatedSession,
) -> Result<Json<Vec<BackupJob>>, AppError> {
    require_admin(&session.user)?;
    Ok(Json(repository(&state).list_jobs().await?))
}

async fn record_admin(
    state: &AppState,
    session: &MutationSession,
    action: &str,
    target_id: Uuid,
) -> Result<(), AppError> {
    record_event(
        state,
        AuditActor::User(session.0.user_id),
        action,
        "backup_target",
        Some(target_id),
        "changed",
    )
    .await
}

fn repository(state: &AppState) -> BackupRepository {
    BackupRepository::for_state(state)
}
