use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::get,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    AppState,
    auth::{AuthenticatedSession, MutationSession, require_admin},
    domain::{
        access::{AccessRepository, Permission},
        audit::{AuditActor, AuditRepository},
        projects::{ProjectRepository, WebProject},
        secret_history::{
            SecretHistoryRepository, SecretVersionDetail, SecretVersionSummary, find_version,
        },
        secrets::{SecretRepository, WebSecret},
    },
    error::AppError,
};

#[derive(Deserialize)]
struct ListQuery {
    #[serde(default)]
    trash: bool,
    #[serde(rename = "projectId")]
    project_id: Option<Uuid>,
}

#[derive(Deserialize)]
struct ProjectInput {
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SecretInput {
    key: String,
    value: String,
    #[serde(default)]
    note: String,
    project_id: Option<Uuid>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Overview {
    projects: usize,
    secrets: usize,
    trash: usize,
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/overview", get(overview))
        .route("/projects", get(list_projects).post(create_project))
        .route(
            "/projects/{id}",
            axum::routing::put(update_project).delete(trash_project),
        )
        .route(
            "/projects/{id}/restore",
            axum::routing::put(restore_project),
        )
        .route("/projects/{id}/purge", axum::routing::delete(purge_project))
        .route("/secrets", get(list_secrets).post(create_secret))
        .route(
            "/secrets/{id}",
            get(get_secret).put(update_secret).delete(trash_secret),
        )
        .route("/secrets/{id}/restore", axum::routing::put(restore_secret))
        .route("/secrets/{id}/purge", axum::routing::delete(purge_secret))
        .route(
            "/secrets/{id}/versions",
            get(list_secret_versions).delete(clear_secret_history),
        )
        .route("/secrets/{id}/versions/{version}", get(get_secret_version))
        .route(
            "/secrets/{id}/versions/{version}/restore",
            axum::routing::post(restore_secret_version),
        )
}

async fn overview(
    State(state): State<AppState>,
    session: AuthenticatedSession,
) -> Result<Json<Overview>, AppError> {
    let access = AccessRepository::new(state.db.clone());
    let mut projects = 0;
    for project in ProjectRepository::new(state.db.clone()).list(false).await? {
        let id = Uuid::parse_str(&project.id).map_err(AppError::internal)?;
        if access
            .user_project(session.user_id, session.user.role, id)
            .await?
            .read
        {
            projects += 1;
        }
    }
    let secrets_repository = SecretRepository::new(state.db);
    let mut secrets = 0;
    let mut trash = 0;
    for secret in secrets_repository.list(true, None).await? {
        if access
            .user_secret(session.user_id, session.user.role, &secret)
            .await?
            .read
        {
            if secret.deleted_at.is_some() {
                trash += 1;
            } else {
                secrets += 1;
            }
        }
    }
    Ok(Json(Overview {
        projects,
        secrets,
        trash,
    }))
}

async fn list_projects(
    State(state): State<AppState>,
    session: AuthenticatedSession,
    Query(query): Query<ListQuery>,
) -> Result<Json<Vec<WebProject>>, AppError> {
    let access = AccessRepository::new(state.db.clone());
    let mut projects = Vec::new();
    for project in ProjectRepository::new(state.db.clone())
        .list(query.trash)
        .await?
    {
        if (!query.trash && project.deleted_at.is_some())
            || (query.trash && project.deleted_at.is_none())
        {
            continue;
        }
        let id = Uuid::parse_str(&project.id).map_err(AppError::internal)?;
        let permissions = access
            .user_project(session.user_id, session.user.role, id)
            .await?;
        if permissions.read {
            let mut view = WebProject::from_model(project, state.db.organization_key())?;
            view.permissions = permissions;
            projects.push(view);
        }
    }
    Ok(Json(projects))
}

async fn create_project(
    State(state): State<AppState>,
    mutation: MutationSession,
    Json(input): Json<ProjectInput>,
) -> Result<(StatusCode, Json<WebProject>), AppError> {
    require_admin(&mutation.0.user)?;
    let project = ProjectRepository::new(state.db.clone())
        .create_sdk(&input.name)
        .await?;
    record_user_event(
        &state,
        mutation.0.user_id,
        "project.create",
        "project",
        project.id,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(project)))
}

async fn update_project(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    mutation: MutationSession,
    Json(input): Json<ProjectInput>,
) -> Result<Json<WebProject>, AppError> {
    require_admin(&mutation.0.user)?;
    let project = ProjectRepository::new(state.db.clone())
        .update_web(id, &input.name)
        .await?;
    record_user_event(&state, mutation.0.user_id, "project.update", "project", id).await?;
    Ok(Json(project))
}

async fn trash_project(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    mutation: MutationSession,
) -> Result<StatusCode, AppError> {
    require_admin(&mutation.0.user)?;
    ProjectRepository::new(state.db.clone())
        .set_deleted(&[id], true)
        .await?;
    record_user_event(&state, mutation.0.user_id, "project.trash", "project", id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn restore_project(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    mutation: MutationSession,
) -> Result<StatusCode, AppError> {
    require_admin(&mutation.0.user)?;
    ProjectRepository::new(state.db.clone())
        .set_deleted(&[id], false)
        .await?;
    record_user_event(&state, mutation.0.user_id, "project.restore", "project", id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn purge_project(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    mutation: MutationSession,
) -> Result<StatusCode, AppError> {
    require_admin(&mutation.0.user)?;
    ProjectRepository::new(state.db.clone()).purge(id).await?;
    record_user_event(&state, mutation.0.user_id, "project.purge", "project", id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_secrets(
    State(state): State<AppState>,
    session: AuthenticatedSession,
    Query(query): Query<ListQuery>,
) -> Result<Json<Vec<WebSecret>>, AppError> {
    let access = AccessRepository::new(state.db.clone());
    let repository = SecretRepository::new(state.db.clone());
    let last_accessed = repository.last_accessed().await?;
    let mut secrets = Vec::new();
    for secret in repository.list(query.trash, query.project_id).await? {
        if (!query.trash && secret.deleted_at.is_some())
            || (query.trash && secret.deleted_at.is_none())
        {
            continue;
        }
        let permissions = access
            .user_secret(session.user_id, session.user.role, &secret)
            .await?;
        if permissions.read {
            let mut view = WebSecret::summary(secret, state.db.organization_key())?;
            view.permissions = permissions;
            view.last_accessed_at = last_accessed.get(&view.id).copied();
            secrets.push(view);
        }
    }
    Ok(Json(secrets))
}

async fn get_secret(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    session: AuthenticatedSession,
) -> Result<Json<WebSecret>, AppError> {
    let repository = SecretRepository::new(state.db.clone());
    let model = repository.get(id).await?;
    let permissions = AccessRepository::new(state.db.clone())
        .user_secret(session.user_id, session.user.role, &model)
        .await?;
    permissions.require_read()?;
    let mut view = WebSecret::from_model(model, state.db.organization_key())?;
    view.permissions = permissions;
    record_user_event(&state, session.user_id, "secret.read", "secret", id).await?;
    // Only machine-account reads count as an access, so this keeps the stored time.
    view.last_accessed_at = repository.last_accessed_one(id).await?;
    Ok(Json(view))
}

async fn create_secret(
    State(state): State<AppState>,
    mutation: MutationSession,
    Json(input): Json<SecretInput>,
) -> Result<(StatusCode, Json<WebSecret>), AppError> {
    let permissions = if let Some(project_id) = input.project_id {
        let permissions = AccessRepository::new(state.db.clone())
            .user_project(mutation.0.user_id, mutation.0.user.role, project_id)
            .await?;
        permissions.require_write()?;
        permissions
    } else {
        require_admin(&mutation.0.user)?;
        Permission::FULL
    };
    let mut secret = SecretRepository::new(state.db.clone())
        .create_web(&input.key, &input.value, &input.note, input.project_id)
        .await?;
    secret.permissions = permissions;
    record_user_event(
        &state,
        mutation.0.user_id,
        "secret.create",
        "secret",
        secret.id,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(secret)))
}

async fn update_secret(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    mutation: MutationSession,
    Json(input): Json<SecretInput>,
) -> Result<Json<WebSecret>, AppError> {
    let repository = SecretRepository::new(state.db.clone());
    let existing = active_secret(&repository, id).await?;
    let access = AccessRepository::new(state.db.clone());
    access
        .user_secret(mutation.0.user_id, mutation.0.user.role, &existing)
        .await?
        .require_write()?;
    let target_project = input.project_id.map(|id| id.to_string());
    let target = if existing.project_id == target_project {
        access
            .user_secret(mutation.0.user_id, mutation.0.user.role, &existing)
            .await?
    } else if let Some(project_id) = input.project_id {
        let target = access
            .user_project(mutation.0.user_id, mutation.0.user.role, project_id)
            .await?;
        target.require_write()?;
        target
    } else {
        require_admin(&mutation.0.user)?;
        Permission::FULL
    };
    let mut secret = repository
        .acting_as(AuditActor::User(mutation.0.user_id))
        .update_web(id, &input.key, &input.value, &input.note, input.project_id)
        .await?;
    secret.permissions = target;
    record_user_event(&state, mutation.0.user_id, "secret.update", "secret", id).await?;
    Ok(Json(secret))
}

async fn trash_secret(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    mutation: MutationSession,
) -> Result<StatusCode, AppError> {
    require_secret_write(&state, &mutation, id).await?;
    SecretRepository::new(state.db.clone())
        .set_deleted(&[id], true)
        .await?;
    record_user_event(&state, mutation.0.user_id, "secret.trash", "secret", id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn restore_secret(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    mutation: MutationSession,
) -> Result<StatusCode, AppError> {
    require_secret_write(&state, &mutation, id).await?;
    SecretRepository::new(state.db.clone())
        .set_deleted(&[id], false)
        .await?;
    record_user_event(&state, mutation.0.user_id, "secret.restore", "secret", id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn purge_secret(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    mutation: MutationSession,
) -> Result<StatusCode, AppError> {
    require_secret_write(&state, &mutation, id).await?;
    SecretRepository::new(state.db.clone()).purge(id).await?;
    record_user_event(&state, mutation.0.user_id, "secret.purge", "secret", id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_secret_versions(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    session: AuthenticatedSession,
) -> Result<Json<Vec<SecretVersionSummary>>, AppError> {
    let model = SecretRepository::new(state.db.clone()).get(id).await?;
    let access = AccessRepository::new(state.db.clone());
    access
        .user_secret(session.user_id, session.user.role, &model)
        .await?
        .require_read()?;
    let mut readable_projects = std::collections::HashMap::new();
    let mut versions = Vec::new();
    for version in SecretHistoryRepository::new(state.db.clone())
        .list(&model)
        .await?
    {
        let project_id = version.project_id.map(|id| id.to_string());
        let readable = match readable_projects.get(&project_id) {
            Some(readable) => *readable,
            None => {
                let readable = access
                    .user_secret_version(
                        session.user_id,
                        session.user.role,
                        &model,
                        project_id.as_deref(),
                    )
                    .await?
                    .read;
                readable_projects.insert(project_id, readable);
                readable
            }
        };
        if readable {
            versions.push(version);
        }
    }
    Ok(Json(versions))
}

/// Refuses access to a version stored while the secret was in a project the user cannot read.
async fn require_version_read(
    state: &AppState,
    session: &AuthenticatedSession,
    model: &crate::db::entities::secret::Model,
    version: i64,
) -> Result<(), AppError> {
    let id = Uuid::parse_str(&model.id).map_err(AppError::internal)?;
    let stored = find_version(state.db.connection(), id, version).await?;
    let permission = AccessRepository::new(state.db.clone())
        .user_secret_version(
            session.user_id,
            session.user.role,
            model,
            stored.project_id.as_deref(),
        )
        .await?;
    // Report a hidden version as missing, so its existence is not disclosed.
    if !permission.read {
        return Err(AppError::NotFound);
    }
    Ok(())
}

async fn get_secret_version(
    State(state): State<AppState>,
    Path((id, version)): Path<(Uuid, i64)>,
    session: AuthenticatedSession,
) -> Result<Json<SecretVersionDetail>, AppError> {
    let model = SecretRepository::new(state.db.clone()).get(id).await?;
    AccessRepository::new(state.db.clone())
        .user_secret(session.user_id, session.user.role, &model)
        .await?
        .require_read()?;
    require_version_read(&state, &session, &model, version).await?;
    let detail = SecretHistoryRepository::new(state.db.clone())
        .get(id, version)
        .await?;
    record_user_event(&state, session.user_id, "secret.version.read", "secret", id).await?;
    Ok(Json(detail))
}

async fn restore_secret_version(
    State(state): State<AppState>,
    Path((id, version)): Path<(Uuid, i64)>,
    mutation: MutationSession,
) -> Result<Json<WebSecret>, AppError> {
    let repository = SecretRepository::new(state.db.clone());
    let existing = active_secret(&repository, id).await?;
    let permissions = AccessRepository::new(state.db.clone())
        .user_secret(mutation.0.user_id, mutation.0.user.role, &existing)
        .await?;
    permissions.require_write()?;
    // Restoring would make the old value readable as the current one.
    require_version_read(&state, &mutation.0, &existing, version).await?;
    let mut secret = repository
        .acting_as(AuditActor::User(mutation.0.user_id))
        .restore_version(id, version)
        .await?;
    secret.permissions = permissions;
    record_user_event(
        &state,
        mutation.0.user_id,
        "secret.version.restore",
        "secret",
        id,
    )
    .await?;
    Ok(Json(secret))
}

async fn clear_secret_history(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    mutation: MutationSession,
) -> Result<StatusCode, AppError> {
    require_admin(&mutation.0.user)?;
    SecretRepository::new(state.db.clone()).get(id).await?;
    SecretHistoryRepository::new(state.db.clone())
        .clear(id)
        .await?;
    record_user_event(
        &state,
        mutation.0.user_id,
        "secret.history.clear",
        "secret",
        id,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Loads a secret that is not in the trash. Trashed secrets have to be restored before
/// they can be edited or rolled back.
async fn active_secret(
    repository: &SecretRepository,
    id: Uuid,
) -> Result<crate::db::entities::secret::Model, AppError> {
    let model = repository.get(id).await?;
    if model.deleted_at.is_some() {
        return Err(AppError::NotFound);
    }
    Ok(model)
}

async fn require_secret_write(
    state: &AppState,
    mutation: &MutationSession,
    id: Uuid,
) -> Result<(), AppError> {
    let model = SecretRepository::new(state.db.clone()).get(id).await?;
    AccessRepository::new(state.db.clone())
        .user_secret(mutation.0.user_id, mutation.0.user.role, &model)
        .await?
        .require_write()
}

async fn record_user_event(
    state: &AppState,
    user_id: Uuid,
    action: &str,
    resource_kind: &str,
    resource_id: Uuid,
) -> Result<(), AppError> {
    AuditRepository::new(state.db.clone())
        .record(
            AuditActor::User(user_id),
            action,
            resource_kind,
            Some(resource_id),
            "allowed",
        )
        .await
}
