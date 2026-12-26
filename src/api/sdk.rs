use std::net::SocketAddr;

use axum::{
    Extension, Form, Json, Router,
    extract::{ConnectInfo, FromRequestParts, Path, Query, State},
    http::{HeaderMap, StatusCode, request::Parts},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sea_orm::{EntityTrait, QueryOrder, TransactionTrait};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    AppState,
    client_ip::{self, FailureReason, LoginKind},
    db::entities::{sdk_sync_state, secret},
    domain::{
        ORGANIZATION_ID,
        access::{AccessPolicyInput, AccessRepository, GrantInput, Permission},
        audit::{AuditActor, AuditRepository},
        machines::{MachineAccount, MachineRepository},
        projects::ProjectRepository,
        secrets::SecretRepository,
    },
    error::AppError,
    rate_limit,
    sdk_models::{
        CreateProjectRequest, CreateSecretRequest, DataResponse, DeleteResult, GetByIdsRequest,
        IdentifierProject, SdkProject, SdkSecret, SecretAccessPoliciesRequests, SecretIdentifier,
        SecretsListResponse, SyncResponse, UpdateSecretRequest,
    },
};

#[derive(Debug, Deserialize)]
struct TokenRequest {
    grant_type: String,
    client_id: Option<String>,
    client_secret: Option<String>,
    scope: Option<String>,
}

#[derive(Debug, Serialize)]
struct TokenResponse {
    access_token: String,
    expires_in: u64,
    refresh_token: Option<String>,
    token_type: &'static str,
    scope: &'static str,
    encrypted_payload: String,
}

#[derive(Debug, Deserialize)]
struct SyncQuery {
    #[serde(rename = "lastSyncedDate")]
    last_synced_date: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ProjectQuery {
    #[serde(rename = "projectId")]
    project_id: Option<Uuid>,
}

pub(crate) struct SdkAuth {
    pub machine: MachineAccount,
}

#[derive(Debug, Deserialize)]
struct JwtSessionClaims {
    sub: String,
}

impl FromRequestParts<AppState> for SdkAuth {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let bearer = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .ok_or(AppError::Unauthorized)?;
        let session_token = session_token_from_bearer(bearer);
        let machine = MachineRepository::new(state.db.clone())
            .authenticate_session(&session_token)
            .await?;
        Ok(Self { machine })
    }
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/identity/connect/token", post(token))
        .route("/api/projects/{id}", get(get_project).put(update_project))
        .route(
            "/api/organizations/{org_id}/projects",
            get(list_projects).post(create_project),
        )
        .route("/api/projects/delete", post(delete_projects))
        .route("/api/secrets/{id}", get(get_secret).put(update_secret))
        .route(
            "/api/organizations/{org_id}/secrets",
            get(list_secrets).post(create_secret),
        )
        .route(
            "/api/projects/{project_id}/secrets",
            get(list_project_secrets),
        )
        .route("/api/secrets/get-by-ids", post(get_secrets_by_ids))
        .route(
            "/api/organizations/{org_id}/secrets/sync",
            get(sync_secrets),
        )
        .route("/api/secrets/delete", post(delete_secrets))
        .route("/echo", post(echo))
}

async fn token(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    request_headers: HeaderMap,
    Form(payload): Form<TokenRequest>,
) -> Result<Json<TokenResponse>, AppError> {
    let client = client_ip::resolve(
        &request_headers,
        peer.map(|peer| peer.0.0),
        state.ip_header.as_ref(),
    );
    let refuse = |reason| {
        client_ip::log_login_failure(
            LoginKind::Machine,
            client,
            reason,
            payload.client_id.as_deref().unwrap_or_default(),
        );
    };
    let limiter = &state.login_limits.machine_address;
    let address_key = rate_limit::address_key(client);
    if !limiter.check(&address_key) {
        refuse(FailureReason::RateLimited);
        return Err(AppError::RateLimited);
    }
    let result = exchange_token(&state, &payload).await;
    if matches!(result, Err(AppError::Unauthorized)) {
        limiter.record_failure(&address_key);
        refuse(FailureReason::InvalidCredentials);
    }
    result
}

async fn exchange_token(
    state: &AppState,
    payload: &TokenRequest,
) -> Result<Json<TokenResponse>, AppError> {
    if payload.grant_type != "client_credentials"
        || payload
            .scope
            .as_deref()
            .is_some_and(|scope| !scope.contains("api.secrets"))
    {
        return Err(AppError::Unauthorized);
    }
    let repository = MachineRepository::new(state.db.clone());
    let credential = repository
        .authenticate(
            payload.client_id.as_deref().ok_or(AppError::Unauthorized)?,
            payload
                .client_secret
                .as_deref()
                .ok_or(AppError::Unauthorized)?,
        )
        .await?;
    let (session_token, expires_at) = repository.create_session(&credential).await?;
    let encrypted_payload = credential.encrypted_payload;
    let machine = credential.account;
    record_machine_event(
        state,
        &machine,
        "machine.login",
        "machine",
        machine.id,
        "allowed",
    )
    .await?;
    Ok(Json(TokenResponse {
        access_token: session_jwt(&session_token, machine.client_id, expires_at),
        expires_in: u64::try_from(expires_at - crate::domain::now()).unwrap_or(0),
        refresh_token: None,
        token_type: "Bearer",
        scope: "api.secrets",
        encrypted_payload,
    }))
}

fn session_jwt(session_token: &str, client_id: Uuid, expires_at: i64) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
    let payload = json!({
        "nbf": crate::domain::now(),
        "exp": expires_at,
        "iss": "lightbws",
        "client_id": client_id,
        "sub": session_token,
        "organization": ORGANIZATION_ID,
        "scope": ["api.secrets"],
    });
    let payload = URL_SAFE_NO_PAD.encode(payload.to_string());
    format!("{header}.{payload}.lightbws")
}

fn session_token_from_bearer(bearer: &str) -> String {
    let Some(payload) = bearer.split('.').nth(1) else {
        return bearer.to_owned();
    };
    let Ok(payload) = URL_SAFE_NO_PAD.decode(payload) else {
        return bearer.to_owned();
    };
    serde_json::from_slice::<JwtSessionClaims>(&payload)
        .map(|claims| claims.sub)
        .unwrap_or_else(|_| bearer.to_owned())
}

async fn list_projects(
    State(state): State<AppState>,
    Path(org_id): Path<Uuid>,
    auth: SdkAuth,
) -> Result<Json<DataResponse<Vec<SdkProject>>>, AppError> {
    require_org(org_id)?;
    let access = AccessRepository::new(state.db.clone());
    let mut data = Vec::new();
    for project in ProjectRepository::new(state.db).list(false).await? {
        if project.name_cipher.is_none() {
            continue;
        }
        let id = Uuid::parse_str(&project.id).map_err(AppError::internal)?;
        if access.machine_project(&auth.machine, id).await?.read {
            data.push(SdkProject::try_from(project)?);
        }
    }
    Ok(Json(DataResponse { data }))
}

async fn get_project(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    auth: SdkAuth,
) -> Result<Json<SdkProject>, AppError> {
    let model = ProjectRepository::new(state.db.clone()).get(id).await?;
    if model.deleted_at.is_some() {
        return Err(AppError::NotFound);
    }
    AccessRepository::new(state.db.clone())
        .machine_project(&auth.machine, id)
        .await?
        .require_read()?;
    record_machine_event(
        &state,
        &auth.machine,
        "project.read",
        "project",
        id,
        "allowed",
    )
    .await?;
    Ok(Json(SdkProject::try_from(model)?))
}

async fn create_project(
    State(state): State<AppState>,
    Path(org_id): Path<Uuid>,
    auth: SdkAuth,
    Json(input): Json<CreateProjectRequest>,
) -> Result<(StatusCode, Json<SdkProject>), AppError> {
    require_org(org_id)?;
    let access = AccessRepository::new(state.db.clone());
    if !access.machine_has_any_write(&auth.machine).await? {
        return Err(AppError::Forbidden);
    }
    let model = ProjectRepository::new(state.db.clone())
        .create_cipher(input.name)
        .await?;
    let id = Uuid::parse_str(&model.id).map_err(AppError::internal)?;
    if !auth.machine.compatibility_account {
        access
            .grant_machine_project(auth.machine.id, id, Permission::FULL)
            .await?;
    }
    record_machine_event(
        &state,
        &auth.machine,
        "project.create",
        "project",
        id,
        "changed",
    )
    .await?;
    Ok((StatusCode::CREATED, Json(SdkProject::try_from(model)?)))
}

async fn update_project(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    auth: SdkAuth,
    Json(input): Json<CreateProjectRequest>,
) -> Result<Json<SdkProject>, AppError> {
    AccessRepository::new(state.db.clone())
        .machine_project(&auth.machine, id)
        .await?
        .require_write()?;
    let model = ProjectRepository::new(state.db.clone())
        .update_cipher(id, input.name)
        .await?;
    record_machine_event(
        &state,
        &auth.machine,
        "project.update",
        "project",
        id,
        "changed",
    )
    .await?;
    Ok(Json(SdkProject::try_from(model)?))
}

async fn delete_projects(
    State(state): State<AppState>,
    auth: SdkAuth,
    Json(ids): Json<Vec<Uuid>>,
) -> Result<Json<DataResponse<Vec<DeleteResult>>>, AppError> {
    let repository = ProjectRepository::new(state.db.clone());
    let access = AccessRepository::new(state.db.clone());
    let mut data = Vec::with_capacity(ids.len());
    for id in ids {
        let error = match repository.get(id).await {
            Ok(_) => match access.machine_project(&auth.machine, id).await {
                Ok(permission) if permission.write => repository
                    .set_deleted(&[id], true)
                    .await
                    .err()
                    .map(|_| "Delete failed".into()),
                _ => Some("Permission denied".into()),
            },
            Err(_) => Some("Not found".into()),
        };
        record_machine_event(
            &state,
            &auth.machine,
            "project.trash",
            "project",
            id,
            if error.is_none() { "changed" } else { "denied" },
        )
        .await?;
        data.push(DeleteResult { id, error });
    }
    Ok(Json(DataResponse { data }))
}

async fn list_secrets(
    State(state): State<AppState>,
    Path(org_id): Path<Uuid>,
    Query(query): Query<ProjectQuery>,
    auth: SdkAuth,
) -> Result<Json<SecretsListResponse>, AppError> {
    require_org(org_id)?;
    identifiers(&state, &auth.machine, query.project_id).await
}

async fn list_project_secrets(
    State(state): State<AppState>,
    Path(project_id): Path<Uuid>,
    auth: SdkAuth,
) -> Result<Json<SecretsListResponse>, AppError> {
    identifiers(&state, &auth.machine, Some(project_id)).await
}

async fn identifiers(
    state: &AppState,
    machine: &MachineAccount,
    project_id: Option<Uuid>,
) -> Result<Json<SecretsListResponse>, AppError> {
    let repository = SecretRepository::new(state.db.clone());
    let access = AccessRepository::new(state.db.clone());
    let mut secrets = Vec::new();
    for model in repository
        .list(false, project_id)
        .await?
        .into_iter()
        .filter(|model| model.key_cipher.is_some())
    {
        if !access.machine_secret(machine, &model).await?.read {
            continue;
        }
        let projects = if let Some(project_id) = model.project_id.as_deref() {
            let project_id = Uuid::parse_str(project_id).map_err(AppError::internal)?;
            let project = ProjectRepository::new(state.db.clone())
                .get(project_id)
                .await?;
            project
                .name_cipher
                .map(|name| {
                    vec![IdentifierProject {
                        id: project_id,
                        name,
                    }]
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        secrets.push(SecretIdentifier {
            id: Uuid::parse_str(&model.id).map_err(AppError::internal)?,
            organization_id: Uuid::parse_str(ORGANIZATION_ID).map_err(AppError::internal)?,
            key: model.key_cipher.unwrap_or_default(),
            projects,
        });
    }
    Ok(Json(SecretsListResponse { secrets }))
}

async fn get_secret(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    auth: SdkAuth,
) -> Result<Json<SdkSecret>, AppError> {
    let repository = SecretRepository::new(state.db.clone());
    let model = repository.get(id).await?;
    if model.deleted_at.is_some() {
        return Err(AppError::NotFound);
    }
    AccessRepository::new(state.db.clone())
        .machine_secret(&auth.machine, &model)
        .await?
        .require_read()?;
    record_machine_event(
        &state,
        &auth.machine,
        "secret.read",
        "secret",
        id,
        "allowed",
    )
    .await?;
    repository.record_access(&[id]).await?;
    Ok(Json(SdkSecret::try_from(model)?))
}

async fn create_secret(
    State(state): State<AppState>,
    Path(org_id): Path<Uuid>,
    auth: SdkAuth,
    Json(input): Json<CreateSecretRequest>,
) -> Result<(StatusCode, Json<SdkSecret>), AppError> {
    require_org(org_id)?;
    let project_id = single_project(input.project_ids)?;
    let access = AccessRepository::new(state.db.clone());
    if let Some(project_id) = project_id {
        access
            .machine_project(&auth.machine, project_id)
            .await?
            .require_write()?;
    } else if !access.machine_has_any_write(&auth.machine).await? {
        return Err(AppError::Forbidden);
    }
    let policies = policy_change(&auth, input.access_policies_requests)?;
    let model = SecretRepository::new(state.db.clone())
        .create_cipher(input.key, input.value, input.note, project_id)
        .await?;
    let id = Uuid::parse_str(&model.id).map_err(AppError::internal)?;
    if let Some(policies) = policies {
        AccessRepository::new(state.db.clone())
            .replace_secret(id, &policies)
            .await?;
        record_machine_event(
            &state,
            &auth.machine,
            "policy.replace",
            "secret",
            id,
            "changed",
        )
        .await?;
    }
    record_machine_event(
        &state,
        &auth.machine,
        "secret.create",
        "secret",
        id,
        "changed",
    )
    .await?;
    Ok((StatusCode::CREATED, Json(SdkSecret::try_from(model)?)))
}

async fn update_secret(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    auth: SdkAuth,
    Json(input): Json<UpdateSecretRequest>,
) -> Result<Json<SdkSecret>, AppError> {
    // The client-supplied flag is not trusted; the repository compares the content itself.
    let _ = input.value_changed;
    let repository =
        SecretRepository::new(state.db.clone()).acting_as(AuditActor::Machine(auth.machine.id));
    let existing = repository.get(id).await?;
    if existing.deleted_at.is_some() {
        return Err(AppError::NotFound);
    }
    AccessRepository::new(state.db.clone())
        .machine_secret(&auth.machine, &existing)
        .await?
        .require_write()?;
    let project_id = single_project(input.project_ids)?;
    if existing.project_id != project_id.map(|id| id.to_string()) {
        match project_id {
            Some(project_id) => AccessRepository::new(state.db.clone())
                .machine_project(&auth.machine, project_id)
                .await?
                .require_write()?,
            // Taking a secret out of its project changes who can reach it, which only
            // managers may do (the web API reserves it for administrators).
            None if !auth.machine.compatibility_account => return Err(AppError::Forbidden),
            None => {}
        }
    }
    let policies = policy_change(&auth, input.access_policies_requests)?;
    let model = repository
        .update_cipher(id, input.key, input.value, input.note, project_id)
        .await?;
    if let Some(policies) = policies {
        AccessRepository::new(state.db.clone())
            .replace_secret(id, &policies)
            .await?;
        record_machine_event(
            &state,
            &auth.machine,
            "policy.replace",
            "secret",
            id,
            "changed",
        )
        .await?;
    }
    record_machine_event(
        &state,
        &auth.machine,
        "secret.update",
        "secret",
        id,
        "changed",
    )
    .await?;
    Ok(Json(SdkSecret::try_from(model)?))
}

async fn get_secrets_by_ids(
    State(state): State<AppState>,
    auth: SdkAuth,
    Json(input): Json<GetByIdsRequest>,
) -> Result<Json<DataResponse<Vec<SdkSecret>>>, AppError> {
    let access = AccessRepository::new(state.db.clone());
    let mut data = Vec::new();
    for model in SecretRepository::new(state.db.clone())
        .get_many(&input.ids)
        .await?
    {
        if model.key_cipher.is_some() && access.machine_secret(&auth.machine, &model).await?.read {
            data.push(SdkSecret::try_from(model)?);
        }
    }
    record_bulk_read(&state, &auth, &data).await?;
    Ok(Json(DataResponse { data }))
}

async fn delete_secrets(
    State(state): State<AppState>,
    auth: SdkAuth,
    Json(ids): Json<Vec<Uuid>>,
) -> Result<Json<DataResponse<Vec<DeleteResult>>>, AppError> {
    let repository = SecretRepository::new(state.db.clone());
    let access = AccessRepository::new(state.db.clone());
    let mut data = Vec::with_capacity(ids.len());
    for id in ids {
        let error = match repository.get(id).await {
            Ok(model) => match access.machine_secret(&auth.machine, &model).await {
                Ok(permission) if permission.write => repository
                    .set_deleted(&[id], true)
                    .await
                    .err()
                    .map(|_| "Delete failed".into()),
                _ => Some("Permission denied".into()),
            },
            Err(_) => Some("Not found".into()),
        };
        record_machine_event(
            &state,
            &auth.machine,
            "secret.trash",
            "secret",
            id,
            if error.is_none() { "changed" } else { "denied" },
        )
        .await?;
        data.push(DeleteResult { id, error });
    }
    Ok(Json(DataResponse { data }))
}

async fn sync_secrets(
    State(state): State<AppState>,
    Path(org_id): Path<Uuid>,
    Query(query): Query<SyncQuery>,
    auth: SdkAuth,
) -> Result<Json<SyncResponse>, AppError> {
    require_org(org_id)?;
    let last = query
        .last_synced_date
        .as_deref()
        .and_then(|value| {
            time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339).ok()
        })
        .map(|value| value.unix_timestamp_nanos());
    let transaction = state.db.connection().begin().await?;
    let revision = sdk_sync_state::Entity::find_by_id(ORGANIZATION_ID)
        .one(&transaction)
        .await?
        .ok_or_else(|| AppError::internal(anyhow::anyhow!("SDK state is missing")))?
        .revision_nanos;
    let models = secret::Entity::find()
        .order_by_desc(secret::Column::RevisionNanos)
        .all(&transaction)
        .await?;
    transaction.commit().await?;
    let has_changes = last.is_none_or(|last| i128::from(revision) > last);
    let access = AccessRepository::new(state.db.clone());
    let secrets = if has_changes {
        let mut data = Vec::new();
        for model in models {
            if model.deleted_at.is_none()
                && model.key_cipher.is_some()
                && access.machine_secret(&auth.machine, &model).await?.read
            {
                data.push(SdkSecret::try_from(model)?);
            }
        }
        record_bulk_read(&state, &auth, &data).await?;
        Some(DataResponse { data })
    } else {
        None
    };
    Ok(Json(SyncResponse {
        has_changes,
        secrets,
    }))
}

pub async fn health() -> Json<Value> {
    Json(json!({ "status": "healthy", "timestamp": time::OffsetDateTime::now_utc() }))
}

pub async fn help() -> Json<Value> {
    Json(json!({
        "name": "LightBWS",
        "compatibility": "Bitwarden Secrets Manager server",
        "documentation": {
            "officialSdk": "https://github.com/bitwarden/sdk-sm",
            "bws": "https://github.com/bitwarden/sdk-sm/tree/main/crates/bws",
            "fnox": "https://fnox.jdx.dev/providers/bitwarden-sm",
            "secretsManager": "https://bitwarden.com/help/secrets-manager-overview/"
        }
    }))
}

/// One audit event per bulk read, instead of one per secret, recorded before any value is
/// returned, and the last access time of every secret read. Empty reads are not recorded.
async fn record_bulk_read(
    state: &AppState,
    auth: &SdkAuth,
    secrets: &[SdkSecret],
) -> Result<(), AppError> {
    if secrets.is_empty() {
        return Ok(());
    }
    AuditRepository::new(state.db.clone())
        .record(
            AuditActor::Machine(auth.machine.id),
            "secret.read.bulk",
            "organization",
            crate::api::organization_id(),
            "allowed",
        )
        .await?;
    let ids = secrets.iter().map(|secret| secret.id).collect::<Vec<_>>();
    SecretRepository::new(state.db.clone())
        .record_access(&ids)
        .await?;
    Ok(())
}

async fn record_machine_event(
    state: &AppState,
    machine: &MachineAccount,
    action: &str,
    resource_kind: &str,
    resource_id: Uuid,
    outcome: &str,
) -> Result<(), AppError> {
    AuditRepository::new(state.db.clone())
        .record(
            AuditActor::Machine(machine.id),
            action,
            resource_kind,
            Some(resource_id),
            outcome,
        )
        .await
}

async fn echo(_auth: SdkAuth, headers: HeaderMap, Json(value): Json<Value>) -> Json<Value> {
    let _ = headers;
    Json(value)
}

fn require_org(id: Uuid) -> Result<(), AppError> {
    if id.to_string() == ORGANIZATION_ID {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}

fn single_project(ids: Option<Vec<Uuid>>) -> Result<Option<Uuid>, AppError> {
    let ids = ids.unwrap_or_default();
    if ids.len() > 1 {
        return Err(AppError::Validation(
            "at most one project is allowed".into(),
        ));
    }
    Ok(ids.into_iter().next())
}

/// Decides what to do with the `accessPoliciesRequests` field of a secret create or update.
///
/// The official SDK and `bws` never send it (they always leave it `null`), so a missing
/// or empty value is treated as "leave access unchanged". Only manager accounts may use
/// it to change who has access; for everyone else a non-empty policy is refused, because
/// write access to a secret must not let a machine grant or revoke other principals.
fn policy_change(
    auth: &SdkAuth,
    input: Option<SecretAccessPoliciesRequests>,
) -> Result<Option<AccessPolicyInput>, AppError> {
    let Some(input) = input else {
        return Ok(None);
    };
    let policy = sdk_policy(input);
    if policy.users.is_empty() && policy.groups.is_empty() && policy.machines.is_empty() {
        return Ok(None);
    }
    if !auth.machine.compatibility_account {
        return Err(AppError::Forbidden);
    }
    Ok(Some(policy))
}

fn sdk_policy(input: SecretAccessPoliciesRequests) -> AccessPolicyInput {
    fn grants(values: Option<Vec<crate::sdk_models::AccessPolicyRequest>>) -> Vec<GrantInput> {
        values
            .unwrap_or_default()
            .into_iter()
            .map(|grant| GrantInput {
                grantee_id: grant.grantee_id,
                read: grant.read,
                write: grant.write,
            })
            .collect()
    }
    AccessPolicyInput {
        users: grants(input.user_access_policy_requests),
        groups: grants(input.group_access_policy_requests),
        machines: grants(input.service_account_access_policy_requests),
    }
}
