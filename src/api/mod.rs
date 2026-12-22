pub mod access;
pub mod admin;
pub mod auth;
pub mod backups;
pub mod passkeys;
pub mod sdk;
pub mod transfer;
pub mod two_factor;
pub mod web_data;

use axum::Router;
use uuid::Uuid;

use crate::{
    AppState,
    domain::audit::{AuditActor, AuditRepository},
    error::AppError,
};

/// Records one audit event for a request.
pub(crate) async fn record_event(
    state: &AppState,
    actor: AuditActor,
    action: &str,
    resource_kind: &str,
    resource_id: Option<Uuid>,
    outcome: &str,
) -> Result<(), AppError> {
    AuditRepository::new(state.db.clone())
        .record(actor, action, resource_kind, resource_id, outcome)
        .await
}

/// The fixed organization id, as the resource of organization-wide events.
pub(crate) fn organization_id() -> Option<Uuid> {
    Uuid::parse_str(crate::domain::ORGANIZATION_ID).ok()
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .nest("/auth", auth::routes())
        .nest("/admin", admin::routes())
        .nest("/backups", backups::routes())
        .merge(access::web_routes())
        .merge(web_data::routes())
}
