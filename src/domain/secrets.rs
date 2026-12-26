use std::collections::HashMap;

use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, ConnectionTrait, DatabaseBackend, EntityTrait,
    IntoActiveModel, QueryFilter, QueryOrder, Statement, TransactionTrait, Value,
};
use serde::Serialize;
use uuid::Uuid;

use crate::{
    db::{
        Database,
        entities::{project, secret},
    },
    domain::{
        access::Permission,
        audit::AuditActor,
        next_sdk_revision, now,
        secret_history::{SecretContent, find_version, record_replaced},
    },
    error::AppError,
    sdk_crypto::OrganizationKey,
};

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WebSecret {
    pub id: Uuid,
    pub project_id: Option<Uuid>,
    pub key: String,
    /// Present on single-secret responses only. Lists leave it out (see [`Self::summary`]).
    pub value: Option<String>,
    /// Whether the secret has a value, so a list can show a mask without carrying the value.
    pub has_value: bool,
    pub note: String,
    pub sdk_encrypted: bool,
    pub deleted_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
    /// When a machine account last read the value, singly or in bulk. Web UI reads don't count.
    pub last_accessed_at: Option<i64>,
    pub permissions: Permission,
}

/// Secrets written per statement when recording reads, well under SQLite's parameter limit.
const ACCESS_BATCH: usize = 500;

#[derive(Clone)]
pub struct SecretRepository {
    db: Database,
    actor: AuditActor,
}

impl SecretRepository {
    pub fn new(db: Database) -> Self {
        Self {
            db,
            actor: AuditActor::System,
        }
    }

    /// Names who is making changes, so replaced content is attributed in the version history.
    /// Without it changes are attributed to the system.
    pub fn acting_as(mut self, actor: AuditActor) -> Self {
        self.actor = actor;
        self
    }

    pub async fn list(
        &self,
        include_deleted: bool,
        project_id: Option<Uuid>,
    ) -> Result<Vec<secret::Model>, AppError> {
        let mut query = secret::Entity::find().order_by_desc(secret::Column::UpdatedAt);
        if !include_deleted {
            query = query.filter(secret::Column::DeletedAt.is_null());
        }
        if let Some(project_id) = project_id {
            query = query.filter(secret::Column::ProjectId.eq(project_id.to_string()));
        }
        Ok(query.all(self.db.connection()).await?)
    }

    pub async fn get(&self, id: Uuid) -> Result<secret::Model, AppError> {
        secret::Entity::find_by_id(id.to_string())
            .one(self.db.connection())
            .await?
            .ok_or(AppError::NotFound)
    }

    /// Records that a machine account just read the values of these secrets. Times only move forward, so a
    /// slow request that finishes late cannot move a secret's last access back. Returns the time
    /// recorded.
    pub async fn record_access(&self, ids: &[Uuid]) -> Result<i64, AppError> {
        let timestamp = now();
        for chunk in ids.chunks(ACCESS_BATCH) {
            let placeholders = vec!["(?, ?)"; chunk.len()].join(", ");
            let values = chunk
                .iter()
                .flat_map(|id| [Value::from(id.to_string()), Value::from(timestamp)])
                .collect::<Vec<_>>();
            self.db
                .connection()
                .execute_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    format!(
                        "INSERT INTO secret_access (secret_id, last_accessed_at) VALUES {placeholders} \
                         ON CONFLICT(secret_id) DO UPDATE \
                         SET last_accessed_at = MAX(last_accessed_at, excluded.last_accessed_at)"
                    ),
                    values,
                ))
                .await?;
        }
        Ok(timestamp)
    }

    /// The last access time of one secret, if it has been read.
    pub async fn last_accessed_one(&self, id: Uuid) -> Result<Option<i64>, AppError> {
        let row = self
            .db
            .connection()
            .query_one_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "SELECT last_accessed_at FROM secret_access WHERE secret_id = ?",
                [id.to_string().into()],
            ))
            .await?;
        Ok(row
            .map(|row| row.try_get::<i64>("", "last_accessed_at"))
            .transpose()?)
    }

    /// The last access time of every secret that has been read, keyed by secret id.
    pub async fn last_accessed(&self) -> Result<HashMap<Uuid, i64>, AppError> {
        let rows = self
            .db
            .connection()
            .query_all_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT secret_id, last_accessed_at FROM secret_access",
            ))
            .await?;
        rows.into_iter()
            .map(|row| {
                let id = row.try_get::<String>("", "secret_id")?;
                let at = row.try_get::<i64>("", "last_accessed_at")?;
                Ok((Uuid::parse_str(&id).map_err(AppError::internal)?, at))
            })
            .collect()
    }

    pub async fn get_many(&self, ids: &[Uuid]) -> Result<Vec<secret::Model>, AppError> {
        Ok(secret::Entity::find()
            .filter(secret::Column::Id.is_in(ids.iter().map(Uuid::to_string)))
            .filter(secret::Column::DeletedAt.is_null())
            .all(self.db.connection())
            .await?)
    }

    pub async fn create_plain(
        &self,
        key: &str,
        value: &str,
        note: &str,
        project_id: impl Into<Option<Uuid>>,
    ) -> Result<WebSecret, AppError> {
        validate_plain(key, value, note)?;
        let project_id = project_id.into();
        let timestamp = now();
        let transaction = self.db.connection().begin().await?;
        if let Some(project_id) = project_id {
            require_active_project(&transaction, project_id).await?;
        }
        let revision_nanos = next_sdk_revision(&transaction).await?;
        let model = secret::ActiveModel {
            id: Set(Uuid::new_v4().to_string()),
            project_id: Set(project_id.map(|id| id.to_string())),
            key_cipher: Set(None),
            value_cipher: Set(None),
            note_cipher: Set(None),
            key_plain: Set(Some(key.trim().into())),
            value_plain: Set(Some(value.into())),
            note_plain: Set(Some(note.into())),
            deleted_at: Set(None),
            created_at: Set(timestamp),
            updated_at: Set(timestamp),
            revision_nanos: Set(revision_nanos),
        }
        .insert(&transaction)
        .await?;
        transaction.commit().await?;
        WebSecret::from_model(model, self.db.organization_key())
    }

    pub async fn create_web(
        &self,
        key: &str,
        value: &str,
        note: &str,
        project_id: impl Into<Option<Uuid>>,
    ) -> Result<WebSecret, AppError> {
        validate_plain(key, value, note)?;
        let project_id = project_id.into();
        let sdk_encrypted = match project_id {
            Some(project_id) => self.get_project(project_id).await?.name_cipher.is_some(),
            None => true,
        };
        if sdk_encrypted {
            let model = self
                .create_cipher(
                    self.db.organization_key().encrypt(key.trim())?,
                    self.db.organization_key().encrypt(value)?,
                    self.db.organization_key().encrypt(note)?,
                    project_id,
                )
                .await?;
            WebSecret::from_model(model, self.db.organization_key())
        } else {
            self.create_plain(key, value, note, project_id).await
        }
    }

    pub async fn create_cipher(
        &self,
        key: String,
        value: String,
        note: String,
        project_id: impl Into<Option<Uuid>>,
    ) -> Result<secret::Model, AppError> {
        validate_cipher(&key, &value, &note)?;
        let project_id = project_id.into();
        let timestamp = now();
        let transaction = self.db.connection().begin().await?;
        if let Some(project_id) = project_id {
            require_active_project(&transaction, project_id).await?;
        }
        let revision_nanos = next_sdk_revision(&transaction).await?;
        let model = secret::ActiveModel {
            id: Set(Uuid::new_v4().to_string()),
            project_id: Set(project_id.map(|id| id.to_string())),
            key_cipher: Set(Some(key)),
            value_cipher: Set(Some(value)),
            note_cipher: Set(Some(note)),
            key_plain: Set(None),
            value_plain: Set(None),
            note_plain: Set(None),
            deleted_at: Set(None),
            created_at: Set(timestamp),
            updated_at: Set(timestamp),
            revision_nanos: Set(revision_nanos),
        }
        .insert(&transaction)
        .await?;
        transaction.commit().await?;
        Ok(model)
    }

    pub async fn update_plain(
        &self,
        id: Uuid,
        key: &str,
        value: &str,
        note: &str,
        project_id: impl Into<Option<Uuid>>,
    ) -> Result<WebSecret, AppError> {
        validate_plain(key, value, note)?;
        let project_id = project_id.into();
        let transaction = self.db.connection().begin().await?;
        if let Some(project_id) = project_id {
            require_active_project(&transaction, project_id).await?;
        }
        let model = secret::Entity::find_by_id(id.to_string())
            .one(&transaction)
            .await?
            .ok_or(AppError::NotFound)?;
        let content = SecretContent::Plain {
            key: key.trim().into(),
            value: value.into(),
            note: note.into(),
        };
        self.record_replaced(&transaction, &model, &content).await?;
        let revision_nanos = next_sdk_revision(&transaction).await?;
        let mut active = model.into_active_model();
        content.apply(&mut active);
        active.project_id = Set(project_id.map(|id| id.to_string()));
        active.updated_at = Set(now());
        active.revision_nanos = Set(revision_nanos);
        let model = active.update(&transaction).await?;
        transaction.commit().await?;
        WebSecret::from_model(model, self.db.organization_key())
    }

    pub async fn update_web(
        &self,
        id: Uuid,
        key: &str,
        value: &str,
        note: &str,
        project_id: impl Into<Option<Uuid>>,
    ) -> Result<WebSecret, AppError> {
        validate_plain(key, value, note)?;
        let project_id = project_id.into();
        let existing = self.get(id).await?;
        let sdk_encrypted = match project_id {
            Some(project_id) => self.get_project(project_id).await?.name_cipher.is_some(),
            None => existing.key_cipher.is_some(),
        };
        if sdk_encrypted {
            let model = self
                .update_cipher(
                    id,
                    self.db.organization_key().encrypt(key.trim())?,
                    self.db.organization_key().encrypt(value)?,
                    self.db.organization_key().encrypt(note)?,
                    project_id,
                )
                .await?;
            WebSecret::from_model(model, self.db.organization_key())
        } else {
            self.update_plain(id, key, value, note, project_id).await
        }
    }

    pub async fn update_cipher(
        &self,
        id: Uuid,
        key: String,
        value: String,
        note: String,
        project_id: impl Into<Option<Uuid>>,
    ) -> Result<secret::Model, AppError> {
        validate_cipher(&key, &value, &note)?;
        let project_id = project_id.into();
        let transaction = self.db.connection().begin().await?;
        if let Some(project_id) = project_id {
            require_active_project(&transaction, project_id).await?;
        }
        let model = secret::Entity::find_by_id(id.to_string())
            .one(&transaction)
            .await?
            .ok_or(AppError::NotFound)?;
        let content = SecretContent::Cipher { key, value, note };
        self.record_replaced(&transaction, &model, &content).await?;
        let revision_nanos = next_sdk_revision(&transaction).await?;
        let mut active = model.into_active_model();
        content.apply(&mut active);
        active.project_id = Set(project_id.map(|id| id.to_string()));
        active.updated_at = Set(now());
        active.revision_nanos = Set(revision_nanos);
        let model = active.update(&transaction).await?;
        transaction.commit().await?;
        Ok(model)
    }

    /// Makes an earlier version the current content again. The content it replaces becomes a new
    /// version, so a restore can itself be undone. Only key, value and note change; the project
    /// and the access policy stay as they are.
    pub async fn restore_version(&self, id: Uuid, version: i64) -> Result<WebSecret, AppError> {
        let transaction = self.db.connection().begin().await?;
        let model = secret::Entity::find_by_id(id.to_string())
            .one(&transaction)
            .await?
            .ok_or(AppError::NotFound)?;
        let stored = find_version(&transaction, id, version).await?;
        let content = SecretContent::of_version(&stored)?.in_mode_of(
            &SecretContent::of_secret(&model)?,
            self.db.organization_key(),
        )?;
        self.record_replaced(&transaction, &model, &content).await?;
        let revision_nanos = next_sdk_revision(&transaction).await?;
        let timestamp = now().max(model.updated_at);
        let mut active = model.into_active_model();
        content.apply(&mut active);
        active.updated_at = Set(timestamp);
        active.revision_nanos = Set(revision_nanos);
        let model = active.update(&transaction).await?;
        transaction.commit().await?;
        WebSecret::from_model(model, self.db.organization_key())
    }

    async fn record_replaced(
        &self,
        connection: &impl sea_orm::ConnectionTrait,
        existing: &secret::Model,
        replacement: &SecretContent,
    ) -> Result<bool, AppError> {
        record_replaced(
            connection,
            existing,
            replacement,
            self.db.organization_key(),
            self.actor,
            self.db.secret_history_limit(),
        )
        .await
    }

    pub async fn set_deleted(&self, ids: &[Uuid], deleted: bool) -> Result<(), AppError> {
        if ids.is_empty() {
            return Ok(());
        }
        let transaction = self.db.connection().begin().await?;
        let models = secret::Entity::find()
            .filter(secret::Column::Id.is_in(ids.iter().map(Uuid::to_string)))
            .all(&transaction)
            .await?;
        if models.is_empty() {
            transaction.commit().await?;
            return Ok(());
        }
        let timestamp = now();
        let revision_nanos = next_sdk_revision(&transaction).await?;
        for model in models {
            let mut active = model.into_active_model();
            active.deleted_at = Set(deleted.then_some(timestamp));
            active.updated_at = Set(timestamp);
            active.revision_nanos = Set(revision_nanos);
            active.update(&transaction).await?;
        }
        transaction.commit().await?;
        Ok(())
    }

    pub async fn purge(&self, id: Uuid) -> Result<(), AppError> {
        let transaction = self.db.connection().begin().await?;
        if secret::Entity::find_by_id(id.to_string())
            .one(&transaction)
            .await?
            .is_none()
        {
            return Err(AppError::NotFound);
        }
        next_sdk_revision(&transaction).await?;
        secret::Entity::delete_by_id(id.to_string())
            .exec(&transaction)
            .await?;
        transaction.commit().await?;
        Ok(())
    }

    async fn get_project(&self, id: Uuid) -> Result<project::Model, AppError> {
        project::Entity::find_by_id(id.to_string())
            .filter(project::Column::DeletedAt.is_null())
            .one(self.db.connection())
            .await?
            .ok_or_else(|| {
                AppError::Validation("secret project does not exist or is deleted".into())
            })
    }
}

impl WebSecret {
    /// The secret without its value, for list responses. The value is never decrypted, so
    /// opening a list does not pull every secret into the browser.
    pub fn summary(mut value: secret::Model, key: &OrganizationKey) -> Result<Self, AppError> {
        let has_value = value.value_plain.is_some() || value.value_cipher.is_some();
        value.value_plain = None;
        value.value_cipher = None;
        let mut summary = Self::from_model(value, key)?;
        summary.has_value = has_value;
        Ok(summary)
    }

    pub fn from_model(mut value: secret::Model, key: &OrganizationKey) -> Result<Self, AppError> {
        let sdk_encrypted = value.key_cipher.is_some();
        let plain_value = match (value.value_plain.take(), value.value_cipher.take()) {
            (Some(value), _) => Some(value),
            (_, Some(cipher)) => key.decrypt(&cipher).ok(),
            _ => None,
        };
        Ok(Self {
            id: Uuid::parse_str(&value.id).map_err(AppError::internal)?,
            project_id: value
                .project_id
                .map(|id| Uuid::parse_str(&id).map_err(AppError::internal))
                .transpose()?,
            key: match (value.key_plain, value.key_cipher) {
                (Some(key), _) => key,
                (_, Some(cipher)) => key
                    .decrypt(&cipher)
                    .unwrap_or_else(|_| "Encrypted SDK secret".into()),
                _ => return Err(AppError::internal(anyhow::anyhow!("secret key missing"))),
            },
            has_value: plain_value.is_some(),
            value: plain_value,
            note: match (value.note_plain, value.note_cipher) {
                (Some(note), _) => note,
                (_, Some(cipher)) => key.decrypt(&cipher).unwrap_or_default(),
                _ => String::new(),
            },
            sdk_encrypted,
            deleted_at: value.deleted_at,
            created_at: value.created_at,
            updated_at: value.updated_at,
            last_accessed_at: None,
            permissions: Permission::FULL,
        })
    }
}

async fn require_active_project(
    connection: &impl sea_orm::ConnectionTrait,
    project_id: Uuid,
) -> Result<(), AppError> {
    project::Entity::find_by_id(project_id.to_string())
        .filter(project::Column::DeletedAt.is_null())
        .one(connection)
        .await?
        .map(|_| ())
        .ok_or_else(|| AppError::Validation("secret project does not exist or is deleted".into()))
}

fn validate_plain(key: &str, value: &str, note: &str) -> Result<(), AppError> {
    if key.trim().is_empty()
        || key.chars().count() > 500
        || value.len() > 1024 * 1024
        || note.len() > 64 * 1024
        || key.chars().any(char::is_control)
    {
        return Err(AppError::Validation("secret fields are invalid".into()));
    }
    Ok(())
}

fn validate_cipher(key: &str, value: &str, note: &str) -> Result<(), AppError> {
    if key.is_empty()
        || key.len() > 32 * 1024
        || value.is_empty()
        || value.len() > 2 * 1024 * 1024
        || note.len() > 128 * 1024
    {
        return Err(AppError::Validation(
            "encrypted secret fields are invalid".into(),
        ));
    }
    Ok(())
}
