use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::TryRng;
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, ConnectionTrait, DatabaseBackend, DbErr,
    EntityTrait, IntoActiveModel, QueryFilter, Statement, TransactionTrait,
};
use serde::{Deserialize, Serialize};

use crate::{
    crypto::MasterKey,
    db::{
        Database,
        entities::{
            audit_event, audit_setting, backup_target, group, group_member, machine_access_token,
            machine_account, machine_group_grant, machine_session, machine_user_grant, project,
            project_group_grant, project_machine_grant, project_user_grant, secret,
            secret_group_grant, secret_machine_grant, secret_user_grant, secret_version, user,
            user_passkey, user_recovery_code,
        },
    },
    domain::{
        ORGANIZATION_ID,
        audit::AuditActor,
        backups::{
            BackupCredentials, BackupEncryption, BackupPublicConfig, decode_credentials,
            encode_credentials, validate_restored_target,
        },
        next_sdk_revision,
        secret_history::{SecretContent, prune, record_replaced},
        two_factor::{ExportedTotp, TwoFactorRepository},
    },
    error::AppError,
    sdk_crypto::{OrganizationKey, legacy},
};

const EXPORT_MAGIC: &[u8; 8] = b"LBWSX01\0";
const AUTOMATIC_MAGIC: &[u8] = b"LIGHTBWS-BACKUP-V1\n";
const PLAIN_MAGIC: &[u8] = b"LIGHTBWS-PLAIN-V2\n";
const BACKUP_AAD: &[u8] = b"lightbws-backup-v1";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const MAX_EXPORT_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupScopes {
    #[serde(default)]
    pub identities: bool,
    #[serde(default)]
    pub machine_accounts: bool,
    #[serde(default)]
    pub access_policies: bool,
    #[serde(default)]
    pub audit: bool,
    #[serde(default)]
    pub backup_targets: bool,
}

impl BackupScopes {
    pub const fn full_instance() -> Self {
        Self {
            identities: true,
            machine_accounts: true,
            access_policies: true,
            audit: true,
            backup_targets: true,
        }
    }

    pub fn validate(self) -> Result<(), AppError> {
        if self.machine_accounts && !self.identities {
            return Err(AppError::Validation(
                "backup scope dependencies are incomplete".into(),
            ));
        }
        if self.access_policies && (!self.identities || !self.machine_accounts) {
            return Err(AppError::Validation(
                "backup scope dependencies are incomplete".into(),
            ));
        }
        Ok(())
    }

    pub const fn is_full_instance(self) -> bool {
        self.identities
            && self.machine_accounts
            && self.access_policies
            && self.audit
            && self.backup_targets
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ArchiveKind {
    Passphrase,
    MasterKey,
    Plaintext,
}

pub fn inspect_archive(value: &[u8]) -> Result<ArchiveKind, AppError> {
    if value.starts_with(EXPORT_MAGIC) {
        Ok(ArchiveKind::Passphrase)
    } else if value.starts_with(AUTOMATIC_MAGIC) {
        Ok(ArchiveKind::MasterKey)
    } else if value.starts_with(PLAIN_MAGIC) {
        Ok(ArchiveKind::Plaintext)
    } else {
        Err(AppError::Validation("invalid LightBWS backup".into()))
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DatabaseDump {
    version: u8,
    exported_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sdk_transport_key: Option<String>,
    projects: Vec<ProjectRecord>,
    secrets: Vec<SecretRecord>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DatabaseDumpV3 {
    version: u8,
    exported_at: i64,
    scopes: BackupScopes,
    /// SDK ciphertext in the archive is re-encrypted under this one-off key, so an archive is as
    /// portable as its plaintext columns without exposing the source instance key. Archives
    /// written before per-instance keys omit it and use the published legacy key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sdk_transport_key: Option<String>,
    /// Identifies the source instance key. Machine access tokens wrap that key, so they only stay
    /// usable when restored into an instance with the same key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    organization_key_fingerprint: Option<String>,
    projects: Vec<ProjectRecord>,
    secrets: Vec<SecretRecord>,
    /// Earlier versions of the secrets above. History travels with secrets and needs no scope;
    /// archives written before version history existed omit the section.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secret_versions: Option<Vec<SecretVersionRecord>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    users: Option<Vec<user::Model>>,
    /// Confirmed TOTP secrets, part of the identities scope. They are stored under the source
    /// master key, which the destination does not have, so the archive carries them decrypted
    /// (inside its own encryption) the same way it carries backup target credentials. Archives
    /// written before two-factor sign-in existed omit both sections.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    user_totp: Option<Vec<UserTotpRecord>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    user_recovery_codes: Option<Vec<user_recovery_code::Model>>,
    /// Passkeys, part of the identities scope. They hold public keys only and work on the
    /// destination when it is served from the same host name. Archives written before passkeys
    /// existed omit the section.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    user_passkeys: Option<Vec<user_passkey::Model>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    groups: Option<Vec<group::Model>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    group_members: Option<Vec<group_member::Model>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    machine_accounts: Option<Vec<machine_account::Model>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    machine_access_tokens: Option<Vec<machine_access_token::Model>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    project_user_grants: Option<Vec<project_user_grant::Model>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    project_group_grants: Option<Vec<project_group_grant::Model>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    project_machine_grants: Option<Vec<project_machine_grant::Model>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secret_user_grants: Option<Vec<secret_user_grant::Model>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secret_group_grants: Option<Vec<secret_group_grant::Model>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secret_machine_grants: Option<Vec<secret_machine_grant::Model>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    machine_user_grants: Option<Vec<machine_user_grant::Model>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    machine_group_grants: Option<Vec<machine_group_grant::Model>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    audit_settings: Option<Vec<audit_setting::Model>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    audit_events: Option<Vec<audit_event::Model>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    backup_targets: Option<Vec<BackupTargetRecord>>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BackupTargetRecord {
    id: String,
    display_name: String,
    config: BackupPublicConfig,
    credentials: BackupCredentials,
    scopes: BackupScopes,
    encryption: BackupEncryption,
    enabled: bool,
    schedule_enabled: bool,
    interval_hours: i32,
    next_run_at: Option<i64>,
    last_run_at: Option<i64>,
    last_status: Option<String>,
    last_error: Option<String>,
    created_at: i64,
    updated_at: i64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProjectRecord {
    id: String,
    organization_id: String,
    name_cipher: Option<String>,
    name_plain: Option<String>,
    deleted_at: Option<i64>,
    created_at: i64,
    updated_at: i64,
    revision_nanos: i64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SecretRecord {
    id: String,
    organization_id: String,
    project_id: Option<String>,
    key_cipher: Option<String>,
    value_cipher: Option<String>,
    note_cipher: Option<String>,
    key_plain: Option<String>,
    value_plain: Option<String>,
    note_plain: Option<String>,
    deleted_at: Option<i64>,
    created_at: i64,
    updated_at: i64,
    revision_nanos: i64,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UserTotpRecord {
    user_id: String,
    /// Base32, as an authenticator app would hold it.
    secret: String,
    confirmed_at: i64,
    last_used_step: Option<i64>,
    created_at: i64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SecretVersionRecord {
    id: String,
    secret_id: String,
    version: i64,
    project_id: Option<String>,
    key_cipher: Option<String>,
    value_cipher: Option<String>,
    note_cipher: Option<String>,
    key_plain: Option<String>,
    value_plain: Option<String>,
    note_plain: Option<String>,
    actor_kind: String,
    actor_id: Option<String>,
    valid_from: i64,
    replaced_at: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportSummary {
    pub projects: usize,
    pub secrets: usize,
    pub full_instance: bool,
    pub revoked_access_tokens: usize,
    /// Well-formed SDK ciphertext the archive key could not decrypt, kept unchanged.
    pub unreadable_sdk_values: usize,
}

pub async fn dump_database(db: &Database) -> Result<Vec<u8>, AppError> {
    let transaction = db.connection().begin().await?;
    let estimate = transaction
        .query_one_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            r#"
            SELECT
                COALESCE((SELECT SUM(
                    LENGTH(id) + LENGTH(organization_id) + COALESCE(LENGTH(name_cipher), 0)
                    + COALESCE(LENGTH(name_plain), 0) + 512
                ) FROM projects), 0)
                + COALESCE((SELECT SUM(
                    LENGTH(id) + COALESCE(LENGTH(project_id), 0)
                    + COALESCE(LENGTH(key_cipher), 0) + COALESCE(LENGTH(value_cipher), 0)
                    + COALESCE(LENGTH(note_cipher), 0) + COALESCE(LENGTH(key_plain), 0)
                    + COALESCE(LENGTH(value_plain), 0) + COALESCE(LENGTH(note_plain), 0) + 768
                ) FROM secrets), 0) AS estimated_bytes
            "#,
        ))
        .await?
        .ok_or_else(|| AppError::internal(anyhow::anyhow!("export size query failed")))?
        .try_get::<i64>("", "estimated_bytes")?;
    if estimate > i64::try_from(MAX_EXPORT_BYTES).expect("export limit fits in i64") {
        return Err(AppError::Validation(
            "database export exceeds the 64 MiB safety limit".into(),
        ));
    }
    let transport = transport_key()?;
    let projects = export_projects(&transaction, db.organization_key(), &transport).await?;
    let secrets = export_secrets(&transaction, db.organization_key(), &transport).await?;
    transaction.commit().await?;
    let serialized = serde_json::to_vec(&DatabaseDump {
        version: 1,
        exported_at: super::now(),
        sdk_transport_key: Some(transport.to_base64().to_string()),
        projects,
        secrets,
    })
    .map_err(AppError::internal)?;
    if serialized.len() > MAX_EXPORT_BYTES {
        return Err(AppError::Validation(
            "database export exceeds the 64 MiB safety limit".into(),
        ));
    }
    Ok(serialized)
}

pub async fn dump_database_scoped(
    db: &Database,
    master_key: &MasterKey,
    scopes: BackupScopes,
) -> Result<Vec<u8>, AppError> {
    scopes.validate()?;
    let transaction = db.connection().begin().await?;
    let transport = transport_key()?;
    let projects = export_projects(&transaction, db.organization_key(), &transport).await?;
    let secrets = export_secrets(&transaction, db.organization_key(), &transport).await?;
    let secret_versions =
        export_secret_versions(&transaction, db.organization_key(), &transport).await?;
    let users = optional_models::<user::Entity>(&transaction, scopes.identities).await?;
    let user_totp = if scopes.identities {
        Some(
            TwoFactorRepository::new(db.clone(), master_key.clone())
                .export_totp(&transaction)
                .await?
                .into_iter()
                .map(|record| UserTotpRecord {
                    user_id: record.user_id,
                    secret: record.secret,
                    confirmed_at: record.confirmed_at,
                    last_used_step: record.last_used_step,
                    created_at: record.created_at,
                })
                .collect(),
        )
    } else {
        None
    };
    let user_recovery_codes =
        optional_models::<user_recovery_code::Entity>(&transaction, scopes.identities).await?;
    let user_passkeys =
        optional_models::<user_passkey::Entity>(&transaction, scopes.identities).await?;
    let groups = optional_models::<group::Entity>(&transaction, scopes.identities).await?;
    let group_members =
        optional_models::<group_member::Entity>(&transaction, scopes.identities).await?;
    let machine_accounts =
        optional_models::<machine_account::Entity>(&transaction, scopes.machine_accounts).await?;
    let machine_access_tokens =
        optional_models::<machine_access_token::Entity>(&transaction, scopes.machine_accounts)
            .await?;
    let project_user_grants =
        optional_models::<project_user_grant::Entity>(&transaction, scopes.access_policies).await?;
    let project_group_grants =
        optional_models::<project_group_grant::Entity>(&transaction, scopes.access_policies)
            .await?;
    let project_machine_grants =
        optional_models::<project_machine_grant::Entity>(&transaction, scopes.access_policies)
            .await?;
    let secret_user_grants =
        optional_models::<secret_user_grant::Entity>(&transaction, scopes.access_policies).await?;
    let secret_group_grants =
        optional_models::<secret_group_grant::Entity>(&transaction, scopes.access_policies).await?;
    let secret_machine_grants =
        optional_models::<secret_machine_grant::Entity>(&transaction, scopes.access_policies)
            .await?;
    let machine_user_grants =
        optional_models::<machine_user_grant::Entity>(&transaction, scopes.access_policies).await?;
    let machine_group_grants =
        optional_models::<machine_group_grant::Entity>(&transaction, scopes.access_policies)
            .await?;
    let audit_settings =
        optional_models::<audit_setting::Entity>(&transaction, scopes.audit).await?;
    let audit_events = optional_models::<audit_event::Entity>(&transaction, scopes.audit).await?;
    let backup_targets = if scopes.backup_targets {
        let mut records = Vec::new();
        for model in backup_target::Entity::find().all(&transaction).await? {
            let id = uuid::Uuid::parse_str(&model.id).map_err(AppError::internal)?;
            let plaintext = master_key
                .decrypt(id.as_bytes(), &model.credentials_cipher)
                .map_err(AppError::internal)?;
            records.push(BackupTargetRecord {
                id: model.id,
                display_name: model.display_name,
                config: serde_json::from_str(&model.public_config_json)
                    .map_err(AppError::internal)?,
                credentials: decode_credentials(&model.kind, &plaintext)?,
                scopes: serde_json::from_str(&model.scopes_json).map_err(AppError::internal)?,
                encryption: match model.encryption_mode.as_str() {
                    "master_key" => BackupEncryption::MasterKey,
                    "plaintext" => BackupEncryption::Plaintext,
                    _ => {
                        return Err(AppError::internal(anyhow::anyhow!(
                            "invalid stored backup encryption mode"
                        )));
                    }
                },
                enabled: model.enabled,
                schedule_enabled: model.schedule_enabled,
                interval_hours: model.interval_hours,
                next_run_at: model.next_run_at,
                last_run_at: model.last_run_at,
                last_status: model.last_status,
                last_error: model.last_error,
                created_at: model.created_at,
                updated_at: model.updated_at,
            });
        }
        Some(records)
    } else {
        None
    };
    transaction.commit().await?;
    let serialized = serde_json::to_vec(&DatabaseDumpV3 {
        version: 3,
        exported_at: super::now(),
        scopes,
        sdk_transport_key: Some(transport.to_base64().to_string()),
        organization_key_fingerprint: Some(db.organization_key().fingerprint()),
        projects,
        secrets,
        secret_versions: Some(secret_versions),
        users,
        user_totp,
        user_recovery_codes,
        user_passkeys,
        groups,
        group_members,
        machine_accounts,
        machine_access_tokens,
        project_user_grants,
        project_group_grants,
        project_machine_grants,
        secret_user_grants,
        secret_group_grants,
        secret_machine_grants,
        machine_user_grants,
        machine_group_grants,
        audit_settings,
        audit_events,
        backup_targets,
    })
    .map_err(AppError::internal)?;
    if serialized.len() > MAX_EXPORT_BYTES {
        return Err(AppError::Validation(
            "database export exceeds the 64 MiB safety limit".into(),
        ));
    }
    Ok(serialized)
}

async fn optional_models<E>(
    connection: &impl ConnectionTrait,
    selected: bool,
) -> Result<Option<Vec<E::Model>>, AppError>
where
    E: EntityTrait,
    E::Model: Send + Sync,
{
    if selected {
        Ok(Some(E::find().all(connection).await?))
    } else {
        Ok(None)
    }
}

pub async fn import_database(db: &Database, bytes: &[u8]) -> Result<ImportSummary, AppError> {
    validate_import_size(bytes)?;
    let dump: DatabaseDump = serde_json::from_slice(bytes)
        .map_err(|_| AppError::Validation("invalid LightBWS export".into()))?;
    if dump.version != 1
        || dump
            .projects
            .iter()
            .any(|record| record.organization_id != ORGANIZATION_ID)
        || dump
            .secrets
            .iter()
            .any(|record| record.organization_id != ORGANIZATION_ID)
    {
        return Err(AppError::Validation("unsupported LightBWS export".into()));
    }
    let project_count = dump.projects.len();
    let secret_count = dump.secrets.len();
    let transport = parse_transport_key(dump.sdk_transport_key.as_deref())?;
    let mut dump = dump;
    let unreadable_sdk_values = import_ciphers(
        &mut dump.projects,
        &mut dump.secrets,
        transport.as_ref(),
        db.organization_key(),
    )?;
    let transaction = db.connection().begin().await?;
    let import_revision = if secret_count == 0 {
        None
    } else {
        Some(next_sdk_revision(&transaction).await?)
    };
    for record in dump.projects {
        validate_project_record(&record)?;
        if let Some(model) = project::Entity::find_by_id(&record.id)
            .one(&transaction)
            .await?
        {
            let mut active = model.into_active_model();
            active.organization_id = Set(record.organization_id);
            active.name_cipher = Set(record.name_cipher);
            active.name_plain = Set(record.name_plain);
            active.deleted_at = Set(record.deleted_at);
            active.created_at = Set(record.created_at);
            active.updated_at = Set(record.updated_at);
            active.revision_nanos = Set(record.revision_nanos);
            active.update(&transaction).await?;
        } else {
            project::ActiveModel {
                id: Set(record.id),
                organization_id: Set(record.organization_id),
                name_cipher: Set(record.name_cipher),
                name_plain: Set(record.name_plain),
                deleted_at: Set(record.deleted_at),
                created_at: Set(record.created_at),
                updated_at: Set(record.updated_at),
                revision_nanos: Set(record.revision_nanos),
            }
            .insert(&transaction)
            .await?;
        }
    }
    for record in dump.secrets {
        validate_secret_record(&record)?;
        if let Some(model) = secret::Entity::find_by_id(&record.id)
            .one(&transaction)
            .await?
        {
            record_overwritten(&transaction, db, &model, &record).await?;
            let mut active = model.into_active_model();
            apply_secret(&mut active, record, import_revision);
            active.update(&transaction).await?;
        } else {
            let mut active = secret::ActiveModel {
                id: Set(record.id.clone()),
                ..Default::default()
            };
            apply_secret(&mut active, record, import_revision);
            active.insert(&transaction).await?;
        }
    }
    transaction.commit().await?;
    Ok(ImportSummary {
        projects: project_count,
        secrets: secret_count,
        full_instance: false,
        revoked_access_tokens: 0,
        unreadable_sdk_values,
    })
}

pub async fn import_database_scoped(
    db: &Database,
    master_key: &MasterKey,
    bytes: &[u8],
    replace: bool,
    allow_plaintext_backups: bool,
) -> Result<ImportSummary, AppError> {
    validate_import_size(bytes)?;
    let version = serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()
        .and_then(|value| value.get("version").and_then(serde_json::Value::as_u64));
    if version == Some(1) {
        if replace {
            return Err(AppError::Validation(
                "replace restore requires a version 3 full-instance backup".into(),
            ));
        }
        return import_database(db, bytes).await;
    }
    let dump: DatabaseDumpV3 = serde_json::from_slice(bytes)
        .map_err(|_| AppError::Validation("invalid LightBWS export".into()))?;
    if dump.version != 3 {
        return Err(AppError::Validation("unsupported LightBWS export".into()));
    }
    let scopes = dump.scopes;
    scopes.validate()?;
    validate_v3_sections(&dump)?;
    if scopes.audit && !matches!(dump.audit_settings.as_deref(), Some([setting]) if setting.id == 1)
    {
        return Err(AppError::Validation(
            "backup must contain the singleton audit setting".into(),
        ));
    }
    if replace && !dump.scopes.is_full_instance() {
        return Err(AppError::Validation(
            "replace restore requires a full-instance backup".into(),
        ));
    }
    if dump
        .projects
        .iter()
        .any(|record| record.organization_id != ORGANIZATION_ID)
        || dump
            .secrets
            .iter()
            .any(|record| record.organization_id != ORGANIZATION_ID)
    {
        return Err(AppError::Validation("unsupported LightBWS export".into()));
    }
    for record in &dump.projects {
        validate_project_record(record)?;
    }
    for record in &dump.secrets {
        validate_secret_record(record)?;
    }
    validate_secret_versions(&dump)?;
    validate_second_factors(&dump)?;
    let project_count = dump.projects.len();
    let secret_count = dump.secrets.len();
    let mut dump = dump;
    let transport = parse_transport_key(dump.sdk_transport_key.as_deref())?;
    let mut unreadable_sdk_values = import_ciphers(
        &mut dump.projects,
        &mut dump.secrets,
        transport.as_ref(),
        db.organization_key(),
    )?;
    for record in dump.secret_versions.iter_mut().flatten() {
        for cipher in [
            &mut record.key_cipher,
            &mut record.value_cipher,
            &mut record.note_cipher,
        ] {
            *cipher = import_cipher(
                cipher.take(),
                transport.as_ref(),
                db.organization_key(),
                &mut unreadable_sdk_values,
            )?;
        }
    }
    let same_key = dump.organization_key_fingerprint.as_deref()
        == Some(db.organization_key().fingerprint().as_str());
    let mut revoked_access_tokens = 0;
    let timestamp = super::now();
    for token in dump.machine_access_tokens.iter_mut().flatten() {
        // A token wraps its source instance key; elsewhere it could only hand out the wrong key.
        if !same_key {
            // Do not keep another instance's wrapped key material, even on a revoked token.
            token.encrypted_payload = None;
        }
        if token.revoked_at.is_none() && token.encrypted_payload.is_none() {
            token.revoked_at = Some(timestamp.max(token.created_at));
            revoked_access_tokens += 1;
        }
    }
    let imported_token_ids = dump
        .machine_access_tokens
        .as_ref()
        .into_iter()
        .flatten()
        .map(|token| token.id.clone())
        .collect::<Vec<_>>();
    let transaction = db.connection().begin().await?;
    if replace {
        clear_full_instance(&transaction).await?;
    }
    if scopes.identities {
        connection_delete(&transaction, "DELETE FROM sessions").await?;
        connection_delete(&transaction, "DELETE FROM login_challenges").await?;
    }
    if !imported_token_ids.is_empty() {
        machine_session::Entity::delete_many()
            .filter(machine_session::Column::MachineAccessTokenId.is_in(imported_token_ids))
            .exec(&transaction)
            .await?;
    }

    upsert_models::<user::ActiveModel, _>(&transaction, dump.users.unwrap_or_default()).await?;
    let two_factor = TwoFactorRepository::new(db.clone(), master_key.clone());
    for record in dump.user_totp.unwrap_or_default() {
        // Re-encrypted under this instance's master key; the user keeps the same authenticator.
        upsert_model(
            &transaction,
            two_factor.import_totp(ExportedTotp {
                user_id: record.user_id,
                secret: record.secret,
                confirmed_at: record.confirmed_at,
                last_used_step: record.last_used_step,
                created_at: record.created_at,
            })?,
        )
        .await?;
    }
    let recovery_codes = dump.user_recovery_codes.unwrap_or_default();
    // An archived set replaces the destination's set for that user, like regenerating does.
    let recovery_code_users = recovery_codes
        .iter()
        .map(|code| code.user_id.clone())
        .collect::<std::collections::BTreeSet<_>>();
    if !recovery_code_users.is_empty() {
        user_recovery_code::Entity::delete_many()
            .filter(user_recovery_code::Column::UserId.is_in(recovery_code_users))
            .exec(&transaction)
            .await?;
    }
    for code in recovery_codes {
        code.into_active_model().insert(&transaction).await?;
    }
    let passkeys = dump.user_passkeys.unwrap_or_default();
    if !passkeys.is_empty() {
        // An archived passkey replaces a destination row with the same ID or credential.
        user_passkey::Entity::delete_many()
            .filter(
                sea_orm::Condition::any()
                    .add(
                        user_passkey::Column::Id
                            .is_in(passkeys.iter().map(|passkey| passkey.id.clone())),
                    )
                    .add(
                        user_passkey::Column::CredentialId
                            .is_in(passkeys.iter().map(|passkey| passkey.credential_id.clone())),
                    ),
            )
            .exec(&transaction)
            .await?;
    }
    for passkey in passkeys {
        passkey.into_active_model().insert(&transaction).await?;
    }
    for record in dump.projects {
        upsert_model(
            &transaction,
            project::ActiveModel {
                id: Set(record.id),
                organization_id: Set(record.organization_id),
                name_cipher: Set(record.name_cipher),
                name_plain: Set(record.name_plain),
                deleted_at: Set(record.deleted_at),
                created_at: Set(record.created_at),
                updated_at: Set(record.updated_at),
                revision_nanos: Set(record.revision_nanos),
            },
        )
        .await?;
    }
    // Content that this import replaces. It is recorded after the archive's own history so the
    // version numbers of both do not collide.
    let mut overwritten = Vec::new();
    for record in dump.secrets {
        if let Some(existing) = secret::Entity::find_by_id(&record.id)
            .one(&transaction)
            .await?
        {
            let replacement = record_content(&record)?;
            if !SecretContent::of_secret(&existing)?.same_as(&replacement, db.organization_key()) {
                overwritten.push((existing, replacement));
            }
        }
        let mut active = secret::ActiveModel {
            id: Set(record.id.clone()),
            ..Default::default()
        };
        apply_secret(&mut active, record, None);
        upsert_model(&transaction, active).await?;
    }
    import_secret_versions(
        &transaction,
        dump.secret_versions.unwrap_or_default(),
        db.secret_history_limit(),
    )
    .await?;
    for (existing, replacement) in overwritten {
        record_replaced(
            &transaction,
            &existing,
            &replacement,
            db.organization_key(),
            AuditActor::System,
            db.secret_history_limit(),
        )
        .await?;
    }
    upsert_models::<group::ActiveModel, _>(&transaction, dump.groups.unwrap_or_default()).await?;
    upsert_models::<group_member::ActiveModel, _>(
        &transaction,
        dump.group_members.unwrap_or_default(),
    )
    .await?;
    upsert_models::<machine_account::ActiveModel, _>(
        &transaction,
        dump.machine_accounts.unwrap_or_default(),
    )
    .await?;
    upsert_models::<machine_access_token::ActiveModel, _>(
        &transaction,
        dump.machine_access_tokens.unwrap_or_default(),
    )
    .await?;
    upsert_models::<project_user_grant::ActiveModel, _>(
        &transaction,
        dump.project_user_grants.unwrap_or_default(),
    )
    .await?;
    upsert_models::<project_group_grant::ActiveModel, _>(
        &transaction,
        dump.project_group_grants.unwrap_or_default(),
    )
    .await?;
    upsert_models::<project_machine_grant::ActiveModel, _>(
        &transaction,
        dump.project_machine_grants.unwrap_or_default(),
    )
    .await?;
    upsert_models::<secret_user_grant::ActiveModel, _>(
        &transaction,
        dump.secret_user_grants.unwrap_or_default(),
    )
    .await?;
    upsert_models::<secret_group_grant::ActiveModel, _>(
        &transaction,
        dump.secret_group_grants.unwrap_or_default(),
    )
    .await?;
    upsert_models::<secret_machine_grant::ActiveModel, _>(
        &transaction,
        dump.secret_machine_grants.unwrap_or_default(),
    )
    .await?;
    upsert_models::<machine_user_grant::ActiveModel, _>(
        &transaction,
        dump.machine_user_grants.unwrap_or_default(),
    )
    .await?;
    upsert_models::<machine_group_grant::ActiveModel, _>(
        &transaction,
        dump.machine_group_grants.unwrap_or_default(),
    )
    .await?;
    let audit_settings = dump
        .audit_settings
        .unwrap_or_default()
        .into_iter()
        .map(|mut setting| {
            setting.cleanup_authorized = false;
            setting
        })
        .collect();
    upsert_models::<audit_setting::ActiveModel, _>(&transaction, audit_settings).await?;
    merge_audit_events(&transaction, dump.audit_events.unwrap_or_default()).await?;
    for record in dump.backup_targets.unwrap_or_default() {
        let id = uuid::Uuid::parse_str(&record.id)
            .map_err(|_| AppError::Validation("invalid backup target identifier".into()))?;
        let encryption =
            if record.encryption == BackupEncryption::Plaintext && !allow_plaintext_backups {
                BackupEncryption::MasterKey
            } else {
                record.encryption
            };
        let (display_name, config, interval_hours) = validate_restored_target(
            &record.display_name,
            record.config,
            &record.credentials,
            record.interval_hours,
            record.scopes,
            encryption,
            allow_plaintext_backups,
        )?;
        let credentials = encode_credentials(&record.credentials)?;
        upsert_model(
            &transaction,
            backup_target::ActiveModel {
            id: Set(record.id),
            display_name: Set(display_name),
            kind: Set(config.kind().into()),
            public_config_json: Set(
                serde_json::to_string(&config).map_err(AppError::internal)?
            ),
            credentials_cipher: Set(master_key
                .encrypt(id.as_bytes(), &credentials)
                .map_err(AppError::internal)?),
            scopes_json: Set(serde_json::to_string(&record.scopes).map_err(AppError::internal)?),
                encryption_mode: Set(match encryption {
                BackupEncryption::MasterKey => "master_key",
                BackupEncryption::Plaintext => "plaintext",
            }
            .into()),
            // Imported destinations may be attacker-controlled. Require an
            // administrator to review and explicitly re-enable every target.
            enabled: Set(false),
            schedule_enabled: Set(false),
            interval_hours: Set(i32::from(interval_hours)),
            next_run_at: Set(None),
            last_run_at: Set(record.last_run_at),
            last_status: Set(record.last_status),
            last_error: Set(record.last_error),
            created_at: Set(record.created_at),
            updated_at: Set(record.updated_at),
            },
        )
        .await?;
    }
    if secret_count > 0 {
        next_sdk_revision(&transaction).await?;
    }
    if scopes.identities
        && user::Entity::find()
            .filter(user::Column::Role.eq("admin"))
            .filter(user::Column::Disabled.eq(false))
            .one(&transaction)
            .await?
            .is_none()
    {
        return Err(AppError::Validation(
            "backup restore must leave at least one active administrator".into(),
        ));
    }
    transaction.commit().await?;
    Ok(ImportSummary {
        projects: project_count,
        secrets: secret_count,
        full_instance: scopes.is_full_instance(),
        revoked_access_tokens,
        unreadable_sdk_values,
    })
}

fn transport_key() -> Result<OrganizationKey, AppError> {
    OrganizationKey::random().map_err(AppError::internal)
}

fn parse_transport_key(value: Option<&str>) -> Result<Option<OrganizationKey>, AppError> {
    value
        .map(|value| {
            OrganizationKey::parse(value)
                .map_err(|_| AppError::Validation("invalid LightBWS export".into()))
        })
        .transpose()
}

async fn export_projects(
    connection: &impl ConnectionTrait,
    source: &OrganizationKey,
    transport: &OrganizationKey,
) -> Result<Vec<ProjectRecord>, AppError> {
    let mut records = Vec::new();
    for model in project::Entity::find().all(connection).await? {
        let mut record = ProjectRecord::from(model);
        record.name_cipher = export_cipher(record.name_cipher, source, transport)?;
        records.push(record);
    }
    Ok(records)
}

async fn export_secrets(
    connection: &impl ConnectionTrait,
    source: &OrganizationKey,
    transport: &OrganizationKey,
) -> Result<Vec<SecretRecord>, AppError> {
    let mut records = Vec::new();
    for model in secret::Entity::find().all(connection).await? {
        let mut record = SecretRecord::from(model);
        record.key_cipher = export_cipher(record.key_cipher, source, transport)?;
        record.value_cipher = export_cipher(record.value_cipher, source, transport)?;
        record.note_cipher = export_cipher(record.note_cipher, source, transport)?;
        records.push(record);
    }
    Ok(records)
}

async fn export_secret_versions(
    connection: &impl ConnectionTrait,
    source: &OrganizationKey,
    transport: &OrganizationKey,
) -> Result<Vec<SecretVersionRecord>, AppError> {
    let mut records = Vec::new();
    for model in secret_version::Entity::find().all(connection).await? {
        records.push(SecretVersionRecord {
            id: model.id,
            secret_id: model.secret_id,
            version: model.version,
            project_id: model.project_id,
            key_cipher: export_cipher(model.key_cipher, source, transport)?,
            value_cipher: export_cipher(model.value_cipher, source, transport)?,
            note_cipher: export_cipher(model.note_cipher, source, transport)?,
            key_plain: model.key_plain,
            value_plain: model.value_plain,
            note_plain: model.note_plain,
            actor_kind: model.actor_kind,
            actor_id: model.actor_id,
            valid_from: model.valid_from,
            replaced_at: model.replaced_at,
        });
    }
    Ok(records)
}

/// Stores the archive's history. A secret's archived history replaces what the destination
/// holds for it, unless the destination has versions of its own that the archive does not know
/// (a merge into an instance that kept changing); those are kept and the archived ones skipped.
async fn import_secret_versions(
    connection: &impl ConnectionTrait,
    records: Vec<SecretVersionRecord>,
    limit: u32,
) -> Result<(), AppError> {
    let mut by_secret = std::collections::BTreeMap::<String, Vec<SecretVersionRecord>>::new();
    for record in records {
        by_secret
            .entry(record.secret_id.clone())
            .or_default()
            .push(record);
    }
    for (secret_id, records) in by_secret {
        let existing = secret_version::Entity::find()
            .filter(secret_version::Column::SecretId.eq(secret_id.clone()))
            .all(connection)
            .await?;
        if existing
            .iter()
            .any(|model| !records.iter().any(|record| record.id == model.id))
        {
            continue;
        }
        secret_version::Entity::delete_many()
            .filter(secret_version::Column::SecretId.eq(secret_id.clone()))
            .exec(connection)
            .await?;
        for record in records {
            secret_version::ActiveModel {
                id: Set(record.id),
                secret_id: Set(record.secret_id),
                version: Set(record.version),
                project_id: Set(record.project_id),
                key_cipher: Set(record.key_cipher),
                value_cipher: Set(record.value_cipher),
                note_cipher: Set(record.note_cipher),
                key_plain: Set(record.key_plain),
                value_plain: Set(record.value_plain),
                note_plain: Set(record.note_plain),
                actor_kind: Set(record.actor_kind),
                actor_id: Set(record.actor_id),
                valid_from: Set(record.valid_from),
                replaced_at: Set(record.replaced_at),
            }
            .insert(connection)
            .await?;
        }
        if limit > 0 {
            prune(connection, &secret_id, limit).await?;
        }
    }
    Ok(())
}

fn record_content(record: &SecretRecord) -> Result<SecretContent, AppError> {
    SecretContent::from_columns(
        (
            &record.key_cipher,
            &record.value_cipher,
            &record.note_cipher,
        ),
        (&record.key_plain, &record.value_plain, &record.note_plain),
    )
}

/// Keeps the content an import is about to replace as a version of that secret.
async fn record_overwritten(
    connection: &impl ConnectionTrait,
    db: &Database,
    existing: &secret::Model,
    record: &SecretRecord,
) -> Result<(), AppError> {
    record_replaced(
        connection,
        existing,
        &record_content(record)?,
        db.organization_key(),
        AuditActor::System,
        db.secret_history_limit(),
    )
    .await?;
    Ok(())
}

/// Re-encrypts readable SDK ciphertext under the archive transport key. Opaque client
/// ciphertext that the instance key cannot read is carried over unchanged.
fn export_cipher(
    value: Option<String>,
    source: &OrganizationKey,
    transport: &OrganizationKey,
) -> Result<Option<String>, AppError> {
    let Some(value) = value else {
        return Ok(None);
    };
    match source.decrypt(&value) {
        Ok(plaintext) => transport.encrypt(&plaintext).map(Some),
        Err(_) => Ok(Some(value)),
    }
}

fn import_ciphers(
    projects: &mut [ProjectRecord],
    secrets: &mut [SecretRecord],
    transport: Option<&OrganizationKey>,
    target: &OrganizationKey,
) -> Result<usize, AppError> {
    let mut unreadable = 0;
    for record in projects {
        record.name_cipher = import_cipher(
            record.name_cipher.take(),
            transport,
            target,
            &mut unreadable,
        )?;
    }
    for record in secrets {
        record.key_cipher =
            import_cipher(record.key_cipher.take(), transport, target, &mut unreadable)?;
        record.value_cipher = import_cipher(
            record.value_cipher.take(),
            transport,
            target,
            &mut unreadable,
        )?;
        record.note_cipher = import_cipher(
            record.note_cipher.take(),
            transport,
            target,
            &mut unreadable,
        )?;
    }
    if unreadable > 0 {
        tracing::warn!(
            unreadable,
            "imported SDK ciphertext that the archive key could not decrypt; those values are \
             unreadable on this instance"
        );
    }
    Ok(unreadable)
}

/// Re-encrypts archive ciphertext under the destination instance key. Archives without a
/// transport key predate per-instance keys and were written under the published legacy key.
/// Values that are not Bitwarden EncStrings at all (opaque client data) pass through silently;
/// well-formed EncStrings that fail to decrypt also pass through but are counted.
fn import_cipher(
    value: Option<String>,
    transport: Option<&OrganizationKey>,
    target: &OrganizationKey,
    unreadable: &mut usize,
) -> Result<Option<String>, AppError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let plaintext = match transport {
        Some(transport) => transport.decrypt(&value),
        None => legacy::decrypt(&value),
    };
    match plaintext {
        Ok(plaintext) => target.encrypt(&plaintext).map(Some),
        Err(_) => {
            if is_enc_string(&value) {
                *unreadable += 1;
            }
            Ok(Some(value))
        }
    }
}

fn is_enc_string(value: &str) -> bool {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let Some(value) = value.strip_prefix("2.") else {
        return false;
    };
    let parts = value.split('|').collect::<Vec<_>>();
    matches!(
        parts.as_slice(),
        [iv, ciphertext, mac]
            if STANDARD.decode(iv).is_ok_and(|iv| iv.len() == 16)
                && STANDARD.decode(ciphertext).is_ok_and(|ct| !ct.is_empty() && ct.len() % 16 == 0)
                && STANDARD.decode(mac).is_ok_and(|mac| mac.len() == 32)
    )
}

async fn connection_delete(
    connection: &impl ConnectionTrait,
    statement: &str,
) -> Result<(), AppError> {
    connection.execute_unprepared(statement).await?;
    Ok(())
}

async fn merge_audit_events(
    connection: &impl ConnectionTrait,
    events: Vec<audit_event::Model>,
) -> Result<(), AppError> {
    for event in events {
        match audit_event::Entity::find_by_id(&event.id)
            .one(connection)
            .await?
        {
            Some(existing) if existing == event => {}
            Some(_) => {
                return Err(AppError::Validation(
                    "backup conflicts with an existing immutable audit event".into(),
                ));
            }
            None => {
                event.into_active_model().insert(connection).await?;
            }
        }
    }
    Ok(())
}

fn validate_import_size(bytes: &[u8]) -> Result<(), AppError> {
    if bytes.is_empty() || bytes.len() > MAX_EXPORT_BYTES {
        return Err(AppError::Validation(
            "database import exceeds the 64 MiB safety limit".into(),
        ));
    }
    Ok(())
}

fn validate_v3_sections(dump: &DatabaseDumpV3) -> Result<(), AppError> {
    let valid = dump.users.is_some() == dump.scopes.identities
        && dump.groups.is_some() == dump.scopes.identities
        && dump.group_members.is_some() == dump.scopes.identities
        // Optional within the identities scope: older archives do not have them.
        && (dump.user_totp.is_none() || dump.scopes.identities)
        && (dump.user_recovery_codes.is_none() || dump.scopes.identities)
        && (dump.user_passkeys.is_none() || dump.scopes.identities)
        && dump.machine_accounts.is_some() == dump.scopes.machine_accounts
        && dump.machine_access_tokens.is_some() == dump.scopes.machine_accounts
        && dump.project_user_grants.is_some() == dump.scopes.access_policies
        && dump.project_group_grants.is_some() == dump.scopes.access_policies
        && dump.project_machine_grants.is_some() == dump.scopes.access_policies
        && dump.secret_user_grants.is_some() == dump.scopes.access_policies
        && dump.secret_group_grants.is_some() == dump.scopes.access_policies
        && dump.secret_machine_grants.is_some() == dump.scopes.access_policies
        && dump.machine_user_grants.is_some() == dump.scopes.access_policies
        && dump.machine_group_grants.is_some() == dump.scopes.access_policies
        && dump.audit_settings.is_some() == dump.scopes.audit
        && dump.audit_events.is_some() == dump.scopes.audit
        && dump.backup_targets.is_some() == dump.scopes.backup_targets;
    valid
        .then_some(())
        .ok_or_else(|| AppError::Validation("backup sections do not match declared scopes".into()))
}

fn validate_second_factors(dump: &DatabaseDumpV3) -> Result<(), AppError> {
    let invalid = || AppError::Validation("invalid two-factor record".into());
    let user_ids = dump
        .users
        .iter()
        .flatten()
        .map(|user| user.id.as_str())
        .collect::<std::collections::HashSet<_>>();
    let mut enrolled = std::collections::HashSet::new();
    for record in dump.user_totp.iter().flatten() {
        if !user_ids.contains(record.user_id.as_str()) || !enrolled.insert(record.user_id.as_str())
        {
            return Err(invalid());
        }
    }
    let mut ids = std::collections::HashSet::new();
    let mut digests = std::collections::HashSet::new();
    for code in dump.user_recovery_codes.iter().flatten() {
        if uuid::Uuid::parse_str(&code.id).is_err()
            || !user_ids.contains(code.user_id.as_str())
            || code.code_digest.len() != 64
            || !code
                .code_digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || code.created_at < 0
            || code
                .used_at
                .is_some_and(|used_at| used_at < code.created_at)
            || !ids.insert(code.id.as_str())
            || !digests.insert((code.user_id.as_str(), code.code_digest.as_str()))
        {
            return Err(invalid());
        }
    }
    let mut passkey_ids = std::collections::HashSet::new();
    let mut credentials = std::collections::HashSet::new();
    for passkey in dump.user_passkeys.iter().flatten() {
        if !user_ids.contains(passkey.user_id.as_str())
            || !crate::domain::passkeys::validate_record(passkey)
            || !passkey_ids.insert(passkey.id.as_str())
            || !credentials.insert(passkey.credential_id.as_str())
        {
            return Err(invalid());
        }
    }
    Ok(())
}

fn validate_secret_versions(dump: &DatabaseDumpV3) -> Result<(), AppError> {
    let Some(versions) = &dump.secret_versions else {
        return Ok(());
    };
    let invalid = || AppError::Validation("invalid secret version record".into());
    let secret_ids = dump
        .secrets
        .iter()
        .map(|record| record.id.as_str())
        .collect::<std::collections::HashSet<_>>();
    let mut ids = std::collections::HashSet::new();
    let mut numbers = std::collections::HashSet::new();
    for record in versions {
        let is_uuid = |value: &str| uuid::Uuid::parse_str(value).is_ok();
        let actor_valid = match (record.actor_kind.as_str(), record.actor_id.as_deref()) {
            ("system", None) => true,
            ("user" | "machine", Some(id)) => is_uuid(id),
            _ => false,
        };
        let content = SecretRecord {
            id: record.secret_id.clone(),
            organization_id: ORGANIZATION_ID.into(),
            project_id: record.project_id.clone(),
            key_cipher: record.key_cipher.clone(),
            value_cipher: record.value_cipher.clone(),
            note_cipher: record.note_cipher.clone(),
            key_plain: record.key_plain.clone(),
            value_plain: record.value_plain.clone(),
            note_plain: record.note_plain.clone(),
            deleted_at: None,
            created_at: 0,
            updated_at: 0,
            revision_nanos: 0,
        };
        if !is_uuid(&record.id)
            || !secret_ids.contains(record.secret_id.as_str())
            || record.version < 1
            || record.valid_from < 0
            || record.replaced_at < record.valid_from
            || !actor_valid
            || !ids.insert(record.id.as_str())
            || !numbers.insert((record.secret_id.as_str(), record.version))
            || validate_secret_record(&content).is_err()
        {
            return Err(invalid());
        }
    }
    Ok(())
}

async fn clear_full_instance(connection: &impl ConnectionTrait) -> Result<(), AppError> {
    connection
        .execute_unprepared(
            r#"
            UPDATE audit_settings SET cleanup_authorized = 1 WHERE id = 1;
            DELETE FROM audit_events;
            DELETE FROM project_user_grants;
            DELETE FROM project_group_grants;
            DELETE FROM project_machine_grants;
            DELETE FROM secret_user_grants;
            DELETE FROM secret_group_grants;
            DELETE FROM secret_machine_grants;
            DELETE FROM machine_user_grants;
            DELETE FROM machine_group_grants;
            DELETE FROM backup_jobs;
            DELETE FROM backup_targets;
            DELETE FROM machine_sessions;
            DELETE FROM machine_access_tokens;
            DELETE FROM machine_accounts;
            DELETE FROM group_members;
            DELETE FROM groups;
            DELETE FROM sessions;
            DELETE FROM login_challenges;
            DELETE FROM user_recovery_codes;
            DELETE FROM user_passkeys;
            DELETE FROM user_totp;
            DELETE FROM secret_versions;
            DELETE FROM secrets;
            DELETE FROM projects;
            DELETE FROM users;
            DELETE FROM audit_settings;
            "#,
        )
        .await?;
    Ok(())
}

async fn upsert_models<A, M>(
    connection: &impl ConnectionTrait,
    models: Vec<M>,
) -> Result<(), AppError>
where
    A: ActiveModelTrait + sea_orm::ActiveModelBehavior + Clone + Send,
    A::Entity: EntityTrait,
    <A::Entity as EntityTrait>::Model: IntoActiveModel<A>,
    M: IntoActiveModel<A>,
{
    for model in models {
        upsert_model(connection, model.into_active_model()).await?;
    }
    Ok(())
}

async fn upsert_model<A>(connection: &impl ConnectionTrait, active: A) -> Result<(), AppError>
where
    A: ActiveModelTrait + sea_orm::ActiveModelBehavior + Clone + Send,
    A::Entity: EntityTrait,
    <A::Entity as EntityTrait>::Model: IntoActiveModel<A>,
{
    match active.clone().reset_all().update(connection).await {
        Ok(_) => Ok(()),
        Err(DbErr::RecordNotUpdated | DbErr::RecordNotFound(_)) => {
            active.insert(connection).await?;
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

pub fn encrypt_portable(passphrase: &str, plaintext: &[u8]) -> Result<Vec<u8>, AppError> {
    validate_passphrase(passphrase)?;
    let mut salt = [0_u8; SALT_LEN];
    let mut nonce = [0_u8; NONCE_LEN];
    let mut rng = rand::rng();
    rng.try_fill_bytes(&mut salt).map_err(AppError::internal)?;
    rng.try_fill_bytes(&mut nonce).map_err(AppError::internal)?;
    let key = derive_key(passphrase, &salt)?;
    let ciphertext = Aes256Gcm::new_from_slice(key.as_slice())
        .expect("AES-256 key length")
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: EXPORT_MAGIC,
            },
        )
        .map_err(|_| AppError::internal(anyhow::anyhow!("export encryption failed")))?;
    let mut output =
        Vec::with_capacity(EXPORT_MAGIC.len() + SALT_LEN + NONCE_LEN + ciphertext.len());
    output.extend_from_slice(EXPORT_MAGIC);
    output.extend_from_slice(&salt);
    output.extend_from_slice(&nonce);
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

pub fn decrypt_portable(passphrase: &str, envelope: &[u8]) -> Result<Vec<u8>, AppError> {
    validate_passphrase(passphrase)?;
    let header_len = EXPORT_MAGIC.len() + SALT_LEN + NONCE_LEN;
    if envelope.len() <= header_len || &envelope[..EXPORT_MAGIC.len()] != EXPORT_MAGIC {
        return Err(AppError::Validation("invalid LightBWS export".into()));
    }
    let salt_start = EXPORT_MAGIC.len();
    let nonce_start = salt_start + SALT_LEN;
    let body_start = nonce_start + NONCE_LEN;
    let key = derive_key(passphrase, &envelope[salt_start..nonce_start])?;
    Aes256Gcm::new_from_slice(key.as_slice())
        .expect("AES-256 key length")
        .decrypt(
            Nonce::from_slice(&envelope[nonce_start..body_start]),
            Payload {
                msg: &envelope[body_start..],
                aad: EXPORT_MAGIC,
            },
        )
        .map_err(|_| AppError::Validation("export passphrase or file is invalid".into()))
}

pub fn encrypt_backup(master_key: &MasterKey, plaintext: &[u8]) -> Result<Vec<u8>, AppError> {
    let encrypted = master_key
        .encrypt(BACKUP_AAD, plaintext)
        .map_err(AppError::internal)?;
    Ok(format!("{}{encrypted}\n", String::from_utf8_lossy(AUTOMATIC_MAGIC)).into_bytes())
}

pub fn decrypt_backup(master_key: &MasterKey, envelope: &[u8]) -> Result<Vec<u8>, AppError> {
    if !envelope.starts_with(AUTOMATIC_MAGIC) {
        return Err(AppError::Validation("invalid automatic backup".into()));
    }
    let encoded = std::str::from_utf8(&envelope[AUTOMATIC_MAGIC.len()..])
        .map_err(|_| AppError::Validation("invalid automatic backup".into()))?
        .trim();
    master_key
        .decrypt(BACKUP_AAD, encoded)
        .map_err(|_| AppError::Validation("master key or backup file is invalid".into()))
}

pub fn encode_plain_backup(plaintext: &[u8]) -> Result<Vec<u8>, AppError> {
    if plaintext.len() > MAX_EXPORT_BYTES {
        return Err(AppError::Validation(
            "database export exceeds the 64 MiB safety limit".into(),
        ));
    }
    let mut output = Vec::with_capacity(PLAIN_MAGIC.len() + plaintext.len());
    output.extend_from_slice(PLAIN_MAGIC);
    output.extend_from_slice(plaintext);
    Ok(output)
}

pub fn decode_plain_backup(envelope: &[u8]) -> Result<Vec<u8>, AppError> {
    if !envelope.starts_with(PLAIN_MAGIC) {
        return Err(AppError::Validation("invalid plaintext backup".into()));
    }
    let plaintext = &envelope[PLAIN_MAGIC.len()..];
    if plaintext.is_empty() || plaintext.len() > MAX_EXPORT_BYTES {
        return Err(AppError::Validation("invalid plaintext backup".into()));
    }
    Ok(plaintext.to_vec())
}

fn validate_passphrase(value: &str) -> Result<(), AppError> {
    if !(12..=4096).contains(&value.chars().count()) || value.chars().any(char::is_control) {
        return Err(AppError::Validation(
            "export passphrase must contain 12-4096 non-control characters".into(),
        ));
    }
    Ok(())
}

fn derive_key(passphrase: &str, salt: &[u8]) -> Result<zeroize::Zeroizing<[u8; 32]>, AppError> {
    let mut key = zeroize::Zeroizing::new([0_u8; 32]);
    let params = Params::new(32 * 1024, 3, 1, Some(32)).map_err(AppError::internal)?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(AppError::internal)?;
    Ok(key)
}

fn validate_project_record(record: &ProjectRecord) -> Result<(), AppError> {
    uuid::Uuid::parse_str(&record.id)
        .map_err(|_| AppError::Validation("invalid project identifier".into()))?;
    if record
        .name_plain
        .as_deref()
        .is_some_and(|value| value.trim().is_empty() || value.chars().count() > 500)
        || record
            .name_cipher
            .as_deref()
            .is_some_and(|value| value.len() > 16_384)
        || (record.name_plain.is_some() == record.name_cipher.is_some())
    {
        return Err(AppError::Validation("invalid project record".into()));
    }
    Ok(())
}

fn validate_secret_record(record: &SecretRecord) -> Result<(), AppError> {
    uuid::Uuid::parse_str(&record.id)
        .map_err(|_| AppError::Validation("invalid secret identifier".into()))?;
    if record
        .project_id
        .as_deref()
        .is_some_and(|id| uuid::Uuid::parse_str(id).is_err())
        || record
            .key_plain
            .as_deref()
            .is_some_and(|value| value.trim().is_empty() || value.chars().count() > 500)
        || record
            .value_plain
            .as_deref()
            .is_some_and(|value| value.len() > 1024 * 1024)
        || record
            .note_plain
            .as_deref()
            .is_some_and(|value| value.len() > 64 * 1024)
        || record
            .key_cipher
            .as_deref()
            .is_some_and(|value| value.is_empty() || value.len() > 32 * 1024)
        || record
            .value_cipher
            .as_deref()
            .is_some_and(|value| value.is_empty() || value.len() > 2 * 1024 * 1024)
        || record
            .note_cipher
            .as_deref()
            .is_some_and(|value| value.len() > 128 * 1024)
        || !valid_secret_mode(record)
    {
        return Err(AppError::Validation("invalid secret record".into()));
    }
    Ok(())
}

fn valid_secret_mode(record: &SecretRecord) -> bool {
    let cipher = record.key_cipher.is_some()
        && record.value_cipher.is_some()
        && record.note_cipher.is_some()
        && record.key_plain.is_none()
        && record.value_plain.is_none()
        && record.note_plain.is_none();
    let plain = record.key_cipher.is_none()
        && record.value_cipher.is_none()
        && record.note_cipher.is_none()
        && record.key_plain.is_some()
        && record.value_plain.is_some()
        && record.note_plain.is_some();
    cipher || plain
}

fn apply_secret(
    active: &mut secret::ActiveModel,
    record: SecretRecord,
    import_revision: Option<i64>,
) {
    active.project_id = Set(record.project_id);
    active.key_cipher = Set(record.key_cipher);
    active.value_cipher = Set(record.value_cipher);
    active.note_cipher = Set(record.note_cipher);
    active.key_plain = Set(record.key_plain);
    active.value_plain = Set(record.value_plain);
    active.note_plain = Set(record.note_plain);
    active.deleted_at = Set(record.deleted_at);
    active.created_at = Set(record.created_at);
    active.updated_at = Set(record.updated_at);
    active.revision_nanos = Set(import_revision
        .map(|revision| revision.max(record.revision_nanos))
        .unwrap_or(record.revision_nanos));
}

impl From<project::Model> for ProjectRecord {
    fn from(value: project::Model) -> Self {
        Self {
            id: value.id,
            organization_id: value.organization_id,
            name_cipher: value.name_cipher,
            name_plain: value.name_plain,
            deleted_at: value.deleted_at,
            created_at: value.created_at,
            updated_at: value.updated_at,
            revision_nanos: value.revision_nanos,
        }
    }
}

impl From<secret::Model> for SecretRecord {
    fn from(value: secret::Model) -> Self {
        Self {
            id: value.id,
            organization_id: ORGANIZATION_ID.into(),
            project_id: value.project_id,
            key_cipher: value.key_cipher,
            value_cipher: value.value_cipher,
            note_cipher: value.note_cipher,
            key_plain: value.key_plain,
            value_plain: value.value_plain,
            note_plain: value.note_plain,
            deleted_at: value.deleted_at,
            created_at: value.created_at,
            updated_at: value.updated_at,
            revision_nanos: value.revision_nanos,
        }
    }
}
