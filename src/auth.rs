use std::{
    net::{IpAddr, SocketAddr},
    sync::LazyLock,
};

use axum::{
    Json,
    extract::{ConnectInfo, Extension, FromRequestParts, State},
    http::{HeaderMap, HeaderValue, header, request::Parts},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use cookie::{Cookie, SameSite};
use rand::TryRng;
use sea_orm::{ActiveModelTrait, ActiveValue::Set, ColumnTrait, EntityTrait, QueryFilter};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::{
    AppState,
    client_ip::{self, FailureReason, LoginKind},
    db::{
        Database,
        entities::{login_challenge, machine_session, session},
    },
    domain::{
        audit::{AuditActor, AuditRepository},
        now,
        two_factor::{SECOND_FACTOR_CHALLENGE, SecondFactorProof, VerifiedFactor},
        users::{PublicUser, Role, UserRepository, hash_password, verify_password},
    },
    error::AppError,
    rate_limit,
};

const SESSION_COOKIE: &str = "lightbws_session";
const CSRF_COOKIE: &str = "lightbws_csrf";
const SESSION_TTL_SECONDS: i64 = 12 * 60 * 60;

#[derive(Clone)]
pub struct AuthenticatedSession {
    pub user_id: Uuid,
    pub csrf_digest: String,
    pub csrf_token: String,
    pub session_digest: String,
    pub user: PublicUser,
    /// Policy requires a second factor that this user has not set up yet.
    pub two_factor_enrollment_required: bool,
}

/// A session that may change state: it also carries a valid CSRF header.
pub struct MutationSession(pub AuthenticatedSession);

/// A signed-in session that may still owe a required second factor. Only the routes a user
/// needs to enrol, to see who they are and to sign out accept it; everything else takes
/// [`AuthenticatedSession`], which refuses such a session.
pub struct PendingSession(pub AuthenticatedSession);

/// [`PendingSession`] with a valid CSRF header.
pub struct PendingMutationSession(pub AuthenticatedSession);

#[derive(Deserialize)]
pub struct LoginInput {
    pub username: String,
    pub password: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecondFactorInput {
    pub challenge: String,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub recovery_code: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionResponse {
    pub user: PublicUser,
    pub csrf_token: String,
    /// Set when policy requires this user to add a second factor before doing anything else.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub two_factor_enrollment_required: bool,
}

/// The answer to a correct password when the account has a second factor: no session yet.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecondFactorChallenge {
    pub two_factor_required: bool,
    pub challenge: String,
    pub methods: Vec<&'static str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthConfig {
    pub initialized: bool,
    pub local_enabled: bool,
    /// Whether this instance is configured for passkeys (`LIGHTBWS_PUBLIC_URL`).
    pub passkeys_enabled: bool,
}

pub async fn config(State(state): State<AppState>) -> Result<Json<AuthConfig>, AppError> {
    use crate::db::entities::user;
    Ok(Json(AuthConfig {
        initialized: user::Entity::find()
            .one(state.db.connection())
            .await?
            .is_some(),
        local_enabled: true,
        passkeys_enabled: state.passkeys.is_some(),
    }))
}

pub async fn login(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    request_headers: HeaderMap,
    Json(input): Json<LoginInput>,
) -> Result<Response, AppError> {
    let client = client_ip::resolve(
        &request_headers,
        peer.map(|peer| peer.0.0),
        state.ip_header.as_ref(),
    );
    let refuse = |reason| {
        client_ip::log_login_failure(LoginKind::Web, client, reason, &input.username);
    };
    let limits = &state.login_limits;
    let account_key = rate_limit::account_key(&input.username, client);
    let address_key = rate_limit::address_key(client);
    if !limits.account.check(&account_key) || !limits.address.check(&address_key) {
        refuse(FailureReason::RateLimited);
        return Err(AppError::RateLimited);
    }
    let fail = || {
        limits.account.record_failure(&account_key);
        limits.address.record_failure(&address_key);
        refuse(FailureReason::InvalidCredentials);
        AppError::Unauthorized
    };
    let repository = UserRepository::new(state.db.clone());
    // An unknown username still pays for one Argon2 verification, so response time does not
    // reveal which usernames exist. Disabled accounts are verified too, for the same reason.
    let model = repository.find_login(&input.username).await.ok();
    let hash = model.as_ref().map(|model| model.password_hash.clone());
    let password = input.password.clone();
    let valid =
        tokio::task::spawn_blocking(move || verify_login_password(hash.as_deref(), &password))
            .await
            .map_err(AppError::internal)?;
    let Some(model) = model.filter(|model| valid && !model.disabled) else {
        return Err(fail());
    };
    limits.account.clear(&account_key);
    let user_id = Uuid::parse_str(&model.id).map_err(AppError::internal)?;
    let two_factor = state.two_factor();
    if let Some(methods) = two_factor
        .methods(user_id, state.passkeys.is_some())
        .await?
    {
        // The password is proven, but the session only exists after the second step.
        let challenge = two_factor
            .create_challenge(Some(user_id), SECOND_FACTOR_CHALLENGE, None)
            .await?;
        return Ok(Json(SecondFactorChallenge {
            two_factor_required: true,
            challenge,
            methods,
        })
        .into_response());
    }
    let user = repository.record_login(model).await?;
    session_response(&state, user).await
}

/// Completes a sign-in that the password step answered with a challenge.
pub async fn login_second_factor(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    request_headers: HeaderMap,
    Json(input): Json<SecondFactorInput>,
) -> Result<Response, AppError> {
    let client = client_ip::resolve(
        &request_headers,
        peer.map(|peer| peer.0.0),
        state.ip_header.as_ref(),
    );
    let rate_key = second_factor_rate_key(client);
    if !state.second_factor_failures.check(&rate_key) {
        client_ip::log_login_failure(LoginKind::Web, client, FailureReason::RateLimited, "");
        return Err(AppError::RateLimited);
    }
    let proof = match (input.code.as_deref(), input.recovery_code.as_deref()) {
        (Some(code), None) => SecondFactorProof::Totp(code),
        (None, Some(code)) => SecondFactorProof::RecoveryCode(code),
        _ => {
            return Err(AppError::Validation(
                "provide either a code or a recovery code".into(),
            ));
        }
    };
    let two_factor = state.two_factor();
    let Some(challenge) = two_factor
        .find_challenge(&input.challenge, SECOND_FACTOR_CHALLENGE)
        .await?
    else {
        state.second_factor_failures.record_failure(&rate_key);
        return Err(AppError::Unauthorized);
    };
    let repository = UserRepository::new(state.db.clone());
    let model = match challenge.user_id.as_deref() {
        Some(user_id) => repository.find_model(user_id).await?,
        None => None,
    };
    let Some(model) = model.filter(|model| !model.disabled) else {
        two_factor.consume_challenge(&challenge.id).await?;
        return Err(AppError::Unauthorized);
    };
    let user_id = Uuid::parse_str(&model.id).map_err(AppError::internal)?;
    let Some(factor) = two_factor.verify(user_id, proof).await? else {
        two_factor.fail_challenge(&challenge.id).await?;
        state.second_factor_failures.record_failure(&rate_key);
        client_ip::log_login_failure(
            LoginKind::Web,
            client,
            FailureReason::InvalidSecondFactor,
            &model.username,
        );
        return Err(AppError::Unauthorized);
    };
    if !two_factor.consume_challenge(&challenge.id).await? {
        return Err(AppError::Unauthorized);
    }
    if factor == VerifiedFactor::RecoveryCode {
        AuditRepository::new(state.db.clone())
            .record(
                AuditActor::User(user_id),
                "user.2fa.recovery_code.used",
                "user",
                Some(user_id),
                "allowed",
            )
            .await?;
    }
    let user = repository.record_login(model).await?;
    session_response(&state, user).await
}

/// Creates the session and its cookies. Every successful sign-in ends here.
pub(crate) async fn session_response(
    state: &AppState,
    user: PublicUser,
) -> Result<Response, AppError> {
    let (token, csrf_token) = create_session(state, user.id).await?;
    AuditRepository::new(state.db.clone())
        .record(
            AuditActor::User(user.id),
            "user.login",
            "user",
            Some(user.id),
            "allowed",
        )
        .await?;
    let response_headers = session_cookies(
        state,
        &token,
        &csrf_token,
        cookie::time::Duration::seconds(SESSION_TTL_SECONDS),
    )?;
    let two_factor_enrollment_required = enrollment_required(state, &user);
    Ok((
        response_headers,
        Json(SessionResponse {
            user,
            csrf_token,
            two_factor_enrollment_required,
        }),
    )
        .into_response())
}

pub async fn current(PendingSession(session): PendingSession) -> Json<SessionResponse> {
    Json(SessionResponse {
        user: session.user,
        csrf_token: session.csrf_token,
        two_factor_enrollment_required: session.two_factor_enrollment_required,
    })
}

pub async fn logout(
    State(state): State<AppState>,
    mutation: PendingMutationSession,
) -> Result<impl IntoResponse, AppError> {
    session::Entity::delete_by_id(mutation.0.session_digest)
        .exec(state.db.connection())
        .await?;
    AuditRepository::new(state.db.clone())
        .record(
            AuditActor::User(mutation.0.user_id),
            "user.logout",
            "user",
            Some(mutation.0.user_id),
            "allowed",
        )
        .await?;
    let headers = session_cookies(&state, "", "", cookie::time::Duration::ZERO)?;
    Ok((headers, axum::http::StatusCode::NO_CONTENT))
}

/// Builds the session and CSRF cookies. Sign-in and sign-out both use it, so the cookies that
/// clear a session always carry the same attributes as the ones that set it.
fn session_cookies(
    state: &AppState,
    session_token: &str,
    csrf_token: &str,
    max_age: cookie::time::Duration,
) -> Result<HeaderMap, AppError> {
    let session_cookie = Cookie::build((SESSION_COOKIE, session_token))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(state.cookie_secure)
        .max_age(max_age)
        .build();
    let csrf_cookie = Cookie::build((CSRF_COOKIE, csrf_token))
        .path("/")
        .http_only(false)
        .same_site(SameSite::Strict)
        .secure(state.cookie_secure)
        .max_age(max_age)
        .build();
    let mut headers = HeaderMap::new();
    for cookie in [session_cookie, csrf_cookie] {
        headers.append(
            header::SET_COOKIE,
            HeaderValue::from_str(&cookie.to_string()).map_err(AppError::internal)?,
        );
    }
    Ok(headers)
}

/// Deletes expired web sessions, machine sessions and sign-in challenges. Returns how many rows
/// were removed.
pub async fn purge_expired_sessions(db: &Database) -> Result<u64, AppError> {
    let connection = db.connection();
    let cutoff = now();
    let mut removed = session::Entity::delete_many()
        .filter(session::Column::ExpiresAt.lte(cutoff))
        .exec(connection)
        .await?
        .rows_affected;
    removed += machine_session::Entity::delete_many()
        .filter(machine_session::Column::ExpiresAt.lte(cutoff))
        .exec(connection)
        .await?
        .rows_affected;
    removed += login_challenge::Entity::delete_many()
        .filter(login_challenge::Column::ExpiresAt.lte(cutoff))
        .exec(connection)
        .await?
        .rows_affected;
    Ok(removed)
}

/// Purges expired sessions once an hour, so they do not pile up on instances where people or
/// machines rarely sign in.
pub async fn session_cleanup_scheduler(db: Database) {
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(60 * 60));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        if let Err(error) = purge_expired_sessions(&db).await {
            tracing::warn!(error = %error, "session cleanup failed");
        }
    }
}

pub async fn revoke_user_sessions(state: &AppState, user_id: Uuid) -> Result<(), AppError> {
    session::Entity::delete_many()
        .filter(session::Column::UserId.eq(user_id.to_string()))
        .exec(state.db.connection())
        .await?;
    Ok(())
}

/// Signs the user out everywhere except the session making the request.
pub async fn revoke_other_sessions(
    state: &AppState,
    user_id: Uuid,
    keep_session_digest: &str,
) -> Result<(), AppError> {
    session::Entity::delete_many()
        .filter(session::Column::UserId.eq(user_id.to_string()))
        .filter(session::Column::Id.ne(keep_session_digest))
        .exec(state.db.connection())
        .await?;
    Ok(())
}

fn enrollment_required(state: &AppState, user: &PublicUser) -> bool {
    state.require_2fa.requires(user.role) && !user.two_factor_enabled
}

pub fn require_admin(user: &PublicUser) -> Result<(), AppError> {
    if user.role == Role::Admin && !user.disabled {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}

impl FromRequestParts<AppState> for AuthenticatedSession {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let session = load_session(parts, state).await?;
        if session.two_factor_enrollment_required {
            return Err(AppError::TwoFactorEnrollmentRequired);
        }
        Ok(session)
    }
}

impl FromRequestParts<AppState> for PendingSession {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(load_session(parts, state).await?))
    }
}

impl FromRequestParts<AppState> for PendingMutationSession {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let session = load_session(parts, state).await?;
        require_csrf_header(parts, &session)?;
        Ok(Self(session))
    }
}

async fn load_session(parts: &Parts, state: &AppState) -> Result<AuthenticatedSession, AppError> {
    let token = cookie_value(&parts.headers, SESSION_COOKIE).ok_or(AppError::Unauthorized)?;
    let session_digest = digest(&token);
    let model = session::Entity::find_by_id(&session_digest)
        .one(state.db.connection())
        .await?
        .ok_or(AppError::Unauthorized)?;
    if model.expires_at <= now() {
        session::Entity::delete_by_id(&session_digest)
            .exec(state.db.connection())
            .await?;
        return Err(AppError::Unauthorized);
    }
    let user_id = Uuid::parse_str(&model.user_id).map_err(AppError::internal)?;
    let user = UserRepository::new(state.db.clone()).get(user_id).await?;
    if user.disabled {
        return Err(AppError::Unauthorized);
    }
    let csrf_token = cookie_value(&parts.headers, CSRF_COOKIE).ok_or(AppError::Unauthorized)?;
    if digest(&csrf_token)
        .as_bytes()
        .ct_eq(model.csrf_digest.as_bytes())
        .unwrap_u8()
        != 1
    {
        return Err(AppError::Unauthorized);
    }
    Ok(AuthenticatedSession {
        user_id,
        csrf_digest: model.csrf_digest,
        csrf_token,
        session_digest,
        two_factor_enrollment_required: enrollment_required(state, &user),
        user,
    })
}

fn require_csrf_header(parts: &Parts, session: &AuthenticatedSession) -> Result<(), AppError> {
    let supplied = parts
        .headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok())
        .ok_or(AppError::Csrf)?;
    if digest(supplied)
        .as_bytes()
        .ct_eq(session.csrf_digest.as_bytes())
        .unwrap_u8()
        != 1
    {
        return Err(AppError::Csrf);
    }
    Ok(())
}

impl FromRequestParts<AppState> for MutationSession {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let session = AuthenticatedSession::from_request_parts(parts, state).await?;
        require_csrf_header(parts, &session)?;
        Ok(Self(session))
    }
}

async fn create_session(state: &AppState, user_id: Uuid) -> Result<(String, String), AppError> {
    let token = random_token()?;
    let csrf_token = random_token()?;
    session::ActiveModel {
        id: Set(digest(&token)),
        user_id: Set(user_id.to_string()),
        csrf_digest: Set(digest(&csrf_token)),
        expires_at: Set(now() + SESSION_TTL_SECONDS),
        created_at: Set(now()),
    }
    .insert(state.db.connection())
    .await?;
    Ok((token, csrf_token))
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .find_map(|part| {
            let (key, value) = part.trim().split_once('=')?;
            (key == name).then(|| value.to_owned())
        })
}

pub(crate) fn random_token() -> Result<String, AppError> {
    let mut bytes = [0_u8; 32];
    rand::rng()
        .try_fill_bytes(&mut bytes)
        .map_err(AppError::internal)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

pub(crate) fn digest(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

pub(crate) fn second_factor_rate_key(client: Option<IpAddr>) -> String {
    format!("second-factor|{}", rate_limit::address_key(client))
}

/// A valid Argon2 hash of a random password, verified against when the username is unknown so
/// that both paths cost the same. Built with the same parameters as real password hashes.
static DUMMY_PASSWORD_HASH: LazyLock<String> = LazyLock::new(|| {
    let mut password = [0_u8; 32];
    rand::rng()
        .try_fill_bytes(&mut password)
        .expect("operating system random source");
    hash_password(&URL_SAFE_NO_PAD.encode(password)).expect("dummy password hash")
});

/// Verifies `password` against `hash`, or against a dummy hash when there is no such user.
/// Returns `false` whenever `hash` is `None`.
fn verify_login_password(hash: Option<&str>, password: &str) -> bool {
    match hash {
        Some(hash) => verify_password(hash, password),
        None => {
            let _ = verify_password(&DUMMY_PASSWORD_HASH, password);
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_users_are_verified_against_a_real_argon2_hash() {
        let real = hash_password("correct horse").unwrap();
        let prefix = |hash: &str| hash.rsplitn(3, '$').nth(2).unwrap().to_owned();
        assert_eq!(prefix(&DUMMY_PASSWORD_HASH), prefix(&real));
        assert!(argon2::PasswordHash::new(&DUMMY_PASSWORD_HASH).is_ok());
        assert!(!verify_login_password(None, "correct horse"));
        assert!(verify_login_password(Some(&real), "correct horse"));
        assert!(!verify_login_password(Some(&real), "wrong"));
    }
}
