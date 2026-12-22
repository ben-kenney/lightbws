use std::{net::SocketAddr, sync::LazyLock};

use axum::{
    Json,
    extract::{ConnectInfo, Extension, FromRequestParts, State},
    http::{HeaderMap, HeaderValue, header, request::Parts},
    response::IntoResponse,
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
    db::entities::session,
    domain::{
        audit::{AuditActor, AuditRepository},
        now,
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
}

pub struct MutationSession(pub AuthenticatedSession);

#[derive(Deserialize)]
pub struct LoginInput {
    pub username: String,
    pub password: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionResponse {
    pub user: PublicUser,
    pub csrf_token: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthConfig {
    pub initialized: bool,
    pub local_enabled: bool,
}

pub async fn config(State(state): State<AppState>) -> Result<Json<AuthConfig>, AppError> {
    use crate::db::entities::user;
    Ok(Json(AuthConfig {
        initialized: user::Entity::find()
            .one(state.db.connection())
            .await?
            .is_some(),
        local_enabled: true,
    }))
}

pub async fn login(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    request_headers: HeaderMap,
    Json(input): Json<LoginInput>,
) -> Result<impl IntoResponse, AppError> {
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
    let user = repository.record_login(model).await?;
    let (token, csrf_token) = create_session(&state, user.id).await?;
    AuditRepository::new(state.db.clone())
        .record(
            AuditActor::User(user.id),
            "user.login",
            "user",
            Some(user.id),
            "allowed",
        )
        .await?;
    let cookie = Cookie::build((SESSION_COOKIE, token))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(state.cookie_secure)
        .max_age(cookie::time::Duration::seconds(SESSION_TTL_SECONDS))
        .build();
    let mut response_headers = HeaderMap::new();
    response_headers.append(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie.to_string()).map_err(AppError::internal)?,
    );
    let csrf_cookie = Cookie::build((CSRF_COOKIE, csrf_token.clone()))
        .path("/")
        .http_only(false)
        .same_site(SameSite::Strict)
        .secure(state.cookie_secure)
        .max_age(cookie::time::Duration::seconds(SESSION_TTL_SECONDS))
        .build();
    response_headers.append(
        header::SET_COOKIE,
        HeaderValue::from_str(&csrf_cookie.to_string()).map_err(AppError::internal)?,
    );
    Ok((response_headers, Json(SessionResponse { user, csrf_token })))
}

pub async fn current(session: AuthenticatedSession) -> Json<SessionResponse> {
    Json(SessionResponse {
        user: session.user,
        csrf_token: session.csrf_token,
    })
}

pub async fn logout(
    State(state): State<AppState>,
    mutation: MutationSession,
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
    let expired = Cookie::build((SESSION_COOKIE, ""))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .max_age(cookie::time::Duration::ZERO)
        .build();
    let mut headers = HeaderMap::new();
    headers.append(
        header::SET_COOKIE,
        HeaderValue::from_str(&expired.to_string()).map_err(AppError::internal)?,
    );
    let csrf_expired = Cookie::build((CSRF_COOKIE, ""))
        .path("/")
        .same_site(SameSite::Strict)
        .max_age(cookie::time::Duration::ZERO)
        .build();
    headers.append(
        header::SET_COOKIE,
        HeaderValue::from_str(&csrf_expired.to_string()).map_err(AppError::internal)?,
    );
    Ok((headers, axum::http::StatusCode::NO_CONTENT))
}

pub async fn revoke_user_sessions(state: &AppState, user_id: Uuid) -> Result<(), AppError> {
    session::Entity::delete_many()
        .filter(session::Column::UserId.eq(user_id.to_string()))
        .exec(state.db.connection())
        .await?;
    Ok(())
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
        Ok(Self {
            user_id,
            csrf_digest: model.csrf_digest,
            csrf_token,
            session_digest,
            user,
        })
    }
}

impl FromRequestParts<AppState> for MutationSession {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let session = AuthenticatedSession::from_request_parts(parts, state).await?;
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
        Ok(Self(session))
    }
}

async fn create_session(state: &AppState, user_id: Uuid) -> Result<(String, String), AppError> {
    session::Entity::delete_many()
        .filter(session::Column::ExpiresAt.lte(now()))
        .exec(state.db.connection())
        .await?;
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

fn random_token() -> Result<String, AppError> {
    let mut bytes = [0_u8; 32];
    rand::rng()
        .try_fill_bytes(&mut bytes)
        .map_err(AppError::internal)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn digest(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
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
