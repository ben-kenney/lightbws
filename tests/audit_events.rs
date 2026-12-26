//! Audit events for sign-ins, bulk reads and sensitive administrator operations, what happens when
//! an audit write fails, session cookies and cleanup, and the web
//! secret list leaving values out.

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http_body_util::BodyExt;
use lightbws::{
    AppState,
    config::Config,
    create_app,
    db::Database,
    domain::{
        ORGANIZATION_ID,
        machines::MachineRepository,
        projects::ProjectRepository,
        secrets::SecretRepository,
        users::{Role, UserRepository},
    },
    sdk_crypto::OrganizationKey,
};
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;
use uuid::Uuid;

struct Fixture {
    _data: TempDir,
    app: Router,
    db: Database,
    admin_id: Uuid,
}

struct Session {
    cookies: String,
    csrf: String,
}

impl Fixture {
    async fn new() -> Self {
        Self::with_cookie_secure(false).await
    }

    async fn with_cookie_secure(cookie_secure: bool) -> Self {
        let data = tempfile::tempdir().expect("tempdir");
        let db = Database::connect(
            &data.path().join("audit.sqlite3"),
            OrganizationKey::random().expect("organization key"),
        )
        .await
        .expect("database");
        let admin = UserRepository::new(db.clone())
            .create("admin", "Administrator", Role::Admin, "test-password-123")
            .await
            .expect("admin");
        let config = Config {
            bind: "127.0.0.1:0".parse().unwrap(),
            data_dir: data.path().into(),
            bootstrap_admin: None,
            cookie_secure,
            master_key: None,
            organization_key_file: None,
            ip_header: None,
            log_file: None,
            secret_history_limit: 20,
            require_2fa: Default::default(),
            reset_2fa_for: None,
            public_url: None,
            allow_plaintext_backups: false,
            allow_private_backup_targets: false,
        };
        Self {
            _data: data,
            app: create_app(AppState::new(db.clone(), &config)),
            db,
            admin_id: admin.id,
        }
    }

    async fn request(&self, request: Request<Body>) -> axum::response::Response {
        self.app.clone().oneshot(request).await.expect("request")
    }

    async fn login(&self) -> Session {
        let response = self
            .request(json_request(
                Method::POST,
                "/api/v1/auth/login",
                Some(json!({ "username": "admin", "password": "test-password-123" })),
                None,
                None,
            ))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let cookies = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .filter_map(|value| value.split(';').next())
            .collect::<Vec<_>>()
            .join("; ");
        let body = response_json(response).await;
        Session {
            cookies,
            csrf: body["csrfToken"].as_str().unwrap().to_owned(),
        }
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        session: &Session,
    ) -> axum::response::Response {
        self.request(json_request(method, path, body, None, Some(session)))
            .await
    }

    async fn count(&self, action: &str) -> i64 {
        scalar(
            &self.db,
            &format!("SELECT COUNT(*) AS value FROM audit_events WHERE action = '{action}'"),
        )
        .await
    }
}

#[tokio::test]
async fn web_sign_in_and_sign_out_are_audited() {
    let fixture = Fixture::new().await;
    let session = fixture.login().await;
    assert_eq!(fixture.count("user.login").await, 1);
    let logout = fixture
        .call(Method::POST, "/api/v1/auth/logout", None, &session)
        .await;
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);
    assert_eq!(fixture.count("user.logout").await, 1);
}

#[tokio::test]
async fn the_secret_list_carries_no_values_and_single_reads_are_audited() {
    let fixture = Fixture::new().await;
    let project = ProjectRepository::new(fixture.db.clone())
        .create_sdk("Application")
        .await
        .expect("project");
    let secret = SecretRepository::new(fixture.db.clone())
        .create_web("DATABASE_URL", "very-secret-value", "", project.id)
        .await
        .expect("secret");
    let session = fixture.login().await;

    let list = fixture
        .call(Method::GET, "/api/v1/secrets", None, &session)
        .await;
    assert_eq!(list.status(), StatusCode::OK);
    let body = response_json(list).await;
    assert!(!body.to_string().contains("very-secret-value"));
    assert_eq!(body[0]["key"], "DATABASE_URL");
    assert_eq!(body[0]["value"], Value::Null);
    assert_eq!(body[0]["hasValue"], true);
    assert_eq!(body[0]["lastAccessedAt"], Value::Null);
    assert_eq!(fixture.count("secret.read").await, 0);

    let single = fixture
        .call(
            Method::GET,
            &format!("/api/v1/secrets/{}", secret.id),
            None,
            &session,
        )
        .await;
    assert_eq!(single.status(), StatusCode::OK);
    let single = response_json(single).await;
    assert_eq!(single["value"], "very-secret-value");
    assert_eq!(single["hasValue"], true);
    // Only machine-account reads count as an access.
    assert_eq!(single["lastAccessedAt"], Value::Null);
    assert_eq!(fixture.count("secret.read").await, 1);
    assert_eq!(
        scalar(&fixture.db, "SELECT COUNT(*) AS value FROM secret_access").await,
        0
    );
}

#[tokio::test]
async fn sdk_bulk_reads_are_audited_once_per_request() {
    let fixture = Fixture::new().await;
    let machine = MachineRepository::new(fixture.db.clone())
        .issue("deployer", fixture.admin_id)
        .await
        .expect("machine");
    fixture
        .db
        .connection()
        .execute_unprepared(&format!(
            "UPDATE machine_accounts SET compatibility_account = 1 WHERE id = '{}'",
            machine.account.id
        ))
        .await
        .expect("flag machine");
    let bearer = machine_bearer(&fixture, &machine.access_token).await;
    let project = sdk_json(
        &fixture,
        Method::POST,
        &format!("/api/organizations/{ORGANIZATION_ID}/projects"),
        Some(json!({ "name": "2.project" })),
        &bearer,
    )
    .await;
    let project_id = project["id"].as_str().unwrap().to_owned();
    let mut ids = Vec::new();
    for key in ["2.first", "2.second"] {
        let secret = sdk_json(
            &fixture,
            Method::POST,
            &format!("/api/organizations/{ORGANIZATION_ID}/secrets"),
            Some(json!({
                "key": key,
                "value": "2.value",
                "note": "",
                "projectIds": [project_id]
            })),
            &bearer,
        )
        .await;
        ids.push(secret["id"].as_str().unwrap().to_owned());
    }

    let single = sdk_json(
        &fixture,
        Method::GET,
        &format!("/api/secrets/{}", ids[0]),
        None,
        &bearer,
    )
    .await;
    assert_eq!(single["key"], "2.first");
    assert_eq!(
        scalar(&fixture.db, "SELECT COUNT(*) AS value FROM secret_access").await,
        1
    );

    let by_ids = sdk_json(
        &fixture,
        Method::POST,
        "/api/secrets/get-by-ids",
        Some(json!({ "ids": ids })),
        &bearer,
    )
    .await;
    assert_eq!(by_ids["data"].as_array().unwrap().len(), 2);
    assert_eq!(fixture.count("secret.read.bulk").await, 1);
    assert_eq!(
        scalar(
            &fixture.db,
            "SELECT COUNT(*) AS value FROM secret_access WHERE last_accessed_at > 0",
        )
        .await,
        2
    );
    // Make the first read look old and the second look newer than now, so the sync below must
    // move the first forward and leave the second alone.
    let revision_before = scalar(
        &fixture.db,
        "SELECT MAX(revision_nanos) AS value FROM secrets",
    )
    .await;
    fixture
        .db
        .connection()
        .execute_unprepared(&format!(
            "UPDATE secret_access SET last_accessed_at = CASE secret_id \
             WHEN '{}' THEN 1 ELSE 4102444800 END",
            ids[0]
        ))
        .await
        .expect("age access times");

    let synced = sdk_json(
        &fixture,
        Method::GET,
        &format!("/api/organizations/{ORGANIZATION_ID}/secrets/sync"),
        None,
        &bearer,
    )
    .await;
    assert_eq!(synced["secrets"]["data"].as_array().unwrap().len(), 2);
    assert_eq!(fixture.count("secret.read.bulk").await, 2);
    assert!(
        scalar(
            &fixture.db,
            &format!(
                "SELECT last_accessed_at AS value FROM secret_access WHERE secret_id = '{}'",
                ids[0]
            ),
        )
        .await
            > 1
    );
    assert_eq!(
        scalar(
            &fixture.db,
            &format!(
                "SELECT last_accessed_at AS value FROM secret_access WHERE secret_id = '{}'",
                ids[1]
            ),
        )
        .await,
        4102444800
    );
    // The web list shows the machine-read times.
    let session = fixture.login().await;
    let list = fixture
        .call(Method::GET, "/api/v1/secrets", None, &session)
        .await;
    let list = response_json(list).await;
    let shown = list
        .as_array()
        .unwrap()
        .iter()
        .find(|secret| secret["id"] == ids[1].as_str())
        .unwrap();
    assert_eq!(shown["lastAccessedAt"], 4102444800_i64);
    // Recording reads must not look like a change to SDK clients.
    assert_eq!(
        scalar(
            &fixture.db,
            "SELECT MAX(revision_nanos) AS value FROM secrets",
        )
        .await,
        revision_before
    );
    assert_eq!(
        scalar(
            &fixture.db,
            "SELECT COUNT(*) AS value FROM audit_events \
             WHERE action = 'secret.read.bulk' AND actor_kind = 'machine'",
        )
        .await,
        2
    );
}

#[tokio::test]
async fn exports_imports_and_audit_changes_are_audited() {
    let fixture = Fixture::new().await;
    let session = fixture.login().await;

    let exported = fixture
        .call(
            Method::POST,
            "/api/v1/transfer/export",
            Some(json!({ "passphrase": "portable-passphrase-123" })),
            &session,
        )
        .await;
    assert_eq!(exported.status(), StatusCode::OK);
    let archive = exported
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    assert_eq!(fixture.count("transfer.export").await, 1);

    let imported = fixture
        .call(
            Method::POST,
            "/api/v1/transfer/import",
            Some(json!({
                "passphrase": "portable-passphrase-123",
                "dataBase64": STANDARD.encode(&archive)
            })),
            &session,
        )
        .await;
    assert_eq!(imported.status(), StatusCode::OK);
    assert_eq!(fixture.count("transfer.import").await, 1);

    let settings = fixture
        .call(
            Method::PUT,
            "/api/v1/audit/settings",
            Some(json!({ "enabled": true, "autoCleanupEnabled": true, "retentionDays": 30 })),
            &session,
        )
        .await;
    assert_eq!(settings.status(), StatusCode::OK);
    assert_eq!(fixture.count("audit.settings.update").await, 1);

    let cleared = fixture
        .call(Method::DELETE, "/api/v1/audit", None, &session)
        .await;
    assert_eq!(cleared.status(), StatusCode::OK);
    // Only the record of the clear itself is left.
    assert_eq!(
        scalar(&fixture.db, "SELECT COUNT(*) AS value FROM audit_events").await,
        1
    );
    assert_eq!(fixture.count("audit.clear").await, 1);
    assert_eq!(
        scalar(
            &fixture.db,
            &format!(
                "SELECT COUNT(*) AS value FROM audit_events \
                 WHERE action = 'audit.clear' AND actor_id = '{}'",
                fixture.admin_id
            ),
        )
        .await,
        1
    );
}

async fn machine_bearer(fixture: &Fixture, access_token: &str) -> String {
    let mut parts = access_token.splitn(3, '.');
    assert_eq!(parts.next(), Some("0"));
    let client_id = parts.next().expect("token id").to_owned();
    let client_secret = parts
        .next()
        .and_then(|rest| rest.split(':').next())
        .expect("client secret")
        .to_owned();
    let response = fixture
        .request(
            Request::builder()
                .method(Method::POST)
                .uri("/identity/connect/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=client_credentials&scope=api.secrets&client_id={client_id}&client_secret={client_secret}"
                )))
                .unwrap(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    response_json(response).await["access_token"]
        .as_str()
        .expect("access token")
        .to_owned()
}

async fn sdk_json(
    fixture: &Fixture,
    method: Method,
    path: &str,
    body: Option<Value>,
    bearer: &str,
) -> Value {
    let response = fixture
        .request(json_request(method, path, body, Some(bearer), None))
        .await;
    assert!(
        response.status().is_success(),
        "{path}: {}",
        response.status()
    );
    response_json(response).await
}

async fn scalar(db: &Database, sql: &str) -> i64 {
    let row = db
        .connection()
        .query_one_raw(Statement::from_string(DatabaseBackend::Sqlite, sql))
        .await
        .expect("query")
        .expect("row");
    row.try_get("", "value").expect("value")
}

fn json_request(
    method: Method,
    uri: &str,
    body: Option<Value>,
    bearer: Option<&str>,
    session: Option<&Session>,
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(bearer) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {bearer}"));
    }
    if let Some(session) = session {
        builder = builder
            .header(header::COOKIE, &session.cookies)
            .header("x-csrf-token", &session.csrf);
    }
    builder
        .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
        .unwrap()
}

async fn response_json(response: axum::response::Response) -> Value {
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    serde_json::from_slice(&body).expect("json")
}

#[tokio::test]
async fn a_failed_audit_write_never_hides_a_committed_change_or_leaks_a_read() {
    let fixture = Fixture::new().await;
    let project = ProjectRepository::new(fixture.db.clone())
        .create_sdk("Application")
        .await
        .expect("project");
    let secret = SecretRepository::new(fixture.db.clone())
        .create_web("API_TOKEN", "first-value", "", project.id)
        .await
        .expect("secret");
    let session = fixture.login().await;
    fixture
        .db
        .connection()
        .execute_unprepared("DROP TABLE audit_events")
        .await
        .expect("drop audit table");

    let update = fixture
        .call(
            Method::PUT,
            &format!("/api/v1/secrets/{}", secret.id),
            Some(json!({
                "key": "API_TOKEN",
                "value": "second-value",
                "note": "",
                "projectId": project.id,
            })),
            &session,
        )
        .await;
    assert_eq!(update.status(), StatusCode::OK);
    let stored = SecretRepository::new(fixture.db.clone())
        .get(secret.id)
        .await
        .expect("stored secret");
    let stored =
        lightbws::domain::secrets::WebSecret::from_model(stored, fixture.db.organization_key())
            .expect("readable secret");
    assert_eq!(stored.value.as_deref(), Some("second-value"));

    let read = fixture
        .call(
            Method::GET,
            &format!("/api/v1/secrets/{}", secret.id),
            None,
            &session,
        )
        .await;
    assert_eq!(read.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = read.into_body().collect().await.unwrap().to_bytes();
    assert!(!String::from_utf8_lossy(&body).contains("second-value"));
}

#[tokio::test]
async fn logout_cookies_match_login_cookies_and_expired_sessions_are_purged() {
    let fixture = Fixture::with_cookie_secure(true).await;
    let login = fixture
        .request(json_request(
            Method::POST,
            "/api/v1/auth/login",
            Some(json!({ "username": "admin", "password": "test-password-123" })),
            None,
            None,
        ))
        .await;
    assert_eq!(login.status(), StatusCode::OK);
    let attributes = |response: &axum::response::Response| {
        let mut cookies = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|value| {
                let value = value.to_str().unwrap();
                let mut parts = value.split(';').map(str::trim);
                let name = parts.next().unwrap().split('=').next().unwrap().to_owned();
                let mut attributes = parts
                    .filter(|part| !part.starts_with("Max-Age") && !part.starts_with("Expires"))
                    .map(str::to_owned)
                    .collect::<Vec<_>>();
                attributes.sort();
                (name, attributes)
            })
            .collect::<Vec<_>>();
        cookies.sort();
        cookies
    };
    let login_attributes = attributes(&login);
    let cookies = login
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| value.split(';').next())
        .collect::<Vec<_>>()
        .join("; ");
    let csrf = response_json(login).await["csrfToken"]
        .as_str()
        .unwrap()
        .to_owned();
    let logout = fixture
        .call(
            Method::POST,
            "/api/v1/auth/logout",
            None,
            &Session { cookies, csrf },
        )
        .await;
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);
    assert_eq!(attributes(&logout), login_attributes);
    assert_eq!(login_attributes.len(), 2);
    assert!(
        login_attributes
            .iter()
            .all(|(_, attributes)| attributes.iter().any(|part| part == "Secure"))
    );

    // A second sign-in leaves a live session; age it past expiry and purge.
    fixture.login().await;
    assert_eq!(
        scalar(&fixture.db, "SELECT COUNT(*) AS value FROM sessions").await,
        1
    );
    fixture
        .db
        .connection()
        .execute_unprepared("UPDATE sessions SET created_at = 1, expires_at = 2")
        .await
        .expect("expire sessions");
    let removed = lightbws::auth::purge_expired_sessions(&fixture.db)
        .await
        .expect("purge");
    assert_eq!(removed, 1);
    assert_eq!(
        scalar(&fixture.db, "SELECT COUNT(*) AS value FROM sessions").await,
        0
    );
}
