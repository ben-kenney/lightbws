use axum::{
    Router,
    body::Body,
    http::{HeaderName, Method, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use lightbws::{
    AppState,
    config::Config,
    create_app,
    db::Database,
    domain::users::{Role, UserRepository},
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

struct Fixture {
    _data: TempDir,
    app: Router,
}

impl Fixture {
    async fn new() -> Self {
        Self::with_ip_header(None).await
    }

    async fn with_ip_header(ip_header: Option<HeaderName>) -> Self {
        let data = tempfile::tempdir().expect("tempdir");
        let db = Database::connect(&data.path().join("auth.sqlite3"), organization_key())
            .await
            .expect("database");
        UserRepository::new(db.clone())
            .create("admin", "Administrator", Role::Admin, "test-password-123")
            .await
            .expect("admin");
        let config = Config {
            bind: "127.0.0.1:0".parse().unwrap(),
            data_dir: data.path().into(),
            bootstrap_admin: None,
            cookie_secure: false,
            master_key: None,
            organization_key_file: None,
            ip_header,
            log_file: None,
            secret_history_limit: 20,
            require_2fa: Default::default(),
            reset_2fa_for: None,
            public_url: None,
            allow_plaintext_backups: false,
            allow_private_backup_targets: false,
        };
        let state = AppState::new(db, &config);
        Self {
            _data: data,
            app: create_app(state),
        }
    }

    async fn request(&self, request: Request<Body>) -> axum::response::Response {
        self.app.clone().oneshot(request).await.expect("request")
    }

    async fn login(&self) -> (String, String) {
        let response = self
            .request(json_request(
                Method::POST,
                "/api/v1/auth/login",
                json!({ "username": "admin", "password": "test-password-123" }),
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
        (cookies, body["csrfToken"].as_str().unwrap().to_owned())
    }
}

#[tokio::test]
async fn login_sets_hardened_cookie_and_csrf_protects_mutations() {
    let fixture = Fixture::new().await;
    let response = fixture
        .request(json_request(
            Method::POST,
            "/api/v1/auth/login",
            json!({ "username": "admin", "password": "test-password-123" }),
            None,
            None,
        ))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let set_cookie = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    let body = response_json(response).await;
    assert!(
        body["csrfToken"]
            .as_str()
            .is_some_and(|value| value.len() > 32)
    );

    let (cookies, csrf) = fixture.login().await;
    let rejected = fixture
        .request(json_request(
            Method::POST,
            "/api/v1/projects",
            json!({ "name": "Denied" }),
            Some(&cookies),
            None,
        ))
        .await;
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
    let accepted = fixture
        .request(json_request(
            Method::POST,
            "/api/v1/projects",
            json!({ "name": "Accepted" }),
            Some(&cookies),
            Some(&csrf),
        ))
        .await;
    assert_eq!(accepted.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn repeated_invalid_logins_are_rate_limited_without_account_disclosure() {
    let fixture = Fixture::new().await;
    for index in 0..8 {
        let response = fixture
            .request(json_request(
                Method::POST,
                "/api/v1/auth/login",
                json!({ "username": format!("missing-{index}"), "password": "wrong-password" }),
                None,
                None,
            ))
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(
            !response_json(response)
                .await
                .to_string()
                .contains("missing")
        );
    }
    let unaffected = fixture
        .request(json_request(
            Method::POST,
            "/api/v1/auth/login",
            json!({ "username": "admin", "password": "test-password-123" }),
            None,
            None,
        ))
        .await;
    assert_eq!(unaffected.status(), StatusCode::OK);

    for _ in 0..8 {
        let response = fixture
            .request(json_request(
                Method::POST,
                "/api/v1/auth/login",
                json!({ "username": "admin", "password": "wrong-password" }),
                None,
                None,
            ))
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let limited = fixture
        .request(json_request(
            Method::POST,
            "/api/v1/auth/login",
            json!({ "username": " ADMIN ", "password": "test-password-123" }),
            None,
            None,
        ))
        .await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.headers()[header::RETRY_AFTER], "60");
}

#[tokio::test]
async fn rate_limit_follows_the_configured_client_ip_header() {
    let fixture = Fixture::with_ip_header(Some(HeaderName::from_static("x-real-ip"))).await;
    let attempt = |client: &'static str, password: &'static str| {
        let mut request = json_request(
            Method::POST,
            "/api/v1/auth/login",
            json!({ "username": "admin", "password": password }),
            None,
            None,
        );
        request
            .headers_mut()
            .insert("x-real-ip", client.parse().unwrap());
        fixture.request(request)
    };
    for _ in 0..8 {
        assert_eq!(
            attempt("198.51.100.1", "wrong-password").await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        attempt("198.51.100.1", "test-password-123").await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    // Another client behind the same proxy is not locked out.
    assert_eq!(
        attempt("198.51.100.2", "test-password-123").await.status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn one_address_cannot_spray_many_usernames_or_machine_credentials() {
    let fixture = Fixture::with_ip_header(Some(HeaderName::from_static("x-real-ip"))).await;
    let login = |client: &'static str, username: String| {
        let mut request = json_request(
            Method::POST,
            "/api/v1/auth/login",
            json!({ "username": username, "password": "wrong-password" }),
            None,
            None,
        );
        request
            .headers_mut()
            .insert("x-real-ip", client.parse().unwrap());
        fixture.request(request)
    };
    for index in 0..30 {
        assert_eq!(
            login("198.51.100.1", format!("user-{index}"))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        login("198.51.100.1", "user-new".into()).await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        login("198.51.100.2", "user-new".into()).await.status(),
        StatusCode::UNAUTHORIZED
    );

    let token = |client: &'static str| {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/identity/connect/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("x-real-ip", client)
            .body(Body::from(
                "grant_type=client_credentials&scope=api.secrets&client_id=bogus&client_secret=wrong",
            ))
            .unwrap();
        fixture.request(request)
    };
    for _ in 0..30 {
        assert_eq!(
            token("198.51.100.3").await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        token("198.51.100.3").await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        token("198.51.100.4").await.status(),
        StatusCode::UNAUTHORIZED
    );
}

fn json_request(
    method: Method,
    uri: &str,
    body: Value,
    cookies: Option<&str>,
    csrf: Option<&str>,
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(cookies) = cookies {
        builder = builder.header(header::COOKIE, cookies);
    }
    if let Some(csrf) = csrf {
        builder = builder.header("x-csrf-token", csrf);
    }
    builder.body(Body::from(body.to_string())).unwrap()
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

fn organization_key() -> lightbws::sdk_crypto::OrganizationKey {
    lightbws::sdk_crypto::OrganizationKey::random().expect("organization key")
}
