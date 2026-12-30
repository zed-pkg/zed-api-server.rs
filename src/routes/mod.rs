//! HTTP layer. The router is assembled here; one submodule per resource
//! holds the handlers. Route path patterns live here as constants and are
//! checked against the `zed-interfaces` URL helpers in tests, so the server
//! and every client cannot disagree on the URL scheme.

mod artifacts;
mod audit;
mod graph;
mod graph_exports;
pub(crate) mod keys;
mod list;
mod mirrors;
mod orgs;
mod packages;
mod publish;
mod search;
mod semantic;
mod storage;
mod yank;

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderValue, header};
use axum::routing::{get, post};
use axum::{Json, Router};
use zed_interfaces::DEPENDENCY_GRAPH_DEFAULT_MAX_ENCODED_BYTES;
use zed_interfaces::artifact::ArtifactFormat;

use crate::entities::{org, package, version};
use crate::error::{ApiErr, ApiResult};
use crate::state::AppState;

pub const ROUTE_PACKAGE: &str = "/v1/packages/{org}/{name}";
pub const ROUTE_VERSION: &str = "/v1/packages/{org}/{name}/versions/{version}";
pub const ROUTE_YANK: &str = "/v1/packages/{org}/{name}/versions/{version}/yank";
pub const ROUTE_ARTIFACT: &str = "/v1/artifacts/{sha256}";
pub const ROUTE_SEARCH: &str = "/v1/search";
pub const ROUTE_PACKAGES_LIST: &str = "/v1/packages";
pub const ROUTE_SEMANTIC: &str = "/v1/search/semantic";
pub const ROUTE_EMBEDDING: &str = "/v1/packages/{org}/{name}/embedding";
pub const ROUTE_ORGS: &str = "/v1/orgs";
/// Anonymous read of an org's publisher signing keys; owner-scoped write.
pub const ROUTE_ORG_KEYS: &str = "/v1/orgs/{org}/keys";
/// The mirror set this deployment advertises for its own contents.
pub const ROUTE_MIRRORS: &str = "/v1/mirrors";
/// The same document at the path every mirror kind serves it from, so a client
/// that cannot reach this route can still find one somewhere.
pub const ROUTE_MIRROR_BOOTSTRAP: &str = zed_interfaces::mirror::MIRROR_BOOTSTRAP_PATH;
/// A package's version index in the shape a mirror serves it.
pub const ROUTE_SIGNED_INDEX: &str = "/v1/packages/{org}/{name}/signed-index";
pub const ROUTE_AUDIT: &str = "/v1/orgs/{org}/audit";
pub const ROUTE_AUDIT_VERIFY: &str = "/v1/orgs/{org}/audit/verify";
pub const ROUTE_FILES: &str = "/v1/files/{org}/{name}/{version}/{*path}";
/// Read-only description of the configured artifact backend.
pub const ROUTE_STORAGE_STATUS: &str = "/v1/storage/status";
/// Read-only reconciliation of one artifact against that backend.
pub const ROUTE_STORAGE_ARTIFACT: &str = "/v1/storage/artifacts/{sha256}";
pub const ROUTE_DECLARED_GRAPH: &str =
    "/v1/packages/{org}/{name}/versions/{version}/dependency-graph";
pub const ROUTE_DECLARED_GRAPH_EXPORT: &str =
    zed_interfaces::DEPENDENCY_GRAPH_EXPORT_ROUTE_TEMPLATE;
pub const ROUTE_RESOLUTION_GRAPH: &str = "/v1/resolutions/{resolution_digest}/dependency-graph";

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_IN_FLIGHT_REQUESTS: usize = 512;
/// Body cap for the non-publish endpoints, which only accept small JSON
/// (`claim_org`, `yank`) or no body at all. Publish overrides this with the
/// artifact-sized limit.
const JSON_BODY_LIMIT: usize = 64 * 1024;
/// Default memory budget (bytes) for concurrently buffered artifact reads.
/// `get_file` (and the local-storage `get_artifact` path) materialize a whole
/// archive — up to `max_artifact_bytes` — in RAM. Bounding the number of such
/// reads in flight keeps peak memory near this budget instead of
/// `MAX_IN_FLIGHT_REQUESTS × max_artifact_bytes` (which trivially OOMs a
/// memory-limited pod). Override with `ZED_ARTIFACT_SERVE_MEMORY_BUDGET_BYTES`.
const DEFAULT_ARTIFACT_SERVE_BUDGET: usize = 256 * 1024 * 1024;
/// Graph encoders can temporarily retain the typed document, canonical JSON,
/// and the selected response bytes. Give that route family a separate budget
/// so large exports cannot occupy the artifact-buffering or cheap JSON lanes.
const DEFAULT_GRAPH_SERVE_BUDGET: usize = 256 * 1024 * 1024;
const GRAPH_WORKING_SET_MULTIPLIER: usize = 3;

/// How many artifact-buffering requests may run at once, given the per-read
/// worst case (`max_artifact_bytes`) and the memory budget. At least 1, and
/// never more than the global in-flight cap.
fn artifact_serve_concurrency(max_artifact_bytes: usize) -> usize {
    let budget = crate::flags::var("ZED_ARTIFACT_SERVE_MEMORY_BUDGET_BYTES")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(DEFAULT_ARTIFACT_SERVE_BUDGET);
    (budget / max_artifact_bytes.max(1)).clamp(1, MAX_IN_FLIGHT_REQUESTS)
}

fn graph_serve_concurrency() -> usize {
    let budget = crate::flags::var("ZED_GRAPH_SERVE_MEMORY_BUDGET_BYTES")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(DEFAULT_GRAPH_SERVE_BUDGET);
    graph_serve_concurrency_for_budget(budget)
}

fn graph_serve_concurrency_for_budget(budget: usize) -> usize {
    let max_encoded =
        usize::try_from(DEPENDENCY_GRAPH_DEFAULT_MAX_ENCODED_BYTES).unwrap_or(usize::MAX);
    let working_set = max_encoded.saturating_mul(GRAPH_WORKING_SET_MULTIPLIER);
    (budget / working_set.max(1)).clamp(1, MAX_IN_FLIGHT_REQUESTS)
}

pub fn router(state: Arc<AppState>, max_artifact_bytes: usize) -> Router {
    // The endpoints that buffer a whole artifact in memory get their own,
    // tighter concurrency limit so they can't exhaust pod memory even while
    // the global limit still admits cheap JSON requests.
    //
    let artifact_routes = Router::new()
        .route(ROUTE_ARTIFACT, get(artifacts::get_artifact))
        .route(ROUTE_FILES, get(artifacts::get_file))
        .layer(tower::limit::ConcurrencyLimitLayer::new(
            artifact_serve_concurrency(max_artifact_bytes),
        ));

    // Graph generation has independent allocation and authorization behavior.
    // Isolating all graph routes keeps their worst-case encoding work from
    // consuming the artifact or ordinary request concurrency budgets.
    let graph_routes = Router::new()
        .route(ROUTE_DECLARED_GRAPH, get(graph::get_declared_graph))
        .route(
            ROUTE_DECLARED_GRAPH_EXPORT,
            get(graph_exports::get_declared_graph_export),
        )
        .route(ROUTE_RESOLUTION_GRAPH, get(graph::get_resolution_graph))
        .layer(tower::limit::ConcurrencyLimitLayer::new(
            graph_serve_concurrency(),
        ));

    // Only publish carries an artifact body; every other endpoint takes a
    // small JSON document (or none). The 100 MB publish limit applied
    // globally would let a client stream ~100 MB at the cheap JSON endpoints,
    // so scope the large limit to publish and default the rest to 64 KiB.
    // The storage console's ceilings are the server's own, so they are handed
    // to the handlers rather than duplicated in a client that would drift.
    let storage_routes = Router::new()
        .route(ROUTE_STORAGE_STATUS, get(storage::status))
        .route(ROUTE_STORAGE_ARTIFACT, get(storage::artifact))
        .layer(axum::Extension(crate::storage_report::StorageLimits {
            max_artifact_bytes: max_artifact_bytes as u64,
            max_buffered_artifact_bytes: crate::storage::MAX_BUFFERED_ARTIFACT_BYTES,
        }));

    let publish_route = Router::new()
        .route(
            ROUTE_VERSION,
            get(packages::get_version).put(publish::publish),
        )
        .layer(DefaultBodyLimit::max(max_artifact_bytes));

    Router::new()
        .route("/healthz", get(healthz))
        .route(ROUTE_PACKAGES_LIST, get(list::list_packages))
        .route(ROUTE_PACKAGE, get(packages::get_package))
        .route(
            ROUTE_EMBEDDING,
            axum::routing::put(semantic::upsert_embedding),
        )
        .route(ROUTE_YANK, post(yank::yank))
        .route(ROUTE_SEARCH, get(search::search))
        .route(ROUTE_SEMANTIC, post(semantic::semantic_search))
        .route(ROUTE_ORGS, post(orgs::claim_org))
        .route(ROUTE_ORG_KEYS, get(keys::get_keys).put(keys::put_keys))
        .route(ROUTE_MIRRORS, get(mirrors::get_mirrors))
        .route(ROUTE_MIRROR_BOOTSTRAP, get(mirrors::get_bootstrap))
        .route(
            ROUTE_SIGNED_INDEX,
            get(mirrors::get_signed_index).put(mirrors::put_signed_index),
        )
        .route(ROUTE_AUDIT, get(audit::get_audit_log))
        .route(ROUTE_AUDIT_VERIFY, get(audit::verify_audit_log))
        .merge(artifact_routes)
        .merge(graph_routes)
        .merge(storage_routes)
        .layer(DefaultBodyLimit::max(JSON_BODY_LIMIT))
        .merge(publish_route)
        // Charge authenticated requests against their token's bucket before
        // any handler work. Sits inside the timeout/concurrency layers so a
        // rejected request never occupies an in-flight slot.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::ratelimit::layer,
        ))
        .layer(tower_http::trace::TraceLayer::new_for_http())
        // Later layers wrap earlier ones: the timeout covers time spent
        // queued on the concurrency limit, and the header is set on every
        // response, including timeouts.
        .layer(tower::limit::ConcurrencyLimitLayer::new(
            MAX_IN_FLIGHT_REQUESTS,
        ))
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(
            axum::http::StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
        .layer(tower_http::set_header::SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .with_state(state)
}

async fn healthz(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let db_ok = state.db.ping().await.is_ok();
    Json(serde_json::json!({ "ok": true, "db": db_ok }))
}

// Shared query helpers used by more than one handler submodule.

pub(super) async fn find_org(state: &AppState, slug: &str) -> ApiResult<org::Model> {
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
    org::Entity::find()
        .filter(org::Column::Slug.eq(slug))
        .one(&state.db)
        .await?
        .ok_or_else(|| ApiErr::not_found("org"))
}

pub(super) async fn find_package(
    state: &AppState,
    org_row: &org::Model,
    name: &str,
) -> ApiResult<package::Model> {
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
    package::Entity::find()
        .filter(package::Column::OrgId.eq(org_row.id))
        .filter(package::Column::Name.eq(name))
        .one(&state.db)
        .await?
        .ok_or_else(|| ApiErr::not_found("package"))
}

/// The project and the package's own name.
///
/// Routes, rows and storage keys hold `project.name` for a package named
/// `@org.project.name`, and plain `name` for an older `org/name`. A two-level
/// name never contains a dot, so one never stands for the other.
pub(super) fn project_and_name(stored: &str) -> (Option<String>, String) {
    match stored.split_once('.') {
        Some((project, name)) => (Some(project.to_string()), name.to_string()),
        None => (None, stored.to_string()),
    }
}

pub(super) fn sort_versions_desc(versions: &mut [String]) {
    // Tolerant of calendar/foreign version spellings (zed-docs issue #3).
    zed_interfaces::version::sort_desc(versions);
}

/// Return every visible version in deterministic version-identity order.
///
/// `published_at` is deliberately irrelevant: backfilling an older release
/// must not make it newer than an already-published higher version. Keeping
/// yank filtering and ordering in this one helper also prevents package,
/// listing, and search endpoints from disagreeing about `latest`.
pub(super) fn visible_versions_desc(rows: &[version::Model]) -> Vec<String> {
    let mut versions: Vec<String> = rows
        .iter()
        .filter(|row| !row.yanked)
        .map(|row| row.version.clone())
        .collect();
    sort_versions_desc(&mut versions);
    versions
}

pub(super) fn latest_visible_version(rows: &[version::Model]) -> Option<String> {
    visible_versions_desc(rows).into_iter().next()
}

/// Extract a package's tags (stored as a JSON array of strings) into a Vec.
/// Tolerates a malformed/legacy value by yielding an empty list.
pub(super) fn tags_of(pkg: &package::Model) -> Vec<String> {
    pkg.tags
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Parse the stored `format` column ("tar.gz" / "zip") back into the shared
/// enum; unknown spellings fall back to the default (tar.gz).
pub(super) fn artifact_format(format: &str) -> ArtifactFormat {
    serde_json::from_value(serde_json::Value::String(format.to_string())).unwrap_or_default()
}

pub(super) fn version_metadata(
    state: &AppState,
    org: &str,
    name: &str,
    row: &version::Model,
) -> zed_interfaces::registry::VersionMetadata {
    zed_interfaces::registry::VersionMetadata {
        org: org.to_string(),
        project: project_and_name(name).0,
        name: project_and_name(name).1,
        version: row.version.clone(),
        sha256: row.sha256.clone(),
        size: row.size as u64,
        format: artifact_format(&row.format),
        vcs_tag: row.vcs_tag.clone(),
        vcs_commit: row.vcs_commit.clone(),
        download_url: format!(
            "{}{}",
            state.public_base_url,
            zed_interfaces::registry::artifact_path(&row.sha256)
        ),
        published_at: row.published_at.to_rfc3339(),
        // The table keeps only the publisher's time so far.
        registry_received_at: None,
        yanked: row.yanked,
        // Stored verbatim and returned verbatim: the publisher's signature
        // covers these exact bytes, so any normalization here would break
        // verification for every consumer.
        mirrors: serde_json::from_value(row.mirrors.clone()).unwrap_or_default(),
        signatures: serde_json::from_value(row.signatures.clone()).unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TagPolicy;
    use crate::storage::ArtifactStore;
    use crate::verify::TagVerifier;
    use axum::http::StatusCode;
    use chrono::{Duration, Utc};
    use tower::util::ServiceExt;
    use uuid::Uuid;

    fn version_row(identity: &str, yanked: bool, published_offset: i64) -> version::Model {
        version::Model {
            id: Uuid::new_v4(),
            package_id: Uuid::nil(),
            version: identity.to_string(),
            sha256: "a".repeat(64),
            size: 1,
            format: "tar.gz".to_string(),
            vcs_tag: format!("v{identity}"),
            vcs_commit: None,
            artifact_key: format!("artifacts/{identity}.tar.gz"),
            yanked,
            published_at: Utc::now() + Duration::seconds(published_offset),
            mirrors: serde_json::json!([]),
            signatures: serde_json::json!([]),
        }
    }

    /// DEN-731: selection is a pure function of version identity and yank
    /// state, never publication order. Restoring the highest version makes it
    /// visible again without changing its immutable publication timestamp.
    #[test]
    fn latest_visible_version_is_ordered_and_yank_safe() {
        let mut rows = vec![
            version_row("2.0.0", false, 0),
            version_row("1.9.0", false, 10),
            version_row("3.0.0", true, 5),
        ];

        assert_eq!(latest_visible_version(&rows).as_deref(), Some("2.0.0"));
        assert_eq!(visible_versions_desc(&rows), ["2.0.0", "1.9.0"]);

        rows[2].yanked = false;
        assert_eq!(latest_visible_version(&rows).as_deref(), Some("3.0.0"));

        for row in &mut rows {
            row.yanked = true;
        }
        assert_eq!(latest_visible_version(&rows), None);
    }

    /// Route patterns must line up with the URL helpers every client uses.
    #[test]
    fn routes_match_contract_paths() {
        let fill = |pattern: &str| {
            pattern
                .replace("{org}", "acme")
                .replace("{name}", "http-kit")
                .replace("{version}", "1.2.0")
                .replace("{sha256}", "abc")
                .replace("{*path}", "dist/style.css")
        };
        use zed_interfaces::registry as r;
        assert_eq!(fill(ROUTE_PACKAGE), r::package_path("acme", "http-kit"));
        assert_eq!(
            fill(ROUTE_VERSION),
            r::version_path("acme", "http-kit", "1.2.0")
        );
        assert_eq!(fill(ROUTE_YANK), r::yank_path("acme", "http-kit", "1.2.0"));
        assert_eq!(fill(ROUTE_ARTIFACT), r::artifact_path("abc"));
        assert_eq!(ROUTE_SEARCH, r::search_path());
        assert_eq!(ROUTE_PACKAGES_LIST, r::packages_list_path());
        assert_eq!(ROUTE_SEMANTIC, r::semantic_search_path());
        assert_eq!(fill(ROUTE_EMBEDDING), r::embedding_path("acme", "http-kit"));
        assert_eq!(ROUTE_ORGS, r::orgs_path());
        assert_eq!(fill(ROUTE_AUDIT), r::audit_path("acme"));
        assert_eq!(fill(ROUTE_AUDIT_VERIFY), r::audit_verify_path("acme"));
        assert_eq!(fill(ROUTE_ORG_KEYS), r::org_keys_path("acme"));
        assert_eq!(
            ROUTE_MIRROR_BOOTSTRAP,
            zed_interfaces::mirror::MIRROR_BOOTSTRAP_PATH
        );
        assert_eq!(
            fill(ROUTE_FILES),
            r::file_path("acme", "http-kit", "1.2.0", "dist/style.css")
        );
        // The declared helper carries the mandatory `?view=declared` selector;
        // the route pattern is the path half of it.
        assert_eq!(
            format!("{}?view=declared", fill(ROUTE_DECLARED_GRAPH)),
            zed_interfaces::declared_dependency_graph_path("acme", "http-kit", "1.2.0")
        );
        assert_eq!(
            fill(ROUTE_DECLARED_GRAPH_EXPORT).replace("{format}", "xml"),
            "/v1/packages/acme/http-kit/versions/1.2.0/dependency-graph/export/xml"
        );
        assert_eq!(
            ROUTE_RESOLUTION_GRAPH.replace("{resolution_digest}", "sha256:abc"),
            zed_interfaces::resolution_dependency_graph_path("sha256:abc")
        );
    }

    #[test]
    fn graph_concurrency_is_bounded_by_its_own_memory_budget() {
        let working_set = usize::try_from(DEPENDENCY_GRAPH_DEFAULT_MAX_ENCODED_BYTES)
            .unwrap_or(usize::MAX)
            .saturating_mul(GRAPH_WORKING_SET_MULTIPLIER);
        assert_eq!(graph_serve_concurrency_for_budget(working_set - 1), 1);
        assert_eq!(graph_serve_concurrency_for_budget(working_set * 2), 2);
        assert_eq!(
            graph_serve_concurrency_for_budget(usize::MAX),
            MAX_IN_FLIGHT_REQUESTS
        );
    }

    #[tokio::test]
    async fn healthz_works_without_a_database() {
        let dir = std::env::temp_dir().join("zed-api-test-store");
        let state = Arc::new(AppState {
            db: sea_orm::DatabaseConnection::Disconnected,
            registry_read: None,
            registry_write: None,
            store: ArtifactStore::from_config(&crate::config::StorageConfig::Local {
                dir: dir.to_string_lossy().to_string(),
            })
            .await
            .unwrap(),
            verifier: TagVerifier::new(TagPolicy::Off),
            public_base_url: "http://localhost:8080".to_string(),
            registry_id: "registry:zpkg-primary".to_string(),
            max_orgs_per_token: 5,
            fiducia: None,
            rate_limiter: None,
            shared_auth: None,
            shared_auth_audience: "zed-pkg".to_string(),
            shared_auth_application_id: "zed-pkg".to_string(),
            shared_auth_public_url: None,
            mirrors: Vec::new(),
            storage_backend: crate::storage_report::StorageBackend::process_memory(),
        });
        let app = router(state, 1024 * 1024);
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/healthz")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    async fn rate_limited_state(limiter: crate::ratelimit::RateLimiter) -> Arc<AppState> {
        let dir = std::env::temp_dir().join("zed-api-rl-test-store");
        Arc::new(AppState {
            db: sea_orm::DatabaseConnection::Disconnected,
            registry_read: None,
            registry_write: None,
            store: ArtifactStore::from_config(&crate::config::StorageConfig::Local {
                dir: dir.to_string_lossy().to_string(),
            })
            .await
            .unwrap(),
            verifier: TagVerifier::new(TagPolicy::Off),
            public_base_url: "http://localhost:8080".to_string(),
            registry_id: "registry:zpkg-primary".to_string(),
            max_orgs_per_token: 5,
            fiducia: None,
            rate_limiter: Some(Arc::new(limiter)),
            shared_auth: None,
            shared_auth_audience: "zed-pkg".to_string(),
            shared_auth_application_id: "zed-pkg".to_string(),
            shared_auth_public_url: None,
            mirrors: Vec::new(),
            storage_backend: crate::storage_report::StorageBackend::process_memory(),
        })
    }

    fn get_with_token(uri: &str, token: Option<&str>) -> axum::http::Request<axum::body::Body> {
        let mut builder = axum::http::Request::builder().uri(uri);
        if let Some(token) = token {
            builder = builder.header(axum::http::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        builder.body(axum::body::Body::empty()).unwrap()
    }

    /// An over-quota token gets a 429 carrying Retry-After, and the limit is
    /// per token: a second credential is unaffected.
    #[tokio::test]
    async fn exhausted_token_gets_429_with_retry_after() {
        // One request, then effectively no refill for the test's duration.
        let state = rate_limited_state(crate::ratelimit::RateLimiter::new(1, 0.001)).await;
        let app = router(state, 1024 * 1024);

        let first = app
            .clone()
            .oneshot(get_with_token("/healthz", Some("zpkg_alice")))
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::OK);

        let second = app
            .clone()
            .oneshot(get_with_token("/healthz", Some("zpkg_alice")))
            .await
            .unwrap();
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
        let retry_after = second
            .headers()
            .get(axum::http::header::RETRY_AFTER)
            .expect("429 must carry Retry-After")
            .to_str()
            .unwrap()
            .parse::<u64>()
            .expect("Retry-After must be whole seconds");
        assert!(retry_after >= 1);

        // A different token has its own bucket.
        let other = app
            .clone()
            .oneshot(get_with_token("/healthz", Some("zpkg_bob")))
            .await
            .unwrap();
        assert_eq!(other.status(), StatusCode::OK);
    }

    /// Unauthenticated reads are not token-limited (the ingress owns per-IP
    /// limiting); an exhausted token must not spill over onto them.
    #[tokio::test]
    async fn anonymous_requests_are_not_token_limited() {
        let state = rate_limited_state(crate::ratelimit::RateLimiter::new(1, 0.001)).await;
        let app = router(state, 1024 * 1024);

        // Exhaust a token, then confirm anonymous traffic still flows.
        for _ in 0..3 {
            let _ = app
                .clone()
                .oneshot(get_with_token("/healthz", Some("zpkg_hog")))
                .await
                .unwrap();
        }
        for _ in 0..5 {
            let response = app
                .clone()
                .oneshot(get_with_token("/healthz", None))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
        }
    }
}
