//! The publish pipeline: auth -> validate -> sha256 recompute -> org
//! ownership -> VCS tag verification -> immutability -> store -> record.

use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Multipart, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use chrono::Utc;
use sea_orm::sea_query::OnConflict;
use sea_orm::{
    ActiveModelTrait, ActiveValue, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter,
    QuerySelect, SqlErr, TransactionTrait,
};
use uuid::Uuid;
use zed_interfaces::package_wire_name;
use zed_interfaces::registry::{
    PUBLISH_ARTIFACT_FIELD, PUBLISH_META_FIELD, PublishMeta, PublishResponse,
};

use crate::auth::require_token;
use crate::entities::{org, package, version};
use crate::error::{ApiErr, ApiResult};
use crate::state::AppState;
use crate::storage::artifact_key;
use crate::verify::{CONTROL_FILE, RepoControl, TagCheck, control_line};

/// The publisher must control the repository, not just name one that exists.
async fn require_repository_control(
    state: &AppState,
    org: &org::Model,
    repo_url: &str,
) -> ApiResult<()> {
    match state.verifier.repo_control(repo_url, org.id).await? {
        RepoControl::Skipped | RepoControl::Proven => Ok(()),
        RepoControl::Unproven => Err(ApiErr {
            status: StatusCode::FORBIDDEN,
            code: "repository_not_verified",
            message: format!(
                "{repo_url} does not name org `{}`. Add the line `{}` to `{CONTROL_FILE}` on its \
                 default branch, or in the owner's `.github` repository to cover all of the \
                 owner's repositories, then publish again",
                org.slug,
                control_line(org.id)
            ),
        }),
        RepoControl::Unreadable => Err(ApiErr::bad_request(
            "invalid_repository_url",
            format!(
                "write the repository as https://github.com/owner/repo, with its current name on GitHub, not `{repo_url}`"
            ),
        )),
    }
}

pub async fn publish(
    State(state): State<Arc<AppState>>,
    Path((org_slug, name, ver)): Path<(String, String, String)>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> ApiResult<Json<PublishResponse>> {
    let token = require_token(&state.db, &headers).await?;
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);

    // Authorize BEFORE buffering the body. The org comes from the URL, so the
    // role check needs nothing from the multipart payload — and reading first
    // meant a token without publish rights could still make the server buffer a
    // full artifact (peak memory spent before authorization was even decided).
    // The manifest is still checked against the URL below, so authorizing on the
    // URL's org is equivalent.
    let org_row = org::Entity::find()
        .filter(org::Column::Slug.eq(&org_slug))
        .one(&state.db)
        .await?
        .ok_or_else(|| ApiErr {
            status: StatusCode::NOT_FOUND,
            code: "org_not_found",
            message: format!(
                "org `{org_slug}` does not exist; claim it first with `zed org claim {org_slug}`"
            ),
        })?;
    crate::rbac::authorize_publish(
        token.org_id,
        crate::rbac::Role::parse(&token.role),
        org_row.id,
    )?;

    let (meta, artifact) = read_multipart(&mut multipart).await?;

    meta.manifest
        .validate()
        .map_err(|e| ApiErr::bad_request("invalid_manifest", e.to_string()))?;
    let m = &meta.manifest.package;
    let declared_name = package_wire_name(m.project.as_deref(), &m.name);
    if m.org != org_slug || declared_name != name || m.version != ver {
        return Err(ApiErr::bad_request(
            "manifest_url_mismatch",
            format!(
                "manifest says {}/{declared_name}@{}, url says {org_slug}/{name}@{ver}",
                m.org, m.version
            ),
        ));
    }

    require_storable_name(&name)?;

    let actual_sha = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&artifact));
    if actual_sha != meta.sha256 {
        return Err(ApiErr::bad_request(
            "sha256_mismatch",
            format!(
                "client declared {}, server computed {actual_sha}",
                meta.sha256
            ),
        ));
    }

    let actual_size = artifact.len() as u64;
    if actual_size != meta.size {
        return Err(ApiErr::bad_request(
            "artifact_size_mismatch",
            format!(
                "client declared {} bytes, server received {actual_size}",
                meta.size
            ),
        ));
    }

    if let Some(descriptor) = crate::binary_artifact::verify_publish(&meta, &artifact)
        .map_err(|error| ApiErr::bad_request("invalid_binary_artifact", error.to_string()))?
    {
        tracing::info!(
            org = %m.org,
            name = %name,
            version = %m.version,
            target = %descriptor.platform.target,
            files = descriptor.files.len(),
            "verified self-describing binary ZIP before publication"
        );
    }

    require_repository_control(&state, &org_row, &m.repository.url).await?;

    match state
        .verifier
        .verify(m.repository.vcs, &m.repository.url, &meta.vcs_tag)
        .await?
    {
        TagCheck::Missing => {
            return Err(ApiErr::bad_request(
                "tag_not_found",
                format!(
                    "tag `{}` not found on {}; authors must tag the backing repo before publishing",
                    meta.vcs_tag, m.repository.url
                ),
            ));
        }
        TagCheck::Verified { commit } => {
            validate_verified_vcs_commit(meta.vcs_commit.as_deref(), commit.as_deref())?;
        }
        TagCheck::Skipped => {}
    }

    let key = artifact_key(&actual_sha, meta.format.extension());
    let artifact_len = artifact.len() as i64;
    let alias_keys =
        crate::storage::guessable_alias_keys(&org_slug, &name, &ver, meta.format.extension());

    // Verify the publisher's signature here or never. A signature is checked
    // by consumers at a time when this server may be unreachable, so admitting
    // one that does not verify would store a permanent, undiscoverable defect:
    // the publisher would believe their packages are installable during an
    // outage, and find out otherwise during one.
    //
    // The publisher's own timestamp is inside the signed payload, so it is
    // taken as given rather than replaced with the server clock — a
    // "corrected" timestamp is an invalidated signature.
    let published_at = match meta.published_at.as_deref() {
        Some(raw) => chrono::DateTime::parse_from_rfc3339(raw)
            .map(|parsed| parsed.with_timezone(&Utc))
            .map_err(|_| {
                ApiErr::bad_request(
                    "invalid_published_at",
                    "published_at must be an RFC 3339 timestamp",
                )
            })?,
        None => Utc::now(),
    };
    if !meta.signatures.is_empty() {
        let attestation = zed_interfaces::signing::VersionAttestationV1 {
            org: org_slug.clone(),
            project: super::project_and_name(&name).0,
            name: super::project_and_name(&name).1,
            version: ver.clone(),
            sha256: actual_sha.clone(),
            size: artifact_len.max(0) as u64,
            format: meta.format,
            vcs_tag: meta.vcs_tag.clone(),
            vcs_commit: meta.vcs_commit.clone().unwrap_or_default(),
            published_at: meta
                .published_at
                .clone()
                .unwrap_or_else(|| published_at.to_rfc3339()),
            mirrors: meta.mirrors.clone(),
        };
        let preimage = zed_interfaces::signing::version_attestation_preimage(&attestation)
            .map_err(|error| {
                ApiErr::bad_request(
                    "invalid_signature",
                    format!("cannot reconstruct the signed payload: {error}"),
                )
            })?;
        let enrolled = super::keys::load_keys(&state, org_row.id).await?;
        crate::signing::verify_any(&preimage, &meta.signatures, &enrolled).map_err(|error| {
            ApiErr::bad_request(
                "signature_invalid",
                format!("no enrolled key verifies this publication: {error}"),
            )
        })?;
    }
    let stored_mirrors = serde_json::to_value(&meta.mirrors).map_err(|error| {
        ApiErr::bad_request(
            "invalid_mirrors",
            format!("mirror set is not encodable: {error}"),
        )
    })?;
    let stored_signatures = serde_json::to_value(&meta.signatures).map_err(|error| {
        ApiErr::bad_request(
            "invalid_signature",
            format!("signature set is not encodable: {error}"),
        )
    })?;

    // Immutability is checked BEFORE any metadata mutation. An identical retry
    // also repairs a possible legacy-only partial commit before returning the
    // stable conflict; a divergent retry never reaches the canonical plane.
    if let Some(pkg) = find_package_row(&state, &org_row, &name).await? {
        let existing = version::Entity::find()
            .filter(version::Column::PackageId.eq(pkg.id))
            .filter(version::Column::Version.eq(&ver))
            .one(&state.db)
            .await?;
        if let Some(existing) = existing {
            if !legacy_version_matches(&existing, &meta, &actual_sha, artifact_len, &key) {
                return Err(ApiErr::conflict(
                    "version_exists",
                    format!(
                        "{org_slug}/{name}@{ver} is already published with different immutable facts"
                    ),
                ));
            }
            adopt_canonical_publish(
                &state,
                &org_row,
                &meta,
                &actual_sha,
                artifact_len,
                &key,
                user_agent.clone(),
            )
            .await?;
            return Err(ApiErr::conflict(
                "version_exists",
                format!(
                    "{org_slug}/{name}@{ver} is already published; canonical projection reconciled"
                ),
            ));
        }
    }

    // Store the blob before recording the row that references it. `Bytes` is
    // moved (not re-copied) into the store; the length is captured first since
    // the version row records it after the put.
    state
        .store
        .put_verified(
            &key,
            artifact.clone(),
            meta.format.content_type(),
            &actual_sha,
        )
        .await?;
    if let Err(error) = state
        .store
        .put_public_aliases(
            &alias_keys,
            artifact,
            meta.format.content_type(),
            &actual_sha,
        )
        .await
    {
        tracing::warn!(
            org = %org_slug,
            name = %name,
            version = %ver,
            error = %error,
            "public R2 alias write failed; content-addressed object is stored"
        );
    }

    // Upsert the package metadata and insert the version atomically: a failed
    // version insert must never leave the package metadata rewritten (M1).
    //
    // Deliberately retain the content-addressed blob on metadata failure. An
    // immediate "zero committed references" check is not sufficient for safe
    // deletion: another process may have uploaded the same key and still be
    // between its put and transaction commit. Deleting here can therefore let
    // that request commit a version row that references a missing artifact.
    // Garbage collection needs an age/lease boundary that excludes in-flight
    // publishers; until then, an orphan is safer than a broken committed
    // release (DEN-660, formal/package_publication.qnt).
    let txn = state.db.begin().await?;
    if let Err(err) = require_one_spelling(&txn, &org_row, &name).await {
        let _ = txn.rollback().await;
        return Err(err);
    }
    let pkg = match upsert_package(&txn, &org_row, &name, &meta).await {
        Ok(pkg) => pkg,
        Err(err) => {
            let _ = txn.rollback().await;
            return Err(err);
        }
    };
    let inserted = version::ActiveModel {
        id: ActiveValue::Set(Uuid::new_v4()),
        package_id: ActiveValue::Set(pkg.id),
        version: ActiveValue::Set(ver.clone()),
        sha256: ActiveValue::Set(actual_sha.clone()),
        size: ActiveValue::Set(artifact_len),
        format: ActiveValue::Set(meta.format.extension().to_string()),
        vcs_tag: ActiveValue::Set(meta.vcs_tag.clone()),
        vcs_commit: ActiveValue::Set(meta.vcs_commit.clone()),
        artifact_key: ActiveValue::Set(key.clone()),
        yanked: ActiveValue::Set(false),
        published_at: ActiveValue::Set(published_at),
        mirrors: ActiveValue::Set(stored_mirrors),
        signatures: ActiveValue::Set(stored_signatures),
    }
    .insert(&txn)
    .await;
    match inserted {
        Ok(_) => txn.commit().await?,
        Err(err) => {
            // Roll the metadata upsert back, retain the blob for any in-flight
            // same-key publisher, then classify the error.
            let _ = txn.rollback().await;
            // A concurrent publish can win the (package_id, version) unique
            // index between the check above and this insert; that is the same
            // immutability conflict, not an internal error.
            if matches!(err.sql_err(), Some(SqlErr::UniqueConstraintViolation(_))) {
                let existing = version::Entity::find()
                    .filter(version::Column::PackageId.eq(pkg.id))
                    .filter(version::Column::Version.eq(&ver))
                    .one(&state.db)
                    .await?;
                if let Some(existing) = existing
                    && legacy_version_matches(&existing, &meta, &actual_sha, artifact_len, &key)
                {
                    adopt_canonical_publish(
                        &state,
                        &org_row,
                        &meta,
                        &actual_sha,
                        artifact_len,
                        &key,
                        user_agent.clone(),
                    )
                    .await?;
                }
                return Err(ApiErr::conflict(
                    "version_exists",
                    format!("{org_slug}/{name}@{ver} is already published; versions are immutable"),
                ));
            }
            return Err(err.into());
        }
    }

    adopt_canonical_publish(
        &state,
        &org_row,
        &meta,
        &actual_sha,
        artifact_len,
        &key,
        user_agent,
    )
    .await?;

    tracing::info!(org = %org_slug, name = %name, version = %ver, sha256 = %actual_sha, "published");
    // Best-effort: the version is already committed, so an audit failure must
    // not turn a successful publish into an error response (see `audit`).
    crate::audit::record(
        &state.db,
        org_row.id,
        &token,
        zed_interfaces::registry::AuditAction::Publish,
        format!("{org_slug}/{name}@{ver}"),
        Some(format!("sha256={actual_sha}")),
    )
    .await;
    Ok(Json(PublishResponse {
        org: org_slug,
        project: super::project_and_name(&name).0,
        name: super::project_and_name(&name).1,
        version: ver,
        sha256: actual_sha,
    }))
}

fn legacy_version_matches(
    existing: &version::Model,
    meta: &PublishMeta,
    actual_sha: &str,
    artifact_len: i64,
    artifact_key: &str,
) -> bool {
    existing.sha256 == actual_sha
        && existing.size == artifact_len
        && existing.format == meta.format.extension()
        && existing.vcs_tag == meta.vcs_tag
        && existing.vcs_commit == meta.vcs_commit
        && existing.artifact_key == artifact_key
}

fn validate_verified_vcs_commit(declared: Option<&str>, verified: Option<&str>) -> ApiResult<()> {
    let Some(declared) = declared else {
        return Ok(());
    };
    let Some(verified) = verified else {
        return Err(ApiErr::bad_request(
            "vcs_commit_mismatch",
            "publish metadata declares a VCS commit, but the verified tag did not resolve directly to a commit",
        ));
    };

    let canonical = |value: &str| {
        (matches!(value.len(), 40 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .then(|| value.to_ascii_lowercase())
    };
    let declared_canonical = canonical(declared);
    let verified_canonical = canonical(verified);
    if declared_canonical.is_none() || declared_canonical != verified_canonical {
        return Err(ApiErr::bad_request(
            "vcs_commit_mismatch",
            format!(
                "publish metadata declares VCS commit `{declared}`, but tag verification resolved `{verified}`"
            ),
        ));
    }
    Ok(())
}

async fn adopt_canonical_publish(
    state: &AppState,
    org_row: &org::Model,
    meta: &PublishMeta,
    actual_sha: &str,
    artifact_len: i64,
    artifact_key: &str,
    user_agent: Option<String>,
) -> ApiResult<()> {
    let Some(context) = state.registry_write.as_ref() else {
        if cfg!(test) {
            // Legacy unit tests intentionally use SQLite and exercise the
            // compatibility transaction in isolation. Full-stack PostgreSQL
            // tests supply the canonical context and prove the mirror.
            return Ok(());
        }
        return Err(ApiErr::service_unavailable(
            "registry_data_plane_unavailable",
            "canonical registry write context is not configured",
        ));
    };
    let package = &meta.manifest.package;
    zed_orm_core::publication::adopt_machine_publish(
        context,
        zed_orm_core::publication::MachinePublishInput {
            org_slug: package.org.clone(),
            org_name: Some(org_row.slug.clone()),
            package_name: package_wire_name(package.project.as_deref(), &package.name).into_owned(),
            description: package.description.clone(),
            vcs: package.repository.vcs.to_string(),
            repo_url: package.repository.url.clone(),
            homepage_url: None,
            keywords: serde_json::json!(package.keywords),
            version: package.version.clone(),
            version_scheme: package.version_scheme.as_str().to_owned(),
            sha256: actual_sha.to_owned(),
            size_bytes: artifact_len,
            format: meta.format.extension().to_owned(),
            vcs_tag: Some(meta.vcs_tag.clone()),
            vcs_commit: meta.vcs_commit.clone(),
            artifact_key: artifact_key.to_owned(),
            manifest: serde_json::to_value(&meta.manifest).map_err(|error| {
                ApiErr::bad_request(
                    "invalid_manifest",
                    format!("manifest serialization failed: {error}"),
                )
            })?,
            published_by_user_id: None,
            api_token_id: None,
            client_ip_hash: None,
            user_agent,
        },
    )
    .await
    .map_err(crate::account::map_orm_error)?;
    Ok(())
}

async fn read_multipart(multipart: &mut Multipart) -> ApiResult<(PublishMeta, Bytes)> {
    let mut meta: Option<PublishMeta> = None;
    let mut artifact: Option<Bytes> = None;
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiErr::bad_request("invalid_multipart", e.to_string()))?
    {
        match field.name() {
            Some(PUBLISH_META_FIELD) => {
                if meta.is_some() {
                    return Err(ApiErr::bad_request(
                        "invalid_multipart",
                        format!("duplicate multipart field `{PUBLISH_META_FIELD}`"),
                    ));
                }
                let text = field
                    .text()
                    .await
                    .map_err(|e| ApiErr::bad_request("invalid_meta", e.to_string()))?;
                meta = Some(
                    serde_json::from_str(&text)
                        .map_err(|e| ApiErr::bad_request("invalid_meta", e.to_string()))?,
                );
            }
            Some(PUBLISH_ARTIFACT_FIELD) => {
                if artifact.is_some() {
                    return Err(ApiErr::bad_request(
                        "invalid_multipart",
                        format!("duplicate multipart field `{PUBLISH_ARTIFACT_FIELD}`"),
                    ));
                }
                artifact = Some(
                    field
                        .bytes()
                        .await
                        .map_err(|e| ApiErr::bad_request("invalid_artifact", e.to_string()))?,
                );
            }
            Some(name) => {
                return Err(ApiErr::bad_request(
                    "invalid_multipart",
                    format!("unexpected multipart field `{name}`"),
                ));
            }
            None => {
                return Err(ApiErr::bad_request(
                    "invalid_multipart",
                    "multipart fields must have a name",
                ));
            }
        }
    }
    let meta = meta.ok_or_else(|| ApiErr::bad_request("invalid_meta", "missing meta field"))?;
    let artifact = artifact
        .ok_or_else(|| ApiErr::bad_request("invalid_artifact", "missing artifact field"))?;
    Ok((meta, artifact))
}

/// Read-only lookup of a package by (org, name); used before any metadata
/// mutation so an immutability conflict can be reported without an upsert.
async fn find_package_row(
    state: &AppState,
    org_row: &org::Model,
    name: &str,
) -> ApiResult<Option<package::Model>> {
    Ok(package::Entity::find()
        .filter(package::Column::OrgId.eq(org_row.id))
        .filter(package::Column::Name.eq(name))
        .one(&state.db)
        .await?)
}

/// The canonical table takes 2 to 128 characters that end in a letter or digit.
/// Say so here, because there the answer would be an internal error.
fn require_storable_name(name: &str) -> ApiResult<()> {
    let ends_well = name
        .bytes()
        .next_back()
        .is_some_and(|byte| byte.is_ascii_alphanumeric());
    if name.len() > 128 || !ends_well {
        return Err(ApiErr::bad_request(
            "unsupported_package_name",
            format!("`{name}` must have at most 128 characters and end in a letter or digit"),
        ));
    }
    Ok(())
}

/// Refuse a new name that differs from one in this organization only in `-` and
/// `_`, for the project as well as for the package.
async fn require_one_spelling<C: ConnectionTrait>(
    conn: &C,
    org_row: &org::Model,
    name: &str,
) -> ApiResult<()> {
    let folded = |text: &str| text.replace('_', "-");
    let (project, _) = super::project_and_name(name);
    let taken: Vec<String> = package::Entity::find()
        .select_only()
        .column(package::Column::Name)
        .filter(package::Column::OrgId.eq(org_row.id))
        .into_tuple()
        .all(conn)
        .await?;
    if taken.iter().any(|other| other == name) {
        return Ok(());
    }
    let clash = taken.iter().find(|other| {
        let (other_project, _) = super::project_and_name(other);
        let same_package = folded(other) == folded(name);
        let same_project = other_project != project
            && other_project.as_deref().map(folded) == project.as_deref().map(folded);
        same_package || same_project
    });
    match clash {
        Some(other) => Err(ApiErr::conflict(
            "name_too_similar",
            format!(
                "`{name}` differs from the existing `{other}` only in `-` and `_`; use the same spelling"
            ),
        )),
        None => Ok(()),
    }
}

async fn upsert_package<C: ConnectionTrait>(
    conn: &C,
    org_row: &org::Model,
    name: &str,
    meta: &PublishMeta,
) -> ApiResult<package::Model> {
    let m = &meta.manifest.package;
    // Atomic create-or-update keyed on the (org_id, name) unique index. Using
    // ON CONFLICT DO UPDATE rather than find-then-insert-or-update is what makes
    // concurrent first-publishes of a new package safe: the racer that loses the
    // INSERT still gets the existing row back (RETURNING), instead of a unique-
    // constraint violation that aborts the surrounding transaction and drops its
    // otherwise-valid, distinct version. `created_at` is intentionally NOT in the
    // update set, so a re-publish preserves the original creation time.
    package::Entity::insert(package::ActiveModel {
        id: ActiveValue::Set(Uuid::new_v4()),
        org_id: ActiveValue::Set(org_row.id),
        name: ActiveValue::Set(name.to_string()),
        description: ActiveValue::Set(m.description.clone()),
        vcs: ActiveValue::Set(m.repository.vcs.to_string()),
        repo_url: ActiveValue::Set(m.repository.url.clone()),
        version_scheme: ActiveValue::Set(m.version_scheme.as_str().to_string()),
        // Tags for multi-tag lookup are sourced from the manifest keywords.
        tags: ActiveValue::Set(serde_json::json!(m.keywords)),
        created_at: ActiveValue::Set(Utc::now()),
        // Starts at one for a package's first publish; bumped separately
        // below, because ON CONFLICT DO UPDATE cannot express "increment the
        // existing value" portably across Postgres and the SQLite test backend.
        index_sequence: ActiveValue::Set(1),
        // Not touched here: the stored signed index belongs to whoever last
        // signed one, and an upsert that reset it on every publish would
        // silently discard it.
        signed_index: ActiveValue::NotSet,
    })
    .on_conflict(
        OnConflict::columns([package::Column::OrgId, package::Column::Name])
            .update_columns([
                package::Column::Description,
                package::Column::Vcs,
                package::Column::RepoUrl,
                package::Column::VersionScheme,
                package::Column::Tags,
            ])
            .to_owned(),
    )
    // .exec (not exec_with_returning): RETURNING on an upsert isn't emitted
    // portably across Postgres + the SQLite used in tests. The upsert itself
    // never violates the constraint, so it does not abort the transaction; we
    // then read the row back within the same txn.
    .exec(conn)
    .await?;
    let row = package::Entity::find()
        .filter(package::Column::OrgId.eq(org_row.id))
        .filter(package::Column::Name.eq(name))
        .one(conn)
        .await?
        .ok_or_else(|| ApiErr {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "package_upsert_missing",
            message: "package row missing immediately after upsert".to_string(),
        })?;

    // Bump inside the publish transaction, so the counter a client uses as a
    // rollback floor moves exactly when a version is actually added. Read and
    // write rather than `SET x = x + 1` because the latter has no portable
    // spelling across Postgres and the SQLite test backend; the surrounding
    // transaction plus the (org_id, name) unique index make it safe.
    let next = row.index_sequence.saturating_add(1).max(1);
    let mut bumped: package::ActiveModel = row.clone().into();
    bumped.index_sequence = ActiveValue::Set(next);
    bumped.update(conn).await?;
    Ok(package::Model {
        index_sequence: next,
        ..row
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::validate_verified_vcs_commit;
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use chrono::Utc;
    use sea_orm::{
        ActiveModelTrait, ActiveValue, ColumnTrait, ConnectOptions, ConnectionTrait, Database,
        DatabaseConnection, EntityTrait, QueryFilter, Schema,
    };
    use tower::util::ServiceExt;
    use uuid::Uuid;
    use zed_interfaces::registry::{PUBLISH_ARTIFACT_FIELD, PUBLISH_META_FIELD};

    use crate::auth::hash_token;
    use crate::config::{StorageConfig, TagPolicy};
    use crate::entities::{org, package, token, version};
    use crate::state::AppState;
    use crate::storage::{ArtifactStore, artifact_key};
    use crate::verify::TagVerifier;

    const TOKEN_PLAINTEXT: &str = "zpkg_test_secret";
    const BOUNDARY: &str = "ZEDBOUNDARY";

    /// In-memory SQLite database whose schema is built from the entity
    /// definitions. (The migration set can't be replayed on SQLite because one
    /// migration adds a foreign key via ALTER TABLE, which SQLite rejects; the
    /// entity-derived schema carries the same columns and constraints we need.)
    /// A single pooled connection keeps every statement (and `db.begin()`
    /// transaction) on the same in-memory database.
    async fn test_db() -> DatabaseConnection {
        let mut opts = ConnectOptions::new("sqlite::memory:".to_string());
        opts.max_connections(1)
            .min_connections(1)
            .sqlx_logging(false);
        let db = Database::connect(opts).await.expect("sqlite connects");
        let backend = db.get_database_backend();
        let schema = Schema::new(backend);
        for stmt in [
            schema.create_table_from_entity(org::Entity),
            schema.create_table_from_entity(token::Entity),
            schema.create_table_from_entity(package::Entity),
            schema.create_table_from_entity(version::Entity),
            schema.create_table_from_entity(crate::entities::publisher_key::Entity),
        ] {
            db.execute(backend.build(&stmt))
                .await
                .expect("create table");
        }
        // create_table_from_entity omits the migration's composite unique index
        // (idx_package_org_name); recreate it so the publish upsert's
        // ON CONFLICT (org_id, name) matches a real constraint, exactly as in
        // production (migration m20260723_000001_init).
        db.execute_unprepared("CREATE UNIQUE INDEX idx_package_org_name ON package (org_id, name)")
            .await
            .expect("create unique index");
        db
    }

    async fn state_with(db: DatabaseConnection) -> Arc<AppState> {
        let dir = std::env::temp_dir().join(format!("zed-api-pub-test-{}", Uuid::new_v4()));
        Arc::new(AppState {
            db,
            registry_read: None,
            registry_write: None,
            store: ArtifactStore::from_config(&StorageConfig::Local {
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
            shared_auth_audience: "zed-pkg-tests".to_string(),
            shared_auth_application_id: "zed-pkg".to_string(),
            shared_auth_public_url: None,
            mirrors: Vec::new(),
            storage_backend: crate::storage_report::StorageBackend::process_memory(),
        })
    }

    /// Seed org `acme`, a scoped token, and package `acme/http-kit@1.0.0` with a
    /// known description so mutations are observable.
    async fn seed(db: &DatabaseConnection, description: &str) -> (Uuid, Uuid) {
        let org_id = Uuid::new_v4();
        let token_id = Uuid::new_v4();
        let pkg_id = Uuid::new_v4();
        org::ActiveModel {
            id: ActiveValue::Set(org_id),
            slug: ActiveValue::Set("acme".to_string()),
            created_at: ActiveValue::Set(Utc::now()),
            created_by_token: ActiveValue::Set(Some(token_id)),
        }
        .insert(db)
        .await
        .unwrap();
        token::ActiveModel {
            id: ActiveValue::Set(token_id),
            name: ActiveValue::Set("test".to_string()),
            token_hash: ActiveValue::Set(hash_token(TOKEN_PLAINTEXT)),
            org_id: ActiveValue::Set(Some(org_id)),
            role: ActiveValue::Set("owner".to_string()),
            created_at: ActiveValue::Set(Utc::now()),
            expires_at: ActiveValue::Set(None),
            revoked_at: ActiveValue::Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        package::ActiveModel {
            id: ActiveValue::Set(pkg_id),
            org_id: ActiveValue::Set(org_id),
            name: ActiveValue::Set("http-kit".to_string()),
            description: ActiveValue::Set(Some(description.to_string())),
            vcs: ActiveValue::Set("git".to_string()),
            repo_url: ActiveValue::Set("https://github.com/acme/http-kit".to_string()),
            version_scheme: ActiveValue::Set("semver".to_string()),
            tags: ActiveValue::Set(serde_json::json!([])),
            created_at: ActiveValue::Set(Utc::now()),
            index_sequence: ActiveValue::Set(1),
            signed_index: ActiveValue::NotSet,
        }
        .insert(db)
        .await
        .unwrap();
        version::ActiveModel {
            id: ActiveValue::Set(Uuid::new_v4()),
            package_id: ActiveValue::Set(pkg_id),
            version: ActiveValue::Set("1.0.0".to_string()),
            sha256: ActiveValue::Set("existing".to_string()),
            size: ActiveValue::Set(3),
            format: ActiveValue::Set("tar.gz".to_string()),
            vcs_tag: ActiveValue::Set("v1.0.0".to_string()),
            vcs_commit: ActiveValue::Set(None),
            artifact_key: ActiveValue::Set("artifacts/existing.tar.gz".to_string()),
            yanked: ActiveValue::Set(false),
            published_at: ActiveValue::Set(Utc::now()),
            mirrors: ActiveValue::Set(serde_json::json!([])),
            signatures: ActiveValue::Set(serde_json::json!([])),
        }
        .insert(db)
        .await
        .unwrap();
        (org_id, pkg_id)
    }

    /// Build a publish multipart body: a JSON `meta` field whose manifest sets
    /// `description`, plus an `artifact` part whose sha256 is filled in for the
    /// caller so the server's recompute check passes.
    fn publish_body_with_extra(
        version: &str,
        description: &str,
        extra_field: Option<&str>,
    ) -> (Vec<u8>, String) {
        let artifact = b"hi!";
        let sha = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(artifact));
        let meta = serde_json::json!({
            "manifest": {
                "package": {
                    "org": "acme",
                    "name": "http-kit",
                    "version": version,
                    "description": description,
                    "repository": { "vcs": "git", "url": "https://github.com/acme/http-kit" }
                }
            },
            "vcs_tag": format!("v{version}"),
            "sha256": sha,
            "size": artifact.len(),
        })
        .to_string();
        let mut body = Vec::new();
        body.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
        body.extend_from_slice(b"Content-Disposition: form-data; name=\"meta\"\r\n\r\n");
        body.extend_from_slice(meta.as_bytes());
        body.extend_from_slice(format!("\r\n--{BOUNDARY}\r\n").as_bytes());
        body.extend_from_slice(
            b"Content-Disposition: form-data; name=\"artifact\"; filename=\"a.tar.gz\"\r\n",
        );
        body.extend_from_slice(b"Content-Type: application/octet-stream\r\n\r\n");
        body.extend_from_slice(artifact);
        if let Some(name) = extra_field {
            body.extend_from_slice(format!("\r\n--{BOUNDARY}\r\n").as_bytes());
            body.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
            );
            if name == PUBLISH_META_FIELD {
                body.extend_from_slice(meta.as_bytes());
            } else {
                body.extend_from_slice(artifact);
            }
        }
        body.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
        (body, format!("multipart/form-data; boundary={BOUNDARY}"))
    }

    fn publish_body(version: &str, description: &str) -> (Vec<u8>, String) {
        publish_body_with_extra(version, description, None)
    }

    async fn put_version(state: &Arc<AppState>, version: &str, description: &str) -> StatusCode {
        let (body, content_type) = publish_body(version, description);
        let app = super::super::router(state.clone(), 8 * 1024 * 1024);
        let response = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/v1/packages/acme/http-kit/versions/{version}"))
                    .header(header::AUTHORIZATION, format!("Bearer {TOKEN_PLAINTEXT}"))
                    .header(header::CONTENT_TYPE, content_type)
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        response.status()
    }

    async fn put_version_with_extra(
        state: &Arc<AppState>,
        version: &str,
        description: &str,
        extra_field: &str,
    ) -> StatusCode {
        let (body, content_type) = publish_body_with_extra(version, description, Some(extra_field));
        let app = super::super::router(state.clone(), 8 * 1024 * 1024);
        app.oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/v1/packages/acme/http-kit/versions/{version}"))
                .header(header::AUTHORIZATION, format!("Bearer {TOKEN_PLAINTEXT}"))
                .header(header::CONTENT_TYPE, content_type)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
    }

    /// Publish `wire_name` with a manifest that declares `project` and `name`.
    async fn put_named(
        state: &Arc<AppState>,
        wire_name: &str,
        project: Option<&str>,
        name: &str,
    ) -> (StatusCode, serde_json::Value) {
        let artifact = b"hi!";
        let mut package = serde_json::json!({
            "org": "acme",
            "name": name,
            "version": "1.0.0",
            "repository": { "vcs": "git", "url": "https://github.com/acme/http-kit" }
        });
        if let Some(project) = project {
            package["project"] = project.into();
        }
        let meta = serde_json::json!({
            "manifest": { "package": package },
            "vcs_tag": "v1.0.0",
            "sha256": hex::encode(<sha2::Sha256 as sha2::Digest>::digest(artifact)),
            "size": artifact.len(),
        });
        let body = format!(
            "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"meta\"\r\n\r\n{meta}\r\n\
             --{BOUNDARY}\r\nContent-Disposition: form-data; name=\"artifact\"; filename=\"a.tar.gz\"\r\n\
             Content-Type: application/octet-stream\r\n\r\nhi!\r\n--{BOUNDARY}--\r\n"
        );
        send(
            state,
            Request::builder()
                .method("PUT")
                .uri(format!("/v1/packages/acme/{wire_name}/versions/1.0.0"))
                .header(header::AUTHORIZATION, format!("Bearer {TOKEN_PLAINTEXT}"))
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={BOUNDARY}"),
                )
                .body(Body::from(body))
                .unwrap(),
        )
        .await
    }

    async fn get_json(state: &Arc<AppState>, uri: &str) -> (StatusCode, serde_json::Value) {
        send(
            state,
            Request::builder().uri(uri).body(Body::empty()).unwrap(),
        )
        .await
    }

    async fn send(
        state: &Arc<AppState>,
        request: Request<Body>,
    ) -> (StatusCode, serde_json::Value) {
        let response = super::super::router(state.clone(), 8 * 1024 * 1024)
            .oneshot(request)
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    #[tokio::test]
    async fn a_three_level_name_is_published_and_read_back() {
        let db = test_db().await;
        seed(&db, "ORIGINAL").await;
        let state = state_with(db).await;

        let (status, body) = put_named(&state, "net.http", Some("net"), "http").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["project"], "net");
        assert_eq!(body["name"], "http");

        for uri in [
            "/v1/packages/acme/net.http",
            "/v1/packages/acme/net.http/versions/1.0.0",
        ] {
            let (status, body) = get_json(&state, uri).await;
            assert_eq!(status, StatusCode::OK, "{uri}: {body}");
            assert_eq!(body["project"], "net", "{uri}");
            assert_eq!(body["name"], "http", "{uri}");
        }
        let (_, two_level) = get_json(&state, "/v1/packages/acme/http-kit").await;
        assert!(two_level.get("project").is_none(), "{two_level}");
        let (status, _) = get_json(&state, "/v1/packages/acme/http").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn the_route_must_name_the_project_the_manifest_declares() {
        let db = test_db().await;
        seed(&db, "ORIGINAL").await;
        let state = state_with(db).await;
        for (route, project) in [
            ("http", Some("net")),
            ("net.http", None),
            ("web.http", Some("net")),
        ] {
            let (status, body) = put_named(&state, route, project, "http").await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{route}: {body}");
        }
    }

    #[tokio::test]
    async fn names_that_differ_only_in_hyphen_and_underscore_are_refused() {
        let db = test_db().await;
        seed(&db, "ORIGINAL").await;
        let state = state_with(db).await;
        let ok = put_named(&state, "my-net.http-cli", Some("my-net"), "http-cli").await;
        assert_eq!(ok.0, StatusCode::OK, "{}", ok.1);

        for (route, project, name) in [
            ("my-net.http_cli", Some("my-net"), "http_cli"),
            ("my_net.http-cli", Some("my_net"), "http-cli"),
            // A new package may not bring in a second spelling of the project.
            ("my_net.other", Some("my_net"), "other"),
        ] {
            let (status, body) = put_named(&state, route, project, name).await;
            assert_eq!(status, StatusCode::CONFLICT, "{route}: {body}");
        }
        let (status, body) = put_named(&state, "my-net.other", Some("my-net"), "other").await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    async fn description_of(db: &DatabaseConnection, pkg_id: Uuid) -> Option<String> {
        package::Entity::find_by_id(pkg_id)
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .description
    }

    #[test]
    fn supplied_commit_must_match_the_verified_tag_commit() {
        let lower = "0123456789abcdef0123456789abcdef01234567";
        let upper = lower.to_ascii_uppercase();
        validate_verified_vcs_commit(Some(&upper), Some(lower)).unwrap();
        validate_verified_vcs_commit(None, Some(lower)).unwrap();

        let mismatch = validate_verified_vcs_commit(
            Some("1123456789abcdef0123456789abcdef01234567"),
            Some(lower),
        )
        .unwrap_err();
        assert_eq!(mismatch.code, "vcs_commit_mismatch");

        let unresolved = validate_verified_vcs_commit(Some(lower), None).unwrap_err();
        assert_eq!(unresolved.code, "vcs_commit_mismatch");

        let noncanonical = validate_verified_vcs_commit(Some("not-a-commit"), Some(lower))
            .expect_err("non-hex commit claims must fail closed");
        assert_eq!(noncanonical.code, "vcs_commit_mismatch");

        let abbreviated = validate_verified_vcs_commit(Some("0123456789abcdef"), Some(lower))
            .expect_err("abbreviated commit claims must fail closed");
        assert_eq!(abbreviated.code, "vcs_commit_mismatch");
    }

    /// M1/M2: a duplicate-version publish is rejected with 409 and does NOT
    /// rewrite the stored package metadata (the version-immutability check runs
    /// before any upsert).
    #[tokio::test]
    async fn duplicate_version_publish_preserves_description() {
        let db = test_db().await;
        let (_org, pkg_id) = seed(&db, "ORIGINAL").await;
        let state = state_with(db).await;

        let status = put_version(&state, "1.0.0", "HACKED").await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(
            description_of(&state.db, pkg_id).await.as_deref(),
            Some("ORIGINAL"),
            "rejected publish must not mutate package metadata"
        );
    }

    /// A fresh version commits: the transaction inserts the version row and the
    /// package metadata upsert (new description) is persisted together.
    #[tokio::test]
    async fn new_version_publish_commits_metadata_and_row() {
        let db = test_db().await;
        let (_org, pkg_id) = seed(&db, "ORIGINAL").await;
        let state = state_with(db).await;

        let status = put_version(&state, "1.1.0", "UPDATED").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            description_of(&state.db, pkg_id).await.as_deref(),
            Some("UPDATED")
        );
        let inserted = version::Entity::find()
            .filter(version::Column::PackageId.eq(pkg_id))
            .filter(version::Column::Version.eq("1.1.0"))
            .one(&state.db)
            .await
            .unwrap();
        assert!(inserted.is_some(), "new version row must be committed");
    }

    #[tokio::test]
    async fn publish_rejects_duplicate_and_unknown_multipart_fields() {
        for field in [PUBLISH_META_FIELD, PUBLISH_ARTIFACT_FIELD, "surprise"] {
            let db = test_db().await;
            let (_org, pkg_id) = seed(&db, "ORIGINAL").await;
            let state = state_with(db).await;

            let status = put_version_with_extra(&state, "1.1.0", "UPDATED", field).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "field `{field}`");
            assert_eq!(
                description_of(&state.db, pkg_id).await.as_deref(),
                Some("ORIGINAL"),
                "malformed multipart must not mutate package metadata"
            );
            let inserted = version::Entity::find()
                .filter(version::Column::PackageId.eq(pkg_id))
                .filter(version::Column::Version.eq("1.1.0"))
                .one(&state.db)
                .await
                .unwrap();
            assert!(
                inserted.is_none(),
                "malformed multipart field `{field}` must not publish a version"
            );
        }
    }

    /// DEN-660 / `committed_artifact_is_available`: a metadata transaction can
    /// fail after the content-addressed put. The object must remain available
    /// because another process may have the same key in flight and commit it
    /// immediately after this request rolls back.
    #[tokio::test]
    async fn failed_metadata_transaction_retains_uploaded_blob() {
        let db = test_db().await;
        let (_org, pkg_id) = seed(&db, "ORIGINAL").await;
        db.execute_unprepared(
            "CREATE TRIGGER reject_package_update \
             BEFORE UPDATE ON package \
             BEGIN SELECT RAISE(ABORT, 'forced metadata failure'); END",
        )
        .await
        .expect("install failure trigger");
        let state = state_with(db).await;

        let status = put_version(&state, "1.1.0", "UPDATED").await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

        let artifact = b"hi!";
        let sha = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(artifact));
        let key = artifact_key(&sha, "tar.gz");
        assert_eq!(
            state.store.get_bytes(&key).await.expect("blob retained"),
            artifact,
            "failed transaction must not delete a key that another publisher may still commit"
        );
        assert_eq!(
            description_of(&state.db, pkg_id).await.as_deref(),
            Some("ORIGINAL"),
            "metadata transaction must still roll back"
        );
        let inserted = version::Entity::find()
            .filter(version::Column::PackageId.eq(pkg_id))
            .filter(version::Column::Version.eq("1.1.0"))
            .one(&state.db)
            .await
            .unwrap();
        assert!(inserted.is_none(), "failed transaction must not add a row");
    }
}
