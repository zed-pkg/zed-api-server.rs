use anyhow::Result;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use zed_interfaces::vcs::Vcs;

use crate::config::TagPolicy;

/// Tags go into a URL path segment: encode everything but RFC 3986
/// unreserved characters so `/`, `?`, `#`, … cannot alter the request.
const TAG_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

#[derive(Debug, PartialEq)]
pub enum TagCheck {
    /// Verification disabled or host not verifiable; publish proceeds.
    Skipped,
    Verified {
        commit: Option<String>,
    },
    Missing,
}

/// Where a repository, or its owner's `.github` repository, names the orgs that
/// may publish from it.
pub const CONTROL_FILE: &str = ".well-known/zpkg-verify.txt";
const MAX_CONTROL_FILE_BYTES: usize = 64 * 1024;

/// The line that lets one org publish from a repository. The id is the org's
/// own, so a line someone else copies still names only this org.
pub fn control_line(org_id: uuid::Uuid) -> String {
    format!("zpkg-verify={org_id}")
}

#[derive(Debug, PartialEq)]
pub enum RepoControl {
    /// Verification is off, or the host is not GitHub.
    Skipped,
    Proven,
    /// Neither repository carries the org's line.
    Unproven,
    /// Points at GitHub in a form other than `https://github.com/owner/repo`.
    Unreadable,
}

/// Server-side provenance enforcement: the declared backing repo must carry
/// the tag the client claims to have published from. GitHub is implemented;
/// GitLab/Bitbucket/Codeberg/SourceHut/hg hosts are the documented extension
/// point (add a variant + fetch here), and unverifiable hosts are allowed
/// through with a warning so self-hosted forges are not locked out.
pub struct TagVerifier {
    policy: TagPolicy,
    client: reqwest::Client,
    github_token: Option<String>,
    github_api: String,
}

impl TagVerifier {
    pub fn new(policy: TagPolicy) -> Self {
        Self {
            policy,
            client: reqwest::Client::builder()
                .user_agent(concat!("zed-api-server/", env!("CARGO_PKG_VERSION")))
                .build()
                .expect("reqwest client builds"),
            github_token: crate::flags::var("GITHUB_TOKEN").ok(),
            github_api: "https://api.github.com".to_string(),
        }
    }

    /// Whether someone who can write to the declared repository has named this
    /// org there. A tag alone only shows that the repository exists.
    pub async fn repo_control(&self, repo_url: &str, org_id: uuid::Uuid) -> Result<RepoControl> {
        if self.policy == TagPolicy::Off {
            return Ok(RepoControl::Skipped);
        }
        let Some((owner, repo)) = parse_github(repo_url) else {
            if names_github(repo_url) {
                return Ok(RepoControl::Unreadable);
            }
            tracing::warn!(
                repo_url,
                "repository control is only checked on github.com; allowing"
            );
            return Ok(RepoControl::Skipped);
        };
        let line = control_line(org_id);
        for repo in [repo.as_str(), ".github"] {
            if let Some(text) = self.control_file(&owner, repo).await?
                && text.lines().any(|entry| entry.trim() == line)
            {
                return Ok(RepoControl::Proven);
            }
        }
        Ok(RepoControl::Unproven)
    }

    /// The control file on the default branch, or `None` when there is none.
    async fn control_file(&self, owner: &str, repo: &str) -> Result<Option<String>> {
        let owner = utf8_percent_encode(owner, TAG_ENCODE_SET);
        let repo = utf8_percent_encode(repo, TAG_ENCODE_SET);
        let mut request = self
            .client
            .get(format!(
                "{}/repos/{owner}/{repo}/contents/{CONTROL_FILE}",
                self.github_api
            ))
            .header("Accept", "application/vnd.github.raw+json");
        if let Some(token) = &self.github_token {
            request = request.bearer_auth(token);
        }
        let response = request.send().await?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let mut body = Vec::new();
        let mut response = response.error_for_status()?;
        while let Some(chunk) = response.chunk().await? {
            body.extend_from_slice(&chunk);
            if body.len() > MAX_CONTROL_FILE_BYTES {
                return Ok(None);
            }
        }
        Ok(String::from_utf8(body).ok())
    }

    pub async fn verify(&self, vcs: Vcs, repo_url: &str, tag: &str) -> Result<TagCheck> {
        if self.policy == TagPolicy::Off {
            return Ok(TagCheck::Skipped);
        }
        if !vcs.uses_git_tags() {
            tracing::warn!(%vcs, repo_url, "tag verification unsupported for this vcs; allowing");
            return Ok(TagCheck::Skipped);
        }
        let Some((owner, repo)) = parse_github(repo_url) else {
            tracing::warn!(
                repo_url,
                "tag verification only implemented for github.com; allowing"
            );
            return Ok(TagCheck::Skipped);
        };
        // `owner`/`repo` are already restricted to [A-Za-z0-9._-] by
        // `parse_github`; encode them with the same set as the tag anyway so a
        // future parser change cannot smuggle path-altering characters into the
        // GitHub API request (M4).
        let owner = utf8_percent_encode(&owner, TAG_ENCODE_SET);
        let repo = utf8_percent_encode(&repo, TAG_ENCODE_SET);
        let tag = utf8_percent_encode(tag, TAG_ENCODE_SET);
        let url = format!(
            "{}/repos/{owner}/{repo}/git/ref/tags/{tag}",
            self.github_api
        );
        let mut request = self.client.get(&url);
        if let Some(token) = &self.github_token {
            request = request.bearer_auth(token);
        }
        let response = request.send().await?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(TagCheck::Missing);
        }
        let body: serde_json::Value = response.error_for_status()?.json().await?;
        let commit = match body["object"]["type"].as_str() {
            Some("commit") => body["object"]["sha"].as_str().map(|s| s.to_string()),
            _ => None, // annotated tag object; commit resolution left to clients
        };
        Ok(TagCheck::Verified { commit })
    }
}

/// A GitHub owner or repo segment is safe to interpolate into an API path only
/// if it is non-empty, made solely of `[A-Za-z0-9._-]`, and not a bare `.`/`..`
/// (or any all-dots string) that could traverse the request path (M4).
fn valid_repo_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && !segment.trim_matches('.').is_empty()
}

/// `https://github.com/{owner}/{repo}[.git]` -> (owner, repo)
pub fn parse_github(repo_url: &str) -> Option<(String, String)> {
    let rest = repo_url
        .strip_prefix("https://github.com/")
        .or_else(|| repo_url.strip_prefix("http://github.com/"))
        .or_else(|| repo_url.strip_prefix("git@github.com:"))?;
    let rest = rest.trim_end_matches('/').trim_end_matches(".git");
    let mut parts = rest.splitn(2, '/');
    match (parts.next(), parts.next()) {
        (Some(owner), Some(repo))
            if !repo.contains('/') && valid_repo_segment(owner) && valid_repo_segment(repo) =>
        {
            Some((owner.to_string(), repo.to_string()))
        }
        _ => None,
    }
}

/// Whether a URL [`parse_github`] could not read still points at GitHub. An
/// escaped host counts, because browsers decode it.
fn names_github(repo_url: &str) -> bool {
    let rest = repo_url
        .split_once("://")
        .map_or(repo_url, |(_, rest)| rest);
    let authority = rest.split('/').next().unwrap_or_default();
    authority.contains('%') || repo_url.to_ascii_lowercase().contains("github.com")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// GitHub's contents API with one control file per repository listed.
    async fn verifier(files: Vec<(&'static str, String)>) -> TagVerifier {
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
            let found = files.iter().find_map(|(repo, text)| {
                (uri.path() == format!("/repos/{repo}/contents/{CONTROL_FILE}"))
                    .then(|| text.clone())
            });
            async move { found.ok_or(axum::http::StatusCode::NOT_FOUND) }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let github_api = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        TagVerifier {
            github_api,
            github_token: None,
            ..TagVerifier::new(TagPolicy::Github)
        }
    }

    #[tokio::test]
    async fn a_repository_names_the_org_that_may_publish_from_it() {
        let (ours, theirs) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        let verifier = verifier(vec![
            ("acme/one", format!("# orgs\n  {}\n", control_line(ours))),
            ("acme/two", control_line(theirs)),
            ("shared/.github", control_line(ours)),
        ])
        .await;
        for (url, expected) in [
            ("https://github.com/acme/one", RepoControl::Proven),
            ("git@github.com:acme/one.git", RepoControl::Proven),
            ("https://github.com/acme/two", RepoControl::Unproven),
            ("https://github.com/acme/three", RepoControl::Unproven),
            // The owner's `.github` repository covers every repository.
            ("https://github.com/shared/any", RepoControl::Proven),
            ("https://gitlab.com/acme/one", RepoControl::Skipped),
            ("https://www.github.com/acme/one", RepoControl::Unreadable),
            ("ssh://git@GitHub.com/acme/one", RepoControl::Unreadable),
            ("https://github%2Ecom/acme/one", RepoControl::Unreadable),
        ] {
            assert_eq!(
                verifier.repo_control(url, ours).await.unwrap(),
                expected,
                "{url}"
            );
        }
        assert_eq!(
            TagVerifier::new(TagPolicy::Off)
                .repo_control("https://github.com/acme/two", ours)
                .await
                .unwrap(),
            RepoControl::Skipped
        );
    }

    #[test]
    fn github_url_parsing() {
        assert_eq!(
            parse_github("https://github.com/acme/http-kit"),
            Some(("acme".into(), "http-kit".into()))
        );
        assert_eq!(
            parse_github("https://github.com/acme/http-kit.git"),
            Some(("acme".into(), "http-kit".into()))
        );
        assert_eq!(
            parse_github("git@github.com:acme/http-kit.git"),
            Some(("acme".into(), "http-kit".into()))
        );
        assert_eq!(parse_github("https://gitlab.com/acme/x"), None);
        assert_eq!(parse_github("https://github.com/acme"), None);
    }

    #[test]
    fn rejects_path_traversal_owner_and_repo() {
        // Path-traversal segments must never reach the GitHub API request (M4).
        assert_eq!(parse_github("https://github.com/../evil/foo"), None);
        assert_eq!(parse_github("https://github.com/../foo"), None);
        assert_eq!(parse_github("https://github.com/acme/.."), None);
        assert_eq!(parse_github("https://github.com/./foo"), None);
        // Characters outside [A-Za-z0-9._-] are rejected too.
        assert_eq!(parse_github("https://github.com/ac me/foo"), None);
        assert_eq!(parse_github("https://github.com/acme/foo%2e"), None);
        // A dotted-but-not-all-dots name is still fine.
        assert_eq!(
            parse_github("https://github.com/acme/foo.bar"),
            Some(("acme".into(), "foo.bar".into()))
        );
    }

    #[test]
    fn tags_are_percent_encoded_for_urls() {
        let enc = |tag: &str| utf8_percent_encode(tag, TAG_ENCODE_SET).to_string();
        assert_eq!(enc("v1.2.0"), "v1.2.0");
        assert_eq!(enc("release_1~rc"), "release_1~rc");
        assert_eq!(enc("a/b?x=1#f"), "a%2Fb%3Fx%3D1%23f");
    }
}
