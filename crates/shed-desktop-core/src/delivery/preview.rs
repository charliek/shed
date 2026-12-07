//! What a named shed would be delivered (`delivery.preview`): the request its server
//! would send, rebuilt from the shed document as the server builds it
//! (`internal/config/delivery_record.go`: `DeliveryRequestShed`, `repoOwnerName`, and
//! its bounds on the repository's URL and owner/name), and
//! the answer the providers would give, shown redacted: names, targets, stages, sizes,
//! fingerprints and problems, never a value.

use serde_json::Value;
use shed_provision::limits::{MAX_REPO_NAME_BYTES, MAX_URL_BYTES};
use shed_provision::{Backend, Reason, Request, RequestRepo, RequestShed};

/// The shed user's home, which the server never sends as a project directory.
const HOME: &str = "/home/shed";

/// The id a preview's request carries: never one a server made.
pub const PREVIEW_REQUEST_ID: &str = "00000000000000000000000000000000";

/// The version a preview's request is drawn in: v2, what a server is sent
/// until its stream says otherwise. A Check sets the version that server's
/// stream was given ([`preview_version`]), so it shows what that server
/// would really be sent: on v2, no gate, and every item holding a value
/// meant for the gate left out.
pub const PREVIEW_VERSION: u32 = shed_provision::limits::VERSION;

/// The version a Check for a server whose last stream was given `negotiated`
/// (`StreamStatus::version`, `0` before a stream) is built in: v3 only when
/// the server said 3, else v2.
pub fn preview_version(negotiated: u32) -> u32 {
    if negotiated == shed_provision::limits::VERSION_3 {
        shed_provision::limits::VERSION_3
    } else {
        shed_provision::limits::VERSION
    }
}

/// The `owner/name` a repository URL parses to: its last two path segments, the second
/// without `.git`, or `None` when it has not exactly two.
pub fn repo_owner_name(url: &str) -> Option<String> {
    let rest = if let Some((_, after)) = url.split_once("://") {
        after.split_once('/')?.1
    } else if let Some(i) = url.find(':') {
        &url[i + 1..]
    } else {
        url
    };
    let rest = rest.trim_matches('/');
    let rest = rest.strip_suffix(".git").unwrap_or(rest);
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() != 2 || parts.iter().any(|p| p.is_empty()) || rest.contains(['?', '#', '@']) {
        return None;
    }
    Some(rest.to_string())
}

/// A URL with its userinfo removed as the server removes it
/// (`internal/remote/provider/spec.go`: `StripRepoUserinfo`): the whole `user[:password]@`
/// from a URL with a scheme, except that on `ssh`, `git+ssh` and `ssh+git` (any case) the
/// login is kept and only a password goes. A value with no scheme, or no `@` in its
/// authority, is as it was.
fn strip_userinfo(url: &str) -> String {
    let Some((scheme, after)) = url.split_once("://") else {
        return url.to_string();
    };
    let (authority, path) = match after.find('/') {
        Some(i) => (&after[..i], &after[i..]),
        None => (after, ""),
    };
    let Some((userinfo, host)) = authority.rsplit_once('@') else {
        return url.to_string();
    };
    let login = userinfo.split(':').next().unwrap_or("");
    let ssh = ["ssh", "git+ssh", "ssh+git"]
        .iter()
        .any(|s| scheme.eq_ignore_ascii_case(s));
    if ssh && !login.is_empty() {
        format!("{scheme}://{login}@{host}{path}")
    } else {
        format!("{scheme}://{host}{path}")
    }
}

/// The repository a request carries for `url` (already stripped of its userinfo), as
/// the server bounds it (`DeliveryRequestShed`): none when the URL is over
/// [`MAX_URL_BYTES`], and no owner/name when that is over [`MAX_REPO_NAME_BYTES`] (or the
/// URL does not parse to one). Both are counted in bytes.
pub fn bounded_repo(url: String) -> Option<RequestRepo> {
    if url.is_empty() || url.len() > MAX_URL_BYTES {
        return None;
    }
    let name = repo_owner_name(&url).filter(|n| n.len() <= MAX_REPO_NAME_BYTES);
    Some(RequestRepo { url, name })
}

fn text<'a>(doc: &'a Value, key: &str) -> Option<&'a str> {
    doc.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// The request the shed of `doc` (its server's document) would draw for `reason`.
pub fn request_for(doc: &Value, reason: Reason, deadline: &str) -> Result<Request, String> {
    let name = text(doc, "name").ok_or("the shed document has no name")?;
    let backend = text(doc, "backend")
        .and_then(Backend::from_name)
        .ok_or("the shed document names no backend delivery knows")?;
    let landing = text(doc, "landing_dir").unwrap_or("");
    let repo = text(doc, "repo").and_then(|url| bounded_repo(strip_userinfo(url)));
    let local_dir = doc
        .get("project_mounts")
        .and_then(Value::as_array)
        .and_then(|mounts| {
            mounts
                .iter()
                .find(|m| !landing.is_empty() && text(m, "target") == Some(landing))
        })
        .and_then(|m| text(m, "source"))
        .map(|s| {
            let s = s.trim_end_matches('/');
            s.rsplit('/').next().unwrap_or(s).to_string()
        })
        .filter(|s| !s.is_empty());
    let project_dir = (!landing.is_empty() && landing != HOME).then(|| landing.to_string());
    Ok(Request {
        version: PREVIEW_VERSION,
        id: PREVIEW_REQUEST_ID.to_string(),
        reason,
        deadline: deadline.to_string(),
        user: text(doc, "user").unwrap_or("").to_string(),
        shed: RequestShed {
            name: name.to_string(),
            id: text(doc, "id").unwrap_or("preview").to_string(),
            backend,
            repo,
            local_dir,
            project_dir,
        },
    })
}

/// The name a Check by server, backend and repository gives the shed it asks about:
/// never one a person made.
pub const CHECK_SHED: &str = "check";

/// The request a new shed on `backend` with `repo` (an `owner/name`, or a URL that parses
/// to one; none for a shed with no repository) would draw for `reason`: what the
/// Credentials view's Check sends when a person names a server, a backend and a
/// repository instead of a shed. Its project directory is where the server clones the
/// repository (`~/<name>`), so stage 2 applies as it would; it mounts nothing.
pub fn request_for_target(
    backend: &str,
    repo: Option<&str>,
    reason: Reason,
    deadline: &str,
) -> Result<Request, String> {
    let backend =
        Backend::from_name(backend).ok_or("the backend is one of firecracker, vz and remote")?;
    // The project directory is where the server clones the repository, whatever the
    // request may carry of it: the server leaves a URL or an owner/name over its bound
    // out of the request ([`bounded_repo`]), not out of the shed.
    let (repo, project_dir) = match repo.map(str::trim).filter(|r| !r.is_empty()) {
        None => (None, None),
        Some(r) => {
            let name = repo_owner_name(r).ok_or("the repository is an owner/name")?;
            let dir = name.rsplit('/').next().map(|n| format!("{HOME}/{n}"));
            (bounded_repo(strip_userinfo(r)), dir)
        }
    };
    Ok(Request {
        version: PREVIEW_VERSION,
        id: PREVIEW_REQUEST_ID.to_string(),
        reason,
        deadline: deadline.to_string(),
        user: String::new(),
        shed: RequestShed {
            name: CHECK_SHED.to_string(),
            id: "preview".to_string(),
            backend,
            repo,
            local_dir: None,
            project_dir,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Review item 11: a Check is drawn in v2 unless the server's stream was
    /// given 3, so it shows what that server would really be sent.
    #[test]
    fn a_check_is_built_in_the_servers_version() {
        for (negotiated, want) in [(0, 2), (2, 2), (3, 3), (4, 2)] {
            assert_eq!(preview_version(negotiated), want, "{negotiated}");
        }
        let r = request_for_target("vz", None, Reason::Create, "2999-01-01T00:00:00Z").unwrap();
        assert_eq!(r.version, PREVIEW_VERSION);
        assert_eq!(PREVIEW_VERSION, 2);
    }

    /// The Credentials view (`ui/src/lib/credentials.ts`, `repoOwnerName` and
    /// `rustTrim`) parses a Check's repository by the same rules: the same cases are in
    /// `ui/test/credentials.test.mjs` ("the same owner/name cases as the app").
    #[test]
    fn a_target_repository_parses_as_the_view_parses_it() {
        let name = |r: &str| {
            request_for_target("vz", Some(r), Reason::Create, "2999-01-01T00:00:00Z")
                .ok()
                .map(|q| q.repo_name().unwrap_or("").to_string())
        };
        for (input, want) in [
            ("example/widgets", Some("example/widgets")),
            ("\u{85}example/widgets.git\u{85}", Some("example/widgets")),
            ("\u{feff}a/b", Some("\u{feff}a/b")),
            ("https://ada:pw@git.example.test/a/b.git", Some("a/b")),
            ("owner/.git", None),
            ("owner/repo?x", None),
            ("a/b/c", None),
            ("widgets", None),
        ] {
            assert_eq!(name(input).as_deref(), want, "{input:?}");
        }
    }

    /// The server's bounds on the repository, counted in bytes after the userinfo is
    /// stripped: the shared cases (`crates/fixtures/delivery/check-bounds.json`), which
    /// the Credentials view's tests hold its own Check to as well.
    #[test]
    fn the_repository_is_bounded_as_the_server_bounds_it() {
        let fixture: Value =
            serde_json::from_str(include_str!("../../../fixtures/delivery/check-bounds.json"))
                .unwrap();
        let part = |v: &Value| {
            v[0].as_str()
                .unwrap()
                .repeat(v[1].as_u64().unwrap() as usize)
        };
        let cases = fixture["cases"].as_array().unwrap();
        assert!(cases.len() >= 14);
        for c in cases {
            let login = if c.get("login").is_some() {
                format!(
                    "{}{}",
                    part(&c["login"]),
                    c["after_login"].as_str().unwrap()
                )
            } else {
                String::new()
            };
            let url = format!(
                "{}{login}{}/{}{}",
                c["prefix"].as_str().unwrap(),
                part(&c["owner"]),
                part(&c["name"]),
                c["suffix"].as_str().unwrap()
            );
            let (repo, named) = (c["repo"].as_bool().unwrap(), c["named"].as_bool().unwrap());
            let what = format!("{} bytes: {c}", url.len());
            let doc = json!({"name": "a", "backend": "vz", "repo": url});
            let from_doc = request_for(&doc, Reason::Provision, "x").unwrap();
            let target = request_for_target("vz", Some(&url), Reason::Create, "x").unwrap();
            for r in [from_doc, target] {
                assert_eq!(r.shed.repo.is_some(), repo, "{what}");
                assert_eq!(r.repo_name().is_some(), named, "{what}");
                if let Some(repo) = &r.shed.repo {
                    assert!(!repo.url.contains("secret"), "{what}");
                }
            }
        }
    }

    #[test]
    fn a_target_request_is_a_new_shed_with_its_repository() {
        let r = request_for_target(
            "vz",
            Some("example/widgets"),
            Reason::Create,
            "2999-01-01T00:00:00Z",
        )
        .unwrap();
        assert_eq!(r.shed.backend, Backend::Vz);
        assert_eq!(r.shed.name, CHECK_SHED);
        assert_eq!(r.repo_name(), Some("example/widgets"));
        assert_eq!(r.shed.local_dir, None);
        assert_eq!(r.shed.project_dir.as_deref(), Some("/home/shed/widgets"));
        assert_eq!(r.id, PREVIEW_REQUEST_ID);
        let url = request_for_target(
            "remote",
            Some("https://ada:pw@git.example.test/example/widgets.git"),
            Reason::Create,
            "x",
        )
        .unwrap();
        assert_eq!(url.repo_name(), Some("example/widgets"));
        assert!(!url.shed.repo.as_ref().unwrap().url.contains("pw"));
        let bare = request_for_target("firecracker", Some("  "), Reason::Create, "x").unwrap();
        assert_eq!((bare.shed.repo, bare.shed.project_dir), (None, None));
        for (backend, repo) in [
            ("docker", None),
            ("", None),
            ("vz", Some("widgets")),
            ("vz", Some("a/b/c")),
        ] {
            assert!(
                request_for_target(backend, repo, Reason::Create, "x").is_err(),
                "{backend} {repo:?}"
            );
        }
    }

    #[test]
    fn owner_name_as_the_server_parses_it() {
        for (url, want) in [
            (
                "git@git.example.test:example/widgets.git",
                Some("example/widgets"),
            ),
            (
                "https://git.example.test/example/widgets",
                Some("example/widgets"),
            ),
            (
                "https://git.example.test/example/widgets.git/",
                Some("example/widgets"),
            ),
            ("https://git.example.test/group/sub/widgets", None),
            ("https://git.example.test", None),
            ("example/widgets", Some("example/widgets")),
        ] {
            assert_eq!(repo_owner_name(url).as_deref(), want, "{url}");
        }
        for (url, want) in [
            (
                "https://ada:pw@git.example.test/a/b",
                "https://git.example.test/a/b",
            ),
            (
                "ssh://ada:pw@git.example.test/a/b",
                "ssh://ada@git.example.test/a/b",
            ),
            (
                "GIT+SSH://ada@git.example.test/a/b",
                "GIT+SSH://ada@git.example.test/a/b",
            ),
            (
                "ssh+git://:pw@git.example.test/a/b",
                "ssh+git://git.example.test/a/b",
            ),
            ("ssh://git.example.test/a/b", "ssh://git.example.test/a/b"),
            ("git@git.example.test:a/b", "git@git.example.test:a/b"),
        ] {
            assert_eq!(strip_userinfo(url), want, "{url}");
        }
    }

    #[test]
    fn the_request_is_rebuilt_from_the_document() {
        let doc = json!({
            "name": "widgets", "id": "q6c3g4ymb5m2dkxwe7kyz5hhzu", "backend": "vz",
            "repo": "git@git.example.test:example/widgets.git", "user": "ada",
            "landing_dir": "/home/shed/widgets",
            "project_mounts": [{"source": "/Users/ada/src/widgets/", "target": "/home/shed/widgets"}],
        });
        let r = request_for(&doc, Reason::Provision, "2999-01-01T00:00:00Z").unwrap();
        assert_eq!(r.shed.backend, Backend::Vz);
        assert_eq!(r.repo_name(), Some("example/widgets"));
        assert_eq!(r.shed.local_dir.as_deref(), Some("widgets"));
        assert_eq!(r.shed.project_dir.as_deref(), Some("/home/shed/widgets"));
        assert_eq!(r.stage2_dir(), None, "a mounted project gets no stage 2");
        assert_eq!(r.user, "ada");
        let home = request_for(
            &json!({"name": "a", "backend": "remote", "landing_dir": "/home/shed"}),
            Reason::Create,
            "2999-01-01T00:00:00Z",
        )
        .unwrap();
        assert_eq!(home.shed.project_dir, None);
        assert!(request_for(
            &json!({"name": "a", "backend": "docker"}),
            Reason::Create,
            "x"
        )
        .is_err());
    }
}
