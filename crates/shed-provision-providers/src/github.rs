//! `github`: the `gh` sign-in. On a machine it runs `gh auth token` and
//! `gh api user` (for the login); from [`Inputs`] (a token, its login and,
//! when known, when it expires) it delivers `~/.config/gh/hosts.yml`
//! (`0600`), with a git config fragment that makes `gh` git's credential
//! helper for github.com. A token past its expiry is `expired` and nothing
//! is delivered; one with an expiry gives its item that `expires_at`.
//!
//! With `[github] at_gate = true` the machine also binds the token at the
//! shed's gate as the gate credential [`GATE_NAME`], with [`gate_rules`]
//! (plan 045, A3): on a v3 request the server puts a placeholder in
//! `hosts.yml` and the gate swaps it back on requests to those hosts; on a
//! v2 request `hosts.yml` is left out (the builder sees to it). `build`,
//! which an account service shares, binds nothing.

use std::fmt;

use shed_provision::{
    format_time, limits::MAX_FILE_BYTES, Base, Command, Context, Contribution, Draft,
    GateCredential, GateRule, GateScheme, GitSection, Mode, ProblemCode, Protected, Reader,
};

use crate::common::{desktop_provider, file_draft, gathered, one_line, run, Redacted};
use crate::settings::GithubSettings;
use crate::Gathered;

/// The provider's name.
pub const NAME: &str = "github";

/// The host the sign-in is for.
const HOST: &str = "github.com";

/// What the provider delivers from.
#[derive(Clone, PartialEq, Eq)]
pub struct Inputs {
    /// The token.
    pub token: String,
    /// The GitHub login the token is for.
    pub login: String,
    /// When the token expires (Unix seconds), when known.
    pub expires_at: Option<i64>,
}

impl fmt::Debug for Inputs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Inputs")
            .field("token", &Redacted(self.token.len()))
            .field("login", &self.login)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

desktop_provider!(
    /// The `github` provider.
    Github,
    GithubSettings,
    bind = bind,
    protect = protect
);

/// The gate credential the token is bound as.
pub const GATE_NAME: &str = "github";

/// Where the gate may send the token (A3): `github.com` and
/// `gist.github.com` by `basic` (no username: the gate keeps the one git
/// sends), `api.github.com`, `codeload.github.com` and `uploads.github.com`
/// by `bearer`, each in `Authorization`.
pub fn gate_rules() -> Vec<GateRule> {
    [
        ("github.com", GateScheme::Basic),
        ("gist.github.com", GateScheme::Basic),
        ("api.github.com", GateScheme::Bearer),
        ("codeload.github.com", GateScheme::Bearer),
        ("uploads.github.com", GateScheme::Bearer),
    ]
    .into_iter()
    .map(|(host, scheme)| GateRule {
        host: host.to_string(),
        header: "Authorization".to_string(),
        scheme,
        username: None,
    })
    .collect()
}

/// With `at_gate` on, the token `build` delivered (and only then) is bound at
/// the gate. It is protected whether or not (see [`gather`]).
fn bind(settings: &GithubSettings, inputs: &Inputs, c: &mut Contribution) {
    if settings.at_gate {
        c.protected.add(inputs.token.clone());
    }
    if settings.at_gate && !c.items.is_empty() {
        c.gate.push(GateCredential {
            name: GATE_NAME.to_string(),
            value: inputs.token.clone(),
            rules: gate_rules(),
        });
    }
}

/// A token as gh prints one, and as GitHub issues one: letters, digits, `_` and `-`, so it is a plain
/// YAML scalar.
fn valid_token(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 1024
        && t.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

/// A GitHub login: letters, digits, `-` and `_`, starting with a letter or
/// digit.
fn valid_login(l: &str) -> bool {
    let b = l.as_bytes();
    !b.is_empty()
        && b.len() <= 100
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_')
}

/// gh's `hosts.yml` for one signed-in account, its token stored in the
/// file.
fn hosts_yml(login: &str, token: &str) -> String {
    format!(
        "{HOST}:\n    users:\n        {login}:\n            oauth_token: {token}\n    git_protocol: https\n    oauth_token: {token}\n    user: {login}\n"
    )
}

/// Asks `gh` for its token and then for the login, stopping at the first
/// problem: no second command runs after a token that is not one.
///
/// With `at_gate` on, what `gh auth token` printed is protected from the
/// moment it is read (R0), whether or not a login follows or an item is
/// built: no other item may carry it (a word of no white space, at most
/// 1,024 bytes; anything else is no token).
pub fn gather(
    settings: &GithubSettings,
    ctx: &Context<'_>,
    reader: &dyn Reader,
) -> Gathered<Inputs> {
    let mut protected = Protected::default();
    let mut g = gathered(ask_gh(settings, ctx, reader, &mut protected));
    if settings.at_gate {
        protect_hosts(settings, reader, &mut protected);
        g.protected.extend(protected);
    }
    g
}

/// gh's own file of signed-in accounts, which a `files` entry may copy,
/// where gh keeps it by default ([`hosts_yml_path`]).
pub const HOSTS_YML: &str = "~/.config/gh/hosts.yml";

/// Where gh keeps `hosts.yml`, found as gh finds its config directory:
/// `GH_CONFIG_DIR`, else `$XDG_CONFIG_HOME/gh`, else `~/.config/gh`, from
/// the environment the reader's commands (`gh` among them) inherit.
pub fn hosts_yml_path(reader: &dyn Reader) -> std::path::PathBuf {
    if let Some(dir) = reader.var("GH_CONFIG_DIR") {
        return std::path::PathBuf::from(dir).join("hosts.yml");
    }
    if let Some(dir) = reader.var("XDG_CONFIG_HOME") {
        return std::path::PathBuf::from(dir).join("gh").join("hosts.yml");
    }
    reader.expand(HOSTS_YML)
}

/// Protects every token gh's `hosts.yml` holds ([`hosts_yml_path`]), and every
/// token in each file a `files` entry copies under the name `hosts.yml`,
/// for every host and every account in it, not only the one `gh auth token`
/// gives: a copy of the file would carry them all (R0). Each is read past
/// the budget (a bounded local read) through the same reader a copy is, so
/// in one assembly the file inspected is the file delivered. Each
/// `oauth_token:` value is protected as written and trimmed of quotes and
/// of a comment. A file that cannot be read protects nothing: a copy of it
/// gets the same failure.
fn protect_hosts(settings: &GithubSettings, reader: &dyn Reader, protected: &mut Protected) {
    let paths = std::iter::once(hosts_yml_path(reader))
        .chain(settings.hosts_copies.iter().map(|p| reader.expand(p)));
    for path in paths {
        if let Ok(f) = reader.read_file(&path, MAX_FILE_BYTES) {
            protect_tokens_in(&f.bytes, protected);
        }
    }
}

/// Protects each `oauth_token:` value of a `hosts.yml`'s bytes.
fn protect_tokens_in(bytes: &[u8], protected: &mut Protected) {
    for line in bytes.split(|&b| b == b'\n' || b == b'\r') {
        let line = line.trim_ascii();
        let Some(rest) = line.strip_prefix(b"oauth_token:") else {
            continue;
        };
        for chunk in rest.utf8_chunks() {
            let v = chunk.valid().trim();
            protected.add(v);
            let v = v.split(" #").next().unwrap_or(v).trim();
            protected.add(v);
            protected.add(v.trim_matches(|c| c == '"' || c == '\''));
        }
    }
}

/// Protects what `gh auth token` printed, when it could be a token: a word
/// of no white space, at most 1,024 bytes.
fn protect_token(stdout: &[u8], protected: &mut Protected) {
    if let Some(t) = one_line(stdout).map(str::trim) {
        if !t.is_empty() && t.len() <= 1024 && !t.bytes().any(|c| c.is_ascii_whitespace()) {
            protected.add(t);
        }
    }
}

/// With `at_gate` on, the token `gh auth token` prints and every token in
/// gh's `hosts.yml` ([`protect_hosts`]), protected when github is not asked
/// (its `only` leaves the delivery out, or the budget ran out first) or
/// stopped part way: another provider may still copy `hosts.yml`, or have
/// drafted an item holding the token (R0). Only the token is asked for. A
/// run that exits non-zero is gh saying it has no token for github.com
/// (signed out), and what it printed is protected all the same. A run that
/// could not be made at all (no `gh`, a failure to start, a timeout, too
/// much output, or the budget already out: no command is run past it)
/// leaves the token unknown, and `None` has the builder leave every item
/// out (fail closed).
pub fn protect(
    settings: &GithubSettings,
    ctx: &Context<'_>,
    reader: &dyn Reader,
) -> Option<Protected> {
    let mut protected = Protected::default();
    if !settings.at_gate {
        return Some(protected);
    }
    protect_hosts(settings, reader, &mut protected);
    let gh = settings.gh.as_deref().unwrap_or("gh");
    let token_cmd = Command::new(gh, ["auth", "token", "--hostname", HOST]);
    let out = run(ctx, reader, &token_cmd, "gh auth token").ok()?;
    protect_token(&out.stdout, &mut protected);
    Some(protected)
}

fn ask_gh(
    settings: &GithubSettings,
    ctx: &Context<'_>,
    reader: &dyn Reader,
    protected: &mut Protected,
) -> Result<Inputs, Contribution> {
    let gh = settings.gh.as_deref().unwrap_or("gh");
    let token_cmd = Command::new(gh, ["auth", "token", "--hostname", HOST]);
    let out = run(ctx, reader, &token_cmd, "gh auth token").map_err(|mut c| {
        // The token could not be read: with `at_gate`, it is unknown.
        for p in &mut c.problems {
            p.leaves_marks_unread |= settings.at_gate;
        }
        c
    })?;
    protect_token(&out.stdout, protected);
    if !out.success() {
        return Err(Contribution::problem(
            ProblemCode::SignedOut,
            "gh is not signed in to github.com",
        ));
    }
    let token = one_line(&out.stdout)
        .filter(|t| valid_token(t))
        .ok_or_else(|| {
            Contribution::problem(
                ProblemCode::CommandFailed,
                "gh auth token printed something that is not a token",
            )
        })?;
    let user_cmd = Command::new(gh, ["api", "user", "--hostname", HOST, "--jq", ".login"]);
    let out = run(ctx, reader, &user_cmd, "gh api user")?;
    if !out.success() {
        return Err(Contribution::problem(
            ProblemCode::CommandFailed,
            "gh api user failed",
        ));
    }
    let login = one_line(&out.stdout)
        .filter(|l| valid_login(l))
        .ok_or_else(|| {
            Contribution::problem(
                ProblemCode::CommandFailed,
                "gh api user printed something that is not a login",
            )
        })?;
    Ok(Inputs {
        token: token.to_string(),
        login: login.to_string(),
        expires_at: None,
    })
}

/// `hosts.yml` and the credential helper for `inputs`. The token and the
/// login are held to the forms `hosts.yml` can carry, and a token whose
/// expiry is not after `ctx.now` is `expired`, with no item.
pub fn build(inputs: &Inputs, ctx: &Context<'_>) -> Contribution {
    if !valid_token(&inputs.token) {
        return Contribution::problem(
            ProblemCode::Unreadable,
            "the GitHub token is not letters, digits, _ and - of at most 1024 bytes",
        );
    }
    if !valid_login(&inputs.login) {
        return Contribution::problem(
            ProblemCode::MissingInput,
            "the GitHub login is not a GitHub login",
        );
    }
    if inputs.expires_at.is_some_and(|t| t <= ctx.now) {
        return Contribution::problem(ProblemCode::Expired, "the GitHub token has expired");
    }
    let helper = [("helper", ""), ("helper", "!gh auth git-credential")];
    Contribution {
        items: vec![Draft {
            expires_at: inputs.expires_at.map(format_time),
            ..file_draft(
                NAME,
                Base::Home,
                ".config/gh/hosts.yml",
                Mode::M0600,
                hosts_yml(&inputs.login, &inputs.token).as_bytes(),
            )
        }],
        git_config: vec![
            GitSection::sub("credential", "https://github.com", &helper),
            GitSection::sub("credential", "https://gist.github.com", &helper),
        ],
        ..Contribution::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs(expires_at: Option<i64>) -> Inputs {
        Inputs {
            token: "github_pat_SENTINEL".into(),
            login: "ada-example".into(),
            expires_at,
        }
    }

    fn at(now: i64) -> Context<'static> {
        Context::preview(now)
    }

    #[test]
    fn an_expired_token_is_expired_and_delivers_nothing() {
        let c = build(&inputs(Some(1_000)), &at(1_001));
        assert!(c.items.is_empty() && c.git_config.is_empty());
        assert_eq!(c.problems.len(), 1);
        assert_eq!(c.problems[0].code, ProblemCode::Expired);
        // At the instant itself it has expired.
        assert_eq!(
            build(&inputs(Some(1_000)), &at(1_000)).problems[0].code,
            ProblemCode::Expired
        );
    }

    #[test]
    fn a_later_expiry_reaches_the_item() {
        let c = build(&inputs(Some(1_795_431_600)), &at(1_795_428_000));
        assert!(c.problems.is_empty());
        assert_eq!(
            c.items[0].expires_at.as_deref(),
            Some("2026-11-23T11:00:00Z")
        );
        let c = build(&inputs(None), &at(1_795_428_000));
        assert_eq!(c.items[0].expires_at, None);
    }

    #[test]
    fn build_repeats_the_checks_gather_makes() {
        let mut i = inputs(None);
        i.token = "not a token!".into();
        assert_eq!(build(&i, &at(0)).problems[0].code, ProblemCode::Unreadable);
        let mut i = inputs(None);
        i.login = String::new();
        assert_eq!(
            build(&i, &at(0)).problems[0].code,
            ProblemCode::MissingInput
        );
        let shown = format!("{:?}", inputs(None));
        assert!(
            !shown.contains("SENTINEL") && shown.contains("ada-example"),
            "{shown}"
        );
    }
}
