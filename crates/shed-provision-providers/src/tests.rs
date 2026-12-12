//! The providers end to end, through the builder, with a hermetic home: a
//! key pair, a fake `gh`, craze's key file, an env file and an envsecrets
//! config. Every value is a sentinel, so a test can check none reaches a
//! problem message or the preview.

use base64::Engine as _;
use shed_provision::testing::FakeReader;
use shed_provision::{
    parse_request, Built, FingerprintKey, ItemBody, Mode, ProblemCode, ReadError, Request,
    RunError, Stage, GIT_CONFIG_NAME,
};

use crate::ssh_key::put;
use crate::{build_answer, preview, Settings};

const HOME: &str = "/home/ada";
const TOKEN: &str = "gho_SENTINELtoken000";
const API_VALUE: &str = "sk-SENTINEL \"quoted\" $DOLLAR inner";
const PASSPHRASE: &str = "SENTINEL-passphrase";
const GCS: &str = "eyJTRU5USU5FTCI6MX0=";

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// A made-up OpenSSH key pair (not a key): the container a real one has,
/// with `cipher` and a public blob of type ssh-ed25519.
fn key_pair(cipher: &str) -> (String, String) {
    let mut public = Vec::new();
    put(&mut public, b"ssh-ed25519");
    put(&mut public, &[0x5a; 32]);
    let mut blob = b"openssh-key-v1\0".to_vec();
    put(&mut blob, cipher.as_bytes());
    put(
        &mut blob,
        if cipher == "none" { b"none" } else { b"bcrypt" },
    );
    put(&mut blob, b"");
    blob.extend(1u32.to_be_bytes());
    put(&mut blob, &public);
    put(&mut blob, b"SENTINEL-private-part");
    let body = b64(&blob);
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(70)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    (
        format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
            lines.join("\n")
        ),
        format!("ssh-ed25519 {} ada@example.test\n", b64(&public)),
    )
}

fn home() -> FakeReader {
    let (private, public) = key_pair("none");
    FakeReader::new(HOME)
        .file("~/.ssh/id_ed25519", private, 0o600)
        .file("~/.ssh/id_ed25519.pub", public, 0o644)
        .command(&["gh", "auth", "token", "--hostname", "github.com"], 0, &format!("{TOKEN}\n"))
        .command(&["gh", "api", "user", "--hostname", "github.com", "--jq", ".login"], 0, "ada-example\n")
        .file("~/.craze/native/providers.toml", "[openai]\napi_key = \"SENTINEL-craze\"\n", 0o600)
        .file(
            "~/.config/shed/keys.env",
            format!("# a comment\n\nEXAMPLE_API_KEY={API_VALUE}\r\nOTHER_KEY=two\n"),
            0o600,
        )
        .file(
            "~/.envsecrets/config.yaml",
            format!("bucket: example\npassphrase_env: ENVSECRETS_PASSPHRASE  # or use passphrase_command\ngcs_credentials: {GCS}\n"),
            0o600,
        )
        .file("~/.config/envsecrets/passphrase", format!("{PASSPHRASE}\n"), 0o600)
        .file("~/.npmrc", "//registry.example.test/:_authToken=SENTINEL-npm\n", 0o600)
        .file("~/work/widgets.env", "DB=SENTINEL-db\n", 0o600)
}

const SETTINGS: &str = r#"
[ssh-key]
enabled = true
key_file = "~/.ssh/id_ed25519"
sign_commits = true

[github]
enabled = true

[api-keys]
enabled = true
env_files = ["~/.config/shed/keys.env"]

[envsecrets-login]
enabled = true
passphrase_file = "~/.config/envsecrets/passphrase"

[files]
enabled = true
[[files.file]]
from = "~/.npmrc"
to = ".npmrc"
[[files.file]]
from = "~/work/widgets.env"
to = ".env"
base = "project"
only = { repos = ["example/widgets"] }
"#;

fn request(extra: &str) -> Request {
    let body = format!(
        "{{\"version\":2,\"id\":\"0123456789abcdef0123456789abcdef\",\"reason\":\"create\",\"deadline\":\"2026-11-23T10:00:30Z\",\"user\":\"ada\",\"shed\":{{\"name\":\"widgets\",\"id\":\"q6c3\",\"backend\":\"remote\"{extra}}}}}"
    );
    parse_request(body.as_bytes()).unwrap()
}

fn widgets() -> Request {
    request(",\"repo\":{\"url\":\"git@git.example.test:example/widgets.git\",\"name\":\"example/widgets\"},\"project_dir\":\"/home/shed/widgets\"")
}

fn key() -> FingerprintKey {
    FingerprintKey::from_bytes([3; 32])
}

/// The host's clock in these tests: the request's day.
const NOW: i64 = 1_795_428_000;

fn build_with(settings: &str, reader: &FakeReader, req: &Request) -> Built {
    let s = Settings::parse(settings).unwrap_or_else(|e| panic!("{e}"));
    build_answer(&s, req, "work", NOW, None, reader, &key()).unwrap()
}

/// (name, target, stage, mode) of each item.
fn shape(b: &Built) -> Vec<(String, String, u8, Option<Mode>)> {
    b.answer
        .items
        .iter()
        .map(|i| {
            let mode = match &i.body {
                ItemBody::File(f) => Some(f.mode),
                ItemBody::Env(_) => None,
            };
            (
                i.name.clone(),
                i.target().to_string(),
                i.stage().number(),
                mode,
            )
        })
        .collect()
}

fn problems(b: &Built) -> Vec<(String, ProblemCode)> {
    b.answer
        .problems
        .iter()
        .map(|p| (p.provider.clone(), p.code))
        .collect()
}

fn no_sentinel_outside_items(b: &Built) {
    let preview = serde_json::to_string(&b.preview).unwrap();
    let messages: String = b
        .answer
        .problems
        .iter()
        .map(|p| p.message.clone())
        .collect();
    for text in [preview, messages] {
        assert!(!text.contains("SENTINEL"), "a value escaped: {text}");
        assert!(!text.contains(GCS) && !text.contains(TOKEN));
    }
}

#[test]
fn every_provider_answers_a_request() {
    let r = home();
    let b = build_with(SETTINGS, &r, &widgets());
    let s = |n: &str, t: &str, st: u8, m: Option<Mode>| (n.to_string(), t.to_string(), st, m);
    assert_eq!(
        shape(&b),
        vec![
            s("ssh-key", ".ssh/id_ed25519", 1, Some(Mode::M0600)),
            s("ssh-key.pub", ".ssh/id_ed25519.pub", 1, Some(Mode::M0644)),
            s("github", ".config/gh/hosts.yml", 1, Some(Mode::M0600)),
            s(
                "api-keys.craze",
                ".craze/native/providers.toml",
                1,
                Some(Mode::M0600)
            ),
            s("api-keys.example_api_key", "EXAMPLE_API_KEY", 1, None),
            s("api-keys.other_key", "OTHER_KEY", 1, None),
            s(
                "envsecrets-login.config",
                ".envsecrets/config.yaml",
                1,
                Some(Mode::M0600)
            ),
            s(
                "envsecrets-login.passphrase",
                "ENVSECRETS_PASSPHRASE",
                1,
                None
            ),
            s("files..npmrc", ".npmrc", 1, Some(Mode::M0600)),
            s("files..env", ".env", 2, Some(Mode::M0600)),
            s(GIT_CONFIG_NAME, ".config/git/config", 1, Some(Mode::M0600)),
        ]
    );
    assert!(b.answer.problems.is_empty(), "{:?}", b.answer.problems);
    let item = |name: &str| b.answer.items.iter().find(|i| i.name == name).unwrap();
    // A value with quotes, a dollar sign and inner spaces is kept byte for
    // byte (the env file's CRLF is a line end, not part of it).
    let ItemBody::Env(e) = &item("api-keys.example_api_key").body else {
        panic!()
    };
    assert_eq!(e.value, API_VALUE);
    let ItemBody::Env(e) = &item("envsecrets-login.passphrase").body else {
        panic!()
    };
    assert_eq!(e.value, PASSPHRASE);
    let ItemBody::File(f) = &item("envsecrets-login.config").body else {
        panic!()
    };
    assert!(String::from_utf8_lossy(&f.content).starts_with("bucket: example\npassphrase_env:"));
    let ItemBody::File(f) = &item("github").body else {
        panic!()
    };
    let hosts = String::from_utf8(f.content.clone()).unwrap();
    assert!(
        hosts.contains("user: ada-example") && hosts.contains(&format!("oauth_token: {TOKEN}")),
        "{hosts}"
    );
    let ItemBody::File(f) = &item(GIT_CONFIG_NAME).body else {
        panic!()
    };
    let git = String::from_utf8(f.content.clone()).unwrap();
    for want in [
        "[gpg]\n\tformat = ssh\n",
        "[user]\n\tsigningkey = /home/shed/.ssh/id_ed25519\n",
        "[commit]\n\tgpgsign = true\n",
        "[credential \"https://github.com\"]\n\thelper =\n\thelper = !gh auth git-credential\n",
    ] {
        assert!(git.contains(want), "{git}");
    }
    assert_eq!(item("files..env").stage(), Stage::Two);
    // The public half is the one line, re-written.
    let ItemBody::File(f) = &item("ssh-key.pub").body else {
        panic!()
    };
    assert_eq!(f.content, key_pair("none").1.as_bytes());
    no_sentinel_outside_items(&b);
    // Commands run by argv, under a bound.
    for c in r.ran() {
        assert_eq!(c.program, "gh");
        assert!(c.max_output > 0 && !c.timeout.is_zero());
    }
}

#[test]
fn only_rules_per_provider_and_per_entry() {
    let r = home();
    // A repo the entry's only rule does not name: the entry stays home.
    let other = request(",\"repo\":{\"url\":\"git@git.example.test:example/gadgets.git\",\"name\":\"example/gadgets\"},\"project_dir\":\"/home/shed/gadgets\"");
    let b = build_with(SETTINGS, &r, &other);
    assert!(b.answer.items.iter().all(|i| i.name != "files..env"));
    // A provider limited to another server does not run.
    let limited = format!("{SETTINGS}\n[github.only]\nservers = [\"home\"]\n");
    let b = build_with(&limited, &r, &widgets());
    assert!(b.answer.items.iter().all(|i| i.name != "github"));
    let gh = b
        .preview
        .providers
        .iter()
        .find(|p| p.provider == "github")
        .unwrap();
    assert!(!gh.ran && gh.restricted);
    // By backend.
    let limited = format!("{SETTINGS}\n[ssh-key.only]\nbackends = [\"vz\"]\n");
    let b = build_with(&limited, &r, &widgets());
    assert!(b
        .answer
        .items
        .iter()
        .all(|i| !i.name.starts_with("ssh-key")));
    let git = b
        .answer
        .items
        .iter()
        .find(|i| i.name == GIT_CONFIG_NAME)
        .unwrap();
    let ItemBody::File(f) = &git.body else {
        panic!()
    };
    assert!(!String::from_utf8_lossy(&f.content).contains("gpgsign"));
}

#[test]
fn ssh_key_problems() {
    let one = "[ssh-key]\nenabled = true\nkey_file = \"~/.ssh/id_ed25519\"\n";
    let (locked, locked_pub) = key_pair("aes256-ctr");
    let r = FakeReader::new(HOME)
        .file("~/.ssh/id_ed25519", locked, 0o600)
        .file("~/.ssh/id_ed25519.pub", locked_pub, 0o644);
    let b = build_with(one, &r, &widgets());
    assert_eq!(
        problems(&b),
        vec![("ssh-key".into(), ProblemCode::PassphraseProtected)]
    );
    assert!(b.answer.items.is_empty());
    let (private, _) = key_pair("none");
    let r = FakeReader::new(HOME).file("~/.ssh/id_ed25519", private.clone(), 0o600);
    assert_eq!(
        problems(&build_with(one, &r, &widgets())),
        vec![("ssh-key".into(), ProblemCode::MissingInput)]
    );
    let r = FakeReader::new(HOME)
        .file("~/.ssh/id_ed25519", private, 0o600)
        .file(
            "~/.ssh/id_ed25519.pub",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOther other\n",
            0o644,
        );
    assert_eq!(
        problems(&build_with(one, &r, &widgets())),
        vec![("ssh-key".into(), ProblemCode::Unreadable)]
    );
    let r = FakeReader::new(HOME);
    assert_eq!(
        problems(&build_with(one, &r, &widgets())),
        vec![("ssh-key".into(), ProblemCode::MissingInput)]
    );
    let unset = "[ssh-key]\nenabled = true\n";
    assert_eq!(
        problems(&build_with(unset, &r, &widgets())),
        vec![("ssh-key".into(), ProblemCode::MissingInput)]
    );
    let r = FakeReader::new(HOME).file_error("~/.ssh/id_ed25519", ReadError::Denied);
    assert_eq!(
        problems(&build_with(one, &r, &widgets())),
        vec![("ssh-key".into(), ProblemCode::Unreadable)]
    );
}

/// A public half with anything beside its one line is not delivered: the
/// world-readable item can carry nothing else.
#[test]
fn ssh_key_public_half_carries_nothing_else() {
    let one = "[ssh-key]\nenabled = true\nkey_file = \"~/.ssh/id_ed25519\"\n";
    let (private, public) = key_pair("none");
    let r = FakeReader::new(HOME)
        .file("~/.ssh/id_ed25519", private.clone(), 0o600)
        .file("~/.ssh/id_ed25519.pub", format!("{public}{private}"), 0o644);
    let b = build_with(one, &r, &widgets());
    assert!(b.answer.items.is_empty());
    assert_eq!(
        problems(&b),
        vec![("ssh-key".into(), ProblemCode::Unreadable)]
    );
    // Through a link, as a dotfile manager makes one, the key is delivered.
    let r = FakeReader::new(HOME)
        .file("~/dotfiles/ssh/id_ed25519", private, 0o600)
        .file("~/dotfiles/ssh/id_ed25519.pub", public, 0o644)
        .link("~/.ssh/id_ed25519", "~/dotfiles/ssh/id_ed25519")
        .link("~/.ssh/id_ed25519.pub", "~/dotfiles/ssh/id_ed25519.pub");
    assert_eq!(build_with(one, &r, &widgets()).answer.items.len(), 2);
    // A FIFO where the key should be is not a file.
    let r = FakeReader::new(HOME).special("~/.ssh/id_ed25519");
    assert_eq!(
        problems(&build_with(one, &r, &widgets())),
        vec![("ssh-key".into(), ProblemCode::Unreadable)]
    );
}

/// A 256 KiB env file of `A=1` lines: 65,536 drafts of one variable. They
/// all conflict, none is delivered, and it returns at once.
#[test]
fn a_large_env_file_of_one_variable() {
    let s = "[api-keys]\nenabled = true\ncraze_providers = false\nenv_files = [\"~/a.env\"]\n";
    let text = "A=1\n".repeat(65_536);
    assert_eq!(text.len(), 256 << 10);
    let r = FakeReader::new(HOME).file("~/a.env", text, 0o600);
    let start = std::time::Instant::now();
    let b = build_with(s, &r, &widgets());
    assert!(b.answer.items.is_empty());
    assert_eq!(
        problems(&b),
        vec![("api-keys".into(), ProblemCode::Conflict)]
    );
    assert!(
        start.elapsed() < std::time::Duration::from_secs(10),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn github_problems_carry_no_output() {
    let gh = "[github]\nenabled = true\ngh = \"/opt/example/gh\"\n";
    let token = [
        "/opt/example/gh",
        "auth",
        "token",
        "--hostname",
        "github.com",
    ];
    let cases: Vec<(FakeReader, ProblemCode)> = vec![
        (FakeReader::new(HOME), ProblemCode::MissingInput),
        (
            FakeReader::new(HOME).command(&token, 1, "SENTINEL no oauth token"),
            ProblemCode::SignedOut,
        ),
        (
            FakeReader::new(HOME).command_error(&token, RunError::TimedOut),
            ProblemCode::CommandFailed,
        ),
        (
            FakeReader::new(HOME).command(&token, 0, "SENTINEL not a token!\n"),
            ProblemCode::CommandFailed,
        ),
        (
            FakeReader::new(HOME)
                .command(&token, 0, "gho_SENTINEL\n")
                .command(
                    &[
                        "/opt/example/gh",
                        "api",
                        "user",
                        "--hostname",
                        "github.com",
                        "--jq",
                        ".login",
                    ],
                    1,
                    "SENTINEL",
                ),
            ProblemCode::CommandFailed,
        ),
    ];
    for (r, code) in cases {
        let b = build_with(gh, &r, &widgets());
        assert_eq!(problems(&b), vec![("github".into(), code)]);
        assert!(b.answer.items.is_empty());
        no_sentinel_outside_items(&b);
    }
}

#[test]
fn api_keys_env_files() {
    let s = "[api-keys]\nenabled = true\ncraze_providers = false\nenv_files = [\"~/a.env\", \"~/b.env\", \"/etc/c.env\"]\n";
    let r = FakeReader::new(HOME)
        .file(
            "~/a.env",
            "GOOD=1\nPATH=/SENTINEL\nlower=SENTINEL\nSPACE=SENTINEL \nnoequals\nDUP=SENTINEL-a\nTAB=SENTINEL\tx\n",
            0o600,
        )
        .file("~/b.env", "DUP=SENTINEL-b\n", 0o400)
        .file("/etc/c.env", "SHARED=SENTINEL\n", 0o644);
    let b = build_with(s, &r, &widgets());
    let names: Vec<&str> = b.answer.items.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, vec!["api-keys.good"]);
    let messages: Vec<&str> = b
        .answer
        .problems
        .iter()
        .map(|p| p.message.as_str())
        .collect();
    assert_eq!(
        messages,
        vec![
            "api-keys.env_files[0] line 2: the variable is one a shed may not have set; it was not delivered",
            "api-keys.env_files[0] line 3: the name is not upper-case letters, digits and underscores; it was not delivered",
            "api-keys.env_files[0] line 4: the value starts or ends with a space; it was not delivered",
            "api-keys.env_files[0]: 2 more lines break the env rules and were not delivered",
            "api-keys.env_files[2] can be read by others; set its mode to 0600",
            "two items write the same target, or one inside the other; neither was delivered",
        ]
    );
    no_sentinel_outside_items(&b);
    // craze's file is never read when it is off, and only it is read when on.
    let s = "[api-keys]\nenabled = true\n";
    let b = build_with(s, &FakeReader::new(HOME), &widgets());
    assert_eq!(
        problems(&b),
        vec![("api-keys".into(), ProblemCode::MissingInput)]
    );
}

#[test]
fn envsecrets_login() {
    let by_command = "[envsecrets-login]\nenabled = true\npassphrase_command = [\"example-pass\", \"show\", \"envsecrets\"]\n";
    let config = format!("passphrase_env: ENVSECRETS_PASSPHRASE\ngcs_credentials: {GCS}\n");
    let r = FakeReader::new(HOME)
        .file("~/.envsecrets/config.yaml", config.clone(), 0o600)
        .command(
            &["example-pass", "show", "envsecrets"],
            0,
            "SENTINEL-from-command\n",
        );
    let b = build_with(by_command, &r, &widgets());
    assert_eq!(b.answer.items.len(), 2);
    let ItemBody::Env(e) = &b.answer.items[1].body else {
        panic!()
    };
    assert_eq!(
        (e.variable.as_str(), e.value.as_str()),
        ("ENVSECRETS_PASSPHRASE", "SENTINEL-from-command")
    );
    let ItemBody::File(f) = &b.answer.items[0].body else {
        panic!()
    };
    assert_eq!(f.content, config.as_bytes());

    let failing = FakeReader::new(HOME)
        .file("~/.envsecrets/config.yaml", config.clone(), 0o600)
        .command(
            &["example-pass", "show", "envsecrets"],
            2,
            "SENTINEL-partial\n",
        );
    let b = build_with(by_command, &failing, &widgets());
    assert_eq!(
        problems(&b),
        vec![("envsecrets-login".into(), ProblemCode::CommandFailed)]
    );
    no_sentinel_outside_items(&b);

    for (cfg, code) in [
        (
            format!("gcs_credentials: {GCS}\n"),
            ProblemCode::MissingInput,
        ),
        (
            "passphrase_env: ENVSECRETS_PASSPHRASE\n".to_string(),
            ProblemCode::MissingInput,
        ),
        (
            format!("passphrase_env: PATH\ngcs_credentials: {GCS}\n"),
            ProblemCode::Unreadable,
        ),
        (
            format!("passphrase_env: |\n  X\ngcs_credentials: {GCS}\n"),
            ProblemCode::Unreadable,
        ),
        (
            "passphrase_env: X\ngcs_credentials:\n  type: service_account\n".to_string(),
            ProblemCode::Unreadable,
        ),
    ] {
        let r = FakeReader::new(HOME)
            .file("~/.envsecrets/config.yaml", cfg.clone(), 0o600)
            .command(&["example-pass", "show", "envsecrets"], 0, "p\n");
        let b = build_with(by_command, &r, &widgets());
        assert_eq!(
            problems(&b),
            vec![("envsecrets-login".into(), code)],
            "{cfg:?}"
        );
        assert!(b.answer.items.is_empty());
    }
    let neither = "[envsecrets-login]\nenabled = true\n";
    let r = FakeReader::new(HOME).file("~/.envsecrets/config.yaml", config, 0o600);
    assert_eq!(
        problems(&build_with(neither, &r, &widgets())),
        vec![("envsecrets-login".into(), ProblemCode::MissingInput)]
    );
}

#[test]
fn files_conflicts_and_stage_2() {
    let s = "[ssh-key]\nenabled = true\nkey_file = \"~/.ssh/id_ed25519\"\nsign_commits = true\n\
             [github]\nenabled = true\n\
             [files]\nenabled = true\n\
             [[files.file]]\nfrom = \"~/.npmrc\"\nto = \".config/git/config\"\n\
             [[files.file]]\nfrom = \"~/.npmrc\"\nto = \".config/gh\"\n\
             [[files.file]]\nfrom = \"~/work/widgets.env\"\nto = \".env\"\nbase = \"project\"\nmode = \"0400\"\n";
    let b = build_with(s, &home(), &widgets());
    let names: Vec<&str> = b.answer.items.iter().map(|i| i.name.as_str()).collect();
    // The git config and the file on it are both left out, and so are
    // github's hosts.yml and the file that would be its directory.
    assert_eq!(names, vec!["ssh-key", "ssh-key.pub", "files..env"]);
    let mut who: Vec<(String, ProblemCode)> = problems(&b);
    who.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        who,
        vec![
            ("files".into(), ProblemCode::Conflict),
            ("github".into(), ProblemCode::Conflict),
            ("ssh-key".into(), ProblemCode::Conflict),
        ]
    );
    let ItemBody::File(f) = &b.answer.items[2].body else {
        panic!()
    };
    assert_eq!((f.stage, f.mode), (Stage::Two, Mode::M0400));
    // With a mounted host directory there is no stage 2, so no project item.
    let local = request(",\"local_dir\":\"widgets\",\"project_dir\":\"/home/shed/widgets\"");
    let b = build_with(s, &home(), &local);
    assert!(b.answer.items.iter().all(|i| i.name != "files..env"));
    // A missing source file is a problem, not a silent skip.
    let r = FakeReader::new(HOME);
    let one = "[files]\nenabled = true\n[[files.file]]\nfrom = \"~/nope\"\nto = \"x\"\n";
    assert_eq!(
        problems(&build_with(one, &r, &widgets())),
        vec![("files".into(), ProblemCode::MissingInput)]
    );
}

#[test]
fn preview_has_no_values_and_disabled_providers_do_not_run() {
    let r = home();
    let s = Settings::parse(SETTINGS).unwrap();
    let pv = preview(&s, NOW, &r, &key());
    let json = serde_json::to_string(&pv).unwrap();
    assert!(
        !json.contains("SENTINEL") && !json.contains(TOKEN) && !json.contains(PASSPHRASE),
        "{json}"
    );
    assert!(json.contains("\"target\":\"EXAMPLE_API_KEY\""));
    assert_eq!(pv.items.len(), 11);
    let off = SETTINGS.replace("[github]\nenabled = true", "[github]\nenabled = false");
    let r = home();
    let s = Settings::parse(&off).unwrap();
    let pv = preview(&s, NOW, &r, &key());
    assert!(pv.providers.iter().all(|p| p.provider != "github"));
    assert!(r.ran().is_empty(), "a disabled provider ran a command");
    // The same content gives the same fingerprint on one machine.
    let a = preview(&s, NOW, &home(), &key());
    let b = preview(&s, NOW, &home(), &key());
    assert_eq!(a, b);
}

mod gate_fns;
mod golden;
mod golden_gate;

/// A host that holds the inputs itself (an account service) builds each
/// provider's contribution with `build` and hands it over as a `Prepared`,
/// reading nothing: the answer is the desktop's, byte for byte.
#[test]
fn a_host_with_inputs_answers_as_the_desktop_does() {
    use shed_provision::{Context, NoReader, Prepared, Provider};
    let s = Settings::parse(SETTINGS).unwrap();
    let req = widgets();
    let r = home();
    let ctx = Context::answer("work", &req, NOW, None);
    let ssh = crate::ssh_key::gather(s.ssh_key.as_ref().unwrap(), &ctx, &r);
    let gh = crate::github::gather(s.github.as_ref().unwrap(), &ctx, &r);
    let api = crate::api_keys::gather(s.api_keys.as_ref().unwrap(), &ctx, &r);
    let env = crate::envsecrets::gather(s.envsecrets_login.as_ref().unwrap(), &ctx, &r);
    let files = crate::files::gather(s.files.as_ref().unwrap(), &ctx, &r);
    for problems in [
        &ssh.problems,
        &gh.problems,
        &api.problems,
        &env.problems,
        &files.problems,
    ] {
        assert!(problems.is_empty(), "{problems:?}");
    }
    // What the host holds: inputs only. Its Debug shows no value.
    let shown = format!(
        "{:?} {:?} {:?} {:?} {:?}",
        ssh.inputs, gh.inputs, api.inputs, env.inputs, files.inputs
    );
    assert!(
        !shown.contains("SENTINEL") && !shown.contains(TOKEN),
        "{shown}"
    );
    let prepared = |name: &str, c| Prepared {
        name: name.into(),
        only: None,
        contribution: c,
    };
    let list = [
        prepared(
            "ssh-key",
            crate::ssh_key::build(ssh.inputs.as_ref().unwrap(), &ctx),
        ),
        prepared(
            "github",
            crate::github::build(gh.inputs.as_ref().unwrap(), &ctx),
        ),
        prepared(
            "api-keys",
            crate::api_keys::build(api.inputs.as_ref().unwrap(), &ctx),
        ),
        prepared(
            "envsecrets-login",
            crate::envsecrets::build(env.inputs.as_ref().unwrap(), &ctx),
        ),
        prepared(
            "files",
            crate::files::build(files.inputs.as_ref().unwrap(), &ctx),
        ),
    ];
    let dyns: Vec<&dyn Provider> = list.iter().map(|p| p as &dyn Provider).collect();
    let hosted =
        shed_provision::build_answer(&req, "work", NOW, None, &dyns, &NoReader, &key()).unwrap();
    let desktop = build_with(SETTINGS, &home(), &req);
    assert_eq!(hosted.answer.to_json(), desktop.answer.to_json());
}

/// The budget is checked before each read and each command, and a command
/// runs for no longer than what is left.
#[test]
fn gather_keeps_to_the_budget() {
    use shed_provision::Context;
    use std::time::{Duration, Instant};
    let s = Settings::parse(SETTINGS).unwrap();
    let req = widgets();
    // Already past: nothing is read and nothing is run.
    let r = home();
    let late = Context::answer("work", &req, NOW, Some(Instant::now()));
    let g = crate::github::gather(s.github.as_ref().unwrap(), &late, &r);
    assert!(g.inputs.is_none());
    assert_eq!(g.problems[0].code, ProblemCode::TimedOut);
    assert!(r.ran().is_empty());
    let g = crate::files::gather(s.files.as_ref().unwrap(), &late, &r);
    assert_eq!(g.inputs.unwrap().files.len(), 0);
    assert_eq!(
        g.problems.iter().map(|p| p.code).collect::<Vec<_>>(),
        vec![ProblemCode::TimedOut, ProblemCode::TimedOut]
    );
    // Five seconds left: each command is capped at it.
    let soon = Context::answer(
        "work",
        &req,
        NOW,
        Some(Instant::now() + Duration::from_secs(5)),
    );
    let g = crate::github::gather(s.github.as_ref().unwrap(), &soon, &r);
    assert!(g.inputs.is_some());
    assert_eq!(r.ran().len(), 2);
    assert!(r.ran().iter().all(|c| c.timeout <= Duration::from_secs(5)));
    // A command stopped by that cap is timed out, not failed.
    let gh = ["gh", "auth", "token", "--hostname", "github.com"];
    let r = FakeReader::new(HOME).command_error(&gh, RunError::TimedOut);
    let g = crate::github::gather(s.github.as_ref().unwrap(), &soon, &r);
    assert_eq!(g.problems[0].code, ProblemCode::TimedOut);
    // With no budget, the command's own timeout stands and its end is a failure.
    let open = Context::answer("work", &req, NOW, None);
    let g = crate::github::gather(s.github.as_ref().unwrap(), &open, &r);
    assert_eq!(g.problems[0].code, ProblemCode::CommandFailed);
    assert_eq!(r.ran()[1].timeout, shed_provision::Command::DEFAULT_TIMEOUT);
}

// ---- gate credentials (plan 045) ----

const ANTHROPIC: &str = "sk-ant-SENTINELanthropic0001";
const OPENAI: &str = "sk-SENTINELopenai-0002";

fn gate_home() -> FakeReader {
    FakeReader::new(HOME)
        .command(
            &["gh", "auth", "token", "--hostname", "github.com"],
            0,
            &format!("{TOKEN}\n"),
        )
        .command(
            &[
                "gh",
                "api",
                "user",
                "--hostname",
                "github.com",
                "--jq",
                ".login",
            ],
            0,
            "ada-example\n",
        )
        .file(
            "~/.craze/native/providers.toml",
            format!("[anthropic]\napi_key = \"{ANTHROPIC}\"\n"),
            0o600,
        )
        .file(
            "~/.config/shed/keys.env",
            format!(
                "ANTHROPIC_API_KEY={ANTHROPIC}\nOPENAI_API_KEY={OPENAI}\nPLAIN=nothing-secret\n"
            ),
            0o600,
        )
}

const GATE_SETTINGS: &str = r#"
[github]
enabled = true
at_gate = true

[api-keys]
enabled = true
env_files = ["~/.config/shed/keys.env"]
[[api-keys.gate]]
variable = "ANTHROPIC_API_KEY"
[[api-keys.gate]]
variable = "OPENAI_API_KEY"
host = "api.example.test"
header = "x-key"
scheme = "raw"
"#;

/// A gate entry whose variable no env file sets.
const MISSING_ENTRY: &str = r#"
[[api-keys.gate]]
variable = "MISSING_KEY"
host = "api.example.test"
header = "Authorization"
scheme = "bearer"
"#;

fn v3(mut r: Request) -> Request {
    r.version = 3;
    r
}

fn holds_any_value(bytes: &[u8]) -> bool {
    [TOKEN, ANTHROPIC, OPENAI]
        .iter()
        .any(|v| shed_provision::gate::holds_value(bytes, v.as_bytes()))
}

/// P1(b) through the providers: the same settings answered as v3 (the
/// credentials in `gate`, the items kept for the server to put placeholders
/// in) and as v2, as an older server or a stripped header asks (every item
/// holding a gate value left out, each with a `missing_input` problem, and
/// the answer's bytes holding no value in any form).
#[test]
fn gate_settings_bind_on_v3_and_leave_items_out_on_v2() {
    let r = gate_home();
    let b3 = build_with(GATE_SETTINGS, &r, &v3(widgets()));
    let gate: Vec<(&str, &str, Vec<&str>)> = b3
        .answer
        .gate
        .iter()
        .map(|c| {
            (
                c.name.as_str(),
                c.value.as_str(),
                c.rules.iter().map(|r| r.host.as_str()).collect(),
            )
        })
        .collect();
    assert_eq!(
        gate,
        vec![
            (
                "github",
                TOKEN,
                vec![
                    "github.com",
                    "gist.github.com",
                    "api.github.com",
                    "codeload.github.com",
                    "uploads.github.com"
                ]
            ),
            ("anthropic-api-key", ANTHROPIC, vec!["api.anthropic.com"]),
            ("openai-api-key", OPENAI, vec!["api.example.test"]),
        ]
    );
    let names: Vec<&str> = b3.answer.items.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "github",
            "api-keys.anthropic_api_key",
            "api-keys.openai_api_key",
            "api-keys.plain",
            GIT_CONFIG_NAME
        ]
    );
    // craze's file is held back while any gate entry is set (C4 r6 item 2).
    assert_eq!(
        problems(&b3),
        vec![("api-keys".to_string(), ProblemCode::MissingInput)]
    );
    assert_eq!(
        b3.answer.problems[0].message,
        crate::api_keys::CRAZE_HELD_BACK
    );
    no_sentinel_outside_items(&b3);
    let text = String::from_utf8(b3.answer.to_json()).unwrap();
    assert!(text.starts_with("{\"version\":3,") && text.contains("\"gate\":["));

    // The same settings, a v2 request: nothing that holds a value goes.
    let b2 = build_with(GATE_SETTINGS, &r, &widgets());
    assert_eq!(b2.answer.version, 2);
    assert!(b2.answer.gate.is_empty());
    assert!(
        !holds_any_value(&b2.answer.to_json()),
        "a gate value in a v2 answer"
    );
    let names: Vec<&str> = b2.answer.items.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, vec!["api-keys.plain", GIT_CONFIG_NAME]);
    assert_eq!(
        problems(&b2),
        vec![
            ("github".to_string(), ProblemCode::MissingInput),
            ("api-keys".to_string(), ProblemCode::MissingInput),
            ("api-keys".to_string(), ProblemCode::MissingInput),
            ("api-keys".to_string(), ProblemCode::MissingInput),
        ]
    );
    let words: Vec<&str> = b2
        .answer
        .problems
        .iter()
        .map(|p| p.message.as_str())
        .collect();
    assert!(words[0].starts_with("github was left out"), "{words:?}");
    assert_eq!(words[3], crate::api_keys::CRAZE_HELD_BACK, "{words:?}");
    no_sentinel_outside_items(&b2);
    assert!(!holds_any_value(
        serde_json::to_string(&b2.preview).unwrap().as_bytes()
    ));

    // Off, the token is delivered as before, on either version.
    let off = GATE_SETTINGS.replace("at_gate = true", "at_gate = false");
    for req in [widgets(), v3(widgets())] {
        let b = build_with(&off, &r, &req);
        assert!(b.answer.items.iter().any(|i| i.name == "github"));
        assert!(b.answer.gate.iter().all(|c| c.name != "github"));
    }
}

/// F10: the preview (what a Check shows) lists what is held at the gate, by
/// name and where each may go, beside the delivered items; on v2 (no gate) it
/// lists none; and no value is in it.
#[test]
fn the_preview_names_what_is_held_at_the_gate() {
    let r = gate_home();
    let b3 = build_with(GATE_SETTINGS, &r, &v3(widgets()));
    let shown: Vec<_> = b3
        .preview
        .gate
        .iter()
        .map(|g| {
            (
                g.name.as_str(),
                g.rules
                    .iter()
                    .map(|r| (r.host.as_str(), r.header.as_str(), r.scheme.as_str()))
                    .collect::<Vec<_>>(),
            )
        })
        .collect();
    assert_eq!(
        shown.iter().map(|g| g.0).collect::<Vec<_>>(),
        vec!["github", "anthropic-api-key", "openai-api-key"]
    );
    assert_eq!(
        shown[2].1,
        vec![("api.example.test", "x-key", "raw")],
        "{shown:?}"
    );
    assert!(!holds_any_value(
        serde_json::to_string(&b3.preview).unwrap().as_bytes()
    ));
    // v2 has no gate: none is listed (the items are left out instead).
    let b2 = build_with(GATE_SETTINGS, &r, &widgets());
    assert!(b2.preview.gate.is_empty());
    assert!(!serde_json::to_string(&b2.preview)
        .unwrap()
        .contains("\"gate\""));
    // The preview with no request lists them too, and holds no value.
    let s = Settings::parse(GATE_SETTINGS).unwrap();
    let p = crate::preview(&s, NOW, &r, &key());
    assert_eq!(p.gate.len(), 3, "{:?}", p.gate);
    assert!(!holds_any_value(
        serde_json::to_string(&p).unwrap().as_bytes()
    ));
    // Two keys with one value are refused by a delivery, so neither is listed
    // as held; the distinct github token still is (preview and build agree).
    let same = FakeReader::new(HOME)
        .command(
            &["gh", "auth", "token", "--hostname", "github.com"],
            0,
            &format!("{TOKEN}\n"),
        )
        .command(
            &[
                "gh",
                "api",
                "user",
                "--hostname",
                "github.com",
                "--jq",
                ".login",
            ],
            0,
            "ada-example\n",
        )
        .file(
            "~/.config/shed/keys.env",
            format!("ANTHROPIC_API_KEY={ANTHROPIC}\nOPENAI_API_KEY={ANTHROPIC}\n"),
            0o600,
        );
    let p = crate::preview(&s, NOW, &same, &key());
    let names: Vec<&str> = p.gate.iter().map(|g| g.name.as_str()).collect();
    assert_eq!(names, vec!["github"], "{names:?}");
    let b = build_with(GATE_SETTINGS, &same, &v3(widgets()));
    let built: Vec<&str> = b.preview.gate.iter().map(|g| g.name.as_str()).collect();
    assert_eq!(built, names);
}

/// Whether `bytes` hold `value` in any form the source searches for.
fn source_holds(bytes: &[u8], value: &str) -> bool {
    shed_provision::gate::source_holds(bytes, value.as_bytes())
}

/// R0: a gate variable bound from no line holds craze's file back (it
/// could hold the value), with a fixed problem, on v3 and v2; the entries
/// that are bound still are.
#[test]
fn an_unbound_gate_variable_holds_crazes_file_back() {
    let settings = format!("{GATE_SETTINGS}{MISSING_ENTRY}");
    let r = gate_home();
    let b3 = build_with(&settings, &r, &v3(widgets()));
    let names: Vec<&str> = b3.answer.items.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "github",
            "api-keys.anthropic_api_key",
            "api-keys.openai_api_key",
            "api-keys.plain",
            GIT_CONFIG_NAME
        ]
    );
    assert_eq!(b3.answer.gate.len(), 3);
    let words: Vec<&str> = b3
        .answer
        .problems
        .iter()
        .map(|p| p.message.as_str())
        .collect();
    assert!(words[0].contains("MISSING_KEY"), "{words:?}");
    assert_eq!(words[1], crate::api_keys::CRAZE_HELD_BACK);
    let b2 = build_with(&settings, &r, &widgets());
    let names: Vec<&str> = b2.answer.items.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, vec!["api-keys.plain", GIT_CONFIG_NAME]);
    assert!(!holds_any_value(&b2.answer.to_json()));
    assert!(!source_holds(&b2.answer.to_json(), ANTHROPIC));
}

/// R0, review item 1 (probe t3): a key written `export VAR=...` (a line the
/// env rules refuse) is bound from no line, but it was read: it is
/// protected, craze's file (which holds it) is held back, and an item from
/// another provider holding it is left out. On v3 and v2 the answer's
/// bytes hold the key in no form the source searches for.
#[test]
fn a_marked_key_on_a_refused_line_is_never_sent() {
    let key = "sk-ant-SENTINELexported0003";
    let r = FakeReader::new(HOME)
        .file(
            "~/.craze/native/providers.toml",
            format!("[anthropic]\napi_key = \"{key}\"\n"),
            0o600,
        )
        .file(
            "~/.config/shed/keys.env",
            format!("export ANTHROPIC_API_KEY={key}\nPLAIN=nothing-secret\n"),
            0o600,
        )
        .file("~/.config/app/conf", format!("token: \"{key}\"\n"), 0o600)
        .file("~/.config/app/other", "nothing to hide\n", 0o600);
    let settings = r#"
[api-keys]
enabled = true
env_files = ["~/.config/shed/keys.env"]
[[api-keys.gate]]
variable = "ANTHROPIC_API_KEY"

[files]
enabled = true
[[files.file]]
from = "~/.config/app/conf"
to = ".config/app/conf"
[[files.file]]
from = "~/.config/app/other"
to = ".config/app/other"
"#;
    for req in [v3(widgets()), widgets()] {
        let b = build_with(settings, &r, &req);
        let names: Vec<&str> = b.answer.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["api-keys.plain", "files..config-app-other"],
            "v{}",
            req.version
        );
        assert!(b.answer.gate.is_empty());
        let json = b.answer.to_json();
        assert!(!source_holds(&json, key), "v{}", req.version);
        assert!(!String::from_utf8(json).unwrap().contains("SENTINEL"));
        let words: Vec<&str> = b
            .answer
            .problems
            .iter()
            .map(|p| p.message.as_str())
            .collect();
        assert!(
            words.contains(&crate::api_keys::CRAZE_HELD_BACK),
            "{words:?}"
        );
    }
}

/// R0, C4 r6 item 1: an env file that api-keys refuses for binding (one
/// others can read, one with a byte that is not UTF-8, one too large to
/// bind from but small enough for `files` to copy) still protects its
/// marked values: a `files` entry copying it, and one copying another file
/// holding the key, are left out, on v3 and v2, and neither answer holds
/// the key in any form the source searches for.
#[test]
fn a_rejected_env_file_still_protects_its_marked_values() {
    let key = "sk-ant-SENTINELrejected0004";
    let body = format!("ANTHROPIC_API_KEY={key}\nPLAIN=nothing-secret\n");
    let mut latin1 = b"# caf\xe9 notes\n".to_vec();
    latin1.extend_from_slice(body.as_bytes());
    let mut large = body.clone().into_bytes();
    for _ in 0..(300 << 10) / 64 {
        large.extend_from_slice(format!("# {}\n", "x".repeat(61)).as_bytes());
    }
    assert!(large.len() > shed_provision::limits::MAX_ENV_FILE_BYTES);
    assert!(large.len() < shed_provision::limits::MAX_FILE_BYTES);
    let cases: [(&str, Vec<u8>, u32, &str); 3] = [
        (
            "0644",
            body.clone().into_bytes(),
            0o644,
            "can be read by others",
        ),
        ("0xff", latin1, 0o600, "is not UTF-8 text"),
        ("300k", large, 0o600, "is too large to deliver"),
    ];
    let settings = r#"
[api-keys]
enabled = true
craze_providers = false
env_files = ["~/.config/shed/keys.env"]
[[api-keys.gate]]
variable = "ANTHROPIC_API_KEY"

[files]
enabled = true
[[files.file]]
from = "~/.config/shed/keys.env"
to = ".config/keys-copy"
[[files.file]]
from = "~/.config/app/conf"
to = ".config/app/conf"
[[files.file]]
from = "~/.config/app/other"
to = ".config/app/other"
"#;
    for (what, bytes, mode, problem) in cases {
        let r = FakeReader::new(HOME)
            .file("~/.config/shed/keys.env", bytes, mode)
            .file("~/.config/app/conf", format!("token: \"{key}\"\n"), 0o600)
            .file("~/.config/app/other", "nothing to hide\n", 0o600);
        for req in [v3(widgets()), widgets()] {
            let b = build_with(settings, &r, &req);
            let names: Vec<&str> = b.answer.items.iter().map(|i| i.name.as_str()).collect();
            assert_eq!(
                names,
                vec!["files..config-app-other"],
                "{what} v{}",
                req.version
            );
            assert!(b.answer.gate.is_empty(), "{what}");
            let json = b.answer.to_json();
            assert!(!source_holds(&json, key), "{what} v{}", req.version);
            assert!(
                !String::from_utf8_lossy(&json).contains("SENTINEL"),
                "{what}"
            );
            let words: Vec<&str> = b
                .answer
                .problems
                .iter()
                .map(|p| p.message.as_str())
                .collect();
            assert!(
                words.iter().any(|w| w.contains(problem)),
                "{what} {words:?}"
            );
        }
    }
}

/// R0, C4 r6 item 1: a marked value that is not UTF-8 is protected as each
/// of its UTF-8 pieces, so a copy of its file holding the value is left out.
#[test]
fn a_marked_value_that_is_not_utf8_is_protected_by_its_pieces() {
    let (head, tail) = ("sk-ant-SENTINELhead0005", "SENTINELtail-of-the-key");
    let mut bytes = format!("ANTHROPIC_API_KEY={head}").into_bytes();
    bytes.push(0xff);
    bytes.extend_from_slice(format!("{tail}\nPLAIN=nothing-secret\n").as_bytes());
    let r = FakeReader::new(HOME)
        .file("~/.config/shed/keys.env", bytes, 0o600)
        .file("~/.config/app/other", "nothing to hide\n", 0o600);
    let settings = r#"
[api-keys]
enabled = true
craze_providers = false
env_files = ["~/.config/shed/keys.env"]
[[api-keys.gate]]
variable = "ANTHROPIC_API_KEY"

[files]
enabled = true
[[files.file]]
from = "~/.config/shed/keys.env"
to = ".config/keys-copy"
[[files.file]]
from = "~/.config/app/other"
to = ".config/app/other"
"#;
    for req in [v3(widgets()), widgets()] {
        let b = build_with(settings, &r, &req);
        let names: Vec<&str> = b.answer.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, vec!["files..config-app-other"], "v{}", req.version);
        let json = b.answer.to_json();
        assert!(!source_holds(&json, head) && !source_holds(&json, tail));
        assert!(!String::from_utf8_lossy(&json).contains("SENTINEL"));
    }
}

/// R0, C4 r6 item 2: with any `[[api-keys.gate]]` entry set, craze's file
/// is held back with a fixed problem, also when the variable is bound: the
/// file is opaque to the source and here holds a key (a rotated or a
/// separate one) no env file accounts for. On v3 and v2 that key is in no
/// item; with no entry the file goes as before.
#[test]
fn crazes_file_is_held_back_while_any_gate_entry_is_set() {
    let other = "sk-ant-SENTINELrotated00006";
    let r = gate_home().file(
        "~/.craze/native/providers.toml",
        format!("[providers.anthropic]\napi_key = \"{other}\"\n"),
        0o600,
    );
    for req in [v3(widgets()), widgets()] {
        let b = build_with(GATE_SETTINGS, &r, &req);
        assert!(
            b.answer.items.iter().all(|i| i.name != "api-keys.craze"),
            "v{}",
            req.version
        );
        assert!(
            !source_holds(&b.answer.to_json(), other),
            "v{}",
            req.version
        );
        let held: Vec<_> = b
            .answer
            .problems
            .iter()
            .filter(|p| p.message == crate::api_keys::CRAZE_HELD_BACK)
            .collect();
        assert_eq!(held.len(), 1, "v{}", req.version);
        assert_eq!(held[0].code, ProblemCode::MissingInput);
    }
    let b = build_with(GATE_SETTINGS, &r, &v3(widgets()));
    assert_eq!(b.answer.gate.len(), 3);
    // No entry: craze's file goes, as before plan 045.
    let plain = r#"
[api-keys]
enabled = true
env_files = ["~/.config/shed/keys.env"]
"#;
    let b = build_with(plain, &r, &widgets());
    assert!(b.answer.items.iter().any(|i| i.name == "api-keys.craze"));
}

/// R0, review item 1: with `at_gate` on, the token is protected from the
/// moment `gh auth token` printed it, though `gh api user` then failed and
/// nothing was bound: another provider's item holding it stays out, on v3
/// and v2. With `at_gate` off, that item goes.
#[test]
fn a_token_read_before_a_failed_login_is_still_protected() {
    let r = FakeReader::new(HOME)
        .command(
            &["gh", "auth", "token", "--hostname", "github.com"],
            0,
            &format!("{TOKEN}\n"),
        )
        .command(
            &[
                "gh",
                "api",
                "user",
                "--hostname",
                "github.com",
                "--jq",
                ".login",
            ],
            1,
            "",
        )
        .file(
            "~/.config/gh/hosts.yml",
            format!("github.com:\n    oauth_token: {TOKEN}\n"),
            0o600,
        );
    let settings = r#"
[github]
enabled = true
at_gate = true

[files]
enabled = true
[[files.file]]
from = "~/.config/gh/hosts.yml"
to = ".config/gh-copy/hosts.yml"
"#;
    for req in [v3(widgets()), widgets()] {
        let b = build_with(settings, &r, &req);
        assert!(b.answer.items.is_empty(), "v{}", req.version);
        assert!(b.answer.gate.is_empty());
        assert!(
            !source_holds(&b.answer.to_json(), TOKEN),
            "v{}",
            req.version
        );
        no_sentinel_outside_items(&b);
    }
    let off = settings.replace("at_gate = true", "at_gate = false");
    let b = build_with(&off, &r, &v3(widgets()));
    let names: Vec<&str> = b.answer.items.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, vec!["files..config-gh-copy-hosts.yml"]);
}

/// Review item 10: a marked value under 16 bytes (one the gate cannot
/// carry, as while a person is setting up) is looked for as itself only, as
/// a whole word: its own env item and craze's file (which hold it so) stay
/// out, while items that merely hold its letter inside other words go.
#[test]
fn a_short_marked_value_holds_back_only_what_writes_it() {
    let r = FakeReader::new(HOME)
        .file(
            "~/.craze/native/providers.toml",
            "[anthropic]\napi_key = \"x\"\n",
            0o600,
        )
        .file(
            "~/.config/shed/keys.env",
            "ANTHROPIC_API_KEY=x\nPLAIN=example-text-exists\n",
            0o600,
        )
        .file(
            "~/.config/app/conf",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIxyz example\n",
            0o600,
        );
    let settings = r#"
[api-keys]
enabled = true
env_files = ["~/.config/shed/keys.env"]
[[api-keys.gate]]
variable = "ANTHROPIC_API_KEY"

[files]
enabled = true
[[files.file]]
from = "~/.config/app/conf"
to = ".config/app/conf"
"#;
    for req in [v3(widgets()), widgets()] {
        let b = build_with(settings, &r, &req);
        let names: Vec<&str> = b.answer.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["api-keys.plain", "files..config-app-conf"],
            "v{}",
            req.version
        );
        assert!(b.answer.gate.is_empty());
        assert!(b.answer.problems[0]
            .message
            .starts_with("gate credential anthropic-api-key was not sent"));
    }
}

/// A value the gate cannot carry (here, with a space and a quote) is not
/// bound, and its item is not delivered as itself either.
#[test]
fn a_value_the_gate_cannot_carry_is_not_delivered() {
    let settings = "[api-keys]\nenabled = true\ncraze_providers = false\nenv_files = [\"~/.config/shed/keys.env\"]\n[[api-keys.gate]]\nvariable = \"EXAMPLE_API_KEY\"\nhost = \"api.example.test\"\nheader = \"Authorization\"\nscheme = \"bearer\"\n";
    let b = build_with(settings, &home(), &v3(widgets()));
    assert!(b.answer.gate.is_empty());
    let names: Vec<&str> = b.answer.items.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, vec!["api-keys.other_key"]);
    assert!(b.answer.problems[0]
        .message
        .starts_with("gate credential example-api-key was not sent"));
    no_sentinel_outside_items(&b);
}

#[test]
fn the_github_rules_are_a3s() {
    use shed_provision::GateScheme::{Basic, Bearer};
    let rules: Vec<(String, String, shed_provision::GateScheme, Option<String>)> =
        crate::github::gate_rules()
            .into_iter()
            .map(|r| (r.host, r.header, r.scheme, r.username))
            .collect();
    let want = |h: &str, s| (h.to_string(), "Authorization".to_string(), s, None);
    assert_eq!(
        rules,
        vec![
            want("github.com", Basic),
            want("gist.github.com", Basic),
            want("api.github.com", Bearer),
            want("codeload.github.com", Bearer),
            want("uploads.github.com", Bearer),
        ]
    );
}

/// The hosts the GitHub gate credential binds are the fixture's, which the Go
/// test of the built-in `github` rule set also reads: one list for both.
#[test]
fn the_github_gate_hosts_are_the_shared_fixtures() {
    let doc: serde_json::Value = serde_json::from_str(include_str!(
        "../../fixtures/network/github-gate-hosts.json"
    ))
    .unwrap();
    let mut want: Vec<String> = doc["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h.as_str().unwrap().to_string())
        .collect();
    let mut got: Vec<String> = crate::github::gate_rules()
        .into_iter()
        .map(|r| r.host)
        .collect();
    want.sort();
    got.sort();
    assert_eq!(got, want);
}

/// The presets, explicit entries, and the gate credential's name.
#[test]
fn gate_entries_presets_and_names() {
    use crate::settings::{gate_credential_name, GateEntry};
    use shed_provision::GateScheme;
    let preset = |v: &str| {
        GateEntry {
            variable: v.into(),
            host: None,
            header: None,
            scheme: None,
        }
        .rule()
        .map(|r| (r.host, r.header, r.scheme, r.username))
    };
    let r = |h: &str, hd: &str, s| Some((h.to_string(), hd.to_string(), s, None));
    assert_eq!(
        preset("ANTHROPIC_API_KEY"),
        r("api.anthropic.com", "x-api-key", GateScheme::Raw)
    );
    assert_eq!(
        preset("OPENAI_API_KEY"),
        r("api.openai.com", "Authorization", GateScheme::Bearer)
    );
    assert_eq!(
        preset("CODEX_API_KEY"),
        r("api.openai.com", "Authorization", GateScheme::Bearer)
    );
    assert_eq!(preset("EXAMPLE_API_KEY"), None);
    let explicit = GateEntry {
        variable: "ANTHROPIC_API_KEY".into(),
        host: Some("api.example.test".into()),
        header: Some("x-key".into()),
        scheme: Some(GateScheme::Basic),
    };
    assert_eq!(explicit.rule().unwrap().host, "api.example.test");
    assert_eq!(
        gate_credential_name("ANTHROPIC_API_KEY").as_deref(),
        Some("anthropic-api-key")
    );
    assert_eq!(
        gate_credential_name("CODEX_API_KEY").as_deref(),
        Some("codex-api-key")
    );
    assert_eq!(gate_credential_name("_X"), None);
    assert_eq!(gate_credential_name(&"A".repeat(65)), None);
    assert_eq!(
        gate_credential_name(&"A".repeat(64)).map(|n| n.len()),
        Some(64)
    );
}

/// Each way a gate setting is wrong is refused where it is, in fixed words.
#[test]
fn gate_settings_are_refused_where_wrong() {
    use crate::settings::SettingsProblem::*;
    let entry = |body: &str| format!("[api-keys]\nenabled = true\n[[api-keys.gate]]\n{body}\n");
    for (text, key, problem) in [
        ("[github]\nenabled = true\nat_gate = \"SENTINEL-yes\"\n".to_string(), "github.at_gate", WrongType),
        (entry("variable = \"EXAMPLE_API_KEY\""), "api-keys.gate[0].host", MissingKey),
        (entry("variable = \"EXAMPLE_API_KEY\"\nhost = \"api.example.test\"\nheader = \"x\""), "api-keys.gate[0].scheme", MissingKey),
        (entry("variable = \"ANTHROPIC_API_KEY\"\nheader = \"x\""), "api-keys.gate[0].host", MissingKey),
        (entry("host = \"api.example.test\""), "api-keys.gate[0].variable", MissingKey),
        (entry("variable = \"sentinel_lower\""), "api-keys.gate[0].variable", InvalidValue),
        (entry("variable = \"_SENTINEL\""), "api-keys.gate[0].variable", InvalidValue),
        (entry("variable = \"X\"\nhost = \"*.SENTINEL.test\"\nheader = \"x\"\nscheme = \"raw\""), "api-keys.gate[0].host", InvalidValue),
        (entry("variable = \"X\"\nhost = \"127.0.0.1\"\nheader = \"x\"\nscheme = \"raw\""), "api-keys.gate[0].host", InvalidValue),
        (entry("variable = \"X\"\nhost = \"a.test\"\nheader = \"Proxy-SENTINEL\"\nscheme = \"raw\""), "api-keys.gate[0].header", InvalidValue),
        (entry("variable = \"X\"\nhost = \"a.test\"\nheader = \"x\"\nscheme = \"SENTINEL\""), "api-keys.gate[0].scheme", InvalidValue),
        (format!("{}[[api-keys.gate]]\nvariable = \"ANTHROPIC_API_KEY\"\n", entry("variable = \"ANTHROPIC_API_KEY\"")), "api-keys.gate[1].variable", InvalidValue),
        (entry("variable = \"ANTHROPIC_API_KEY\"\nonly = { servers = [\"x\"] }"), "", UnknownKey),
        ("[api-keys]\nenabled = true\ngate = \"SENTINEL\"\n".to_string(), "api-keys.gate", WrongType),
    ] {
        let e = Settings::parse(&text).unwrap_err();
        // An unknown key is not named (its name is the person's text).
        let key = (!key.is_empty()).then_some(key);
        assert_eq!((e.key.as_deref(), e.problem), (key, problem), "{text}");
        assert!(!e.to_string().contains("SENTINEL"), "{e}");
    }
}

/// Branch review item 3(a): a provider that marks values for the gate
/// protects them though its `only` leaves the delivery out. api-keys and
/// github are limited to `acme/*`, the shed is `example/widgets`, and an
/// unrestricted `files` entry copies the env file and gh's `hosts.yml`:
/// neither copy goes, on v3 or v2, and no answer holds the key or the token
/// in any form the source searches for. The other file still goes, and
/// with no gate entry the copy goes as before.
#[test]
fn a_provider_its_only_leaves_out_still_protects_its_marked_values() {
    let r = FakeReader::new(HOME)
        .command(
            &["gh", "auth", "token", "--hostname", "github.com"],
            0,
            &format!("{TOKEN}\n"),
        )
        .file(
            "~/.config/shed/keys.env",
            format!("ANTHROPIC_API_KEY={ANTHROPIC}\nPLAIN=nothing-secret\n"),
            0o600,
        )
        .file(
            "~/.config/gh/hosts.yml",
            format!("github.com:\n    oauth_token: {TOKEN}\n"),
            0o600,
        )
        .file("~/.config/app/other", "nothing to hide\n", 0o600);
    let settings = r#"
[github]
enabled = true
at_gate = true
[github.only]
repos = ["acme/*"]

[api-keys]
enabled = true
craze_providers = false
env_files = ["~/.config/shed/keys.env"]
[api-keys.only]
repos = ["acme/*"]
[[api-keys.gate]]
variable = "ANTHROPIC_API_KEY"

[files]
enabled = true
[[files.file]]
from = "~/.config/shed/keys.env"
to = ".config/keys-copy"
[[files.file]]
from = "~/.config/gh/hosts.yml"
to = ".config/gh-copy/hosts.yml"
[[files.file]]
from = "~/.config/app/other"
to = ".config/app/other"
"#;
    for req in [v3(widgets()), widgets()] {
        let b = build_with(settings, &r, &req);
        let ran: Vec<(&str, bool)> = b
            .preview
            .providers
            .iter()
            .map(|p| (p.provider.as_str(), p.ran))
            .collect();
        assert_eq!(
            ran,
            vec![("github", false), ("api-keys", false), ("files", true)]
        );
        let names: Vec<&str> = b.answer.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, vec!["files..config-app-other"], "v{}", req.version);
        assert!(b.answer.gate.is_empty(), "v{}", req.version);
        let json = b.answer.to_json();
        for v in [ANTHROPIC, TOKEN] {
            assert!(!source_holds(&json, v), "v{}", req.version);
        }
        no_sentinel_outside_items(&b);
    }
    // Nothing marked: the copies go, as before plan 045.
    let unmarked = settings
        .replace("at_gate = true", "at_gate = false")
        .replace("[[api-keys.gate]]\nvariable = \"ANTHROPIC_API_KEY\"\n", "");
    let b = build_with(&unmarked, &r, &v3(widgets()));
    let names: Vec<&str> = b.answer.items.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "files..config-keys-copy",
            "files..config-gh-copy-hosts.yml",
            "files..config-app-other"
        ]
    );
}

/// A reader over [`FakeReader`] whose one file is rewritten at each read:
/// the first read gets `versions[0]`, the next `versions[1]`, and so on.
/// `alias`, when set, is a link to it.
struct Rewritten {
    inner: FakeReader,
    path: std::path::PathBuf,
    alias: Option<std::path::PathBuf>,
    versions: Vec<Vec<u8>>,
    reads: std::cell::Cell<usize>,
}

impl shed_provision::Reader for Rewritten {
    fn home(&self) -> &std::path::Path {
        self.inner.home()
    }
    fn resolve(&self, path: &std::path::Path) -> Option<std::path::PathBuf> {
        if path == self.path || self.alias.as_deref() == Some(path) {
            return Some(self.path.clone());
        }
        self.inner.resolve(path)
    }
    fn read_file(
        &self,
        path: &std::path::Path,
        limit: usize,
    ) -> Result<shed_provision::FileData, ReadError> {
        if path != self.path && self.alias.as_deref() != Some(path) {
            return self.inner.read_file(path, limit);
        }
        let n = self.reads.get();
        self.reads.set(n + 1);
        let bytes = self.versions[n.min(self.versions.len() - 1)].clone();
        if bytes.len() > limit {
            return Err(ReadError::TooLarge);
        }
        Ok(shed_provision::FileData { bytes, mode: 0o600 })
    }
    fn run(
        &self,
        command: &shed_provision::Command,
    ) -> Result<shed_provision::CommandOutput, RunError> {
        self.inner.run(command)
    }
}

/// Branch review item 3(b): the env file is rotated between api-keys' read
/// and `files`' read in one assembly. Both see the first bytes: on v3 the
/// key bound at the gate is the old one and the copy holds that one (for
/// the server to put its placeholder in), never the new key; on v2 the copy
/// is left out. No answer holds the new key in any form. The same holds when
/// `files` copies it through a link (branch re-review: aliases), since a
/// link and its target are one file.
#[test]
fn a_file_rewritten_during_an_assembly_is_read_once() {
    let old = "sk-ant-SENTINELbefore-rotation01";
    let new = "sk-ant-SENTINELafter-rotation002";
    let body = |k: &str| format!("ANTHROPIC_API_KEY={k}\n").into_bytes();
    let settings = r#"
[api-keys]
enabled = true
craze_providers = false
env_files = ["~/.config/shed/keys.env"]
[[api-keys.gate]]
variable = "ANTHROPIC_API_KEY"

[files]
enabled = true
[[files.file]]
from = "~/.config/shed/keys.env"
to = ".config/keys-copy"
"#;
    let through_link = settings.replace(
        "from = \"~/.config/shed/keys.env\"",
        "from = \"~/dotfiles/keys.env\"",
    );
    for (settings, req) in [
        (settings, v3(widgets())),
        (settings, widgets()),
        (through_link.as_str(), v3(widgets())),
        (through_link.as_str(), widgets()),
    ] {
        let r = Rewritten {
            inner: FakeReader::new(HOME),
            path: std::path::PathBuf::from(format!("{HOME}/.config/shed/keys.env")),
            alias: Some(std::path::PathBuf::from(format!(
                "{HOME}/dotfiles/keys.env"
            ))),
            versions: vec![body(old), body(new)],
            reads: std::cell::Cell::new(0),
        };
        let s = Settings::parse(settings).unwrap();
        let b = build_answer(&s, &req, "work", NOW, None, &r, &key()).unwrap();
        assert_eq!(
            r.reads.get(),
            1,
            "v{}: the file was read again",
            req.version
        );
        let json = b.answer.to_json();
        assert!(!source_holds(&json, new), "v{}", req.version);
        let names: Vec<&str> = b.answer.items.iter().map(|i| i.name.as_str()).collect();
        if req.version == 3 {
            let gate: Vec<&str> = b.answer.gate.iter().map(|c| c.value.as_str()).collect();
            assert_eq!(gate, vec![old]);
            assert_eq!(
                names,
                vec!["api-keys.anthropic_api_key", "files..config-keys-copy"]
            );
            let ItemBody::File(f) = &b.answer.items[1].body else {
                panic!()
            };
            assert_eq!(f.content, body(old));
        } else {
            assert!(b.answer.gate.is_empty());
            assert!(names.is_empty(), "{names:?}");
            assert!(!source_holds(&json, old));
        }
        no_sentinel_outside_items(&b);
    }
}

/// Branch review (neon 3): a marked key written in a shape dotenv readers
/// take (a byte order mark on line 1, an inline comment, a trailing `;`,
/// quotes) is protected as the bare key. A `files` copy of the env file, and
/// of another file holding the bare key, are left out, on v3 and v2, and no
/// answer holds a key in any form the source searches for.
#[test]
fn a_marked_key_in_any_dotenv_shape_is_protected() {
    let k1 = "sk-ant-SENTINELbom-shape-0001";
    let k2 = "sk-SENTINELcomment-shape-0002";
    let k3 = "sk-SENTINELsemicolon-shp-0003";
    let settings = r#"
[api-keys]
enabled = true
craze_providers = false
env_files = ["~/.config/shed/keys.env", "~/.config/shed/more.env"]
[[api-keys.gate]]
variable = "ANTHROPIC_API_KEY"
[[api-keys.gate]]
variable = "OPENAI_API_KEY"
[[api-keys.gate]]
variable = "CODEX_API_KEY"

[files]
enabled = true
[[files.file]]
from = "~/.config/shed/keys.env"
to = ".config/keys-copy"
[[files.file]]
from = "~/.config/app/conf"
to = ".config/app/conf"
[[files.file]]
from = "~/.config/app/other"
to = ".config/app/other"
"#;
    let r = FakeReader::new(HOME)
        .file(
            "~/.config/shed/keys.env",
            format!("\u{feff}ANTHROPIC_API_KEY={k1}\nPLAIN=nothing-secret\n"),
            0o600,
        )
        .file(
            "~/.config/shed/more.env",
            format!("OPENAI_API_KEY=\"{k2}\" # prod\nexport CODEX_API_KEY='{k3}';\n"),
            0o600,
        )
        .file(
            "~/.config/app/conf",
            format!("openai: {k2}\ncodex: {k3}\n"),
            0o600,
        )
        .file("~/.config/app/other", "nothing to hide\n", 0o600);
    for req in [v3(widgets()), widgets()] {
        let b = build_with(settings, &r, &req);
        let names: Vec<&str> = b.answer.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["api-keys.plain", "files..config-app-other"],
            "v{}",
            req.version
        );
        let json = b.answer.to_json();
        for k in [k1, k2, k3] {
            assert!(!source_holds(&json, k), "v{}: {k}", req.version);
        }
        no_sentinel_outside_items(&b);
    }
}

/// A reader over [`FakeReader`] that takes `sleep` over one file or one
/// command (by its first argument), as a slow disk or a slow `gh` would.
struct Slowed {
    inner: FakeReader,
    path: Option<std::path::PathBuf>,
    arg: Option<&'static str>,
    sleep: std::time::Duration,
}

impl shed_provision::Reader for Slowed {
    fn home(&self) -> &std::path::Path {
        self.inner.home()
    }
    fn resolve(&self, path: &std::path::Path) -> Option<std::path::PathBuf> {
        self.inner.resolve(path)
    }
    fn read_file(
        &self,
        path: &std::path::Path,
        limit: usize,
    ) -> Result<shed_provision::FileData, ReadError> {
        if self.path.as_deref() == Some(path) {
            std::thread::sleep(self.sleep);
        }
        self.inner.read_file(path, limit)
    }
    fn run(
        &self,
        command: &shed_provision::Command,
    ) -> Result<shed_provision::CommandOutput, RunError> {
        if command.args.first().map(String::as_str) == self.arg {
            std::thread::sleep(self.sleep);
        }
        self.inner.run(command)
    }
}

/// Branch review (neon 5): github delivers `hosts.yml`, and the budget runs
/// out while it does, so api-keys starts too late. The token is also a key
/// api-keys marks for the gate: api-keys still reads its env file past the
/// budget (a bounded local read) and protects it, so github's item holding
/// it is left out, on v3 and v2.
#[test]
fn a_provider_too_late_to_start_still_protects_what_it_marks() {
    use std::time::{Duration, Instant};
    let settings = r#"
[github]
enabled = true

[api-keys]
enabled = true
craze_providers = false
env_files = ["~/.config/shed/keys.env"]
[[api-keys.gate]]
variable = "GH_SHARED_TOKEN"
host = "api.example.test"
header = "x-key"
scheme = "raw"
"#;
    let s = Settings::parse(settings).unwrap();
    for req in [v3(widgets()), widgets()] {
        let r = Slowed {
            inner: home().file(
                "~/.config/shed/keys.env",
                format!("GH_SHARED_TOKEN={TOKEN}\n"),
                0o600,
            ),
            path: None,
            arg: Some("api"),
            sleep: Duration::from_millis(300),
        };
        let budget = Instant::now() + Duration::from_millis(100);
        let b = build_answer(&s, &req, "work", NOW, Some(budget), &r, &key()).unwrap();
        let ran: Vec<(&str, bool)> = b
            .preview
            .providers
            .iter()
            .map(|p| (p.provider.as_str(), p.ran))
            .collect();
        assert_eq!(ran, vec![("github", true), ("api-keys", false)]);
        assert!(b.answer.items.iter().all(|i| i.name != "github"));
        assert!(b.answer.gate.is_empty());
        assert!(
            !source_holds(&b.answer.to_json(), TOKEN),
            "v{}",
            req.version
        );
        no_sentinel_outside_items(&b);
    }
}

/// Branch review (neon 5): ssh-key delivers its key, and the budget runs out
/// while it reads it, so github, holding its token at the gate, starts too
/// late. The token needs `gh`, a command not run past the budget, so it is
/// not known: every item is left out (fail closed), with a `timed_out`
/// problem saying so. Without `at_gate`, ssh-key's items go.
#[test]
fn a_late_provider_that_cannot_read_what_it_marks_fails_closed() {
    use std::time::{Duration, Instant};
    let settings = r#"
[ssh-key]
enabled = true
key_file = "~/.ssh/id_ed25519"

[github]
enabled = true
at_gate = true
"#;
    let run = |settings: &str, req: &Request| {
        let r = Slowed {
            inner: home(),
            path: Some(std::path::PathBuf::from(format!(
                "{HOME}/.ssh/id_ed25519.pub"
            ))),
            arg: None,
            sleep: Duration::from_millis(300),
        };
        let s = Settings::parse(settings).unwrap();
        let budget = Instant::now() + Duration::from_millis(100);
        build_answer(&s, req, "work", NOW, Some(budget), &r, &key()).unwrap()
    };
    for req in [v3(widgets()), widgets()] {
        let b = run(settings, &req);
        assert!(b.answer.items.is_empty(), "v{}", req.version);
        assert!(b.answer.gate.is_empty());
        assert!(
            b.answer.problems.iter().any(|p| p.provider == "github"
                && p.code == ProblemCode::TimedOut
                && p.message == shed_provision::UNREAD_PROBLEM),
            "{:?}",
            b.answer.problems
        );
        let off = settings.replace("at_gate = true", "at_gate = false");
        let b = run(&off, &req);
        let names: Vec<&str> = b.answer.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, vec!["ssh-key", "ssh-key.pub"], "v{}", req.version);
    }
}

/// Branch re-review (4/5): with `at_gate` on and no `gh` to read the token,
/// the token cannot be kept out of other items, so no item goes (fail
/// closed), whether github is asked (no `only`) or left out by its `only`,
/// on v3 and v2. A `gh` that answers it is signed out is an answer: the
/// other items go, and a copy of `hosts.yml` still holding a token stays out.
#[test]
fn github_protection_that_cannot_be_established_fails_closed() {
    let hosts = format!("github.com:\n    oauth_token: {TOKEN}\n    user: ada-example\n");
    let settings = r#"
[github]
enabled = true
at_gate = true

[files]
enabled = true
[[files.file]]
from = "~/.config/gh/hosts.yml"
to = ".config/gh-copy/hosts.yml"
[[files.file]]
from = "~/.config/app/other"
to = ".config/app/other"
"#;
    let excluded = settings.replace(
        "at_gate = true\n",
        "at_gate = true\n[github.only]\nrepos = [\"acme/*\"]\n",
    );
    let no_gh = FakeReader::new(HOME)
        .file("~/.config/gh/hosts.yml", hosts.clone(), 0o600)
        .file("~/.config/app/other", "nothing to hide\n", 0o600);
    for s in [settings, excluded.as_str()] {
        for req in [v3(widgets()), widgets()] {
            let b = build_with(s, &no_gh, &req);
            assert!(b.answer.items.is_empty(), "v{}", req.version);
            assert!(b.answer.gate.is_empty());
            assert!(
                b.answer.problems.iter().any(|p| p.provider == "github"
                    && p.code == ProblemCode::Unreadable
                    && p.message == shed_provision::UNREAD_PROBLEM),
                "{:?}",
                b.answer.problems
            );
            assert!(!source_holds(&b.answer.to_json(), TOKEN));
            no_sentinel_outside_items(&b);
        }
    }
    // Signed out: gh says so, and that is an answer.
    let signed_out = FakeReader::new(HOME)
        .command(&["gh", "auth", "token", "--hostname", "github.com"], 1, "")
        .file("~/.config/gh/hosts.yml", hosts, 0o600)
        .file("~/.config/app/other", "nothing to hide\n", 0o600);
    for s in [settings, excluded.as_str()] {
        for req in [v3(widgets()), widgets()] {
            let b = build_with(s, &signed_out, &req);
            let names: Vec<&str> = b.answer.items.iter().map(|i| i.name.as_str()).collect();
            assert_eq!(names, vec!["files..config-app-other"], "v{}", req.version);
            assert!(!source_holds(&b.answer.to_json(), TOKEN));
        }
    }
}

/// Branch re-review (4/5): with `at_gate` on, every token gh's `hosts.yml`
/// holds is protected, not only the one `gh auth token` gives: a second
/// account's and another host's. A copy of `hosts.yml`, and another file
/// holding the second token, stay out, whether github is asked or left out
/// by its `only`, on v3 and v2.
#[test]
fn every_token_in_hosts_yml_is_protected() {
    let second = "gho_SENTINELsecond-account01";
    let enterprise = "ghp_SENTINELenterprise-host2";
    let hosts = format!(
        "github.com:\n    users:\n        ada-example:\n            oauth_token: {TOKEN}\n        bob-example:\n            oauth_token: \"{second}\"\n    git_protocol: https\n    oauth_token: {TOKEN}\n    user: ada-example\nghe.example.test:\n    oauth_token: {enterprise} # work\n    user: ada\n"
    );
    let r = gate_home()
        .file("~/.config/gh/hosts.yml", hosts, 0o600)
        .file("~/.config/app/conf", format!("token={second}\n"), 0o600)
        .file("~/.config/app/other", "nothing to hide\n", 0o600);
    let settings = r#"
[github]
enabled = true
at_gate = true

[files]
enabled = true
[[files.file]]
from = "~/.config/gh/hosts.yml"
to = ".config/gh-copy/hosts.yml"
[[files.file]]
from = "~/.config/app/conf"
to = ".config/app/conf"
[[files.file]]
from = "~/.config/app/other"
to = ".config/app/other"
"#;
    let excluded = settings.replace(
        "at_gate = true\n",
        "at_gate = true\n[github.only]\nrepos = [\"acme/*\"]\n",
    );
    for (s, asked) in [(settings, true), (excluded.as_str(), false)] {
        for req in [v3(widgets()), widgets()] {
            let b = build_with(s, &r, &req);
            let names: Vec<&str> = b.answer.items.iter().map(|i| i.name.as_str()).collect();
            let want = if asked && req.version == 3 {
                vec!["github", "files..config-app-other", GIT_CONFIG_NAME]
            } else if asked {
                vec!["files..config-app-other", GIT_CONFIG_NAME]
            } else {
                vec!["files..config-app-other"]
            };
            assert_eq!(names, want, "asked {asked} v{}", req.version);
            let json = b.answer.to_json();
            for t in [second, enterprise] {
                assert!(!source_holds(&json, t), "asked {asked} v{}", req.version);
            }
            no_sentinel_outside_items(&b);
        }
    }
}

/// Branch fix round 4, R3: github read its token (`at_gate` on) and only
/// `gh api user` ran out of time. It read all it marks, so it is not asked
/// to protect again (which, with no time left, could only fail closed): the
/// items already drafted go, the token stays protected and github says its
/// login timed out.
#[test]
fn a_provider_that_read_what_it_marks_is_not_asked_again() {
    use std::time::{Duration, Instant};
    let settings = r#"
[ssh-key]
enabled = true
key_file = "~/.ssh/id_ed25519"

[github]
enabled = true
at_gate = true
"#;
    let user = [
        "gh",
        "api",
        "user",
        "--hostname",
        "github.com",
        "--jq",
        ".login",
    ];
    let s = Settings::parse(settings).unwrap();
    for req in [v3(widgets()), widgets()] {
        let r = Slowed {
            inner: home().command_error(&user, RunError::TimedOut),
            path: None,
            arg: Some("api"),
            sleep: Duration::from_millis(300),
        };
        let budget = Instant::now() + Duration::from_millis(100);
        let b = build_answer(&s, &req, "work", NOW, Some(budget), &r, &key()).unwrap();
        let names: Vec<&str> = b.answer.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, vec!["ssh-key", "ssh-key.pub"], "v{}", req.version);
        assert!(b.answer.gate.is_empty());
        assert_eq!(
            problems(&b),
            vec![("github".to_string(), ProblemCode::TimedOut)],
            "{:?}",
            b.answer.problems
        );
        assert!(b
            .answer
            .problems
            .iter()
            .all(|p| p.message != shed_provision::UNREAD_PROBLEM));
        assert!(!source_holds(&b.answer.to_json(), TOKEN));
        no_sentinel_outside_items(&b);
    }
}

/// Round 4, R6: gh's `hosts.yml` is found where gh finds it
/// (`GH_CONFIG_DIR`, else `$XDG_CONFIG_HOME/gh`, else `~/.config/gh`), in
/// the environment gh would run in; and any `files` entry copying a file
/// named `hosts.yml` has its tokens protected too. Each case's other token
/// stays out of the answer, through a copy of another file holding it, on
/// v3 and v2, whether github is asked or left out by its `only`.
#[test]
fn hosts_yml_is_found_where_gh_keeps_it_and_where_files_copies_it() {
    let other = "gho_SENTINELmoved-config-01";
    let hosts = |t: &str| format!("github.com:\n    oauth_token: {t}\n    user: ada-example\n");
    let settings = |extra: &str| {
        format!(
            r#"
[github]
enabled = true
at_gate = true

[files]
enabled = true
[[files.file]]
from = "~/.config/app/conf"
to = ".config/app/conf"
[[files.file]]
from = "~/.config/app/other"
to = ".config/app/other"
{extra}"#
        )
    };
    let base = || {
        gate_home()
            .file("~/.config/app/conf", format!("token={other}\n"), 0o600)
            .file("~/.config/app/other", "nothing to hide\n", 0o600)
    };
    // gh's config directory from the environment; GH_CONFIG_DIR first.
    let readers = [
        base()
            .var("GH_CONFIG_DIR", "/home/ada/gh-alt")
            .var("XDG_CONFIG_HOME", "/home/ada/xdg")
            .file("/home/ada/gh-alt/hosts.yml", hosts(other), 0o600)
            .file("/home/ada/xdg/gh/hosts.yml", hosts(TOKEN), 0o600),
        base().var("XDG_CONFIG_HOME", "/home/ada/xdg").file(
            "/home/ada/xdg/gh/hosts.yml",
            hosts(other),
            0o600,
        ),
    ];
    let plain = settings("");
    let excluded = plain.replace(
        "at_gate = true\n",
        "at_gate = true\n[github.only]\nrepos = [\"acme/*\"]\n",
    );
    for r in &readers {
        for s in [&plain, &excluded] {
            for req in [v3(widgets()), widgets()] {
                let b = build_with(s, r, &req);
                assert!(
                    b.answer
                        .items
                        .iter()
                        .all(|i| i.name != "files..config-app-conf"),
                    "v{}",
                    req.version
                );
                assert!(!source_holds(&b.answer.to_json(), other));
            }
        }
    }
    // A `files` entry copying a file named hosts.yml, wherever it is.
    let r = base().file("~/backup/gh/hosts.yml", hosts(other), 0o600);
    let copying = settings(
        "[[files.file]]\nfrom = \"~/backup/gh/hosts.yml\"\nto = \".config/gh-backup/hosts.yml\"\n",
    );
    let copying_excluded = copying.replace(
        "at_gate = true\n",
        "at_gate = true\n[github.only]\nrepos = [\"acme/*\"]\n",
    );
    for s in [&copying, &copying_excluded] {
        for req in [v3(widgets()), widgets()] {
            let b = build_with(s, &r, &req);
            let names: Vec<&str> = b.answer.items.iter().map(|i| i.name.as_str()).collect();
            assert!(
                names.contains(&"files..config-app-other")
                    && !names.contains(&"files..config-app-conf")
                    && !names.contains(&"files..config-gh-backup-hosts.yml"),
                "v{}: {names:?}",
                req.version
            );
            assert!(!source_holds(&b.answer.to_json(), other));
        }
    }
    // Without at_gate, nothing of this holds anything back.
    let off = copying.replace("at_gate = true", "at_gate = false");
    let b = build_with(&off, &r, &v3(widgets()));
    assert!(b
        .answer
        .items
        .iter()
        .any(|i| i.name == "files..config-gh-backup-hosts.yml"));
}
