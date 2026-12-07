//! `api-keys`: craze's `~/.craze/native/providers.toml` (copied, `0600`;
//! never the ChatGPT plan's token file, which this provider does not read)
//! and env files of `KEY=VALUE` lines, one env item per variable. An env
//! file must be readable by its owner only. A line that breaks the env
//! rules is a problem, never dropped in silence.
//!
//! An env file's format: one `KEY=VALUE` per line. The value is everything
//! after the first `=`, byte for byte (no quoting, no expansion, no
//! trimming); one trailing `\r` is a line end. Blank lines, and lines whose
//! first non-blank character is `#`, are skipped.
//!
//! On a machine, each `[[api-keys.gate]]` entry binds its variable's value
//! (its first in the env files) at the shed's gate as the gate credential
//! named by [`gate_credential_name`] (plan 045): on a v3 request the server
//! puts a placeholder wherever the value is (the env item, craze's file); on
//! a v2 request every item holding it is left out (the builder sees to it).
//! A variable in none of the env files binds nothing and is a
//! `missing_input` problem. `build`, which an account service shares, binds
//! nothing.
//!
//! Fail closed (R0): every value read for a variable an entry names is
//! protected from the moment it is read, on any line, whether or not the
//! line keeps the env rules (`export VAR=...`, a value with a space at an
//! end, a later line for the same variable), and whether or not the file is
//! then accepted for binding (one others can read, one that is not UTF-8,
//! one too large to bind from but small enough for another provider to
//! copy), so no item carries it unless the answer sends it in `gate`. A
//! value that is not UTF-8 is protected as each of its UTF-8 pieces. While
//! any entry is set, craze's file is held back with a fixed `missing_input`
//! problem ([`CRAZE_HELD_BACK`]): it is opaque to the source, so it could
//! hold a key no env file accounts for (a rotated or a separate one), and
//! craze in the shed takes its keys from the variables, which carry the
//! placeholders.

use std::fmt;

use shed_provision::{
    check_value, check_variable, limits::MAX_ENV_FILE_BYTES, limits::MAX_FILE_BYTES, valid_name,
    Base, Context, Contribution, GateCredential, Mode, ProblemCode, ProblemDraft, Protected,
    Reader, Rule,
};

use crate::common::{desktop_provider, env_draft, file_draft, read_setting_file, Redacted};
use crate::settings::{gate_credential_name, ApiKeysSettings};
use crate::Gathered;

/// The provider's name.
pub const NAME: &str = "api-keys";

/// craze's API key file, under home on both sides.
pub const CRAZE_PROVIDERS: &str = ".craze/native/providers.toml";

/// The craze file's item name.
pub const CRAZE_ITEM: &str = "api-keys.craze";

/// The most line problems one env file reports before it sums up the rest.
const LINE_PROBLEMS: usize = 3;

/// One environment variable to deliver.
#[derive(Clone, PartialEq, Eq)]
pub struct EnvInput {
    /// The item's name.
    pub name: String,
    /// The variable.
    pub variable: String,
    /// Its value.
    pub value: String,
}

impl fmt::Debug for EnvInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvInput")
            .field("name", &self.name)
            .field("variable", &self.variable)
            .field("value", &Redacted(self.value.len()))
            .finish()
    }
}

/// What the provider delivers from: craze's `providers.toml`, if any, then
/// the variables, in order.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Inputs {
    /// craze's `providers.toml`, delivered as [`CRAZE_ITEM`].
    pub craze_providers: Option<Vec<u8>>,
    /// The variables.
    pub env: Vec<EnvInput>,
}

impl fmt::Debug for Inputs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Inputs")
            .field(
                "craze_providers",
                &self.craze_providers.as_ref().map(|b| Redacted(b.len())),
            )
            .field("env", &self.env)
            .finish()
    }
}

desktop_provider!(
    /// The `api-keys` provider.
    ApiKeys,
    ApiKeysSettings,
    bind = bind,
    protect = protect
);

/// The problem that holds craze's file back while any `[[api-keys.gate]]`
/// entry is set.
pub const CRAZE_HELD_BACK: &str = "api-keys.craze was left out: keys are held at the gate; craze in the shed takes them from the variables";

/// Each `[[api-keys.gate]]` entry's variable, bound at the gate with its
/// rule: the value of its first line in the env files, or, when none has
/// it, a `missing_input` problem and no credential. With any entry set,
/// craze's file is held back (R0), with [`CRAZE_HELD_BACK`]: the source
/// does not read it, so it cannot tell whether a key in it is one the gate
/// holds.
fn bind(settings: &ApiKeysSettings, inputs: &Inputs, c: &mut Contribution) {
    for e in &settings.gate {
        let (Some(name), Some(rule)) = (gate_credential_name(&e.variable), e.rule()) else {
            // The settings walk lets neither through.
            continue;
        };
        match inputs.env.iter().find(|i| i.variable == e.variable) {
            Some(i) => c.gate.push(GateCredential {
                name,
                value: i.value.clone(),
                rules: vec![rule],
            }),
            None => {
                c.problems.push(ProblemDraft::new(
                    ProblemCode::MissingInput,
                    format!(
                        "api-keys.gate names {}, which no env file sets; nothing is bound at the gate for it",
                        e.variable
                    ),
                ))
            }
        }
    }
    let craze = c.items.iter().position(|d| d.name == CRAZE_ITEM);
    if let (false, Some(i)) = (settings.gate.is_empty(), craze) {
        c.items.remove(i);
        c.problems.push(ProblemDraft::new(
            ProblemCode::MissingInput,
            CRAZE_HELD_BACK,
        ));
    }
}

/// A UTF-8 byte order mark, as an editor may put at a file's start.
const BOM: char = '\u{feff}';

/// The variable a line sets, as a person may have written it: its key with
/// white space, a byte order mark, one leading `export ` and one pair of
/// matching quotes around it taken off.
fn line_variable(key: &str) -> &str {
    let edge = |c: char| c.is_whitespace() || c == BOM;
    let k = key.trim_matches(edge);
    let k = match k.strip_prefix("export") {
        Some(rest) if rest.starts_with(|c: char| c.is_whitespace()) => {
            rest.trim_start_matches(edge)
        }
        _ => k,
    };
    QUOTES
        .iter()
        .find_map(|&q| {
            k.strip_prefix(q)
                .and_then(|r| r.strip_suffix(q))
                .filter(|_| k.len() >= 2)
        })
        .map_or(k, |inner| inner.trim_matches(edge))
}

/// The quotes a dotenv reader takes a value out of.
const QUOTES: [char; 3] = ['"', '\'', '`'];

/// Protects each way `value` (everything after a marked line's separator)
/// could be read as the variable's value by another reader of the file, and
/// so written into another file: as it is; trimmed; before an inline
/// comment (`#`, as dotenv ends an unquoted value at one) and before a
/// trailing `;`, each trimmed; and, of each of those that starts with a
/// quote, what lies inside the first pair (to the next quote, and to the
/// next one not escaped by `\`, as written and with `\"` and `\\`
/// unescaped). A superset of what any reader takes is protected: never less
/// than the binder binds, which is the value as it is.
fn protect_value(value: &str, protected: &mut Protected) {
    protected.add(value);
    let t = value.trim();
    let mut shapes = vec![t];
    if let Some(i) = t.find('#') {
        shapes.push(t[..i].trim());
    }
    for i in 0..shapes.len() {
        let s = shapes[i].trim_end_matches(|c: char| c == ';' || c.is_whitespace());
        shapes.push(s);
    }
    for s in shapes {
        protected.add(s);
        let Some(q) = s.chars().next().filter(|c| QUOTES.contains(c)) else {
            continue;
        };
        let rest = &s[q.len_utf8()..];
        // To the next quote, or to the end when there is none.
        let naive = rest.find(q).map_or(rest, |j| &rest[..j]);
        protected.add(naive);
        protected.add(naive.trim());
        // To the next quote no backslash escapes.
        let mut end = rest.len();
        let mut escaped = false;
        for (j, c) in rest.char_indices() {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                c if c == q => {
                    end = j;
                    break;
                }
                _ => {}
            }
        }
        let inner = &rest[..end];
        protected.add(inner);
        protected.add(inner.trim());
        let unescaped = inner.replace("\\\"", "\"").replace("\\\\", "\\");
        protected.add(unescaped.trim());
        protected.add(unescaped);
    }
}

fn line_problem(file: usize, line: usize, rule: Rule) -> String {
    let what = match rule {
        Rule::BadVariable => "the name is not upper-case letters, digits and underscores",
        Rule::RefusedVariable => "the variable is one a shed may not have set",
        Rule::ValueEmpty => "the value is empty",
        Rule::ValueTooLong => "the value is over 8192 bytes",
        Rule::ValueNotPrintable => "the value holds a character that is not printable",
        Rule::ValueEdgeSpace => "the value starts or ends with a space",
        _ => "the line is not KEY=VALUE",
    };
    format!("api-keys.env_files[{file}] line {line}: {what}; it was not delivered")
}

/// Protects every value of a line of `bytes` (an env file as read, before
/// it is judged) whose variable is in `marked`, whether or not the line
/// keeps the env rules and whether or not the file is then accepted. The
/// lines are split as [`parse_env_file`] splits them, on bytes: a value that
/// is not UTF-8 is protected as each of its UTF-8 pieces, so a copy of the
/// file holds a protected value wherever it holds the value.
fn protect_marked(bytes: &[u8], marked: &[&str], protected: &mut Protected) {
    if marked.is_empty() {
        return;
    }
    // A line ends at `\n`, `\r\n` or a lone `\r` (as an old Mac editor
    // writes it): the binder's lines (split at `\n`, one `\r` before it
    // dropped) hold no `\r` it accepts, so this splits them alike.
    for line in bytes.split(|&b| b == b'\n' || b == b'\r') {
        // A byte order mark (on the first line, or any) is not part of it.
        let line = line.strip_prefix(b"\xef\xbb\xbf").unwrap_or(line);
        let t = line.trim_ascii_start();
        if t.is_empty() || t.starts_with(b"#") {
            continue;
        }
        // `KEY=value` as the binder reads it, and `KEY: value`, which some
        // dotenv readers take too.
        for sep in *b"=:" {
            let Some(at) = line.iter().position(|&b| b == sep) else {
                continue;
            };
            let (key, value) = (&line[..at], &line[at + 1..]);
            let Ok(key) = std::str::from_utf8(key) else {
                // A marked variable is ASCII: this split names none.
                continue;
            };
            if !marked.contains(&line_variable(key)) {
                continue;
            }
            match std::str::from_utf8(value) {
                Ok(v) => protect_value(v, protected),
                Err(_) => {
                    for chunk in value.utf8_chunks() {
                        protect_value(chunk.valid(), protected);
                    }
                }
            }
        }
    }
}

/// The values the settings mark for the gate, read from the env files as
/// [`gather`] reads them, for a delivery api-keys is not asked for (its
/// `only` leaves it out, or the budget ran out first): another provider may
/// still copy an env file, or have drafted an item holding a key before the
/// budget ran out (R0). The files are read past the budget: each is a local
/// read of at most [`MAX_FILE_BYTES`]. A file that cannot be read protects
/// nothing and is no problem here; in one assembly, a provider that copies
/// it gets the same failure, or the same bytes.
pub fn protect(
    settings: &ApiKeysSettings,
    _ctx: &Context<'_>,
    reader: &dyn Reader,
) -> Option<Protected> {
    let mut protected = Protected::default();
    let marked: Vec<&str> = settings.gate.iter().map(|e| e.variable.as_str()).collect();
    if marked.is_empty() {
        return Some(protected);
    }
    for path in &settings.env_files {
        if let Ok(f) = reader.read_file(&reader.expand(path), MAX_FILE_BYTES) {
            protect_marked(&f.bytes, &marked, &mut protected);
        }
    }
    Some(protected)
}

/// The variables of one env file's text, and its problems. (Its marked
/// values were protected by [`protect_marked`] before the file was judged.)
fn parse_env_file(
    file: usize,
    text: &str,
    env: &mut Vec<EnvInput>,
    problems: &mut Vec<ProblemDraft>,
) {
    let mut bad = 0usize;
    for (n, raw) in text.split('\n').enumerate() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let t = line.trim_start();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let parsed = match line.split_once('=') {
            None => Err(Rule::BadValue),
            Some((key, value)) => check_variable(key)
                .or_else(|| check_value(value))
                .map_or(Ok((key, value)), Err),
        };
        match parsed {
            Ok((key, value)) => {
                let lower = format!("{NAME}.{}", key.to_ascii_lowercase());
                let name = if valid_name(&lower) {
                    lower
                } else {
                    format!("{NAME}.f{file}l{}", n + 1)
                };
                env.push(EnvInput {
                    name,
                    variable: key.to_string(),
                    value: value.to_string(),
                });
            }
            Err(rule) => {
                bad += 1;
                if bad <= LINE_PROBLEMS {
                    problems.push(ProblemDraft::new(
                        ProblemCode::Unreadable,
                        line_problem(file, n + 1, rule),
                    ));
                }
            }
        }
    }
    if bad > LINE_PROBLEMS {
        problems.push(ProblemDraft::new(
            ProblemCode::Unreadable,
            format!(
                "api-keys.env_files[{file}]: {} more lines break the env rules and were not delivered",
                bad - LINE_PROBLEMS
            ),
        ));
    }
}

/// Reads craze's file (when `craze_providers` is on) and each env file, in
/// order. A file that cannot be read, is too large, is readable by others or
/// is not text is a problem, and the others are kept; a line that breaks
/// the env rules is a problem and the file's other lines are kept. A
/// variable is named `api-keys.<variable lower-cased>`, or by its file index
/// and line number when that is not a valid name.
///
/// Protection comes before acceptance: each env file is read up to
/// [`MAX_FILE_BYTES`] (all another provider could copy of it), and its
/// marked values are protected ([`protect_marked`]) before it is judged for
/// binding, so a file refused here still protects its values.
pub fn gather(
    settings: &ApiKeysSettings,
    ctx: &Context<'_>,
    reader: &dyn Reader,
) -> Gathered<Inputs> {
    let mut inputs = Inputs::default();
    let mut problems = Vec::new();
    let mut protected = Protected::default();
    let marked: Vec<&str> = settings.gate.iter().map(|e| e.variable.as_str()).collect();
    if settings.craze_providers {
        match read_setting_file(
            ctx,
            reader,
            &format!("~/{CRAZE_PROVIDERS}"),
            MAX_FILE_BYTES,
            "~/.craze/native/providers.toml",
        ) {
            Ok(f) => inputs.craze_providers = Some(f.bytes),
            Err(e) => problems.extend(e.problems),
        }
    }
    for (i, path) in settings.env_files.iter().enumerate() {
        let what = format!("api-keys.env_files[{i}]");
        let f = match read_setting_file(ctx, reader, path, MAX_FILE_BYTES, &what) {
            Ok(f) => f,
            Err(e) => {
                // Not read here (the budget out, or a failure): `protect`
                // reads it again, past the budget, and in one assembly a
                // failure is the same failure.
                problems.extend(
                    e.problems
                        .into_iter()
                        .map(|p| p.leaving_marks_unread(!marked.is_empty())),
                );
                continue;
            }
        };
        protect_marked(&f.bytes, &marked, &mut protected);
        if f.bytes.len() > MAX_ENV_FILE_BYTES {
            problems.push(ProblemDraft::new(
                ProblemCode::Unreadable,
                format!("{what} is too large to deliver"),
            ));
            continue;
        }
        if !f.owner_only() {
            problems.push(ProblemDraft::new(
                ProblemCode::Unreadable,
                format!("{what} can be read by others; set its mode to 0600"),
            ));
            continue;
        }
        let Ok(text) = std::str::from_utf8(&f.bytes) else {
            problems.push(ProblemDraft::new(
                ProblemCode::Unreadable,
                format!("{what} is not UTF-8 text"),
            ));
            continue;
        };
        parse_env_file(i, text, &mut inputs.env, &mut problems);
    }
    Gathered {
        inputs: Some(inputs),
        problems,
        protected,
    }
}

/// The items `inputs` make: craze's file first, then one env item per
/// variable. Each variable and value is held to the env rules where the
/// answer is assembled, as every env item is.
pub fn build(inputs: &Inputs, _ctx: &Context<'_>) -> Contribution {
    let craze = inputs
        .craze_providers
        .as_deref()
        .map(|b| file_draft(CRAZE_ITEM, Base::Home, CRAZE_PROVIDERS, Mode::M0600, b));
    let env = inputs
        .env
        .iter()
        .map(|e| env_draft(&e.name, &e.variable, &e.value));
    Contribution {
        items: craze.into_iter().chain(env).collect(),
        ..Contribution::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn protected_by(text: &[u8], variable: &str) -> Vec<String> {
        let mut p = Protected::default();
        protect_marked(text, &[variable], &mut p);
        p.values().to_vec()
    }

    /// Branch review (neon 3): the shapes dotenv readers take a value out
    /// of. Each line's bare key is protected, though the binder binds none
    /// of them as the bare key (a byte order mark breaks the name; a comment,
    /// a `;` or quotes stay in the value it binds).
    #[test]
    fn every_dotenv_shape_protects_the_bare_value() {
        const K: &str = "sk-ant-SENTINELshape-0001";
        for line in [
            format!("\u{feff}ANTHROPIC_API_KEY={K}\n"),
            format!("\u{feff}export ANTHROPIC_API_KEY=\"{K}\"\r\n"),
            format!("ANTHROPIC_API_KEY=\"{K}\" # prod"),
            format!("ANTHROPIC_API_KEY='{K}'\t# prod"),
            format!("ANTHROPIC_API_KEY={K} # prod"),
            format!("ANTHROPIC_API_KEY={K}\t#prod"),
            format!("ANTHROPIC_API_KEY={K}#prod"),
            format!("export ANTHROPIC_API_KEY=\"{K}\";"),
            format!("export ANTHROPIC_API_KEY={K};"),
            format!("export ANTHROPIC_API_KEY='{K}' ; # c"),
            format!("ANTHROPIC_API_KEY = `{K}`"),
            format!("ANTHROPIC_API_KEY=\"{K}"),
            format!("ANTHROPIC_API_KEY: {K}"),
            format!("ANTHROPIC_API_KEY: \"{K}\" # c"),
            format!("  export\tANTHROPIC_API_KEY=\"{K}\"  "),
            // Round 4, R5: lone `\r` line ends, and a quoted key.
            format!("OTHER=x\rANTHROPIC_API_KEY={K}\rMORE=y"),
            format!("# old mac\rANTHROPIC_API_KEY=\"{K}\" # prod\r"),
            format!("\"ANTHROPIC_API_KEY\"={K}"),
            format!("export 'ANTHROPIC_API_KEY'=\"{K}\";"),
            format!("\u{feff}\"ANTHROPIC_API_KEY\": {K}"),
        ] {
            let p = protected_by(line.as_bytes(), "ANTHROPIC_API_KEY");
            assert!(p.iter().any(|v| v == K), "{line:?}: {}", p.len());
        }
        // A value with an escaped quote: as written, and as a reader
        // unescapes it.
        let p = protected_by(
            br#"ANTHROPIC_API_KEY="sk-a\"b-SENTINEL" # c"#,
            "ANTHROPIC_API_KEY",
        );
        for v in [r#"sk-a\"b-SENTINEL"#, r#"sk-a"b-SENTINEL"#] {
            assert!(p.iter().any(|x| x == v), "{v}");
        }
        // Another variable's line protects nothing.
        assert!(protected_by(
            format!("OTHER_KEY=\"{K}\" # c").as_bytes(),
            "ANTHROPIC_API_KEY"
        )
        .is_empty());
    }

    /// The binder and the protector agree: every value the binder binds
    /// from a line is protected by that line, whatever its shape.
    #[test]
    fn whatever_the_binder_binds_is_protected() {
        let lines = [
            "K1=plain-value-0001",
            "K1=\"quoted value\" # comment",
            "K1='single' ;",
            "K1=a=b=c",
            "K1=has#hash",
            "K1=x # y",
            "K1=`tick`",
            "K1=\\\"esc\\\"",
            "K1=v;",
            "K1= lead",
            "K1=trail ",
            "K1=caf\u{e9}-\u{1f511}",
            "K1=:colon",
            "K1=\"unclosed",
            // Round 4, R5: line ends and a quoted key.
            "K1=crlf\r",
            "K1=cr\rK2=next",
            "\"K1\"=quoted-key",
        ];
        let mut bound = 0;
        for line in lines {
            let (mut env, mut problems) = (Vec::new(), Vec::new());
            parse_env_file(0, line, &mut env, &mut problems);
            let p = protected_by(line.as_bytes(), "K1");
            for e in &env {
                assert_eq!(e.variable, "K1");
                assert!(p.contains(&e.value), "{line:?}");
                bound += 1;
            }
        }
        // Refused: the two with a space at an edge, a value holding a lone
        // `\r` and a quoted name.
        assert_eq!(bound, lines.len() - 4);
    }

    #[test]
    fn debug_carries_no_value() {
        let i = Inputs {
            craze_providers: Some(b"SENTINEL-craze".to_vec()),
            env: vec![EnvInput {
                name: "api-keys.k".into(),
                variable: "K".into(),
                value: "SENTINEL-value".into(),
            }],
        };
        let shown = format!("{i:?}");
        assert!(!shown.contains("SENTINEL"), "{shown}");
        assert!(
            shown.contains("K") && shown.contains("<14 bytes>"),
            "{shown}"
        );
    }
}
