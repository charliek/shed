//! A bootstrap bundle's top level, read as the Go SDK reads it (`sdk/bootstrap`
//! `decodeBundle`, `topLevelFields`, `foldKey`), before any field is decoded into its
//! type: one JSON object followed by nothing; a field named twice, its names compared
//! without regard to case, is malformed; and the mode decides first. Both Rust decoders
//! (`shed-source`'s `decode_bundle`, [`crate::token`]'s bundle parses) start here.

use std::collections::HashMap;
use std::sync::LazyLock;

use serde::de::{Deserializer as _, MapAccess, Visitor};
use serde_json::value::RawValue;
use serde_json::{Map, Value};

use crate::token::{bundle_mode_refusal, BUNDLE_AUTH_MODE_MTLS};

/// The refusal of a bundle that names a field twice (Go `errFieldTwice`, without its
/// package prefix). No name or value is shown.
pub const FIELD_TWICE: &str = "the bootstrap bundle names a field twice; it is malformed";

/// Why a bundle was refused before any of its fields was decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Not one JSON object followed by nothing.
    Malformed,
    /// A field named twice, in any case ([`FIELD_TWICE`]).
    FieldTwice,
    /// Any mode but `mtls`, or an `mtls` bundle carrying a bearer token: §2's text
    /// (Go `BundleModeError`).
    Mode(String),
}

/// A bundle's top-level fields, keyed by [`fold_key`] of their names.
#[derive(Debug)]
pub struct Fields(Map<String, Value>);

impl Fields {
    /// The field named `name`, in any case (Go's `encoding/json` matches a field so).
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.0.get(&fold_key(name))
    }
}

/// Read `out` as Go `decodeBundle` does, in its order: one JSON object followed by
/// nothing, no field named twice in any case, then the mode, read from the raw object:
/// anything but `mtls` (absent and `null` shown as no mode, a value that is not a string
/// as its JSON text), and an `mtls` bundle whose `token` or `token_id` holds anything
/// but `null` or `""`, is [`Refusal::Mode`].
pub fn read(out: &[u8]) -> Result<Fields, Refusal> {
    let mut twice = false;
    let mut de = serde_json::Deserializer::from_slice(out);
    let walked = de.deserialize_map(Walk { twice: &mut twice });
    if twice {
        return Err(Refusal::FieldTwice);
    }
    let raw = walked.map_err(|_| Refusal::Malformed)?;
    de.end().map_err(|_| Refusal::Malformed)?;

    let mode = raw_mode(raw.get(&fold_key("auth_mode")).map(|v| &**v));
    if mode != BUNDLE_AUTH_MODE_MTLS {
        return Err(Refusal::Mode(bundle_mode_refusal(Some(&mode))));
    }
    let set = |name: &str| {
        raw.get(&fold_key(name))
            .is_some_and(|v| !matches!(v.get(), "null" | "\"\""))
    };
    if set("token") || set("token_id") {
        return Err(Refusal::Mode(crate::token::bundle_token_refusal()));
    }
    let mut fields = Map::new();
    for (k, v) in raw {
        let v = serde_json::from_str(v.get()).map_err(|_| Refusal::Malformed)?;
        fields.insert(k, v);
    }
    Ok(Fields(fields))
}

/// Walks one object's fields, keeping each raw value under its name's fold key; sets
/// `twice` at the first name met again.
struct Walk<'a> {
    twice: &'a mut bool,
}

impl<'de> Visitor<'de> for Walk<'_> {
    type Value = HashMap<String, Box<RawValue>>;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("one JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Self::Value, A::Error> {
        let mut fields = HashMap::new();
        while let Some(name) = m.next_key::<String>()? {
            let v: Box<RawValue> = m.next_value()?;
            if fields.insert(fold_key(&name), v).is_some() {
                *self.twice = true;
                return Err(serde::de::Error::custom(FIELD_TWICE));
            }
        }
        Ok(fields)
    }
}

/// The most of a mode that is not a string shown (Go `maxShownMode`).
const MAX_SHOWN_MODE: usize = 32;

/// The mode a bundle names (Go `rawMode`): its string, `""` for absent or `null`, or the
/// JSON text of any other value, cut to [`MAX_SHOWN_MODE`] bytes (at a character
/// boundary, where Go cuts the byte).
fn raw_mode(v: Option<&RawValue>) -> String {
    let Some(v) = v else {
        return String::new();
    };
    if let Ok(s) = serde_json::from_str::<Option<String>>(v.get()) {
        return s.unwrap_or_default();
    }
    let text = v.get();
    if text.len() <= MAX_SHOWN_MODE {
        return text.to_string();
    }
    let cut = (0..=MAX_SHOWN_MODE)
        .rev()
        .find(|&i| text.is_char_boundary(i))
        .unwrap_or(0);
    format!("{}...", &text[..cut])
}

/// `name` with every character replaced by the least one in its simple case-folding
/// orbit (Go `foldKey`): two names are equal under it exactly when Go's
/// `strings.EqualFold` says so.
pub fn fold_key(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            'a'..='z' => c.to_ascii_uppercase(),
            c if c.is_ascii() => c,
            c => FOLDS.get(&c).copied().unwrap_or(c),
        })
        .collect()
}

/// Every character whose fold key is not itself. Unicode's simple case folding joins a
/// character with its one-character lower and upper case, both ways; Rust's case
/// tables differ from it at four places, set here: the dotless `ı` folds with nothing,
/// and three pairs fold whose upper case is more than one character. Checked against Go's
/// `unicode.SimpleFold` for every character (Unicode 17).
static FOLDS: LazyLock<HashMap<char, char>> = LazyLock::new(|| {
    fn root(p: &HashMap<char, char>, mut c: char) -> char {
        while let Some(&n) = p.get(&c) {
            c = n;
        }
        c
    }
    fn join(p: &mut HashMap<char, char>, a: char, b: char) {
        let (ra, rb) = (root(p, a), root(p, b));
        if ra != rb {
            p.insert(ra.max(rb), ra.min(rb));
        }
    }
    fn single(mut it: impl Iterator<Item = char>) -> Option<char> {
        let c = it.next()?;
        it.next().is_none().then_some(c)
    }
    let mut p = HashMap::new();
    for c in (0..=0x10FFFF).filter_map(char::from_u32) {
        if c == '\u{131}' {
            continue;
        }
        for n in [single(c.to_lowercase()), single(c.to_uppercase())]
            .into_iter()
            .flatten()
        {
            join(&mut p, c, n);
        }
    }
    for (a, b) in [
        ('\u{390}', '\u{1fd3}'),
        ('\u{3b0}', '\u{1fe3}'),
        ('\u{fb05}', '\u{fb06}'),
    ] {
        join(&mut p, a, b);
    }
    p.keys().map(|&c| (c, root(&p, c))).collect()
});

#[cfg(test)]
mod tests {
    use super::*;

    /// Names fold as Go's `strings.EqualFold` compares them, Unicode included.
    #[test]
    fn names_fold_as_go_compares_them() {
        for (a, b) in [
            ("auth_mode", "AUTH_MODE"),
            ("Token", "tOKEN"),
            ("to\u{212a}en", "token"), // the Kelvin sign
            ("\u{17f}cope", "scope"),  // the long s
            ("\u{b5}", "\u{3bc}"),
            ("\u{345}", "\u{1fbe}"),
            ("\u{fb05}", "\u{fb06}"),
            ("\u{1fd3}", "\u{390}"),
        ] {
            assert_eq!(fold_key(a), fold_key(b), "{a:?} {b:?}");
        }
        for (a, b) in [("\u{131}", "i"), ("\u{130}", "i"), ("token_id", "tokenid")] {
            assert_ne!(fold_key(a), fold_key(b), "{a:?} {b:?}");
        }
    }
}
