//! The substitution (contract v3, "Substitution and the leftover rule"), as
//! `internal/delivery/substitute.go` does it: each substituted text (a file
//! item's decoded content, an env item's value) is read once from its first
//! byte, every gate value replaced where it starts by its credential's
//! placeholder; the leftover rule then reads the result with each
//! placeholder put there as its fixed part as written and its random part
//! as one separator byte, a file's content also as the answer carried it,
//! and refuses a text in which the substitution broke an occurrence.

use base64::Engine as _;

use crate::gate::views_of;
use crate::limits::PLACEHOLDER_PREFIX;

/// What the leftover rule reads in the place of a placeholder's random
/// part: a byte in no gate value and in none of a value's forms, so the
/// random characters never complete or split a value. The fixed part
/// (`shedgate_`) is read as written: it is in the shed whatever the random
/// part, so a value it completes is refused.
pub(crate) const SEPARATOR: u8 = 0x00;

/// One text after the substitution.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Substituted {
    /// The text with every value replaced, in one pass.
    pub out: Vec<u8>,
    /// `out` as the leftover rule reads it: each placeholder put there is
    /// its fixed part as written and then the one byte [`SEPARATOR`].
    pub scan: Vec<u8>,
    /// For a file's content (asked for), the content as the answer carried
    /// it: the padded standard base64 of the bytes before the substitution
    /// (under the strict decoding the only text that decodes to them), each
    /// 4-character group that encodes a byte of a replaced occurrence read
    /// as the one byte [`SEPARATOR`]. Empty when not asked for.
    pub sent: Vec<u8>,
    /// The leftover rule refuses the text whatever else it holds: an
    /// occurrence of a value as written shares a byte with another
    /// occurrence (of a value as written, or of any value in any form in any
    /// view) without being exactly its bytes, so the substitution broke it;
    /// or, found on the way, an occurrence of a value in a form or view the
    /// substitution left alone.
    pub broken: bool,
}

/// `t` with each of `creds`' values (`(value, placeholder)`) substituted;
/// `forms` are each value's forms ([`crate::gate::forms_of`]), in `creds`'
/// order; `sent` asks for the text as the answer carried it (a file's
/// content).
///
/// - Every occurrence of every value as written is found, stepping one byte
///   at a time. Two values starting at one byte (one inside the other,
///   refused first as `gate_nested_value`) is broken.
/// - Two occurrences sharing a byte (two values overlapping, or one value
///   overlapping itself) is broken.
/// - The text is read once from its first byte: where a value starts it is
///   replaced and the reading goes on after it; an occurrence starting
///   inside a replaced one is not replaced, and a placeholder is never read
///   again, so the result does not depend on `creds`' order.
/// - When none of them overlap, the occurrences of every value in every
///   form, in every view of `t`, are found, each as the bytes of `t` it was
///   read from, until one is not exactly an occurrence of a value as
///   written ([`form_broken`]).
pub(crate) fn substitute_text(
    t: &[u8],
    creds: &[(&[u8], &[u8])],
    forms: &[Vec<Vec<u8>>],
    sent: bool,
) -> Substituted {
    // Each byte's value starting there, as its index + 1 (0: none).
    let mut starts: Vec<u16> = Vec::new();
    let mut broken = false;
    for (ci, (value, _)) in creds.iter().enumerate() {
        let tag = u16::try_from(ci + 1).expect("at most 64 gate credentials");
        each_index(t, value, |s| {
            if starts.is_empty() {
                starts = vec![0; t.len()];
            }
            if starts[s] != 0 {
                broken = true;
            } else {
                starts[s] = tag;
            }
            true
        });
    }
    if starts.is_empty() {
        return Substituted {
            out: t.to_vec(),
            scan: t.to_vec(),
            sent: if sent {
                base64::engine::general_purpose::STANDARD
                    .encode(t)
                    .into_bytes()
            } else {
                Vec::new()
            },
            broken: false,
        };
    }
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut who: Vec<usize> = Vec::new();
    let mut reach = 0;
    for (p, &tag) in starts.iter().enumerate() {
        if tag == 0 {
            continue;
        }
        let ci = usize::from(tag) - 1;
        let e = p + creds[ci].0.len();
        if p < reach {
            broken = true;
        }
        reach = reach.max(e);
        spans.push((p, e));
        who.push(ci);
    }
    let mut out = Vec::with_capacity(t.len());
    let mut scan = Vec::with_capacity(t.len());
    let mut last = 0;
    for (&(s, e), &ci) in spans.iter().zip(&who) {
        if s < last {
            continue;
        }
        out.extend_from_slice(&t[last..s]);
        out.extend_from_slice(creds[ci].1);
        scan.extend_from_slice(&t[last..s]);
        scan.extend_from_slice(PLACEHOLDER_PREFIX.as_bytes());
        scan.push(SEPARATOR);
        last = e;
    }
    out.extend_from_slice(&t[last..]);
    scan.extend_from_slice(&t[last..]);
    if !broken {
        broken = form_broken(t, &spans, forms);
    }
    let sent = if sent {
        sent_reading(t, &spans)
    } else {
        Vec::new()
    };
    Substituted {
        out,
        scan,
        sent,
        broken,
    }
}

/// `t`'s padded standard base64 with each 4-character group that encodes a
/// byte of one of `spans` read as the one byte [`SEPARATOR`].
fn sent_reading(t: &[u8], spans: &[(usize, usize)]) -> Vec<u8> {
    let enc = base64::engine::general_purpose::STANDARD.encode(t);
    let mut out = Vec::with_capacity(enc.len());
    let mut k = 0;
    for (g, group) in enc.as_bytes().chunks(4).enumerate() {
        let (lo, hi) = (g * 3, g * 3 + 3);
        while k < spans.len() && spans[k].1 <= lo {
            k += 1;
        }
        if k < spans.len() && spans[k].0 < hi {
            out.push(SEPARATOR);
        } else {
            out.extend_from_slice(group);
        }
    }
    out
}

/// Whether an occurrence of any value in any form, in any view of `t`, is
/// not exactly the bytes of one of `spans` (the occurrences of the values
/// as written, disjoint and in order), taken as the bytes of `t` it was
/// read from. One that shares a byte with a span is broken by the
/// substitution; one clear of every span is a value the substitution
/// leaves, which the leftover rule refuses at the same place anyway. Either
/// way the text is refused, so the search stops at the first.
fn form_broken(t: &[u8], spans: &[(usize, usize)], forms: &[Vec<Vec<u8>>]) -> bool {
    for view in views_of(t, true) {
        for fs in forms {
            for (k, f) in fs.iter().enumerate() {
                if k == 0 && !view.decoded {
                    // The values as written in `t` as it is: the spans
                    // themselves, checked already.
                    continue;
                }
                let mut found = false;
                each_index(&view.text, f, |s| {
                    let (a, b) = view.source(s, s + f.len());
                    // The first span ending after `a`: the only one [a, b)
                    // can be exactly.
                    let i = spans.partition_point(|&(_, end)| end <= a);
                    if spans.get(i) == Some(&(a, b)) {
                        return true;
                    }
                    found = true;
                    false
                });
                if found {
                    return true;
                }
            }
        }
    }
    false
}

/// Calls `f` with the start of every occurrence of `pat` in `s`, stepping
/// one byte at a time (so overlapping occurrences are all found), until `f`
/// returns false.
fn each_index(s: &[u8], pat: &[u8], mut f: impl FnMut(usize) -> bool) {
    if pat.is_empty() || s.len() < pat.len() {
        return;
    }
    let first = pat[0];
    let last_start = s.len() - pat.len();
    let mut i = 0;
    while i <= last_start {
        let Some(p) = s[i..=last_start].iter().position(|&c| c == first) else {
            return;
        };
        let at = i + p;
        if &s[at..at + pat.len()] == pat && !f(at) {
            return;
        }
        i = at + 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::forms_of;

    const P1: &[u8] = b"shedgate_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const P2: &[u8] = b"shedgate_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn run(t: &str, values: &[&str]) -> Substituted {
        let ps = [P1, P2];
        let creds: Vec<(&[u8], &[u8])> = values
            .iter()
            .zip(ps)
            .map(|(v, p)| (v.as_bytes(), p))
            .collect();
        let forms: Vec<Vec<Vec<u8>>> = values.iter().map(|v| forms_of(v.as_bytes())).collect();
        substitute_text(t.as_bytes(), &creds, &forms, true)
    }

    fn text(b: &[u8]) -> String {
        String::from_utf8(b.to_vec()).unwrap()
    }

    #[test]
    fn each_occurrence_is_replaced_in_one_pass() {
        let s = run(
            "a=VALUE-one-0000000;b=VALUE-one-0000000",
            &["VALUE-one-0000000"],
        );
        assert!(!s.broken);
        let p = text(P1);
        assert_eq!(text(&s.out), format!("a={p};b={p}"));
        assert_eq!(s.scan, b"a=shedgate_\0;b=shedgate_\0");
        let none = run("nothing here", &["VALUE-one-0000000"]);
        assert_eq!(
            (none.out.as_slice(), none.broken),
            (&b"nothing here"[..], false)
        );
        assert_eq!(none.scan, none.out);
    }

    /// The result does not depend on the credentials' order, and a
    /// placeholder written in is never read again; its fixed part is read
    /// as written (a value it completes is in the shed), its random part as
    /// one separator byte (it completes nothing).
    #[test]
    fn the_order_of_the_credentials_changes_nothing() {
        let t = "Fixture-Prefix-Fixture-Order-0001";
        let a = run(t, &["Fixture-Order-0001", "Fixture-Prefix-shedgate"]);
        let b = run(t, &["Fixture-Prefix-shedgate", "Fixture-Order-0001"]);
        assert!(!a.broken && !b.broken);
        assert_eq!(a.scan, b"Fixture-Prefix-shedgate_\0");
        assert_eq!(a.scan, b.scan);
        assert!(crate::gate::holds_value(
            &a.scan,
            b"Fixture-Prefix-shedgate"
        ));
        // P1 ends in `a`: the random part never completes a value.
        let c = run(
            "Fixture-Order-0001aaaaaaaaaaaaaaaaaaa",
            &["Fixture-Order-0001"],
        );
        assert!(text(&c.out).contains(&"a".repeat(40)));
        assert!(!crate::gate::holds_value(
            &c.scan,
            "a".repeat(20).as_bytes()
        ));
    }

    #[test]
    fn overlapping_occurrences_are_broken() {
        // Two values, the end of one the start of the other, either order.
        let t = "Fixture-One-0000AAAAFixture-Two-2222";
        assert!(run(t, &["Fixture-One-0000AAAA", "AAAAFixture-Two-2222"]).broken);
        assert!(run(t, &["AAAAFixture-Two-2222", "Fixture-One-0000AAAA"]).broken);
        // One value overlapping itself.
        assert!(
            run(
                "XYZ-Fixture-0000XYZ-Fixture-0000XYZ",
                &["XYZ-Fixture-0000XYZ"]
            )
            .broken
        );
        // Side by side is not overlapping.
        let s = run(
            "Fixture-One-0000AAAAAAAAFixture-Two-2222",
            &["Fixture-One-0000AAAA", "AAAAFixture-Two-2222"],
        );
        assert!(!s.broken);
        assert_eq!(s.scan, b"shedgate_\0shedgate_\0");
    }

    #[test]
    fn an_overlap_with_a_form_in_a_view_is_broken() {
        // A value as written whose last four bytes begin another's hex.
        assert!(
            run(
                "Fixture-One-0000466978747572652d54776f2d32323232",
                &["Fixture-One-00004669", "Fixture-Two-2222"],
            )
            .broken
        );
        // The second value, its first byte after the overlap escaped: the
        // two overlap in the percent view.
        assert!(
            run(
                "Fixture-One-0000AAAA%46ixture-Two-2222",
                &["Fixture-One-0000AAAA", "AAAAFixture-Two-2222"],
            )
            .broken
        );
        // The same in the JSON view.
        assert!(
            run(
                "Fixture-One-0000AAAA\\u0046ixture-Two-2222",
                &["Fixture-One-0000AAAA", "AAAAFixture-Two-2222"],
            )
            .broken
        );
        // A value as written, read again in a decoded view at exactly its
        // own bytes, is not an overlap.
        let s = run("x%41 Fixture-One-0000AAAA \\/", &["Fixture-One-0000AAAA"]);
        assert!(!s.broken);
        assert_eq!(s.scan, b"x%41 shedgate_\0 \\/");
        // A form clear of every occurrence as written: a value the
        // substitution leaves, refused at the same place.
        let hex: String = "Fixture-One-0000AAAA"
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(
            run(
                &format!("Fixture-One-0000AAAA {hex}"),
                &["Fixture-One-0000AAAA"]
            )
            .broken
        );
    }

    /// A file's content as the answer carried it: the base64 of the bytes
    /// before the substitution, each group holding a byte of a replaced
    /// occurrence read as one separator byte, whatever the occurrence's
    /// length; a group of other bytes is kept, at its own alignment.
    #[test]
    fn the_content_is_read_as_the_answer_carried_it() {
        use base64::Engine as _;
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let key = "Fixture-raw-key-00001";
        // A value of 20, 21 and 22 bytes, led so that `key` starts a group of
        // the carried text (the fixtures `gate-content-base64-after-a-value-*`).
        for (lead, one) in [
            ("", "Fixture-B64-One-0000"),
            ("kk", "Fixture-B64-One-00000"),
            ("k", "Fixture-B64-One-000000"),
        ] {
            let t = format!("{lead}{one}\n{key}");
            let s = run(&t, &[one]);
            assert!(!s.broken);
            // Each group holding a byte of the value (the last may hold the
            // line break too) is one separator; the rest is the carried text.
            let enc = b64(t.as_bytes());
            let first_clear = (lead.len() + one.len()).div_ceil(3);
            let mut want = vec![SEPARATOR; first_clear];
            want.extend_from_slice(&enc.as_bytes()[4 * first_clear..]);
            assert_eq!(s.sent, want, "{one}");
            assert!(crate::gate::holds_value(
                &s.sent,
                b64(key.as_bytes()).as_bytes()
            ));
        }
        // Nothing replaced: the carried text itself.
        let none = run("nothing here", &["Fixture-B64-One-0000"]);
        assert_eq!(none.sent, b64(b"nothing here").into_bytes());
    }

    #[test]
    fn views_map_back_to_their_escapes() {
        let views = views_of(b"a%41\\u00e9\\ud83d\\ude00\\/\\ud800z", true);
        let json = views
            .iter()
            .find(|v| v.decoded && v.text.contains(&0xc3))
            .unwrap();
        // The two bytes of e-acute come from the six of its escape.
        let at = json.text.iter().position(|&c| c == 0xc3).unwrap();
        assert_eq!(json.source(at, at + 2), (4, 10));
        // The pair is one character from twelve bytes; `\/` from two.
        let at = json.text.iter().position(|&c| c == 0xf0).unwrap();
        assert_eq!(json.source(at, at + 4), (10, 22));
        assert_eq!(json.source(at + 4, at + 5), (22, 24));
        // A lone half is kept, each byte its own.
        assert_eq!(json.source(at + 5, at + 11), (24, 30));
        let pct = views
            .iter()
            .find(|v| v.decoded && v.text[1] == b'A')
            .unwrap();
        assert_eq!(pct.source(1, 2), (1, 4));
        assert_eq!(views[0].source(3, 5), (3, 5));
    }
}
