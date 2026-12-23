//! Privacy before persistence — bounded fields and secret redaction applied to every event
//! and every extracted file body before it reaches the store.
//!
//! Every ingest path goes through here: `ledger::append` (CLI, Claude and zsh hooks, MCP,
//! integration adapters, system writers) and `index::index_file` (corpus text). Historical
//! rows are never rewritten, because append-only evidence that is edited after the fact is no
//! longer evidence; this module governs what is written from now on.

use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

use crate::error::{Error, Result};

/// Version of the redaction rules. Raising it makes `index::redact_projection` re-check every
/// stored file body, so a rule added later also reaches text indexed before it.
/// 2: the first published rule set; 3: header keys, cookie and sshpass rules, arrays and argv;
/// 4: `mysql -p<pw>`, `openssl -pass pass:<pw>` / `-k <pw>` and token-only URL userinfo;
/// 5: quoted OpenSSL forms, `'pass:<pw>'`, `pass:'<pw>'` and `-k '<pw>'`;
/// 6: an escaped quote inside a double-quoted value no longer ends it;
/// 7: meeting passcodes and IDs, credential parameters in URL queries, Luhn-valid card numbers and
///    checksum-valid labelled tax file numbers;
/// 8: a card number also needs an issuer prefix and length and must stand alone (not a path
///    segment, decimal or identifier); a URL credential value stops at a quote or bracket.
pub const RULES_VERSION: i64 = 8;

/// Largest payload accepted after redaction and truncation, in bytes.
pub const MAX_PAYLOAD_BYTES: usize = 65_536;
/// Longest single JSON string value kept; longer values are truncated with a marker.
pub const MAX_STRING_CHARS: usize = 8_000;
/// Longest `ref` link accepted.
pub const MAX_REF_CHARS: usize = 4_096;
/// Longest JSON object key kept.
pub const MAX_KEY_CHARS: usize = 128;

fn kind_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"^[a-z][a-z0-9_.-]{0,63}$").expect("kind pattern"))
}

fn source_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"^[a-z][a-z0-9-]{0,31}:[A-Za-z0-9._@+/-]{1,96}$").expect("source pattern")
    })
}

/// JSON object keys whose values are credentials: names containing a credential word, or a whole
/// key naming an authentication header. `session` is deliberately not a credential word: the
/// capture contract's `session` and `session_id` are harness identifiers, not secrets.
fn secret_key_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(
            r"(?i)(secret|token|password|passwd|passphrase|api[_-]?key|private[_-]?key|access[_-]?key|credential|cookie)|^(authorization|proxy-authorization|auth|x-api-key|x-auth-token)$",
        )
        .expect("secret key pattern")
    })
}

/// An argv element that announces a credential in the next element (`["--password", "…"]`).
fn secret_flag_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"(?i)^--?(password|passwd|passphrase|token|api-key|apikey|secret|client-secret|access-key)$")
            .expect("secret flag pattern")
    })
}

/// Every string leaf below a credential key becomes a marker; numbers and booleans stay.
fn redact_all(v: Value, report: &mut Report) -> Value {
    match v {
        Value::String(_) => {
            report.redactions += 1;
            Value::String("[REDACTED:field]".into())
        }
        Value::Array(items) => {
            Value::Array(items.into_iter().map(|i| redact_all(i, report)).collect())
        }
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (k, redact_all(v, report)))
                .collect(),
        ),
        other => other,
    }
}

/// One redaction rule: the lower-case literals of which at least one must occur for the pattern
/// to be able to match, the pattern, and its replacement (which keeps any captured prefix so the
/// redacted text still reads naturally: `Authorization: Bearer [REDACTED:auth]`).
struct Rule {
    triggers: &'static [&'static str],
    pattern: &'static str,
    replacement: &'static str,
}

/// Applied in order. Each pattern is compiled only when a capture contains one of its trigger
/// literals: compiling the whole set cost 23.7 ms per process, about half of a capture call
/// (measured on the author's workstation), while almost no capture contains a credential shape.
const RULES: &[Rule] = &[
    // PEM private keys, terminated or cut off by a length bound
    Rule {
        triggers: &["private key"],
        pattern: r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        replacement: "[REDACTED:private-key]",
    },
    Rule {
        triggers: &["private key"],
        pattern: r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*",
        replacement: "[REDACTED:private-key]",
    },
    // provider token shapes
    Rule {
        triggers: &["sk-ant-"],
        pattern: r"\bsk-ant-[A-Za-z0-9_-]{20,}",
        replacement: "[REDACTED:anthropic-key]",
    },
    Rule {
        triggers: &["sk-"],
        pattern: r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}",
        replacement: "[REDACTED:openai-key]",
    },
    Rule {
        triggers: &["gh"],
        pattern: r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b",
        replacement: "[REDACTED:github-token]",
    },
    Rule {
        triggers: &["github_pat_"],
        pattern: r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b",
        replacement: "[REDACTED:github-token]",
    },
    Rule {
        triggers: &["akia", "asia"],
        pattern: r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        replacement: "[REDACTED:aws-key-id]",
    },
    Rule {
        triggers: &["xox"],
        pattern: r"\bxox[abposr]-[A-Za-z0-9-]{10,}",
        replacement: "[REDACTED:slack-token]",
    },
    Rule {
        triggers: &["aiza"],
        pattern: r"\bAIza[0-9A-Za-z_-]{35}\b",
        replacement: "[REDACTED:google-key]",
    },
    Rule {
        triggers: &["eyj"],
        pattern: r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
        replacement: "[REDACTED:jwt]",
    },
    // credentials carried by syntax rather than shape: an Authorization header value of any
    // length, then a long bearer/token/basic word anywhere
    Rule {
        triggers: &["authorization"],
        pattern: r"(?i)\b(authorization:\s*(?:bearer|basic|token|digest)\s+)[A-Za-z0-9._~+/=-]+",
        replacement: "$1[REDACTED:auth]",
    },
    Rule {
        triggers: &["bearer", "token", "basic"],
        pattern: r"(?i)\b(bearer|token|basic)\s+[A-Za-z0-9._~+/=-]{16,}",
        replacement: "$1 [REDACTED:auth]",
    },
    Rule {
        triggers: &["cookie:"],
        pattern: r#"(?i)\b((?:set-)?cookie:\s*)[^\r\n"]+"#,
        replacement: "$1[REDACTED:cookie]",
    },
    Rule {
        triggers: &["sshpass"],
        pattern: r"(?i)(\bsshpass\s+-p\s*)\S+",
        replacement: "$1[REDACTED:flag]",
    },
    // MySQL-family clients take the password glued to `-p` (`-p<pw>`); a bare `-p` prompts and the
    // next word is the database, so only the glued form is a secret. `-P` (port) is never matched.
    Rule {
        triggers: &["mysql", "mariadb"],
        pattern: r#"((?i:\b(?:mysql|mariadb|mysqldump|mysqladmin|mysqlimport|mysqlcheck|mysqlshow|mariadb-dump)\b)[^\n|;&]*?\s-p)('[^']*'|"(?:[^"\\]|\\.)*"|[^\s'"]\S*)"#,
        replacement: "$1[REDACTED:flag]",
    },
    // OpenSSL `-pass/-passin/-passout pass:<pw>`: the whole argument may be quoted (`'pass:<pw>'`), or
    // only the value (`pass:'<two words>'`); `env:`, `file:`, `fd:` and `stdin` name a source, not a secret
    Rule {
        triggers: &["pass:"],
        pattern: r"(?i)(\s-pass(?:in|out)?\s+)'pass:[^']*'",
        replacement: "$1'pass:[REDACTED:flag]'",
    },
    Rule {
        triggers: &["pass:"],
        pattern: r#"(?i)(\s-pass(?:in|out)?\s+)"pass:(?:[^"\\]|\\.)*""#,
        replacement: "$1\"pass:[REDACTED:flag]\"",
    },
    Rule {
        triggers: &["pass:"],
        pattern: r#"(?i)(\s-pass(?:in|out)?\s+pass:)('[^']*'|"(?:[^"\\]|\\.)*"|[^\s'"]\S*)"#,
        replacement: "$1[REDACTED:flag]",
    },
    Rule {
        triggers: &["openssl"],
        pattern: r#"((?i:\bopenssl\b)[^\n|;&]*?\s-k\s+)('[^']*'|"(?:[^"\\]|\\.)*"|\S+)"#,
        replacement: "$1[REDACTED:flag]",
    },
    // the user part never starts a marker (`[`), so a second pass cannot re-split `[REDACTED:url-token]@`
    Rule {
        triggers: &["://"],
        pattern: r"(?i)\b([a-z][a-z0-9+.-]{1,20}://[^\s/:@\[]{1,64}):[^\s/@]{1,256}@",
        replacement: "$1:[REDACTED:url-password]@",
    },
    // Saved meeting invitations: passcode and meeting ID. A value that already
    // starts a marker (`[`) is left alone, so a second pass changes nothing.
    Rule {
        triggers: &["passcode", "pass code", "meeting password"],
        pattern: r"(?i)\b(pass ?code|meeting password)(\s*[:=]\s*)[^\s\[]\S{0,63}",
        replacement: "$1$2[REDACTED:passcode]",
    },
    Rule {
        triggers: &["meeting id"],
        pattern: r"(?i)\b(meeting id\s*[:=]?\s*)\d[\d ]{7,14}\d",
        replacement: "$1[REDACTED:meeting-id]",
    },
    // Credential parameters in a URL query (`?pwd=`, `&token=` …)
    Rule {
        triggers: &[
            "pwd=",
            "passcode=",
            "password=",
            "token=",
            "secret=",
            "sig=",
            "signature=",
            "api_key=",
            "apikey=",
        ],
        pattern: r#"(?i)([?&](?:pwd|passcode|password|token|access_token|auth_token|api_key|apikey|secret|client_secret|sig|signature)=)[^&#\s\[\]'"()<>]+"#,
        replacement: "$1[REDACTED:url-param]",
    },
    // A token used as the whole userinfo (`https://<token>@host`). Short user names such as `git@`
    // stay, and so do host names and URL-encoded e-mail addresses (`.` or `%`), which tokens never contain.
    Rule {
        triggers: &["://"],
        pattern: r"(?i)\b([a-z][a-z0-9+.-]{1,20}://)[A-Za-z0-9_~+-]{16,256}@",
        replacement: "$1[REDACTED:url-token]@",
    },
    Rule {
        triggers: &["--"],
        pattern: r#"(?i)(--(?:password|passwd|passphrase|token|api-key|apikey|secret|client-secret|access-key)(?:=|\s+))("(?:[^"\\]|\\.)*"|'[^']*'|\S+)"#,
        replacement: "$1[REDACTED:flag]",
    },
    Rule {
        triggers: &["-u"],
        pattern: r"(?i)(\s-u\s+[^\s:]{1,64}:)\S+",
        replacement: "$1[REDACTED:basic]",
    },
    Rule {
        triggers: &[
            "secret",
            "token",
            "password",
            "passwd",
            "passphrase",
            "key",
            "credential",
        ],
        pattern: r#"(?i)\b([A-Z0-9_.-]*(?:SECRET|TOKEN|PASSWORD|PASSWD|PASSPHRASE|API[_-]?KEY|APIKEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|CREDENTIAL)S?[A-Z0-9_.-]*)(\s*[=:]\s*)("(?:[^"\\\n]|\\.){1,512}"|'[^'\n]{1,512}'|[^\s"',;&|\[][^\s"',;&|]{0,511})"#,
        replacement: "$1$2[REDACTED:assignment]",
    },
];

fn compiled(i: usize) -> &'static Regex {
    static R: OnceLock<Vec<OnceLock<Regex>>> = OnceLock::new();
    let cells = R.get_or_init(|| RULES.iter().map(|_| OnceLock::new()).collect());
    cells[i].get_or_init(|| Regex::new(RULES[i].pattern).expect("redaction pattern"))
}

/// Redact secret-shaped text. Returns the redacted text and the number of replacements.
pub fn redact_text(input: &str) -> (String, usize) {
    let mut text = input.to_string();
    let mut lower = text.to_ascii_lowercase();
    let mut hits = 0;
    for (i, rule) in RULES.iter().enumerate() {
        if !rule.triggers.iter().any(|t| lower.contains(t)) {
            continue;
        }
        let re = compiled(i);
        let n = re.find_iter(&text).count();
        if n > 0 {
            hits += n;
            text = re.replace_all(&text, rule.replacement).into_owned();
            lower = text.to_ascii_lowercase();
        }
    }
    let (text, n) = redact_checked_numbers(text, &lower);
    (text, hits + n)
}

/// Numbers that only a checksum tells apart from ordinary digits: payment
/// card numbers (13–19 digits, optionally grouped by spaces or hyphens, Luhn-valid) and Australian
/// tax file numbers written after a `TFN` or `tax file number` label (9 digits, weighted mod 11).
fn redact_checked_numbers(text: String, lower: &str) -> (String, usize) {
    static CARD: OnceLock<Regex> = OnceLock::new();
    static TFN: OnceLock<Regex> = OnceLock::new();
    let mut hits = 0;
    let mut out = text;
    if has_digit_run(&out, 13) {
        let re =
            CARD.get_or_init(|| Regex::new(r"\b\d(?:[ -]?\d){12,18}\b").expect("card pattern"));
        let src = out.clone();
        out = re
            .replace_all(&out, |c: &regex::Captures| {
                let m = c.get(0).expect("match");
                let digits: Vec<u32> = c[0].chars().filter_map(|ch| ch.to_digit(10)).collect();
                // never inside a path segment, a decimal, a version or a longer identifier
                let before = src[..m.start()].chars().next_back();
                let after = src[m.end()..].chars().next();
                let embedded = before.is_some_and(|b| "./_:#@".contains(b))
                    || after.is_some_and(|a| "./_:@".contains(a) || a.is_alphanumeric());
                if !embedded
                    && card_brand(&digits)
                    && luhn(&digits)
                    && !digits.iter().all(|d| *d == digits[0])
                {
                    hits += 1;
                    "[REDACTED:card]".to_string()
                } else {
                    c[0].to_string()
                }
            })
            .into_owned();
    }
    if lower.contains("tfn") || lower.contains("tax file number") {
        let re = TFN.get_or_init(|| {
            // the gap after the label never crosses a marker (`[`, `]`): a second pass must not
            // reach past `[REDACTED:tfn]` to the next number, such as a payment reference
            Regex::new(
                r"(?i)(\b(?:tfn|tax file number)\b[^\d\n\[\]]{0,24})(\d{3}[ -]?\d{3}[ -]?\d{3})\b",
            )
            .expect("tfn pattern")
        });
        out = re
            .replace_all(&out, |c: &regex::Captures| {
                let digits: Vec<u32> = c[2].chars().filter_map(|ch| ch.to_digit(10)).collect();
                const W: [u32; 9] = [1, 4, 3, 7, 5, 8, 6, 9, 10];
                if digits.len() == 9
                    && digits.iter().zip(W).map(|(d, w)| d * w).sum::<u32>() % 11 == 0
                {
                    hits += 1;
                    format!("{}[REDACTED:tfn]", &c[1])
                } else {
                    c[0].to_string()
                }
            })
            .into_owned();
    }
    (out, hits)
}

/// An issuer prefix with a length that issuer uses: the Luhn check alone passes one ordinary
/// long number in ten, such as a timestamp or an identifier.
fn card_brand(d: &[u32]) -> bool {
    let n = d.len();
    let p = |k: usize| d.iter().take(k).fold(0u32, |a, x| a * 10 + x);
    match d.first() {
        Some(4) => matches!(n, 13 | 16 | 19),                // Visa
        Some(5) => (51..=55).contains(&p(2)) && n == 16,     // Mastercard
        Some(2) => (2221..=2720).contains(&p(4)) && n == 16, // Mastercard 2-series
        Some(3) => {
            ((p(2) == 34 || p(2) == 37) && n == 15)                                // Amex
            || ((3528..=3589).contains(&p(4)) && (16..=19).contains(&n))                  // JCB
            || ((p(2) == 36 || p(2) == 38 || (300..=305).contains(&p(3))) && n == 14)
        } // Diners
        Some(6) => {
            (p(4) == 6011 || p(2) == 65 || (644..=649).contains(&p(3))) && (16..=19).contains(&n)
        } // Discover
        _ => false,
    }
}

fn has_digit_run(s: &str, n: usize) -> bool {
    let mut run = 0;
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            run += 1;
            if run >= n {
                return true;
            }
        } else if ch != ' ' && ch != '-' {
            run = 0;
        }
    }
    false
}

fn luhn(digits: &[u32]) -> bool {
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, d)| {
            if i % 2 == 1 {
                let x = d * 2;
                if x > 9 {
                    x - 9
                } else {
                    x
                }
            } else {
                *d
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

fn truncate(s: String) -> (String, bool) {
    let total = s.chars().count();
    if total <= MAX_STRING_CHARS {
        return (s, false);
    }
    let kept: String = s.chars().take(MAX_STRING_CHARS).collect();
    (
        format!("{kept}…[truncated {} chars]", total - MAX_STRING_CHARS),
        true,
    )
}

/// What sanitising a payload changed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    pub redactions: usize,
    pub truncations: usize,
}

fn sanitize_value(v: Value, report: &mut Report) -> Value {
    match v {
        Value::String(s) => {
            let (s, n) = redact_text(&s);
            report.redactions += n;
            let (s, cut) = truncate(s);
            if cut {
                report.truncations += 1;
            }
            Value::String(s)
        }
        Value::Array(items) => {
            // argv form: a credential flag redacts the element after it; `sshpass -p <pw>`,
            // `openssl … -pass pass:<pw>` / `-k <pw>` likewise, and a MySQL-family `-p<pw>` in place
            let prog = items
                .first()
                .and_then(Value::as_str)
                .and_then(|s| s.rsplit('/').next())
                .unwrap_or("")
                .to_string();
            let sshpass = prog == "sshpass";
            let openssl = prog == "openssl";
            let mysql = matches!(
                prog.as_str(),
                "mysql"
                    | "mariadb"
                    | "mysqldump"
                    | "mysqladmin"
                    | "mysqlimport"
                    | "mysqlcheck"
                    | "mysqlshow"
                    | "mariadb-dump"
            );
            let mut out = Vec::with_capacity(items.len());
            let mut redact_next = false;
            for item in items {
                if redact_next {
                    redact_next = false;
                    if item.is_string() {
                        report.redactions += 1;
                        out.push(Value::String("[REDACTED:flag]".into()));
                        continue;
                    }
                }
                if let Some(s) = item.as_str() {
                    if mysql && s.starts_with("-p") && s.len() > 2 {
                        report.redactions += 1;
                        out.push(Value::String("-p[REDACTED:flag]".into()));
                        continue;
                    }
                    redact_next = secret_flag_re().is_match(s)
                        || (sshpass && s == "-p")
                        || (openssl && matches!(s, "-pass" | "-passin" | "-passout" | "-k"));
                }
                out.push(sanitize_value(item, report));
            }
            Value::Array(out)
        }
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| {
                    let key: String = k.chars().take(MAX_KEY_CHARS).collect();
                    let value = if secret_key_re().is_match(&key) {
                        redact_all(v, report)
                    } else {
                        sanitize_value(v, report)
                    };
                    (key, value)
                })
                .collect(),
        ),
        other => other,
    }
}

/// Sanitise a JSON payload string: redact, truncate long strings, bound the total size.
/// The original text is kept byte-for-byte when nothing needed changing.
pub fn sanitize_payload(raw: &str) -> Result<(String, Report)> {
    let value: Value = serde_json::from_str(raw)
        .map_err(|e| Error::Invalid(format!("payload must be valid JSON: {e}")))?;
    let mut report = Report::default();
    let clean = sanitize_value(value, &mut report);
    let out = if report == Report::default() {
        raw.to_string()
    } else {
        clean.to_string()
    };
    if out.len() > MAX_PAYLOAD_BYTES {
        return Err(Error::Invalid(format!(
            "payload is {} bytes after redaction; the limit is {MAX_PAYLOAD_BYTES}",
            out.len()
        )));
    }
    Ok((out, report))
}

/// Validate the identity fields of an event against the capture contract's bounds.
pub fn check_identity(kind: &str, source: &str) -> Result<()> {
    if !kind_re().is_match(kind) {
        return Err(Error::Invalid(format!(
            "kind must match [a-z][a-z0-9_.-]{{0,63}}, got {} chars",
            kind.chars().count()
        )));
    }
    if !source_re().is_match(source) {
        return Err(Error::Invalid(
            "source must be <class>:<name> (class [a-z][a-z0-9-]*, at most 32 characters; \
             name [A-Za-z0-9._@+/-], at most 96 characters)"
                .into(),
        ));
    }
    Ok(())
}

/// Validate and redact a `ref` link.
pub fn sanitize_ref(link: &str) -> Result<String> {
    if link.chars().any(|c| c.is_control()) {
        return Err(Error::Invalid(
            "ref must not contain control characters".into(),
        ));
    }
    if link.chars().count() > MAX_REF_CHARS {
        return Err(Error::Invalid(format!(
            "ref is longer than {MAX_REF_CHARS} characters"
        )));
    }
    Ok(redact_text(link).0)
}

#[cfg(test)]
mod tests {
    // Every credential-shaped string in these tests is a FAKE fixture (FIXTURE/FAKE/FIX markers),
    // never a real secret: the redaction rules need realistic shapes to prove themselves.
    use super::*;

    /// Synthetic, representative secrets — never real values; one per redaction rule.
    const SECRETS: &[(&str, &str)] = &[
        (
            "anthropic",
            "sk-ant-api03-FIXTUREfakeFIXTUREfakeFIXTUREfake0000",
        ),
        ("openai", "sk-proj-FIXTUREfakeFIXTUREfake000000"),
        ("github", "ghp_FIXTUREfakeFIXTUREfakeFIXTUREfake0000"),
        ("github-pat", "github_pat_FIXTUREfake0000000000000000000000"),
        ("aws-id", "AKIAFIXTUREFAKE00000"),
        ("slack", "xoxb-0000000000-FIXTUREfake"),
        ("google", "AIzaFIXTUREfakeFIXTUREfakeFIXTURE000000"),
        (
            "jwt",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaXh0dXJlIn0.FIXTUREfakeSignature00",
        ),
    ];

    #[test]
    fn provider_token_shapes_are_redacted_in_commands_and_prompts() {
        for (name, secret) in SECRETS {
            for wrapper in [
                format!("curl -H 'X: {secret}' https://example.invalid"),
                format!("my key is {secret} ok"),
            ] {
                let (out, hits) = redact_text(&wrapper);
                assert!(hits >= 1, "{name}: not redacted in {wrapper:?}");
                assert!(!out.contains(secret), "{name}: secret survived in {out:?}");
                assert!(out.contains("[REDACTED:"), "{name}: no marker in {out:?}");
            }
        }
    }

    #[test]
    fn syntactic_credentials_are_redacted_and_context_kept() {
        let cases = [
            ("curl -H 'Authorization: Bearer FIXTUREfakeTOKEN0000000000' x", "Bearer [REDACTED:auth]", "FIXTUREfakeTOKEN"),
            ("git clone https://user:FIXTUREpass99@example.invalid/r.git", "https://user:[REDACTED:url-password]@", "FIXTUREpass99"),
            ("export AWS_SECRET_ACCESS_KEY=FIXTUREfakeKEY000000000000000000000000000", "AWS_SECRET_ACCESS_KEY=[REDACTED:assignment]", "FIXTUREfakeKEY"),
            ("DB_PASSWORD='fixture pass' ./run", "DB_PASSWORD=[REDACTED:assignment]", "fixture pass"),
            ("mysql --password=FIXTUREpw db", "--password=[REDACTED:flag]", "FIXTUREpw"),
            ("tool --token FIXTUREtok db", "--token [REDACTED:flag]", "FIXTUREtok"),
            ("curl -u admin:FIXTUREbasic https://x", "-u admin:[REDACTED:basic]", "FIXTUREbasic"),
            ("curl -H 'Authorization: Bearer FIXshort9' x", "Authorization: Bearer [REDACTED:auth]", "FIXshort9"),
            ("curl -H 'Cookie: sid=FIXcookie1; x=y' u", "Cookie: [REDACTED:cookie]", "FIXcookie1"),
            ("sshpass -p FIXsshpw run", "sshpass -p [REDACTED:flag]", "FIXsshpw"),
            ("mysql -u root -pFIXmyPW1 db", "-p[REDACTED:flag]", "FIXmyPW1"),
            ("mysqldump -h h -p'FIX my pw' db", "-p[REDACTED:flag]", "FIX my pw"),
            ("openssl enc -aes-256-cbc -pass pass:FIXsslPW in", "pass:[REDACTED:flag]", "FIXsslPW"),
            ("openssl pkcs12 -passin pass:FIXin -passout pass:FIXout", "-passout pass:[REDACTED:flag]", "FIXin"),
            ("openssl enc -d -k FIXkpw -in x", "-k [REDACTED:flag]", "FIXkpw"),
            ("openssl enc -pass 'pass:FIXsq pw' -in x", "-pass 'pass:[REDACTED:flag]'", "FIXsq"),
            ("openssl enc -passin \"pass:FIXdq pw\" -in x", "-passin \"pass:[REDACTED:flag]\"", "FIXdq"),
            ("openssl enc -passout pass:'FIXvq two' -in x", "-passout pass:[REDACTED:flag]", "FIXvq"),
            ("openssl enc -pass pass:\"FIXvd two\" -in x", "-pass pass:[REDACTED:flag]", "FIXvd"),
            ("openssl enc -d -k 'FIXk two' -in x", "-k [REDACTED:flag]", "FIXk two"),
            ("openssl enc -d -k \"FIXkd two\" -in x", "-k [REDACTED:flag]", "FIXkd"),
            // meeting codes, cards and tax file numbers (fixture numbers: the published Visa test
            // number and a checksum-valid TFN shape, not real accounts)
            ("Passcode: FIXpc123", "Passcode: [REDACTED:passcode]", "FIXpc123"),
            ("Meeting ID: 812 3456 7890", "Meeting ID: [REDACTED:meeting-id]", "3456"),
            ("join https://zoom.example.invalid/j/1?pwd=FIXpwdQuery9", "?pwd=[REDACTED:url-param]", "FIXpwdQuery9"),
            ("href=\"https://x.invalid/a?token=FIXquoted\">", "?token=[REDACTED:url-param]\">", "FIXquoted"),
            ("card 4111 1111 1111 1111 exp", "card [REDACTED:card] exp", "4111 1111"),
            ("TFN: 123 456 782 lodged", "TFN: [REDACTED:tfn]", "456 782"),
            // the idempotency assertion below covers this: the reference must survive a second pass
            ("TFN 123 456 782, reference 123 456 782 0001", "reference 123 456 782 0001", "TFN 123"),
            // an escaped quote inside a double-quoted value does not end it
            ("openssl enc -pass \"pass:FIXesc\\\"cdFIXtail ef\" -in x", "\"pass:[REDACTED:flag]\"", "cdFIXtail"),
            ("openssl enc -pass pass:\"FIXe2\\\"zzFIXtail2 q\" -in x", "pass:[REDACTED:flag]", "zzFIXtail2"),
            ("mysql -p\"FIXm\\\"qFIXtail3 z\" db", "-p[REDACTED:flag]", "qFIXtail3"),
            ("DB_PASSWORD=\"FIXa\\\"bFIXtail4 c\" ./run", "DB_PASSWORD=[REDACTED:assignment]", "bFIXtail4"),
            ("git clone https://FIXTUREtoken0123456789@example.invalid/r.git", "https://[REDACTED:url-token]@", "FIXTUREtoken0123"),
            ("see https://x-oauth:FIXoauthPW@host/p", "[REDACTED:url-password]@", "FIXoauthPW"),
            ("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAFIXTURE\n-----END OPENSSH PRIVATE KEY-----", "[REDACTED:private-key]", "AAAAFIXTURE"),
            ("echo '-----BEGIN RSA PRIVATE KEY-----\nMIIFIXTURE cut off", "[REDACTED:private-key]", "MIIFIXTURE"),
        ];
        for (input, expect, secret) in cases {
            let (out, _) = redact_text(input);
            assert!(out.contains(expect), "{input:?} → {out:?}");
            assert!(!out.contains(secret), "{input:?} leaked in {out:?}");
            // capture redacts in the contract and again at append: a second pass must change nothing
            assert_eq!(
                redact_text(&out).0,
                out,
                "redaction is not idempotent for {input:?}"
            );
        }
    }

    #[test]
    fn ordinary_text_is_untouched() {
        for text in [
            "cargo test --workspace --locked --offline",
            "the token budget was 4,000 tokens",
            "sha256 9a820b9d58f5b94a3d795b4e121fc85898b579bc30d6aab25e136aa221b50a14",
            "tracker:event:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "git push https://example.invalid/repo.git",
            "BYPASS_CACHE=1 make",
            "/srv/projects/argus/tasks/260926-release.md",
            "mysql -u root -p appdb",
            "mysql -h db -P 3306 --protocol=tcp appdb",
            "git clone ssh://git@github.com/org/repo.git",
            "openssl x509 -in cert.pem -noout -text",
            "openssl enc -pass env:MYVAR -passin file:/etc/pw.txt -passout stdin",
            "codex plugin add argus@argus-local",
            "order 4111 1111 1111 1112 is not Luhn-valid",
            "TFN: 123 456 789 fails the checksum",
            "event_uid claude:abc:session.start:t1792446046719207138",
            // Luhn-valid but not cards: a 13-digit millisecond time, a path segment, a
            // decimal, and a long identifier with no issuer prefix
            "ts 1792446046717 ms",
            "/var/lib/argus/tmp/run-4111111111111111/x",
            "value 0.4111111111111111",
            "id 9999999999999999995",
            "https://platform.claude.com@attacker.invalid/settings/billing",
            "imap://someone%40example.invalid@imap.example.invalid",
        ] {
            let (out, hits) = redact_text(text);
            assert_eq!(hits, 0, "false positive on {text:?} → {out:?}");
            assert_eq!(out, text);
        }
    }

    #[test]
    fn payload_fields_strings_and_size_are_bounded() {
        let raw = format!(
            r#"{{"cmd":"export GITHUB_TOKEN={}","api_key":"plain","nested":{{"text":"{}"}},"n":7,"tokens":4000}}"#,
            "ghp_FIXTUREfakeFIXTUREfakeFIXTUREfake0000",
            "x".repeat(MAX_STRING_CHARS + 5)
        );
        let (out, report) = sanitize_payload(&raw).unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert!(!out.contains("ghp_FIXTURE"));
        assert_eq!(v["api_key"], "[REDACTED:field]");
        assert_eq!(v["n"], 7);
        assert_eq!(
            v["tokens"], 4000,
            "numbers under secret-like keys are not strings and stay"
        );
        assert!(v["nested"]["text"]
            .as_str()
            .unwrap()
            .ends_with("…[truncated 5 chars]"));
        assert!(report.redactions >= 2 && report.truncations == 1);
        let clean = r#"{"cmd":"ls -la","scope":"argus"}"#;
        assert_eq!(
            sanitize_payload(clean).unwrap().0,
            clean,
            "an unchanged payload keeps its bytes"
        );
        let huge = format!(
            r#"[{}]"#,
            vec![format!("\"{}\"", "y".repeat(7000)); 12].join(",")
        );
        assert!(matches!(sanitize_payload(&huge), Err(Error::Invalid(_))));
    }

    #[test]
    fn identity_and_ref_bounds() {
        for ok in [
            "hook:claude",
            "adapter:tracker",
            "ai:claude-opus-4.8",
            "human:operator",
            "system:argus-sync",
        ] {
            assert!(check_identity("cmd.run", ok).is_ok(), "{ok}");
        }
        for bad in [
            "claude",
            "hook:",
            "Hook:x",
            "hook:a b",
            "hook:x\n",
            &format!("hook:{}", "a".repeat(97)),
        ] {
            assert!(check_identity("cmd.run", bad).is_err(), "{bad:?}");
        }
        assert!(check_identity("Cmd.Run", "hook:x").is_err());
        assert!(check_identity(&"k".repeat(65), "hook:x").is_err());
        assert!(sanitize_ref("line\nbreak").is_err());
        assert!(sanitize_ref(&"p".repeat(MAX_REF_CHARS + 1)).is_err());
        assert_eq!(
            sanitize_ref("https://u:FIXTUREpw@example.invalid/x").unwrap(),
            "https://u:[REDACTED:url-password]@example.invalid/x"
        );
    }

    #[test]
    fn credential_keys_arrays_and_argv_are_redacted_and_session_ids_kept() {
        let raw = r#"{"headers":{"Authorization":"Basic FIXbasic1","Cookie":"sid=FIXck"},"secret":["FIXarr1",{"k":"FIXarr2"}],
            "argv":["dbclient","--password","FIXargv1","db"],"pw":["sshpass","-p","FIXssh2","run"],
            "session":"abcdef01","session_id":"abcdef0123","tokens":4000,"mkdir":["mkdir","-p","/tmp/x"]}"#;
        let (out, report) = sanitize_payload(raw).unwrap();
        for leak in [
            "FIXbasic1",
            "FIXck",
            "FIXarr1",
            "FIXarr2",
            "FIXargv1",
            "FIXssh2",
        ] {
            assert!(!out.contains(leak), "{leak} survived in {out}");
        }
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["session"], "abcdef01");
        assert_eq!(v["session_id"], "abcdef0123");
        assert_eq!(v["tokens"], 4000);
        assert_eq!(
            v["mkdir"][2], "/tmp/x",
            "a -p outside sshpass is not a credential flag"
        );
        let (out, _) = sanitize_payload(
            r#"{"a":["mysql","-uroot","-pFIXargvMy","db"],"b":["openssl","enc","-pass","pass:FIXargvSsl"],"c":["mysql","-p","db"]}"#,
        )
        .unwrap();
        assert!(
            !out.contains("FIXargvMy") && !out.contains("FIXargvSsl"),
            "{out}"
        );
        assert!(
            out.contains(r#"["mysql","-p","db"]"#),
            "a bare -p prompts; the database name stays: {out}"
        );
        assert!(report.redactions >= 6);
    }
}
