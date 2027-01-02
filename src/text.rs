//! Text that comes from the host, made safe to show and to store.
//!
//! - `sanitize` is the one function that every string of the host passes before the tool prints it.
//! - `unquote` reads what `printf %q` of bash writes (the rc sends the text of a command and a directory that way).
//! - `redact` is the list of secret shapes of the record format. No regular expression engine: each rule is code of its
//!   own, and the running time is linear in the text (a rule that fails at a place never looks at that place again).

use std::fmt::Write as _;

/// How many lines the result may have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lines {
    /// One line: line break and tab are made visible as well (a field of a table).
    One,
    /// Many lines: line break and tab stay.
    Many,
}

/// The characters that show nothing or reorder the line, as ranges of code points. This is the one table: `sanitize`
/// reads it, and a test reads the list `__shld_bad` of the start file of the shell and demands the same set.
/// The list of the spec is the part from U+200B to U+200F, U+202A to U+202E, U+2066 to U+2069 and U+FEFF; the rest is
/// what the start file cleans from the prompt in addition (the soft hyphen, the Arabic letter mark, the Mongolian vowel
/// separator, the line and paragraph separators, the word joiner and shapes, the interlinear annotations and the tags).
pub const INVISIBLE: &[(u32, u32)] = &[
    (0x00AD, 0x00AD),
    (0x061C, 0x061C),
    (0x180E, 0x180E),
    (0x200B, 0x200F),
    (0x2028, 0x202E),
    (0x2060, 0x206F),
    (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFB),
    (0xE0000, 0xE007F),
];

fn is_invisible(c: char) -> bool {
    let code = u32::from(c);
    INVISIBLE.iter().any(|(a, b)| (*a..=*b).contains(&code))
}

/// The text with every character that could act on a terminal or hide something shown as `\x..` or `\u{..}`: C0 and C1
/// controls (also DEL), and the characters of `INVISIBLE`. Line break and tab stay with `Lines::Many`.
pub fn sanitize(text: &str, lines: Lines) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\n' if lines == Lines::Many => out.push(c),
            '\t' if lines == Lines::Many => out.push(c),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 || (0x7f..=0x9f).contains(&u32::from(c)) => {
                let _ = write!(out, "\\x{:02x}", u32::from(c));
            }
            c if is_invisible(c) => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

// --- `printf %q`

/// What bash leaves as it is outside of quotes (and the bytes of a multi-byte character, which some locales leave).
fn is_plain(c: u8) -> bool {
    c >= 0x80 || c.is_ascii_alphanumeric() || b"%+,-./:=@^_~#".contains(&c)
}

/// One word as `printf %q` of bash writes it, decoded: a backslash before a character, `'...'`, and `$'...'` with
/// `\n \t \a \b \e \E \f \r \v \\ \' \" \?`, `\ooo` and `\xHH`. Anything else (a space, an unknown escape, an
/// unclosed quote) is not a word of `%q` and gives `None`.
pub fn unquote(word: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(word.len());
    let mut i = 0;
    while let Some(&c) = word.get(i) {
        match c {
            b'\\' => {
                let next = *word.get(i + 1)?;
                if next < 0x20 {
                    return None;
                }
                out.push(next);
                i += 2;
            }
            b'\'' => {
                let rest = word.get(i + 1..)?;
                let close = rest.iter().position(|b| *b == b'\'')?;
                out.extend_from_slice(rest.get(..close)?);
                i += close + 2;
            }
            b'$' if word.get(i + 1) == Some(&b'\'') => {
                i += 2;
                loop {
                    let c = *word.get(i)?;
                    match c {
                        b'\'' => {
                            i += 1;
                            break;
                        }
                        b'\\' => i += escape(word, i + 1, &mut out)?,
                        _ => {
                            out.push(c);
                            i += 1;
                        }
                    }
                }
            }
            c if is_plain(c) => {
                out.push(c);
                i += 1;
            }
            _ => return None,
        }
    }
    Some(out)
}

/// The escape after a backslash inside `$'...'`, starting at `at`: pushes the byte and gives the number of bytes used,
/// the backslash included.
fn escape(word: &[u8], at: usize, out: &mut Vec<u8>) -> Option<usize> {
    let c = *word.get(at)?;
    let simple = match c {
        b'n' => Some(b'\n'),
        b't' => Some(b'\t'),
        b'a' => Some(0x07),
        b'b' => Some(0x08),
        b'e' | b'E' => Some(0x1b),
        b'f' => Some(0x0c),
        b'r' => Some(b'\r'),
        b'v' => Some(0x0b),
        b'\\' | b'\'' | b'"' | b'?' => Some(c),
        _ => None,
    };
    if let Some(byte) = simple {
        out.push(byte);
        return Some(2);
    }
    let digits = |from: usize, max: usize, radix: u32| -> (u32, usize) {
        let mut value = 0u32;
        let mut n = 0;
        while n < max
            && let Some(d) = word
                .get(from + n)
                .and_then(|b| char::from(*b).to_digit(radix))
        {
            value = value * radix + d;
            n += 1;
        }
        (value, n)
    };
    if (b'0'..=b'7').contains(&c) {
        let (value, n) = digits(at, 3, 8);
        out.push((value & 0xff) as u8);
        return Some(1 + n);
    }
    if c == b'x' {
        let (value, n) = digits(at + 1, 2, 16);
        if n == 0 {
            return None;
        }
        out.push((value & 0xff) as u8);
        return Some(2 + n);
    }
    None
}

// --- redaction

/// Where a match of a rule stands: the part of the text from `from` to `to` is replaced.
struct Hit {
    from: usize,
    to: usize,
    rule: &'static str,
}

fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-')
}

/// The characters of a token of base64url form.
fn is_b64u(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')
}

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\r' | b'\n')
}

/// The length of the run of bytes from `from` that fit `class`.
fn run(b: &[u8], from: usize, class: impl Fn(u8) -> bool) -> usize {
    b.get(from..)
        .map_or(0, |rest| rest.iter().take_while(|c| class(**c)).count())
}

/// The first place of `needle` in `b` at or after `from`.
fn find(b: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    b.get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| from + p)
}

/// The end of a word of a shell that starts at `from`: up to a space or one of `;|&`, with quotes and backslashes
/// honoured. An unclosed quote runs to the end of the line.
fn word_end(b: &[u8], from: usize) -> usize {
    let mut i = from;
    while let Some(&c) = b.get(i) {
        match c {
            c if is_space(c) || matches!(c, b';' | b'|' | b'&') => break,
            b'\'' | b'"' => {
                let close = b
                    .get(i + 1..)
                    .and_then(|rest| rest.iter().position(|x| *x == c || *x == b'\n'));
                match close {
                    Some(p) if b.get(i + 1 + p) == Some(&c) => i += p + 2,
                    Some(p) => return i + 1 + p,
                    None => return b.len(),
                }
            }
            b'\\' => i += 2,
            _ => i += 1,
        }
    }
    i.min(b.len())
}

/// The rules for a token that starts at `i` (no character of the token before it).
fn token(b: &[u8], i: usize) -> Option<Hit> {
    let rest = b.get(i..)?;
    let after = |n: usize| i + n;
    // AWS access key id: four letters, sixteen capitals or digits.
    for prefix in [
        &b"AKIA"[..],
        b"ASIA",
        b"AGPA",
        b"AIDA",
        b"AROA",
        b"AIPA",
        b"ANPA",
        b"ANVA",
    ] {
        if rest.starts_with(prefix) {
            let n = run(rest, 4, |c| c.is_ascii_uppercase() || c.is_ascii_digit());
            let tail = rest.get(4 + n).copied();
            if n == 16 && !tail.is_some_and(|c| c.is_ascii_lowercase()) {
                return Some(Hit {
                    from: i,
                    to: after(20),
                    rule: "aws-key",
                });
            }
            return None;
        }
    }
    // GitHub: a prefix of four characters and 36 or more letters and digits, or `github_pat_`.
    for prefix in [&b"ghp_"[..], b"gho_", b"ghu_", b"ghs_", b"ghr_"] {
        if rest.starts_with(prefix) {
            let n = run(rest, 4, |c| c.is_ascii_alphanumeric());
            return (n >= 36).then(|| Hit {
                from: i,
                to: after(4 + n),
                rule: "github-token",
            });
        }
    }
    if rest.starts_with(b"github_pat_") {
        let n = run(rest, 11, is_b64u);
        return (n >= 22).then(|| Hit {
            from: i,
            to: after(11 + n),
            rule: "github-token",
        });
    }
    // Slack: `xox` and one of `abposr` and `-`, or `xapp-`, then ten or more letters, digits and dashes.
    let slack = if rest.starts_with(b"xox") && rest.get(4) == Some(&b'-') {
        rest.get(3).filter(|c| b"abposr".contains(*c)).map(|_| 5)
    } else if rest.starts_with(b"xapp-") {
        Some(5)
    } else {
        None
    };
    if let Some(start) = slack {
        let n = run(rest, start, is_b64u);
        return (n >= 10).then(|| Hit {
            from: i,
            to: after(start + n),
            rule: "slack-token",
        });
    }
    // Google API key: `AIza` and 35 letters, digits, `_` and `-`.
    if rest.starts_with(b"AIza") {
        let n = run(rest, 4, is_b64u);
        return (n == 35).then(|| Hit {
            from: i,
            to: after(39),
            rule: "google-key",
        });
    }
    // JWT: three parts of base64url joined by dots, the first starts with `eyJ` (`{"`).
    if rest.starts_with(b"eyJ") {
        let header = run(rest, 0, is_b64u);
        if rest.get(header) == Some(&b'.') {
            let payload = run(rest, header + 1, is_b64u);
            if payload > 0 && rest.get(header + 1 + payload) == Some(&b'.') {
                let signature = run(rest, header + payload + 2, is_b64u);
                return Some(Hit {
                    from: i,
                    to: after(header + payload + 2 + signature),
                    rule: "jwt",
                });
            }
        }
    }
    None
}

/// `-----BEGIN ... PRIVATE KEY-----` to `-----END ... -----`, or to the end of the text if the block is cut off.
fn private_key(b: &[u8], i: usize) -> Option<Hit> {
    const BEGIN: &[u8] = b"-----BEGIN ";
    const DASHES: &[u8] = b"-----";
    let rest = b.get(i..)?;
    if !rest.starts_with(BEGIN) {
        return None;
    }
    let label = run(rest, BEGIN.len(), |c| c.is_ascii_uppercase() || c == b' ');
    if label > 40 {
        return None;
    }
    let label_end = BEGIN.len() + label;
    let label_text = rest.get(BEGIN.len()..label_end)?;
    if !label_text.ends_with(b"PRIVATE KEY") || !rest.get(label_end..)?.starts_with(DASHES) {
        return None;
    }
    let body = i + label_end + DASHES.len();
    let to = find(b, body, b"-----END ")
        .and_then(|end| find(b, end + 9, DASHES).map(|close| close + DASHES.len()))
        .unwrap_or(b.len());
    Some(Hit {
        from: i,
        to,
        rule: "private-key",
    })
}

/// `scheme://user:password@host`: the password.
fn url_password(b: &[u8], i: usize) -> Option<Hit> {
    if b.get(i..i + 3)? != b"://" || i == 0 || !b.get(i - 1)?.is_ascii_alphanumeric() {
        return None;
    }
    let start = i + 3;
    let stop = start
        + run(b, start, |c| {
            !is_space(c) && !matches!(c, b'/' | b'?' | b'#')
        });
    let userinfo = b.get(start..stop)?;
    let at = userinfo.iter().rposition(|c| *c == b'@')?;
    let colon = userinfo.get(..at)?.iter().position(|c| *c == b':')?;
    (colon + 1 < at).then_some(Hit {
        from: start + colon + 1,
        to: start + at,
        rule: "url-password",
    })
}

const MYSQL: &[&[u8]] = &[
    b"mysql",
    b"mysqldump",
    b"mysqladmin",
    b"mysqlimport",
    b"mysqlshow",
];
const KEYWORDS: &[(&[u8], &str)] = &[
    (b"password", "password"),
    (b"passwd", "password"),
    (b"token", "token"),
    (b"secret", "secret"),
];

/// A word with an `=` or `:` behind it: the value of `password=`, `token=`, `secret=` and the line of `Authorization:`.
/// Also notes a `mysql` command word.
fn word(b: &[u8], i: usize, mysql: &mut bool) -> Option<Hit> {
    let n = run(b, i, is_ident);
    let name = b.get(i..i + n)?;
    if MYSQL.iter().any(|m| name.eq_ignore_ascii_case(m)) {
        *mysql = true;
        return None;
    }
    let end = i + n;
    match b.get(end)? {
        b'=' => {
            let rule = KEYWORDS.iter().find_map(|(suffix, rule)| {
                let tail = name
                    .len()
                    .checked_sub(suffix.len())
                    .and_then(|k| name.get(k..))?;
                tail.eq_ignore_ascii_case(suffix).then_some(*rule)
            })?;
            let to = word_end(b, end + 1);
            (to > end + 1).then_some(Hit {
                from: end + 1,
                to,
                rule,
            })
        }
        b':' if name.len() >= 13
            && name
                .get(name.len() - 13..)
                .is_some_and(|t| t.eq_ignore_ascii_case(b"authorization")) =>
        {
            let from = end + 1 + run(b, end + 1, |c| c == b' ' || c == b'\t');
            let to = from + run(b, from, |c| c != b'\n');
            let to = if b.get(from..to).is_some_and(|v| v.ends_with(b"\r")) {
                to - 1
            } else {
                to
            };
            (to > from).then_some(Hit {
                from,
                to,
                rule: "authorization",
            })
        }
        _ => None,
    }
}

fn rule_at(b: &[u8], i: usize, mysql: &mut bool) -> Option<Hit> {
    let c = *b.get(i)?;
    let after_word = i > 0 && b.get(i - 1).is_some_and(|p| is_ident(*p));
    let after_token = i > 0 && b.get(i - 1).is_some_and(|p| is_b64u(*p));
    if c == b'-'
        && let Some(hit) = private_key(b, i)
    {
        return Some(hit);
    }
    if c == b':'
        && let Some(hit) = url_password(b, i)
    {
        return Some(hit);
    }
    if !after_token && let Some(hit) = token(b, i) {
        return Some(hit);
    }
    if *mysql
        && c == b'-'
        && b.get(i + 1) == Some(&b'p')
        && (i == 0 || b.get(i - 1).is_some_and(|p| is_space(*p)))
        && b.get(i + 2)
            .is_some_and(|n| !is_space(*n) && !matches!(n, b';' | b'|' | b'&'))
    {
        let to = word_end(b, i + 2);
        return Some(Hit {
            from: i + 2,
            to,
            rule: "mysql-password",
        });
    }
    if !after_word && is_ident(c) {
        return word(b, i, mysql);
    }
    None
}

/// The text with every secret of the rules replaced by `[redacted:<rule>]`, and the number of places. The rules: private
/// keys, AWS, GitHub, Slack and Google keys, JWT, the line after `Authorization:`, the password in a URL, the value
/// after a name that ends in `password=`, `passwd=`, `token=` or `secret=` (any case), and `-p<value>` after `mysql`.
/// The rules can miss secrets.
pub fn redact(text: &str) -> (String, usize) {
    let b = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let (mut last, mut i, mut hits, mut mysql) = (0, 0, 0, false);
    while i < b.len() {
        if let Some(hit) = rule_at(b, i, &mut mysql)
            && hit.to > hit.from
            && hit.from >= last
        {
            out.extend_from_slice(b.get(last..hit.from).unwrap_or(&[]));
            out.extend_from_slice(format!("[redacted:{}]", hit.rule).as_bytes());
            last = hit.to;
            i = hit.to.max(i + 1);
            hits += 1;
            continue;
        }
        if matches!(b.get(i), Some(b';' | b'|' | b'&' | b'\n')) {
            mysql = false;
        }
        i += 1;
    }
    out.extend_from_slice(b.get(last..).unwrap_or(&[]));
    (String::from_utf8_lossy(&out).into_owned(), hits)
}

/// For tests: how much faster than the size the time grows. `f(n)` is run for `small` and for `large` (best of five
/// each); the result is the ratio of the two times divided by `large / small`: about 1 for a linear run, about
/// `large / small` for a quadratic one. A machine that is throttled (a container with a quarter of a CPU stops a
/// process for whole periods) can make one measuring look bad, so it is taken again, up to four times, and the best
/// counts: a quadratic run is bad every time, noise is not.
#[cfg(test)]
pub(crate) fn growth(small: usize, large: usize, f: impl Fn(usize)) -> f64 {
    let best = |n: usize| {
        (0..5)
            .map(|_| {
                // The processor time of this thread, not the wall clock: other processes on the machine do not count.
                let started = crate::pty::sys::thread_cpu_micros();
                f(n);
                (crate::pty::sys::thread_cpu_micros() - started) as f64 * 1e-6
            })
            .fold(f64::MAX, f64::min)
    };
    let mut lowest = f64::MAX;
    for _ in 0..4 {
        let (a, b) = (best(small), best(large));
        lowest = lowest.min((b / a.max(1e-9)) / (large as f64 / small as f64));
        if lowest < 2.0 {
            break;
        }
    }
    lowest
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    // --- sanitize

    #[test]
    fn sanitize_shows_controls_and_invisible_characters() {
        assert_eq!(sanitize("a\x1b[2Jb", Lines::Many), "a\\x1b[2Jb");
        assert_eq!(
            sanitize("a\u{9b}b\x7fc\0d", Lines::Many),
            "a\\x9bb\\x7fc\\x00d"
        );
        assert_eq!(
            sanitize("a\u{202e}b\u{200b}c\u{feff}", Lines::Many),
            "a\\u{202e}b\\u{200b}c\\u{feff}"
        );
        assert_eq!(sanitize("a\u{e0041}b", Lines::Many), "a\\u{e0041}b");
        // Null control: text that is fine stays as it is, umlauts and CJK too.
        assert_eq!(sanitize("plain ä 日本 ok", Lines::Many), "plain ä 日本 ok");
    }

    #[test]
    fn one_line_also_shows_the_line_break_and_the_tab() {
        assert_eq!(sanitize("a\nb\tc\r", Lines::One), "a\\nb\\tc\\x0d");
        assert_eq!(sanitize("a\nb\tc", Lines::Many), "a\nb\tc");
    }

    #[test]
    fn every_listed_character_is_shown_and_its_neighbours_are_not() {
        for (a, b) in INVISIBLE {
            for code in [*a, *b] {
                let c = char::from_u32(code).unwrap();
                assert!(
                    sanitize(&c.to_string(), Lines::One).starts_with("\\u{"),
                    "{code:x}"
                );
            }
            for code in [a - 1, b + 1] {
                let c = char::from_u32(code).unwrap();
                if !INVISIBLE.iter().any(|(x, y)| (*x..=*y).contains(&code)) && !c.is_control() {
                    assert_eq!(
                        sanitize(&c.to_string(), Lines::One),
                        c.to_string(),
                        "{code:x}"
                    );
                }
            }
        }
    }

    /// The characters that a pattern list of the start file matches: each entry is a sequence of bytes (`$'\xNN'`), of
    /// classes (`[$'\xNN'-$'\xNN'...]`) and of `?`.
    fn rc_characters() -> BTreeSet<u32> {
        let rc = include_str!("bootstrap/rc.bash");
        let start = rc.find("__shld_bad=(").unwrap() + "__shld_bad=(".len();
        let block = &rc[start..rc[start..].find("\n    )").unwrap() + start];
        let mut set = BTreeSet::new();
        for entry in block.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let mut options: Vec<Vec<u8>> = vec![Vec::new()];
            let chars: Vec<char> = entry.chars().collect();
            let mut i = 0;
            let hex = |chars: &[char], i: &mut usize| -> Vec<u8> {
                // `$'` then `\xNN` any number of times then `'`
                assert_eq!(chars[*i], '$');
                *i += 2;
                let mut bytes = Vec::new();
                while chars[*i] != '\'' {
                    assert_eq!(chars[*i], '\\');
                    let value =
                        u8::from_str_radix(&chars[*i + 2..*i + 4].iter().collect::<String>(), 16)
                            .unwrap();
                    bytes.push(value);
                    *i += 4;
                }
                *i += 1;
                bytes
            };
            while i < chars.len() {
                let mut add: Vec<Vec<u8>> = Vec::new();
                match chars[i] {
                    '$' => add.push(hex(&chars, &mut i)),
                    '\'' if chars[i + 1] == '[' => {
                        // `'['` starts a class
                        i += 3;
                        let mut members: Vec<u8> = Vec::new();
                        while !(chars[i] == '\'' && chars[i + 1] == ']') {
                            if chars[i] == '-' {
                                i += 1;
                                let to = hex(&chars, &mut i)[0];
                                let from = *members.last().unwrap();
                                members.extend(from + 1..=to);
                            } else {
                                members.push(hex(&chars, &mut i)[0]);
                            }
                        }
                        i += 3;
                        add.extend(members.iter().map(|m| vec![*m]));
                    }
                    '\'' if chars[i + 1] == '?' && chars[i + 2] == '\'' => {
                        add.extend((0..=255u8).map(|b| vec![b]));
                        i += 3;
                    }
                    '\'' => i += 2,
                    '?' => {
                        add.extend((0..=255u8).map(|b| vec![b]));
                        i += 1;
                    }
                    other => panic!("unknown pattern character {other}"),
                }
                options = options
                    .iter()
                    .flat_map(|o| {
                        add.iter().map(move |a| {
                            let mut n = o.clone();
                            n.extend_from_slice(a);
                            n
                        })
                    })
                    .collect();
            }
            for bytes in options {
                if let Ok(s) = std::str::from_utf8(&bytes)
                    && s.chars().count() == 1
                {
                    set.insert(u32::from(s.chars().next().unwrap()));
                }
            }
        }
        set
    }

    #[test]
    fn the_table_is_the_list_of_the_start_file() {
        let table: BTreeSet<u32> = INVISIBLE.iter().flat_map(|(a, b)| *a..=*b).collect();
        assert_eq!(rc_characters(), table);
        // Null control: a table with one more character is not the list of the start file.
        let mut wider = table.clone();
        wider.insert(0x2E2E);
        assert_ne!(rc_characters(), wider);
        // The characters of the spec list are all in the table.
        for code in (0x200B..=0x200F)
            .chain(0x202A..=0x202E)
            .chain(0x2066..=0x2069)
            .chain([0xFEFF])
        {
            assert!(table.contains(&code), "{code:x}");
        }
    }

    // --- unquote

    #[test]
    fn unquote_reads_the_forms_of_printf_q() {
        let cases: &[(&[u8], &[u8])] = &[
            (b"", b""),
            (b"''", b""),
            (b"abc", b"abc"),
            (b"a\\ b", b"a b"),
            (b"it\\'s", b"it's"),
            (b"x\\;y", b"x;y"),
            (b"$'a\\nb'", b"a\nb"),
            (b"$'\\E[0m'", b"\x1b[0m"),
            (
                b"$'\\e\\a\\b\\f\\r\\t\\v\\\\\\''",
                b"\x1b\x07\x08\x0c\r\t\x0b\\'",
            ),
            (b"$'\\001\\002'", b"\x01\x02"),
            (b"$'del\\177x'", b"del\x7fx"),
            (b"$'\\302\\205'", b"\xc2\x85"),
            (b"a$'\\n'b", b"a\nb"),
            (b"\xc3\xa4", b"\xc3\xa4"),
            (b"$'\\x41'", b"A"),
        ];
        for (word, want) in cases {
            assert_eq!(
                unquote(word).as_deref(),
                Some(*want),
                "{:?}",
                String::from_utf8_lossy(word)
            );
        }
    }

    #[test]
    fn unquote_refuses_what_is_not_a_word() {
        for word in [
            &b"a b"[..],
            b"'open",
            b"$'open",
            b"$'\\q'",
            b"a\\",
            b"a;b",
            b"$'\\x'",
            b"a\nb",
            b"\x01",
            b"\"q\"",
        ] {
            assert_eq!(unquote(word), None, "{:?}", String::from_utf8_lossy(word));
        }
    }

    /// Runs `bash` with `script` and the arguments, with a time limit. `None` when bash is not there. With
    /// `SHLD_BASH_IMAGE=bash:4.2` in the environment of the test the bash of that image runs in a container without a
    /// network (by hand, for the versions of bash that this machine does not have).
    fn bash(script: &str, input: &[u8], env: &[(&str, &str)]) -> Option<Vec<u8>> {
        let mut command = match std::env::var("SHLD_BASH_IMAGE") {
            Ok(image) => {
                let mut c = Command::new("docker");
                c.args([
                    "run",
                    "--rm",
                    "-i",
                    "--network",
                    "none",
                    "--entrypoint",
                    "bash",
                ]);
                for (k, v) in env {
                    c.arg("-e").arg(format!("{k}={v}"));
                }
                c.arg(image);
                c
            }
            Err(_) => {
                let mut c = Command::new("bash");
                for (k, v) in env {
                    c.env(k, v);
                }
                c
            }
        };
        command.arg("-c").arg(script);
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let mut stdin = child.stdin.take()?;
        let input = input.to_vec();
        let writer = std::thread::spawn(move || {
            let _ = stdin.write_all(&input);
        });
        let mut stdout = child.stdout.take()?;
        let reader = std::thread::spawn(move || {
            let mut data = Vec::new();
            let _ = stdout.read_to_end(&mut data);
            data
        });
        let until = Instant::now() + Duration::from_secs(900);
        loop {
            if child.try_wait().ok()?.is_some() {
                break;
            }
            if Instant::now() > until {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let _ = writer.join();
        reader.join().ok()
    }

    /// Every case goes through `printf %q` of the real bash and back.
    fn round_trip(env: &[(&str, &str)]) {
        let mut cases: Vec<Vec<u8>> = vec![Vec::new()];
        for byte in 1..=255u8 {
            cases.push(vec![byte]);
            cases.push(vec![b'a', byte, b'b']);
            cases.push(vec![byte, byte]);
        }
        cases.push((1..=255u8).collect());
        cases.push((1..=255u8).rev().collect());
        cases.push(b"~".to_vec());
        cases.push(b"#x".to_vec());
        cases.push("äöü 日本 \u{202e}x".as_bytes().to_vec());
        // `$(..)` strips line breaks at the end, so the script appends a guard byte `x` and the test takes it off.
        // The cases come on the standard input as lines of hex digits (`read` of some versions of bash garbles bytes such
        // as 0x01, and a byte cannot go through the arguments of a container); the script builds each one with `printf`.
        let script = r#"while read -r h; do f=; i=0; while [ $i -lt ${#h} ]; do f="$f\\x${h:$i:2}"; i=$((i+2)); done; printf -v a "$f"; printf '%s\0' "$(printf %q "$a"; printf x)"; done"#;
        let input: Vec<u8> = cases
            .iter()
            .flat_map(|c| {
                let mut line: Vec<u8> = c
                    .iter()
                    .flat_map(|b| format!("{b:02x}").into_bytes())
                    .collect();
                line.push(b'\n');
                line
            })
            .collect();
        let Some(out) = bash(script, &input, env) else {
            panic!("bash did not answer in time");
        };
        let words: Vec<&[u8]> = out.split(|b| *b == 0).collect();
        assert_eq!(words.len(), cases.len() + 1, "one word per case");
        for (word, case) in words.iter().zip(&cases) {
            let word = word.strip_suffix(b"x").unwrap();
            assert_eq!(
                unquote(word).as_deref(),
                Some(case.as_slice()),
                "word {:?}",
                String::from_utf8_lossy(word)
            );
        }
    }

    #[test]
    fn unquote_is_the_inverse_of_printf_q_of_the_real_bash() {
        if bash("true", &[], &[]).is_none() {
            return;
        }
        round_trip(&[("LC_ALL", "C")]);
        round_trip(&[("LC_ALL", "C.UTF-8")]);
    }

    #[test]
    fn the_round_trip_sees_a_decoder_that_is_wrong() {
        // Null control: a decoder that does not know `\E` fails the same comparison.
        let word = b"$'\\E'";
        assert_eq!(unquote(word).as_deref(), Some(&b"\x1b"[..]));
        assert_ne!(unquote(b"$'\\e'").as_deref(), Some(&b"E"[..]));
    }

    // --- redact

    fn red(text: &str) -> String {
        redact(text).0
    }

    #[test]
    fn a_text_without_a_secret_is_unchanged() {
        for text in [
            "ls -la /etc",
            "echo hello",
            "",
            "mysql -u root -p",
            "tar czf a.tgz b",
            "a=b c=d",
        ] {
            assert_eq!(redact(text), (text.to_string(), 0), "{text}");
        }
    }

    #[test]
    fn private_keys() {
        let key = "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----";
        assert_eq!(
            red(&format!("echo '{key}' > k")),
            "echo '[redacted:private-key]' > k"
        );
        assert_eq!(
            red("x -----BEGIN PRIVATE KEY-----\nMIIabc"),
            "x [redacted:private-key]"
        );
        // near misses
        assert_eq!(
            red("-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----")
                .matches("redacted")
                .count(),
            0
        );
        assert_eq!(
            red("-----BEGIN private key-----"),
            "-----BEGIN private key-----"
        );
    }

    #[test]
    fn aws_keys() {
        assert_eq!(
            red("export K=AKIAIOSFODNN7EXAMPLE x"),
            "export K=[redacted:aws-key] x"
        );
        assert_eq!(red("ASIAIOSFODNN7EXAMPLE"), "[redacted:aws-key]");
        assert_eq!(red("AKIAIOSFODNN7EXAMPL"), "AKIAIOSFODNN7EXAMPL");
        assert_eq!(red("akiaiosfodnn7example"), "akiaiosfodnn7example");
        assert_eq!(red("xAKIAIOSFODNN7EXAMPLE"), "xAKIAIOSFODNN7EXAMPLE");
    }

    #[test]
    fn github_slack_and_google_keys() {
        let gh = format!("ghp_{}", "a1B2".repeat(9));
        assert_eq!(
            red(&format!("curl -u {gh} x")),
            "curl -u [redacted:github-token] x"
        );
        assert_eq!(
            red(&format!("GHP_{}", "a".repeat(36))),
            format!("GHP_{}", "a".repeat(36))
        );
        assert_eq!(
            red(&format!("ghp_{}", "a".repeat(35))),
            format!("ghp_{}", "a".repeat(35))
        );
        assert_eq!(
            red(&format!("github_pat_{}", "Ab_1".repeat(6))),
            "[redacted:github-token]"
        );
        assert_eq!(red("xoxb-1234567890-abcdefghij"), "[redacted:slack-token]");
        assert_eq!(red("xoxb-123"), "xoxb-123");
        assert_eq!(
            red("XOXB-1234567890-abcdefghij"),
            "XOXB-1234567890-abcdefghij"
        );
        let google = format!("AIza{}", "a_-1".repeat(8) + "abc");
        assert_eq!(
            red(&format!("key={google}&x=1")),
            "key=[redacted:google-key]&x=1"
        );
        assert_eq!(red("AIzashort"), "AIzashort");
        assert_eq!(red("aiza".to_string().as_str()), "aiza");
    }

    #[test]
    fn jwt() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln_-x";
        assert_eq!(red(&format!("curl {jwt} x")), "curl [redacted:jwt] x");
        assert_eq!(
            red("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0"),
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0"
        );
        assert_eq!(red("EYJhbGci.x.y"), "EYJhbGci.x.y");
    }

    #[test]
    fn the_authorization_line() {
        assert_eq!(
            red("Authorization: Bearer abc\nnext"),
            "Authorization: [redacted:authorization]\nnext"
        );
        assert_eq!(
            red("curl -H 'authorization:Basic x'"),
            "curl -H 'authorization:[redacted:authorization]"
        );
        assert_eq!(
            red("AUTHORIZATION:   Bearer x"),
            "AUTHORIZATION:   [redacted:authorization]"
        );
        assert_eq!(
            red("Proxy-Authorization: x"),
            "Proxy-Authorization: [redacted:authorization]"
        );
        assert_eq!(red("Authorization: "), "Authorization: ");
        assert_eq!(red("echo Authorization"), "echo Authorization");
    }

    #[test]
    fn passwords_in_urls() {
        assert_eq!(
            red("git clone https://bob:hunter2@host/r.git"),
            "git clone https://bob:[redacted:url-password]@host/r.git"
        );
        assert_eq!(red("https://bob@host/x"), "https://bob@host/x");
        assert_eq!(red("https://host/a:b@c"), "https://host/a:b@c");
        assert_eq!(red("https://bob:@host"), "https://bob:@host");
        assert_eq!(red("x://:pw@h"), "x://:[redacted:url-password]@h");
    }

    #[test]
    fn values_after_password_token_and_secret() {
        assert_eq!(
            red("mysql --password=abc db"),
            "mysql --password=[redacted:password] db"
        );
        assert_eq!(red("PASSWORD=abc"), "PASSWORD=[redacted:password]");
        assert_eq!(red("Token=abc"), "Token=[redacted:token]");
        assert_eq!(red("export TOKEN=abc"), "export TOKEN=[redacted:token]");
        assert_eq!(red("MY_SECRET=\"a b\" c"), "MY_SECRET=[redacted:secret] c");
        assert_eq!(
            red("db_passwd='a;b'; ls"),
            "db_passwd=[redacted:password]; ls"
        );
        assert_eq!(
            red("curl 'x?token=abc&u=1'"),
            "curl 'x?token=[redacted:token]&u=1'"
        );
        assert_eq!(red("a=pa'ss w'ord b"), "a=pa'ss w'ord b");
        assert_eq!(
            red("password=pa'ss w'ord b"),
            "password=[redacted:password] b"
        );
        // near misses
        for text in [
            "password",
            "password=",
            "tokenizer=5",
            "echo $password",
            "password =x",
            "secrets=x",
        ] {
            assert_eq!(red(text), text, "{text}");
        }
    }

    #[test]
    fn the_password_of_mysql() {
        assert_eq!(
            red("mysql -uroot -pSECRET db"),
            "mysql -uroot -p[redacted:mysql-password] db"
        );
        assert_eq!(
            red("sudo /usr/bin/mysql -p'a b' x"),
            "sudo /usr/bin/mysql -p[redacted:mysql-password] x"
        );
        assert_eq!(
            red("mysqldump -pX | gzip"),
            "mysqldump -p[redacted:mysql-password] | gzip"
        );
        assert_eq!(red("MYSQL -pX"), "MYSQL -p[redacted:mysql-password]");
        // near misses: `-p` alone asks for the password, other commands, the next command of a line
        assert_eq!(red("mysql -p"), "mysql -p");
        assert_eq!(red("mysql -p db"), "mysql -p db");
        assert_eq!(red("ls -pX"), "ls -pX");
        assert_eq!(red("mysql x; ls -pX"), "mysql x; ls -pX");
        assert_eq!(red("mysql x\nls -pX"), "mysql x\nls -pX");
        assert_eq!(red("mysqlfoo -pX"), "mysqlfoo -pX");
        assert_eq!(red("mysql a-pX"), "mysql a-pX");
    }

    #[test]
    fn the_count_is_the_number_of_places() {
        assert_eq!(redact("a=1 token=x password=y mysql -pZ").1, 3);
    }

    /// A call that must end: a rule that loops on a text stops the test and does not hold the run up.
    fn within<T: Send + 'static>(body: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(body());
        });
        rx.recv_timeout(Duration::from_secs(20))
            .unwrap_or_else(|_| panic!("no result within 20 s"))
    }

    /// The bounds of each rule, one character below and above, with the secret at the end of the text and with text
    /// behind it, and with the secret straight after the marker.
    #[test]
    fn the_bounds_of_the_rules_each_with_its_neighbour() {
        let label40 = format!("{}PRIVATE KEY", "X".repeat(29));
        let label41 = format!("{}PRIVATE KEY", "X".repeat(30));
        let key = |label: &str| format!("-----BEGIN {label}-----\nabc\n-----END {label}-----");
        let (k40, k41) = (key(&label40), key(&label41));
        let cases: Vec<(String, String)> = vec![
            // a private key: a label of 40 characters is one, of 41 is not
            (k40.clone(), "[redacted:private-key]".into()),
            (format!("{k40} x"), "[redacted:private-key] x".into()),
            (k41.clone(), k41),
            // a URL password of one character, at the end, and with text behind it
            (
                "https://u:p@host".into(),
                "https://u:[redacted:url-password]@host".into(),
            ),
            (
                "https://u:p@h/x".into(),
                "https://u:[redacted:url-password]@h/x".into(),
            ),
            (
                "https://u::p@h".into(),
                "https://u:[redacted:url-password]@h".into(),
            ),
            // an AWS key: at the end, followed by a space, by a capital (too long) and by a small letter (not a key)
            ("AKIAIOSFODNN7EXAMPLE".into(), "[redacted:aws-key]".into()),
            (
                "AKIAIOSFODNN7EXAMPLE x".into(),
                "[redacted:aws-key] x".into(),
            ),
            (
                "AKIAIOSFODNN7EXAMPLEX".into(),
                "AKIAIOSFODNN7EXAMPLEX".into(),
            ),
            (
                "AKIAIOSFODNN7EXAMPLEx".into(),
                "AKIAIOSFODNN7EXAMPLEx".into(),
            ),
            // a Slack token: ten characters is the least, and the text behind it stays
            ("xoxb-1234567890".into(), "[redacted:slack-token]".into()),
            ("xoxb-123456789".into(), "xoxb-123456789".into()),
            (
                "xoxb-1234567890 x".into(),
                "[redacted:slack-token] x".into(),
            ),
            (
                "xoxb-1234567890-abcdefghij x".into(),
                "[redacted:slack-token] x".into(),
            ),
            (
                "xapp-1234567890 x".into(),
                "[redacted:slack-token] x".into(),
            ),
            // a JWT needs a payload
            ("eyJ..x".into(), "eyJ..x".into()),
            ("eyJa.b.c x".into(), "[redacted:jwt] x".into()),
            ("eyJa.b.".into(), "[redacted:jwt]".into()),
            // the value of a name: one character, straight after the marker, at the end, and the end of a line
            ("token=x".into(), "token=[redacted:token]".into()),
            ("token=x y".into(), "token=[redacted:token] y".into()),
            ("KEY_SECRET=x".into(), "KEY_SECRET=[redacted:secret]".into()),
            ("token= x".into(), "token= x".into()),
            ("token=".into(), "token=".into()),
            ("token=;x".into(), "token=;x".into()),
            // `Authorization:` with a line end of either kind, and at the end of the text
            (
                "Authorization: abc\r\nnext".into(),
                "Authorization: [redacted:authorization]\r\nnext".into(),
            ),
            (
                "Authorization: abc\r".into(),
                "Authorization: [redacted:authorization]\r".into(),
            ),
            (
                "Authorization: a".into(),
                "Authorization: [redacted:authorization]".into(),
            ),
            ("Authorization:\r\nx".into(), "Authorization:\r\nx".into()),
            // two secrets in one text: the second one is found after the first
            (
                "password=a token=b".into(),
                "password=[redacted:password] token=[redacted:token]".into(),
            ),
            (
                "https://u:p@h token=b AKIAIOSFODNN7EXAMPLE".into(),
                "https://u:[redacted:url-password]@h token=[redacted:token] [redacted:aws-key]"
                    .into(),
            ),
            // the end of a word with quotes and backslashes
            (
                "PASSWORD=\"a b\" next".into(),
                "PASSWORD=[redacted:password] next".into(),
            ),
            (
                "PASSWORD='a\\'b c' next".into(),
                "PASSWORD=[redacted:password] c' next".into(),
            ),
            (
                "PASSWORD=\"abc".into(),
                "PASSWORD=[redacted:password]".into(),
            ),
            (
                "PASSWORD=\"abc\nnext".into(),
                "PASSWORD=[redacted:password]\nnext".into(),
            ),
            (
                "TOKEN=a\\ b next".into(),
                "TOKEN=[redacted:token] next".into(),
            ),
            (
                "TOKEN=a\\;b next".into(),
                "TOKEN=[redacted:token] next".into(),
            ),
        ];
        for (text, want) in cases {
            let shown = text.clone();
            assert_eq!(within(move || red(&text)), want, "{shown:?}");
        }
    }

    /// Rules that give a place with nothing in it (`redact` drops such a place): what the rule itself says.
    #[test]
    fn a_rule_that_finds_no_secret_gives_no_place() {
        let mut mysql = false;
        for text in [&b"password="[..], b"password= x", b"token=;x"] {
            assert!(word(text, 0, &mut mysql).is_none(), "{text:?}");
        }
        // Null control: one character is a place, and its bounds are those of the value.
        let hit = word(b"password=x", 0, &mut mysql).unwrap();
        assert_eq!((hit.from, hit.to, hit.rule), (9, 10, "password"));
        assert!(url_password(b"https://bob:@host", 5).is_none());
        assert!(url_password(b"https://u:@h", 5).is_none());
        let hit = url_password(b"https://u:p@h", 5).unwrap();
        assert_eq!((hit.from, hit.to, hit.rule), (10, 11, "url-password"));
    }

    #[test]
    fn a_number_of_digits_is_read_up_to_its_count() {
        // The bound of an escape: two digits of hex, three of octal, and what follows is text.
        for (word, want) in [
            (&b"$'\\x41BC'"[..], &b"ABC"[..]),
            (b"$'\\x4'", b"\x04"),
            (b"$'\\x4g'", b"\x04g"),
            (b"$'\\1011'", b"A1"),
            (b"$'\\10'", b"\x08"),
            (b"$'\\1'", b"\x01"),
        ] {
            assert_eq!(unquote(word).as_deref(), Some(want), "{word:?}");
        }
        // A `$` without a quote behind it is no start of a word.
        for word in [&b"$a'b"[..], b"a$b", b"$"] {
            assert_eq!(unquote(word), None, "{word:?}");
        }
    }

    #[test]
    fn a_secret_that_is_the_last_thing_and_unicode_around_it() {
        assert_eq!(red("äö token=\u{1f600}x ü"), "äö token=[redacted:token] ü");
        assert_eq!(red("token=x\u{1f600}"), "token=[redacted:token]");
    }

    /// The worst text for each rule at 4 KB and at 32 KB: the time grows with the size (a quadratic rule grows eight
    /// times as fast as that). The measuring is checked on a linear and on a quadratic run first.
    #[test]
    fn redact_is_linear_on_hostile_text() {
        let spin = |n: usize, square: bool| {
            let mut x = 0u64;
            for i in 0..if square { n * n / 4 } else { n } {
                x = std::hint::black_box(x.wrapping_add(i as u64));
            }
        };
        assert!(growth(250, 2000, |n| spin(n * 400, false)) < 4.0);
        assert!(
            growth(250, 2000, |n| spin(n, true)) > 3.0,
            "the measuring can see a quadratic run"
        );
        let pieces = [
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGIN ",
            "://",
            "a://b:c",
            "eyJ.",
            "eyJ.eyJ.",
            "ghp_",
            "github_pat_",
            "xoxb-",
            "AKIA",
            "AIza",
            "password=",
            "Authorization:",
            "mysql ",
            "mysql -p'",
            "token='",
            "a-",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "eyJ",
            "\\",
            "'",
        ];
        for piece in pieces {
            let g = growth(4 * 1024, 32 * 1024, |size| {
                let text = piece.repeat(size / piece.len() + 1);
                let _ = redact(&text);
            });
            assert!(g < 4.0, "{piece:?}: grows {g:.1} times as fast as the size");
        }
    }
}
