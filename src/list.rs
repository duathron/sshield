//! `shld ls` and `shld verify`: they only read the store. They start no `ssh`, make no connection and start no process,
//! and they never make the store: no store means no sessions. Reading is no risk, so they work in a synced folder too.
//!
//! What they read is the word of whoever wrote it: every string of a record goes through `sanitize` (one line) before it
//! is printed, also in a message, and no name from a record becomes part of a path.

use std::fs;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde_json::{Map, Value};

use crate::clock;
use crate::pty::sys;
use crate::record::event::{CaseName, Stamp};
use crate::record::verify::{self, Report, State, Verdict, missing};
use crate::record::{hex, store_dir};
use crate::text::{Lines, sanitize};

/// What a command prints and how it ends.
#[derive(Debug, PartialEq, Eq, Default)]
pub struct Outcome {
    pub code: u8,
    /// Lines for stdout.
    pub out: Vec<String>,
    /// Lines for stderr.
    pub err: Vec<String>,
}

impl Outcome {
    fn refused(message: impl Into<String>) -> Outcome {
        Outcome {
            code: 2,
            out: Vec::new(),
            err: vec![message.into()],
        }
    }
}

/// The columns of `ls` are cut at this many characters of a field that a record can make long.
const FIELD_MAX: usize = 64;
/// How many sessions an ambiguous beginning names.
const AMBIGUOUS_LISTED: usize = 10;

fn one(text: &str) -> String {
    sanitize(text, Lines::One)
}

/// A field of the record as it is shown in a column: cut, one line, and no blank inside (a column ends at two).
fn field(text: &str) -> String {
    let cut: String = text.chars().take(FIELD_MAX).collect();
    one(&cut).replace(' ', "_")
}

/// The store of this user: where the record writer puts it (and under the same condition: an absolute `HOME`), but
/// never made. `Err` is the message for the user.
fn store() -> Result<PathBuf, String> {
    store_in(
        std::env::var_os("HOME"),
        std::env::var_os("XDG_DATA_HOME").as_deref(),
    )
}

fn store_in(
    home: Option<std::ffi::OsString>,
    xdg: Option<&std::ffi::OsStr>,
) -> Result<PathBuf, String> {
    home.map(PathBuf::from)
        .filter(|h| h.is_absolute())
        .map(|home| store_dir(&home, xdg))
        .ok_or_else(|| "shld: the home directory is not known".to_string())
}

/// A session directory of the store.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Session {
    id: String,
    case: String,
    dir: PathBuf,
}

/// A character that the name of a session may hold: the one decision for the name that the tool makes (`is_session_id`)
/// and for the word that names one (`resolve`). No `/`, so that no word is a path.
fn is_name_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-')
}

/// `YYYYMMDDTHHMMSSZ-<host>-<4 hex>`: the shape that the writer gives a session (`SessionId`); anything else in a case
/// folder (`case.json`, `hosts/`) is not a session.
fn is_session_id(name: &str) -> bool {
    let b = name.as_bytes();
    if b.len() < 21 {
        return false;
    }
    // `YYYYMMDDTHHMMSSZ`, then `-<host>`, then `-<4 hex>`.
    let (time, rest) = b.split_at(16);
    let (head, tail) = rest.split_at(rest.len() - 5);
    let digits = |part: &[u8]| part.iter().all(u8::is_ascii_digit);
    let host = head.get(1..).unwrap_or_default();
    digits(&time[..8])
        && time[8] == b'T'
        && digits(&time[9..15])
        && time[15] == b'Z'
        && head.first() == Some(&b'-')
        && (1..=64).contains(&host.len())
        && host.iter().copied().all(is_name_char)
        && tail.first() == Some(&b'-')
        && tail[1..]
            .iter()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
}

/// The time in the name of a session, for one that has no readable first line yet.
fn time_of_id(id: &str) -> Option<Stamp> {
    let b = id.get(..16)?;
    Stamp::parse(&format!(
        "{}-{}-{}T{}:{}:{}.000Z",
        b.get(0..4)?,
        b.get(4..6)?,
        b.get(6..8)?,
        b.get(9..11)?,
        b.get(11..13)?,
        b.get(13..15)?
    ))
}

/// The sessions of the store, oldest first (by name: the name starts with the UTC time), and one line for each place
/// that could not be read. Only `case` when it is given. A store that is not there holds no sessions and is no fault.
fn sessions(store: &Path, only: Option<&CaseName>) -> (Vec<Session>, Vec<String>) {
    let mut found = Vec::new();
    let mut notes = Vec::new();
    let cases = store.join("cases");
    let uid = sys::geteuid();
    match verify::open_dir(&cases, uid) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (found, notes),
        Err(e) => {
            notes.push(format!(
                "shld: the folder of the cases is skipped: {}",
                one(&e.to_string())
            ));
            return (found, notes);
        }
    }
    let Ok(entries) = fs::read_dir(&cases) else {
        notes.push("shld: the folder of the cases cannot be read".to_string());
        return (found, notes);
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            notes.push(format!(
                "shld: skipped a folder that is not a case: {}",
                one(&entry.file_name().to_string_lossy())
            ));
            continue;
        };
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if only.is_some_and(|case| case.as_str() != name) {
            continue;
        }
        if kind.is_symlink() {
            notes.push(format!("shld: skipped {}: a link", one(&name)));
            continue;
        }
        if !kind.is_dir() {
            continue;
        }
        if CaseName::new(&name).is_none() {
            notes.push(format!(
                "shld: skipped {}: not the name of a case",
                one(&name)
            ));
            continue;
        }
        let case_dir = entry.path();
        if let Err(e) = verify::open_dir(&case_dir, uid) {
            notes.push(format!(
                "shld: skipped case {name}: {}",
                one(&e.to_string())
            ));
            continue;
        }
        let Ok(inside) = fs::read_dir(&case_dir) else {
            notes.push(format!("shld: skipped case {name}: cannot be read"));
            continue;
        };
        for session in inside.flatten() {
            let Some(id) = session.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if is_session_id(&id) && session.file_type().is_ok_and(|t| t.is_dir()) {
                found.push(Session {
                    id,
                    case: name.clone(),
                    dir: session.path(),
                });
            }
        }
    }
    found.sort_by(|a, b| (&a.id, &a.case).cmp(&(&b.id, &b.case)));
    (found, notes)
}

/// One line of `ls`.
struct Row([String; 7]);

const HEAD: [&str; 7] = [
    "ID", "START", "DURATION", "HOST", "CASE", "COMMANDS", "STATE",
];

fn state_text(state: State) -> &'static str {
    match state {
        State::Running => "running",
        State::Sealed => "sealed",
        State::LoginFailed => "login failed",
        State::Unsealed => "unsealed",
        State::Incomplete => "incomplete",
    }
}

fn time_field(object: Option<&Map<String, Value>>) -> Option<Stamp> {
    object?.get("t")?.as_str().and_then(Stamp::parse)
}

/// The row of a session, or why it is skipped. Reads the first line and the end of `events.jsonl`, nothing else.
fn row_of(session: &Session) -> Result<Row, String> {
    let glance = verify::glance(&session.dir).map_err(|e| {
        format!(
            "shld: skipped {}: {}",
            one(&session.id),
            one(&e.to_string())
        )
    })?;
    let start_at = time_field(glance.start.as_ref()).or_else(|| time_of_id(&session.id));
    let duration = match (start_at, time_field(glance.end.as_ref())) {
        (Some(start), Some(end)) => end.time().duration_since(start.time()).ok().map(clock::hms),
        _ => None,
    };
    let host = glance
        .start
        .as_ref()
        .and_then(|start| start.get("host"))
        .and_then(Value::as_str)
        .map(field);
    let commands = glance
        .end
        .as_ref()
        .and_then(|end| end.get("commands"))
        .and_then(Value::as_u64)
        .map(|n| n.to_string());
    let dash = || "-".to_string();
    Ok(Row([
        session.id.clone(),
        start_at.map_or_else(dash, |s| clock::local_text(s.time())),
        duration.unwrap_or_else(dash),
        host.unwrap_or_else(dash),
        session.case.clone(),
        commands.unwrap_or_else(dash),
        state_text(glance.state).to_string(),
    ]))
}

/// The lines of the table: columns at least two spaces apart, the identifier first; with a header line when `header`.
fn table(rows: &[Row], header: bool) -> Vec<String> {
    let head = Row(HEAD.map(str::to_string));
    let all: Vec<&Row> = header.then_some(&head).into_iter().chain(rows).collect();
    let mut width = [0usize; 7];
    for row in &all {
        for (w, cell) in width.iter_mut().zip(&row.0) {
            *w = (*w).max(cell.chars().count());
        }
    }
    all.iter()
        .map(|row| {
            let mut line = String::new();
            for (i, cell) in row.0.iter().enumerate() {
                line.push_str(cell);
                if i + 1 < row.0.len() {
                    let pad = width[i] - cell.chars().count() + 2;
                    line.push_str(&" ".repeat(pad));
                }
            }
            line
        })
        .collect()
}

/// `ls`: the sessions of the store (of one case, when given), oldest first. A directory that cannot be read is skipped
/// with one line on stderr and does not change the exit status.
pub fn listing(store: &Path, case: Option<&CaseName>, header: bool) -> Outcome {
    let (found, mut notes) = sessions(store, case);
    let mut rows = Vec::new();
    for session in &found {
        match row_of(session) {
            Ok(row) => rows.push(row),
            Err(note) => notes.push(note),
        }
    }
    Outcome {
        code: 0,
        out: if rows.is_empty() {
            Vec::new()
        } else {
            table(&rows, header)
        },
        err: notes,
    }
}

/// Which session a word names: its whole name, the beginning of it (four characters at least), or `last`, the newest of
/// all cases. The message is for the user.
fn resolve(store: &Path, word: &std::ffi::OsStr) -> Result<Session, String> {
    let text = word
        .to_str()
        .filter(|text| !text.is_empty() && text.bytes().all(is_name_char));
    let Some(word) = text else {
        return Err(format!(
            "shld: not the name of a session: {}",
            one(&word.to_string_lossy())
        ));
    };
    let (mut all, _) = sessions(store, None);
    if word == "last" {
        return all
            .pop()
            .ok_or_else(|| "shld: there are no sessions".to_string());
    }
    if word.len() < 4 {
        return Err("shld: a beginning of a session name needs at least 4 characters".to_string());
    }
    let mut hits: Vec<Session> = all.into_iter().filter(|s| s.id.starts_with(word)).collect();
    match hits.len() {
        0 => Err(format!("shld: no session begins with {word}")),
        1 => Ok(hits.remove(0)),
        n => {
            let mut message = format!("shld: {n} sessions begin with {word}, name more of it:");
            for hit in hits.iter().take(AMBIGUOUS_LISTED) {
                message.push_str(&format!("\n  {}  case {}", hit.id, hit.case));
            }
            if n > AMBIGUOUS_LISTED {
                message.push_str("\n  ...");
            }
            Err(message)
        }
    }
}

/// The seal line, when the check found one.
fn seal_line(report: &Report) -> Option<String> {
    report.seal.map(|seal| format!("seal {}", hex(&seal)))
}

/// What `verify` prints for a check, and the exit status: 0 intact, 1 altered, 3 unsealed, 4 incomplete, 2 running.
fn verdict_outcome(report: &Report) -> Outcome {
    let (code, line) = match &report.verdict {
        Verdict::Running => return Outcome::refused("shld: session is still running"),
        Verdict::Intact => (0, "sealed, intact".to_string()),
        Verdict::Altered(place) => (1, format!("altered: {}", one(place))),
        Verdict::Unsealed => (3, "unsealed (ended abruptly), chain intact".to_string()),
        Verdict::Incomplete { dropped, errors } => (
            4,
            format!("sealed, incomplete: {}", missing(*dropped, *errors)),
        ),
    };
    let mut out = vec![line];
    out.extend(seal_line(report));
    Outcome {
        code,
        out,
        err: Vec::new(),
    }
}

/// `verify`: check the record that `word` names. An error while reading is no verdict: a message, status 2.
pub fn verification(store: &Path, word: &std::ffi::OsStr) -> Outcome {
    let session = match resolve(store, word) {
        Ok(session) => session,
        Err(message) => return Outcome::refused(message),
    };
    match verify::report(&session.dir) {
        Ok(report) => {
            let mut outcome = verdict_outcome(&report);
            // The word may have been `last` or a beginning: the line says which record was checked. Not for a refusal.
            if outcome.code != 2 {
                outcome
                    .out
                    .insert(1, format!("session {}", one(&session.id)));
            }
            outcome
        }
        Err(e) => Outcome::refused(format!(
            "shld: cannot read the record of {}: {}",
            one(&session.id),
            one(&e.to_string())
        )),
    }
}

/// Write the lines of a command; a closed pipe is no reason to panic.
fn emit(outcome: Outcome) -> ExitCode {
    let write = |mut to: Box<dyn Write>, lines: &[String]| {
        if !lines.is_empty() {
            let _ = to.write_all(format!("{}\n", lines.join("\n")).as_bytes());
        }
    };
    write(Box::new(std::io::stdout().lock()), &outcome.out);
    write(Box::new(std::io::stderr().lock()), &outcome.err);
    ExitCode::from(outcome.code)
}

/// `shld ls [--case NAME]`.
pub fn ls(case: Option<&CaseName>) -> ExitCode {
    emit(match store() {
        Ok(store) => listing(&store, case, std::io::stdout().is_terminal()),
        Err(message) => Outcome::refused(message),
    })
}

/// `shld verify SESSION`.
pub fn verify_command(word: &std::ffi::OsStr) -> ExitCode {
    emit(match store() {
        Ok(store) => verification(&store, word),
        Err(message) => Outcome::refused(message),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pty::support::own_descriptors;
    use crate::record::Recorder;
    use crate::record::event::{Coverage, End, Event, Start};
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
    use std::sync::mpsc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    /// A store of the test, removed at its end. No other test forks while it lives (a child would hold the lock of a
    /// running session too).
    struct Store {
        base: PathBuf,
        _own: crate::pty::support::OwnDescriptors,
    }

    impl Store {
        fn new() -> Store {
            Store {
                base: crate::testdir::fresh("shl-ls-"),
                _own: own_descriptors(),
            }
        }

        fn path(&self) -> PathBuf {
            self.base.join("sshield")
        }
    }

    impl Drop for Store {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    /// `verification` of a record that nobody writes: asked again while the answer is "still running". A copy of the lock
    /// descriptor in a process that another test makes for a moment (between `fork` and `exec`) holds the lock too.
    fn settled_verification(store: &Path, word: &std::ffi::OsStr) -> Outcome {
        for _ in 0..100 {
            let outcome = verification(store, word);
            if !outcome
                .err
                .iter()
                .any(|line| line.contains("still running"))
            {
                return outcome;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        verification(store, word)
    }

    /// 2027-01-01T12:00:00Z plus `secs`.
    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_798_804_800 + secs)
    }

    fn within<T: Send + 'static>(seconds: u64, body: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(body());
        });
        rx.recv_timeout(Duration::from_secs(seconds))
            .unwrap_or_else(|_| panic!("no result within {seconds} s"))
    }

    fn start_event(host: &str) -> Event {
        Event::Start(Start {
            kind: "session".into(),
            case: "default".into(),
            host: host.into(),
            user: "u".into(),
            hostkey: None,
            ssh_version: None,
            tool_version: "0.0.0".into(),
            mode: "comfort".into(),
            argv: vec![],
            payload_sha256: None,
            cols: 80,
            rows: 24,
            cut: false,
        })
    }

    fn end_event(reason: Option<&str>, commands: u64) -> End {
        End {
            status: Some(0),
            reason: reason.map(str::to_string),
            commands,
            processes: "not checked".into(),
            checks: vec![],
            timeline: Coverage::Full,
        }
    }

    /// A session of the real writer that began at `secs`: its directory, and the writer while it is not sealed.
    fn open_session(store: &Store, case: &str, host: &str, secs: u64) -> Recorder {
        let mut r =
            Recorder::create(&store.path(), &CaseName::new(case).unwrap(), host, at(secs)).unwrap();
        r.event(start_event(host), at(secs));
        r
    }

    fn sealed(store: &Store, case: &str, host: &str, secs: u64, commands: u64) -> PathBuf {
        let r = open_session(store, case, host, secs);
        let dir = r.dir().to_path_buf();
        assert!(r.seal(end_event(None, commands)).seal.is_some());
        dir
    }

    /// A session directory that a foreign writer could have made: the lines are taken as they are.
    fn hand(store: &Store, case: &str, id: &str, lines: &[&str]) -> PathBuf {
        let case_dir = store.path().join("cases").join(case);
        fs::create_dir_all(&case_dir).unwrap();
        fs::set_permissions(&case_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let dir = case_dir.join(id);
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let mut text = lines.join("\n");
        text.push('\n');
        fs::write(dir.join("events.jsonl"), text).unwrap();
        fs::set_permissions(dir.join("events.jsonl"), fs::Permissions::from_mode(0o600)).unwrap();
        dir
    }

    const ID: &str = "20270101T120000Z-web01-7f3a";

    fn start_line(t: &str, host: &str) -> String {
        format!(
            r#"{{"v":1,"n":0,"t":"{t}","type":"start","host":"{host}","case":"default","prev":"{}"}}"#,
            "0".repeat(64)
        )
    }

    fn end_line(t: &str, extra: &str) -> String {
        format!(r#"{{"v":1,"n":1,"t":"{t}","type":"end","status":0{extra},"prev":"x"}}"#)
    }

    fn seal_line(dropped: u64, errors: u64) -> String {
        format!(
            r#"{{"v":1,"n":2,"t":"2027-01-01T12:00:09.000Z","type":"seal","stream_bytes":0,"stream_sha256":"x","idx_bytes":0,"idx_sha256":"x","files":0,"dropped_bytes":{dropped},"write_errors":{errors},"prev":"x"}}"#
        )
    }

    /// The seven cells of a line of `ls`: the last one (the state) may have a blank in it.
    fn cells(line: &str) -> Vec<String> {
        let mut words: Vec<&str> = line.split_whitespace().collect();
        let tail = words.split_off(6.min(words.len())).join(" ");
        let mut cells: Vec<String> = words.into_iter().map(str::to_string).collect();
        cells.push(tail);
        cells
    }

    fn list(store: &Store) -> Outcome {
        listing(&store.path(), None, false)
    }

    // --- the shape of an identifier

    #[test]
    fn a_session_name_has_the_shape_the_writer_gives_it_and_nothing_else_is_a_session() {
        for good in [
            ID,
            "20270101T120000Z-a-0000",
            "20270101T120000Z-[::1]-ffff"
                .replace(['[', ':', ']'], "_")
                .as_str(),
            &format!("20270101T120000Z-{}-abcd", "h".repeat(64)),
        ] {
            assert!(is_session_id(good), "{good}");
        }
        for bad in [
            "",
            "case.json",
            "hosts",
            "20270101T120000Z--7f3a",
            "20270101T120000Z-web01-7F3A",
            "20270101T120000Z-web01-7f3",
            "20270101T120000Z-web01-7f3ag",
            "20270101T120000-web01-7f3a",
            "20270101t120000Z-web01-7f3a",
            "2027010112000Z-web01-7f3a",
            "20270101T120000Z-we b-7f3a",
            "20270101T120000Z-we\u{1b}b-7f3a",
            &format!("20270101T120000Z-{}-abcd", "h".repeat(65)),
            "20270101T120000Z-web01",
            "20270101T120000Z-web01-",
            // short names: no panic and no session
            "20270101T120000Z-ab0",
            "20270101T120000Z-a-00",
            "20270101T120000Z-",
            "20270101T120000Z",
            // one place wrong, the rest as it should be
            "20270101T120000X-web01-7f3a",
            "20270101T120000Z-web01-7f3g",
            "20270101T120000Z-web01-7f3A",
            "20270101T120000Z-web01x7f3a",
            "20270101X120000Z-web01-7f3a",
            "2027010aT120000Z-web01-7f3a",
        ] {
            assert!(!is_session_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_name_is_a_session_from_its_shortest_length_on_and_never_below() {
        // The shortest name: the time, `-`, one character of the host, `-`, four digits of hex: 23 bytes.
        let shortest = "20270101T120000Z-a-0000";
        assert_eq!(shortest.len(), 23);
        assert!(is_session_id(shortest));
        // Every prefix of a good name is no session, and none of them panics (20, 21 and 22 bytes are among them).
        for cut in 0..shortest.len() {
            assert!(!is_session_id(&shortest[..cut]), "{:?}", &shortest[..cut]);
        }
        // Every name of the lengths 20 to 22, in the shapes that a short name can have.
        for name in [
            "20270101T120000Z-a-0",
            "20270101T120000Z-a-00",
            "20270101T120000Z-a-000",
            "20270101T120000Z--0000",
            "20270101T120000Z-aa000",
            "20270101T120000Z--a000",
        ] {
            assert!((20..=22).contains(&name.len()), "{name:?}");
            assert!(!is_session_id(name), "{name:?}");
        }
    }

    #[test]
    fn the_table_pads_every_cell_but_the_last_and_counts_characters() {
        let row = |cells: [&str; 7]| Row(cells.map(str::to_string));
        let rows = [
            row(["a", "bb", "c", "dddd", "e", "f", "g"]),
            row(["aaa", "b", "cc", "d", "eee", "ff", "ggg"]),
        ];
        assert_eq!(
            table(&rows, false),
            [
                "a    bb  c   dddd  e    f   g",
                "aaa  b   cc  d     eee  ff  ggg"
            ]
        );
        // With the header, its cells count for the width, and the last cell of a line has no blank behind it.
        let with = table(&rows, true);
        assert_eq!(with[0], "ID   START  DURATION  HOST  CASE  COMMANDS  STATE");
        assert_eq!(with[1], "a    bb     c         dddd  e     f         g");
        assert!(with.iter().all(|line| !line.ends_with(' ')), "{with:?}");
        // A wide character is one cell of width 1 (the width is counted in characters, not in bytes).
        let wide = [
            row(["äö", "b", "c", "d", "e", "f", "g"]),
            row(["aa", "b", "c", "d", "e", "f", "g"]),
        ];
        assert_eq!(
            table(&wide, false),
            ["äö  b  c  d  e  f  g", "aa  b  c  d  e  f  g"]
        );
        // Null control: one row needs no more than two blanks between its cells.
        assert_eq!(
            table(&wide[1..], false),
            ["aa  b  c  d  e  f  g".to_string()]
        );
    }

    #[test]
    fn the_time_of_a_session_is_read_from_its_name_when_the_first_line_is_not_there() {
        assert_eq!(
            time_of_id(ID).map(|s| s.text()),
            Some("2027-01-01T12:00:00.000Z".to_string())
        );
        assert_eq!(time_of_id("20271301T120000Z-x-0000"), None);
        assert_eq!(time_of_id("x"), None);
    }

    // --- ls

    #[test]
    fn ls_of_a_store_that_is_not_there_or_has_no_sessions_prints_nothing_and_ends_with_0() {
        let store = Store::new();
        assert_eq!(list(&store), Outcome::default());
        assert!(!store.path().exists(), "reading made nothing");
        fs::create_dir_all(store.path().join("cases/default")).unwrap();
        fs::set_permissions(
            store.path().join("cases"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        fs::set_permissions(
            store.path().join("cases/default"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        assert_eq!(list(&store), Outcome::default());
        // Null control: the same store with a session lists it.
        sealed(&store, "default", "web01", 0, 1);
        assert_eq!(list(&store).out.len(), 1);
    }

    #[test]
    fn each_state_is_named_and_the_count_and_the_duration_come_from_the_end_line() {
        let store = Store::new();
        let done = sealed(&store, "default", "web01", 0, 3);
        let running = open_session(&store, "default", "web02", 10);
        let unsealed = open_session(&store, "default", "web03", 20);
        let unsealed_dir = unsealed.dir().to_path_buf();
        drop(unsealed);
        let failed = open_session(&store, "default", "web04", 30);
        let failed_dir = failed.dir().to_path_buf();
        assert!(
            failed
                .seal(end_event(Some("login failed"), 0))
                .seal
                .is_some()
        );
        hand(
            &store,
            "default",
            "20270101T120100Z-web05-0001",
            &[
                &start_line("2027-01-01T12:01:00.000Z", "web05"),
                &end_line("2027-01-01T12:41:12.500Z", r#","commands":37"#),
                &seal_line(5, 1),
            ],
        );
        let out = list(&store);
        assert_eq!(out.code, 0);
        assert!(out.err.is_empty(), "{:?}", out.err);
        let rows: Vec<Vec<String>> = out.out.iter().map(|l| cells(l)).collect();
        let by_host = |host: &str| rows.iter().find(|r| r[3] == host).unwrap();
        assert_eq!(by_host("web01")[5..], ["3", "sealed"]);
        assert_eq!(by_host("web02")[5..], ["-", "running"]);
        assert_eq!(by_host("web02")[2], "-");
        assert_eq!(by_host("web03")[5..], ["-", "unsealed"]);
        assert_eq!(by_host("web04")[5..], ["0", "login failed"]);
        assert_eq!(by_host("web05")[2], "00:40:12");
        assert_eq!(by_host("web05")[5..], ["37", "incomplete"]);
        // the identifier is the first cell, the case is its folder, the start is the local time of the first line
        assert_eq!(
            by_host("web01")[0],
            done.file_name().unwrap().to_string_lossy()
        );
        assert_eq!(by_host("web01")[4], "default");
        assert_eq!(by_host("web01")[1], clock::local_text(at(0)));
        drop((running, unsealed_dir, failed_dir));
    }

    #[test]
    fn the_sessions_come_oldest_first_and_the_case_can_be_chosen() {
        let store = Store::new();
        sealed(&store, "acme", "late", 300, 1);
        sealed(&store, "default", "early", 0, 1);
        sealed(&store, "acme", "middle", 100, 1);
        let all = list(&store);
        let hosts: Vec<String> = all.out.iter().map(|l| cells(l)[3].clone()).collect();
        assert_eq!(hosts, ["early", "middle", "late"]);
        let case = CaseName::new("acme").unwrap();
        let one = listing(&store.path(), Some(&case), false);
        let hosts: Vec<String> = one.out.iter().map(|l| cells(l)[3].clone()).collect();
        assert_eq!(hosts, ["middle", "late"]);
        // a valid name without sessions prints nothing and is no error
        let none = listing(
            &store.path(),
            Some(&CaseName::new("nothing-here").unwrap()),
            true,
        );
        assert_eq!(none, Outcome::default());
    }

    #[test]
    fn a_header_only_when_asked_and_every_column_is_two_spaces_or_more_from_the_next() {
        let store = Store::new();
        sealed(&store, "default", "web01", 0, 12);
        sealed(
            &store,
            "longer-case-name",
            "a-much-longer-host.example.org",
            100,
            1,
        );
        let with = listing(&store.path(), None, true);
        let without = listing(&store.path(), None, false);
        assert_eq!(with.out.len(), 3);
        assert_eq!(without.out.len(), 2);
        // the same lines with the same cells (the header can make a column wider)
        let words =
            |lines: &[String]| -> Vec<Vec<String>> { lines.iter().map(|l| cells(l)).collect() };
        assert_eq!(words(&with.out[1..]), words(&without.out));
        assert!(with.out[0].starts_with("ID  "), "{:?}", with.out[0]);
        // every column starts at the same place in every line, and two spaces or more stand before it
        let starts = |line: &str| -> Vec<usize> {
            let bytes = line.as_bytes();
            (1..bytes.len())
                .filter(|&i| {
                    bytes[i] != b' ' && bytes[i - 1] == b' ' && bytes[i - 2.min(i)] == b' '
                })
                .collect()
        };
        let head = starts(&with.out[0]);
        assert_eq!(head.len(), 6, "{:?}", with.out[0]);
        for line in &with.out[1..] {
            assert_eq!(&starts(line)[..6], &head[..], "{line:?}");
        }
        // the first word of a line of the body is the identifier that `verify` takes
        for line in &without.out {
            let id = line.split_whitespace().next().unwrap();
            assert!(is_session_id(id), "{id}");
        }
    }

    #[test]
    fn what_a_foreign_record_says_is_one_clean_line_in_every_field() {
        let store = Store::new();
        let evil_host = r"web\u001b[31m\nhost\u202e  \u009b\ttab";
        hand(
            &store,
            "default",
            ID,
            &[
                &start_line("2027-01-01T12:00:00.000Z", evil_host),
                &end_line(
                    "2027-01-01T12:00:05.000Z",
                    r#","commands":7,"reason":"\u001b]0;x\u0007","timeline":{"state":"none","reason":"\u001b[2J"}"#,
                ),
                &seal_line(0, 0),
            ],
        );
        let out = list(&store);
        assert_eq!(out.out.len(), 1, "{out:?}");
        let text = out.out.join("\n");
        for bad in ['\u{1b}', '\u{202e}', '\u{9b}', '\t', '\u{7}'] {
            assert!(!text.contains(bad), "{bad:?} in {text:?}");
        }
        assert!(out.err.is_empty(), "{:?}", out.err);
        let row = cells(&out.out[0]);
        assert_eq!(row[3], r"web\x1b[31m\nhost\u{202e}__\x9b\ttab");
        assert_eq!(row[5..], ["7", "sealed"]);
        // Null control: the same record with a plain host is shown as it is.
        let calm = Store::new();
        hand(
            &calm,
            "default",
            ID,
            &[
                &start_line("2027-01-01T12:00:00.000Z", "web01"),
                &end_line("2027-01-01T12:00:05.000Z", r#","commands":7"#),
                &seal_line(0, 0),
            ],
        );
        assert_eq!(cells(&list(&calm).out[0])[3], "web01");
    }

    #[test]
    fn a_host_that_is_very_long_is_cut() {
        let store = Store::new();
        let long = "h".repeat(100_000);
        hand(
            &store,
            "default",
            ID,
            &[
                &start_line("2027-01-01T12:00:00.000Z", &long),
                &end_line("2027-01-01T12:00:05.000Z", r#","commands":1"#),
                &seal_line(0, 0),
            ],
        );
        assert_eq!(cells(&list(&store).out[0])[3].len(), FIELD_MAX);
    }

    #[test]
    fn numbers_and_times_that_are_not_what_they_should_be_are_a_dash() {
        let store = Store::new();
        hand(
            &store,
            "default",
            ID,
            &[
                &start_line("yesterday", "web01"),
                &end_line("2027-01-01T12:00:05.000Z", r#","commands":"many""#),
                &seal_line(0, 0),
            ],
        );
        hand(
            &store,
            "default",
            "20270101T120100Z-web02-0001",
            &[
                &start_line("2027-01-01T12:01:00.000Z", "web02"),
                // an end before the start: no duration; a count that is negative
                &end_line("2027-01-01T11:00:00.000Z", r#","commands":-1"#),
                &seal_line(0, 0),
            ],
        );
        let out = list(&store);
        let rows: Vec<Vec<String>> = out.out.iter().map(|l| cells(l)).collect();
        // an unreadable start falls back to the time in the name of the session
        assert_eq!(rows[0][1], clock::local_text(at(0)));
        assert_eq!(rows[0][2], "00:00:05", "the time of the name is the start");
        assert_eq!(rows[0][5], "-");
        assert_eq!(rows[1][2], "-");
        assert_eq!(rows[1][5], "-");
    }

    #[test]
    fn a_session_that_is_just_being_made_has_its_time_from_its_name_and_no_host() {
        let store = Store::new();
        let r = Recorder::create(&store.path(), &CaseName::default_case(), "web01", at(0)).unwrap();
        let out = list(&store);
        let row = cells(&out.out[0]);
        assert_eq!(row[1], clock::local_text(at(0)));
        assert_eq!((row[3].as_str(), row[6].as_str()), ("-", "running"));
        drop(r);
    }

    #[test]
    fn a_place_that_cannot_be_read_is_one_line_on_stderr_and_the_rest_is_listed() {
        let store = Store::new();
        let good = sealed(&store, "default", "good", 0, 1);
        let cases = store.path().join("cases");
        let default = cases.join("default");
        let make = |id: &str| {
            let dir = default.join(id);
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            dir
        };
        // events.jsonl is a link, a FIFO, a directory, garbage, a seal that is not one; the directory is writable by all
        let linked = make("20270101T120001Z-link-0001");
        symlink(good.join("events.jsonl"), linked.join("events.jsonl")).unwrap();
        let fifo = make("20270101T120002Z-fifo-0002");
        let fifo_path =
            std::ffi::CString::new(fifo.join("events.jsonl").to_str().unwrap()).unwrap();
        // SAFETY-free: the test makes the FIFO with the shell tool below
        drop(fifo_path);
        let status = std::process::Command::new("mkfifo")
            .arg(fifo.join("events.jsonl"))
            .status()
            .unwrap();
        assert!(status.success());
        let as_dir = make("20270101T120003Z-dir-0003");
        fs::create_dir(as_dir.join("events.jsonl")).unwrap();
        hand(
            &store,
            "default",
            "20270101T120004Z-junk-0004",
            &["this is not json\u{1b}[31m"],
        );
        hand(
            &store,
            "default",
            "20270101T120005Z-seal-0005",
            &[r#"{"type":"seal"}"#],
        );
        let open = hand(
            &store,
            "default",
            "20270101T120006Z-open-0006",
            &[&start_line("2027-01-01T12:00:06.000Z", "open")],
        );
        fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
        let out = within(20, {
            let path = store.path();
            move || listing(&path, None, false)
        });
        assert_eq!(out.code, 0);
        assert_eq!(out.err.len(), 6, "one line for each: {:?}", out.err);
        let listed: Vec<String> = out.out.iter().map(|l| cells(l)[3].clone()).collect();
        assert_eq!(listed, ["good"], "{out:?}");
        for note in &out.err {
            assert!(note.starts_with("shld: skipped 2027"), "{note}");
            assert!(!note.contains('\u{1b}') && !note.contains('\n'), "{note:?}");
        }
        fs::set_permissions(&open, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn a_case_folder_that_is_not_a_case_or_a_link_is_named_clean_and_skipped() {
        let store = Store::new();
        sealed(&store, "default", "good", 0, 1);
        let cases = store.path().join("cases");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(cases.join("Bad\u{1b}[31m\nname"))
            .unwrap();
        symlink(cases.join("default"), cases.join("linked")).unwrap();
        fs::write(cases.join("a-file"), "x").unwrap();
        let out = list(&store);
        assert_eq!(out.out.len(), 1, "{out:?}");
        assert_eq!(out.err.len(), 2, "{:?}", out.err);
        assert!(
            out.err
                .iter()
                .any(|l| l.contains(r"Bad\x1b[31m\nname") && l.contains("not the name of a case")),
            "{:?}",
            out.err
        );
        assert!(
            out.err
                .iter()
                .any(|l| l.contains("linked") && l.contains("a link")),
            "{:?}",
            out.err
        );
        for note in &out.err {
            assert!(!note.contains('\u{1b}') && !note.contains('\n'), "{note:?}");
        }
    }

    #[test]
    fn a_folder_of_cases_that_others_can_write_to_holds_no_sessions_for_us() {
        let store = Store::new();
        sealed(&store, "default", "good", 0, 1);
        let cases = store.path().join("cases");
        fs::set_permissions(&cases, fs::Permissions::from_mode(0o777)).unwrap();
        let out = list(&store);
        assert!(out.out.is_empty(), "{out:?}");
        assert_eq!(out.err.len(), 1, "{:?}", out.err);
        assert!(
            out.err[0].contains("can be written by others"),
            "{:?}",
            out.err
        );
        // Null control: the same folder with its own mode lists the session again.
        fs::set_permissions(&cases, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(list(&store).out.len(), 1);
    }

    // --- which session a word means

    #[test]
    fn a_word_names_a_session_by_its_name_a_beginning_of_four_or_last() {
        let store = Store::new();
        let early = sealed(&store, "default", "early", 0, 1);
        let late = sealed(&store, "acme", "late", 100, 1);
        let name = |dir: &Path| dir.file_name().unwrap().to_string_lossy().to_string();
        let find = |word: &str| resolve(&store.path(), std::ffi::OsStr::new(word));
        assert_eq!(find(&name(&early)).unwrap().dir, early);
        assert_eq!(find("last").unwrap().dir, late);
        assert_eq!(
            find("2027").unwrap_err().lines().next().unwrap(),
            "shld: 2 sessions begin with 2027, name more of it:"
        );
        let one = &name(&late)[..24.min(name(&late).len())];
        assert_eq!(find(one).unwrap().dir, late);
        // too short, unknown, empty, with a slash or two dots, not a name at all
        assert!(find("202").unwrap_err().contains("at least 4 characters"));
        assert!(find("..").unwrap_err().contains("at least 4 characters"));
        assert!(
            find("2028")
                .unwrap_err()
                .contains("no session begins with 2028")
        );
        for bad in ["", "a/b", "../x", "/etc", "x y", "a\u{1b}b", "\n", "a/../b"] {
            let message = find(bad).unwrap_err();
            assert!(
                message.starts_with("shld: not the name of a session: "),
                "{bad:?}: {message}"
            );
            assert!(
                !message.contains('\u{1b}') && message.lines().count() == 1,
                "{message:?}"
            );
        }
        // Null control: the same kind of word that fits is found.
        assert_eq!(find("last").unwrap().case, "acme");
    }

    #[test]
    fn a_session_that_the_tool_made_for_a_host_with_two_dots_is_named_by_ls_last_and_its_name_alike()
     {
        let store = Store::new();
        for host in ["a..b", ".."] {
            let dir = sealed(&store, "default", host, 0, 1);
            let name = dir.file_name().unwrap().to_os_string();
            let text = name.to_string_lossy().to_string();
            // `ls` lists it (one decision: the shape of the name), and all three ways to name it find it.
            assert!(is_session_id(&text), "{text}");
            assert!(
                listing(&store.path(), None, false)
                    .out
                    .iter()
                    .any(|l| l.contains(&text))
            );
            for word in [text.as_str(), "last", &text[..20]] {
                let got = resolve(&store.path(), std::ffi::OsStr::new(word)).unwrap();
                assert_eq!(got.id, text, "{word}");
                assert_eq!(
                    settled_verification(&store.path(), std::ffi::OsStr::new(word)).code,
                    0,
                    "{word}"
                );
            }
            // Null control: a path is no name, also when the tool made a host with dots.
            for bad in [
                format!("../{text}"),
                format!("{text}/x"),
                format!("{}/..", &text[..8]),
            ] {
                assert!(
                    resolve(&store.path(), std::ffi::OsStr::new(&bad)).is_err(),
                    "{bad}"
                );
            }
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn last_is_the_newest_of_all_cases_also_when_it_is_still_running_and_there_can_be_none() {
        let store = Store::new();
        assert_eq!(
            resolve(&store.path(), std::ffi::OsStr::new("last")).unwrap_err(),
            "shld: there are no sessions"
        );
        sealed(&store, "default", "early", 0, 1);
        let running = open_session(&store, "other", "running", 500);
        let found = resolve(&store.path(), std::ffi::OsStr::new("last")).unwrap();
        assert_eq!(
            (found.case.as_str(), found.dir.as_path()),
            ("other", running.dir())
        );
        let outcome = verification(&store.path(), std::ffi::OsStr::new("last"));
        assert_eq!(outcome, Outcome::refused("shld: session is still running"));
    }

    #[test]
    fn a_name_that_two_cases_share_is_ambiguous_and_the_list_is_cut() {
        let store = Store::new();
        for i in 0..12u64 {
            sealed(&store, "default", &format!("host{i:02}"), i, 1);
        }
        let message = resolve(&store.path(), std::ffi::OsStr::new("20270101T12")).unwrap_err();
        assert!(
            message.starts_with("shld: 12 sessions begin with 20270101T12, name more of it:"),
            "{message}"
        );
        assert_eq!(message.lines().count(), 1 + 10 + 1, "{message}");
        assert!(message.ends_with("  ..."));
    }

    // --- verify

    fn hex64(line: &str) -> bool {
        line.len() == 64
            && line
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    }

    #[test]
    fn the_check_prints_one_line_then_the_seal_and_ends_with_the_status_of_the_verdict() {
        let store = Store::new();
        let dir = sealed(&store, "default", "web01", 0, 2);
        let name = dir.file_name().unwrap().to_os_string();
        let outcome = settled_verification(&store.path(), &name);
        assert_eq!(outcome.code, 0);
        assert_eq!(outcome.out[0], "sealed, intact");
        // the name of the session that was checked: the same word gives another session under `last`
        assert_eq!(
            outcome.out[1],
            format!("session {}", name.to_string_lossy())
        );
        assert_eq!(outcome.out.len(), 3, "{outcome:?}");
        assert!(
            outcome.out[2].starts_with("seal ") && hex64(&outcome.out[2][5..]),
            "{outcome:?}"
        );
        // a beginning of the name and `last` print the whole name
        let begin = settled_verification(
            &store.path(),
            std::ffi::OsStr::new(&name.to_string_lossy()[..8]),
        );
        assert_eq!(begin, outcome);
        assert_eq!(
            settled_verification(&store.path(), std::ffi::OsStr::new("last")),
            outcome
        );
        assert!(outcome.err.is_empty());
        // the seal is the hash that the writer returned, and the same for the same record
        assert_eq!(settled_verification(&store.path(), &name), outcome);
        // a changed byte: altered, status 1, no seal line (nothing vouches for the file)
        let raw = dir.join("stream.raw");
        let mut data = fs::read(&raw).unwrap_or_default();
        data.push(b'x');
        fs::write(&raw, data).unwrap();
        let changed = settled_verification(&store.path(), &name);
        assert_eq!(changed.code, 1, "{changed:?}");
        assert!(changed.out[0].starts_with("altered: "), "{changed:?}");
        assert_eq!(
            changed.out[1],
            format!("session {}", name.to_string_lossy())
        );
        assert_eq!(changed.out.len(), 2, "{changed:?}");
    }

    #[test]
    fn each_verdict_has_its_words_and_its_status() {
        let seal = Some([0xab; 32]);
        let case = |verdict, seal| verdict_outcome(&Report { verdict, seal });
        assert_eq!(
            case(Verdict::Intact, seal),
            Outcome {
                code: 0,
                out: vec!["sealed, intact".into(), format!("seal {}", "ab".repeat(32))],
                err: vec![]
            }
        );
        assert_eq!(
            case(
                Verdict::Altered("stream.raw: the hash differs from the seal".into()),
                None
            ),
            Outcome {
                code: 1,
                out: vec!["altered: stream.raw: the hash differs from the seal".into()],
                err: vec![]
            }
        );
        assert_eq!(
            case(Verdict::Unsealed, None),
            Outcome {
                code: 3,
                out: vec!["unsealed (ended abruptly), chain intact".into()],
                err: vec![]
            }
        );
        assert_eq!(
            case(
                Verdict::Incomplete {
                    dropped: 7,
                    errors: 2
                },
                seal
            ),
            Outcome {
                code: 4,
                out: vec![
                    "sealed, incomplete: 7 bytes of output and 2 lines or blocks not written"
                        .into(),
                    format!("seal {}", "ab".repeat(32))
                ],
                err: vec![]
            }
        );
        assert_eq!(
            case(Verdict::Running, None),
            Outcome::refused("shld: session is still running")
        );
        // a seal is printed whenever the check has one, also with an altered verdict (null control of the lines above)
        assert_eq!(case(Verdict::Altered("x".into()), seal).out.len(), 2);
        // the place is clean text
        let dirty = case(Verdict::Altered("a\u{1b}[31m\nb".into()), None);
        assert_eq!(dirty.out, ["altered: a\\x1b[31m\\nb"]);
    }

    #[test]
    fn a_record_that_cannot_be_read_is_no_verdict_but_a_message_and_status_2() {
        let store = Store::new();
        let dir = sealed(&store, "default", "web01", 0, 1);
        let name = dir.file_name().unwrap().to_os_string();
        let good = settled_verification(&store.path(), &name);
        assert_eq!(good.code, 0, "{good:?}");
        // events.jsonl is now a link to the same file
        let events = dir.join("events.jsonl");
        let real = dir.join("real.jsonl");
        fs::rename(&events, &real).unwrap();
        symlink(&real, &events).unwrap();
        let path = store.path();
        let shown = within(20, move || settled_verification(&path, &name));
        assert_eq!(shown.code, 2, "{shown:?}");
        assert!(shown.out.is_empty());
        assert_eq!(shown.err.len(), 1, "{shown:?}");
        assert!(
            shown.err[0].starts_with("shld: cannot read the record of 2027"),
            "{shown:?}"
        );
    }

    #[test]
    fn the_store_is_where_the_writer_puts_it_and_needs_an_absolute_home() {
        use std::ffi::{OsStr, OsString};
        let home = |text: &str| Some(OsString::from(text));
        assert_eq!(
            store_in(home("/home/u"), None),
            Ok(PathBuf::from("/home/u/.local/share/sshield"))
        );
        assert_eq!(
            store_in(home("/home/u"), Some(OsStr::new("/data"))),
            Ok(PathBuf::from("/data/sshield"))
        );
        // a relative data folder is ignored, as the writer ignores it
        assert_eq!(
            store_in(home("/home/u"), Some(OsStr::new("data"))),
            Ok(PathBuf::from("/home/u/.local/share/sshield"))
        );
        // no home, an empty one, a relative one: no guess, and the same message for all
        for bad in [None, home(""), home("home/u"), home(".")] {
            assert_eq!(
                store_in(bad.clone(), Some(OsStr::new("/data"))),
                Err("shld: the home directory is not known".to_string()),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_name_that_two_cases_share_is_cut_after_ten_and_not_before() {
        let store = Store::new();
        for i in 0..11u64 {
            sealed(&store, "default", &format!("host{i:02}"), i, 1);
        }
        let ambiguous =
            |word: &str| resolve(&store.path(), std::ffi::OsStr::new(word)).unwrap_err();
        let eleven = ambiguous("20270101T12");
        assert!(eleven.ends_with("\n  ..."), "{eleven}");
        assert_eq!(eleven.lines().count(), 1 + 10 + 1, "{eleven}");
        // exactly ten: all named, no dots (null control of the cut)
        let dir = store.path().join("cases/default");
        let last = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .max()
            .unwrap();
        fs::rename(&last, store.path().join("moved-away")).unwrap();
        let ten = ambiguous("20270101T12");
        assert!(!ten.contains("..."), "{ten}");
        assert_eq!(ten.lines().count(), 1 + 10, "{ten}");
    }

    #[test]
    fn a_folder_name_that_is_not_text_is_named_clean_and_a_file_that_looks_like_a_session_is_no_session()
     {
        let store = Store::new();
        sealed(&store, "default", "good", 0, 1);
        let cases = store.path().join("cases");
        // a file with the name of a session, in a case folder: not a session, and nothing is said of it
        fs::write(
            cases.join("default").join("20270101T120001Z-file-0001"),
            "x",
        )
        .unwrap();
        let out = list(&store);
        assert_eq!(out.out.len(), 1, "{out:?}");
        assert!(out.err.is_empty(), "{:?}", out.err);
    }

    /// A name that is not text cannot be made on macOS (the file system refuses it): Linux only.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_folder_name_that_is_not_text_is_named_clean() {
        use std::os::unix::ffi::OsStrExt;
        let store = Store::new();
        sealed(&store, "default", "good", 0, 1);
        let cases = store.path().join("cases");
        let odd = cases.join(std::ffi::OsStr::from_bytes(b"\x1b[31mred\xff"));
        fs::DirBuilder::new().mode(0o700).create(&odd).unwrap();
        let out = list(&store);
        assert_eq!(out.out.len(), 1, "{out:?}");
        assert_eq!(out.err.len(), 1, "{:?}", out.err);
        assert!(
            out.err[0].starts_with("shld: skipped a folder that is not a case: "),
            "{:?}",
            out.err
        );
        assert!(
            out.err[0].contains("\\x1b[31mred"),
            "the escape is shown, not sent: {:?}",
            out.err
        );
        assert!(!out.err[0].contains('\u{1b}'), "{:?}", out.err);
    }

    #[test]
    fn nothing_here_starts_a_program() {
        // `ls` and `verify` use the file system and nothing else: the source of this file has no process and no socket.
        let source = include_str!("list.rs");
        let product = source.split("#[cfg(test)]").next().unwrap_or_default();
        for call in [
            "Command",
            "spawn(",
            "TcpStream",
            "UdpSocket",
            "UnixStream",
            "exec(",
        ] {
            assert!(!product.contains(call), "{call}");
        }
        // Null control: the scan does see such a call where there is one (in this test module).
        assert!(source.contains("Command"));
    }
}
