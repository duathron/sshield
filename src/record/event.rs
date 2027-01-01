//! The events of a session as they stand in `events.jsonl`, one JSON object per line. The field names are the ones of
//! the record format: each struct below is the row of its `type`. The common fields (`v`, `n`, `t`, `prev`) are added by
//! the writer (`Recorder::event`), not here.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Serialize, Serializer};

/// A point in time as it stands in the file: UTC, RFC 3339, milliseconds (`2027-01-01T12:00:00.123Z`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp(SystemTime);

impl From<SystemTime> for Stamp {
    fn from(time: SystemTime) -> Stamp {
        Stamp(time)
    }
}

impl Stamp {
    /// The text. A time before 1970 is written as 1970; a time after the year 9999 is cut to it: a clock that wrong
    /// must not stop a record.
    pub fn text(self) -> String {
        let since = self
            .0
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .min(Duration::from_secs(253_402_300_799));
        let secs = since.as_secs();
        let (y, m, d) = civil(secs / 86_400);
        let rest = secs % 86_400;
        format!(
            "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
            rest / 3600,
            rest % 3600 / 60,
            rest % 60,
            since.subsec_millis()
        )
    }
}

/// Year, month and day of a day count since 1970-01-01 (proleptic Gregorian calendar).
fn civil(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let day_of_era = z % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

impl Serialize for Stamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.text())
    }
}

/// One line of `events.jsonl`, without the common fields. `type` is the lower-case name of the variant.
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Event {
    Start(Start),
    Conn(Conn),
    Cmd(Cmd),
    Stream(StreamMark),
    Warn(Warn),
    End(End),
    Seal(Seal),
}

/// The first event. `hostkey` is `null` until the host key is read (later part); `argv` is what the caller gives after
/// the redaction of secrets (the function that redacts is `text::redact`): this module writes it as it is.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Start {
    pub kind: String,
    pub case: String,
    pub host: String,
    pub user: String,
    pub hostkey: Option<String>,
    pub ssh_version: Option<String>,
    pub tool_version: String,
    pub mode: String,
    pub argv: Vec<String>,
    pub payload_sha256: Option<String>,
    pub cols: u16,
    pub rows: u16,
}

/// The connection as the host reports it (`SSH_CONNECTION`).
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Conn {
    pub client_ip: String,
    pub client_port: u16,
    pub server_ip: String,
    pub server_port: u16,
}

/// Where the text of a command comes from.
#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TextSource {
    /// The history of the shell.
    History,
    /// The text is not known (`text` is `null`).
    None,
}

/// How the start of a command was found.
#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum StartSource {
    /// The mark that the shell sets before the command.
    Mark,
    /// The first Enter after the prompt: the mark is missing.
    Enter,
}

/// A command. `off` and `len` are the range in `stream.raw` (marks included). `level` is 0 for the shell of the login
/// and counts up for each shell from `shsu`; `nr` counts over all levels. `status` is `null` when the command did not
/// end before the session did.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Cmd {
    pub nr: u64,
    pub text: Option<String>,
    pub text_source: TextSource,
    pub start: Stamp,
    pub end: Option<Stamp>,
    pub start_source: StartSource,
    pub status: Option<u8>,
    pub cwd: Option<String>,
    pub off: u64,
    pub len: u64,
    pub level: u8,
}

/// The hash over the first `off` bytes of `stream.raw`, as far as they are written.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct StreamMark {
    pub off: u64,
    pub sha256: String,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Warn {
    pub text: String,
}

/// How far the timeline can be trusted.
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum Coverage {
    /// Marks came to the end.
    Full,
    /// There were no marks at all; `reason` says why.
    None { reason: String },
    /// The marks stopped at `since`; `enters` lines were entered after that without a mark.
    Gap { since: Stamp, enters: u64 },
}

/// The reason in `end.reason` of a session whose login failed: `state` shows it as `login failed`.
pub const LOGIN_FAILED: &str = "login failed";

/// The end. `status` is the exit status of `ssh`, `null` when a signal ended it. `reason` is `null` for a session that
/// ran, and `LOGIN_FAILED` when there was no session.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct End {
    pub status: Option<i32>,
    pub reason: Option<String>,
    pub commands: u64,
    pub processes: String,
    pub checks: Vec<String>,
    pub timeline: Coverage,
}

/// The seal. The hashes are over the files as written; `dropped_bytes` are the bytes of the output that were not written,
/// `write_errors` the lines and blocks that could not be written.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Seal {
    pub stream_bytes: u64,
    pub stream_sha256: String,
    pub idx_bytes: u64,
    pub idx_sha256: String,
    pub files: u64,
    pub dropped_bytes: u64,
    pub write_errors: u64,
}

/// The name of a case: `[a-z0-9][a-z0-9._-]{0,63}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseName(String);

impl CaseName {
    pub const DEFAULT: &'static str = "default";

    /// `None` for a name that does not fit the rule. The rule keeps the name a safe single path part: no `/`, no leading
    /// dot, so no `.` and no `..`.
    pub fn new(name: &str) -> Option<CaseName> {
        let bytes = name.as_bytes();
        let first = bytes.first()?;
        let fits = bytes.len() <= 64
            && matches!(first, b'a'..=b'z' | b'0'..=b'9')
            && bytes
                .iter()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'));
        fits.then(|| CaseName(name.to_string()))
    }

    pub fn default_case() -> CaseName {
        CaseName(CaseName::DEFAULT.to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CaseName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn json_of(event: &Event) -> Value {
        serde_json::to_value(event).unwrap()
    }

    fn at(secs: u64, millis: u32) -> Stamp {
        Stamp(UNIX_EPOCH + Duration::new(secs, millis * 1_000_000))
    }

    fn start() -> Event {
        Event::Start(Start {
            kind: "session".into(),
            case: "default".into(),
            host: "web01".into(),
            user: "root".into(),
            hostkey: None,
            ssh_version: Some("OpenSSH_9.9".into()),
            tool_version: "0.0.0".into(),
            mode: "plain".into(),
            argv: vec!["-p".into(), "22".into()],
            payload_sha256: None,
            cols: 80,
            rows: 24,
        })
    }

    #[test]
    fn a_start_has_the_field_names_of_the_record_format() {
        let value = json_of(&start());
        assert_eq!(
            value,
            json!({"type": "start", "kind": "session", "case": "default", "host": "web01", "user": "root",
                "hostkey": null, "ssh_version": "OpenSSH_9.9", "tool_version": "0.0.0", "mode": "plain",
                "argv": ["-p", "22"], "payload_sha256": null, "cols": 80, "rows": 24})
        );
    }

    #[test]
    fn every_event_has_its_type_and_its_fields() {
        let cases = [
            (
                Event::Conn(Conn {
                    client_ip: "10.0.0.1".into(),
                    client_port: 5000,
                    server_ip: "10.0.0.2".into(),
                    server_port: 22,
                }),
                json!({"type": "conn", "client_ip": "10.0.0.1", "client_port": 5000,
                    "server_ip": "10.0.0.2", "server_port": 22}),
            ),
            (
                Event::Cmd(Cmd {
                    nr: 3,
                    text: Some("ls".into()),
                    text_source: TextSource::History,
                    start: at(0, 1),
                    end: Some(at(1, 2)),
                    start_source: StartSource::Mark,
                    status: Some(7),
                    cwd: Some("/etc".into()),
                    off: 10,
                    len: 20,
                    level: 1,
                }),
                json!({"type": "cmd", "nr": 3, "text": "ls", "text_source": "history",
                    "start": "1970-01-01T00:00:00.001Z", "end": "1970-01-01T00:00:01.002Z",
                    "start_source": "mark", "status": 7, "cwd": "/etc", "off": 10, "len": 20, "level": 1}),
            ),
            (
                Event::Cmd(Cmd {
                    nr: 0,
                    text: None,
                    text_source: TextSource::None,
                    start: at(0, 0),
                    end: None,
                    start_source: StartSource::Enter,
                    status: None,
                    cwd: None,
                    off: 0,
                    len: 0,
                    level: 0,
                }),
                json!({"type": "cmd", "nr": 0, "text": null, "text_source": "none",
                    "start": "1970-01-01T00:00:00.000Z", "end": null, "start_source": "enter",
                    "status": null, "cwd": null, "off": 0, "len": 0, "level": 0}),
            ),
            (
                Event::Stream(StreamMark {
                    off: 5,
                    sha256: "ab".into(),
                }),
                json!({"type": "stream", "off": 5, "sha256": "ab"}),
            ),
            (
                Event::Warn(Warn { text: "x".into() }),
                json!({"type": "warn", "text": "x"}),
            ),
            (
                Event::End(End {
                    status: Some(0),
                    reason: Some(LOGIN_FAILED.into()),
                    commands: 2,
                    processes: "not checked".into(),
                    checks: vec![],
                    timeline: Coverage::Full,
                }),
                json!({"type": "end", "status": 0, "reason": "login failed", "commands": 2, "processes": "not checked",
                    "checks": [], "timeline": {"state": "full"}}),
            ),
            (
                Event::Seal(Seal {
                    stream_bytes: 1,
                    stream_sha256: "a".into(),
                    idx_bytes: 2,
                    idx_sha256: "b".into(),
                    files: 0,
                    dropped_bytes: 3,
                    write_errors: 4,
                }),
                json!({"type": "seal", "stream_bytes": 1, "stream_sha256": "a", "idx_bytes": 2,
                    "idx_sha256": "b", "files": 0, "dropped_bytes": 3, "write_errors": 4}),
            ),
        ];
        for (event, want) in cases {
            assert_eq!(json_of(&event), want);
        }
    }

    #[test]
    fn the_coverage_of_the_timeline_names_its_state() {
        assert_eq!(
            serde_json::to_value(Coverage::None {
                reason: "no prompt".into()
            })
            .unwrap(),
            json!({"state": "none", "reason": "no prompt"})
        );
        assert_eq!(
            serde_json::to_value(Coverage::Gap {
                since: at(86_400, 0),
                enters: 3
            })
            .unwrap(),
            json!({"state": "gap", "since": "1970-01-02T00:00:00.000Z", "enters": 3})
        );
    }

    #[test]
    fn a_stamp_is_utc_with_milliseconds() {
        // 2000-02-29 (a leap day) 23:59:59.999, and 2027-01-01 12:00:00.
        assert_eq!(at(951_868_799, 999).text(), "2000-02-29T23:59:59.999Z");
        assert_eq!(at(1_798_804_800, 0).text(), "2027-01-01T12:00:00.000Z");
        assert_eq!(at(0, 0).text(), "1970-01-01T00:00:00.000Z");
        // A clock before 1970 does not stop the record.
        assert_eq!(
            Stamp(UNIX_EPOCH - Duration::from_secs(5)).text(),
            "1970-01-01T00:00:00.000Z"
        );
    }

    #[test]
    fn a_case_name_follows_the_rule() {
        for good in ["default", "a", "0", "acme-0142", "a.b_c-d", &"a".repeat(64)] {
            assert_eq!(CaseName::new(good).unwrap().as_str(), good);
        }
        let too_long = "a".repeat(65);
        for bad in [
            "",
            ".",
            "..",
            ".x",
            "-x",
            "_x",
            "A",
            "aB",
            "a/b",
            "a b",
            "a\0",
            "ä",
            "a\n",
            too_long.as_str(),
        ] {
            assert!(CaseName::new(bad).is_none(), "{bad:?}");
        }
        assert_eq!(CaseName::default_case().as_str(), "default");
    }
}
