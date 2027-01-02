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

/// The last second that is written (9999-12-31T23:59:59).
const LAST_SECOND: u64 = 253_402_300_799;

impl Stamp {
    /// Seconds since 1970 as they are written: a time before 1970 counts as 1970, a time after the year 9999 is cut to it:
    /// a clock that wrong must not stop a record.
    fn since(self) -> Duration {
        self.0
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .min(Duration::from_secs(LAST_SECOND))
    }

    /// The text: UTC, milliseconds.
    pub fn text(self) -> String {
        let since = self.since();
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

    /// The time in the zone that is `offset` seconds east of UTC, whole seconds, with the offset:
    /// `2027-01-01T11:15:00+01:00`. A time that the offset would move before 1970 is shown as 1970.
    pub fn local(self, offset: i32) -> String {
        let secs = (i64::try_from(self.since().as_secs()).unwrap_or(0) + i64::from(offset)).max(0);
        let secs = u64::try_from(secs).unwrap_or(0);
        let (y, m, d) = civil(secs / 86_400);
        let rest = secs % 86_400;
        let (sign, minutes) = if offset < 0 {
            ('-', offset.unsigned_abs() / 60)
        } else {
            ('+', offset.unsigned_abs() / 60)
        };
        format!(
            "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}{sign}{:02}:{:02}",
            rest / 3600,
            rest % 3600 / 60,
            rest % 60,
            minutes / 60,
            minutes % 60
        )
    }

    /// Reads what `text` writes, and nothing else: exactly `YYYY-MM-DDTHH:MM:SS.mmmZ`, a real date, 1970 or later.
    pub fn parse(text: &str) -> Option<Stamp> {
        let b = text.as_bytes();
        let shape = b.len() == 24
            && [
                (4, b'-'),
                (7, b'-'),
                (10, b'T'),
                (13, b':'),
                (16, b':'),
                (19, b'.'),
                (23, b'Z'),
            ]
            .iter()
            .all(|(at, c)| b.get(*at) == Some(c));
        if !shape {
            return None;
        }
        let number = |from: usize, to: usize| -> Option<u64> {
            let digits = b.get(from..to)?;
            digits
                .iter()
                .all(u8::is_ascii_digit)
                .then(|| digits.iter().fold(0, |n, d| n * 10 + u64::from(d - b'0')))
        };
        let (y, m, d) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
        let (h, min, s, ms) = (
            number(11, 13)?,
            number(14, 16)?,
            number(17, 19)?,
            number(20, 23)?,
        );
        if !(1970..=9999).contains(&y) || h > 23 || min > 59 || s > 59 {
            return None;
        }
        let days = days_from_civil(y, m, d)?;
        let secs = days * 86_400 + h * 3600 + min * 60 + s;
        Some(Stamp(
            UNIX_EPOCH + Duration::new(secs, u32::try_from(ms).ok()? * 1_000_000),
        ))
    }

    pub fn time(self) -> SystemTime {
        self.0
    }
}

/// The day count since 1970-01-01 of a date, or `None` when the date does not exist (30 February).
fn days_from_civil(year: u64, month: u64, day: u64) -> Option<u64> {
    if !(1..=12).contains(&month) || day == 0 {
        return None;
    }
    let y = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = y / 400;
    let year_of_era = y % 400;
    let shifted_month = (month + 9) % 12;
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = (era * 146_097 + day_of_era).checked_sub(719_468)?;
    (civil(days) == (year, month, day)).then_some(days)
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
    HostKey(HostKey),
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
    /// The command line, the host or the user was cut so that the line fits the limit that `verify` reads.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub cut: bool,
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
    /// The line was typed before its prompt (a paste, a fast hand) in a shell that sends no `C`: the start is the mark
    /// `B` of the prompt before it, so it is not exact; the command began after it.
    Ahead,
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

/// The host key that `ssh` was offered, written after the login (the `start` event is fixed before it). `state` is what
/// the case knew: `known`, `new`, `changed`, `other_type` or `unknown`; the key is `null` when none was read.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct HostKey {
    pub key_type: Option<String>,
    pub fingerprint: Option<String>,
    pub state: String,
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
    /// The timeline may miss a command. Without `cause`: the marks stopped at `since`, `enters` lines were entered after
    /// that without a mark. With a `cause` (one line of text): `since` is where the doubt begins, `enters` the lines that
    /// are in doubt (0 when that is not a count of lines).
    Gap {
        since: Stamp,
        enters: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        cause: Option<String>,
    },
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
            cut: false,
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
                Event::HostKey(HostKey {
                    key_type: Some("ssh-ed25519".into()),
                    fingerprint: Some("SHA256:x".into()),
                    state: "changed".into(),
                }),
                json!({"type": "hostkey", "key_type": "ssh-ed25519", "fingerprint": "SHA256:x", "state": "changed"}),
            ),
            (
                Event::HostKey(HostKey {
                    key_type: None,
                    fingerprint: None,
                    state: "unknown".into(),
                }),
                json!({"type": "hostkey", "key_type": null, "fingerprint": null, "state": "unknown"}),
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
                enters: 3,
                cause: None,
            })
            .unwrap(),
            json!({"state": "gap", "since": "1970-01-02T00:00:00.000Z", "enters": 3})
        );
        assert_eq!(
            serde_json::to_value(Coverage::Gap {
                since: at(86_400, 0),
                enters: 1,
                cause: Some("lines were typed before their prompt".into()),
            })
            .unwrap(),
            json!({"state": "gap", "since": "1970-01-02T00:00:00.000Z", "enters": 1,
                   "cause": "lines were typed before their prompt"})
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
    fn a_stamp_is_read_back_from_what_is_written_and_from_nothing_else() {
        for (secs, millis) in [
            (0, 0),
            (951_868_799, 999),
            (951_868_800, 0),
            (1_798_804_800, 123),
            (4_102_444_799, 5),
            // the last second that is written: the clock is cut there, with no milliseconds left
            (253_402_300_799, 0),
        ] {
            let stamp = at(secs, millis);
            assert_eq!(Stamp::parse(&stamp.text()), Some(stamp), "{}", stamp.text());
        }
        assert_eq!(
            Stamp::parse("2027-01-01T12:00:00.123Z").map(Stamp::time),
            Some(UNIX_EPOCH + Duration::new(1_798_804_800, 123_000_000))
        );
        for bad in [
            "",
            "2027-01-01T12:00:00.123",
            "2027-01-01T12:00:00.123+00:00",
            "2027-01-01t12:00:00.123Z",
            "2027-01-01 12:00:00.123Z",
            "2027-01-01T12:00:00Z",
            "2027-02-30T12:00:00.000Z",
            "2027-02-29T12:00:00.000Z",
            "2027-13-01T12:00:00.000Z",
            "2027-00-01T12:00:00.000Z",
            "2027-01-00T12:00:00.000Z",
            "2027-01-01T24:00:00.000Z",
            "2027-01-01T12:60:00.000Z",
            "2027-01-01T12:00:60.000Z",
            "1969-12-31T23:59:59.000Z",
            "+027-01-01T12:00:00.000Z",
            "2027-01-01T12:00:0a.000Z",
            "2027-01-01T12:00:00.000Z\n",
            "２０２７-01-01T12:00:00.000Z",
        ] {
            assert_eq!(Stamp::parse(bad), None, "{bad:?}");
        }
        // Null control: a leap day that exists.
        assert!(Stamp::parse("2028-02-29T12:00:00.000Z").is_some());
    }

    #[test]
    fn every_day_from_1970_to_2500_has_its_date_and_its_time_text() {
        fn leap(year: u64) -> bool {
            year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
        }
        // The fixed dates that a wrong sum in the calendar gets wrong: the first March after 1970, the first March
        // after a century that is no leap year, and a leap day of a year that divides by 400.
        for (secs, text) in [
            (5_097_600, "1970-03-01T00:00:00.000Z"),
            (4_107_542_400, "2100-03-01T00:00:00.000Z"),
            (4_107_456_000, "2100-02-28T00:00:00.000Z"),
            (13_574_563_200, "2400-02-29T00:00:00.000Z"),
        ] {
            assert_eq!(at(secs, 0).text(), text);
        }
        // An independent count: month lengths from a table and a leap rule, one day at a time.
        let mut days = 0u64;
        for year in 1970..=2500 {
            for (month, length) in [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
                .into_iter()
                .enumerate()
            {
                let month = month as u64 + 1;
                let length = length + u64::from(month == 2 && leap(year));
                for day in 1..=length {
                    assert_eq!(civil(days), (year, month, day), "day {days}");
                    assert_eq!(days_from_civil(year, month, day), Some(days));
                    days += 1;
                }
            }
        }
        // Null control of the count: the day after the last day of 2500 is the first of 2501.
        assert_eq!(civil(days), (2501, 1, 1));
        assert_eq!(days_from_civil(2100, 2, 29), None, "2100 is no leap year");
        assert!(days_from_civil(2400, 2, 29).is_some());
    }

    #[test]
    fn a_date_outside_the_calendar_is_no_day_count() {
        // Year 0 would run below zero in the shift of the first two months.
        for (y, m, d) in [
            (0, 1, 1),
            (0, 2, 1),
            (0, 13, 1),
            (2027, 0, 1),
            (2027, 13, 1),
            (2027, 3, 0),
            (2027, 1, 0),
        ] {
            assert_eq!(days_from_civil(y, m, d), None, "{y}-{m}-{d}");
        }
        assert_eq!(Stamp::parse("0000-00-01T00:00:00.000Z"), None);
        // Null control: a day that exists.
        assert_eq!(days_from_civil(1970, 1, 1), Some(0));
    }

    #[test]
    fn a_local_time_shows_the_offset_and_moves_the_clock_by_it() {
        let noon = at(1_798_804_800, 999);
        assert_eq!(noon.local(0), "2027-01-01T12:00:00+00:00");
        assert_eq!(noon.local(3600), "2027-01-01T13:00:00+01:00");
        assert_eq!(noon.local(-19_800), "2027-01-01T06:30:00-05:30");
        assert_eq!(noon.local(45 * 60), "2027-01-01T12:45:00+00:45");
        // across midnight, both ways, and across a year
        assert_eq!(noon.local(13 * 3600), "2027-01-02T01:00:00+13:00");
        assert_eq!(noon.local(-13 * 3600), "2026-12-31T23:00:00-13:00");
        // before 1970 is 1970
        assert_eq!(at(10, 0).local(-3600), "1970-01-01T00:00:00-01:00");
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
