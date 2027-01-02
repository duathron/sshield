//! A session that is recorded: the hook that hands the output of `ssh` to the record, the events at the start and at the
//! end, and the seal. The files themselves are in `record`, the reading of the marks in `handshake` and `timeline`.
//!
//! What reaches the record: every byte of the output of `ssh`, once, before anything looks at it; the events that the
//! timeline made of the marks; and of the keyboard only that an Enter came, and when (the timeline counts it, this
//! module never sees a key).

use std::ffi::OsString;
use std::time::{Instant, SystemTime};

use sha2::{Digest, Sha256};

use crate::args::Request;
use crate::handshake::{Handshake, Hook, Passthrough, Turn};
use crate::pty::sys;
use crate::record::event::{Coverage, End, Event, Start, Warn};
use crate::record::verify::missing;
use crate::record::{Recorder, Sealed, hex, open_store};
use crate::text;
use crate::timeline::MAX_TEXT;

/// The most bytes of the host and of the user in the start event.
const WORD_MAX: usize = 4096;

/// A hook whose events can be taken: the handshake (it reads the marks) and the plain session (it reads none).
pub trait Marked: Hook {
    /// The place in the raw stream where the next output begins.
    fn at(&mut self, off: u64);
    /// The events that the last call made, each with its time.
    fn drain(&mut self) -> Vec<(SystemTime, Event)>;
}

impl Marked for Handshake {
    fn at(&mut self, off: u64) {
        self.at_offset(off);
    }

    fn drain(&mut self) -> Vec<(SystemTime, Event)> {
        self.take_events()
    }
}

impl Marked for Passthrough {
    fn at(&mut self, _off: u64) {}

    fn drain(&mut self) -> Vec<(SystemTime, Event)> {
        Vec::new()
    }
}

/// Between the PTY and `inner`: the record gets the bytes first, then the automaton of the marks.
pub struct Tap<'a, H: Marked> {
    pub recorder: &'a mut Recorder,
    pub inner: &'a mut H,
}

impl<H: Marked> Tap<'_, H> {
    fn pass_on(&mut self) {
        for (at, event) in self.inner.drain() {
            self.recorder.event(event, at);
        }
    }
}

impl<H: Marked> Hook for Tap<'_, H> {
    fn output(&mut self, data: &[u8], now: Instant, turn: &mut Turn) {
        // The place first (where these bytes will stand in `stream.raw`), then the bytes, then the reader of the marks.
        self.inner.at(self.recorder.offset());
        self.recorder.output(data, now);
        self.inner.output(data, now, turn);
        self.pass_on();
    }

    /// The keys go to the reader and nowhere else. It counts the Enters itself; the record gets no key, no length.
    fn input(&mut self, data: &[u8], now: Instant, turn: &mut Turn) {
        self.inner.input(data, now, turn);
        self.pass_on();
    }

    fn tick(&mut self, now: Instant, turn: &mut Turn) {
        self.recorder.tick(now);
        self.inner.tick(now, turn);
        self.pass_on();
    }

    fn deadline(&self) -> Option<Instant> {
        [self.recorder.deadline(), self.inner.deadline()]
            .into_iter()
            .flatten()
            .min()
    }

    fn end(&mut self, turn: &mut Turn) {
        // What the end adds stays in the reader until `Record::finish` takes it, in order, with the rest.
        self.inner.end(turn);
    }
}

/// What the session did, known when its output is over: the receipt says it, and the `end` event holds it.
#[derive(Debug, Clone)]
pub struct Ran {
    pub coverage: Coverage,
    pub commands: u64,
    /// How many times `shsu` ran.
    pub shsu: usize,
    /// The shell of the tool came up on the host (the handshake saw `UP`): the programs of the start command ran.
    pub up: bool,
}

/// The output of the session is over: what the timeline holds open ends, and the timeline says how far it can be
/// trusted. Call once, after the last session. The events go into the record, if there is one; without one the timeline
/// still counts, and the receipt says what it counted.
pub fn finish(handshake: &mut Handshake, record: Option<&mut Record>) -> Ran {
    let now = Instant::now();
    let offset = record.as_deref().map_or(0, |r| r.recorder.offset());
    let (events, coverage) = handshake.finish(offset, now);
    let ran = Ran {
        coverage,
        commands: handshake.commands(),
        shsu: handshake.shsu_requests(),
        up: handshake.up_seen(),
    };
    if let Some(record) = record {
        for (at, event) in events {
            record.recorder.event(event, at);
        }
        record.ran = Some(ran.clone());
    }
    ran
}

/// What is known of the record when it is sealed.
#[derive(Debug)]
pub struct Closed {
    pub sealed: Sealed,
    pub dir: std::path::PathBuf,
}

/// The record of one session, from the directory to the seal.
pub struct Record {
    pub recorder: Recorder,
    ran: Option<Ran>,
}

impl Record {
    /// The directory of the session, made before the login. The error is the text for the user.
    pub fn open(request: &Request) -> Result<Record, String> {
        let home = std::env::var_os("HOME")
            .map(std::path::PathBuf::from)
            .filter(|h| h.is_absolute())
            .ok_or_else(|| refuse("the home directory is not known"))?;
        let xdg = std::env::var_os("XDG_DATA_HOME");
        let base = open_store(&home, xdg.as_deref()).map_err(|e| refuse(&e.to_string()))?;
        let host = request.host.to_string_lossy();
        let recorder = Recorder::create(&base, &request.case, &host, SystemTime::now())
            .map_err(|e| refuse(&e.to_string()))?;
        Ok(Record {
            recorder,
            ran: None,
        })
    }

    /// The first event. `args` is the command line as the user gave it.
    pub fn start(
        &mut self,
        request: &Request,
        args: &[OsString],
        user: &str,
        payload: Option<&[u8]>,
        ssh_version: Option<String>,
    ) {
        let size = sys::get_winsize(sys::STDIN).map_or((0, 0), |w| w.size());
        let event = start_event(request, args, user, payload, size, ssh_version);
        self.recorder.event(event, self.recorder.now());
    }

    /// The descriptors the monitor must close.
    pub fn fds(&self) -> [sys::Fd; 3] {
        self.recorder.fds()
    }

    pub fn warn(&mut self, text: &str) {
        let warn = Event::Warn(Warn { text: text.into() });
        self.recorder.event(warn, self.recorder.now());
    }

    /// The end and the seal. `status` is the exit status of `ssh`, `None` when a signal ended it; `reason` says why there
    /// was no session (`LOGIN_FAILED` for a failed login), `None` for a session that ran.
    pub fn seal(self, status: Option<i32>, reason: Option<&str>) -> Closed {
        let (coverage, commands) = match self.ran {
            Some(ran) => (ran.coverage, ran.commands),
            None => (
                Coverage::None {
                    reason: reason.map_or("no session ran".into(), |r| format!("no session: {r}")),
                },
                0,
            ),
        };
        let end = End {
            status,
            reason: reason.map(str::to_string),
            commands,
            processes: "not checked".into(),
            checks: Vec::new(),
            timeline: coverage,
        };
        let dir = self.recorder.dir().to_path_buf();
        let sealed = self.recorder.seal(end);
        Closed { sealed, dir }
    }
}

impl Closed {
    /// One line for the user when the record is not whole and there is no receipt to say so: the seal is missing, or
    /// something could not be written.
    pub fn problem(&self) -> Option<String> {
        if self.sealed.seal.is_none() {
            return Some("the record could not be sealed".into());
        }
        (self.sealed.dropped > 0 || self.sealed.errors > 0).then(|| {
            format!(
                "the record is incomplete: {}",
                missing(self.sealed.dropped, self.sealed.errors)
            )
        })
    }
}

fn refuse(why: &str) -> String {
    let hint = if why.contains("--no-record") {
        ""
    } else {
        "; --no-record starts the session without a record"
    };
    format!("shld: cannot create the record: {why}{hint}")
}

/// The `start` event. `user` is what `ssh -G` says; the host is what the user typed, without a user part. `args` is the
/// whole command line as the user gave it (own options and host included); each word goes through the redaction first:
/// an option may carry a secret. `size` is columns and rows; `ssh_version` is the line of `ssh -V`, if there was one.
pub fn start_event(
    request: &Request,
    args: &[OsString],
    user: &str,
    payload: Option<&[u8]>,
    size: (u16, u16),
    ssh_version: Option<String>,
) -> Event {
    let host = request.host.to_string_lossy();
    let host = host.rsplit('@').next().unwrap_or("");
    // The start line must fit the line limit of `verify` (1 MiB) with every byte written as `\u00XX`: the command line
    // gets 64 KB, host and user 4 KB each, and `cut` says that something was cut.
    let mut cut = false;
    let mut left = MAX_TEXT;
    let mut argv = Vec::new();
    for arg in args {
        if left == 0 {
            cut = true;
            break;
        }
        let mut word = text::redact(&arg.to_string_lossy()).0;
        cut |= shorten(&mut word, left - 1);
        left -= word.len() + 1;
        argv.push(word);
    }
    let mut host = host.to_string();
    let mut user = user.to_string();
    cut |= shorten(&mut host, WORD_MAX);
    cut |= shorten(&mut user, WORD_MAX);
    Event::Start(Start {
        kind: "session".into(),
        case: request.case.to_string(),
        host,
        user,
        hostkey: None,
        ssh_version,
        tool_version: env!("CARGO_PKG_VERSION").into(),
        mode: if request.modes.ir { "ir" } else { "comfort" }.into(),
        argv,
        payload_sha256: payload.map(|p| hex(&Sha256::digest(p))),
        cols: size.0,
        rows: size.1,
        cut,
    })
}

/// Cuts `text` to at most `max` bytes at a character boundary; true when something went.
fn shorten(text: &mut String, max: usize) -> bool {
    if text.len() <= max {
        return false;
    }
    let mut at = max;
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    text.truncate(at);
    true
}

/// The user of the session from the output of `ssh -G`.
pub fn config_user(output: Option<&[u8]>) -> String {
    output
        .and_then(|o| crate::args::value_of(o, b"user"))
        .map(|v| String::from_utf8_lossy(v).into_owned())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bootstrap::{Bootstrap, Id};
    use crate::record::verify::{self, State, Verdict};
    use crate::record::{Recorder, event::CaseName};
    use serde_json::Value;
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    const SECRET: &[u8] = b"hunter2-\"\\-\x01\x7f-xyzzy";

    struct Rig {
        base: PathBuf,
        recorder: Recorder,
        hs: Handshake,
        t0: Instant,
        mark: String,
    }

    fn rig() -> Rig {
        rig_with(&[], "web01", "lab")
    }

    fn rig_with(args: &[OsString], host: &str, user: &str) -> Rig {
        rig_on_clock(args, host, user, Some(Duration::ZERO))
    }

    /// `skew`: the handshake takes the clock of the record and is that much ahead of it (`None`: its own clock, as
    /// before the fix: it was made a little after the record, so it runs ahead of it by the time in between).
    fn rig_on_clock(args: &[OsString], host: &str, user: &str, skew: Option<Duration>) -> Rig {
        let base = crate::testdir::fresh("shl-rc4-");
        let mut recorder =
            Recorder::create(&base, &CaseName::default_case(), "web01", SystemTime::now()).unwrap();
        let start = start_event(&request(&[], host), args, user, None, (80, 24), None);
        let at = recorder.now();
        recorder.event(start, at);
        // After the start event: the moments of a test are `t0 + n`, and none may be earlier than the start of the record.
        let t0 = Instant::now();
        let bootstrap = Bootstrap {
            command: OsString::new(),
            payload: b"x".to_vec(),
            decoded_len: 1,
            ready: Id::random().unwrap(),
            mark: Id::random().unwrap(),
        };
        let mark = bootstrap.mark.as_str().to_string();
        let mut hs = Handshake::new(&bootstrap, None, t0).with_events(true);
        if let Some(skew) = skew {
            let (wall, at) = recorder.clock();
            hs = hs.on_clock(wall + skew, at);
        }
        Rig {
            base,
            recorder,
            hs,
            t0,
            mark,
        }
    }

    impl Rig {
        fn mark(&self, letter: char, body: &str) -> Vec<u8> {
            format!("\x1b]133;{letter};{};;{body}\x07", self.mark).into_bytes()
        }

        fn prompt(&self, seq: u64, status: u8) -> Vec<u8> {
            let mut out = self.mark('D', &format!("{seq};{status};/home"));
            out.extend(self.mark('A', &format!("{seq};{seq}")));
            out.extend(self.mark('B', &seq.to_string()));
            out.extend_from_slice(b"$ ");
            out
        }

        fn out(&mut self, data: &[u8], ms: u64) {
            let mut turn = Turn::default();
            let mut tap = Tap {
                recorder: &mut self.recorder,
                inner: &mut self.hs,
            };
            tap.output(data, self.t0 + Duration::from_millis(ms), &mut turn);
        }

        fn typed(&mut self, data: &[u8], ms: u64) {
            let mut turn = Turn::default();
            let mut tap = Tap {
                recorder: &mut self.recorder,
                inner: &mut self.hs,
            };
            tap.input(data, self.t0 + Duration::from_millis(ms), &mut turn);
        }

        /// End and seal; the directory of the session and the lines of its events.
        fn sealed(mut self) -> (PathBuf, Vec<Value>, PathBuf) {
            let (events, coverage) = self.hs.finish(self.recorder.offset(), Instant::now());
            for (at, event) in events {
                self.recorder.event(event, at);
            }
            let end = End {
                status: Some(0),
                reason: None,
                commands: self.hs.commands(),
                processes: "not checked".into(),
                checks: vec![],
                timeline: coverage,
            };
            let dir = self.recorder.dir().to_path_buf();
            let sealed = self.recorder.seal(end);
            assert!(sealed.seal.is_some(), "{sealed:?}");
            (dir.clone(), lines(&dir), self.base)
        }
    }

    fn lines(dir: &Path) -> Vec<Value> {
        std::fs::read_to_string(dir.join("events.jsonl"))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn of_type<'a>(lines: &'a [Value], kind: &str) -> Vec<&'a Value> {
        lines.iter().filter(|l| l["type"] == kind).collect()
    }

    fn tidy(base: &Path) {
        let _ = std::fs::remove_dir_all(base);
    }

    /// The lines of a record stand in the order of their times: the marks of the shell, the end that closes what is open
    /// and the end of the session take their time from the one clock of the record (F4 of the gate: the last command was
    /// 20 ms later than the end that was written after it).
    #[test]
    fn the_events_of_a_session_stand_in_the_order_of_their_times() {
        for (skew, ordered) in [
            (Some(Duration::ZERO), true),
            // Null control: a handshake that runs 5 s ahead of the record (the two clocks of old) is out of order.
            (Some(Duration::from_secs(5)), false),
        ] {
            let mut rig = rig_on_clock(&[], "web01", "lab", skew);
            // The moments are at the start (the test does not wait): later than the real clock would make them out of order.
            rig.out(&rig.prompt(1, 0), 0);
            rig.typed(b"\r", 0);
            let second = rig.prompt(2, 0);
            rig.out(&second, 0);
            rig.typed(b"\r", 0);
            let (dir, events, base) = rig.sealed();
            let times: Vec<&str> = events.iter().map(|e| e["t"].as_str().unwrap()).collect();
            assert_eq!(
                times.windows(2).all(|w| w[0] <= w[1]),
                ordered,
                "{skew:?}: {times:?}"
            );
            assert!(!of_type(&events, "cmd").is_empty(), "{skew:?}: {events:?}");
            let _ = dir;
            tidy(&base);
        }
    }

    /// The start line has the length limit of `verify`: an untouched record of a call with a huge command line is not
    /// "altered", and the event says that something in it was cut.
    #[test]
    fn a_start_line_stays_within_the_limit_of_verify_and_says_that_it_was_cut() {
        let many: Vec<OsString> = (0..100_000)
            .map(|_| OsString::from("-oLogLevel=QUIET"))
            .collect();
        // One word that the JSON writer expands six times (control characters), and a host and user of absurd size.
        let wide = vec![OsString::from("\u{1}".repeat(300_000))];
        let long = "h".repeat(2_000_000);
        let word = |n: usize| vec![OsString::from("a".repeat(n))];
        let lab = || "lab".to_string();
        let web = || "web01".to_string();
        let cases = [
            (many, web(), lab(), true),
            (wide, web(), lab(), true),
            (vec![], long.clone(), long.clone(), true),
            (vec![], long.clone(), lab(), true),
            (vec![], web(), long, true),
            // The edges: what just fits is not cut, one byte more is.
            (word(MAX_TEXT - 1), web(), lab(), false),
            (word(MAX_TEXT), web(), lab(), true),
            // A cut never splits a multi-byte character.
            (vec![OsString::from("é".repeat(40_000))], web(), lab(), true),
            (vec![], format!("a{}", "é".repeat(3_000)), lab(), true),
            (vec![], "h".repeat(WORD_MAX), lab(), false),
            (vec![], "h".repeat(WORD_MAX + 1), lab(), true),
            (vec![], web(), "u".repeat(WORD_MAX), false),
            (vec![], web(), "u".repeat(WORD_MAX + 1), true),
        ];
        for (args, host, user, expect) in cases {
            let r = rig_with(&args, &host, &user);
            let (dir, events, base) = r.sealed();
            let first = std::fs::read_to_string(dir.join("events.jsonl")).unwrap();
            assert!(first.lines().next().unwrap().len() <= 1 << 20);
            assert_eq!(verify::verify(&dir).unwrap(), Verdict::Intact);
            assert_eq!(
                events[0].get("cut").is_some(),
                expect,
                "{} args, host {}, user {}",
                args.len(),
                host.len(),
                user.len()
            );
            tidy(&base);
        }
        // Null control: a call that fits says nothing about a cut.
        let r = rig_with(&[OsString::from("-v")], "web01", "lab");
        let (dir, events, base) = r.sealed();
        assert!(events[0].get("cut").is_none());
        assert_eq!(events[0]["argv"][0], "-v");
        assert_eq!(verify::verify(&dir).unwrap(), Verdict::Intact);
        tidy(&base);
    }

    /// Bytes, each once and in order, whatever the size of the reads: the marks are in `stream.raw` too.
    #[test]
    fn the_stream_is_the_output_byte_for_byte_and_the_marks_make_the_commands() {
        let mut r = rig();
        let mut whole = Vec::new();
        let prompt = r.prompt(1, 0);
        let c = r.mark('C', "1;1;echo\\ hi");
        let second = r.prompt(2, 0);
        let parts: Vec<Vec<u8>> = vec![prompt, b"typed".to_vec(), c, b"hi\r\n".to_vec(), second];
        r.out(&parts[0], 10);
        r.typed(b"echo hi\r", 20);
        for (i, part) in parts[1..].iter().enumerate() {
            r.out(part, 30 + i as u64);
        }
        for part in &parts {
            whole.extend_from_slice(part);
        }
        let (dir, events, base) = r.sealed();
        assert_eq!(std::fs::read(dir.join("stream.raw")).unwrap(), whole);
        let cmds = of_type(&events, "cmd");
        assert_eq!(cmds.len(), 1, "{events:?}");
        assert_eq!(cmds[0]["text"], "echo hi");
        assert_eq!(cmds[0]["status"], 0);
        assert_eq!(events.last().unwrap()["type"], "seal");
        assert_eq!(verify::verify(&dir).unwrap(), Verdict::Intact);
        tidy(&base);
    }

    /// The range of a command counts in `stream.raw`: `off` is where the bytes of its start mark begin.
    #[test]
    fn the_range_of_a_command_is_a_place_in_the_stream_also_after_a_dropped_block() {
        let mut r = rig();
        let first = r.prompt(1, 0);
        r.out(&first, 10);
        let before = r.recorder.offset();
        let c = r.mark('C', "1;1;ls");
        r.out(&c, 20);
        let second = r.prompt(2, 0);
        r.out(&second, 30);
        let (dir, events, base) = r.sealed();
        let cmd = of_type(&events, "cmd")[0].clone();
        assert_eq!(cmd["off"], before);
        let raw = std::fs::read(dir.join("stream.raw")).unwrap();
        let at = usize::try_from(cmd["off"].as_u64().unwrap()).unwrap();
        assert!(
            raw[at..].starts_with(b"\x1b]133;C;"),
            "{:?}",
            &raw[at..at + 12]
        );
        tidy(&base);
    }

    /// Of the keyboard the record knows that an Enter came, nothing else: the typed text is in no file.
    #[test]
    fn a_typed_password_is_in_no_file_and_the_null_control_finds_what_the_host_echoed() {
        let mut r = rig();
        let first = r.prompt(1, 0);
        r.out(&first, 10);
        let c = r.mark('C', "1;1;sudo\\ ls");
        r.out(&c, 20);
        r.out(b"[sudo] password for lab: ", 30);
        let mut typed = SECRET.to_vec();
        typed.push(b'\r');
        r.typed(&typed, 40);
        let second = r.prompt(2, 0);
        r.out(&second, 50);
        let (dir, _events, base) = r.sealed();
        for name in ["stream.raw", "stream.idx", "events.jsonl"] {
            let bytes = std::fs::read(dir.join(name)).unwrap();
            for (how, form) in encodings(SECRET) {
                assert!(
                    !contains(&bytes, &form),
                    "{name} holds the typed text ({how})"
                );
            }
        }
        // Null control: the same scan does find the text when the host echoes it (and so it is in `stream.raw`).
        let mut r = rig();
        r.out(SECRET, 10);
        let (dir, _events, base2) = r.sealed();
        assert!(contains(
            &std::fs::read(dir.join("stream.raw")).unwrap(),
            SECRET
        ));
        tidy(&base);
        tidy(&base2);
    }

    /// The secret as it could be written: as it is, as hex, as a JSON string, as octal escapes, and as Base64 from each of
    /// the three places it can start at in a group of three.
    fn encodings(secret: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
        let json = serde_json::to_string(&String::from_utf8_lossy(secret)).unwrap();
        let octal: String = secret.iter().map(|b| format!("\\{b:03o}")).collect();
        let mut found = vec![
            ("plain", secret.to_vec()),
            ("hex", hex(secret).into_bytes()),
            ("json", json.trim_matches('"').as_bytes().to_vec()),
            ("octal", octal.into_bytes()),
        ];
        for (shift, skip) in [(0usize, 0usize), (1, 2), (2, 3)] {
            let mut padded = vec![0u8; shift];
            padded.extend_from_slice(secret);
            let text = base64(&padded);
            found.push(("base64", text[skip..text.len() - 3].to_vec()));
        }
        found
    }

    fn base64(bytes: &[u8]) -> Vec<u8> {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = Vec::new();
        for group in bytes.chunks(3) {
            let n =
                group.iter().fold(0u32, |n, b| (n << 8) | u32::from(*b)) << (8 * (3 - group.len()));
            for i in 0..=group.len() {
                out.push(TABLE[((n >> (18 - 6 * i)) & 63) as usize]);
            }
            out.resize(out.len() + (3 - group.len()), b'=');
        }
        out
    }

    #[test]
    fn the_encodings_of_the_scan_are_right() {
        // Null control for the scan above: known values of hex and Base64, and a scan that finds a planted copy.
        assert_eq!(base64(b"Man"), b"TWFu");
        assert_eq!(base64(b"Ma"), b"TWE=");
        assert_eq!(base64(b"M"), b"TQ==");
        assert_eq!(hex(b"\x01\xff"), "01ff");
        for (how, form) in encodings(SECRET) {
            let mut planted = b"xx".to_vec();
            planted.extend_from_slice(&form);
            assert!(contains(&planted, &form), "{how}");
        }
        assert_eq!(encodings(SECRET).len(), 7);
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    /// 60 s without output give a `stream` event at the time of the test clock; the deadline is the earlier of the two.
    #[test]
    fn a_minute_of_rest_gives_a_stream_event_and_the_deadline_is_the_earlier_one() {
        let mut r = rig();
        r.out(b"abc", 10);
        let mut turn = Turn::default();
        {
            let tap = Tap {
                recorder: &mut r.recorder,
                inner: &mut r.hs,
            };
            let deadline = tap.deadline().unwrap();
            // the buffered bytes wait 250 ms: earlier than the 60 s, and earlier than anything of the handshake
            assert!(
                deadline <= r.t0 + Duration::from_millis(10 + 250 + 5),
                "{deadline:?}"
            );
        }
        {
            let mut tap = Tap {
                recorder: &mut r.recorder,
                inner: &mut r.hs,
            };
            tap.tick(r.t0 + Duration::from_millis(400), &mut turn);
            tap.tick(r.t0 + Duration::from_secs(61), &mut turn);
        }
        let (_dir, events, base) = r.sealed();
        let streams = of_type(&events, "stream");
        assert_eq!(streams.len(), 1, "{events:?}");
        assert_eq!(streams[0]["off"], 3);
        tidy(&base);
    }

    #[test]
    fn the_plain_second_session_goes_on_in_the_same_files() {
        let mut r = rig();
        r.out(b"first", 10);
        let mut turn = Turn::default();
        let mut plain = Passthrough;
        let mut tap = Tap {
            recorder: &mut r.recorder,
            inner: &mut plain,
        };
        tap.output(b"second", r.t0 + Duration::from_millis(20), &mut turn);
        assert_eq!(
            turn.terminal, b"second",
            "the plain session still passes everything"
        );
        let (dir, _events, base) = r.sealed();
        assert_eq!(
            std::fs::read(dir.join("stream.raw")).unwrap(),
            b"firstsecond"
        );
        tidy(&base);
    }

    /// What the end of the output adds (a mark that was cut off) reaches the record, and the cut bytes are in the stream.
    #[test]
    fn a_mark_that_the_end_of_the_output_cuts_off_is_a_warning_in_the_record_and_its_bytes_are_in_the_stream()
     {
        let mut r = rig();
        let cut = format!("\x1b]133;A;{};;1;", r.mark).into_bytes();
        r.out(&cut, 10);
        {
            let mut turn = Turn::default();
            let mut tap = Tap {
                recorder: &mut r.recorder,
                inner: &mut r.hs,
            };
            tap.end(&mut turn);
            assert!(
                turn.terminal.is_empty(),
                "a mark that was cut off is not shown"
            );
        }
        let (dir, events, base) = r.sealed();
        let warns: Vec<_> = of_type(&events, "warn");
        assert_eq!(warns.len(), 1, "{events:?}");
        assert_eq!(std::fs::read(dir.join("stream.raw")).unwrap(), cut);
        tidy(&base);
    }

    fn request(args: &[&str], host: &str) -> Request {
        Request {
            ssh_args: args.iter().map(OsString::from).collect(),
            host: OsString::from(host),
            modes: crate::bootstrap::Modes::default(),
            record: true,
            case: CaseName::new("acme-0142").unwrap(),
        }
    }

    fn words(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    fn start_of(event: Event) -> Start {
        let Event::Start(start) = event else {
            panic!("not a start event");
        };
        start
    }

    #[test]
    fn the_mode_of_the_start_event_is_ir_with_ir_and_comfort_without() {
        let mut req = request(&[], "web01");
        let got = |req: &Request| start_of(start_event(req, &[], "", None, (0, 0), None)).mode;
        assert_eq!(got(&req), "comfort");
        req.modes.ir = true;
        assert_eq!(got(&req), "ir");
        // Null control: the other own options do not make it `ir`.
        req.modes.ir = false;
        req.modes.no_history = true;
        assert_eq!(got(&req), "comfort");
    }

    #[test]
    fn the_argv_is_the_whole_command_line_and_redacted_word_by_word() {
        let req = request(&["-o", "SetEnv=DB_PASSWORD=hunter2"], "analyst@web01");
        let line = words(&[
            "--ir",
            "--no-history",
            "--tmux",
            "work",
            "--case",
            "acme-0142",
            "-p",
            "2222",
            "-o",
            "SetEnv=DB_PASSWORD=hunter2",
            "analyst@web01",
        ]);
        let start = start_of(start_event(&req, &line, "analyst", None, (0, 0), None));
        assert_eq!(start.argv.len(), line.len(), "{:?}", start.argv);
        // Own options, their values, the user's options and the host stand there as given, in the order given.
        for (got, given) in start.argv.iter().zip(&line) {
            if !given.to_string_lossy().contains("hunter2") {
                assert_eq!(got.as_str(), given.to_string_lossy(), "{:?}", start.argv);
            }
        }
        assert_eq!(start.argv.last().map(String::as_str), Some("analyst@web01"));
        // The secret is not there; the place of the word is, with the name of the rule.
        assert!(
            start.argv.iter().all(|a| !a.contains("hunter2")),
            "{:?}",
            start.argv
        );
        assert!(start.argv[9].contains("[redacted:"), "{:?}", start.argv[9]);
        // Null control: without the own options and the host the list would be the short one of `ssh_args`.
        let only_ssh = start_of(start_event(
            &req,
            &words(&["web01"]),
            "",
            None,
            (0, 0),
            None,
        ));
        assert_eq!(only_ssh.argv, ["web01"]);
    }

    #[test]
    fn the_version_of_ssh_is_in_the_start_event_or_null() {
        let req = request(&[], "web01");
        let with = |v: Option<&str>| {
            start_of(start_event(
                &req,
                &[],
                "",
                None,
                (0, 0),
                v.map(str::to_string),
            ))
            .ssh_version
        };
        assert_eq!(
            with(Some("OpenSSH_9.9p1")).as_deref(),
            Some("OpenSSH_9.9p1")
        );
        assert_eq!(with(None), None);
    }

    #[test]
    fn the_start_event_names_case_host_and_user_and_redacts_the_arguments() {
        let req = request(
            &["-p", "2222", "-o", "SetEnv=DB_PASSWORD=hunter2"],
            "analyst@web01",
        );
        let line = words(&[
            "-p",
            "2222",
            "-o",
            "SetEnv=DB_PASSWORD=hunter2",
            "analyst@web01",
        ]);
        let Event::Start(start) =
            start_event(&req, &line, "analyst", Some(b"payload"), (100, 30), None)
        else {
            panic!("not a start event");
        };
        assert_eq!(
            (
                start.kind.as_str(),
                start.case.as_str(),
                start.host.as_str(),
                start.user.as_str()
            ),
            ("session", "acme-0142", "web01", "analyst")
        );
        assert_eq!((start.cols, start.rows), (100, 30));
        assert!(
            start.argv.iter().all(|a| !a.contains("hunter2")),
            "{:?}",
            start.argv
        );
        assert!(
            start.argv.iter().any(|a| a.contains("[redacted:")),
            "{:?}",
            start.argv
        );
        assert_eq!(
            start.payload_sha256.as_deref(),
            Some("239f59ed55e737c77147cf55ad0c1b030b6d7ee748a7426952f9b852d5a935e5"),
            "sha-256 of `payload`"
        );
        // Null control: an argument without a secret stays as typed.
        let plain = request(&["-p", "2222"], "web01");
        let start = start_of(start_event(
            &plain,
            &words(&["-p", "2222"]),
            "",
            None,
            (0, 0),
            None,
        ));
        assert_eq!(start.argv, ["-p", "2222"]);
        assert_eq!(start.payload_sha256, None);
    }

    #[test]
    fn a_failed_login_is_sealed_with_its_reason_and_shows_as_login_failed() {
        let base = crate::testdir::fresh("shl-rc4-");
        let recorder =
            Recorder::create(&base, &CaseName::default_case(), "web01", SystemTime::now()).unwrap();
        let dir = recorder.dir().to_path_buf();
        let mut record = Record {
            recorder,
            ran: None,
        };
        record.start(&request(&[], "web01"), &[], "lab", None, None);
        let closed = record.seal(Some(255), Some(crate::record::event::LOGIN_FAILED));
        assert!(closed.problem().is_none(), "{:?}", closed.problem());
        assert_eq!(verify::state(&dir).unwrap(), State::LoginFailed);
        assert_eq!(verify::verify(&dir).unwrap(), Verdict::Intact);
        let events = lines(&dir);
        let end = of_type(&events, "end")[0].clone();
        assert_eq!(end["reason"], "login failed");
        assert_eq!(end["status"], 255);
        assert_eq!(end["timeline"]["state"], "none");
        assert_eq!(end["timeline"]["reason"], "no session: login failed");
        // Null control: a session that ran is not "login failed".
        let recorder =
            Recorder::create(&base, &CaseName::default_case(), "web01", SystemTime::now()).unwrap();
        let dir = recorder.dir().to_path_buf();
        let mut record = Record {
            recorder,
            ran: Some(Ran {
                coverage: Coverage::Full,
                commands: 2,
                shsu: 0,
                up: true,
            }),
        };
        record.start(&request(&[], "web01"), &[], "lab", None, None);
        let closed = record.seal(Some(0), None);
        assert!(closed.problem().is_none());
        assert_eq!(verify::state(&dir).unwrap(), State::Sealed);
        assert_eq!(of_type(&lines(&dir), "end")[0]["commands"], 2);
        tidy(&base);
    }

    /// One command in the output, then the end: with a record the count goes into `end`, without one it is the same.
    fn one_command(r: &mut Rig) {
        let first = r.prompt(1, 0);
        r.out(&first, 10);
        let c = r.mark('C', "1;1;ls");
        r.out(&c, 20);
        let second = r.prompt(2, 0);
        r.out(&second, 30);
    }

    #[test]
    fn a_command_that_is_still_open_at_the_end_reaches_to_the_end_of_the_output() {
        let mut r = rig();
        let first = r.prompt(1, 0);
        r.out(&first, 10);
        let c = r.mark('C', "1;1;sleep\\ 9");
        r.out(&c, 20);
        r.out(b"output that never got its end", 30);
        let dir = r.recorder.dir().to_path_buf();
        let mut record = Record {
            recorder: r.recorder,
            ran: None,
        };
        let ran = finish(&mut r.hs, Some(&mut record));
        assert_eq!(ran.commands, 1);
        record.seal(Some(0), None);
        let events = lines(&dir);
        let cmds = of_type(&events, "cmd");
        assert_eq!(cmds.len(), 1, "{events:?}");
        assert!(
            cmds[0]["len"].as_u64().unwrap() >= b"output that never got its end".len() as u64,
            "the command reaches to the end of the output: {:?}",
            cmds[0]
        );
        tidy(&r.base);
    }

    #[test]
    fn the_end_of_the_output_counts_the_commands_with_a_record_and_without_one() {
        let mut r = rig();
        one_command(&mut r);
        let dir = r.recorder.dir().to_path_buf();
        let mut record = Record {
            recorder: r.recorder,
            ran: None,
        };
        let ran = finish(&mut r.hs, Some(&mut record));
        assert_eq!((ran.commands, ran.shsu), (1, 0));
        assert!(!ran.up, "this handshake never saw UP");
        assert!(matches!(ran.coverage, Coverage::Full), "{:?}", ran.coverage);
        let closed = record.seal(Some(0), None);
        assert!(closed.problem().is_none());
        assert_eq!(of_type(&lines(&dir), "end")[0]["commands"], 1);
        // Without a record the same output gives the same count (`--no-record`).
        let mut second = rig();
        one_command(&mut second);
        let ran = finish(&mut second.hs, None);
        assert_eq!((ran.commands, ran.shsu), (1, 0));
        assert!(!ran.up, "this handshake never saw UP");
        // Null control: a session with no command counts none.
        let mut empty = rig();
        let first = empty.prompt(1, 0);
        empty.out(&first, 10);
        assert_eq!(finish(&mut empty.hs, None).commands, 0);
        tidy(&r.base);
        tidy(&second.base);
        tidy(&empty.base);
    }

    #[test]
    fn the_user_is_told_when_the_record_is_not_whole_and_not_otherwise() {
        let whole = Closed {
            sealed: Sealed {
                seal: Some([0; 32]),
                reason: None,
                dropped: 0,
                errors: 0,
            },
            dir: PathBuf::new(),
        };
        assert_eq!(whole.problem(), None);
        let unsealed = Closed {
            sealed: Sealed {
                seal: None,
                reason: Some("x".into()),
                dropped: 0,
                errors: 0,
            },
            ..whole
        };
        assert_eq!(
            unsealed.problem().as_deref(),
            Some("the record could not be sealed")
        );
        let dropped = Closed {
            sealed: Sealed {
                seal: Some([0; 32]),
                reason: None,
                dropped: 5,
                errors: 1,
            },
            ..unsealed
        };
        assert_eq!(
            dropped.problem().as_deref(),
            Some("the record is incomplete: 5 bytes of output and 1 lines or blocks not written")
        );
        // either number alone is enough, and neither is whole (null control)
        for (bytes, errors, said) in [(5, 0, true), (0, 1, true), (0, 0, false)] {
            let closed = Closed {
                sealed: Sealed {
                    seal: Some([0; 32]),
                    reason: None,
                    dropped: bytes,
                    errors,
                },
                dir: PathBuf::new(),
            };
            assert_eq!(closed.problem().is_some(), said, "{bytes} {errors}");
        }
    }
    #[test]
    fn the_user_of_a_session_is_the_user_of_the_output_of_ssh_dash_g() {
        let sample =
            b"host web01\nport 22\nuser alice\nhostname 10.0.0.5\nidentityfile ~/.ssh/id_ed25519\n";
        assert_eq!(config_user(Some(sample)), "alice");
        // Null controls: no output of `ssh -G`, and an output that has no user line.
        assert_eq!(config_user(None), "");
        assert_eq!(config_user(Some(b"host web01\nport 22\n")), "");
        // A user that is no UTF-8 is written with the replacement character.
        assert_eq!(config_user(Some(b"user al\xffce\n")), "al\u{fffd}ce");
    }

    #[test]
    fn a_command_is_placed_where_the_output_ended_when_the_user_pressed_enter() {
        let mut rig = rig();
        let first = rig.prompt(1, 0);
        let second = rig.prompt(2, 0);
        // Ten bytes reached the record before the reader of the marks saw any: the places are those of the record.
        rig.recorder.output(&[b'x'; 10], rig.t0);
        rig.out(&first, 0);
        rig.typed(b"\r", 1);
        rig.out(&second, 2);
        // The first command is in the file as soon as its prompt came, not when the session ends.
        assert_eq!(of_type(&lines(rig.recorder.dir()), "cmd").len(), 1);
        rig.typed(b"\r", 3);
        let third = rig.prompt(3, 0);
        rig.out(&third, 4);
        assert_eq!(of_type(&lines(rig.recorder.dir()), "cmd").len(), 2);
        let (dir, events, base) = rig.sealed();
        let cmds = of_type(&events, "cmd");
        assert_eq!(cmds.len(), 2, "{events:?}");
        // The place is in `stream.raw`: after the first prompt, and after the second.
        let (l1, l2) = (first.len() as u64, second.len() as u64);
        assert_eq!(cmds[0]["off"], 10 + l1);
        assert_eq!(cmds[1]["off"], 10 + l1 + l2);
        assert_eq!(
            std::fs::metadata(dir.join("stream.raw")).unwrap().len(),
            10 + l1 + l2 + third.len() as u64
        );
        tidy(&base);
    }
}
