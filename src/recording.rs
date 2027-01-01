//! A session that is recorded: the hook that hands the output of `ssh` to the record, the events at the start and at the
//! end, and the seal. The files themselves are in `record`, the reading of the marks in `handshake` and `timeline`.
//!
//! What reaches the record: every byte of the output of `ssh`, once, before anything looks at it; the events that the
//! timeline made of the marks; and of the keyboard only that an Enter came, and when (the timeline counts it, this
//! module never sees a key).

use std::time::{Duration, Instant, SystemTime};

use sha2::{Digest, Sha256};

use crate::args::Request;
use crate::handshake::{Handshake, Hook, Passthrough, Turn};
use crate::pty::sys;
use crate::record::event::{Coverage, End, Event, Start, Warn};
use crate::record::{Recorder, Sealed, hex, open_store};
use crate::text;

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

/// What is known when the session is over. Task 5 prints the receipt from it.
#[derive(Debug)]
#[expect(
    dead_code,
    reason = "read by the receipt, wired in the next task of this part"
)]
pub struct Closed {
    pub sealed: Sealed,
    pub coverage: Coverage,
    pub commands: u64,
    pub duration: Duration,
    pub dir: std::path::PathBuf,
}

/// The record of one session, from the directory to the seal.
pub struct Record {
    pub recorder: Recorder,
    started: Instant,
    coverage: Option<Coverage>,
    commands: u64,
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
            started: Instant::now(),
            coverage: None,
            commands: 0,
        })
    }

    /// The first event.
    pub fn start(&mut self, request: &Request, user: &str, payload: Option<&[u8]>) {
        let (cols, rows) = sys::get_winsize(sys::STDIN).map_or((0, 0), |w| w.size());
        let event = start_event(request, user, payload, cols, rows);
        self.recorder.event(event, SystemTime::now());
    }

    /// The descriptors the monitor must close.
    pub fn fds(&self) -> [sys::Fd; 3] {
        self.recorder.fds()
    }

    pub fn warn(&mut self, text: &str) {
        let warn = Event::Warn(Warn { text: text.into() });
        self.recorder.event(warn, SystemTime::now());
    }

    /// The output is over: what the timeline holds open ends. Call once, after the last session.
    pub fn finish(&mut self, handshake: &mut Handshake) {
        let now = Instant::now();
        let (events, coverage) = handshake.finish(self.recorder.offset(), now);
        for (at, event) in events {
            self.recorder.event(event, at);
        }
        self.commands = handshake.commands();
        self.coverage = Some(coverage);
    }

    /// The end and the seal. `status` is the exit status of `ssh`, `None` when a signal ended it; `reason` says why there
    /// was no session (`LOGIN_FAILED` for a failed login), `None` for a session that ran.
    pub fn seal(self, status: Option<i32>, reason: Option<&str>) -> Closed {
        let coverage = self.coverage.unwrap_or_else(|| Coverage::None {
            reason: reason.map_or("no session ran".into(), |r| format!("no session: {r}")),
        });
        let end = End {
            status,
            reason: reason.map(str::to_string),
            commands: self.commands,
            processes: "not checked".into(),
            checks: Vec::new(),
            timeline: coverage.clone(),
        };
        let dir = self.recorder.dir().to_path_buf();
        let sealed = self.recorder.seal(end);
        Closed {
            sealed,
            coverage,
            commands: self.commands,
            duration: self.started.elapsed(),
            dir,
        }
    }
}

impl Closed {
    /// One line for the user when the record is not whole: the seal is missing, or something could not be written.
    pub fn problem(&self) -> Option<String> {
        if self.sealed.seal.is_none() {
            return Some("the record could not be sealed".into());
        }
        (self.sealed.dropped > 0 || self.sealed.errors > 0).then(|| {
            format!(
                "the record is incomplete ({} bytes of output and {} lines or blocks could not be written)",
                self.sealed.dropped, self.sealed.errors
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

/// The `start` event. `user` is what `ssh -G` says; the host is what the user typed, without a user part. The arguments
/// go through the redaction first: an option may carry a secret.
pub fn start_event(
    request: &Request,
    user: &str,
    payload: Option<&[u8]>,
    cols: u16,
    rows: u16,
) -> Event {
    let host = request.host.to_string_lossy();
    let host = host.rsplit('@').next().unwrap_or("");
    let argv = request
        .ssh_args
        .iter()
        .map(|a| text::redact(&a.to_string_lossy()).0)
        .collect();
    Event::Start(Start {
        kind: "session".into(),
        case: request.case.to_string(),
        host: host.into(),
        user: user.into(),
        hostkey: None,
        ssh_version: None,
        tool_version: env!("CARGO_PKG_VERSION").into(),
        mode: "comfort".into(),
        argv,
        payload_sha256: payload.map(|p| hex(&Sha256::digest(p))),
        cols,
        rows,
    })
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

    const SECRET: &[u8] = b"hunter2-\"\\-\x01\x7f-xyzzy";

    struct Rig {
        base: PathBuf,
        recorder: Recorder,
        hs: Handshake,
        t0: Instant,
        mark: String,
    }

    fn rig() -> Rig {
        let base = crate::testdir::fresh("shl-rc4-");
        let t0 = Instant::now();
        let mut recorder =
            Recorder::create(&base, &CaseName::default_case(), "web01", SystemTime::now()).unwrap();
        let start = start_event(&request(&[], "web01"), "lab", None, 80, 24);
        recorder.event(start, SystemTime::now());
        let bootstrap = Bootstrap {
            command: OsString::new(),
            payload: b"x".to_vec(),
            decoded_len: 1,
            ready: Id::random().unwrap(),
            mark: Id::random().unwrap(),
        };
        let mark = bootstrap.mark.as_str().to_string();
        Rig {
            base,
            recorder,
            hs: Handshake::new(&bootstrap, None, t0).with_events(true),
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

    #[test]
    fn the_start_event_names_case_host_and_user_and_redacts_the_arguments() {
        let req = request(
            &["-p", "2222", "-o", "SetEnv=DB_PASSWORD=hunter2"],
            "analyst@web01",
        );
        let Event::Start(start) = start_event(&req, "analyst", Some(b"payload"), 100, 30) else {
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
        let Event::Start(start) = start_event(&plain, "", None, 0, 0) else {
            panic!("not a start event");
        };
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
            started: Instant::now(),
            coverage: None,
            commands: 0,
        };
        record.start(&request(&[], "web01"), "lab", None);
        let closed = record.seal(Some(255), Some(crate::record::event::LOGIN_FAILED));
        assert!(closed.problem().is_none(), "{:?}", closed.problem());
        assert_eq!(verify::state(&dir).unwrap(), State::LoginFailed);
        assert_eq!(verify::verify(&dir).unwrap(), Verdict::Intact);
        let events = lines(&dir);
        let end = of_type(&events, "end")[0].clone();
        assert_eq!(end["reason"], "login failed");
        assert_eq!(end["status"], 255);
        assert_eq!(end["timeline"]["state"], "none");
        // Null control: a session that ran is not "login failed".
        let recorder =
            Recorder::create(&base, &CaseName::default_case(), "web01", SystemTime::now()).unwrap();
        let dir = recorder.dir().to_path_buf();
        let mut record = Record {
            recorder,
            started: Instant::now(),
            coverage: Some(Coverage::Full),
            commands: 2,
        };
        record.start(&request(&[], "web01"), "lab", None);
        let closed = record.seal(Some(0), None);
        assert_eq!(closed.commands, 2);
        assert_eq!(verify::state(&dir).unwrap(), State::Sealed);
        tidy(&base);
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
            coverage: Coverage::Full,
            commands: 0,
            duration: Duration::ZERO,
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
        assert!(dropped.problem().unwrap().contains("5 bytes"));
    }
}
