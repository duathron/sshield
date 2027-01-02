//! Tests of the record. Each test that says "null control" runs the same steps without the fault and must see the good
//! result, so that a red test is red for the fault and not for the set-up.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

use serde_json::Value;

use super::event::{Cmd, Conn, Coverage, LOGIN_FAILED, Start, StartSource, TextSource};
use super::verify::{
    RAW_CAP, Report, State, Verdict, check_raw_within, glance_as, hash_file, report_as, state_as,
};
use super::*;
use crate::pty::support::{in_child, ok_child};

/// A directory of the test, removed at its end.
struct Base(PathBuf, crate::pty::support::OwnDescriptors);

impl Base {
    fn new() -> Base {
        // No other test forks while this one holds files that a lock is read from: a copy of a descriptor in a child
        // holds the lock too.
        Base(
            crate::testdir::fresh("shl-rec-"),
            crate::pty::support::own_descriptors(),
        )
    }

    fn store(&self) -> PathBuf {
        self.0.join("sshield")
    }
}

impl Drop for Base {
    fn drop(&mut self) {
        let _held = &self.1;
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Runs `body` in a thread and fails when it takes longer than `seconds` (a hostile file must not hold a call up).
fn within<T: Send + 'static>(seconds: u64, body: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(body());
    });
    rx.recv_timeout(Duration::from_secs(seconds))
        .unwrap_or_else(|_| panic!("no result within {seconds} s"))
}

/// Limits for most tests: the standard ones, without the floor of free space (the disk of the machine does not matter).
fn lim() -> Limits {
    Limits {
        min_free: 0,
        reserve: 16 << 10,
        ..Limits::STANDARD
    }
}

fn rec_with(base: &Base, limits: Limits) -> Recorder {
    Recorder::create_with(
        &base.store(),
        &CaseName::default_case(),
        "web01",
        SystemTime::now(),
        limits,
    )
    .unwrap()
}

fn start_event() -> Event {
    Event::Start(Start {
        kind: "session".into(),
        case: "default".into(),
        host: "web01".into(),
        user: "root".into(),
        hostkey: None,
        ssh_version: None,
        tool_version: "0.0.0".into(),
        mode: "plain".into(),
        argv: vec![],
        payload_sha256: None,
        cols: 80,
        rows: 24,
        cut: false,
    })
}

fn cmd_event(nr: u64, text: &str) -> Event {
    let now = Stamp::from(SystemTime::now());
    Event::Cmd(Cmd {
        nr,
        text: Some(text.into()),
        text_source: TextSource::History,
        start: now,
        end: Some(now),
        start_source: StartSource::Mark,
        status: Some(0),
        cwd: Some("/".into()),
        off: 0,
        len: 1,
        level: 0,
    })
}

fn end_event() -> End {
    End {
        status: Some(0),
        reason: None,
        commands: 1,
        processes: "not checked".into(),
        checks: vec![],
        timeline: Coverage::Full,
    }
}

fn conn_event() -> Event {
    Event::Conn(Conn {
        client_ip: "10.0.0.1".into(),
        client_port: 5000,
        server_ip: "10.0.0.2".into(),
        server_port: 22,
    })
}

fn all_bytes() -> Vec<u8> {
    (0..=255u8).collect()
}

/// A session with output in two blocks, a `stream` event, commands and a warning, sealed.
fn full_session(base: &Base) -> (PathBuf, Sealed) {
    let mut r = rec_with(base, lim());
    let t0 = r.started;
    r.event(start_event(), SystemTime::now());
    r.event(conn_event(), SystemTime::now());
    r.output(b"hello \x1b[0m\r\n", t0);
    r.tick(t0 + Duration::from_millis(300));
    r.output(&all_bytes(), t0 + Duration::from_secs(1));
    r.tick(t0 + Duration::from_secs(2));
    r.event(cmd_event(0, "ls"), SystemTime::now());
    r.event(Event::Warn(Warn { text: "w".into() }), SystemTime::now());
    r.tick(t0 + Duration::from_secs(61));
    let dir = r.dir().to_path_buf();
    let sealed = r.seal(end_event());
    (dir, sealed)
}

fn me() -> u32 {
    sys::geteuid()
}

fn report_now(dir: &Path) -> Report {
    report_as(dir, me()).unwrap()
}

fn state_now(dir: &Path) -> State {
    state_as(dir, me()).unwrap()
}

/// A result that is not "running": a copy of a descriptor in a process that another test makes for a moment (between
/// `fork` and `exec`) holds the lock too, so a `Running` that is not wanted is asked for again.
fn settled<T: PartialEq>(running: T, mut ask: impl FnMut() -> T) -> T {
    for _ in 0..100 {
        let now = ask();
        if now != running {
            return now;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    ask()
}

fn report_of(dir: &Path) -> Report {
    let running = Report {
        verdict: Verdict::Running,
        seal: None,
    };
    settled(running, || report_now(dir))
}

fn state_of(dir: &Path) -> State {
    settled(State::Running, || state_now(dir))
}

fn lines_of(dir: &Path) -> Vec<Value> {
    fs::read_to_string(dir.join(EVENTS))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// A copy of a session directory in a new place (mode 0700, the files keep their mode).
fn copy_dir(from: &Path, base: &Base, name: &str) -> PathBuf {
    static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let to = base.0.join(format!("{name}-{n}"));
    fs::DirBuilder::new().mode(0o700).create(&to).unwrap();
    for file in [EVENTS, RAW, IDX] {
        fs::copy(from.join(file), to.join(file)).unwrap();
    }
    to
}

fn inc(dropped: u64, errors: u64) -> Verdict {
    Verdict::Incomplete { dropped, errors }
}

fn altered(report: &Report) -> bool {
    matches!(report.verdict, Verdict::Altered(_))
}

// ---------------------------------------------------------------- names and places

#[test]
fn a_session_id_has_the_utc_the_host_and_four_hex_digits() {
    let at = epoch_plus(1_798_804_800);
    assert_eq!(
        SessionId::new(at, "web01", [0xab, 0x01]).as_str(),
        "20270101T120000Z-web01-ab01"
    );
}

fn epoch_plus(secs: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
}

#[test]
fn a_host_gives_a_safe_part_of_a_name() {
    let now = epoch_plus(0);
    let part = |host: &str| {
        let id = SessionId::new(now, host, [0, 0]);
        let id = id.as_str().to_string();
        id["19700101T000000Z-".len()..id.len() - "-0000".len()].to_string()
    };
    assert_eq!(part("user@web01"), "web01");
    assert_eq!(part("a@b@web01"), "web01");
    assert_eq!(part("[::1]"), "___1_");
    assert_eq!(part("host%eth0"), "host_eth0");
    assert_eq!(part("web-01.example_x"), "web-01.example_x");
    assert_eq!(part(""), "_");
    assert_eq!(part("user@"), "_");
    assert_eq!(part("../x"), ".._x");
    assert_eq!(part("a\0b\nc/d"), "a_b_c_d");
    assert_eq!(part("ä"), "_");
    assert_eq!(part(&"a".repeat(253)).len(), 64);
    // Null control: what is already safe stays as it is.
    assert_eq!(part("Web-01.example.com"), "Web-01.example.com");
}

#[test]
fn a_host_name_of_253_characters_gives_a_directory_that_can_be_made() {
    let base = Base::new();
    let long = "a".repeat(253);
    let r = Recorder::create_with(
        &base.store(),
        &CaseName::default_case(),
        &format!("user@{long}"),
        SystemTime::now(),
        lim(),
    )
    .unwrap();
    let name = r.dir().file_name().unwrap().to_str().unwrap().len();
    assert!(name < 255, "{name}");
    let short = rec_with(&base, lim());
    assert!(short.dir().exists());
}

#[test]
fn the_store_is_below_xdg_data_home_when_that_is_absolute_and_else_below_home() {
    let home = Path::new("/home/x");
    assert_eq!(
        store_dir(home, Some(OsStr::new("/data"))),
        Path::new("/data/sshield")
    );
    for bad in ["relative/dir", "", "."] {
        assert_eq!(
            store_dir(home, Some(OsStr::new(bad))),
            Path::new("/home/x/.local/share/sshield"),
            "{bad:?}"
        );
    }
    assert_eq!(
        store_dir(home, None),
        Path::new("/home/x/.local/share/sshield")
    );
}

#[test]
fn a_store_in_a_synced_folder_is_refused_and_the_message_names_the_ways_out() {
    let base = Base::new();
    let home = base.0.join("home");
    for dir in [
        "Library/Mobile Documents/com~apple~CloudDocs",
        "Library/CloudStorage/OneDrive-X",
        "Dropbox",
        "Dropbox (Personal)",
        "OneDrive - Corp",
        "plain",
    ] {
        fs::create_dir_all(home.join(dir)).unwrap();
    }
    symlink(home.join("Dropbox"), home.join("link")).unwrap();
    for synced in [
        "Library/Mobile Documents/com~apple~CloudDocs/x",
        "Library/CloudStorage/OneDrive-X/x",
        "Dropbox/x",
        "Dropbox (Personal)/x/y",
        "OneDrive - Corp/x",
        "link/x",
    ] {
        let place = home.join(synced);
        assert!(is_synced(&place, &home), "{synced}");
        let error = open_store(&home, Some(place.as_os_str()))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("XDG_DATA_HOME") && error.contains("--no-record"),
            "{error}"
        );
    }
    // Null control: a local place, and one that only looks similar.
    for local in ["plain/x", "Library/x", "Dropbo/x", ".local/share/x"] {
        assert!(!is_synced(&home.join(local), &home), "{local}");
    }
    let made = open_store(&home, Some(home.join("plain").as_os_str())).unwrap();
    assert!(made.is_dir());
}

// ---------------------------------------------------------------- the files

#[test]
fn the_files_and_directories_are_private() {
    let base = Base::new();
    let r = rec_with(&base, lim());
    let dir = r.dir().to_path_buf();
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o7777;
    for d in [
        base.store(),
        base.store().join("cases"),
        base.store().join("cases/default"),
        dir.clone(),
    ] {
        assert_eq!(mode(&d), 0o700, "{}", d.display());
    }
    for f in [RAW, IDX, EVENTS] {
        assert_eq!(mode(&dir.join(f)), 0o600, "{f}");
    }
    assert_eq!(
        fs::read_dir(&dir).unwrap().count(),
        4,
        "three files and the reserve"
    );
}

#[test]
fn the_modes_do_not_depend_on_the_umask() {
    for mask in [0o000, 0o277] {
        let base = Base::new();
        let store = base.store();
        ok_child(in_child(move || {
            sys::umask(mask);
            let Ok(r) = Recorder::create_with(
                &store,
                &CaseName::default_case(),
                "web01",
                SystemTime::now(),
                lim(),
            ) else {
                return false;
            };
            let mode = |p: &Path| fs::metadata(p).map(|m| m.permissions().mode() & 0o7777);
            let dir = r.dir().to_path_buf();
            let dirs = [
                store.clone(),
                store.join("cases"),
                store.join("cases/default"),
                dir.clone(),
            ];
            dirs.iter().all(|d| mode(d).ok() == Some(0o700))
                && [RAW, IDX, EVENTS]
                    .iter()
                    .all(|f| mode(&dir.join(f)).ok() == Some(0o600))
        }));
    }
}

#[test]
fn a_store_directory_of_another_user_or_open_to_others_is_refused_and_a_private_one_is_kept() {
    let base = Base::new();
    let open = base.0.join("open");
    fs::create_dir(&open).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(
        private_dir(&open).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    fs::set_permissions(&open, fs::Permissions::from_mode(0o775)).unwrap();
    assert!(private_dir(&open).is_err(), "group-writable");
    // `cases` open to everybody stops a session before anything is made.
    fs::DirBuilder::new()
        .mode(0o700)
        .create(base.store())
        .unwrap();
    let cases = base.store().join("cases");
    fs::create_dir(&cases).unwrap();
    fs::set_permissions(&cases, fs::Permissions::from_mode(0o777)).unwrap();
    let error = Recorder::create_with(
        &base.store(),
        &CaseName::default_case(),
        "h",
        SystemTime::now(),
        lim(),
    );
    assert!(error.is_err());
    assert!(!cases.join("default").exists());
    // Another owner: the same directory, asked for by a different user number.
    let mine = base.0.join("mine");
    fs::create_dir(&mine).unwrap();
    fs::set_permissions(&mine, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        private_dir_as(&mine, me() + 1)
            .unwrap_err()
            .to_string()
            .contains("another user")
    );
    // Null control: the same directory for its owner is fine, also with a mode of 0750 (put to 0700).
    fs::set_permissions(&mine, fs::Permissions::from_mode(0o750)).unwrap();
    private_dir_as(&mine, me()).unwrap();
    assert_eq!(
        fs::metadata(&mine).unwrap().permissions().mode() & 0o777,
        0o700
    );
    // A link to a directory of ours (the store on another disk) is accepted.
    let target = base.0.join("target");
    fs::create_dir(&target).unwrap();
    let link = base.0.join("link");
    symlink(&target, &link).unwrap();
    private_dir(&link).unwrap();
}

#[test]
fn the_output_is_written_byte_for_byte_with_an_index_of_its_blocks() {
    let base = Base::new();
    let mut r = rec_with(&base, lim());
    let t0 = r.started;
    r.event(start_event(), SystemTime::now());
    r.output(b"abc", t0);
    r.output(b"def", t0 + Duration::from_millis(100));
    assert_eq!(r.offset(), 6);
    r.tick(t0 + Duration::from_millis(250));
    r.output(&all_bytes(), t0 + Duration::from_secs(1));
    r.tick(t0 + Duration::from_secs(2));
    assert_eq!(r.offset(), 262);
    let dir = r.dir().to_path_buf();
    let sealed = r.seal(end_event());
    let mut want = b"abcdef".to_vec();
    want.extend(all_bytes());
    assert_eq!(fs::read(dir.join(RAW)).unwrap(), want);
    assert_eq!(
        fs::read_to_string(dir.join(IDX)).unwrap(),
        "0 6\n1000000 256\n"
    );
    assert_eq!(report_of(&dir).verdict, Verdict::Intact);
    assert_eq!((sealed.dropped, sealed.errors), (0, 0));
}

#[test]
fn every_event_has_the_number_the_time_and_the_hash_of_the_line_before() {
    let base = Base::new();
    let (dir, sealed) = full_session(&base);
    let lines = lines_of(&dir);
    assert!(lines.len() >= 6);
    let text = fs::read_to_string(dir.join(EVENTS)).unwrap();
    let raw_lines: Vec<&str> = text.lines().collect();
    let mut prev = "0".repeat(64);
    for (i, (line, value)) in raw_lines.iter().zip(&lines).enumerate() {
        assert_eq!(value["v"], 1);
        assert_eq!(value["n"], i as u64);
        assert_eq!(value["prev"], prev.as_str());
        let t = value["t"].as_str().unwrap();
        assert!(
            t.len() == 24 && t.ends_with('Z') && &t[10..11] == "T",
            "{t}"
        );
        prev = hex(&sha(line.as_bytes()));
    }
    let kinds: Vec<&str> = lines.iter().map(|l| l["type"].as_str().unwrap()).collect();
    assert_eq!(kinds[0], "start");
    assert_eq!(&kinds[kinds.len() - 2..], ["end", "seal"]);
    assert!(kinds.contains(&"stream"));
    // The seal is the hash of the seal line.
    assert_eq!(hex(&sealed.seal.unwrap()), prev);
    assert_eq!(report_of(&dir).seal, sealed.seal);
    // The stream event names what is written.
    let stream = lines.iter().find(|l| l["type"] == "stream").unwrap();
    let raw = fs::read(dir.join(RAW)).unwrap();
    assert_eq!(stream["off"], raw.len() as u64);
    assert_eq!(stream["sha256"], hex(&sha(&raw)).as_str());
}

#[test]
fn a_session_in_the_files_is_intact_and_sealed_and_a_second_one_gets_its_own_directory() {
    let base = Base::new();
    let (first, _) = full_session(&base);
    let (second, _) = full_session(&base);
    assert_ne!(first, second);
    for dir in [&first, &second] {
        assert_eq!(report_of(dir).verdict, Verdict::Intact);
        assert_eq!(state_of(dir), State::Sealed);
    }
}

// ---------------------------------------------------------------- the clock of the writer

#[test]
fn a_byte_waits_250_milliseconds_in_the_buffer_and_the_deadline_says_when() {
    let base = Base::new();
    let mut r = rec_with(&base, lim());
    let t0 = r.started;
    let raw = r.dir().join(RAW);
    assert_eq!(r.deadline(), Some(t0 + Duration::from_secs(60)));
    r.output(b"x", t0);
    assert_eq!(r.deadline(), Some(t0 + Duration::from_millis(250)));
    r.tick(t0 + Duration::from_millis(249));
    assert_eq!(fs::metadata(&raw).unwrap().len(), 0, "not yet");
    r.tick(t0 + Duration::from_millis(250));
    assert_eq!(fs::metadata(&raw).unwrap().len(), 1);
    assert_eq!(r.deadline(), Some(t0 + Duration::from_secs(60)));
    // 64 KB go out at once.
    r.output(&vec![7u8; FLUSH_BYTES - 1], t0);
    assert_eq!(fs::metadata(&raw).unwrap().len(), 1);
    r.output(b"y", t0);
    assert_eq!(fs::metadata(&raw).unwrap().len(), 1 + FLUSH_BYTES as u64);
}

#[test]
fn a_stream_event_comes_after_60_seconds_of_rest_and_after_a_megabyte() {
    let base = Base::new();
    let mut r = rec_with(&base, lim());
    let t0 = r.started;
    r.event(start_event(), SystemTime::now());
    r.tick(t0 + Duration::from_secs(59));
    assert_eq!(lines_of(r.dir()).len(), 1);
    r.tick(t0 + Duration::from_secs(60));
    let lines = lines_of(r.dir());
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[1]["type"], "stream");
    assert_eq!(lines[1]["off"], 0);
    assert_eq!(lines[1]["sha256"], hex(&sha(b"")).as_str());
    assert_eq!(r.deadline(), Some(t0 + Duration::from_secs(120)));
    // A megabyte: the event comes with the write, not with the clock.
    for _ in 0..16 {
        r.output(&vec![1u8; 64 << 10], t0 + Duration::from_secs(61));
    }
    let streams = lines_of(r.dir())
        .iter()
        .filter(|l| l["type"] == "stream")
        .count();
    assert_eq!(streams, 2);
    // Null control: 15 blocks are not enough.
    let mut quiet = rec_with(&base, lim());
    let q0 = quiet.started;
    quiet.event(start_event(), SystemTime::now());
    for _ in 0..15 {
        quiet.output(&vec![1u8; 64 << 10], q0 + Duration::from_secs(1));
    }
    assert_eq!(lines_of(quiet.dir()).len(), 1);
}

#[test]
fn the_time_of_a_line_is_the_start_plus_the_time_gone_by_since_then() {
    let base = Base::new();
    let started = epoch_plus(1_798_804_800);
    let mut r = Recorder::create_with(
        &base.store(),
        &CaseName::default_case(),
        "web01",
        started,
        lim(),
    )
    .unwrap();
    let t0 = r.started;
    assert_eq!(r.wall(t0), started);
    assert_eq!(
        r.wall(t0 + Duration::from_millis(90_250)),
        started + Duration::from_millis(90_250)
    );
    r.event(start_event(), started);
    r.output(b"x", t0);
    r.tick(t0 + Duration::from_secs(90));
    let lines = lines_of(r.dir());
    assert_eq!(lines[1]["type"], "stream");
    assert_eq!(lines[1]["t"], "2027-01-01T12:01:30.000Z");
    let dir = r.dir().to_path_buf();
    r.seal(end_event());
    // The end and the seal take the time of the clock that runs (the `stream` line above is on a made-up clock): never
    // before the start, and in the order of the lines.
    let lines = lines_of(&dir);
    let times: Vec<&str> = lines.iter().map(|l| l["t"].as_str().unwrap()).collect();
    assert_eq!(times[0], "2027-01-01T12:00:00.000Z");
    assert_eq!(lines[2]["type"], "end");
    assert_eq!(lines[3]["type"], "seal");
    assert!(
        times[2] >= times[0] && times[3] >= times[2],
        "the end is not before the start: {times:?}"
    );
}

// ---------------------------------------------------------------- limits

fn kinds(dir: &Path) -> Vec<String> {
    lines_of(dir)
        .iter()
        .map(|l| l["type"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn the_raw_size_limit_stops_the_output_counts_the_rest_and_the_session_is_incomplete() {
    let base = Base::new();
    let limits = Limits {
        raw_max: 100,
        ..lim()
    };
    let mut r = rec_with(&base, limits);
    let t0 = r.started;
    r.event(start_event(), SystemTime::now());
    r.output(&[b'a'; 250], t0);
    r.tick(t0 + Duration::from_secs(1));
    r.output(&[b'b'; 40], t0 + Duration::from_secs(2));
    assert_eq!(r.offset(), 290);
    let dir = r.dir().to_path_buf();
    let sealed = r.seal(end_event());
    assert_eq!(fs::read(dir.join(RAW)).unwrap(), vec![b'a'; 100]);
    assert_eq!((sealed.dropped, sealed.errors), (190, 0));
    assert_eq!(report_of(&dir).verdict, inc(190, 0));
    assert_eq!(state_of(&dir), State::Incomplete);
    let warns = kinds(&dir).iter().filter(|k| *k == "warn").count();
    assert_eq!(warns, 1, "once");
    // Null control: the same output under the standard limit.
    let base2 = Base::new();
    let mut ok = rec_with(&base2, lim());
    let t1 = ok.started;
    ok.event(start_event(), SystemTime::now());
    ok.output(&[b'a'; 250], t1);
    let dir2 = ok.dir().to_path_buf();
    assert_eq!(ok.seal(end_event()).dropped, 0);
    assert_eq!(report_of(&dir2).verdict, Verdict::Intact);
}

/// Five blocks of one byte each, a block each millisecond; their lines of `stream.idx` are `1000 1`, `2000 1` and so on,
/// 7 bytes each. Returns the store (which holds the folder), the folder, the seal and the number of lines that
/// `stream.idx` holds.
fn five_blocks_with_an_index_of_at_most(idx_max: u64) -> (Base, PathBuf, Sealed, usize) {
    let base = Base::new();
    let limits = Limits { idx_max, ..lim() };
    let mut r = rec_with(&base, limits);
    let t0 = r.started;
    r.event(start_event(), SystemTime::now());
    for n in 1..=5u64 {
        let at = t0 + Duration::from_millis(n);
        r.output(b"x", at);
        r.tick(at + Duration::from_millis(300));
    }
    let dir = r.dir().to_path_buf();
    let sealed = r.seal(end_event());
    assert_eq!(
        fs::read(dir.join(RAW)).unwrap(),
        b"xxxxx",
        "the output is whole"
    );
    let lines = fs::read_to_string(dir.join(IDX)).unwrap().lines().count();
    (base, dir, sealed, lines)
}

#[test]
fn the_index_stops_at_its_limit_and_the_record_is_incomplete_and_never_altered() {
    // Null control: a limit that holds all five lines (35 bytes) gives an intact record.
    let (_base, dir, sealed, lines) = five_blocks_with_an_index_of_at_most(35);
    assert_eq!((lines, sealed.dropped, sealed.errors), (5, 0, 0));
    assert_eq!(report_of(&dir).verdict, Verdict::Intact);
    // One byte less: the fifth line does not fit; the index stops there and says so once.
    let (_base, dir, sealed, lines) = five_blocks_with_an_index_of_at_most(34);
    assert_eq!((lines, sealed.dropped, sealed.errors), (4, 0, 1));
    assert_eq!(fs::metadata(dir.join(IDX)).unwrap().len(), 28);
    let report = report_of(&dir);
    assert_eq!(report.verdict, inc(0, 1), "incomplete, not altered");
    assert_eq!(state_of(&dir), State::Incomplete);
    let warns: Vec<String> = lines_of(&dir)
        .iter()
        .filter(|l| l["type"] == "warn")
        .map(|l| l["text"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(warns, ["stream.idx stopped: the size limit is reached"]);
    // A limit in the middle of a line: no half line is written.
    let (_base, dir, _, lines) = five_blocks_with_an_index_of_at_most(20);
    assert_eq!(lines, 2);
    assert_eq!(fs::metadata(dir.join(IDX)).unwrap().len(), 14);
    assert_eq!(report_of(&dir).verdict, inc(0, 1));
}

#[test]
fn the_index_of_a_session_has_the_limit_that_verify_reads() {
    assert_eq!(Limits::STANDARD.idx_max, IDX_MAX);
}

#[test]
fn the_output_stops_when_little_space_is_left_on_the_disk() {
    let base = Base::new();
    let limits = Limits {
        min_free: u64::MAX,
        ..lim()
    };
    let mut r = rec_with(&base, limits);
    let t0 = r.started;
    r.event(start_event(), SystemTime::now());
    // The space is looked at after 5 s.
    r.output(b"first", t0);
    r.tick(t0 + Duration::from_secs(5));
    r.output(b"second", t0 + Duration::from_secs(6));
    let dir = r.dir().to_path_buf();
    let sealed = r.seal(end_event());
    assert_eq!(fs::read(dir.join(RAW)).unwrap(), b"");
    assert_eq!(sealed.dropped, 11);
    assert_eq!(report_of(&dir).verdict, inc(11, 0));
    // Null control: a floor of zero lets it all through.
    let base2 = Base::new();
    let mut ok = rec_with(&base2, lim());
    let t1 = ok.started;
    ok.event(start_event(), SystemTime::now());
    ok.output(b"first", t1);
    ok.tick(t1 + Duration::from_secs(5));
    ok.output(b"second", t1 + Duration::from_secs(6));
    let dir2 = ok.dir().to_path_buf();
    ok.seal(end_event());
    assert_eq!(fs::read(dir2.join(RAW)).unwrap(), b"firstsecond");
}

#[test]
fn at_most_100_warnings_and_the_last_one_says_so() {
    let base = Base::new();
    let mut r = rec_with(&base, lim());
    r.event(start_event(), SystemTime::now());
    for i in 0..150 {
        r.event(
            Event::Warn(Warn {
                text: format!("w{i}"),
            }),
            SystemTime::now(),
        );
    }
    let dir = r.dir().to_path_buf();
    r.seal(end_event());
    let lines = lines_of(&dir);
    let warns: Vec<&Value> = lines.iter().filter(|l| l["type"] == "warn").collect();
    assert_eq!(warns.len(), 100);
    assert_eq!(warns[98]["text"], "w98");
    assert_eq!(warns[99]["text"], "no more warnings are recorded");
    assert_eq!(report_of(&dir).verdict, Verdict::Intact);
}

#[test]
fn the_events_stop_at_their_limit_with_room_left_for_the_last_two_lines() {
    let base = Base::new();
    let limits = Limits {
        events_max: 3000,
        ..lim()
    };
    let mut r = rec_with(&base, limits);
    r.event(start_event(), SystemTime::now());
    for i in 0..60 {
        r.event(cmd_event(i, &"x".repeat(100)), SystemTime::now());
    }
    let dir = r.dir().to_path_buf();
    let sealed = r.seal(end_event());
    assert!(sealed.seal.is_some());
    assert!(sealed.errors > 0, "the lost events are counted");
    let size = fs::metadata(dir.join(EVENTS)).unwrap().len();
    assert!(size < 3000 + 2000, "{size}");
    let k = kinds(&dir);
    assert_eq!(&k[k.len() - 2..], ["end", "seal"]);
    assert_eq!(k.iter().filter(|k| *k == "warn").count(), 1);
    assert_eq!(report_of(&dir).verdict, inc(0, sealed.errors));
    assert_eq!(state_of(&dir), State::Incomplete);
    let seal = lines_of(&dir).pop().unwrap();
    assert_eq!(seal["write_errors"], sealed.errors);
}

#[test]
fn a_start_line_lost_to_a_full_disk_is_incomplete_and_one_that_was_removed_is_altered() {
    // The disk is full before the start line: the seal is honest and says how many lines were not written.
    let base = Base::new();
    let limits = Limits {
        events_max: 0,
        ..lim()
    };
    let mut r = rec_with(&base, limits);
    r.event(start_event(), SystemTime::now());
    let dir = r.dir().to_path_buf();
    let sealed = r.seal(end_event());
    assert!(sealed.seal.is_some() && sealed.errors > 0, "{sealed:?}");
    assert_eq!(kinds(&dir)[0], "warn");
    assert_eq!(report_of(&dir).verdict, inc(0, sealed.errors));
    assert_eq!(state_of(&dir), State::Incomplete);
    // Null control: a start line that somebody removed from an intact record is altered (the numbering breaks).
    let (ok, _) = full_session(&base);
    assert_eq!(report_of(&ok).verdict, Verdict::Intact);
    let text = fs::read_to_string(ok.join(EVENTS)).unwrap();
    let without: String = text.lines().skip(1).map(|l| format!("{l}\n")).collect();
    fs::write(ok.join(EVENTS), without).unwrap();
    assert!(matches!(report_of(&ok).verdict, Verdict::Altered(_)));
    // Null control: a first line that is not a start, in a record whose seal says that nothing failed.
    let mut r = rec_with(&base, lim());
    r.event(
        Event::Warn(Warn {
            text: "first".into(),
        }),
        SystemTime::now(),
    );
    let dir = r.dir().to_path_buf();
    let sealed = r.seal(end_event());
    assert_eq!(sealed.errors, 0);
    assert_eq!(
        report_of(&dir).verdict,
        Verdict::Altered("events.jsonl line 1 is not the start".into())
    );
    // Null control: without a seal nothing vouches for the missing start line either.
    let mut r = rec_with(&base, lim());
    r.event(
        Event::Warn(Warn {
            text: "first".into(),
        }),
        SystemTime::now(),
    );
    let dir = r.dir().to_path_buf();
    drop(r);
    assert_eq!(
        report_of(&dir).verdict,
        Verdict::Altered("events.jsonl line 1 is not the start".into())
    );
}

// ---------------------------------------------------------------- the lock and the states

#[test]
fn a_running_session_holds_its_lock_and_is_running_for_both_readers() {
    let base = Base::new();
    let mut r = rec_with(&base, lim());
    r.event(start_event(), SystemTime::now());
    let dir = r.dir().to_path_buf();
    assert_eq!(state_now(&dir), State::Running);
    assert_eq!(report_now(&dir).verdict, Verdict::Running);
    drop(r);
    // Null control: the tool went away without the seal: the lock is free, the session is unsealed.
    assert_eq!(state_of(&dir), State::Unsealed);
    assert_eq!(report_of(&dir).verdict, Verdict::Unsealed);
}

#[test]
fn a_failed_login_is_sealed_and_shown_as_such() {
    let base = Base::new();
    let mut r = rec_with(&base, lim());
    r.event(start_event(), SystemTime::now());
    let dir = r.dir().to_path_buf();
    let mut end = end_event();
    end.status = Some(255);
    end.reason = Some(LOGIN_FAILED.into());
    r.seal(end);
    assert_eq!(state_of(&dir), State::LoginFailed);
    assert_eq!(report_of(&dir).verdict, Verdict::Intact);
    // Null control: a normal end is `Sealed`.
    let (ok, _) = full_session(&base);
    assert_eq!(state_of(&ok), State::Sealed);
}

#[test]
fn an_empty_events_file_is_running_while_young_and_unsealed_when_old() {
    let base = Base::new();
    let dir = base.0.join("s");
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let file = dir.join(EVENTS);
    fs::write(&file, b"").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(state_now(&dir), State::Running);
    assert_eq!(report_now(&dir).verdict, Verdict::Running);
    let old = SystemTime::now() - Duration::from_secs(30);
    fs::File::options()
        .write(true)
        .open(&file)
        .unwrap()
        .set_modified(old)
        .unwrap();
    assert_eq!(state_of(&dir), State::Unsealed);
    assert_eq!(report_of(&dir).verdict, Verdict::Unsealed);
}

// ---------------------------------------------------------------- S3: a change is found

#[test]
fn a_session_that_is_not_changed_is_intact_null_control_for_the_next_tests() {
    let base = Base::new();
    let (dir, sealed) = full_session(&base);
    let copy = copy_dir(&dir, &base, "copy");
    let report = report_of(&copy);
    assert_eq!(report.verdict, Verdict::Intact);
    assert_eq!(report.seal, sealed.seal);
}

#[test]
fn a_changed_byte_in_any_file_is_found() {
    let base = Base::new();
    let (dir, sealed) = full_session(&base);
    let seal_starts = {
        let text = fs::read(dir.join(EVENTS)).unwrap();
        let body = &text[..text.len() - 1];
        body.iter().rposition(|b| *b == b'\n').unwrap() + 1
    };
    let mut tested = 0;
    for file in [EVENTS, RAW, IDX] {
        let original = fs::read(dir.join(file)).unwrap();
        for at in 0..original.len() {
            let copy = copy_dir(&dir, &base, "flip");
            let mut bytes = original.clone();
            bytes[at] ^= 0x01;
            fs::write(copy.join(file), &bytes).unwrap();
            let report = report_of(&copy);
            // A change in a line before the seal line is found by the chain or the seal; a change in the seal line itself
            // changes its hash, which is the seal.
            let found = if file == EVENTS && at >= seal_starts {
                report.verdict != Verdict::Intact || report.seal != sealed.seal
            } else {
                report.verdict != Verdict::Intact
            };
            assert!(found, "{file} byte {at}: {report:?}");
            tested += 1;
            fs::remove_dir_all(&copy).unwrap();
        }
    }
    assert!(tested > 1000, "{tested}");
}

#[test]
fn a_line_that_is_deleted_swapped_or_added_is_found() {
    let base = Base::new();
    let (dir, _) = full_session(&base);
    let text = fs::read_to_string(dir.join(EVENTS)).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let with = |name: &str, new: Vec<&str>| {
        let copy = copy_dir(&dir, &base, name);
        let mut body = new.join("\n");
        body.push('\n');
        fs::write(copy.join(EVENTS), body).unwrap();
        report_of(&copy)
    };
    // Deleted: any line but the seal line and the end line (then the seal is the one that names the file).
    for i in 0..lines.len() - 1 {
        let mut rest = lines.clone();
        rest.remove(i);
        let report = with("del", rest);
        assert!(
            altered(&report) || report.verdict == Verdict::Unsealed,
            "{i}: {report:?}"
        );
        if i + 1 < lines.len() - 1 {
            assert!(altered(&report), "a line in the middle: {i}: {report:?}");
        }
    }
    // Swapped.
    for i in 0..lines.len() - 1 {
        let mut swapped = lines.clone();
        swapped.swap(i, i + 1);
        assert!(altered(&with("swap", swapped)), "{i}");
    }
    // A line copied after the seal, and a second seal.
    let mut more = lines.clone();
    more.push(lines[1]);
    assert!(altered(&with("add", more)));
    let mut twice = lines.clone();
    twice.push(lines[lines.len() - 1]);
    assert!(altered(&with("seal2", twice)));
    // Null control: the lines as they are.
    assert_eq!(with("same", lines).verdict, Verdict::Intact);
}

#[test]
fn a_cut_off_end_is_unsealed_when_the_chain_before_it_is_intact() {
    let base = Base::new();
    let (dir, _) = full_session(&base);
    let original = fs::read(dir.join(EVENTS)).unwrap();
    let newlines: Vec<usize> = original
        .iter()
        .enumerate()
        .filter(|(_, b)| **b == b'\n')
        .map(|(i, _)| i)
        .collect();
    let cut = |name: &str, len: usize| {
        let copy = copy_dir(&dir, &base, name);
        fs::write(copy.join(EVENTS), &original[..len]).unwrap();
        (report_of(&copy), state_of(&copy))
    };
    // At the end of a line: the seal is gone.
    for (k, end) in newlines.iter().take(newlines.len() - 1).enumerate() {
        let (report, state) = cut("lines", end + 1);
        assert_eq!(report.verdict, Verdict::Unsealed, "{k}");
        assert_eq!(state, State::Unsealed, "{k}");
    }
    // In the middle of a line: a torn write.
    let seal_start = newlines[newlines.len() - 2] + 1;
    for len in [seal_start + 1, seal_start + 20, original.len() - 1] {
        let (report, state) = cut("torn", len);
        assert_eq!(report.verdict, Verdict::Unsealed, "{len}");
        assert_eq!(state, State::Unsealed, "{len}");
    }
    // A torn line that is not the last cannot be: what follows a line without its end is text of that line.
    let (report, _) = cut("all", original.len());
    assert_eq!(report.verdict, Verdict::Intact);
    // A shorter raw file than the seal says, and a longer one.
    let copy = copy_dir(&dir, &base, "short");
    let raw = fs::read(copy.join(RAW)).unwrap();
    fs::write(copy.join(RAW), &raw[..raw.len() - 1]).unwrap();
    assert!(altered(&report_of(&copy)));
    let copy = copy_dir(&dir, &base, "long");
    let mut longer = raw.clone();
    longer.push(0);
    fs::write(copy.join(RAW), longer).unwrap();
    assert!(altered(&report_of(&copy)));
}

/// A session directory whose `events.jsonl` is made from the given objects, each with the correct `prev`; `raw` and `idx`
/// are empty. `v` and `n` are taken as given.
fn forge(base: &Base, name: &str, objects: &[Value]) -> PathBuf {
    let dir = base.0.join(name);
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let mut prev = "0".repeat(64);
    let mut text = String::new();
    for object in objects {
        let mut object = object.clone();
        if object.is_object() {
            object["prev"] = Value::String(prev.clone());
        }
        let line = serde_json::to_string(&object).unwrap();
        prev = hex(&sha(line.as_bytes()));
        text.push_str(&line);
        text.push('\n');
    }
    for (file, content) in [(EVENTS, text.as_bytes()), (RAW, b""), (IDX, b"")] {
        fs::write(dir.join(file), content).unwrap();
        fs::set_permissions(dir.join(file), fs::Permissions::from_mode(0o600)).unwrap();
    }
    dir
}

fn plain(n: u64, kind: &str) -> Value {
    serde_json::json!({"v": 1, "n": n, "t": "2027-01-01T00:00:00.000Z", "type": kind})
}

fn seal_object(n: u64) -> Value {
    let empty = hex(&sha(b""));
    serde_json::json!({"v": 1, "n": n, "t": "2027-01-01T00:00:00.000Z", "type": "seal",
        "stream_bytes": 0, "stream_sha256": empty, "idx_bytes": 0, "idx_sha256": empty,
        "files": 0, "dropped_bytes": 0, "write_errors": 0})
}

#[test]
fn the_rules_for_the_lines_each_with_the_good_form_as_null_control() {
    let base = Base::new();
    let good = [plain(0, "start"), plain(1, "warn"), seal_object(2)];
    assert_eq!(
        report_of(&forge(&base, "good", &good)).verdict,
        Verdict::Intact
    );
    let cases: Vec<(&str, Vec<Value>)> = vec![
        (
            "gap in n",
            vec![plain(0, "start"), plain(2, "warn"), seal_object(3)],
        ),
        (
            "double n",
            vec![plain(0, "start"), plain(0, "warn"), seal_object(2)],
        ),
        (
            "does not start at 0",
            vec![plain(1, "start"), seal_object(2)],
        ),
        (
            "first line is not start",
            vec![plain(0, "warn"), seal_object(1)],
        ),
        (
            "unknown version",
            vec![
                plain(0, "start"),
                serde_json::json!({"v": 2, "n": 1, "type": "warn"}),
                seal_object(2),
            ],
        ),
        (
            "no version",
            vec![
                plain(0, "start"),
                serde_json::json!({"n": 1, "type": "warn"}),
                seal_object(2),
            ],
        ),
        (
            "line after the seal",
            vec![plain(0, "start"), seal_object(1), plain(2, "warn")],
        ),
        (
            "two seals",
            vec![plain(0, "start"), seal_object(1), seal_object(2)],
        ),
        ("malformed seal", vec![plain(0, "start"), plain(1, "seal")]),
        (
            "stream event without fields",
            vec![plain(0, "start"), plain(1, "stream"), seal_object(2)],
        ),
        (
            "stream hash wrong",
            vec![
                plain(0, "start"),
                serde_json::json!({"v": 1, "n": 1, "type": "stream", "off": 0, "sha256": "00"}),
                seal_object(2),
            ],
        ),
        (
            "stream offset past the end",
            vec![
                plain(0, "start"),
                serde_json::json!({"v": 1, "n": 1, "type": "stream", "off": 5, "sha256": hex(&sha(b""))}),
                seal_object(2),
            ],
        ),
        (
            "stream events out of order",
            vec![
                plain(0, "start"),
                serde_json::json!({"v": 1, "n": 1, "type": "stream", "off": 5, "sha256": "00"}),
                serde_json::json!({"v": 1, "n": 2, "type": "stream", "off": 0, "sha256": hex(&sha(b""))}),
                seal_object(3),
            ],
        ),
        (
            "a line that is not an object",
            vec![plain(0, "start"), Value::String("x".into()), seal_object(2)],
        ),
    ];
    for (name, objects) in cases {
        let report = report_of(&forge(&base, "bad", &objects));
        assert!(altered(&report), "{name}: {report:?}");
        fs::remove_dir_all(base.0.join("bad")).unwrap();
    }
    // A stream event that fits passes.
    let fits = [
        plain(0, "start"),
        serde_json::json!({"v": 1, "n": 1, "type": "stream", "off": 0, "sha256": hex(&sha(b""))}),
        seal_object(2),
    ];
    assert_eq!(
        report_of(&forge(&base, "fits", &fits)).verdict,
        Verdict::Intact
    );
}

#[test]
fn the_seal_counts_what_was_not_written_and_the_verdict_names_it() {
    let base = Base::new();
    let mut seal = seal_object(1);
    seal["dropped_bytes"] = 77.into();
    let report = report_of(&forge(&base, "inc", &[plain(0, "start"), seal]));
    assert_eq!(report.verdict, inc(77, 0));
    assert!(report.seal.is_some());
}

// ---------------------------------------------------------------- hostile directories

#[test]
fn an_events_file_that_is_a_link_a_pipe_or_a_directory_is_refused_and_never_holds_the_call_up() {
    let base = Base::new();
    let (good, _) = full_session(&base);
    assert_eq!(report_of(&good).verdict, Verdict::Intact);
    let uid = me();
    let broken = |name: &str| {
        let copy = copy_dir(&good, &base, name);
        fs::remove_file(copy.join(EVENTS)).unwrap();
        copy
    };
    let link = broken("link");
    symlink(good.join(EVENTS), link.join(EVENTS)).unwrap();
    let pipe = broken("pipe");
    assert!(
        Command::new("mkfifo")
            .arg(pipe.join(EVENTS))
            .status()
            .unwrap()
            .success()
    );
    let dir = broken("dir");
    fs::create_dir(dir.join(EVENTS)).unwrap();
    for path in [link, pipe, dir] {
        let shown = path.display().to_string();
        let copy = path.clone();
        let (report, state) = within(10, move || (report_as(&copy, uid), state_as(&copy, uid)));
        assert!(report.is_err(), "report of {shown}");
        assert!(state.is_err(), "state of {shown}");
    }
    // The same for the other two files.
    for file in [RAW, IDX] {
        let copy = copy_dir(&good, &base, "other");
        fs::remove_file(copy.join(file)).unwrap();
        symlink(good.join(file), copy.join(file)).unwrap();
        let shown = copy.clone();
        let report = within(10, move || report_as(&shown, uid));
        assert!(report.is_err(), "{file} as a link");
        fs::remove_dir_all(&copy).unwrap();
        let copy = copy_dir(&good, &base, "other");
        fs::remove_file(copy.join(file)).unwrap();
        assert!(
            Command::new("mkfifo")
                .arg(copy.join(file))
                .status()
                .unwrap()
                .success()
        );
        let shown = copy.clone();
        let report = within(10, move || report_as(&shown, uid));
        assert!(report.is_err(), "{file} as a pipe");
        fs::remove_dir_all(&copy).unwrap();
    }
}

#[test]
fn a_session_directory_that_is_a_link_or_has_a_foreign_owner_or_open_rights_is_refused() {
    let base = Base::new();
    let (good, _) = full_session(&base);
    let link = base.0.join("linked");
    symlink(&good, &link).unwrap();
    assert!(report_as(&link, me()).is_err());
    assert!(state_as(&link, me()).is_err());
    // Another owner: the same directory, read as another user.
    assert!(report_as(&good, me() + 1).is_err());
    assert!(state_as(&good, me() + 1).is_err());
    // Rights open to others: the directory, and each file.
    let copy = copy_dir(&good, &base, "open");
    fs::set_permissions(&copy, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(report_as(&copy, me()).is_err());
    fs::set_permissions(&copy, fs::Permissions::from_mode(0o700)).unwrap();
    for file in [EVENTS, RAW, IDX] {
        let path = copy.join(file);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(report_as(&copy, me()).is_err(), "{file}");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o602)).unwrap();
        assert!(report_as(&copy, me()).is_err(), "{file} 0602");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    // Null control: the copy with its rights put right, read by its owner.
    assert_eq!(report_as(&copy, me()).unwrap().verdict, Verdict::Intact);
}

#[test]
fn a_line_of_a_gigabyte_is_refused_without_reading_it_all() {
    let base = Base::new();
    let dir = base.0.join("huge");
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    for file in [RAW, IDX] {
        fs::write(dir.join(file), b"").unwrap();
        fs::set_permissions(dir.join(file), fs::Permissions::from_mode(0o600)).unwrap();
    }
    let events = fs::File::create(dir.join(EVENTS)).unwrap();
    fs::set_permissions(dir.join(EVENTS), fs::Permissions::from_mode(0o600)).unwrap();
    let uid = me();
    let verdict = |dir: &Path| {
        let shown = dir.to_path_buf();
        within(20, move || report_as(&shown, uid)).unwrap().verdict
    };
    // A gigabyte (a sparse file): above the limit of a session, refused by its size.
    events.set_len(1 << 30).unwrap();
    assert!(matches!(verdict(&dir), Verdict::Altered(text) if text.contains("larger")));
    // `state` reads only the end of it: no line end there, so the write was cut off.
    let shown = dir.clone();
    assert_eq!(
        within(20, move || state_as(&shown, uid)).unwrap(),
        State::Unsealed
    );
    // 100 MB without a line end: within the limit of the file, but one line of that length is refused at 1 MiB.
    events.set_len(100 << 20).unwrap();
    assert!(matches!(verdict(&dir), Verdict::Altered(text) if text.contains("too long")));
    // Null control: a line of 1 MiB with its line end is read (and is no JSON here, so it is altered for that reason).
    let mut text = vec![b'a'; MAX_LINE_FOR_TEST];
    text.push(b'\n');
    fs::write(dir.join(EVENTS), &text).unwrap();
    assert!(matches!(verdict(&dir), Verdict::Altered(text) if text.contains("not a JSON object")));
}

#[test]
fn an_events_file_above_the_limit_is_refused_without_reading_it() {
    let base = Base::new();
    let (good, _) = full_session(&base);
    let copy = copy_dir(&good, &base, "big");
    let events = fs::OpenOptions::new()
        .write(true)
        .open(copy.join(EVENTS))
        .unwrap();
    events
        .set_len(Limits::STANDARD.events_max + Limits::STANDARD.reserve + 1)
        .unwrap();
    let uid = me();
    let shown = copy.clone();
    let report = within(10, move || report_as(&shown, uid)).unwrap();
    assert!(
        matches!(&report.verdict, Verdict::Altered(text) if text.contains("larger")),
        "{report:?}"
    );
    // Null control: exactly at the limit the file is read (and is then altered for its zero bytes, not for its size).
    events
        .set_len(Limits::STANDARD.events_max + Limits::STANDARD.reserve)
        .unwrap();
    let shown = copy.clone();
    let report = within(60, move || report_as(&shown, uid)).unwrap();
    assert!(
        matches!(&report.verdict, Verdict::Altered(text) if !text.contains("larger")),
        "{report:?}"
    );
}

const MAX_LINE_FOR_TEST: usize = 1 << 20;

#[test]
fn text_of_the_directory_never_reaches_a_message() {
    let base = Base::new();
    let objects = [
        plain(0, "start"),
        serde_json::json!({"v": 1, "n": 1, "type": "\u{1b}[31mEVIL\u{1b}[0m", "extra": "\u{202e}EVIL"}),
        seal_object(2),
    ];
    // An unknown type is allowed (new events may come), and none of its text is in any message.
    assert_eq!(
        report_of(&forge(&base, "unknown", &objects)).verdict,
        Verdict::Intact
    );
    let bad = [
        plain(0, "start"),
        serde_json::json!({"v": "EVIL\u{1b}", "n": 1, "type": "warn"}),
        seal_object(2),
    ];
    let report = report_of(&forge(&base, "bad", &bad));
    let Verdict::Altered(text) = report.verdict else {
        panic!("{report:?}");
    };
    assert!(!text.contains("EVIL") && !text.contains('\u{1b}'), "{text}");
}

// ---------------------------------------------------------------- a full disk: the places of the fault

/// After `skip` writes to `kind`, the next `times` writes fail like a write on a full disk (in this test's thread).
#[derive(Clone, Copy)]
struct Fault {
    kind: Kind,
    skip: usize,
    times: usize,
}

thread_local! {
    static FAULT: std::cell::Cell<Option<Fault>> = const { std::cell::Cell::new(None) };
}

thread_local! {
    /// How many cuts back still fail (`u32::MAX`: all of them).
    static CUT_FAILS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

pub(super) fn cut_fails() -> bool {
    CUT_FAILS.with(|cell| {
        let left = cell.get();
        if left > 0 && left != u32::MAX {
            cell.set(left - 1);
        }
        left > 0
    })
}

pub(super) fn fault_hits(kind: Kind) -> bool {
    FAULT.with(|cell| {
        let Some(mut fault) = cell.get().filter(|f| f.kind == kind) else {
            return false;
        };
        let hit = if fault.skip > 0 {
            fault.skip -= 1;
            false
        } else if fault.times > 0 {
            fault.times -= 1;
            true
        } else {
            false
        };
        cell.set(Some(fault));
        hit
    })
}

fn disk_full(kind: Kind, skip: usize, times: usize) -> Option<Fault> {
    Some(Fault { kind, skip, times })
}

/// One session in which the files run out of space at `fault`; returns the directory and the result of `seal`.
fn session_with(base: &Base, fault: Option<Fault>, limits: Limits) -> (PathBuf, Sealed, Vec<u64>) {
    let mut r = rec_with(base, limits);
    let t0 = r.started;
    r.event(start_event(), SystemTime::now());
    FAULT.with(|cell| cell.set(fault));
    r.output(b"first block", t0);
    r.tick(t0 + Duration::from_secs(1));
    r.event(cmd_event(0, "ls"), SystemTime::now());
    r.output(b"second block", t0 + Duration::from_secs(2));
    r.tick(t0 + Duration::from_secs(3));
    r.event(cmd_event(1, "pwd"), SystemTime::now());
    let dir = r.dir().to_path_buf();
    let sealed = r.seal(end_event());
    let sizes = [RAW, IDX, EVENTS]
        .iter()
        .map(|f| fs::metadata(dir.join(f)).unwrap().len())
        .collect();
    (dir, sealed, sizes)
}

fn no_partial_line(dir: &Path) {
    let text = fs::read(dir.join(EVENTS)).unwrap();
    assert!(text.ends_with(b"\n"), "a torn line stayed");
}

#[test]
fn enospc_null_control_without_a_fault_the_session_is_intact() {
    let base = Base::new();
    let (dir, sealed, _) = session_with(&base, None, lim());
    assert_eq!(report_of(&dir).verdict, Verdict::Intact);
    assert_eq!((sealed.dropped, sealed.errors), (0, 0));
}

#[test]
fn enospc_in_the_raw_data_the_block_is_cut_back_counted_and_the_seal_says_incomplete() {
    let base = Base::new();
    let (dir, sealed, sizes) = session_with(&base, disk_full(Kind::Raw, 0, usize::MAX), lim());
    assert_eq!(sizes[0], 0, "a half block stayed in stream.raw");
    assert_eq!(sealed.dropped, 23);
    assert!(sealed.errors >= 1);
    assert!(sealed.seal.is_some());
    assert_eq!(report_of(&dir).verdict, inc(23, sealed.errors));
    let warn = lines_of(&dir)
        .into_iter()
        .find(|l| l["type"] == "warn")
        .unwrap();
    assert!(
        warn["text"]
            .as_str()
            .unwrap()
            .contains("stream.raw stopped")
    );
    no_partial_line(&dir);
}

/// After the disk said "no space", the room that was held back is for the warning, the end and the seal: the lines of
/// later commands must not use it up. The lines are counted as not written.
#[test]
fn after_a_full_disk_the_room_held_back_is_for_the_last_lines_and_no_command_uses_it() {
    for kind in [Kind::Raw, Kind::Idx, Kind::Events] {
        let base = Base::new();
        let mut r = rec_with(&base, lim());
        let t0 = r.started;
        r.event(start_event(), SystemTime::now());
        FAULT.with(|cell| cell.set(disk_full(kind, 0, 1)));
        r.output(b"first block", t0);
        r.tick(t0 + Duration::from_secs(1));
        r.event(cmd_event(0, "first"), SystemTime::now());
        FAULT.with(|cell| cell.set(None));
        // Far more than the room held back (16 KB in these tests): in a real full disk all of it would be gone.
        for i in 1..200 {
            r.event(cmd_event(i, &"c".repeat(400)), SystemTime::now());
        }
        let dir = r.dir().to_path_buf();
        let sealed = r.seal(end_event());
        assert!(sealed.seal.is_some(), "{kind:?}: {sealed:?}");
        let cmds = lines_of(&dir).iter().filter(|l| l["type"] == "cmd").count();
        assert!(
            cmds <= 1,
            "{kind:?}: {cmds} command lines after the failure"
        );
        assert!(sealed.errors >= 199 - 1, "{kind:?}: {sealed:?}");
        let k = kinds(&dir);
        assert_eq!(&k[k.len() - 2..], ["end", "seal"], "{kind:?}");
        assert_eq!(
            report_of(&dir).verdict,
            inc(sealed.dropped, sealed.errors),
            "{kind:?}"
        );
    }
    // Null control: without the failure every line is written.
    let base = Base::new();
    let mut r = rec_with(&base, lim());
    r.event(start_event(), SystemTime::now());
    for i in 0..200 {
        r.event(cmd_event(i, &"c".repeat(400)), SystemTime::now());
    }
    let dir = r.dir().to_path_buf();
    assert_eq!(r.seal(end_event()).errors, 0);
    assert_eq!(
        lines_of(&dir).iter().filter(|l| l["type"] == "cmd").count(),
        200
    );
}

#[test]
fn only_a_lack_of_space_or_of_quota_closes_the_room_held_back() {
    let os = io::Error::from_raw_os_error;
    assert!(lacks_space(&os(libc::ENOSPC)) && lacks_space(&os(libc::EDQUOT)));
    // Null control: a file that is too large (`ulimit -f`), an I/O error and an error without a number are other faults.
    assert!(!lacks_space(&os(libc::EFBIG)) && !lacks_space(&os(libc::EIO)));
    assert!(!lacks_space(&io::Error::other("no number")));
}

#[test]
fn enospc_in_the_index_is_cut_back_and_counted_and_the_stream_is_complete() {
    let base = Base::new();
    let (dir, sealed, sizes) = session_with(&base, disk_full(Kind::Idx, 0, usize::MAX), lim());
    assert_eq!(sizes[1], 0, "a half line stayed in stream.idx");
    assert_eq!(
        fs::read(dir.join(RAW)).unwrap(),
        b"first block",
        "after the lack of space the output writes nothing more"
    );
    assert_eq!(
        (sealed.dropped, sealed.errors),
        (12, 4),
        "the index failed (1); the second block (1) and the two command lines after a lack of space are counted, not written"
    );
    assert_eq!(report_of(&dir).verdict, inc(12, 4));
    assert_eq!(state_of(&dir), State::Incomplete);
    assert_eq!(lines_of(&dir).pop().unwrap()["write_errors"], 4);
}

#[test]
fn enospc_in_an_event_mid_line_the_line_is_cut_back_and_the_chain_stays_intact() {
    let base = Base::new();
    // The start went in before the fault; the next event fails once.
    let (dir, sealed, _) = session_with(&base, disk_full(Kind::Events, 0, 1), lim());
    // The first command line fails; after a lack of space the second is counted and not written.
    assert_eq!(
        sealed.errors, 3,
        "the line that failed, the next line and the second block"
    );
    assert!(sealed.seal.is_some());
    no_partial_line(&dir);
    let k = kinds(&dir);
    assert_eq!(
        k.iter().filter(|k| *k == "cmd").count(),
        0,
        "both commands were lost: {k:?}"
    );
    assert_eq!(report_of(&dir).verdict, inc(12, 3));
    assert_eq!(state_of(&dir), State::Incomplete);
}

#[test]
fn enospc_when_the_seal_is_written_the_session_is_unsealed_and_the_reason_is_named() {
    let base = Base::new();
    // Writes to events after the fault is set: cmd 0, cmd 1, end, then the seal fails.
    let (dir, sealed, _) = session_with(&base, disk_full(Kind::Events, 3, 1), lim());
    assert_eq!(sealed.seal, None);
    assert!(
        sealed
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("No space") || r.contains("space")),
        "{sealed:?}"
    );
    no_partial_line(&dir);
    assert_eq!(report_of(&dir).verdict, Verdict::Unsealed);
    assert_eq!(state_of(&dir), State::Unsealed);
    // Null control: the fault one write later does not exist, so the seal is written.
    let base2 = Base::new();
    let (dir2, sealed2, _) = session_with(&base2, disk_full(Kind::Events, 4, 1), lim());
    assert!(sealed2.seal.is_some());
    assert_eq!(report_of(&dir2).verdict, Verdict::Intact);
}

#[test]
fn the_held_back_room_is_given_up_at_the_first_failure_and_before_the_last_lines() {
    let base = Base::new();
    let mut r = rec_with(&base, lim());
    let reserve = r.dir().join(RESERVE);
    assert_eq!(fs::metadata(&reserve).unwrap().len(), 16 << 10);
    r.event(start_event(), SystemTime::now());
    FAULT.with(|cell| cell.set(disk_full(Kind::Raw, 0, 1)));
    let t0 = r.started;
    r.output(b"x", t0);
    r.tick(t0 + Duration::from_secs(1));
    assert_eq!(
        fs::metadata(&reserve).unwrap().len(),
        0,
        "given up at the failure"
    );
    let dir = r.dir().to_path_buf();
    r.seal(end_event());
    assert!(
        !dir.join(RESERVE).exists(),
        "the reserve file is gone at the end"
    );
    // Null control: without a failure the room is held until the end.
    let base2 = Base::new();
    let r2 = rec_with(&base2, lim());
    assert_eq!(
        fs::metadata(r2.dir().join(RESERVE)).unwrap().len(),
        16 << 10
    );
}

// ---------------------------------------------------------------- a full disk: a real small disk

/// A small file system for a test. On macOS an image that is attached and detached by the exact device that was made;
/// on Linux a directory that the caller provides as a small `tmpfs` (`SHLD_SMALL_DISK`, for example
/// `docker run --tmpfs /small:size=8m`). Without either the test says so and ends; with `SHLD_REQUIRE_SMALL_DISK=1` it
/// fails instead.
struct SmallDisk {
    root: PathBuf,
    work: PathBuf,
    device: Option<String>,
}

static DISK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn run_limited(command: &mut Command, seconds: u64) -> Option<String> {
    let mut child = command
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let deadline = std::time::Instant::now() + Duration::from_secs(seconds);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut out = String::new();
                io::Read::read_to_string(child.stdout.as_mut()?, &mut out).ok()?;
                return status.success().then_some(out);
            }
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

impl SmallDisk {
    #[cfg(target_os = "macos")]
    fn new(megabytes: u64) -> Option<SmallDisk> {
        let work = crate::testdir::fresh("shl-sd-");
        let image = work.join("d.dmg");
        let root = work.join("m");
        fs::create_dir(&root).ok()?;
        let made = run_limited(
            Command::new("hdiutil")
                .args([
                    "create",
                    "-size",
                    &format!("{megabytes}m"),
                    "-fs",
                    "APFS",
                    "-volname",
                    "SHLDSMALL",
                ])
                .arg(&image),
            90,
        );
        made?;
        let out = run_limited(
            Command::new("hdiutil")
                .args(["attach", "-nobrowse", "-noverify", "-mountpoint"])
                .arg(&root)
                .arg(&image),
            90,
        )?;
        let device = out.lines().next()?.split_whitespace().next()?.to_string();
        Some(SmallDisk {
            root,
            work,
            device: Some(device),
        })
    }

    #[cfg(not(target_os = "macos"))]
    fn new(_megabytes: u64) -> Option<SmallDisk> {
        let parent = PathBuf::from(std::env::var_os("SHLD_SMALL_DISK")?);
        let work = parent.join(format!(
            "shl-sd-{}",
            hex(&crate::runtime_dir::random_bytes::<6>().ok()?)
        ));
        fs::DirBuilder::new().mode(0o700).create(&work).ok()?;
        Some(SmallDisk {
            root: work.clone(),
            work,
            device: None,
        })
    }

    fn free(&self) -> u64 {
        let file = fs::File::open(&self.root).unwrap();
        sys::free_bytes(file.as_raw_fd()).unwrap()
    }

    /// Fill what is free, in a file of its own, until the disk says no.
    fn fill(&self, name: &str) -> PathBuf {
        let path = self.root.join(name);
        let mut file = fs::File::create(&path).unwrap();
        let block = vec![0u8; 4096];
        while file.write_all(&block).is_ok() {}
        let _ = file.sync_all();
        path
    }
}

impl Drop for SmallDisk {
    fn drop(&mut self) {
        if let Some(device) = &self.device {
            let done = run_limited(Command::new("hdiutil").args(["detach", device]), 60).is_some()
                || run_limited(
                    Command::new("hdiutil").args(["detach", "-force", device]),
                    60,
                )
                .is_some();
            if !done {
                eprintln!(
                    "the image {device} could not be detached; it is left at {}",
                    self.work.display()
                );
                return;
            }
        }
        let _ = fs::remove_dir_all(&self.work);
    }
}

/// `None` (with the reason on stderr) when no small disk can be made here.
fn small_disk(megabytes: u64) -> Option<SmallDisk> {
    let disk = SmallDisk::new(megabytes);
    if disk.is_none() {
        assert!(
            std::env::var_os("SHLD_REQUIRE_SMALL_DISK").is_none(),
            "SHLD_REQUIRE_SMALL_DISK is set and no small disk could be made"
        );
        eprintln!(
            "SKIPPED: no small disk here (macOS: hdiutil; Linux: SHLD_SMALL_DISK names a small tmpfs)"
        );
    }
    disk
}

fn output_in_blocks(r: &mut Recorder, total: usize) {
    let t0 = r.started;
    let block = vec![0x5au8; 64 << 10];
    let mut sent = 0;
    while sent < total {
        r.output(&block, t0 + Duration::from_millis(sent as u64 / 1024));
        sent += block.len();
    }
    r.tick(t0 + Duration::from_secs(3600));
}

#[test]
fn a_disk_that_runs_full_during_the_output_gives_a_sealed_incomplete_record() {
    let _one = DISK.lock().unwrap_or_else(|p| p.into_inner());
    let Some(disk) = small_disk(8) else { return };
    let base = disk.root.join("store");
    let limits = Limits {
        min_free: 0,
        reserve: 64 << 10,
        ..Limits::STANDARD
    };
    let mut r = Recorder::create_with(
        &base,
        &CaseName::default_case(),
        "web01",
        SystemTime::now(),
        limits,
    )
    .unwrap();
    r.event(start_event(), SystemTime::now());
    let dir = r.dir().to_path_buf();
    output_in_blocks(&mut r, 16 << 20);
    let sealed = r.seal(end_event());
    assert!(
        sealed.seal.is_some(),
        "the held-back room is for the seal: {sealed:?}"
    );
    assert!(sealed.dropped > 0 && sealed.errors >= 1, "{sealed:?}");
    let written = fs::metadata(dir.join(RAW)).unwrap().len();
    assert_eq!(
        written + sealed.dropped,
        16 << 20,
        "every byte is written or counted"
    );
    assert_eq!(report_of(&dir).verdict, inc(sealed.dropped, sealed.errors));
    assert_eq!(state_of(&dir), State::Incomplete);
    no_partial_line(&dir);
    // Null control: the same output on a disk that is large enough is intact.
    let big = Base::new();
    let mut ok = rec_with(&big, lim());
    ok.event(start_event(), SystemTime::now());
    let dir2 = ok.dir().to_path_buf();
    output_in_blocks(&mut ok, 16 << 20);
    assert_eq!(ok.seal(end_event()).dropped, 0);
    assert_eq!(report_of(&dir2).verdict, Verdict::Intact);
}

#[test]
fn the_floor_of_free_space_stops_the_output_before_the_disk_is_full() {
    let _one = DISK.lock().unwrap_or_else(|p| p.into_inner());
    let Some(disk) = small_disk(8) else { return };
    let base = disk.root.join("store");
    let floor = disk.free() / 2;
    let limits = Limits {
        min_free: floor,
        reserve: 64 << 10,
        ..Limits::STANDARD
    };
    let mut r = Recorder::create_with(
        &base,
        &CaseName::default_case(),
        "web01",
        SystemTime::now(),
        limits,
    )
    .unwrap();
    r.event(start_event(), SystemTime::now());
    let dir = r.dir().to_path_buf();
    output_in_blocks(&mut r, 16 << 20);
    let sealed = r.seal(end_event());
    assert_eq!(sealed.errors, 0, "no write failed: the floor came first");
    assert!(sealed.dropped > 0);
    assert!(
        disk.free() >= floor / 2,
        "{} left of a floor of {floor}",
        disk.free()
    );
    assert_eq!(report_of(&dir).verdict, inc(sealed.dropped, sealed.errors));
}

/// The repro of the gate on a real small disk: an event fails first (the room held back is given up), then 256 KB of
/// output comes. The output must not use the room: the seal is written.
#[test]
fn a_disk_where_an_event_fails_first_keeps_the_room_for_the_seal_against_the_output() {
    let _one = DISK.lock().unwrap_or_else(|p| p.into_inner());
    let Some(disk) = small_disk(8) else { return };
    let base = disk.root.join("store");
    let limits = Limits {
        min_free: 0,
        reserve: 64 << 10,
        ..Limits::STANDARD
    };
    let mut r = Recorder::create_with(
        &base,
        &CaseName::default_case(),
        "web01",
        SystemTime::now(),
        limits,
    )
    .unwrap();
    r.event(start_event(), SystemTime::now());
    let dir = r.dir().to_path_buf();
    // Another process leaves 16 KB free: the command lines fail one after the other.
    let filler = disk.fill("filler");
    let t0 = r.started;
    for i in 0..60 {
        r.event(cmd_event(i, &"y".repeat(900)), SystemTime::now());
    }
    let after_events = disk.free();
    // Small blocks, each written whole until the disk is full: what the output may take, it takes.
    for i in 0..3000u64 {
        r.output(&[0x5au8; 200], t0 + Duration::from_secs(i));
        r.tick(t0 + Duration::from_secs(i) + Duration::from_millis(300));
    }
    assert!(
        disk.free() >= after_events.min(48 << 10),
        "the output used the room: {after_events} before, {} after",
        disk.free()
    );
    let sealed = r.seal(end_event());
    assert!(sealed.seal.is_some(), "the seal is written: {sealed:?}");
    assert!(!altered(&report_of(&dir)));
    assert!(filler.exists());
}

#[test]
fn a_disk_that_is_full_before_and_during_the_events_never_gives_an_altered_record() {
    let _one = DISK.lock().unwrap_or_else(|p| p.into_inner());
    let Some(disk) = small_disk(8) else { return };
    let base = disk.root.join("store");
    let limits = Limits {
        min_free: 0,
        reserve: 0,
        ..Limits::STANDARD
    };
    let mut r = Recorder::create_with(
        &base,
        &CaseName::default_case(),
        "web01",
        SystemTime::now(),
        limits,
    )
    .unwrap();
    r.event(start_event(), SystemTime::now());
    let dir = r.dir().to_path_buf();
    // Another process takes everything that is free; the session goes on.
    let filler = disk.fill("filler");
    let t0 = r.started;
    for i in 0..400 {
        r.event(cmd_event(i, &"y".repeat(900)), SystemTime::now());
        r.output(b"more output", t0);
    }
    r.tick(t0 + Duration::from_secs(1));
    let sealed = r.seal(end_event());
    assert!(sealed.errors > 0, "the disk was full: {sealed:?}");
    no_partial_line(&dir);
    let report = report_of(&dir);
    assert!(
        !altered(&report),
        "a fault of the disk is not an alteration: {report:?}"
    );
    assert_eq!(
        report.verdict == Verdict::Unsealed,
        sealed.seal.is_none(),
        "{report:?} {sealed:?}"
    );
    assert!(filler.exists());
}

#[test]
fn the_public_entry_points_read_the_same_as_the_private_ones() {
    let base = Base::new();
    let mut r = Recorder::create(
        &base.store(),
        &CaseName::default_case(),
        "web01",
        SystemTime::now(),
    )
    .unwrap();
    let fds = r.fds();
    assert!(fds.iter().all(|fd| *fd > 2) && fds[0] != fds[1] && fds[1] != fds[2]);
    r.event(start_event(), SystemTime::now());
    let dir = r.dir().to_path_buf();
    assert_eq!(verify::state(&dir).unwrap(), State::Running);
    r.seal(end_event());
    assert_eq!(verify::state(&dir).unwrap(), State::Sealed);
    assert_eq!(verify::verify(&dir).unwrap(), Verdict::Intact);
    assert_eq!(verify::report(&dir).unwrap().verdict, Verdict::Intact);
}

#[test]
fn a_file_of_another_user_is_refused_even_in_a_directory_of_ours() {
    let base = Base::new();
    let (good, _) = full_session(&base);
    let dir = verify::open_dir(&good, me()).unwrap();
    for name in [c"events.jsonl", c"stream.raw", c"stream.idx"] {
        assert!(verify::open_file(&dir, name, me() + 1).is_err(), "{name:?}");
        // Null control: the owner opens it.
        assert!(verify::open_file(&dir, name, me()).is_ok(), "{name:?}");
    }
}

#[test]
fn bytes_after_the_seal_are_found_also_without_a_line_end() {
    let base = Base::new();
    let (dir, _) = full_session(&base);
    let original = fs::read(dir.join(EVENTS)).unwrap();
    for extra in [&b"{\"v\":1"[..], b"x", b"\n", b"\0"] {
        let copy = copy_dir(&dir, &base, "after");
        let mut bytes = original.clone();
        bytes.extend_from_slice(extra);
        fs::write(copy.join(EVENTS), bytes).unwrap();
        assert!(altered(&report_of(&copy)), "{extra:?}");
    }
}

#[test]
fn a_seal_without_a_readable_write_errors_is_malformed() {
    let base = Base::new();
    let mut seal = seal_object(1);
    seal.as_object_mut().unwrap().remove("write_errors");
    let dir = forge(&base, "no-errors", &[plain(0, "start"), seal.clone()]);
    assert!(altered(&report_of(&dir)));
    assert!(state_as(&dir, me()).is_err());
    seal["write_errors"] = "x".into();
    let dir = forge(&base, "bad-errors", &[plain(0, "start"), seal]);
    assert!(altered(&report_of(&dir)));
    assert!(state_as(&dir, me()).is_err());
    // Null control: the seal as it is written is intact.
    let dir = forge(&base, "good", &[plain(0, "start"), seal_object(1)]);
    assert_eq!(report_of(&dir).verdict, Verdict::Intact);
    assert_eq!(state_of(&dir), State::Sealed);
}

// ---------------------------------------------------------------- what `state` reads of a file

/// A file of the test with the bytes given.
fn file_with(base: &Base, name: &str, bytes: &[u8]) -> fs::File {
    let path = base.0.join(name);
    fs::write(&path, bytes).unwrap();
    fs::File::open(&path).unwrap()
}

#[test]
fn the_end_of_a_file_is_read_and_never_more_than_asked_for() {
    let base = Base::new();
    let data: Vec<u8> = (0..100u8).collect();
    let mut file = file_with(&base, "tail", &data);
    for (tail, from) in [
        (10u64, 90u64),
        (1, 99),
        (99, 1),
        (100, 0),
        (101, 0),
        (1 << 20, 0),
    ] {
        let (got_from, bytes) = verify::read_tail(&mut file, 100, tail).unwrap();
        assert_eq!(got_from, from, "tail {tail}");
        assert_eq!(bytes, data[usize::try_from(from).unwrap()..], "tail {tail}");
    }
    // Null control of the bound: a file that is not longer than the tail is read whole, and the file is not the limit.
    let (from, bytes) = verify::read_tail(&mut file, 100, 100).unwrap();
    assert_eq!((from, bytes.len()), (0, 100));
    let (from, bytes) = verify::read_tail(&mut file, 100, 99).unwrap();
    assert_eq!((from, bytes.len()), (1, 99));
    // A file that grew after its length was read (the writer is still running): never more than `tail` bytes are taken.
    let (from, bytes) = verify::read_tail(&mut file, 50, 10).unwrap();
    assert_eq!((from, bytes), (40, data[40..50].to_vec()));
}

#[test]
fn the_first_line_is_read_up_to_its_limit_and_no_further() {
    let base = Base::new();
    let line = |payload: usize| {
        let mut text = br#"{"type":"start","x":""#.to_vec();
        let fill = payload.saturating_sub(text.len() + 2);
        text.extend(std::iter::repeat_n(b'a', fill));
        text.extend_from_slice(b"\"}");
        assert_eq!(text.len(), payload);
        text.push(b'\n');
        text
    };
    // A line of `max` bytes with its line end counts as `max + 1` of the file: the limit is on the line with its end.
    for (max, payload, found) in [
        (60usize, 58usize, true),
        (60, 59, true),
        (60, 60, false),
        (60, 100, false),
    ] {
        let mut file = file_with(&base, "first", &line(payload));
        let got = verify::first_line_within(&mut file, max).unwrap();
        assert_eq!(got.is_some(), found, "max {max}, line of {payload} bytes");
    }
    // Not a start event, not a line, not JSON: nothing, and no error.
    for bytes in [
        &b"{\"type\":\"end\"}\n"[..],
        b"{\"type\":\"start\"}",
        b"not json\n",
        b"",
    ] {
        let mut file = file_with(&base, "other", bytes);
        assert!(
            verify::first_line_within(&mut file, 60).unwrap().is_none(),
            "{bytes:?}"
        );
    }
    // Null control: a short start line is taken.
    let mut file = file_with(&base, "ok", b"{\"type\":\"start\"}\n");
    assert!(verify::first_line_within(&mut file, 60).unwrap().is_some());
}

#[test]
fn a_last_line_that_is_longer_than_the_tail_is_an_error_and_not_a_state() {
    let base = Base::new();
    let seal = seal_object(1).to_string();
    let long = "x".repeat(70 << 10);
    let dir = forge(
        &base,
        "long-last",
        &[
            plain(0, "start"),
            serde_json::json!({"n": 1, "type": "note", "text": long}),
            seal_object(2),
        ],
    );
    // the seal line is short: the line before it is the long one and is cut off by the tail; the state is still found
    assert_eq!(state_of(&dir), State::Sealed, "{}", seal.len());
    // a last line that is itself longer than the tail
    let dir = forge(
        &base,
        "long-seal",
        &[
            plain(0, "start"),
            serde_json::json!({"n": 1, "type": "seal", "text": long}),
        ],
    );
    assert!(state_as(&dir, me()).is_err());
}

/// A reader that counts what is taken from it.
struct Counting<R>(R, std::rc::Rc<std::cell::Cell<usize>>);

impl<R: std::io::Read> std::io::Read for Counting<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.0.read(buf)?;
        self.1.set(self.1.get() + n);
        Ok(n)
    }
}

#[test]
fn a_first_line_that_never_ends_is_not_read_past_its_limit() {
    let taken = std::rc::Rc::new(std::cell::Cell::new(0));
    let reader = Counting(std::io::Cursor::new(vec![b'a'; 100_000]), taken.clone());
    assert!(verify::first_line_of(reader, 100).unwrap().is_none());
    assert!(taken.get() <= 101, "{} bytes were taken", taken.get());
    // Null control: a line that ends is read, and what follows it is not needed.
    let taken = std::rc::Rc::new(std::cell::Cell::new(0));
    let mut data = b"{\"type\":\"start\"}\n".to_vec();
    data.extend(vec![b'z'; 100_000]);
    let reader = Counting(std::io::Cursor::new(data), taken.clone());
    assert!(verify::first_line_of(reader, 100).unwrap().is_some());
    assert!(taken.get() <= 101, "{} bytes were taken", taken.get());
}

#[test]
fn the_tail_of_a_long_last_line_that_looks_like_a_seal_is_not_taken_for_one() {
    let base = Base::new();
    // The last TAIL bytes of the file are a whole, valid seal line; what comes before them on the same line is not.
    let mut seal = seal_object(1);
    seal["pad"] = "".into();
    let bare = serde_json::to_string(&seal).unwrap().len();
    let wanted = usize::try_from(verify::TAIL).unwrap() - 1; // the line end is the last byte of the tail
    seal["pad"] = "x".repeat(wanted - bare).into();
    let object = serde_json::to_string(&seal).unwrap();
    assert_eq!(object.len(), wanted);
    let dir = base.0.join("forged-tail");
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let start = serde_json::to_string(&plain(0, "start")).unwrap();
    fs::write(dir.join(EVENTS), format!("{start}\nGARBAGE{object}\n")).unwrap();
    for file in [RAW, IDX] {
        fs::write(dir.join(file), b"").unwrap();
    }
    for file in [EVENTS, RAW, IDX] {
        fs::set_permissions(dir.join(file), fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(state_as(&dir, me()).is_err(), "a forged tail is no seal");
    // Null control: a seal line of an ordinary size, after a long line that the tail cuts, is a seal.
    let short = serde_json::to_string(&seal_object(2)).unwrap();
    let long = serde_json::to_string(
        &serde_json::json!({"n": 1, "type": "note", "text": "x".repeat(70 << 10)}),
    )
    .unwrap();
    fs::write(dir.join(EVENTS), format!("{start}\n{long}\n{short}\n")).unwrap();
    assert_eq!(state_of(&dir), State::Sealed);
}

#[test]
fn a_reader_that_holds_the_new_events_file_for_a_moment_does_not_stop_the_session_and_one_that_never_lets_go_does()
 {
    let base = Base::new();
    fs::create_dir_all(&base.0).unwrap();
    let path = base.0.join("events.jsonl");
    let writer = new_file(&path).unwrap();
    // The reader (ls, verify) takes its shared lock in the moment after the file was made, and lets go.
    let reader = File::open(&path).unwrap();
    reader.lock_shared().unwrap();
    let (tx, rx) = mpsc::channel();
    let holder = std::thread::spawn(move || {
        // Let go when the writer is waiting (it says so by the channel of its first try being over).
        let _ = rx.recv();
        drop(reader);
    });
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(30));
        let _ = tx.send(());
    });
    assert!(lock_events(&writer, Duration::from_secs(30)).is_ok());
    holder.join().unwrap();
    release.join().unwrap();
    // Null control: a reader that never lets go gives the error, after the time given, not a hang.
    let base = Base::new();
    fs::create_dir_all(&base.0).unwrap();
    let path = base.0.join("events.jsonl");
    let writer = new_file(&path).unwrap();
    let reader = File::open(&path).unwrap();
    reader.lock_shared().unwrap();
    let error = lock_events(&writer, Duration::from_millis(20)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    drop(reader);
    assert!(lock_events(&writer, Duration::from_millis(20)).is_ok());
}

/// The room that was held back is for the last lines of `events.jsonl`: after a lack of space `stream.raw` and
/// `stream.idx` write nothing more either (gate finding 1), whichever of the three files failed first. The seal is there.
#[test]
fn after_a_lack_of_space_the_output_and_its_index_do_not_use_the_room_held_back() {
    for kind in [Kind::Events, Kind::Raw, Kind::Idx] {
        let base = Base::new();
        let mut r = rec_with(&base, lim());
        let t0 = r.started;
        r.event(start_event(), SystemTime::now());
        FAULT.with(|cell| cell.set(disk_full(kind, 0, 1)));
        // One event and one block of output: each of the three files meets the fault once, the first to write fails.
        r.event(cmd_event(0, "first"), SystemTime::now());
        r.output(b"first block", t0);
        r.tick(t0 + Duration::from_secs(1));
        FAULT.with(|cell| cell.set(None));
        let dir = r.dir().to_path_buf();
        let raw_then = fs::metadata(dir.join(RAW)).unwrap().len();
        let idx_then = fs::metadata(dir.join(IDX)).unwrap().len();
        for i in 0..4 {
            r.output(&vec![b'x'; 64 << 10], t0 + Duration::from_secs(2 + i));
            r.tick(t0 + Duration::from_secs(3 + i));
        }
        assert_eq!(
            fs::metadata(dir.join(RAW)).unwrap().len(),
            raw_then,
            "{kind:?}: stream.raw grew after the lack of space"
        );
        assert_eq!(
            fs::metadata(dir.join(IDX)).unwrap().len(),
            idx_then,
            "{kind:?}: stream.idx grew after the lack of space"
        );
        let sealed = r.seal(end_event());
        assert!(sealed.seal.is_some(), "{kind:?}: {sealed:?}");
        assert!(sealed.dropped >= 256 << 10, "{kind:?}: {sealed:?}");
        assert_eq!(
            report_of(&dir).verdict,
            inc(sealed.dropped, sealed.errors),
            "{kind:?}"
        );
    }
    // Null control: without a fault the output is written.
    let base = Base::new();
    let mut r = rec_with(&base, lim());
    let t0 = r.started;
    r.event(start_event(), SystemTime::now());
    r.output(&vec![b'x'; 64 << 10], t0);
    r.tick(t0 + Duration::from_secs(1));
    assert_eq!(fs::metadata(r.dir().join(RAW)).unwrap().len(), 64 << 10);
}

/// The cut back of a failed write fails, then works at the seal: the files are made honest before the seal is written.
#[test]
fn a_cut_back_that_failed_is_tried_once_more_at_the_seal() {
    for kind in [Kind::Raw, Kind::Idx] {
        let base = Base::new();
        CUT_FAILS.with(|cell| cell.set(1));
        let (dir, sealed, sizes) = session_with(&base, disk_full(kind, 0, usize::MAX), lim());
        CUT_FAILS.with(|cell| cell.set(0));
        assert!(sealed.seal.is_some(), "{kind:?}: {sealed:?}");
        let (raw, idx) = (sizes[0], sizes[1]);
        match kind {
            Kind::Raw => assert_eq!(raw, 0, "the half block is gone"),
            _ => assert_eq!(idx, 0, "the half line is gone"),
        }
        assert_eq!(
            report_of(&dir).verdict,
            inc(sealed.dropped, sealed.errors),
            "{kind:?}"
        );
    }
}

/// The cut back fails for good: no seal is written, the session is unsealed with a reason, never altered, and the
/// chain of the events is intact.
#[test]
fn a_cut_back_that_fails_for_good_gives_no_seal_and_never_altered() {
    for kind in [Kind::Raw, Kind::Idx] {
        let base = Base::new();
        CUT_FAILS.with(|cell| cell.set(u32::MAX));
        let (dir, sealed, sizes) = session_with(&base, disk_full(kind, 0, usize::MAX), lim());
        CUT_FAILS.with(|cell| cell.set(0));
        assert_eq!(sealed.seal, None, "{kind:?}");
        assert!(
            sealed
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("could not be cut back")),
            "{kind:?}: {sealed:?}"
        );
        assert!(
            sizes[0] + sizes[1] > 0,
            "{kind:?}: a part of a block stayed: {sizes:?}"
        );
        assert_eq!(report_of(&dir).verdict, Verdict::Unsealed, "{kind:?}");
    }
}

/// `verify` has no slack: in a record with write errors one byte more in `stream.raw` or `stream.idx` is altered.
#[test]
fn one_byte_more_in_a_record_with_write_errors_is_altered() {
    for (file, name) in [(RAW, "stream.raw"), (IDX, "stream.idx")] {
        let base = Base::new();
        let fault = if file == RAW {
            disk_full(Kind::Idx, 0, usize::MAX)
        } else {
            disk_full(Kind::Events, 0, 1)
        };
        let (dir, sealed, _) = session_with(&base, fault, lim());
        assert!(sealed.seal.is_some() && sealed.errors > 0, "{sealed:?}");
        assert_eq!(report_of(&dir).verdict, inc(sealed.dropped, sealed.errors));
        OpenOptions::new()
            .append(true)
            .open(dir.join(file))
            .unwrap()
            .write_all(b"x")
            .unwrap();
        assert!(
            matches!(report_of(&dir).verdict, Verdict::Altered(ref place) if place.contains(name)),
            "{name}: {:?}",
            report_of(&dir).verdict
        );
    }
    // A record with no write error that has one byte too many is altered too.
    let base = Base::new();
    let (dir, _, _) = session_with(&base, None, lim());
    OpenOptions::new()
        .append(true)
        .open(dir.join(RAW))
        .unwrap()
        .write_all(b"x")
        .unwrap();
    assert!(matches!(
        report_of(&dir).verdict,
        Verdict::Altered(ref place) if place.contains("stream.raw has")
    ));
}

// ---------------------------------------------------------------- the numbers of the limits, and the edges of each

#[test]
fn the_limits_of_a_session_are_the_numbers_of_the_spec() {
    let standard = Limits::STANDARD;
    assert_eq!(standard.raw_max, 2 << 30);
    assert_eq!(standard.idx_max, 64 << 20);
    assert_eq!(standard.events_max, 256 << 20);
    assert_eq!(standard.min_free, 1 << 30);
    assert_eq!(standard.reserve, 64 << 10);
    assert_eq!(FLUSH_BYTES, 64 << 10);
    assert_eq!(FREE_EVERY_BYTES, 1 << 20);
    assert_eq!(STREAM_EVERY_BYTES, 1 << 20);
    assert_eq!(FLUSH_AFTER, Duration::from_millis(250));
    assert_eq!(STREAM_EVERY, Duration::from_secs(60));
    assert_eq!(FREE_EVERY, Duration::from_secs(5));
    assert_eq!(MAX_WARNS, 100);
}

#[test]
fn a_block_of_exactly_the_flush_size_is_written_at_once_and_one_byte_less_waits() {
    let base = Base::new();
    let mut r = rec_with(&base, lim());
    let t0 = r.started;
    let raw = r.dir().join(RAW);
    r.output(&vec![7u8; FLUSH_BYTES - 1], t0);
    assert_eq!(fs::metadata(&raw).unwrap().len(), 0);
    let mut r2 = rec_with(&base, lim());
    r2.output(&vec![7u8; FLUSH_BYTES], t0);
    let raw2 = r2.dir().join(RAW);
    assert_eq!(fs::metadata(&raw2).unwrap().len(), FLUSH_BYTES as u64);
    assert_eq!(
        fs::read_to_string(r2.dir().join(IDX))
            .unwrap()
            .lines()
            .count(),
        1,
        "one block, one line of the index"
    );
}

#[test]
fn the_size_limit_is_reached_at_its_last_byte_and_not_before() {
    let base = Base::new();
    let mut r = rec_with(
        &base,
        Limits {
            raw_max: 100,
            ..lim()
        },
    );
    let t0 = r.started;
    r.event(start_event(), SystemTime::now());
    r.output(&[b'a'; 100], t0);
    r.tick(t0 + Duration::from_secs(1));
    assert_eq!(
        kinds(r.dir()),
        ["start"],
        "100 of 100 bytes is no limit yet"
    );
    assert_eq!(fs::metadata(r.dir().join(RAW)).unwrap().len(), 100);
    r.output(b"b", t0 + Duration::from_secs(2));
    r.tick(t0 + Duration::from_secs(3));
    let dir = r.dir().to_path_buf();
    let sealed = r.seal(end_event());
    assert_eq!((sealed.dropped, sealed.errors), (1, 0));
    assert_eq!(
        kinds(&dir).iter().filter(|k| *k == "warn").count(),
        1,
        "the limit says so once"
    );
    assert_eq!(report_of(&dir).verdict, inc(1, 0));
}

#[test]
fn a_floor_of_free_space_that_is_met_exactly_stops_nothing_and_one_byte_more_stops_the_output() {
    let _one = DISK.lock().unwrap_or_else(|p| p.into_inner());
    let Some(disk) = small_disk(8) else { return };
    let base = disk.root.join("store");
    for (extra, stops) in [(0, false), (1, true)] {
        let mut r = Recorder::create_with(
            &base,
            &CaseName::default_case(),
            "web01",
            SystemTime::now(),
            Limits {
                reserve: 1 << 10,
                min_free: 0,
                ..Limits::STANDARD
            },
        )
        .unwrap();
        let t0 = r.started;
        r.event(start_event(), SystemTime::now());
        r.output(b"x", t0);
        // Nothing is written between this look and the look of the writer: the numbers are the same.
        r.limits.min_free = disk.free() + extra;
        r.tick(t0 + Duration::from_secs(5));
        let written = fs::metadata(r.dir().join(RAW)).unwrap().len();
        assert_eq!(written, u64::from(!stops), "extra {extra}");
        assert_eq!(r.raw_stopped, stops, "extra {extra}");
        r.seal(end_event());
    }
}

#[test]
fn the_free_space_is_looked_at_after_a_megabyte_and_a_stop_leaves_the_index_empty() {
    let base = Base::new();
    let mut r = rec_with(
        &base,
        Limits {
            min_free: u64::MAX,
            ..lim()
        },
    );
    let t0 = r.started;
    r.event(start_event(), SystemTime::now());
    // The time does not pass: after 16 blocks of 64 KB the next one is the first that looks at the disk.
    let total = 20 * FLUSH_BYTES;
    for _ in 0..20 {
        r.output(&vec![3u8; FLUSH_BYTES], t0);
    }
    let dir = r.dir().to_path_buf();
    let sealed = r.seal(end_event());
    assert_eq!(
        fs::metadata(dir.join(RAW)).unwrap().len(),
        (16 * FLUSH_BYTES) as u64
    );
    assert_eq!(sealed.dropped, (total - 16 * FLUSH_BYTES) as u64);
    assert_eq!(
        fs::read_to_string(dir.join(IDX)).unwrap().lines().count(),
        16
    );
    // A stop writes no line of the index, also for a block of nothing.
    let base = Base::new();
    let mut r = rec_with(
        &base,
        Limits {
            min_free: u64::MAX,
            ..lim()
        },
    );
    let t0 = r.started;
    r.output(b"first", t0);
    r.tick(t0 + Duration::from_secs(5));
    r.output(b"second", t0 + Duration::from_secs(6));
    let dir = r.dir().to_path_buf();
    assert_eq!(r.seal(end_event()).dropped, 11);
    assert_eq!(fs::read(dir.join(IDX)).unwrap(), b"");
}

#[test]
fn a_stream_event_comes_after_each_megabyte_and_not_after_every_block_from_then_on() {
    let base = Base::new();
    let mut r = rec_with(&base, lim());
    let t0 = r.started;
    r.event(start_event(), SystemTime::now());
    for _ in 0..40 {
        r.output(&vec![1u8; FLUSH_BYTES], t0 + Duration::from_secs(1));
    }
    let dir = r.dir().to_path_buf();
    r.seal(end_event());
    let offsets: Vec<u64> = lines_of(&dir)
        .iter()
        .filter(|l| l["type"] == "stream")
        .map(|l| l["off"].as_u64().unwrap())
        .collect();
    assert_eq!(offsets, [1 << 20, 2 << 20]);
}

#[test]
fn a_write_that_fails_half_way_and_cannot_be_cut_back_leaves_exactly_half_of_the_block() {
    let base = Base::new();
    CUT_FAILS.with(|cell| cell.set(u32::MAX));
    let (dir, sealed, sizes) = session_with(&base, disk_full(Kind::Raw, 0, 1), lim());
    CUT_FAILS.with(|cell| cell.set(0));
    // "first block" has 11 bytes: the failing write took 5 of them, and the output stops there.
    assert_eq!(sizes[0], 5, "{sizes:?}");
    assert_eq!(fs::read(dir.join(RAW)).unwrap(), b"first");
    assert_eq!(
        sealed.dropped,
        11 + 12,
        "the whole block is counted as lost, and the block after it"
    );
    // The cut-back failed, so the raw data holds bytes that no seal may cover: no seal is written (rule of round 2).
    assert_eq!(sealed.seal, None);
    assert_eq!(report_of(&dir).verdict, Verdict::Unsealed);
}

#[test]
fn a_session_that_cannot_write_its_events_any_more_counts_each_line_it_does_not_write() {
    let base = Base::new();
    let mut r = rec_with(&base, lim());
    r.event(start_event(), SystemTime::now());
    // A line fails for another reason than space, and the file cannot be cut back: no line can be written after it.
    FAULT.with(|cell| cell.set(disk_full(Kind::Events, 0, 1)));
    CUT_FAILS.with(|cell| cell.set(u32::MAX));
    let warn = |n: u32| {
        Event::Warn(Warn {
            text: format!("w{n}"),
        })
    };
    r.event(warn(0), SystemTime::now());
    CUT_FAILS.with(|cell| cell.set(0));
    FAULT.with(|cell| cell.set(None));
    assert!(r.events_dead);
    let before = r.errors;
    assert_eq!(before, 1);
    for n in 1..=3 {
        r.event(warn(n), SystemTime::now());
        assert_eq!(r.errors, before + u64::from(n), "after {n} lines");
    }
    let sealed = r.seal(end_event());
    assert_eq!(sealed.seal, None);
    assert_eq!(
        sealed.errors,
        before + 3 + 2,
        "the end and the seal are counted as well"
    );
}

#[test]
fn a_file_that_cannot_be_synced_is_counted_once_in_the_seal() {
    // A socket cannot be synced (`EINVAL` on Linux and on macOS): it stands for a disk that fails at the end.
    let broken = || {
        let (ours, _theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        File::from(std::os::fd::OwnedFd::from(ours))
    };
    assert!(
        broken().sync_all().is_err(),
        "the stand-in cannot be synced"
    );
    for (raw, idx, errors) in [
        (false, false, 0),
        (true, false, 1),
        (false, true, 1),
        (true, true, 2),
    ] {
        let base = Base::new();
        let mut r = rec_with(&base, lim());
        r.event(start_event(), SystemTime::now());
        if raw {
            r.raw = broken();
        }
        if idx {
            r.idx = broken();
        }
        let sealed = r.seal(end_event());
        assert_eq!(sealed.errors, errors, "raw {raw}, idx {idx}");
        assert!(sealed.seal.is_some());
    }
}

#[test]
fn the_room_for_the_end_line_is_as_large_as_the_reserve_and_no_larger() {
    // Lines that fill the file to its limit; then the warning that says so; then the end and the seal, which may go
    // beyond the limit by the reserve only.
    let run = |reserve: u64| {
        let base = Base::new();
        let mut r = rec_with(
            &base,
            Limits {
                events_max: 1200,
                reserve,
                ..lim()
            },
        );
        r.event(start_event(), SystemTime::now());
        for i in 0..20 {
            r.event(cmd_event(i, &"x".repeat(100)), SystemTime::now());
        }
        let dir = r.dir().to_path_buf();
        let before = fs::metadata(dir.join(EVENTS)).unwrap().len();
        let sealed = r.seal(end_event());
        (base, dir, before, sealed)
    };
    // A reserve that is used up by the lines and the warning: the end is not written (the seal line is, it has its
    // own way in, and says how many lines are lost).
    let (_base, dir, before, sealed) = run(10);
    assert!(before >= 1200 + 10, "{before}");
    let k = kinds(&dir);
    assert!(!k.contains(&"end".to_string()), "{k:?}");
    assert!(sealed.seal.is_some() && sealed.errors > 0, "{sealed:?}");
    // A reserve that holds them: both are written, and the file is no longer than limit and reserve.
    let (_base, dir, before, sealed) = run(2000);
    assert!(before < 1200 + 2000, "{before}");
    assert!(sealed.seal.is_some());
    let k = kinds(&dir);
    assert_eq!(&k[k.len() - 2..], ["end", "seal"]);
    assert!(fs::metadata(dir.join(EVENTS)).unwrap().len() <= 1200 + 2000 + 1000);
}

// ---------------------------------------------------------------- the name of a session and the store below a file

thread_local! {
    static RANDOM: std::cell::RefCell<(std::collections::VecDeque<[u8; 2]>, usize)> =
        const { std::cell::RefCell::new((std::collections::VecDeque::new(), 0)) };
}

/// The random part of a session name: the bytes that a test put in, then real ones; and how many were asked for.
pub(super) fn session_random() -> io::Result<[u8; 2]> {
    RANDOM.with(|cell| {
        let mut cell = cell.borrow_mut();
        cell.1 += 1;
        match cell.0.pop_front() {
            Some(bytes) => Ok(bytes),
            None => crate::runtime_dir::random_bytes::<2>(),
        }
    })
}

/// A session in a store where the names `[k, 0]` for `k` below `taken` are taken. Returns the result and the number of
/// random parts that were asked for.
fn create_with_taken_names(taken: u8) -> (io::Result<PathBuf>, usize) {
    let base = Base::new();
    let store = base.store();
    let now = epoch_plus(1_798_804_800);
    let case = CaseName::default_case();
    let case_dir = store.join("cases").join(case.as_str());
    fs::create_dir_all(&case_dir).unwrap();
    for k in 0..taken {
        let id = SessionId::new(now, "web01", [k, 0]);
        fs::create_dir(case_dir.join(id.as_str())).unwrap();
    }
    RANDOM.with(|cell| {
        *cell.borrow_mut() = ((0..taken).map(|k| [k, 0]).chain([[0xc8, 1]]).collect(), 0);
    });
    let made =
        Recorder::create_with(&store, &case, "web01", now, lim()).map(|r| r.dir().to_path_buf());
    let asked = RANDOM.with(|cell| cell.borrow().1);
    // The folder of the test stays until the end of this function only; the name is what counts.
    (made, asked)
}

#[test]
fn a_name_that_is_taken_gets_a_new_random_part_eight_times_and_then_the_session_is_refused() {
    // No collision: one random part.
    let (made, asked) = create_with_taken_names(0);
    assert!(made.unwrap().ends_with("20270101T120000Z-web01-c801"));
    assert_eq!(asked, 1);
    // Up to eight names taken: the ninth try is the one that works.
    for taken in [1, 7, 8] {
        let (made, asked) = create_with_taken_names(taken);
        let made = made.unwrap_or_else(|e| panic!("{taken} taken: {e}"));
        assert!(
            made.ends_with("20270101T120000Z-web01-c801"),
            "{taken}: {made:?}"
        );
        assert_eq!(asked, usize::from(taken) + 1, "{taken} taken");
    }
    // Nine taken: no tenth try.
    let (made, asked) = create_with_taken_names(9);
    assert_eq!(made.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(asked, 9);
}

#[test]
fn a_store_below_a_file_is_refused_with_the_reason_and_a_folder_that_is_there_is_taken() {
    let base = Base::new();
    let file = base.0.join("plain");
    fs::write(&file, b"x").unwrap();
    let error = private_dir_as(&file.join("store"), me()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotADirectory, "{error}");
    let error = private_dir_as(&base.0.join("missing").join("store"), me()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound, "{error}");
    // A parent that cannot be written gives the reason of the make, not a "not found" of a look at a name that is not there.
    let closed = base.0.join("closed");
    fs::DirBuilder::new().mode(0o500).create(&closed).unwrap();
    if fs::File::create(closed.join("probe")).is_err() {
        let error = private_dir_as(&closed.join("store"), me()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
    }
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o700)).unwrap();
    // Null control: a folder that is not there is made, one that is there is taken.
    let folder = base.0.join("store");
    assert!(private_dir_as(&folder, me()).is_ok());
    assert!(private_dir_as(&folder, me()).is_ok());
}

#[test]
fn a_floor_of_one_byte_on_a_disk_with_room_stops_nothing() {
    let base = Base::new();
    let mut r = rec_with(
        &base,
        Limits {
            min_free: 1,
            ..lim()
        },
    );
    let t0 = r.started;
    r.event(start_event(), SystemTime::now());
    let block = vec![9u8; FLUSH_BYTES];
    for i in 0..40 {
        r.output(&block, t0 + Duration::from_millis(i));
    }
    let dir = r.dir().to_path_buf();
    let sealed = r.seal(end_event());
    assert_eq!((sealed.dropped, sealed.errors), (0, 0));
    assert_eq!(
        fs::metadata(dir.join(RAW)).unwrap().len(),
        (40 * FLUSH_BYTES) as u64
    );
    assert_eq!(report_of(&dir).verdict, Verdict::Intact);
    // Null control: a floor that no disk can meet stops the same output at the first look at the disk.
    let base = Base::new();
    let mut r = rec_with(
        &base,
        Limits {
            min_free: u64::MAX,
            ..lim()
        },
    );
    let t0 = r.started;
    r.event(start_event(), SystemTime::now());
    for i in 0..40 {
        r.output(&block, t0 + Duration::from_millis(i));
    }
    assert!(r.seal(end_event()).dropped > 0);
}

// ---------------------------------------------------------------- what verify reads of each file, to the byte

#[test]
fn the_most_that_verify_reads_of_the_raw_data_is_the_limit_of_a_session_and_one_block() {
    assert_eq!(RAW_CAP, (2 << 30) + (1 << 20));
    assert_eq!(RAW_CAP, Limits::STANDARD.raw_max + (1 << 20));
}

#[test]
fn a_file_is_hashed_up_to_its_cap_and_one_byte_more_is_none() {
    let base = Base::new();
    let write = |name: &str, len: usize| {
        let path = base.0.join(name);
        fs::write(&path, vec![0x61u8; len]).unwrap();
        fs::File::open(path).unwrap()
    };
    // Sizes around one read of the buffer (64 KiB), and a size of more than one.
    for len in [0usize, 1, (64 << 10) - 1, 64 << 10, (64 << 10) + 1, 150_000] {
        let (bytes, digest) = hash_file(write("f", len), len as u64).unwrap().unwrap();
        assert_eq!(bytes, len as u64);
        assert_eq!(digest, sha(&vec![0x61u8; len]), "{len}");
        if len > 0 {
            assert!(
                hash_file(write("g", len), len as u64 - 1)
                    .unwrap()
                    .is_none(),
                "{len}: one byte above the cap"
            );
        }
    }
}

fn append(path: &Path, bytes: &[u8]) {
    OpenOptions::new()
        .append(true)
        .open(path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
}

#[test]
fn the_raw_data_is_exact_to_the_seal_and_a_full_disk_may_leave_as_many_bytes_as_it_counted() {
    let base = Base::new();
    // A record without a fault: the size that the seal covers is the only one that is intact.
    let (good, _) = full_session(&base);
    let size = fs::metadata(good.join(RAW)).unwrap().len();
    for (len, intact) in [(size - 1, false), (size, true), (size + 1, false)] {
        let copy = copy_dir(&good, &base, "exact");
        fs::OpenOptions::new()
            .write(true)
            .open(copy.join(RAW))
            .unwrap()
            .set_len(len)
            .unwrap();
        let verdict = report_of(&copy).verdict;
        assert_eq!(
            verdict == Verdict::Intact,
            intact,
            "{len} of {size}: {verdict:?}"
        );
        assert!(
            intact || matches!(verdict, Verdict::Altered(_)),
            "{verdict:?}"
        );
    }
    // A full disk that cannot be cut back leaves the half of a block behind: no seal is written (strict rule), so the
    // record is unsealed, and a seal that covers fewer bytes than the file holds is altered, with no slack.
    for skip in [0, 1] {
        CUT_FAILS.with(|cell| cell.set(u32::MAX));
        let (dir, sealed, sizes) =
            session_with(&base, disk_full(Kind::Raw, skip, usize::MAX), lim());
        CUT_FAILS.with(|cell| cell.set(0));
        assert!(
            sealed.errors >= 1 && sizes[0] > 0 && sealed.seal.is_none(),
            "skip {skip}: {sealed:?} {sizes:?}"
        );
        assert_eq!(report_of(&dir).verdict, Verdict::Unsealed, "skip {skip}");
    }
    // Null control: with a working cut-back the record is sealed, and one byte more than the seal covers is altered.
    let (good, _) = full_session(&base);
    let copy = copy_dir(&good, &base, "slack");
    append(&copy.join(RAW), b"x");
    assert!(altered(&report_of(&copy)));
}

#[test]
fn the_last_line_of_events_is_torn_at_the_limit_and_too_long_one_byte_above_it() {
    let base = Base::new();
    let lines = [plain(0, "start"), plain(1, "warn"), plain(2, "warn")];
    let dir = forge(&base, "edge", &lines);
    let events = dir.join(EVENTS);
    let good = fs::read(&events).unwrap();
    let with = |tail: Vec<u8>| {
        let copy = copy_dir(&dir, &base, "edge");
        let mut text = good.clone();
        text.extend(tail);
        fs::write(copy.join(EVENTS), text).unwrap();
        report_of(&copy).verdict
    };
    let line = |len: usize, end: bool| {
        let mut bytes = vec![b'a'; len];
        if end {
            bytes.push(b'\n');
        }
        bytes
    };
    // Null control: the three lines alone are a record without a seal.
    assert_eq!(with(Vec::new()), Verdict::Unsealed);
    // At the limit, without a line end: the write was cut off. One byte more: a line that is too long, the fourth.
    assert_eq!(with(line(MAX_LINE_FOR_TEST, false)), Verdict::Unsealed);
    assert_eq!(
        with(line(MAX_LINE_FOR_TEST + 1, false)),
        Verdict::Altered("events.jsonl line 4 is too long".into())
    );
    // With a line end: a line of the limit is read (and is no JSON), one byte more is too long.
    assert_eq!(
        with(line(MAX_LINE_FOR_TEST, true)),
        Verdict::Altered("events.jsonl line 4 is not a JSON object".into())
    );
    assert_eq!(
        with(line(MAX_LINE_FOR_TEST + 1, true)),
        Verdict::Altered("events.jsonl line 4 is too long".into())
    );
}

#[test]
fn a_wrong_index_is_told_by_its_size_or_by_its_hash() {
    let base = Base::new();
    let (good, _) = full_session(&base);
    let size = fs::metadata(good.join(IDX)).unwrap().len();
    assert!(size > 0, "the index has lines");
    let copy = copy_dir(&good, &base, "longer");
    append(&copy.join(IDX), b"x");
    assert_eq!(
        report_of(&copy).verdict,
        Verdict::Altered(format!(
            "stream.idx has {} bytes, the seal says {size}",
            size + 1
        ))
    );
    let copy = copy_dir(&good, &base, "shorter");
    fs::OpenOptions::new()
        .write(true)
        .open(copy.join(IDX))
        .unwrap()
        .set_len(size - 1)
        .unwrap();
    assert_eq!(
        report_of(&copy).verdict,
        Verdict::Altered(format!(
            "stream.idx has {} bytes, the seal says {size}",
            size - 1
        ))
    );
    let copy = copy_dir(&good, &base, "changed");
    let mut bytes = fs::read(copy.join(IDX)).unwrap();
    bytes[0] ^= 1;
    fs::write(copy.join(IDX), bytes).unwrap();
    assert_eq!(
        report_of(&copy).verdict,
        Verdict::Altered("stream.idx: the hash differs from the seal".into())
    );
    assert_eq!(report_of(&good).verdict, Verdict::Intact);
}

#[test]
fn a_glance_at_a_session_with_a_torn_last_line_still_shows_its_start() {
    let base = Base::new();
    let (good, _) = full_session(&base);
    let original = fs::read(good.join(EVENTS)).unwrap();
    let glance = |bytes: &[u8]| {
        let copy = copy_dir(&good, &base, "torn");
        fs::write(copy.join(EVENTS), bytes).unwrap();
        glance_as(&copy, me()).unwrap()
    };
    let whole = glance(&original);
    assert_eq!(whole.state, State::Sealed);
    assert_eq!(whole.start.as_ref().unwrap()["type"], "start");
    assert!(whole.end.is_some());
    let torn = glance(&original[..original.len() - 3]);
    assert_eq!(torn.state, State::Unsealed);
    assert_eq!(torn.start.as_ref().unwrap()["type"], "start");
    assert!(torn.end.is_none());
}

#[test]
fn what_a_seal_covers_is_taken_up_to_the_limit_of_the_reader_and_not_up_to_what_the_seal_says() {
    let base = Base::new();
    let path = base.0.join("raw");
    fs::write(&path, [b'a'; 150]).unwrap();
    let seal = |bytes: u64| -> super::verify::SealFields {
        serde_json::from_value(serde_json::json!({
            "stream_bytes": bytes, "stream_sha256": hex(&sha(&[b'a'; 100])),
            "idx_bytes": 0, "idx_sha256": "", "dropped_bytes": 0, "write_errors": 0,
        }))
        .unwrap()
    };
    let check = |claimed: u64, cap: u64| {
        check_raw_within(
            fs::File::open(&path).unwrap(),
            &[],
            Some(&seal(claimed)),
            cap,
        )
        .unwrap()
    };
    // The seal claims 1000 bytes, the reader takes 100 and one more: it says how far it read.
    assert_eq!(
        check(1000, 100),
        Err("stream.raw has 101 bytes or more, the seal says 1000".to_string())
    );
    // Null control: a reader that takes what the seal claims gets to the end of the file.
    assert_eq!(
        check(1000, 2000),
        Err("stream.raw has 150 bytes or more, the seal says 1000".to_string())
    );
    // And a seal that names the size of the file and its hash is met.
    fs::write(&path, [b'a'; 100]).unwrap();
    assert_eq!(check(100, 100), Ok(()));
}

#[test]
fn a_record_with_two_host_key_events_is_intact_and_one_with_a_cut_second_one_is_not() {
    use super::event::HostKey;
    let hostkey = |state: &str| {
        Event::HostKey(HostKey {
            key_type: Some("ssh-ed25519".into()),
            fingerprint: Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()),
            state: state.into(),
        })
    };
    let base = Base::new();
    let mut r = rec_with(&base, lim());
    r.event(start_event(), SystemTime::now());
    r.event(hostkey("new"), SystemTime::now());
    r.event(hostkey("changed"), SystemTime::now());
    let dir = r.dir().to_path_buf();
    r.seal(end_event());
    assert_eq!(report_of(&dir).verdict, Verdict::Intact);
    assert_eq!(kinds(&dir), ["start", "hostkey", "hostkey", "end", "seal"]);
    // null control: a changed byte in the second event is found
    let text = fs::read_to_string(dir.join("events.jsonl")).unwrap();
    fs::write(
        dir.join("events.jsonl"),
        text.replacen("changed", "chAnged", 1),
    )
    .unwrap();
    assert!(matches!(report_of(&dir).verdict, Verdict::Altered(_)));
}
