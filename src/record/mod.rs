//! The local record of a session: the files, the hash chain, the seal and the check.
//!
//! A session directory holds `stream.raw` (the exact bytes of the output), `stream.idx` (one line per block written:
//! microseconds since the start and the number of bytes) and `events.jsonl` (the timeline as a hash chain). The process
//! of the session is the only writer. The tool never deletes anything in the store: what it makes stays.
//!
//! Errors of the record never end the session: a failed write is counted, the file is cut back to the last good place,
//! and the seal says how many bytes and lines are missing. The tool holds a lock on `events.jsonl` while it runs, so that
//! `verify` and `ls` (which know only the directory) can tell a running session from an aborted one.

pub mod event;
pub mod verify;

use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::pty::sys;
use event::{CaseName, End, Event, Seal, Stamp, StreamMark, Warn};

/// Limits of a session. Fixed values (`Limits::STANDARD`); a test takes lower ones through `Recorder::create_with`,
/// never through a setting of the user.
#[derive(Clone, Copy, Debug)]
struct Limits {
    /// Bytes of `stream.raw`.
    raw_max: u64,
    /// Bytes of `stream.idx`: the limit that `verify` reads, so that a record that was written is never too large to read.
    idx_max: u64,
    /// Bytes of `events.jsonl`; a part of `reserve` stays free for the last two lines.
    events_max: u64,
    /// `stream.raw` stops when less than this is free on the disk.
    min_free: u64,
    /// Bytes that the record holds back on the disk and gives up before its last two lines.
    reserve: u64,
}

impl Limits {
    const STANDARD: Limits = Limits {
        raw_max: 2 << 30,
        idx_max: IDX_MAX,
        events_max: 256 << 20,
        min_free: 1 << 30,
        reserve: 64 << 10,
    };
}

/// The number of raw bytes after which a block is written, and the time a byte waits in the buffer.
const FLUSH_BYTES: usize = 64 << 10;
const FLUSH_AFTER: Duration = Duration::from_millis(250);
/// A `stream` event after this time or this many bytes.
const STREAM_EVERY: Duration = Duration::from_secs(60);
const STREAM_EVERY_BYTES: u64 = 1 << 20;
/// The free space is looked at after this many bytes or this time.
const FREE_EVERY_BYTES: u64 = 1 << 20;
const FREE_EVERY: Duration = Duration::from_secs(5);
/// Warnings per session (the last one says that there are no more).
const MAX_WARNS: u32 = 100;
/// The limit of `stream.idx`, for the writer and for `verify` (a block of 64 KB gives a line of at most 40 bytes).
const IDX_MAX: u64 = 64 << 20;

const RAW: &str = "stream.raw";
const IDX: &str = "stream.idx";
const EVENTS: &str = "events.jsonl";
const RESERVE: &str = "reserve";
/// How long the writer waits for a reader (`ls`, `verify`) that holds its shared lock in the moment between the making
/// of `events.jsonl` and the lock of the writer. A reader must never stop a session from starting.
const LOCK_WAIT: Duration = Duration::from_secs(2);

#[cfg(test)]
mod tests;

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// `<utc>-<host>-<4 hex>`. The host is what the user typed: the part after the last `@`, every character outside
/// `[A-Za-z0-9._-]` (brackets, colons, `%`, anything not ASCII) becomes `_`, at most 64 characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionId(String);

impl SessionId {
    pub fn new(now: SystemTime, host: &str, random: [u8; 2]) -> SessionId {
        let utc: String = Stamp::from(now)
            .text()
            .chars()
            .take_while(|c| *c != '.')
            .filter(|c| !matches!(c, '-' | ':'))
            .collect();
        let host = host.rsplit('@').next().unwrap_or("");
        let mut clean: String = host
            .chars()
            .take(64)
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        if clean.is_empty() {
            clean.push('_');
        }
        SessionId(format!("{utc}Z-{clean}-{}", hex(&random)))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The store: `<XDG_DATA_HOME or ~/.local/share>/sshield`. A relative `XDG_DATA_HOME` is ignored, as the XDG rules say.
pub fn store_dir(home: &Path, xdg_data_home: Option<&OsStr>) -> PathBuf {
    let data = match xdg_data_home.map(Path::new) {
        Some(path) if path.is_absolute() => path.to_path_buf(),
        _ => home.join(".local/share"),
    };
    data.join("sshield")
}

/// Whether `path` (symbolic links resolved, as far as it exists) lies in a folder that a sync service copies away:
/// iCloud Drive, `~/Library/CloudStorage`, `~/Dropbox*`, `~/OneDrive*`. A list that is tried, not a promise.
pub fn is_synced(path: &Path, home: &Path) -> bool {
    let resolve = |p: &Path| {
        // The deepest part that exists is resolved; the rest is appended as it is.
        let mut rest = Vec::new();
        let mut at = p.to_path_buf();
        loop {
            if let Ok(real) = fs::canonicalize(&at) {
                return rest.iter().rev().fold(real, |acc, part| acc.join(part));
            }
            match (at.file_name().map(OsStr::to_owned), at.parent()) {
                (Some(name), Some(parent)) => {
                    rest.push(name);
                    at = parent.to_path_buf();
                }
                _ => return p.to_path_buf(),
            }
        }
    };
    let (path, home) = (resolve(path), resolve(home));
    let Ok(below) = path.strip_prefix(&home) else {
        return false;
    };
    let parts: Vec<&OsStr> = below.iter().collect();
    let text = |i: usize| parts.get(i).and_then(|p| p.to_str());
    match (text(0), text(1)) {
        (Some("Library"), Some("Mobile Documents" | "CloudStorage")) => true,
        (Some(first), _) => first.starts_with("Dropbox") || first.starts_with("OneDrive"),
        _ => false,
    }
}

/// The store, made and checked: created private if it is missing, refused (with the two ways out) when it lies in a
/// synced folder.
pub fn open_store(home: &Path, xdg_data_home: Option<&OsStr>) -> io::Result<PathBuf> {
    let base = store_dir(home, xdg_data_home);
    if is_synced(&base, home) {
        return Err(io::Error::other(
            "the record store lies in a synced folder; set XDG_DATA_HOME to a local folder or use --no-record",
        ));
    }
    if let Some(parent) = base.parent() {
        fs::create_dir_all(parent)?;
    }
    private_dir(&base)?;
    Ok(base)
}

/// Make `path` (one level) with mode 0700 regardless of the `umask`, or check the one that is there: a directory of
/// this user that nobody else can write to. A symbolic link to such a directory is accepted (a user may keep the store
/// on another disk). A directory of ours is put to 0700: what we write in it is private.
fn private_dir(path: &Path) -> io::Result<()> {
    private_dir_as(path, sys::geteuid())
}

fn private_dir_as(path: &Path, uid: u32) -> io::Result<()> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => return fs::set_permissions(path, fs::Permissions::from_mode(0o700)),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(path)?;
    let meta = dir.metadata()?;
    if meta.uid() != uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} belongs to another user", path.display()),
        ));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} can be written by others", path.display()),
        ));
    }
    if meta.mode() & 0o777 != 0o700 {
        dir.set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// A new file: exclusive, no symbolic link followed, mode 0600 regardless of the `umask`. `append` for the files that
/// the recorder writes (a write always goes to the end, also after a cut back).
pub(crate) fn new_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .append(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

/// Take the exclusive lock of `events.jsonl`. It is a new file, so the only one that can hold it is a reader that opened it
/// in the moment since it was made: wait for that reader for `wait` at most (it lets go at once).
fn lock_events(file: &File, wait: Duration) -> io::Result<()> {
    let end = Instant::now() + wait;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) if Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(TryLockError::WouldBlock) => return Err(io::ErrorKind::WouldBlock.into()),
            Err(TryLockError::Error(e)) => return Err(e),
        }
    }
}

/// Which file of the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Raw,
    Idx,
    Events,
}

/// Whether a test wants this write to fail like a write on a full disk.
#[cfg(test)]
fn injected(kind: Kind) -> bool {
    tests::fault_hits(kind)
}

#[cfg(not(test))]
fn injected(_kind: Kind) -> bool {
    false
}

/// Whether a test wants the cut back after a failed write to fail as well (a disk that is full to the last byte).
#[cfg(test)]
fn cut_injected() -> bool {
    tests::cut_fails()
}

#[cfg(not(test))]
fn cut_injected() -> bool {
    false
}

/// The random part of the name of a session. A test can make it a known one, to make names collide.
#[cfg(test)]
fn session_random() -> io::Result<[u8; 2]> {
    tests::session_random()
}

#[cfg(not(test))]
fn session_random() -> io::Result<[u8; 2]> {
    crate::runtime_dir::random_bytes::<2>()
}

/// Whether a failed write says that the disk (or the quota) has no room, and not that this file is the trouble.
fn lacks_space(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT))
}

/// What `seal` returns. `seal` is the hash of the seal line, or `None` when it could not be written; then `reason` says
/// why, and the session is `unsealed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    pub seal: Option<[u8; 32]>,
    pub reason: Option<String>,
    pub dropped: u64,
    pub errors: u64,
}

/// The common fields of a line, and then the fields of the event.
#[derive(Serialize)]
struct Line<'a> {
    v: u8,
    n: u64,
    t: Stamp,
    prev: &'a str,
    #[serde(flatten)]
    event: &'a Event,
}

pub struct Recorder {
    dir: PathBuf,
    raw: File,
    idx: File,
    events: File,
    limits: Limits,
    /// Time base: `Instant` to UTC with one conversion, taken at the start.
    started: Instant,
    started_at: SystemTime,
    // stream.raw
    buffer: Vec<u8>,
    buffer_since: Instant,
    /// Bytes handed to `output`: the position in the stream, also of what was not written.
    total: u64,
    raw_written: u64,
    raw_hash: Sha256,
    raw_stopped: bool,
    dropped: u64,
    // stream.idx
    idx_written: u64,
    idx_hash: Sha256,
    idx_stopped: bool,
    // stream events and the checks of the free space
    last_stream: Instant,
    last_stream_off: u64,
    since_free_check: u64,
    last_free_check: Instant,
    // events.jsonl
    events_len: u64,
    events_dead: bool,
    events_full: bool,
    /// A write failed for lack of space: the room that was held back is for a warning, the end and the seal only.
    no_space: bool,
    /// A cut back of `stream.raw` or `stream.idx` after a failed write failed too: a part of a block may stand after the
    /// bytes that the seal covers. `seal` tries the cut once more and writes no seal when it fails again.
    raw_dirty: bool,
    idx_dirty: bool,
    n: u64,
    prev: [u8; 32],
    warns: u32,
    errors: u64,
}

impl Recorder {
    /// A new session in `<base>/cases/<case>/<id>/`. `base` is the store (`store_dir`). The directories are made private
    /// or, when they exist, checked; the session directory is made exclusively (a name that is taken gets a new
    /// random part).
    pub fn create(
        base: &Path,
        case: &CaseName,
        host: &str,
        now: SystemTime,
    ) -> io::Result<Recorder> {
        Recorder::create_with(base, case, host, now, Limits::STANDARD)
    }

    fn create_with(
        base: &Path,
        case: &CaseName,
        host: &str,
        now: SystemTime,
        limits: Limits,
    ) -> io::Result<Recorder> {
        private_dir(base)?;
        let cases = base.join("cases");
        private_dir(&cases)?;
        let case_dir = cases.join(case.as_str());
        private_dir(&case_dir)?;
        let mut tries = 0;
        let dir = loop {
            let id = SessionId::new(now, host, session_random()?);
            let dir = case_dir.join(id.as_str());
            match DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => break dir,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && tries < 8 => tries += 1,
                Err(e) => return Err(e),
            }
        };
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        let events = new_file(&dir.join(EVENTS))?;
        lock_events(&events, LOCK_WAIT)?;
        let raw = new_file(&dir.join(RAW))?;
        let idx = new_file(&dir.join(IDX))?;
        let mut reserve = new_file(&dir.join(RESERVE))?;
        // Real blocks, not a hole: what is given back must be free for the writer of the last lines.
        reserve.write_all(&vec![0u8; usize::try_from(limits.reserve).unwrap_or(0)])?;
        reserve.sync_all()?;
        let tick = Instant::now();
        Ok(Recorder {
            dir,
            raw,
            idx,
            events,
            limits,
            started: tick,
            started_at: now,
            buffer: Vec::new(),
            buffer_since: tick,
            total: 0,
            raw_written: 0,
            raw_hash: Sha256::new(),
            raw_stopped: false,
            dropped: 0,
            idx_written: 0,
            idx_hash: Sha256::new(),
            idx_stopped: false,
            last_stream: tick,
            last_stream_off: 0,
            since_free_check: 0,
            last_free_check: tick,
            events_len: 0,
            events_dead: false,
            events_full: false,
            no_space: false,
            raw_dirty: false,
            idx_dirty: false,
            n: 0,
            prev: [0; 32],
            warns: 0,
            errors: 0,
        })
    }

    /// The directory of the session.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The descriptors of the record files, for the process that must close them (the monitor, which is a copy).
    pub fn fds(&self) -> [sys::Fd; 3] {
        [
            self.raw.as_raw_fd(),
            self.idx.as_raw_fd(),
            self.events.as_raw_fd(),
        ]
    }

    /// The position in the stream: the bytes handed to `output`, written or not. The range of a command counts here.
    pub fn offset(&self) -> u64 {
        self.total
    }

    /// The clock of the record: the wall time at its start and the moment that this is the time of. Every event of the
    /// session takes its time from it (`wall`), the marks of the shell too, so the times stand in the order of the lines.
    pub fn clock(&self) -> (SystemTime, Instant) {
        (self.started_at, self.started)
    }

    /// The time now, on the clock of the record.
    pub fn now(&self) -> SystemTime {
        self.wall(Instant::now())
    }

    /// UTC time of an `Instant` of this session.
    fn wall(&self, now: Instant) -> SystemTime {
        self.started_at + now.saturating_duration_since(self.started)
    }

    /// The one place that decides whether a file may be written now. After a lack of space the room that was held back is
    /// for the last lines of `events.jsonl` (a warning, the end, the seal): the output and its index write nothing more,
    /// and what they would have written is counted as dropped.
    fn may_write(&self, kind: Kind) -> bool {
        kind == Kind::Events || !self.no_space
    }

    fn write(&mut self, kind: Kind, bytes: &[u8]) -> io::Result<()> {
        if !self.may_write(kind) {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        if injected(kind) {
            // What a full disk does: part of the bytes are written, then the call fails.
            self.file(kind).write_all(&bytes[..bytes.len() / 2])?;
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        self.file(kind).write_all(bytes)
    }

    fn file(&mut self, kind: Kind) -> &mut File {
        match kind {
            Kind::Raw => &mut self.raw,
            Kind::Idx => &mut self.idx,
            Kind::Events => &mut self.events,
        }
    }

    /// Cut a file back to the last good place after a failed write. `false` when that fails too.
    fn cut_back(&mut self, kind: Kind, len: u64) -> bool {
        !cut_injected() && self.file(kind).set_len(len).is_ok()
    }

    /// Give the held-back bytes to the disk: the last lines need them. Called at the first failed write and before the
    /// last two lines.
    fn release_reserve(&self) {
        if let Ok(file) = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(self.dir.join(RESERVE))
        {
            let _ = file.set_len(0);
        }
    }

    /// A write failed: the room that was held back goes to the disk now (the warning about it and the last lines need
    /// it). After a lack of space nothing but a warning, the end and the seal may use it (see `event`).
    fn failed(&mut self, error: &io::Error) {
        self.release_reserve();
        if lacks_space(error) {
            self.no_space = true;
        }
    }

    /// Hand the bytes of the output to the record. Never fails: what cannot be written is counted.
    pub fn output(&mut self, data: &[u8], now: Instant) {
        self.total += data.len() as u64;
        if self.raw_stopped {
            self.dropped += data.len() as u64;
            return;
        }
        if self.buffer.is_empty() {
            self.buffer_since = now;
        }
        self.buffer.extend_from_slice(data);
        if self.buffer.len() >= FLUSH_BYTES {
            self.flush(now);
        }
    }

    /// Write what is buffered as one block.
    fn flush(&mut self, now: Instant) {
        if self.buffer.is_empty() {
            return;
        }
        let block = std::mem::take(&mut self.buffer);
        let since = self.buffer_since;
        let mut take = block.len();
        let mut stop: Option<String> = None;
        if self.since_free_check >= FREE_EVERY_BYTES
            || now.saturating_duration_since(self.last_free_check) >= FREE_EVERY
        {
            self.since_free_check = 0;
            self.last_free_check = now;
            if let Ok(free) = sys::free_bytes(self.raw.as_raw_fd())
                && free < self.limits.min_free
            {
                stop = Some("stream.raw stopped: the disk has little space left".into());
                take = 0;
            }
        }
        let room = self.limits.raw_max.saturating_sub(self.raw_written);
        if take as u64 > room {
            take = usize::try_from(room).unwrap_or(0);
            stop = Some("stream.raw stopped: the size limit is reached".into());
        }
        let mut written = 0;
        if take > 0 {
            match self.write(Kind::Raw, &block[..take]) {
                Ok(()) => {
                    written = take;
                    self.raw_hash.update(&block[..take]);
                    self.raw_written += take as u64;
                    self.since_free_check += take as u64;
                    self.index(since, take);
                }
                Err(e) => {
                    self.errors += 1;
                    self.failed(&e);
                    // A cut back that fails too leaves a partial block: `seal` tries again and, if it still fails, writes
                    // no seal (a seal that the files do not fit is never written).
                    self.raw_dirty |= !self.cut_back(Kind::Raw, self.raw_written);
                    stop = Some(format!("stream.raw stopped: write failed ({e})"));
                }
            }
        }
        self.dropped += (block.len() - written) as u64;
        if let Some(text) = stop {
            self.raw_stopped = true;
            self.warn(text, now);
        }
        if self.raw_written - self.last_stream_off >= STREAM_EVERY_BYTES {
            self.stream_event(now);
        }
    }

    /// One line of `stream.idx` for a block.
    fn index(&mut self, since: Instant, bytes: usize) {
        if self.idx_stopped {
            return;
        }
        let micros = since.saturating_duration_since(self.started).as_micros();
        let line = format!("{micros} {bytes}\n");
        if self.idx_written + line.len() as u64 > self.limits.idx_max {
            // The reader would call a longer file altered: the index stops here, as after a failed write.
            self.errors += 1;
            self.idx_stopped = true;
            self.warn(
                "stream.idx stopped: the size limit is reached".into(),
                Instant::now(),
            );
            return;
        }
        match self.write(Kind::Idx, line.as_bytes()) {
            Ok(()) => {
                self.idx_hash.update(line.as_bytes());
                self.idx_written += line.len() as u64;
            }
            Err(e) => {
                self.errors += 1;
                self.failed(&e);
                self.idx_dirty |= !self.cut_back(Kind::Idx, self.idx_written);
                self.idx_stopped = true;
                self.warn(
                    format!("stream.idx stopped: write failed ({e})"),
                    Instant::now(),
                );
            }
        }
    }

    fn warn(&mut self, text: String, now: Instant) {
        let at = self.wall(now);
        self.event(Event::Warn(Warn { text }), at);
    }

    fn stream_event(&mut self, now: Instant) {
        self.last_stream = now;
        self.last_stream_off = self.raw_written;
        let sha256 = hex(&self.raw_hash.clone().finalize());
        let at = self.wall(now);
        let off = self.raw_written;
        self.event(Event::Stream(StreamMark { off, sha256 }), at);
    }

    /// Write what is buffered once it has waited 250 ms, and the `stream` event every 60 s.
    pub fn tick(&mut self, now: Instant) {
        if !self.buffer.is_empty()
            && now.saturating_duration_since(self.buffer_since) >= FLUSH_AFTER
        {
            self.flush(now);
        }
        if now.saturating_duration_since(self.last_stream) >= STREAM_EVERY {
            self.flush(now);
            self.stream_event(now);
        }
    }

    /// The next time `tick` has work.
    pub fn deadline(&self) -> Option<Instant> {
        let stream = self.last_stream + STREAM_EVERY;
        if self.buffer.is_empty() {
            Some(stream)
        } else {
            Some(stream.min(self.buffer_since + FLUSH_AFTER))
        }
    }

    /// Append an event with the number, the time and the hash of the line before. A line that cannot be written is
    /// counted and left out; the chain stays intact. Warnings are limited to 100, and events stop at the size limit
    /// (the room for the last two lines stays).
    pub fn event(&mut self, event: Event, now: SystemTime) {
        let event = match event {
            Event::Warn(warn) => {
                if self.warns >= MAX_WARNS {
                    return;
                }
                self.warns += 1;
                if self.warns == MAX_WARNS {
                    Event::Warn(Warn {
                        text: "no more warnings are recorded".into(),
                    })
                } else {
                    Event::Warn(warn)
                }
            }
            other => other,
        };
        let last_two = matches!(event, Event::End(_) | Event::Seal(_));
        if self.no_space && !last_two && !matches!(event, Event::Warn(_)) {
            // The room that was held back is for the last lines: this line is counted, not written.
            self.errors += 1;
            return;
        }
        let room = if last_two {
            self.limits.events_max + self.limits.reserve
        } else {
            self.limits.events_max
        };
        if self.events_len >= room {
            self.errors += 1;
            if !self.events_full {
                self.events_full = true;
                self.events_len_warning(now);
            }
            return;
        }
        // Errors are counted inside.
        let _ = self.append(&event, now);
    }

    /// The one warning that says the events are full. It may use the room held back for the last two lines.
    fn events_len_warning(&mut self, now: SystemTime) {
        let warn = Event::Warn(Warn {
            text: "events.jsonl stopped: the size limit is reached".into(),
        });
        let _ = self.append(&warn, now);
    }

    /// Write one line. `Ok` with the hash of the line.
    fn append(&mut self, event: &Event, now: SystemTime) -> io::Result<[u8; 32]> {
        if self.events_dead {
            self.errors += 1;
            return Err(io::Error::other("events.jsonl cannot be written"));
        }
        let prev = hex(&self.prev);
        let line = Line {
            v: 1,
            n: self.n,
            t: Stamp::from(now),
            prev: &prev,
            event,
        };
        let mut bytes = serde_json::to_vec(&line).map_err(io::Error::other)?;
        let digest = sha(&bytes);
        bytes.push(b'\n');
        if let Err(e) = self.write(Kind::Events, &bytes) {
            self.errors += 1;
            self.failed(&e);
            if !self.cut_back(Kind::Events, self.events_len) {
                self.events_dead = true;
            }
            return Err(e);
        }
        self.events_len += bytes.len() as u64;
        self.n += 1;
        self.prev = digest;
        Ok(digest)
    }

    /// The end: the last two lines, then the files are written to the disk. The hash of the seal line is the seal.
    pub fn seal(mut self, end: End) -> Sealed {
        let now = Instant::now();
        self.flush(now);
        self.release_reserve();
        let at = self.wall(now);
        self.event(Event::End(end), at);
        let mut unfit = None;
        if self.raw_dirty && !self.cut_back(Kind::Raw, self.raw_written) {
            unfit = Some("stream.raw could not be cut back to the last good place");
        }
        if self.idx_dirty && !self.cut_back(Kind::Idx, self.idx_written) {
            unfit = Some("stream.idx could not be cut back to the last good place");
        }
        for file in [&self.raw, &self.idx] {
            if file.sync_all().is_err() {
                self.errors += 1;
            }
        }
        let seal = Event::Seal(Seal {
            stream_bytes: self.raw_written,
            stream_sha256: hex(&self.raw_hash.clone().finalize()),
            idx_bytes: self.idx_written,
            idx_sha256: hex(&self.idx_hash.clone().finalize()),
            files: 0,
            dropped_bytes: self.dropped,
            write_errors: self.errors,
        });
        // The seal line is built once and written once; what went wrong before is in its counters. Files that the seal
        // would not fit get no seal: the session is unsealed and the reason says why, never altered.
        let written = match unfit {
            Some(reason) => Err(io::Error::other(reason)),
            None => self.append(&seal, self.wall(Instant::now())),
        };
        let _ = self.events.sync_all();
        let _ = fs::remove_file(self.dir.join(RESERVE));
        match written {
            Ok(hash) => Sealed {
                seal: Some(hash),
                reason: None,
                dropped: self.dropped,
                errors: self.errors,
            },
            Err(e) => Sealed {
                seal: None,
                reason: Some(e.to_string()),
                dropped: self.dropped,
                errors: self.errors,
            },
        }
    }
}
