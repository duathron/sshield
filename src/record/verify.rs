//! Reading a session directory: its state (`state`, only the start and the end of `events.jsonl`) and its check
//! (`verify`, everything). The directory may be one that somebody else made, or one that an attacker changed: every byte
//! is read as hostile. No name comes from the content. A file is opened without following a link and without waiting
//! (a FIFO does not hold the call up), and it must be a regular file of this user that nobody else can write to. A line
//! is read up to 1 MiB, a file up to its limit. What the directory says about itself never goes into a message: only
//! numbers and words of this file.

use std::ffi::CStr;
use std::fs::TryLockError;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::{Duration, SystemTime};

use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::event::LOGIN_FAILED;
use super::{IDX_MAX, Limits, hex, sha};
use crate::pty::sys;

/// The longest line of `events.jsonl` that is read.
const MAX_LINE: usize = 1 << 20;
/// An empty `events.jsonl` that is younger than this belongs to a session that is just being made.
const YOUNG: Duration = Duration::from_secs(10);
/// What `state` reads from the end of the file.
pub(super) const TAIL: u64 = 64 << 10;
/// The most that `verify` reads of `events.jsonl`: the limit of a session and the room for its last two lines.
const EVENTS_CAP: u64 = Limits::STANDARD.events_max + Limits::STANDARD.reserve;
/// What `verify` reads of `stream.raw` at most (the limit of a session, plus one block).
pub(super) const RAW_CAP: u64 = (2 << 30) + (1 << 20);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Running,
    Sealed,
    LoginFailed,
    Unsealed,
    Incomplete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The tool that wrote the record still holds it.
    Running,
    Intact,
    /// The place of the first fault.
    Altered(String),
    Unsealed,
    /// Sealed, with this many bytes of the output that were not written.
    Incomplete {
        dropped: u64,
        errors: u64,
    },
}

/// The verdict and the seal (the hash of the seal line, for the user to keep or compare).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub verdict: Verdict,
    pub seal: Option<[u8; 32]>,
}

fn invalid(text: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, text.into())
}

/// The session directory: a directory (no link) of `uid`, that no other user can write to.
pub(crate) fn open_dir(path: &Path, uid: u32) -> io::Result<File> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let meta = dir.metadata()?;
    if meta.uid() != uid {
        return Err(invalid("the session directory belongs to another user"));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(invalid("the session directory can be written by others"));
    }
    Ok(dir)
}

/// A file of the session directory, opened relative to the directory that is held open.
pub(super) fn open_file(dir: &File, name: &CStr, uid: u32) -> io::Result<File> {
    let file = File::from(sys::open_at(dir.as_raw_fd(), name)?);
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(invalid("a file of the session is not a regular file"));
    }
    if meta.uid() != uid {
        return Err(invalid("a file of the session belongs to another user"));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(invalid("a file of the session can be written by others"));
    }
    Ok(file)
}

/// Whether the writer still holds `events.jsonl`.
fn held(events: &File) -> io::Result<bool> {
    match events.try_lock_shared() {
        Ok(()) => Ok(false),
        Err(TryLockError::WouldBlock) => Ok(true),
        Err(TryLockError::Error(e)) => Err(e),
    }
}

/// How old an empty file is.
fn young(events: &File) -> io::Result<bool> {
    let modified = events.metadata()?.modified()?;
    Ok(SystemTime::now()
        .duration_since(modified)
        .is_ok_and(|age| age < YOUNG))
}

/// What a glance at a session directory shows: its state, and the first line and the `end` line as far as they could be
/// read. Reads only the start and the end of `events.jsonl`: a middle that was changed is `verify`'s business.
#[derive(Debug, Clone, PartialEq)]
pub struct Glance {
    pub state: State,
    /// The first line, when it is complete and a `start` event (a session that is just being made has none yet).
    pub start: Option<serde_json::Map<String, Value>>,
    /// The `end` line before the seal (a session that ended without one has none).
    pub end: Option<serde_json::Map<String, Value>>,
}

/// The state of a session, see `Glance`.
#[cfg(test)]
pub fn state(dir: &Path) -> io::Result<State> {
    state_as(dir, sys::geteuid())
}

#[cfg(test)]
pub(super) fn state_as(path: &Path, uid: u32) -> io::Result<State> {
    glance_as(path, uid).map(|g| g.state)
}

/// A look at a session directory. `Err` for a directory that cannot be read as a session (not ours, a link, a pipe
/// instead of a file, no readable seal line).
pub fn glance(dir: &Path) -> io::Result<Glance> {
    glance_as(dir, sys::geteuid())
}

pub(super) fn glance_as(path: &Path, uid: u32) -> io::Result<Glance> {
    let dir = open_dir(path, uid)?;
    let mut events = open_file(&dir, c"events.jsonl", uid)?;
    let only = |state| Glance {
        state,
        start: None,
        end: None,
    };
    if held(&events)? {
        let start = first_line(&mut events)?;
        return Ok(Glance {
            start,
            ..only(State::Running)
        });
    }
    let len = events.metadata()?.len();
    if len == 0 {
        return Ok(only(if young(&events)? {
            State::Running
        } else {
            State::Unsealed
        }));
    }
    let start = first_line(&mut events)?;
    let (from, tail) = read_tail(&mut events, len, TAIL)?;
    // A last line without its line end: the write was cut off.
    let Some(body) = tail.strip_suffix(b"\n") else {
        return Ok(Glance {
            start,
            ..only(State::Unsealed)
        });
    };
    let mut lines = body.rsplit(|b| *b == b'\n');
    let last = lines.next().unwrap_or(&[]);
    let before = lines.next();
    if before.is_none() && from > 0 {
        return Err(invalid("the last line of events.jsonl is too long"));
    }
    let last = parse_object(last)?;
    if last.get("type").and_then(Value::as_str) != Some("seal") {
        return Ok(Glance {
            start,
            ..only(State::Unsealed)
        });
    }
    let number = |name: &str| {
        last.get(name)
            .and_then(Value::as_u64)
            .ok_or_else(|| invalid("the seal line is malformed"))
    };
    let (dropped, errors) = (number("dropped_bytes")?, number("write_errors")?);
    let end = before
        .and_then(|line| parse_object(line).ok())
        .filter(|end| end.get("type").and_then(Value::as_str) == Some("end"));
    let failed = end
        .as_ref()
        .is_some_and(|end| end.get("reason").and_then(Value::as_str) == Some(LOGIN_FAILED));
    let state = if dropped > 0 || errors > 0 {
        State::Incomplete
    } else if failed {
        State::LoginFailed
    } else {
        State::Sealed
    };
    Ok(Glance { state, start, end })
}

/// The last `tail` bytes of a file of `len` bytes (all of it when it is shorter), and where they begin. Never more:
/// a file of any size is looked at through its end.
pub(super) fn read_tail(events: &mut File, len: u64, tail: u64) -> io::Result<(u64, Vec<u8>)> {
    let from = len.saturating_sub(tail);
    events.seek(SeekFrom::Start(from))?;
    let mut bytes = Vec::new();
    events.take(tail).read_to_end(&mut bytes)?;
    Ok((from, bytes))
}

/// The first line of `events.jsonl` as an object, when it is there whole (ends in a line break, at most `MAX_LINE`
/// bytes), parses, and is a `start` event.
fn first_line(events: &mut File) -> io::Result<Option<serde_json::Map<String, Value>>> {
    first_line_within(events, MAX_LINE)
}

pub(super) fn first_line_within(
    events: &mut File,
    max: usize,
) -> io::Result<Option<serde_json::Map<String, Value>>> {
    events.seek(SeekFrom::Start(0))?;
    first_line_of(events, max)
}

/// The first line from a reader: at most `max` bytes are taken from it, whatever it holds.
pub(super) fn first_line_of(
    from: impl Read,
    max: usize,
) -> io::Result<Option<serde_json::Map<String, Value>>> {
    let mut line = Vec::new();
    BufReader::new(from.take(max as u64 + 1)).read_until(b'\n', &mut line)?;
    if line.last() != Some(&b'\n') || line.len() > max {
        return Ok(None);
    }
    line.pop();
    Ok(parse_object(&line)
        .ok()
        .filter(|start| start.get("type").and_then(Value::as_str) == Some("start")))
}

/// What is missing of an incomplete record, in words: `verify` and the receipt say it the same way.
pub fn missing(dropped: u64, errors: u64) -> String {
    format!("{dropped} bytes of output and {errors} lines or blocks not written")
}

fn parse_object(line: &[u8]) -> io::Result<serde_json::Map<String, Value>> {
    match serde_json::from_slice::<Value>(line) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(invalid("a line of events.jsonl is not a JSON object")),
    }
}

#[cfg(test)]
pub fn verify(dir: &Path) -> io::Result<Verdict> {
    Ok(report(dir)?.verdict)
}

pub fn report(dir: &Path) -> io::Result<Report> {
    report_as(dir, sys::geteuid())
}

#[derive(Deserialize)]
pub(super) struct SealFields {
    stream_bytes: u64,
    stream_sha256: String,
    idx_bytes: u64,
    idx_sha256: String,
    dropped_bytes: u64,
    write_errors: u64,
}

/// What the scan of the lines found.
struct Scan {
    seal: Option<(SealFields, [u8; 32])>,
    /// `stream` events: line number, offset, hash.
    streams: Vec<(u64, u64, String)>,
    torn: bool,
    /// The first line is not a `start` event. Honest only when the seal says that a line could not be written (the
    /// disk was full before the start line): `report_as` decides.
    no_start: bool,
}

pub(super) fn report_as(path: &Path, uid: u32) -> io::Result<Report> {
    let altered = |text: String| {
        Ok(Report {
            verdict: Verdict::Altered(text),
            seal: None,
        })
    };
    let dir = open_dir(path, uid)?;
    let events = open_file(&dir, c"events.jsonl", uid)?;
    if held(&events)? {
        return Ok(Report {
            verdict: Verdict::Running,
            seal: None,
        });
    }
    if events.metadata()?.len() == 0 {
        let verdict = if young(&events)? {
            Verdict::Running
        } else {
            Verdict::Unsealed
        };
        return Ok(Report {
            verdict,
            seal: None,
        });
    }
    if events.metadata()?.len() > EVENTS_CAP {
        return altered("events.jsonl is larger than the limit".into());
    }
    let scan = match scan_lines(events)? {
        Ok(scan) => scan,
        Err(place) => return altered(place),
    };
    if scan.torn && scan.seal.is_some() {
        return altered("events.jsonl: data after the seal".into());
    }
    let sealed = scan.seal.as_ref().map(|(fields, _)| fields);
    // A record without its start line is the disk's doing only when the seal counts a line that was not written.
    if scan.no_start && sealed.is_none_or(|fields| fields.write_errors == 0) {
        return altered("events.jsonl line 1 is not the start".into());
    }
    let raw = open_file(&dir, c"stream.raw", uid)?;
    if let Err(place) = check_raw_within(raw, &scan.streams, sealed, RAW_CAP)? {
        return altered(place);
    }
    let Some((fields, hash)) = scan.seal else {
        return Ok(Report {
            verdict: Verdict::Unsealed,
            seal: None,
        });
    };
    let idx = open_file(&dir, c"stream.idx", uid)?;
    match hash_file(idx, IDX_MAX)? {
        Some((bytes, digest)) if bytes == fields.idx_bytes && hex(&digest) == fields.idx_sha256 => {
        }
        Some((bytes, _)) if bytes != fields.idx_bytes => {
            return altered(format!(
                "stream.idx has {bytes} bytes, the seal says {}",
                fields.idx_bytes
            ));
        }
        Some(_) => return altered("stream.idx: the hash differs from the seal".into()),
        None => return altered("stream.idx is larger than the limit".into()),
    }
    let verdict = if fields.dropped_bytes > 0 || fields.write_errors > 0 {
        Verdict::Incomplete {
            dropped: fields.dropped_bytes,
            errors: fields.write_errors,
        }
    } else {
        Verdict::Intact
    };
    Ok(Report {
        verdict,
        seal: Some(hash),
    })
}

/// Read and check the lines. The inner `Err` is the place of a fault (the record is altered); the outer one is a file
/// that cannot be read.
fn scan_lines(events: File) -> io::Result<Result<Scan, String>> {
    let mut reader = BufReader::new(events);
    let mut prev = [0u8; 32];
    let mut n: u64 = 0;
    let mut scan = Scan {
        seal: None,
        streams: Vec::new(),
        torn: false,
        no_start: false,
    };
    loop {
        let mut buf = Vec::new();
        let got = (&mut reader)
            .take(MAX_LINE as u64 + 1)
            .read_until(b'\n', &mut buf)?;
        if got == 0 {
            break;
        }
        let at = n + 1;
        if buf.last() != Some(&b'\n') {
            if buf.len() > MAX_LINE {
                return Ok(Err(format!("events.jsonl line {at} is too long")));
            }
            scan.torn = true;
            break;
        }
        buf.pop();
        if scan.seal.is_some() {
            return Ok(Err(format!("events.jsonl line {at}: data after the seal")));
        }
        let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(&buf) else {
            return Ok(Err(format!("events.jsonl line {at} is not a JSON object")));
        };
        if obj.get("v").and_then(Value::as_u64) != Some(1) {
            return Ok(Err(format!(
                "events.jsonl line {at} has an unknown version"
            )));
        }
        if obj.get("n").and_then(Value::as_u64) != Some(n) {
            return Ok(Err(format!("events.jsonl line {at} breaks the numbering")));
        }
        if obj.get("prev").and_then(Value::as_str) != Some(hex(&prev).as_str()) {
            return Ok(Err(format!("events.jsonl line {at} breaks the hash chain")));
        }
        let kind = obj.get("type").and_then(Value::as_str);
        if n == 0 && kind != Some("start") {
            scan.no_start = true;
        }
        let hash = sha(&buf);
        match kind {
            Some("seal") => match serde_json::from_value::<SealFields>(Value::Object(obj)) {
                Ok(fields) => scan.seal = Some((fields, hash)),
                Err(_) => {
                    return Ok(Err(format!(
                        "events.jsonl line {at}: the seal is malformed"
                    )));
                }
            },
            Some("stream") => {
                let off = obj.get("off").and_then(Value::as_u64);
                let sha256 = obj.get("sha256").and_then(Value::as_str);
                match (off, sha256) {
                    (Some(off), Some(sha256)) => scan.streams.push((at, off, sha256.to_string())),
                    _ => {
                        return Ok(Err(format!(
                            "events.jsonl line {at}: the stream event is malformed"
                        )));
                    }
                }
            }
            _ => {}
        }
        prev = hash;
        n += 1;
    }
    Ok(Ok(scan))
}

/// `stream.raw` against the `stream` events (each names the hash of the first `off` bytes) and against the seal. At most
/// `raw_cap` bytes are taken for what the seal covers, whatever the seal says.
pub(super) fn check_raw_within(
    mut raw: File,
    streams: &[(u64, u64, String)],
    seal: Option<&SealFields>,
    raw_cap: u64,
) -> io::Result<Result<(), String>> {
    let cap = seal.map_or(raw_cap, |s| s.stream_bytes).min(raw_cap);
    // A write that failed on a full disk can leave a part of its block in the file when the cut back fails too. The
    // seal then counts the write error and the bytes that were dropped: no more than those bytes may be after the ones
    // that the seal covers. That is the disk's doing and the record says so (incomplete); any other extra byte is altered.
    let slack = seal
        .filter(|s| s.write_errors > 0)
        .map_or(0, |s| s.dropped_bytes);
    let reach = cap.saturating_add(slack);
    let mut covered: Option<[u8; 32]> = None;
    let mut hasher = Sha256::new();
    let mut pos: u64 = 0;
    let mut next = 0;
    let mut buf = vec![0u8; 64 << 10];
    // The events are in the order of their offsets.
    if streams.windows(2).any(|w| w[1].1 < w[0].1) {
        return Ok(Err(
            "events.jsonl: the stream events are not in order".into()
        ));
    }
    let check_due = |hasher: &Sha256, pos: u64, next: &mut usize| -> Result<(), String> {
        while let Some((at, off, sha256)) = streams.get(*next) {
            if *off != pos {
                break;
            }
            if hex(&hasher.clone().finalize()) != *sha256 {
                return Err(format!(
                    "events.jsonl line {at}: the stream hash differs from stream.raw"
                ));
            }
            *next += 1;
        }
        Ok(())
    };
    loop {
        if let Err(place) = check_due(&hasher, pos, &mut next) {
            return Ok(Err(place));
        }
        if pos == cap && covered.is_none() {
            covered = Some(hasher.clone().finalize().into());
        }
        // Up to the end of what the seal covers, then up to one byte more than the disk may have left behind.
        let end = if pos < cap {
            cap
        } else {
            reach.saturating_add(1)
        };
        let limit = streams
            .get(next)
            .map_or(u64::MAX, |(_, off, _)| *off)
            .min(end);
        let want = usize::try_from(limit.saturating_sub(pos))
            .unwrap_or(usize::MAX)
            .min(buf.len());
        if want == 0 {
            // At the next stream offset or past what the file may hold.
            if pos > reach {
                break;
            }
            return Ok(Err(
                "events.jsonl: the stream events do not fit stream.raw".into()
            ));
        }
        let got = raw.read(&mut buf[..want])?;
        if got == 0 {
            break;
        }
        hasher.update(&buf[..got]);
        pos += got as u64;
    }
    if let Some((at, off, _)) = streams.get(next) {
        return Ok(Err(format!(
            "events.jsonl line {at}: the stream event names byte {off}, stream.raw ends at {pos}"
        )));
    }
    if let Some(seal) = seal {
        if pos < cap || pos > reach {
            return Ok(Err(format!(
                "stream.raw has {pos} bytes or more, the seal says {}",
                seal.stream_bytes
            )));
        }
        if covered.is_none_or(|digest| hex(&digest) != seal.stream_sha256) {
            return Ok(Err("stream.raw: the hash differs from the seal".into()));
        }
    }
    Ok(Ok(()))
}

/// Bytes and hash of a file, or `None` when it is larger than `cap`.
pub(super) fn hash_file(mut file: File, cap: u64) -> io::Result<Option<(u64, [u8; 32])>> {
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut buf = vec![0u8; 64 << 10];
    loop {
        let got = file.read(&mut buf)?;
        if got == 0 {
            return Ok(Some((total, hasher.finalize().into())));
        }
        total += got as u64;
        if total > cap {
            return Ok(None);
        }
        hasher.update(&buf[..got]);
    }
}
