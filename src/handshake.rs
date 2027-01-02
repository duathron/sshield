//! The handshake with the host: pure logic, no system call, the time comes in.
//!
//! The start command of the host (see `bootstrap`) answers with marks in its output: `\001SHD:<B>:RDY\001` (ready for the
//! payload), `ACK:<n>` (the payload was read and is `n` characters long), `NO:<reason>` (no bash), and, from the rc,
//! `ESC ] 7711 ; <M> ; UP BEL` (the prompt is set up). This module reads them out of the output of `ssh`, keeps them from the
//! terminal, sends the payload, holds the keyboard back until the host listens again, and decides what happens when the
//! host does not play along. The PTY layer calls it with every chunk of output and of keyboard input.
//!
//! After the prompt is up (`UP`) the same machine serves `shsu`: the rc says `REQ;<B2>` with a new identifier of
//! readiness before it starts `sudo`, and `END;<B2>` with the same identifier when `sudo` is gone (the shell of the request
//! is a level of the timeline under that name; each `B2` counts once). A request lives for 120 s. `RDY` of the request
//! is not authentic (a program on the host can fake it while the user types the password into `sudo`), and a payload
//! is too long for a password prompt (measured: `sudo` with `pwfeedback` takes it for wrong passwords). So the tool
//! answers `RDY` with a word of 32 hex digits and a `%` (no line break), holds the keyboard, and sends the payload only
//! when the shell answers `OK:<word>`. What a fake `RDY` costs is 33 characters in the password prompt, which Ctrl-U
//! clears.

use std::collections::HashSet;
use std::time::{Duration, Instant, SystemTime};

use crate::bootstrap::{Bootstrap, Id};
use crate::pty::Ending;
use crate::record::event::{Coverage, Event as Recorded};
use crate::text;
use crate::timeline::{Kind, Mark, Timeline};

/// What the keyboard may hold back at most, from the start until the host confirms.
pub const HOLD_LIMIT: usize = 64 * 1024;
/// How long the keyboard is held back when the host says nothing at all (fallback case b).
const HOLD_TIME: Duration = Duration::from_secs(5);
/// How long the host has to confirm the payload after it was sent.
const ACK_TIME: Duration = Duration::from_secs(5);
/// A host that says nothing for this long, and a user who types nothing, get the line about the plain session.
const LATE_TIME: Duration = Duration::from_secs(10);
/// How long `--ir` and `--no-history` wait for the prompt of the rc.
const UP_TIME: Duration = Duration::from_secs(30);
/// How long the start of a mark at the end of a read is held back for the rest of it.
const MARK_HOLD: Duration = Duration::from_millis(50);
/// How many requests of `shsu` one session takes. Every real one has a new random identifier, a host can send endless
/// ones: after this many no new level opens (a person does not start that many in one session).
const MAX_REQUESTS: usize = 1024;

/// How long a request of `shsu` (`REQ`) stays open for its `RDY`.
const REQUEST_TIME: Duration = Duration::from_secs(120);
/// The longest body of a mark of the first kind, and of the second kind. A longer one is not a mark.
const MAX_BODY: usize = 64;
const MAX_OSC_BODY: usize = 64;
/// The longest mark of the shell (`ESC ] 133 ; ...`): 64 KB of text, four times as long after `printf %q`, and the frame.
const MAX_MARK: usize = 272 * 1024;
/// How long a mark with the right identifier may take from its first byte to its end. Until then nothing of it is shown.
const MARK_TIME: Duration = Duration::from_secs(5);
/// The start of `ESC ] 133 ;`, and the letters that follow it.
const OSC133: &[u8] = b"\x1b]133;";
const LETTERS: &[u8] = b"ABCDPT";

/// The byte after the word of a request of `shsu`: the shell reads up to it (the word is hex, so it holds none).
const WORD_END: u8 = b'%';
const CTRL_C: u8 = 0x03;
/// Readline takes this key as the end of a line too (operate-and-get-next).
const CTRL_O: u8 = 0x0f;
const CTRL_U: u8 = 0x15;
const ESC: u8 = 0x1b;
const SOH: u8 = 0x01;
const BEL: u8 = 0x07;

/// What the hook wants done after one call: bytes for the terminal, bytes for the host, and whether the channel of this
/// session is to be closed (the `ssh` of the session only, never the shared connection; the tool does not count as asked
/// to end).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Turn {
    pub terminal: Vec<u8>,
    pub host: Vec<u8>,
    pub close: bool,
}

impl Turn {
    pub fn clear(&mut self) {
        self.terminal.clear();
        self.host.clear();
        self.close = false;
    }
}

/// What the PTY layer asks of the code that sits between the host and the user.
pub trait Hook {
    /// A chunk of output of `ssh`.
    fn output(&mut self, data: &[u8], now: Instant, turn: &mut Turn);
    /// Keys the user typed (after the escape sequences of `ssh` were taken out).
    fn input(&mut self, data: &[u8], now: Instant, turn: &mut Turn);
    /// Time has passed: called when `deadline` is reached, and at any other time.
    fn tick(&mut self, now: Instant, turn: &mut Turn);
    /// When `tick` must be called at the latest.
    fn deadline(&self) -> Option<Instant>;
    /// The output of `ssh` is over: what is held back goes out.
    fn end(&mut self, _turn: &mut Turn) {}
}

/// A second session without a command: everything passes.
pub struct Passthrough;

impl Hook for Passthrough {
    fn output(&mut self, data: &[u8], _now: Instant, turn: &mut Turn) {
        turn.terminal.extend_from_slice(data);
    }

    fn input(&mut self, data: &[u8], _now: Instant, turn: &mut Turn) {
        turn.host.extend_from_slice(data);
    }

    fn tick(&mut self, _now: Instant, _turn: &mut Turn) {}

    fn deadline(&self) -> Option<Instant> {
        None
    }
}

/// What to do after the session of the handshake ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Next {
    /// End like `ssh` did.
    Done,
    /// Print the line, then open one more session on the same connection, without a command.
    PlainSession(String),
    /// Print the line and end with status 2: a promise of the user cannot be kept, and no session was opened.
    Refused(String),
}

// --- the marks

/// What a mark says.
#[derive(Debug, PartialEq, Eq)]
enum Event {
    Ready,
    Ack(usize),
    No(String),
    Up,
    /// From the rc, after `ACK` and before `UP`: the shell cannot keep what the user asked for. The reason is a short code.
    Cannot(String),
    /// `OK:<word>` of a second shell: the word that the tool sent after `RDY`, sent back.
    Word(String),
    /// From the rc: a shell is about to be started with `sudo`, and its readiness will be told under this identifier.
    Request(Id),
    /// From the rc: `sudo` is gone, and the shell that was asked for under this identifier with it. `None`: no valid
    /// identifier (the mark is kept from the terminal and only said in a warning).
    End(Option<Id>),
    /// A mark with the right identifier whose body means nothing (yet): it is kept from the terminal and does nothing.
    Other,
    /// From the rc: a mark of the timeline (`ESC ] 133 ; <letter> ; <M> ; ...`).
    Mark(Mark),
    /// From the rc, once: `SSH_CONNECTION` as the host sees it.
    Conn(Vec<u8>),
    /// From the rc, once instead of marks: the shell cannot set them. The reason is a short code.
    NoMarks(String),
    /// A mark of the timeline whose fields do not fit: kept from the terminal, not taken.
    BadMark,
}

/// Whose mark it is: the start command (`B`, and the marks of the rc) or the request of `shsu` (`B2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    Login,
    Sudo,
}

/// What `Marks::find` made of the bytes at a candidate.
enum Match {
    /// A whole mark of this many bytes.
    Complete(usize, Source, Event),
    /// The start of a mark of the second kind with the right identifier: this many bytes of it are the frame, the body
    /// is read on by an `OpenMark`, for as long as it takes (at most `MARK_TIME`).
    Open(usize, Frame),
    /// The start of one, the rest has not come.
    Incomplete,
    /// Not a mark: the first byte is ordinary output.
    No,
}

/// The frames of the marks of the second kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Frame {
    /// `ESC ] 7711 ; <M> ;`: a body of 64 bytes at most, except `CONN` and `NOMARKS`.
    Short,
    /// `ESC ] 133 ; <letter> ; <M> ;`
    Letter(u8),
}

enum Piece {
    Text(Vec<u8>),
    /// A mark and the place of its first byte in the raw stream.
    Mark(Source, Event, u64),
    /// A mark that was kept from the terminal and not taken.
    Warn(&'static str),
}

/// How one more read changed an `OpenMark`.
enum Fed {
    /// All bytes were taken, the mark goes on.
    More,
    /// The mark ended; this many bytes of the read belong to it.
    Done(usize),
    /// Not a mark after all (or a swallowed one ran out): `raw` holds what goes to the terminal as text, and the read goes
    /// on to be scanned at `resume`.
    Abort(usize),
}

/// A mark of the second kind whose frame is complete and whose body is being read. It is read on byte by byte of the new
/// data only (a mark of 272 KB in reads of 16 bytes costs as much as in one read).
struct OpenMark {
    frame: Frame,
    /// From the first byte of the mark, without the terminator.
    raw: Vec<u8>,
    prefix: usize,
    /// The place of the first byte in the raw stream.
    off: u64,
    /// The last byte was `ESC`: `\` makes it the end of the mark.
    esc: bool,
    /// The time at which the mark is too late.
    limit_at: Instant,
    /// The mark is too long or too late: nothing of it goes to the terminal, and this many more bytes are swallowed.
    discard: Option<usize>,
    /// Something to say about the mark (once).
    notice: Option<&'static str>,
}

impl OpenMark {
    fn new(frame: Frame, head: &[u8], off: u64, now: Instant) -> OpenMark {
        OpenMark {
            frame,
            raw: head.to_vec(),
            prefix: head.len(),
            off,
            esc: false,
            limit_at: now + MARK_TIME,
            discard: None,
            notice: None,
        }
    }

    /// The body of a mark of the first frame is 64 bytes, unless it is `CONN` or `NOMARKS`.
    fn limit(&self, more: &[u8]) -> usize {
        if self.frame != Frame::Short {
            return MAX_MARK;
        }
        let head: Vec<u8> = self
            .raw
            .get(self.prefix..)
            .unwrap_or(&[])
            .iter()
            .chain(more.iter())
            .take(9)
            .copied()
            .collect();
        if head.starts_with(b"CONN;") || head.starts_with(b"NOMARKS;") {
            MAX_MARK
        } else {
            MAX_OSC_BODY
        }
    }

    /// Takes a piece of the body that has no terminator in it; `at` is where it starts in the read.
    fn take(&mut self, chunk: &[u8], at: usize) -> Option<Fed> {
        if let Some(left) = self.discard {
            if chunk.len() > left {
                return Some(Fed::Abort(at + left));
            }
            self.discard = Some(left - chunk.len());
            return None;
        }
        let have = self.raw.len().saturating_sub(self.prefix);
        let limit = self.limit(chunk);
        if have + chunk.len() > limit {
            if self.frame == Frame::Short {
                // Not a mark: what was taken is ordinary output, and the rest is scanned again.
                let keep = limit.saturating_sub(have);
                self.raw.extend_from_slice(chunk.get(..keep).unwrap_or(&[]));
                return Some(Fed::Abort(at + keep));
            }
            self.raw = Vec::new();
            self.discard = Some(MAX_MARK);
            self.notice = Some("a mark of the shell was longer than 272 KB and was dropped");
            return None;
        }
        self.raw.extend_from_slice(chunk);
        None
    }

    fn feed(&mut self, bytes: &[u8]) -> Fed {
        let mut j = 0;
        while j < bytes.len() {
            if self.esc {
                self.esc = false;
                if bytes.get(j) == Some(&b'\\') {
                    return Fed::Done(j + 1);
                }
                if self.discard.is_none() {
                    // `ESC` and something else: not a mark. The `ESC` starts a new candidate if it is in this read.
                    if j > 0 {
                        self.raw.pop();
                        return Fed::Abort(j - 1);
                    }
                    return Fed::Abort(j);
                }
            }
            let rest = bytes.get(j..).unwrap_or(&[]);
            let stop = rest.iter().position(|b| *b == BEL || *b == ESC);
            let len = stop.unwrap_or(rest.len());
            if let Some(fed) = self.take(rest.get(..len).unwrap_or(&[]), j) {
                return fed;
            }
            j += len;
            match stop {
                None => break,
                Some(_) if bytes.get(j) == Some(&BEL) => return Fed::Done(j + 1),
                Some(_) => {
                    self.esc = true;
                    if self.discard.is_none() {
                        self.raw.push(ESC);
                    }
                    j += 1;
                }
            }
        }
        Fed::More
    }
}

/// How a start of a frame and the bytes at hand relate.
enum Compared {
    Full,
    Partial,
    Bad,
}

fn compare(want: &[u8], have: &[u8]) -> Compared {
    match have.get(..want.len()) {
        Some(head) if head == want => Compared::Full,
        Some(_) => Compared::Bad,
        None if want.starts_with(have) => Compared::Partial,
        None => Compared::Bad,
    }
}

/// The scanner for the marks in the output, with the start of a mark that a read cut off.
struct Marks {
    /// `\001SHD:<B>:`
    soh: Vec<u8>,
    /// `\001SHD:<B2>:` of the last request of `shsu`. A new request replaces it: marks with an
    /// older identifier are plain text for the terminal.
    soh_sudo: Option<Vec<u8>>,
    /// `ESC ] 7711 ; <M> ;`
    osc: Vec<u8>,
    /// `; <M> ;`, the part of `ESC ] 133 ; <letter> ; <M> ;` after the letter.
    tail133: Vec<u8>,
    pending: Vec<u8>,
    since: Option<Instant>,
    open: Option<OpenMark>,
}

impl Marks {
    fn new(ready: &Id, mark: &Id) -> Marks {
        let mut soh = vec![SOH];
        soh.extend_from_slice(format!("SHD:{}:", ready.as_str()).as_bytes());
        let mut osc = vec![ESC];
        osc.extend_from_slice(format!("]7711;{};", mark.as_str()).as_bytes());
        Marks {
            soh,
            soh_sudo: None,
            osc,
            tail133: format!(";{};", mark.as_str()).into_bytes(),
            pending: Vec::new(),
            since: None,
            open: None,
        }
    }

    /// The identifier of the request of `shsu` that counts now.
    fn set_sudo(&mut self, ready: &Id) {
        let mut soh = vec![SOH];
        soh.extend_from_slice(format!("SHD:{}:", ready.as_str()).as_bytes());
        self.soh_sudo = Some(soh);
    }

    /// Nothing is held back, and the data has no byte that could start a mark: it goes out as it is.
    fn passes(&self, data: &[u8]) -> bool {
        self.pending.is_empty() && self.open.is_none() && self.candidate(data).is_none()
    }

    /// The first place in `data` where a mark could start: `\001`, or an `ESC` that is the start of `ESC ] 7711 ;` or of
    /// `ESC ] 133 ;` (also cut off by the end of the data).
    fn candidate(&self, data: &[u8]) -> Option<usize> {
        let osc = self.osc.get(..7).unwrap_or(&self.osc);
        let mut from = 0;
        while let Some(found) = data
            .get(from..)?
            .iter()
            .position(|b| *b == SOH || *b == ESC)
        {
            let at = from + found;
            if data.get(at) == Some(&SOH) {
                return Some(at);
            }
            let tail = data.get(at..)?;
            let n = tail.len().min(osc.len());
            let m = tail.len().min(OSC133.len());
            if tail.get(..n) == osc.get(..n) || tail.get(..m) == OSC133.get(..m) {
                return Some(at);
            }
            from = at + 1;
        }
        None
    }

    fn find(&self, rest: &[u8]) -> Match {
        match rest.first() {
            Some(&SOH) => self.find_soh(rest),
            Some(&ESC) => self.find_osc(rest),
            _ => Match::No,
        }
    }

    fn find_soh(&self, rest: &[u8]) -> Match {
        let n = self.soh.len();
        let Some(head) = rest.get(..n) else {
            let sudo = self.soh_sudo.as_ref().is_some_and(|s| s.starts_with(rest));
            return if self.soh.starts_with(rest) || sudo {
                Match::Incomplete
            } else {
                Match::No
            };
        };
        let source = if head == self.soh.as_slice() {
            Source::Login
        } else if self.soh_sudo.as_deref() == Some(head) {
            Source::Sudo
        } else {
            return Match::No;
        };
        let body = rest.get(n..).unwrap_or(&[]);
        match body.iter().position(|b| *b == SOH) {
            Some(k) if k <= MAX_BODY => {
                Match::Complete(n + k + 1, source, soh_event(body.get(..k).unwrap_or(&[])))
            }
            Some(_) => Match::No,
            None if body.len() > MAX_BODY => Match::No,
            None => Match::Incomplete,
        }
    }

    /// The frame of a mark of the second kind: `ESC ] 7711 ; <M> ;` or `ESC ] 133 ; <letter> ; <M> ;`. A frame with
    /// another identifier, another letter or none is not a mark: it is ordinary output.
    fn find_osc(&self, rest: &[u8]) -> Match {
        match compare(&self.osc, rest) {
            Compared::Full => return Match::Open(self.osc.len(), Frame::Short),
            Compared::Partial => return Match::Incomplete,
            Compared::Bad => {}
        }
        let fixed = OSC133.len();
        match compare(OSC133, rest.get(..fixed.min(rest.len())).unwrap_or(&[])) {
            Compared::Bad => return Match::No,
            Compared::Partial => return Match::Incomplete,
            Compared::Full => {}
        }
        let Some(&letter) = rest.get(fixed) else {
            return Match::Incomplete;
        };
        if !LETTERS.contains(&letter) {
            return Match::No;
        }
        match compare(&self.tail133, rest.get(fixed + 1..).unwrap_or(&[])) {
            Compared::Full => Match::Open(fixed + 1 + self.tail133.len(), Frame::Letter(letter)),
            Compared::Partial => Match::Incomplete,
            Compared::Bad => Match::No,
        }
    }

    /// The text and the marks of `data`, in order; `at` is the place of its first byte in the raw stream. The start of a
    /// mark at the end is kept for the next call.
    fn scan(&mut self, data: &[u8], now: Instant, at: u64) -> Vec<Piece> {
        let had_pending = !self.pending.is_empty();
        let base = at.saturating_sub(self.pending.len() as u64);
        let joined;
        let buf: &[u8] = if had_pending {
            joined = [self.pending.as_slice(), data].concat();
            &joined
        } else {
            data
        };
        self.pending.clear();
        let mut pieces = Vec::new();
        let (mut text_from, mut i) = (0, 0);
        loop {
            if let Some(open) = self.open.as_mut() {
                let fed = open.feed(buf.get(i..).unwrap_or(&[]));
                if let Some(notice) = open.notice.take() {
                    pieces.push(Piece::Warn(notice));
                }
                match fed {
                    Fed::More => {
                        i = buf.len();
                        text_from = i;
                        break;
                    }
                    Fed::Done(used) => {
                        if let Some(open) = self.open.take() {
                            finish_open(open, &mut pieces);
                        }
                        i += used;
                    }
                    Fed::Abort(resume) => {
                        if let Some(open) = self.open.take() {
                            push_text(&mut pieces, Some(&open.raw));
                        }
                        i += resume;
                    }
                }
                text_from = i;
                continue;
            }
            let Some(off) = self.candidate(buf.get(i..).unwrap_or(&[])) else {
                break;
            };
            let found = i + off;
            let rest = buf.get(found..).unwrap_or(&[]);
            match self.find(rest) {
                Match::Complete(len, source, event) => {
                    push_text(&mut pieces, buf.get(text_from..found));
                    pieces.push(Piece::Mark(source, event, base + found as u64));
                    i = found + len;
                    text_from = i;
                }
                Match::Open(prefix, frame) => {
                    push_text(&mut pieces, buf.get(text_from..found));
                    self.open = Some(OpenMark::new(
                        frame,
                        rest.get(..prefix).unwrap_or(&[]),
                        base + found as u64,
                        now,
                    ));
                    i = found + prefix;
                    text_from = i;
                }
                Match::Incomplete => {
                    push_text(&mut pieces, buf.get(text_from..found));
                    self.pending = rest.to_vec();
                    if !(had_pending && found == 0) {
                        self.since = Some(now);
                    }
                    text_from = buf.len();
                    break;
                }
                Match::No => i = found + 1,
            }
        }
        push_text(&mut pieces, buf.get(text_from..));
        if self.pending.is_empty() {
            self.since = None;
        }
        pieces
    }

    /// When the start of a mark that a read cut off is given up, and when a mark that is being read is too late.
    fn deadline(&self) -> Option<Instant> {
        let hold = self.since.map(|since| since + MARK_HOLD);
        let open = self.open.as_ref().map(|o| o.limit_at);
        match (hold, open) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// What was held back, once the time is up (or the output is over): it was no mark.
    fn flush(&mut self, now: Option<Instant>) -> Vec<u8> {
        let due = match (now, self.since.map(|since| since + MARK_HOLD)) {
            (None, _) => true,
            (Some(now), Some(deadline)) => now >= deadline,
            (Some(_), None) => false,
        };
        if !due {
            return Vec::new();
        }
        self.since = None;
        std::mem::take(&mut self.pending)
    }

    /// A mark that is still being read when its time is up: nothing of it is shown, the rest of it is swallowed for a
    /// while, and the reader says so. A swallowed one that ran out of time is given up (the output is shown again).
    fn expire(&mut self, now: Instant) -> Option<&'static str> {
        let open = self.open.as_mut()?;
        if now < open.limit_at {
            return None;
        }
        if open.discard.is_some() {
            self.open = None;
            return None;
        }
        open.raw = Vec::new();
        open.discard = Some(MAX_MARK);
        open.limit_at = now + MARK_TIME;
        Some("a mark of the shell came too late and was dropped")
    }

    /// The output is over in the middle of a mark.
    fn cut_off(&mut self) -> Option<&'static str> {
        let open = self.open.take()?;
        open.discard
            .is_none()
            .then_some("the output ended in the middle of a mark of the shell")
    }
}

/// The mark that ended: its event, or nothing if it was swallowed.
fn finish_open(open: OpenMark, pieces: &mut Vec<Piece>) {
    if open.discard.is_some() {
        return;
    }
    let body = open.raw.get(open.prefix..).unwrap_or(&[]);
    let event = match open.frame {
        Frame::Short => osc_event(body),
        Frame::Letter(letter) => mark_event(letter, body),
    };
    pieces.push(Piece::Mark(Source::Login, event, open.off));
}

fn push_text(pieces: &mut Vec<Piece>, text: Option<&[u8]>) {
    if let Some(text) = text.filter(|t| !t.is_empty()) {
        pieces.push(Piece::Text(text.to_vec()));
    }
}

/// `RDY`, `ACK:<digits>`, `NO` and `NO:<reason>`. Anything else with the right identifier is kept from the terminal and
/// means nothing.
fn soh_event(body: &[u8]) -> Event {
    if body == b"RDY" {
        return Event::Ready;
    }
    if let Some(digits) = body.strip_prefix(b"ACK:") {
        let valid = (1..=9).contains(&digits.len())
            && digits.iter().all(u8::is_ascii_digit)
            && (digits.len() == 1 || digits.first() != Some(&b'0'));
        let number = std::str::from_utf8(digits)
            .ok()
            .and_then(|d| d.parse::<usize>().ok());
        return match number {
            Some(n) if valid => Event::Ack(n),
            _ => Event::Other,
        };
    }
    if let Some(word) = body.strip_prefix(b"OK:")
        && let Some(word) = Id::parse(word)
    {
        return Event::Word(word.as_str().to_string());
    }
    if body == b"NO" {
        return Event::No(String::new());
    }
    if let Some(reason) = body.strip_prefix(b"NO:")
        && is_code(reason)
    {
        return Event::No(String::from_utf8_lossy(reason).into_owned());
    }
    Event::Other
}

fn osc_event(body: &[u8]) -> Event {
    if body == b"UP" {
        return Event::Up;
    }
    if body == b"END" {
        return Event::End(None);
    }
    if let Some(id) = body.strip_prefix(b"END;") {
        return Event::End(Id::parse(id));
    }
    if let Some(id) = body.strip_prefix(b"REQ;").and_then(Id::parse) {
        return Event::Request(id);
    }
    if let Some(text) = body.strip_prefix(b"CONN;") {
        return Event::Conn(text.to_vec());
    }
    if let Some(reason) = body.strip_prefix(b"NOMARKS;")
        && is_code(reason)
    {
        return Event::NoMarks(String::from_utf8_lossy(reason).into_owned());
    }
    match body.strip_prefix(b"NO:") {
        Some(reason) if is_code(reason) => {
            Event::Cannot(String::from_utf8_lossy(reason).into_owned())
        }
        _ => Event::Other,
    }
}

/// `1` to `18` digits.
fn number(field: &[u8]) -> Option<u64> {
    if !(1..=18).contains(&field.len()) || !field.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(field).ok()?.parse().ok()
}

/// A number that may be empty (not known): `Some(None)` for empty, `None` for a field that does not fit.
fn optional(field: &[u8]) -> Option<Option<u64>> {
    if field.is_empty() {
        Some(None)
    } else {
        number(field).map(Some)
    }
}

/// The body of `ESC ] 133 ; <letter> ; <M> ;`: first the shell (empty in the login shell, else the 32 hex digits of the
/// `B2` of its request), then `A` has `seq;hist`, `P` and `B` have `seq`, `C` and `T` have `seq;hist;text`, `D` has
/// `seq;status;dir`. The last field is `printf %q` text and may hold a `;`.
fn mark_event(letter: u8, body: &[u8]) -> Event {
    match mark_of(letter, body) {
        Some(mark) => Event::Mark(mark),
        None => Event::BadMark,
    }
}

fn mark_of(letter: u8, body: &[u8]) -> Option<Mark> {
    let mut fields = body.splitn(4, |b| *b == b';');
    let shell = match fields.next()? {
        [] => String::new(),
        name => Id::parse(name)?.as_str().to_string(),
    };
    let seq = number(fields.next()?)?;
    let (second, third) = (fields.next(), fields.next());
    let kind = match (letter, second, third) {
        (b'P', None, None) => Kind::More,
        (b'B', None, None) => Kind::Input,
        (b'A', Some(hist), None) => Kind::Prompt {
            hist: optional(hist)?,
        },
        (b'C', Some(hist), Some(word)) => Kind::Start {
            hist: optional(hist)?,
            text: text::unquote(word)?,
        },
        (b'T', Some(hist), Some(word)) => Kind::Text {
            hist: optional(hist)?,
            text: text::unquote(word)?,
        },
        (b'D', Some(status), Some(word)) => Kind::Done {
            status: match optional(status)? {
                Some(n) => Some(u8::try_from(n).ok()?),
                None => None,
            },
            dir: text::unquote(word)?,
        },
        _ => return None,
    };
    Some(Mark { shell, seq, kind })
}

/// A reason as the host writes it: 1 to 16 lower-case letters and digits.
fn is_code(reason: &[u8]) -> bool {
    (1..=16).contains(&reason.len())
        && reason
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

// --- the state machine

/// Where the one request for the payload stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Request {
    /// Nothing from the host yet.
    Open,
    /// `RDY` came and the payload went out at this time; `ACK` is awaited.
    Sent(Instant),
    /// The user pressed Ctrl-C: the request is over.
    Cancelled,
    /// Over: confirmed, or the host answered `NO`.
    Done,
}

/// Where the request of `shsu` stands. At most one request lives; a new `REQ` replaces it.
#[derive(Debug, PartialEq, Eq)]
enum Stage {
    /// `REQ` came: the host may say `RDY`, once.
    Open,
    /// `RDY` came and the word went out at this time: `OK:<word>` is awaited. The keyboard is held.
    Word(Id, Instant),
    /// `OK` came and the payload went out at this time: `ACK` is awaited. The keyboard is held.
    Sent(Instant),
    /// Over: confirmed, failed, cancelled with Ctrl-C, or `END` came. Nothing counts any more.
    Closed,
}

#[derive(Debug)]
struct Sudo {
    /// The `B2` of the request.
    id: String,
    opened: Instant,
    stage: Stage,
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Running,
    /// Close the channel, open a plain session. The line to print.
    Retry(String),
    /// Close the channel, refuse. The reason.
    Refuse(String),
}

pub struct Handshake {
    marks: Marks,
    payload: Vec<u8>,
    decoded_len: usize,
    /// `--ir` and/or `--no-history`: no fallback. The words for the message.
    promise: Option<String>,
    /// `--tmux`: a plain session does not start it, and the lines about a plain session say so.
    tmux: bool,
    start: Instant,
    request: Request,
    held: Vec<u8>,
    /// For the tests: the number of bytes that `wipe` has changed so far.
    #[cfg(test)]
    wiped: usize,
    holding: bool,
    dropped: bool,
    /// Anything was typed since the start (held or not).
    typed: bool,
    /// The last key that was counted was a CR, so that a LF right after it is the same Enter.
    after_cr: bool,
    /// A key reached the host before the payload was confirmed.
    leaked: bool,
    acked: bool,
    up: bool,
    notice: bool,
    outcome: Outcome,
    /// `UP` came after `ACK`: a request of `shsu` counts from now on.
    up_seen: bool,
    /// The identifiers (`B2`) of the requests taken so far: each counts once, at most `MAX_REQUESTS`.
    requests: HashSet<String>,
    sudo: Option<Sudo>,
    /// Where the word of a request comes from (32 hex digits); `None` if the system has none.
    words: Box<dyn FnMut() -> Option<Id>>,
    /// What the marks of the shell make of the session.
    timeline: Timeline,
    /// The events that the timeline made and nobody took yet, with the time of the mark.
    events: Vec<(SystemTime, Recorded)>,
    /// Whether anybody takes the events: if not, they are not kept.
    collect: bool,
    /// The wall clock at `clock_from`: the time of a mark is this plus the time since `clock_from`.
    clock: SystemTime,
    /// The moment that `clock` is the time of: `start`, or the start of the record (`on_clock`).
    clock_from: Instant,
    /// The place in the raw stream (`stream.raw`) where the next output begins.
    raw_pos: u64,
    /// The place of the mark that `on_event` is working on.
    mark_off: u64,
}

impl Handshake {
    /// `promise` names the options of the user that have no fallback (`--ir`, `--no-history`); `None` for a session that may
    /// fall back to a plain one.
    pub fn new(bootstrap: &Bootstrap, promise: Option<String>, now: Instant) -> Handshake {
        Handshake {
            marks: Marks::new(&bootstrap.ready, &bootstrap.mark),
            payload: bootstrap.payload.clone(),
            decoded_len: bootstrap.decoded_len,
            promise,
            tmux: false,
            start: now,
            request: Request::Open,
            held: Vec::new(),
            #[cfg(test)]
            wiped: 0,
            holding: true,
            dropped: false,
            typed: false,
            after_cr: false,
            leaked: false,
            acked: false,
            up: false,
            notice: false,
            outcome: Outcome::Running,
            up_seen: false,
            requests: HashSet::new(),
            sudo: None,
            words: Box::new(|| Id::random().ok()),
            timeline: Timeline::new(),
            events: Vec::new(),
            collect: false,
            clock: SystemTime::now(),
            clock_from: now,
            raw_pos: 0,
            mark_off: 0,
        }
    }
}

/// The interface of the timeline for the code that records the session (`recording`).
impl Handshake {
    /// The events of the timeline are kept for `take_events` (a session that is recorded).
    pub fn with_events(mut self, on: bool) -> Handshake {
        self.collect = on;
        self
    }

    /// The clock of the record: the time of a mark, of the end that closes what is open and of every other event of the
    /// session comes from ONE clock (the record's own), so that the events stand in the order of their times.
    pub fn on_clock(mut self, wall: SystemTime, at: Instant) -> Handshake {
        self.clock = wall;
        self.clock_from = at;
        self
    }

    /// The wall clock at the start of the handshake (`now` of `new`), for the time of the marks. Tests set it.
    #[cfg(test)]
    pub fn with_clock(mut self, clock: SystemTime) -> Handshake {
        self.clock = clock;
        self
    }

    /// Sets the place in the raw stream where the next `output` begins. The caller that records the stream says it before
    /// each `output`; without it the handshake counts the bytes it was given, from zero.
    pub fn at_offset(&mut self, off: u64) {
        self.raw_pos = off;
    }

    /// The events that the marks made since the last call, each with the time of the mark.
    pub fn take_events(&mut self) -> Vec<(SystemTime, Recorded)> {
        std::mem::take(&mut self.events)
    }

    /// The output is over at `off` in the raw stream: what is open ends, and the timeline says how far it is complete.
    pub fn finish(&mut self, off: u64, now: Instant) -> (Vec<(SystemTime, Recorded)>, Coverage) {
        let wall = self.wall(now);
        let (events, coverage) = self.timeline.finish(off, wall);
        self.store(events, wall);
        (self.take_events(), coverage)
    }

    /// The commands that were written so far, and the places that `redact` replaced in their text.
    pub fn commands(&self) -> u64 {
        self.timeline.commands()
    }

    /// The shell of the tool came up: `UP` followed the confirmation of the payload. Only then is it known that the
    /// programs of the start command ran on the host.
    pub fn up_seen(&self) -> bool {
        self.up_seen
    }

    /// How many requests of `shsu` the session took (each is a `sudo` that the rc started).
    pub fn shsu_requests(&self) -> usize {
        self.requests.len()
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "read by the report of a later part")
    )]
    pub fn redactions(&self) -> u64 {
        self.timeline.redactions()
    }

    fn wall(&self, now: Instant) -> SystemTime {
        self.clock + now.saturating_duration_since(self.clock_from)
    }

    fn store(&mut self, events: Vec<Recorded>, at: SystemTime) {
        if self.collect {
            self.events.extend(events.into_iter().map(|e| (at, e)));
        }
    }

    /// Text of the output (not a mark): a line feed in it, while the timeline waits for the first key after a prompt.
    fn line_feed_in(&mut self, text: &[u8]) {
        if self.timeline.wants_line_feed() && text.contains(&b'\n') {
            self.timeline.line_feed();
        }
    }

    fn warn(&mut self, text: &str, now: Instant) {
        let wall = self.wall(now);
        let events = self.timeline.warn(text);
        self.store(events, wall);
    }
}

impl Handshake {
    /// Another source of words, for tests.
    #[cfg(test)]
    fn with_words(mut self, words: impl FnMut() -> Option<Id> + 'static) -> Handshake {
        self.words = Box::new(words);
        self
    }

    /// The session was asked to open a `tmux` session (`--tmux`).
    pub fn with_tmux(mut self, tmux: bool) -> Handshake {
        self.tmux = tmux;
        self
    }

    /// What follows the end of the session of the handshake. `ending` is how `ssh` ended (a signal that asked the tool to end
    /// is for the caller to look at first). `connected` asks whether the shared connection is still there; it is asked only
    /// when the answer decides.
    pub fn next(&self, ending: &Ending, connected: impl FnOnce() -> bool) -> Next {
        match &self.outcome {
            Outcome::Refuse(reason) => return Next::Refused(self.refusal(reason)),
            Outcome::Retry(line) => return Next::PlainSession(line.clone()),
            Outcome::Running => {}
        }
        if self.promise.is_some() && !self.up {
            return match ending {
                Ending::Signal(_) => Next::Done,
                Ending::Exit(_) => {
                    Next::Refused(self.refusal("the channel closed before the start was complete"))
                }
            };
        }
        let silent = self.request == Request::Open && !self.typed;
        if silent && *ending == Ending::Exit(255) && connected() {
            return Next::PlainSession(line(&format!(
                "the host did not accept the start command, opening a plain session without prompt and colours{}",
                self.tail()
            )));
        }
        Next::Done
    }

    /// What the lines about a plain session add when `--tmux` was asked: the `tmux` session was not started.
    fn tail(&self) -> &'static str {
        if self.tmux {
            "; tmux was not started"
        } else {
            ""
        }
    }

    fn refusal(&self, reason: &str) -> String {
        let promise = self.promise.as_deref().unwrap_or("the start");
        format!("shld: {promise} cannot be kept on this host: {reason}; no session was opened")
    }

    fn closed(&self) -> bool {
        self.outcome != Outcome::Running
    }

    /// Case d: the host answered out of order. A user with a promise gets the refusal, any other a plain session.
    fn fail(&mut self, reason: &str, turn: &mut Turn) {
        self.discard_held();
        self.holding = false;
        self.request = Request::Done;
        self.outcome = if self.promise.is_some() {
            Outcome::Refuse(reason.to_string())
        } else {
            Outcome::Retry(line(&format!(
                "{reason}, opening a plain session without prompt and colours{}",
                self.tail()
            )))
        };
        turn.close = true;
    }

    fn discard_held(&mut self) {
        let changed = wipe(&mut self.held);
        self.held.clear();
        #[cfg(test)]
        {
            self.wiped += changed;
        }
        #[cfg(not(test))]
        {
            let _ = changed;
        }
    }

    /// The held keys go to the host in the order they were typed, then the buffer is wiped.
    fn release_held(&mut self, turn: &mut Turn) {
        if !self.held.is_empty() {
            turn.host.extend_from_slice(&self.held);
            self.leaked = self.leaked || self.request == Request::Open;
        }
        self.discard_held();
    }

    /// One line on the terminal, started on a line of its own.
    fn tell(&mut self, text: &str, turn: &mut Turn) {
        turn.terminal.extend_from_slice(b"\r\n");
        turn.terminal.extend_from_slice(line(text).as_bytes());
        turn.terminal.extend_from_slice(b"\r\n");
    }

    fn late_notice(&mut self, turn: &mut Turn) {
        if !self.notice {
            self.notice = true;
            // Only a session that may fall back gets this line (a promise waits for the prompt and is refused at its
            // limit). What it says is what follows: keys that went to the host as they are make the late answer a plain
            // session; with none the prompt of the tool still comes when the host answers.
            let what = if self.leaked {
                "what you typed went to the host as it is, so if the host answers now you get a plain session without prompt and colours"
            } else {
                "still waiting for it, and a plain session without prompt and colours follows if you type before it answers"
            };
            let text = format!("no answer from the host yet: {what}{}", self.tail());
            self.tell(&text, turn);
        }
    }

    fn on_event(&mut self, source: Source, event: Event, now: Instant, turn: &mut Turn) {
        if self.closed() {
            return;
        }
        if source == Source::Sudo {
            self.on_sudo(event, now, turn);
            return;
        }
        match event {
            Event::Request(id) => return self.on_request(&id, now),
            Event::End(id) => return self.on_end(id.as_ref(), now, turn),
            Event::Up if self.acked => self.up_seen = true,
            _ => {}
        }
        match event {
            Event::Ready => self.on_ready(now, turn),
            Event::Ack(n) => {
                if matches!(self.request, Request::Sent(_)) && n == self.decoded_len {
                    self.acked = true;
                    self.request = Request::Done;
                    if self.promise.is_none() {
                        self.holding = false;
                        self.release_held(turn);
                    }
                }
            }
            Event::No(reason) => self.on_no(&reason, turn),
            Event::Up => {
                if self.promise.is_some() && self.acked && !self.up {
                    self.up = true;
                    self.holding = false;
                    self.release_held(turn);
                }
            }
            Event::Cannot(code) => {
                // Only a promise, only after the payload and before the prompt: anything else is not for this mark.
                if self.promise.is_some() && self.acked && !self.up {
                    let reason = match code.as_str() {
                        "histfile" => "HISTFILE is read-only".to_string(),
                        "promptcmd" => "PROMPT_COMMAND is read-only".to_string(),
                        other => format!("the shell cannot keep it ({other})"),
                    };
                    self.fail(&reason, turn);
                }
            }
            Event::Mark(mark) => {
                let wall = self.wall(now);
                let events = self.timeline.mark(mark, self.mark_off, wall);
                self.store(events, wall);
            }
            Event::Conn(text) => {
                let wall = self.wall(now);
                let events = self.timeline.conn(&text);
                self.store(events, wall);
            }
            Event::NoMarks(reason) => self.timeline.no_marks(&reason),
            Event::BadMark => self.warn(
                "a mark of the shell with fields that do not fit was ignored",
                now,
            ),
            Event::Other | Event::Word(_) | Event::Request(_) | Event::End(_) => {}
        }
    }

    // --- `shsu`

    /// The rc starts `sudo` and says under which identifier the shell will say it is ready. Only a shell that is up has
    /// a say; a request that is open or half done is replaced, and what it held back is thrown away.
    fn on_request(&mut self, id: &Id, now: Instant) {
        if !self.up_seen {
            return;
        }
        // Every real `shsu` makes a new identifier, so one that was seen is a copy of old output (a `script` file, a log):
        // no level, no request for `RDY`, and the marks of that shell find no level. The bound keeps the memory of a
        // host that sends endless ones.
        let wall = self.wall(now);
        if self.requests.contains(id.as_str()) {
            let events = self
                .timeline
                .warn("a request for a shell with an identifier that was seen before was ignored");
            self.store(events, wall);
            return;
        }
        if self.requests.len() >= MAX_REQUESTS {
            let events = self
                .timeline
                .warn("a request for a shell was ignored: too many requests in this session");
            self.store(events, wall);
            return;
        }
        self.requests.insert(id.as_str().to_string());
        let events = self.timeline.open_level(id.as_str());
        self.store(events, wall);
        if self.sudo_holding() {
            self.holding = false;
            self.discard_held();
        }
        self.marks.set_sudo(id);
        self.sudo = Some(Sudo {
            id: id.as_str().to_string(),
            opened: now,
            stage: Stage::Open,
        });
    }

    /// `sudo` is gone: no request stays open at the prompt. What the user typed while the keyboard was held may be a
    /// password with its Enter (a fake `RDY`, then `sudo` ended by its time limit): it is dropped, and Ctrl-U clears
    /// what of the word or the payload may still stand in the input of the terminal.
    fn on_end(&mut self, id: Option<&Id>, now: Instant, turn: &mut Turn) {
        if !self.up_seen {
            return;
        }
        let wall = self.wall(now);
        let Some(id) = id else {
            let events = self
                .timeline
                .warn("the end of a shell without a valid identifier was ignored");
            self.store(events, wall);
            return;
        };
        let events = self.timeline.close_level(id.as_str(), self.mark_off, wall);
        self.store(events, wall);
        // Only the request of this shell is over; an `END` of an older shell does not touch a newer request.
        if !self.sudo.as_ref().is_some_and(|s| s.id == id.as_str()) {
            return;
        }
        let held = self.sudo_holding();
        self.close_sudo();
        if held {
            self.holding = false;
            self.discard_held();
            turn.host.push(CTRL_U);
        }
    }

    /// When the shell of the request has to have answered at the latest.
    fn sudo_due(&self) -> Option<Instant> {
        match &self.sudo.as_ref()?.stage {
            Stage::Word(_, at) | Stage::Sent(at) => Some(*at + ACK_TIME),
            Stage::Open | Stage::Closed => None,
        }
    }

    fn sudo_holding(&self) -> bool {
        self.sudo
            .as_ref()
            .is_some_and(|s| matches!(s.stage, Stage::Word(..) | Stage::Sent(_)))
    }

    fn close_sudo(&mut self) {
        if let Some(sudo) = &mut self.sudo {
            sudo.stage = Stage::Closed;
        }
    }

    /// The shell of a request said something. Only the identifier of the last request is known here.
    fn on_sudo(&mut self, event: Event, now: Instant, turn: &mut Turn) {
        let Some(sudo) = &mut self.sudo else {
            return;
        };
        let opened = sudo.opened;
        match (&sudo.stage, event) {
            (Stage::Open, Event::Ready) if now < opened + REQUEST_TIME => {
                let Some(word) = (self.words)() else {
                    sudo.stage = Stage::Closed;
                    return;
                };
                // Only the word goes out, and a `%` that ends what the shell reads: if this `RDY` is a fake, it lands in a
                // password prompt, where it is short and has no line break.
                turn.host.extend_from_slice(word.as_str().as_bytes());
                turn.host.push(WORD_END);
                sudo.stage = Stage::Word(word, now);
                self.holding = true;
                self.dropped = false;
            }
            (Stage::Word(word, _), Event::Word(back)) if back == word.as_str() => {
                turn.host.extend_from_slice(&self.payload);
                sudo.stage = Stage::Sent(now);
            }
            (Stage::Sent(_), Event::Ack(n)) if n == self.decoded_len => {
                sudo.stage = Stage::Closed;
                self.holding = false;
                self.release_held(turn);
            }
            _ => {}
        }
    }

    /// The shell did not answer in time, or not as it should: what is held is thrown away (an Enter too), Ctrl-U clears
    /// what stands in the prompt that took the word, the user is told, and the request is over. The session stays.
    fn fail_sudo(&mut self, turn: &mut Turn) {
        self.close_sudo();
        self.holding = false;
        self.discard_held();
        turn.host.push(CTRL_U);
        self.tell(
            "unexpected ready signal, nothing was sent to it: press Ctrl-C and start shsu again",
            turn,
        );
    }

    /// Ctrl-C while the keyboard is held for `shsu`: what is held goes, the Ctrl-C and what came after it in this read go
    /// to the host at once, and the request is over.
    fn cancel_sudo(&mut self, data: &[u8], at: usize, turn: &mut Turn) {
        self.close_sudo();
        self.holding = false;
        self.discard_held();
        turn.host.push(CTRL_C);
        turn.host
            .extend_from_slice(data.get(at + 1..).unwrap_or(&[]));
    }

    fn on_ready(&mut self, now: Instant, turn: &mut Turn) {
        match self.request {
            Request::Open if self.leaked => {
                self.fail("the host answered after you typed", turn);
            }
            Request::Open => {
                self.request = Request::Sent(now);
                turn.host.extend_from_slice(&self.payload);
            }
            Request::Cancelled => self.fail("the host answered after Ctrl-C", turn),
            Request::Sent(_) | Request::Done => {}
        }
    }

    fn on_no(&mut self, reason: &str, turn: &mut Turn) {
        if !matches!(self.request, Request::Open | Request::Cancelled) {
            return;
        }
        let text = match reason {
            "bash" => "bash cannot be started".to_string(),
            "base64" => "base64 is missing".to_string(),
            "fd" => "/dev/fd is missing".to_string(),
            "bash3" => "bash 3 is too old".to_string(),
            "pipe" => "bash 3 cannot read its start from a pipe".to_string(),
            "" => "bash cannot be used".to_string(),
            other => format!("bash cannot be used ({other})"),
        };
        if self.promise.is_some() {
            self.fail(&text, turn);
            return;
        }
        self.request = Request::Done;
        self.holding = false;
        self.release_held(turn);
        if !self.notice {
            self.notice = true;
            turn.terminal.extend_from_slice(
                line(&format!(
                    "{text} on this host: plain session without prompt and colours{}",
                    self.tail()
                ))
                .as_bytes(),
            );
            turn.terminal.extend_from_slice(b"\r\n");
        }
    }

    fn keep(&mut self, data: &[u8], turn: &mut Turn) {
        let room = HOLD_LIMIT.saturating_sub(self.held.len());
        let take = room.min(data.len());
        self.held.extend_from_slice(data.get(..take).unwrap_or(&[]));
        if take < data.len() && !self.dropped {
            self.dropped = true;
            self.tell(
                "more than 64 KB typed while the host starts, the rest is dropped",
                turn,
            );
        }
    }

    /// Ctrl-C while the keyboard is held: what is held and what came before it in this read is thrown away, the Ctrl-C goes
    /// to the host at once, and the request is over.
    fn cancel(&mut self, data: &[u8], at: usize, turn: &mut Turn) {
        self.discard_held();
        turn.host.push(CTRL_C);
        self.holding = false;
        let reason = "the start was interrupted with Ctrl-C";
        if matches!(self.request, Request::Sent(_)) {
            // The payload is half read: the host waits for the rest, and the Ctrl-C is part of what it read. This channel
            // is of no use any more.
            self.fail(reason, turn);
        } else if self.promise.is_some() {
            // No `UP` can come any more: the promise cannot be kept.
            self.fail(reason, turn);
        } else {
            self.request = Request::Cancelled;
            turn.host
                .extend_from_slice(data.get(at + 1..).unwrap_or(&[]));
        }
    }
}

impl Hook for Handshake {
    fn output(&mut self, data: &[u8], now: Instant, turn: &mut Turn) {
        let at = self.raw_pos;
        self.raw_pos = at.saturating_add(data.len() as u64);
        if self.closed() {
            return;
        }
        if self.marks.passes(data) {
            self.line_feed_in(data);
            turn.terminal.extend_from_slice(data);
            return;
        }
        for piece in self.marks.scan(data, now, at) {
            match piece {
                Piece::Text(text) => {
                    self.line_feed_in(&text);
                    turn.terminal.extend_from_slice(&text);
                }
                Piece::Mark(source, event, off) => {
                    self.mark_off = off;
                    self.on_event(source, event, now, turn);
                }
                Piece::Warn(text) => self.warn(text, now),
            }
        }
    }

    fn input(&mut self, data: &[u8], now: Instant, turn: &mut Turn) {
        if self.closed() || data.is_empty() {
            return;
        }
        self.typed = true;
        if !self.holding {
            // Every key reaches the timeline as a yes or no for Enter (with the place and the time); its value is never
            // stored.
            // Readline takes CR (Enter), LF (Ctrl-J) and Ctrl-O as the end of a line; CR LF is one Enter, also when the two
            // bytes come in different reads.
            let wall = self.wall(now);
            for byte in data {
                let enter = match *byte {
                    b'\r' | CTRL_O => true,
                    b'\n' => !self.after_cr,
                    _ => false,
                };
                self.after_cr = *byte == b'\r';
                // Every key, not only Enter: the first key after a prompt says whether lines typed ahead are waiting.
                self.timeline.key(enter, self.raw_pos, wall);
            }
        }
        if self.holding {
            match data.iter().position(|b| *b == CTRL_C) {
                Some(at) if self.sudo_holding() => self.cancel_sudo(data, at, turn),
                Some(at) => self.cancel(data, at, turn),
                None => self.keep(data, turn),
            }
            return;
        }
        if self.request == Request::Open {
            // The keyboard was let go before the host answered: this goes to whatever runs there.
            self.leaked = true;
            self.late_notice(turn);
        }
        turn.host.extend_from_slice(data);
    }

    fn tick(&mut self, now: Instant, turn: &mut Turn) {
        let flushed = self.marks.flush(Some(now));
        turn.terminal.extend_from_slice(&flushed);
        if let Some(text) = self.marks.expire(now) {
            self.warn(text, now);
        }
        if self.closed() {
            return;
        }
        let open = self.request == Request::Open;
        if open && self.promise.is_none() {
            if self.holding && now >= self.start + HOLD_TIME {
                self.holding = false;
                self.release_held(turn);
            }
            if !self.holding && (self.leaked || now >= self.start + LATE_TIME) {
                self.late_notice(turn);
            }
        }
        if let Request::Sent(at) = self.request
            && now >= at + ACK_TIME
        {
            self.fail("the host did not confirm the start in time", turn);
        }
        if self.promise.is_some() && !self.up && now >= self.start + UP_TIME {
            self.fail("the host did not answer within 30 s", turn);
        }
        if let Some(at) = self.sudo_due()
            && now >= at
        {
            self.fail_sudo(turn);
        }
    }

    fn deadline(&self) -> Option<Instant> {
        let mut at = self.marks.deadline();
        let mut earliest = |t: Instant| at = Some(at.map_or(t, |old| old.min(t)));
        if !self.closed() {
            let open = self.request == Request::Open;
            if open && self.promise.is_none() {
                if self.holding {
                    earliest(self.start + HOLD_TIME);
                } else if !self.notice {
                    earliest(self.start + LATE_TIME);
                }
            }
            if let Request::Sent(sent) = self.request {
                earliest(sent + ACK_TIME);
            }
            if self.promise.is_some() && !self.up {
                earliest(self.start + UP_TIME);
            }
            if let Some(due) = self.sudo_due() {
                earliest(due);
            }
        }
        at
    }

    fn end(&mut self, turn: &mut Turn) {
        let rest = self.marks.flush(None);
        turn.terminal.extend_from_slice(&rest);
        if let Some(text) = self.marks.cut_off() {
            let wall = self.wall(Instant::now());
            let events = self.timeline.warn(text);
            self.store(events, wall);
        }
    }
}

/// Overwrites every byte with zero (the keys that were held may be a password) and returns how many of them were not
/// zero before, which is how a test sees what the wipe did: the capacity of a `Vec` after `clear()` cannot be read
/// without `unsafe`, and `unsafe` is for `pty/sys.rs` only.
fn wipe(bytes: &mut [u8]) -> usize {
    let mut changed = 0;
    for byte in bytes {
        if *byte != 0 {
            changed += 1;
            *byte = 0;
        }
    }
    changed
}

fn line(text: &str) -> String {
    format!("shld: {text}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    const PAYLOAD: &[u8] = b"PAYLOAD";
    /// The word that the tool sends after the `RDY` of a request of `shsu` (the rig has a fixed source).
    const WORD: &str = "0123456789abcdef0123456789abcdef";

    /// What the tool sends to the host after `RDY` of a request: the word and a `%`, which ends what the shell reads.
    fn sent_word() -> Vec<u8> {
        format!("{WORD}%").into_bytes()
    }
    const LEN: usize = 5;

    struct Rig {
        h: Handshake,
        t0: Instant,
        ready: String,
        mark: String,
    }

    fn rig(promise: Option<&str>) -> Rig {
        rig_with(promise, false)
    }

    fn rig_with(promise: Option<&str>, tmux: bool) -> Rig {
        let bootstrap = Bootstrap {
            command: OsString::new(),
            payload: PAYLOAD.to_vec(),
            decoded_len: LEN,
            ready: Id::random().unwrap(),
            mark: Id::random().unwrap(),
        };
        let t0 = Instant::now();
        Rig {
            ready: bootstrap.ready.as_str().to_string(),
            mark: bootstrap.mark.as_str().to_string(),
            h: Handshake::new(&bootstrap, promise.map(str::to_string), t0)
                .with_tmux(tmux)
                .with_words(|| Id::parse(WORD.as_bytes()))
                .with_events(true)
                .with_clock(std::time::UNIX_EPOCH),
            t0,
        }
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn s(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    impl Rig {
        fn at(&self, d: Duration) -> Instant {
            self.t0 + d
        }

        fn out(&mut self, data: &[u8], d: Duration) -> Turn {
            let mut turn = Turn::default();
            let now = self.at(d);
            self.h.output(data, now, &mut turn);
            turn
        }

        fn key(&mut self, data: &[u8], d: Duration) -> Turn {
            let mut turn = Turn::default();
            let now = self.at(d);
            self.h.input(data, now, &mut turn);
            turn
        }

        fn tick(&mut self, d: Duration) -> Turn {
            let mut turn = Turn::default();
            let now = self.at(d);
            self.h.tick(now, &mut turn);
            turn
        }

        fn rdy(&self) -> Vec<u8> {
            format!("\x01SHD:{}:RDY\x01", self.ready).into_bytes()
        }

        fn ack(&self, n: impl std::fmt::Display) -> Vec<u8> {
            format!("\x01SHD:{}:ACK:{n}\x01", self.ready).into_bytes()
        }

        fn no(&self, reason: &str) -> Vec<u8> {
            format!("\x01SHD:{}:NO:{reason}\x01", self.ready).into_bytes()
        }

        fn up(&self) -> Vec<u8> {
            format!("\x1b]7711;{};UP\x07", self.mark).into_bytes()
        }

        /// What the rc says when it cannot keep the promise.
        fn cannot(&self, reason: &str) -> Vec<u8> {
            format!("\x1b]7711;{};NO:{reason}\x07", self.mark).into_bytes()
        }

        fn up_st(&self) -> Vec<u8> {
            format!("\x1b]7711;{};UP\x1b\\", self.mark).into_bytes()
        }

        /// RDY and a valid ACK, no typing.
        fn handshake(&mut self) {
            let rdy = self.rdy();
            self.out(&rdy, ms(100));
            let ack = self.ack(LEN);
            self.out(&ack, ms(200));
        }
    }

    fn text(turn: &Turn) -> String {
        String::from_utf8_lossy(&turn.terminal).into_owned()
    }

    // --- marks and the terminal

    #[test]
    fn ordinary_output_passes_byte_for_byte_and_takes_the_fast_path() {
        let mut r = rig(None);
        let data: Vec<u8> = (0..=255u8).filter(|b| *b != 1 && *b != 0x1b).collect();
        assert!(r.h.marks.passes(&data));
        let turn = r.out(&data, ms(1));
        assert_eq!(turn.terminal, data);
        // Colour output has many ESC, none of them a start of a mark.
        let colour = b"\x1b[31mred\x1b[0m \x1b]0;title\x07 \x1b]7712;x\x07";
        assert!(r.h.marks.passes(colour));
        assert_eq!(r.out(colour, ms(2)).terminal, colour);
        // Null controls: the bytes that could start a mark do not take the fast path.
        assert!(!r.h.marks.passes(b"a\x01b"));
        assert!(!r.h.marks.passes(b"a\x1b]7711;"));
        assert!(!r.h.marks.passes(b"a\x1b"));
        assert!(!r.h.marks.passes(b"a\x1b]77"));
    }

    #[test]
    fn every_mark_split_at_every_byte_is_seen_once_and_never_shown() {
        for kind in ["rdy", "ack", "no", "up", "up_st"] {
            let probe = rig(None);
            let mark = match kind {
                "rdy" => probe.rdy(),
                "ack" => probe.ack(LEN),
                "no" => probe.no("bash"),
                "up" => probe.up(),
                _ => probe.up_st(),
            };
            for at in 0..=mark.len() {
                let mut r = rig(None);
                // The same identifiers for the marks of this run.
                let mark = match kind {
                    "rdy" => r.rdy(),
                    "ack" => r.ack(LEN),
                    "no" => r.no("bash"),
                    "up" => r.up(),
                    _ => r.up_st(),
                };
                if kind == "ack" {
                    // `ACK` counts only after `RDY`.
                    let rdy = r.rdy();
                    r.out(&rdy, ms(1));
                }
                let mut shown = Vec::new();
                let mut host = Vec::new();
                let mut data = b"ab".to_vec();
                data.extend_from_slice(&mark);
                data.extend_from_slice(b"cd");
                let (first, second) = data.split_at(2 + at);
                for (chunk, when) in [(first, ms(10)), (second, ms(20))] {
                    let turn = r.out(chunk, when);
                    shown.extend_from_slice(&turn.terminal);
                    host.extend_from_slice(&turn.host);
                }
                let shown = String::from_utf8_lossy(&shown).into_owned();
                let kept: &str = match kind {
                    "no" => "shld: bash cannot be started on this host",
                    _ => "",
                };
                assert!(shown.starts_with("ab"), "{kind} at {at}: {shown:?}");
                assert!(shown.ends_with("cd"), "{kind} at {at}: {shown:?}");
                assert!(!shown.contains('\x01'), "{kind} at {at}: {shown:?}");
                assert!(!shown.contains("7711"), "{kind} at {at}: {shown:?}");
                assert!(!shown.contains("SHD"), "{kind} at {at}: {shown:?}");
                assert!(shown.contains(kept), "{kind} at {at}: {shown:?}");
                if kind == "rdy" {
                    assert_eq!(host, PAYLOAD, "{kind} at {at}: the payload goes out once");
                } else {
                    assert!(host.is_empty(), "{kind} at {at}");
                }
            }
        }
    }

    #[test]
    fn the_start_of_a_mark_at_the_end_of_a_read_is_held_for_at_most_50_ms() {
        for tail in [
            b"\x01".to_vec(),
            b"\x1b".to_vec(),
            b"\x1b]".to_vec(),
            b"\x1b]7711;".to_vec(),
            b"\x01SHD:".to_vec(),
        ] {
            let mut r = rig(None);
            let mut data = b"xy".to_vec();
            data.extend_from_slice(&tail);
            let turn = r.out(&data, ms(100));
            assert_eq!(turn.terminal, b"xy", "{tail:?}: the rest is held");
            assert_eq!(r.h.deadline(), Some(r.at(ms(150))).min(r.h.deadline()));
            assert!(r.h.marks.deadline() == Some(r.at(ms(150))), "{tail:?}");
            // Before the time is up nothing comes out, at the time everything does.
            assert!(r.tick(ms(149)).terminal.is_empty(), "{tail:?}");
            assert_eq!(r.tick(ms(150)).terminal, tail, "{tail:?}");
            assert!(r.h.marks.deadline().is_none());
            assert!(r.tick(ms(500)).terminal.is_empty(), "shown once");
        }
        // Null control: output that does not end in the start of a mark is not held at all.
        let mut r = rig(None);
        assert_eq!(r.out(b"xy\x1b[0m", ms(1)).terminal, b"xy\x1b[0m");
        assert!(r.h.marks.deadline().is_none());
        // The end of the output gives it back at once.
        let mut r = rig(None);
        r.out(b"z\x1b", ms(1));
        let mut turn = Turn::default();
        r.h.end(&mut turn);
        assert_eq!(turn.terminal, b"\x1b");
    }

    #[test]
    fn the_hold_does_not_start_again_when_more_of_the_same_mark_comes() {
        let mut r = rig(None);
        let rdy = r.rdy();
        r.out(&rdy[..5], ms(100));
        assert_eq!(r.h.marks.deadline(), Some(r.at(ms(150))));
        r.out(&rdy[5..9], ms(140));
        assert_eq!(
            r.h.marks.deadline(),
            Some(r.at(ms(150))),
            "the first held byte counts"
        );
        // Null control: a new start after a finished one gets a new time.
        r.out(&rdy[9..], ms(145));
        assert!(r.h.marks.deadline().is_none());
        r.out(b"\x1b", ms(200));
        assert_eq!(r.h.marks.deadline(), Some(r.at(ms(250))));
    }

    #[test]
    fn a_mark_with_the_wrong_identifier_passes_unchanged_in_every_split() {
        let r = rig(None);
        let other = Id::random().unwrap();
        let wrong = [
            format!("\x01SHD:{}:RDY\x01", other.as_str()).into_bytes(),
            format!("\x1b]7711;{};UP\x07", other.as_str()).into_bytes(),
            // right identifier, wrong frame
            format!("\x01SHX:{}:RDY\x01", r.ready).into_bytes(),
            format!("\x1b]7712;{};UP\x07", r.mark).into_bytes(),
            // the identifier of the other kind of mark
            format!("\x01SHD:{}:RDY\x01", r.mark).into_bytes(),
            format!("\x1b]7711;{};UP\x07", r.ready).into_bytes(),
        ];
        for mark in wrong {
            for at in 0..=mark.len() {
                let mut r = rig(None);
                let mut shown = Vec::new();
                let mut data = b"ab".to_vec();
                data.extend_from_slice(&mark);
                data.extend_from_slice(b"cd");
                let (first, second) = data.split_at(2 + at);
                shown.extend(r.out(first, ms(10)).terminal);
                let turn = r.out(second, ms(20));
                shown.extend(turn.terminal);
                assert!(turn.host.is_empty());
                assert_eq!(shown, data, "{mark:?} at {at}");
            }
        }
    }

    #[test]
    fn a_mark_that_never_ends_is_not_a_mark() {
        let mut r = rig(None);
        let mut data = format!("\x01SHD:{}:RDY", r.ready).into_bytes();
        data.extend(std::iter::repeat_n(b'x', MAX_BODY + 1));
        let turn = r.out(&data, ms(1));
        assert_eq!(turn.terminal, data, "too long: ordinary output");
        assert!(turn.host.is_empty());
        let mut osc = format!("\x1b]7711;{};", r.mark).into_bytes();
        osc.extend(std::iter::repeat_n(b'y', MAX_OSC_BODY + 2));
        osc.push(BEL);
        let turn = r.out(&osc, ms(2));
        assert_eq!(turn.terminal, osc);
        // Null control: the same mark with a body that fits is taken out.
        let rdy = r.rdy();
        assert!(r.out(&rdy, ms(3)).terminal.is_empty());
    }

    #[test]
    fn a_mark_that_ends_with_st_gives_back_every_byte_after_it_once() {
        let tail = b"after\x1b[0m done";
        // Bodies of length 2 (UP) and longer (NO:x, unknown): the end is found by the position of ESC, not by a fixed size.
        for body in ["UP", "NO:x", "ZZZZZ", "NO:abcdefgh"] {
            // Whole, and cut at every byte: the terminal gets exactly the tail, none lost, none twice.
            let total = format!("\x1b]7711;{};{body}\x1b\\", rig(None).mark).len() + tail.len();
            for cut in 0..=total {
                let mut r = rig(None);
                let mut all = format!("\x1b]7711;{};{body}\x1b\\", r.mark).into_bytes();
                all.extend_from_slice(tail);
                let (a, b) = all.split_at(cut);
                let mut got = r.out(a, ms(1)).terminal;
                got.extend(r.out(b, ms(2)).terminal);
                assert_eq!(got, tail, "{body} cut at {cut}");
            }
        }
    }

    #[test]
    fn a_mark_with_the_right_identifier_and_an_unknown_body_is_kept_from_the_terminal_and_does_nothing()
     {
        let mut r = rig(None);
        let weird = format!("\x01SHD:{}:WHAT\x01", r.ready).into_bytes();
        let osc = format!("\x1b]7711;{};REQ;zz\x07", r.mark).into_bytes();
        for mark in [weird, osc] {
            let turn = r.out(&mark, ms(1));
            assert_eq!(turn, Turn::default());
        }
        assert_eq!(r.h.request, Request::Open);
    }

    // --- RDY and ACK

    #[test]
    fn rdy_sends_the_payload_once_and_ack_with_the_length_releases_the_keyboard_in_order() {
        let mut r = rig(None);
        assert!(r.key(b"ls", ms(10)).host.is_empty(), "held");
        assert!(r.key(b" -l\r", ms(20)).host.is_empty(), "held");
        let rdy = r.rdy();
        let turn = r.out(&rdy, ms(100));
        assert_eq!(turn.host, PAYLOAD, "the held keys do not go with it");
        assert!(
            r.out(&rdy, ms(110)).host.is_empty(),
            "a second RDY is ignored"
        );
        assert!(r.key(b"x", ms(120)).host.is_empty(), "still held until ACK");
        let ack = r.ack(LEN);
        let turn = r.out(&ack, ms(150));
        assert_eq!(turn.host, b"ls -l\rx", "in the order they were typed");
        assert!(r.h.held.is_empty());
        assert_eq!(r.key(b"y", ms(160)).host, b"y", "free from then on");
        assert!(r.out(&ack, ms(170)).host.is_empty());
    }

    #[test]
    fn ack_counts_only_with_the_right_length_once_and_after_rdy() {
        let mut r = rig(None);
        // before RDY
        let ack = r.ack(LEN);
        r.out(&ack, ms(1));
        r.key(b"k", ms(2));
        assert!(!r.h.acked && r.h.holding);
        let rdy = r.rdy();
        r.out(&rdy, ms(10));
        for bad in [
            r.ack(LEN + 1),
            r.ack(LEN - 1),
            r.ack(0),
            r.ack("x"),
            r.ack(""),
            r.ack("-5"),
            r.ack("0005"),
            r.ack("5000000000"),
            r.ack("1234567890123456789012345678901234567890"),
            r.ack("12345678901234567890"),
            r.ack("5 "),
        ] {
            let turn = r.out(&bad, ms(20));
            assert!(
                turn.terminal.is_empty(),
                "{bad:?} is kept from the terminal"
            );
            assert!(!r.h.acked, "{bad:?}");
        }
        let turn = r.out(&ack, ms(30));
        assert!(r.h.acked);
        assert_eq!(turn.host, b"k");
        // twice: the second one does nothing
        r.key(b"z", ms(31));
        let turn = r.out(&ack, ms(40));
        assert!(turn.host.is_empty());
        assert_eq!(r.key(b"w", ms(41)).host, b"w");
    }

    #[test]
    fn a_mark_without_an_open_request_does_nothing() {
        // After NO the host runs the login shell: a later RDY is not answered.
        let mut r = rig(None);
        let no = r.no("bash");
        r.out(&no, ms(10));
        let rdy = r.rdy();
        let turn = r.out(&rdy, ms(20));
        assert!(turn.host.is_empty() && turn.terminal.is_empty() && !turn.close);
        // UP without a promise is only swallowed.
        let up = r.up();
        assert_eq!(r.out(&up, ms(30)), Turn::default());
        // Between RDY and ACK a NO is a lie.
        let mut r = rig(None);
        let rdy = r.rdy();
        r.out(&rdy, ms(1));
        let no = r.no("bash");
        assert_eq!(r.out(&no, ms(2)), Turn::default());
        assert!(r.h.holding, "the keyboard stays held");
    }

    // --- the keyboard

    #[test]
    fn more_than_64_kb_typed_is_dropped_with_one_message_and_the_rest_arrives_whole() {
        let mut r = rig(None);
        let chunk = vec![b'a'; 4096];
        let mut messages = 0;
        for i in 0..17u64 {
            let turn = r.key(&chunk, ms(i));
            assert!(turn.host.is_empty());
            if !turn.terminal.is_empty() {
                messages += 1;
                assert!(
                    text(&turn).contains("shld: more than 64 KB typed"),
                    "{}",
                    text(&turn)
                );
            }
        }
        assert_eq!(messages, 1, "one message");
        assert_eq!(r.h.held.len(), HOLD_LIMIT);
        let rdy = r.rdy();
        r.out(&rdy, ms(100));
        let ack = r.ack(LEN);
        let turn = r.out(&ack, ms(110));
        assert_eq!(turn.host.len(), HOLD_LIMIT);
        assert!(turn.host.iter().all(|b| *b == b'a'));
        // Null control: exactly 64 KB is not too much.
        let mut r = rig(None);
        let turn = r.key(&vec![b'b'; HOLD_LIMIT], ms(1));
        assert!(turn.terminal.is_empty());
    }

    #[test]
    fn ctrl_c_before_rdy_throws_away_what_is_held_and_goes_through_at_once() {
        let mut r = rig(None);
        r.key(b"secret", ms(1));
        let turn = r.key(b"ab\x03cd", ms(2));
        assert_eq!(turn.host, b"\x03cd", "what came before it is gone");
        assert!(r.h.held.is_empty());
        assert_eq!(r.key(b"e", ms(3)).host, b"e", "the keyboard is free");
        // The request is over: a later RDY is case d.
        let rdy = r.rdy();
        let turn = r.out(&rdy, ms(100));
        assert!(turn.host.is_empty(), "no payload");
        assert!(turn.close);
        match r.h.next(&Ending::Signal(9), || false) {
            Next::PlainSession(line) => assert!(line.starts_with("shld: "), "{line}"),
            other => panic!("{other:?}"),
        }
        // Null control: without the Ctrl-C the same RDY gets the payload.
        let mut r = rig(None);
        r.key(b"secret", ms(1));
        let rdy = r.rdy();
        assert_eq!(r.out(&rdy, ms(100)).host, PAYLOAD);
    }

    #[test]
    fn ctrl_c_between_rdy_and_ack_ends_the_channel() {
        let mut r = rig(None);
        r.key(b"abc", ms(1));
        let rdy = r.rdy();
        r.out(&rdy, ms(10));
        let turn = r.key(b"\x03", ms(20));
        assert_eq!(turn.host, b"\x03");
        assert!(turn.close, "the half-read payload is of no use");
        assert!(r.h.held.is_empty());
        assert!(matches!(
            r.h.next(&Ending::Exit(255), || true),
            Next::PlainSession(_)
        ));
        // With a promise it is a refusal.
        let mut r = rig(Some("--ir"));
        let rdy = r.rdy();
        r.out(&rdy, ms(10));
        assert!(r.key(b"\x03", ms(20)).close);
        assert!(matches!(
            r.h.next(&Ending::Signal(9), || true),
            Next::Refused(_)
        ));
    }

    #[test]
    fn what_is_held_is_gone_after_it_is_sent_or_thrown_away() {
        let mut r = rig(None);
        r.key(b"hunter2", ms(1));
        assert_eq!(r.h.held, b"hunter2");
        let rdy = r.rdy();
        r.out(&rdy, ms(2));
        let ack = r.ack(LEN);
        r.out(&ack, ms(3));
        assert!(r.h.held.is_empty());
        let mut r = rig(None);
        r.key(b"hunter2", ms(1));
        r.key(b"\x03", ms(2));
        assert!(r.h.held.is_empty());
    }

    // --- the fallbacks

    #[test]
    fn no_continues_with_the_login_shell_and_says_why_in_one_line() {
        for (reason, line) in [
            (
                "bash",
                "shld: bash cannot be started on this host: plain session without prompt and colours\r\n",
            ),
            (
                "base64",
                "shld: base64 is missing on this host: plain session without prompt and colours\r\n",
            ),
            (
                "fd",
                "shld: /dev/fd is missing on this host: plain session without prompt and colours\r\n",
            ),
        ] {
            let mut r = rig(None);
            r.key(b"ls\r", ms(10));
            let no = r.no(reason);
            let mut data = b"banner\r\n".to_vec();
            data.extend_from_slice(&no);
            data.extend_from_slice(b"$ ");
            let turn = r.out(&data, ms(100));
            assert_eq!(text(&turn), format!("banner\r\n{line}$ "), "{reason}");
            assert_eq!(turn.host, b"ls\r", "the held keys go to the login shell");
            assert!(!turn.close);
            assert!(r.h.deadline().is_none(), "nothing more to wait for");
            assert_eq!(r.key(b"x", ms(200)).host, b"x");
            assert!(matches!(
                r.h.next(&Ending::Exit(0), || panic!("asked")),
                Next::Done
            ));
        }
        // Another reason is shown too, in the same form.
        let mut r = rig(None);
        let no = r.no("odd7");
        assert!(
            text(&r.out(&no, ms(1)))
                .starts_with("shld: bash cannot be used (odd7) on this host: plain session")
        );
        // A reason with other characters is no mark.
        let mut r = rig(None);
        let bad = format!("\x01SHD:{}:NO:A;B\x01", r.ready).into_bytes();
        assert_eq!(r.out(&bad, ms(1)), Turn::default());
        assert_eq!(r.h.request, Request::Open);
    }

    #[test]
    fn after_5_s_without_an_answer_the_keyboard_is_free_and_the_channel_stays() {
        let mut r = rig(None);
        r.key(b"ab", ms(100));
        assert_eq!(r.h.deadline(), Some(r.at(s(5))));
        assert!(r.tick(ms(4999)).host.is_empty());
        let turn = r.tick(s(5));
        assert_eq!(turn.host, b"ab", "what was typed goes to the host");
        assert!(
            text(&turn).contains(&format!("shld: {LATE_TYPED}")),
            "typed: the line comes at once"
        );
        assert!(!turn.close);
        assert!(r.h.deadline().is_none() || r.h.deadline() > Some(r.at(s(5))));
        assert_eq!(r.key(b"c", s(6)).host, b"c");
        assert!(r.tick(s(30)).terminal.is_empty(), "one line only");
        // Nothing typed: no line at 5 s, the line at 10 s.
        let mut r = rig(None);
        let turn = r.tick(s(5));
        assert_eq!(turn, Turn::default());
        assert_eq!(r.h.deadline(), Some(r.at(s(10))));
        assert_eq!(r.tick(ms(9999)), Turn::default());
        assert!(text(&r.tick(s(10))).contains(&format!("shld: {LATE_WAITING}")));
        assert!(r.tick(s(11)).terminal.is_empty());
        assert!(matches!(
            r.h.next(&Ending::Exit(0), || panic!("asked")),
            Next::Done
        ));
        // Typing after the release and before 10 s: the line comes with the first key.
        let mut r = rig(None);
        r.tick(s(5));
        let turn = r.key(b"q", s(6));
        assert_eq!(turn.host, b"q");
        assert!(text(&turn).contains(&format!("shld: {LATE_TYPED}")));
    }

    /// What the line says about the plain session is true: it comes only when keys went to the host, and a host that
    /// answers after a pause and was not typed to gets its prompt.
    const LATE_TYPED: &str = "no answer from the host yet: what you typed went to the host as it is, so if the host answers now you get a plain session without prompt and colours";
    const LATE_WAITING: &str = "no answer from the host yet: still waiting for it, and a plain session without prompt and colours follows if you type before it answers";

    #[test]
    fn the_line_after_10_s_is_true_for_the_host_that_answers_later_and_a_promise_has_no_such_line()
    {
        // Nothing typed: the line at 10 s, and the answer at 12 s gives the prompt (the payload goes out).
        let mut r = rig(None);
        r.tick(s(5));
        let late = text(&r.tick(s(10)));
        assert!(
            late.contains(LATE_WAITING) && !late.contains(LATE_TYPED),
            "{late}"
        );
        let rdy = r.rdy();
        assert_eq!(
            r.out(&rdy, s(12)).host,
            PAYLOAD,
            "no plain session: the payload goes"
        );
        assert!(matches!(r.h.outcome, Outcome::Running));
        // Typed after the line, then the answer: the plain session that the other line names.
        let mut r = rig(None);
        r.tick(s(5));
        r.tick(s(10));
        r.key(b"x", s(11));
        let rdy = r.rdy();
        r.out(&rdy, s(12));
        assert!(matches!(r.h.outcome, Outcome::Retry(_)));
        // `--tmux`: the plain session does not start it.
        let mut r = rig_with(None, true);
        let tail = text(&r.tick(s(10)));
        assert!(
            tail.contains(&format!("{LATE_WAITING}; tmux was not started")),
            "{tail}"
        );
        // With a promise there is no plain session and no line about one, at 10 s, at 29 s, and the end is a refusal.
        for option in ["--ir", "--no-history"] {
            let mut r = rig(Some(option));
            for at in [5, 10, 29] {
                let shown = text(&r.tick(s(at)));
                assert!(
                    !shown.contains("plain session") && !shown.contains("no answer"),
                    "{option}: {shown}"
                );
            }
            r.key(b"x", s(20));
            let shown = text(&r.tick(s(30)));
            assert!(!shown.contains("plain session"), "{option}: {shown}");
            assert!(matches!(r.h.outcome, Outcome::Refuse(_)));
        }
    }

    #[test]
    fn the_longest_body_of_a_mark_is_64_bytes_for_both_kinds() {
        assert_eq!(HOLD_LIMIT, 64 * 1024, "the numbers of the spec");
        let pad = |n: usize| "x".repeat(n);
        let soh = |r: &Rig, n: usize, end: bool| {
            format!(
                "\x01SHD:{}:{}{}",
                r.ready,
                pad(n),
                if end { "\x01" } else { "" }
            )
            .into_bytes()
        };
        let osc = |r: &Rig, n: usize, end: bool| {
            format!(
                "\x1b]7711;{};{}{}",
                r.mark,
                pad(n),
                if end { "\x07" } else { "" }
            )
            .into_bytes()
        };
        type Make<'a> = &'a dyn Fn(&Rig, usize, bool) -> Vec<u8>;
        let kinds: [Make; 2] = [&soh, &osc];
        for make in kinds {
            // a mark of 64 bytes is one, and never reaches the terminal; one of 65 is ordinary output
            for (n, shown) in [(64, false), (65, true)] {
                let mut r = rig(None);
                let data = make(&r, n, true);
                let turn = r.out(&data, ms(1));
                // a last SOH may be held as the possible start of a new mark
                let seen =
                    turn.terminal.len() + 1 >= data.len() && data.starts_with(&turn.terminal);
                assert_eq!(seen && !turn.terminal.is_empty(), shown, "n = {n}");
                assert_eq!(turn.terminal.is_empty(), !shown, "n = {n}");
            }
            // the same cut off before the end: 64 bytes are held for the rest, 65 are shown at once
            for (n, shown) in [(64, false), (65, true)] {
                let mut r = rig(None);
                let data = make(&r, n, false);
                let turn = r.out(&data, ms(1));
                assert_eq!(turn.terminal == data, shown, "unterminated, n = {n}");
            }
        }
    }

    #[test]
    fn a_key_after_the_hold_is_over_and_before_the_answer_makes_a_late_rdy_case_d() {
        // nothing was held, so only the key itself says that something went to the host
        let mut r = rig(None);
        r.tick(s(5));
        r.key(b"x", s(6));
        let rdy = r.rdy();
        assert!(r.out(&rdy, s(7)).close);
    }

    #[test]
    fn rdy_after_6_s_goes_on_normally_without_typing_and_is_case_d_after_typing() {
        // without typing
        let mut r = rig(None);
        r.tick(s(5));
        let rdy = r.rdy();
        let turn = r.out(&rdy, s(6));
        assert_eq!(turn.host, PAYLOAD);
        assert!(!turn.close);
        let ack = r.ack(LEN);
        r.out(&ack, s(6) + ms(100));
        assert!(r.h.acked);
        assert!(
            r.tick(s(30)).terminal.is_empty(),
            "a slow host gets no line at all"
        );
        assert!(matches!(
            r.h.next(&Ending::Exit(0), || panic!("asked")),
            Next::Done
        ));
        // with typing
        let mut r = rig(None);
        r.tick(s(5));
        r.key(b"x", s(6));
        let rdy = r.rdy();
        let turn = r.out(&rdy, s(7));
        assert!(
            turn.host.is_empty(),
            "the payload is not sent to whatever reads the keys"
        );
        assert!(turn.close);
        match r.h.next(&Ending::Signal(9), || panic!("asked")) {
            Next::PlainSession(line) => assert_eq!(
                line,
                "shld: the host answered after you typed, opening a plain session without prompt and colours"
            ),
            other => panic!("{other:?}"),
        }
        // Typing before 5 s is not typing "after": it is held.
        let mut r = rig(None);
        r.key(b"x", s(1));
        let rdy = r.rdy();
        assert_eq!(r.out(&rdy, s(4)).host, PAYLOAD);
    }

    #[test]
    fn rdy_without_a_valid_ack_in_5_s_closes_the_channel() {
        let mut r = rig(None);
        r.key(b"abc", ms(10));
        let rdy = r.rdy();
        r.out(&rdy, s(1));
        assert_eq!(r.h.deadline(), Some(r.at(s(6))));
        let bad = r.ack(LEN + 1);
        r.out(&bad, s(2));
        assert!(!r.tick(ms(5999)).close);
        let turn = r.tick(s(6));
        assert!(turn.close);
        assert!(
            turn.host.is_empty() && r.h.held.is_empty(),
            "what was held is dropped"
        );
        assert!(r.h.deadline().is_none());
        // a late right ACK is nothing
        let ack = r.ack(LEN);
        assert_eq!(r.out(&ack, s(7)), Turn::default());
        match r.h.next(&Ending::Signal(9), || panic!("asked")) {
            Next::PlainSession(line) => assert!(line.contains("did not confirm"), "{line}"),
            other => panic!("{other:?}"),
        }
        // Null control: the right ACK in time keeps the channel.
        let mut r = rig(None);
        r.handshake();
        assert!(!r.tick(s(30)).close);
    }

    #[test]
    fn a_ssh_that_ends_with_255_before_rdy_gets_one_second_session_only_if_nothing_was_typed_and_the_connection_is_there()
     {
        let ended = |r: &Rig, ending: Ending, there: bool| {
            let mut asked = 0;
            let next = r.h.next(&ending, || {
                asked += 1;
                there
            });
            (next, asked)
        };
        let r = rig(None);
        let (next, asked) = ended(&r, Ending::Exit(255), true);
        assert!(
            matches!(next, Next::PlainSession(ref l) if l.starts_with("shld: ")),
            "{next:?}"
        );
        assert_eq!(asked, 1);
        // connection gone
        assert_eq!(ended(&r, Ending::Exit(255), false), (Next::Done, 1));
        // any other status: like ssh, and the connection is not even asked
        for status in [
            Ending::Exit(0),
            Ending::Exit(1),
            Ending::Exit(254),
            Ending::Signal(9),
            Ending::Signal(15),
        ] {
            assert_eq!(ended(&r, status, true), (Next::Done, 0));
        }
        // something typed
        let mut r = rig(None);
        r.key(b"x", ms(1));
        assert_eq!(ended(&r, Ending::Exit(255), true), (Next::Done, 0));
        // RDY came: not "before RDY"
        let mut r = rig(None);
        let rdy = r.rdy();
        r.out(&rdy, ms(1));
        assert_eq!(ended(&r, Ending::Exit(255), true), (Next::Done, 0));
        // NO came: the login shell ran
        let mut r = rig(None);
        let no = r.no("bash");
        r.out(&no, ms(1));
        assert_eq!(ended(&r, Ending::Exit(255), true), (Next::Done, 0));
    }

    // --- --ir and --no-history

    #[test]
    fn a_promise_has_no_fallback_no_refuses_and_says_so() {
        for promise in ["--ir", "--no-history", "--ir and --no-history"] {
            let mut r = rig(Some(promise));
            let no = r.no("bash3");
            let turn = r.out(&no, ms(10));
            assert!(turn.close);
            assert!(turn.terminal.is_empty(), "the line comes from `next`");
            assert_eq!(
                r.h.next(&Ending::Signal(9), || panic!("asked")),
                Next::Refused(format!(
                    "shld: {promise} cannot be kept on this host: bash 3 is too old; no session was opened"
                ))
            );
        }
        for (reason, text) in [
            ("bash", "bash cannot be started"),
            ("base64", "base64 is missing"),
            ("fd", "/dev/fd is missing"),
            ("pipe", "bash 3 cannot read its start from a pipe"),
        ] {
            let mut r = rig(Some("--ir"));
            let no = r.no(reason);
            r.out(&no, ms(1));
            assert_eq!(
                r.h.next(&Ending::Exit(255), || panic!("asked")),
                Next::Refused(format!(
                    "shld: --ir cannot be kept on this host: {text}; no session was opened"
                ))
            );
        }
    }

    #[test]
    fn with_a_promise_the_keyboard_is_held_until_up_and_there_is_no_release_after_5_s() {
        let mut r = rig(Some("--no-history"));
        r.key(b"ls\r", ms(10));
        assert!(!r.tick(s(6)).close);
        assert!(r.tick(s(6)).host.is_empty(), "no release at 5 s");
        let rdy = r.rdy();
        assert_eq!(r.out(&rdy, s(7)).host, PAYLOAD);
        let ack = r.ack(LEN);
        let turn = r.out(&ack, s(8));
        assert!(turn.host.is_empty(), "ACK is not enough");
        r.key(b"id\r", s(9));
        let up = r.up();
        let turn = r.out(&up, s(10));
        assert_eq!(turn.host, b"ls\rid\r");
        assert_eq!(r.key(b"x", s(11)).host, b"x");
        assert!(r.h.deadline().is_none());
        assert!(matches!(
            r.h.next(&Ending::Exit(0), || panic!("asked")),
            Next::Done
        ));
        // Null control: UP before ACK does not free it.
        let mut r = rig(Some("--ir"));
        r.key(b"a", ms(1));
        let rdy = r.rdy();
        r.out(&rdy, ms(2));
        let up = r.up();
        assert!(r.out(&up, ms(3)).host.is_empty());
        assert!(!r.h.up);
    }

    #[test]
    fn with_a_promise_30_s_without_up_refuse_and_a_late_up_is_nothing() {
        let mut r = rig(Some("--ir"));
        r.key(b"a", s(1));
        assert_eq!(r.h.deadline(), Some(r.at(s(30))));
        r.handshake();
        assert!(!r.tick(ms(29999)).close);
        let turn = r.tick(s(30));
        assert!(turn.close);
        assert!(r.h.held.is_empty());
        let up = r.up();
        assert_eq!(r.out(&up, s(31)), Turn::default());
        assert_eq!(
            r.h.next(&Ending::Signal(9), || panic!("asked")),
            Next::Refused(
                "shld: --ir cannot be kept on this host: the host did not answer within 30 s; no session was opened"
                    .to_string()
            )
        );
        // Null control: UP at 29 s is in time.
        let mut r = rig(Some("--ir"));
        r.handshake();
        let up = r.up();
        r.out(&up, s(29));
        assert!(!r.tick(s(31)).close);
    }

    #[test]
    fn with_a_promise_rdy_after_ctrl_c_or_typed_input_and_a_missing_ack_refuse() {
        // Ctrl-C at the start: the promise cannot be kept any more.
        let mut r = rig(Some("--ir"));
        r.key(b"abc", ms(1));
        let turn = r.key(b"\x03", ms(2));
        assert_eq!(turn.host, b"\x03", "Ctrl-C still works");
        assert!(turn.close);
        assert!(matches!(
            r.h.next(&Ending::Signal(9), || true),
            Next::Refused(_)
        ));
        // RDY without ACK
        let mut r = rig(Some("--no-history"));
        let rdy = r.rdy();
        r.out(&rdy, ms(1));
        assert!(r.tick(s(6) + ms(1)).close);
        assert!(matches!(
            r.h.next(&Ending::Signal(9), || true),
            Next::Refused(_)
        ));
        // ssh ends before UP: no second session, a refusal; a signal ends like ssh
        let r = rig(Some("--ir"));
        assert!(matches!(
            r.h.next(&Ending::Exit(255), || panic!("asked")),
            Next::Refused(_)
        ));
        assert!(matches!(
            r.h.next(&Ending::Signal(15), || panic!("asked")),
            Next::Done
        ));
    }

    #[test]
    fn a_promise_that_the_rc_cannot_keep_closes_the_channel_at_once_and_refuses_with_the_reason() {
        for (code, text) in [
            ("histfile", "HISTFILE is read-only"),
            ("promptcmd", "PROMPT_COMMAND is read-only"),
            ("odd7", "the shell cannot keep it (odd7)"),
        ] {
            for promise in ["--no-history", "--ir and --no-history"] {
                let mut r = rig(Some(promise));
                r.key(b"ls\r", ms(1));
                r.handshake();
                let no = r.cannot(code);
                let turn = r.out(&no, s(1));
                assert!(turn.close, "{code}");
                assert!(turn.terminal.is_empty() && turn.host.is_empty(), "{code}");
                assert!(r.h.held.is_empty(), "the keys that were held are gone");
                // The mark that follows (or a late UP) is nothing.
                let up = r.up();
                assert_eq!(r.out(&up, s(2)), Turn::default());
                assert!(!r.h.up);
                assert_eq!(
                    r.h.next(&Ending::Signal(9), || panic!("asked")),
                    Next::Refused(format!(
                        "shld: {promise} cannot be kept on this host: {text}; no session was opened"
                    ))
                );
            }
        }
    }

    #[test]
    fn the_mark_of_a_promise_that_cannot_be_kept_counts_only_with_a_promise_after_ack_and_before_up()
     {
        // Null controls: the same mark in every other place does nothing and is not shown.
        // without a promise
        let mut r = rig(None);
        r.handshake();
        let no = r.cannot("histfile");
        assert_eq!(r.out(&no, s(1)), Turn::default());
        assert!(!r.h.closed());
        // before ACK: after RDY only, and before RDY
        let mut r = rig(Some("--no-history"));
        let no = r.cannot("histfile");
        assert_eq!(r.out(&no, ms(1)), Turn::default());
        let rdy = r.rdy();
        r.out(&rdy, ms(2));
        assert_eq!(r.out(&no, ms(3)), Turn::default());
        assert!(!r.h.closed());
        // after UP
        let mut r = rig(Some("--no-history"));
        r.handshake();
        let up = r.up();
        r.out(&up, s(1));
        let no = r.cannot("histfile");
        assert_eq!(r.out(&no, s(2)), Turn::default());
        assert!(!r.h.closed());
        // the reason must be 1 to 16 lower-case letters and digits; any other body means nothing and is not shown
        for bad in ["", "A;B", "Hist", "a b", "histfile_ro", "0123456789abcdefg"] {
            let mut r = rig(Some("--no-history"));
            r.handshake();
            let raw = r.cannot(bad);
            let turn = r.out(&raw, s(1));
            assert!(!r.h.closed(), "{bad:?}");
            assert_eq!(
                turn,
                Turn::default(),
                "{bad:?}: a mark with a body that means nothing"
            );
        }
        // The control that shows the mark does act: the same place, a valid reason.
        let mut r = rig(Some("--no-history"));
        r.handshake();
        let no = r.cannot("histfile");
        assert!(r.out(&no, s(1)).close);
    }

    #[test]
    fn with_tmux_every_line_about_a_plain_session_says_that_tmux_was_not_started() {
        let tail = "; tmux was not started";
        // NO from the host
        let mut r = rig_with(None, true);
        let no = r.no("bash");
        assert_eq!(
            text(&r.out(&no, ms(1))),
            format!(
                "shld: bash cannot be started on this host: plain session without prompt and colours{tail}\r\n"
            )
        );
        // no answer yet
        let mut r = rig_with(None, true);
        r.key(b"a", ms(1));
        let turn = r.tick(s(5));
        assert!(
            text(&turn).contains(&format!("shld: {LATE_TYPED}{tail}\r\n")),
            "{}",
            text(&turn)
        );
        // an answer out of order
        let mut r = rig_with(None, true);
        r.key(b"x", ms(1));
        let rdy = r.rdy();
        r.out(&rdy, ms(2));
        r.tick(s(8));
        assert_eq!(
            r.h.next(&Ending::Signal(9), || true),
            Next::PlainSession(format!(
                "shld: the host did not confirm the start in time, opening a plain session without prompt and colours{tail}"
            ))
        );
        // the host did not accept the command
        let r = rig_with(None, true);
        assert_eq!(
            r.h.next(&Ending::Exit(255), || true),
            Next::PlainSession(format!(
                "shld: the host did not accept the start command, opening a plain session without prompt and colours{tail}"
            ))
        );
        // Null control: without `--tmux` the same lines have no tail.
        let r = rig_with(None, false);
        assert_eq!(
            r.h.next(&Ending::Exit(255), || true),
            Next::PlainSession(
                "shld: the host did not accept the start command, opening a plain session without prompt and colours"
                    .to_string()
            )
        );
        let mut r = rig_with(None, false);
        let no = r.no("bash");
        assert!(!text(&r.out(&no, ms(1))).contains("tmux"));
    }

    // --- the rest

    #[test]
    fn a_closed_handshake_shows_and_sends_nothing_more() {
        let mut r = rig(None);
        r.key(b"x", ms(1));
        let rdy = r.rdy();
        r.out(&rdy, ms(2));
        assert!(r.tick(s(8)).close);
        assert_eq!(r.out(b"Killed by signal 9.", s(9)), Turn::default());
        assert_eq!(r.key(b"y", s(9)), Turn::default());
        assert_eq!(r.tick(s(20)), Turn::default());
    }

    #[test]
    fn the_hook_that_passes_everything_changes_nothing() {
        let mut p = Passthrough;
        let mut turn = Turn::default();
        let data = b"a\x01SHD:x:RDY\x01\x1b]7711;y;UP\x07\x03";
        p.output(data, Instant::now(), &mut turn);
        p.input(data, Instant::now(), &mut turn);
        assert_eq!(turn.terminal, data);
        assert_eq!(turn.host, data);
        assert!(!turn.close && p.deadline().is_none());
    }

    // --- shsu: the request, the word, the payload

    fn b2(n: u8) -> String {
        format!("{n:02x}").repeat(16)
    }

    impl Rig {
        fn req(&self, id: &str) -> Vec<u8> {
            format!("\x1b]7711;{};REQ;{id}\x07", self.mark).into_bytes()
        }

        fn end(&self, id: &str) -> Vec<u8> {
            format!("\x1b]7711;{};END;{id}\x07", self.mark).into_bytes()
        }

        fn srdy(&self, id: &str) -> Vec<u8> {
            format!("\x01SHD:{id}:RDY\x01").into_bytes()
        }

        fn sok(&self, id: &str, word: &str) -> Vec<u8> {
            format!("\x01SHD:{id}:OK:{word}\x01").into_bytes()
        }

        fn sack(&self, id: &str, n: impl std::fmt::Display) -> Vec<u8> {
            format!("\x01SHD:{id}:ACK:{n}\x01").into_bytes()
        }
    }

    /// The first shell is up (no typing); nothing is requested yet.
    fn up_rig() -> Rig {
        let mut r = rig(None);
        r.handshake();
        let up = r.up();
        r.out(&up, ms(300));
        r
    }

    /// A request, `b2(1)`, opened at 1 s.
    fn requested() -> Rig {
        let mut r = up_rig();
        let req = r.req(&b2(1));
        assert_eq!(r.out(&req, s(1)), Turn::default());
        r
    }

    /// `requested`, and `RDY` at 2 s: the word is out, the keyboard is held.
    fn worded() -> Rig {
        let mut r = requested();
        let rdy = r.srdy(&b2(1));
        assert_eq!(r.out(&rdy, s(2)).host, sent_word());
        r
    }

    /// `worded`, and `OK` at 2.2 s: the payload is out.
    fn sent() -> Rig {
        let mut r = worded();
        let ok = r.sok(&b2(1), WORD);
        assert_eq!(r.out(&ok, s(2) + ms(200)).host, PAYLOAD);
        r
    }

    fn stage(r: &Rig) -> &'static str {
        match r.h.sudo.as_ref().map(|x| &x.stage) {
            None => "none",
            Some(Stage::Open) => "open",
            Some(Stage::Word(..)) => "word",
            Some(Stage::Sent(_)) => "sent",
            Some(Stage::Closed) => "closed",
        }
    }

    const FAIL_LINE: &str =
        "shld: unexpected ready signal, nothing was sent to it: press Ctrl-C and start shsu again";

    #[test]
    fn a_request_counts_only_after_up() {
        let mut r = rig(None);
        r.handshake();
        let req = r.req(&b2(1));
        // Before `UP` the mark is kept from the terminal and means nothing: the `RDY` under its identifier is no mark.
        assert_eq!(r.out(&req, s(1)), Turn::default());
        let rdy = r.srdy(&b2(1));
        let turn = r.out(&rdy, s(2));
        assert!(turn.host.is_empty());
        assert_eq!(stage(&r), "none");
        // Null control: the same after `UP` opens a request and the `RDY` is answered.
        let mut r = requested();
        assert_eq!(stage(&r), "open");
        let rdy = r.srdy(&b2(1));
        assert_eq!(r.out(&rdy, s(2)).host, sent_word());
        // `UP` counts only after `ACK`: before it, nothing.
        let mut r = rig(None);
        let up = r.up();
        r.out(&up, ms(50));
        let req = r.req(&b2(1));
        r.out(&req, ms(60));
        assert_eq!(stage(&r), "none");
    }

    #[test]
    fn the_whole_run_the_word_first_then_the_payload_then_the_keys_in_their_order() {
        let mut r = requested();
        // The password goes to the host as it is, until `RDY`.
        assert_eq!(r.key(b"secret\r", s(1) + ms(500)).host, b"secret\r");
        let rdy = r.srdy(&b2(1));
        let turn = r.out(&rdy, s(2));
        assert_eq!(turn.host, sent_word());
        assert!(turn.terminal.is_empty() && !turn.close);
        assert_eq!(r.key(b"ls", s(2) + ms(100)), Turn::default());
        assert_eq!(r.key(b"\r", s(2) + ms(110)), Turn::default());
        let ok = r.sok(&b2(1), WORD);
        let turn = r.out(&ok, s(2) + ms(200));
        assert_eq!(turn.host, PAYLOAD);
        assert_eq!(r.key(b"!", s(2) + ms(210)), Turn::default());
        let ack = r.sack(&b2(1), LEN);
        let turn = r.out(&ack, s(2) + ms(300));
        assert_eq!(turn.host, b"ls\r!");
        assert!(turn.terminal.is_empty());
        assert_eq!(stage(&r), "closed");
        assert_eq!(r.key(b"x", s(3)).host, b"x");
        assert!(r.h.held.is_empty());
        assert_eq!(r.h.deadline(), None);
    }

    #[test]
    fn the_payload_goes_only_with_the_word_that_was_sent_and_the_word_is_never_the_payload() {
        let mut r = worded();
        for wrong in [
            &b2(7),
            "0123456789abcdef0123456789abcdee",
            "0123456789ABCDEF0123456789ABCDEF",
        ] {
            let ok = r.sok(&b2(1), wrong);
            let turn = r.out(&ok, s(2) + ms(100));
            assert!(turn.host.is_empty(), "{wrong}");
            assert_eq!(stage(&r), "word");
        }
        // The right word under another identifier: not for this request.
        let ok = r.sok(&b2(2), WORD);
        assert!(r.out(&ok, s(2) + ms(150)).host.is_empty());
        let ok = r.sok(&b2(1), &WORD[..31]);
        assert!(r.out(&ok, s(2) + ms(160)).host.is_empty());
        // A word of 33 characters (the right one and one more) and one that is the right one twice.
        let ok = r.sok(&b2(1), &format!("{WORD}0"));
        assert!(r.out(&ok, s(2) + ms(162)).host.is_empty());
        let ok = r.sok(&b2(1), &format!("{WORD}{WORD}"));
        assert!(r.out(&ok, s(2) + ms(164)).host.is_empty());
        // The word with the `%` that the tool sent: the shell cuts it off, so it is not part of the answer.
        let ok = r.sok(&b2(1), &format!("{WORD}%"));
        assert!(r.out(&ok, s(2) + ms(166)).host.is_empty());
        // A word that came in two reads, cut in the middle, is the word once the rest is there (null control: the
        // first half alone is nothing).
        let ok = r.sok(&b2(1), WORD);
        let (first, rest) = ok.split_at(20);
        assert!(r.out(first, s(2) + ms(170)).host.is_empty());
        assert_eq!(stage(&r), "word");
        assert_eq!(r.out(rest, s(2) + ms(171)).host, PAYLOAD);
        assert_eq!(stage(&r), "sent");
        let mut r = worded();
        // Null control: the right word.
        let ok = r.sok(&b2(1), WORD);
        assert_eq!(r.out(&ok, s(2) + ms(200)).host, PAYLOAD);
        // A second `OK` does not send it again.
        assert!(r.out(&ok, s(2) + ms(210)).host.is_empty());
    }

    #[test]
    fn rdy_counts_once_per_request_and_only_with_the_identifier_of_the_request() {
        let mut r = requested();
        for id in [b2(2), "b1".repeat(15) + "b2"] {
            let rdy = r.srdy(&id);
            let turn = r.out(&rdy, s(2));
            assert!(turn.host.is_empty(), "{id}");
            let mut shown = turn.terminal;
            shown.extend_from_slice(&r.tick(s(2) + ms(60)).terminal);
            assert_eq!(shown, rdy, "not a mark: it is shown as it came");
        }
        let rdy = r.srdy(&b2(1));
        assert_eq!(r.out(&rdy, s(2)).host, sent_word());
        // Null control: the second one of the same request sends nothing, in any stage after the first.
        assert_eq!(r.out(&rdy, s(2) + ms(1)), Turn::default());
        let ok = r.sok(&b2(1), WORD);
        r.out(&ok, s(2) + ms(2));
        assert_eq!(r.out(&rdy, s(2) + ms(3)), Turn::default());
        let ack = r.sack(&b2(1), LEN);
        r.out(&ack, s(2) + ms(4));
        assert_eq!(r.out(&rdy, s(2) + ms(5)), Turn::default());
    }

    #[test]
    fn rdy_without_a_request_after_a_wrong_mark_and_after_end_sends_nothing() {
        // Without a request the identifier is not known: the bytes are text.
        let mut r = up_rig();
        let rdy = r.srdy(&b2(1));
        let turn = r.out(&rdy, s(2));
        assert!(turn.host.is_empty());
        let mut shown = turn.terminal;
        shown.extend_from_slice(&r.tick(s(2) + ms(60)).terminal);
        assert_eq!(shown, rdy);
        // `REQ` under a wrong `M` is no mark: it is shown, and no request is open.
        let wrong = format!("\x1b]7711;{};REQ;{}\x07", b2(9), b2(1)).into_bytes();
        let turn = r.out(&wrong, s(3));
        assert_eq!(turn.terminal, wrong);
        assert_eq!(stage(&r), "none");
        let turn = r.out(&rdy, s(4));
        assert!(turn.host.is_empty());
        // After `END`.
        let mut r = requested();
        let end = r.end(&b2(1));
        assert_eq!(r.out(&end, s(2)), Turn::default());
        assert_eq!(stage(&r), "closed");
        let rdy = r.srdy(&b2(1));
        let turn = r.out(&rdy, s(3));
        assert!(turn.host.is_empty() && turn.terminal.is_empty());
        // Null control: without `END` the same `RDY` is answered.
        let mut r = requested();
        assert_eq!(r.out(&rdy, s(3)).host, sent_word());
    }

    #[test]
    fn a_request_lives_for_120_s_and_rdy_after_that_sends_nothing() {
        let mut r = requested();
        let rdy = r.srdy(&b2(1));
        let late = s(1) + s(120);
        let turn = r.out(&rdy, late);
        assert!(turn.host.is_empty() && turn.terminal.is_empty());
        assert_eq!(stage(&r), "open");
        assert_eq!(r.key(b"x", late).host, b"x", "the keyboard was never held");
        // Null control: one millisecond earlier it is answered.
        let mut r = requested();
        let turn = r.out(&rdy, late - ms(1));
        assert_eq!(turn.host, sent_word());
    }

    #[test]
    fn a_new_request_replaces_the_old_one_and_what_the_old_one_held() {
        let mut r = requested();
        let req = r.req(&b2(2));
        r.out(&req, s(5));
        // The old identifier is not known any more.
        let old = r.srdy(&b2(1));
        let turn = r.out(&old, s(6));
        assert!(turn.host.is_empty());
        // The new one counts, and its 120 s start at its `REQ`.
        let new = r.srdy(&b2(2));
        assert_eq!(r.out(&new, s(6)).host, sent_word());
        // A request that is half done: replaced, the held keys are thrown away and the keyboard is free.
        r.key(b"abc", s(6) + ms(10));
        let req = r.req(&b2(3));
        assert_eq!(r.out(&req, s(7)), Turn::default());
        assert!(r.h.held.is_empty());
        assert_eq!(r.key(b"d", s(7) + ms(1)).host, b"d");
        assert_eq!(stage(&r), "open");
        let new = r.srdy(&b2(3));
        assert_eq!(r.out(&new, s(8)).host, sent_word());
        // Its time starts again.
        let mut r = requested();
        let req = r.req(&b2(2));
        r.out(&req, s(100));
        let new = r.srdy(&b2(2));
        assert_eq!(r.out(&new, s(100) + s(119)).host, sent_word());
    }

    #[test]
    fn end_closes_the_request_drops_what_was_held_and_clears_the_prompt_with_ctrl_u() {
        // What is held may be a password with its Enter (the `RDY` was a fake and `sudo` ended by its own time limit):
        // it must reach neither the prompt nor its history. The word, or the payload, may stand in the input queue.
        for (name, mut r, from) in [("Word", worded(), s(2)), ("Sent", sent(), s(2) + ms(200))] {
            r.key(b"hunter2\r", from + ms(50));
            let end = r.end(&b2(1));
            let turn = r.out(&end, from + ms(60));
            assert_eq!(
                turn.host,
                [0x15],
                "{name}: Ctrl-U only, nothing that was held"
            );
            assert!(turn.terminal.is_empty(), "{name}");
            assert_eq!(stage(&r), "closed", "{name}");
            assert!(r.h.held.is_empty(), "{name}");
            assert_eq!(r.key(b"x", from + s(1)).host, b"x", "{name}");
            // A late `OK` and `ACK` do nothing and are not shown.
            let ok = r.sok(&b2(1), WORD);
            assert_eq!(r.out(&ok, from + s(2)), Turn::default(), "{name}");
            let ack = r.sack(&b2(1), LEN);
            assert_eq!(r.out(&ack, from + s(2)), Turn::default(), "{name}");
        }
        // Null control: while the request is only open nothing is held and `END` sends nothing, not even Ctrl-U.
        let mut r = requested();
        assert_eq!(r.key(b"ls\r", s(1) + ms(50)).host, b"ls\r");
        let end = r.end(&b2(1));
        assert_eq!(r.out(&end, s(1) + ms(60)), Turn::default());
        // `END` without a request is nothing.
        let mut r = up_rig();
        let end = r.end(&b2(1));
        assert_eq!(r.out(&end, s(1)), Turn::default());
        assert_eq!(stage(&r), "none");
    }

    #[test]
    fn no_ok_in_5_s_or_no_ack_in_5_s_drops_what_is_held_sends_ctrl_u_and_says_so() {
        for (name, mut r, from) in [
            ("no OK", worded(), s(2)),
            ("no ACK", sent(), s(2) + ms(200)),
        ] {
            r.key(b"abc\r", from + ms(10));
            assert_eq!(r.h.deadline(), Some(r.at(from + s(5))), "{name}");
            let turn = r.tick(from + s(5) - ms(1));
            assert_eq!(turn, Turn::default(), "{name}: not yet");
            let turn = r.tick(from + s(5));
            assert_eq!(
                turn.host,
                [0x15],
                "{name}: Ctrl-U only: the Enter was dropped"
            );
            assert_eq!(text(&turn), format!("\r\n{FAIL_LINE}\r\n"), "{name}");
            assert!(!turn.close, "{name}: the session stays");
            assert_eq!(stage(&r), "closed", "{name}");
            assert!(r.h.held.is_empty(), "{name}");
            assert_eq!(r.h.deadline(), None, "{name}");
            // The keyboard is free again.
            assert_eq!(r.key(b"x", from + s(6)).host, b"x", "{name}");
            // Ticking again says nothing more.
            assert_eq!(r.tick(from + s(9)), Turn::default(), "{name}");
        }
    }

    #[test]
    fn a_late_right_ack_or_ok_or_rdy_after_the_failure_is_not_shown_and_does_nothing() {
        let mut r = sent();
        r.tick(s(8));
        assert_eq!(stage(&r), "closed");
        let ack = r.sack(&b2(1), LEN);
        assert_eq!(r.out(&ack, s(9)), Turn::default());
        let ok = r.sok(&b2(1), WORD);
        assert_eq!(r.out(&ok, s(9)), Turn::default());
        let rdy = r.srdy(&b2(1));
        assert_eq!(r.out(&rdy, s(9)), Turn::default());
        assert_eq!(r.key(b"y", s(10)).host, b"y");
        // Null control: the same `ACK` in time closes the request without a word.
        let mut r = sent();
        let turn = r.out(&ack, s(4));
        assert_eq!(stage(&r), "closed");
        assert!(turn.terminal.is_empty());
    }

    #[test]
    fn an_ack_with_a_wrong_length_does_not_count_and_the_5_s_end_the_request() {
        for n in [LEN - 1, LEN + 1, 0, 100_000] {
            let mut r = sent();
            r.key(b"k", s(2) + ms(300));
            let ack = r.sack(&b2(1), n);
            let turn = r.out(&ack, s(2) + ms(400));
            assert_eq!(
                turn,
                Turn::default(),
                "{n}: kept from the terminal, nothing else"
            );
            assert_eq!(stage(&r), "sent");
            assert_eq!(r.h.held, b"k");
            let turn = r.tick(s(2) + ms(200) + s(5));
            assert_eq!(turn.host, [0x15], "{n}");
            assert!(text(&turn).contains(FAIL_LINE), "{n}");
        }
        // A number that is no number is no ACK either.
        let mut r = sent();
        for body in ["ACK:", "ACK:x", "ACK:05", "ACK:1234567890"] {
            let mark = format!("\x01SHD:{}:{body}\x01", b2(1)).into_bytes();
            assert_eq!(r.out(&mark, s(3)), Turn::default(), "{body}");
            assert_eq!(stage(&r), "sent", "{body}");
        }
    }

    #[test]
    fn ctrl_c_while_the_keyboard_is_held_drops_it_goes_through_at_once_and_ends_the_request() {
        for (name, mut r, from) in [
            ("after RDY", worded(), s(2)),
            ("after OK", sent(), s(2) + ms(200)),
        ] {
            r.key(b"abc", from + ms(10));
            let turn = r.key(b"de\x03fg", from + ms(20));
            assert_eq!(
                turn.host, b"\x03fg",
                "{name}: what was held and what came before it is gone"
            );
            assert!(turn.terminal.is_empty(), "{name}");
            assert_eq!(stage(&r), "closed", "{name}");
            assert!(r.h.held.is_empty(), "{name}");
            assert_eq!(r.key(b"x", from + ms(30)).host, b"x", "{name}");
            // Nothing happens at the end of the time, and a late answer does nothing.
            assert_eq!(r.tick(from + s(9)), Turn::default(), "{name}");
            let ack = r.sack(&b2(1), LEN);
            assert_eq!(r.out(&ack, from + s(9)), Turn::default(), "{name}");
        }
        // Null control: at the password prompt (no `RDY` yet) a Ctrl-C is only passed on and the request stays open.
        let mut r = requested();
        assert_eq!(r.key(b"\x03", s(1) + ms(500)).host, b"\x03");
        assert_eq!(stage(&r), "open");
        let rdy = r.srdy(&b2(1));
        assert_eq!(r.out(&rdy, s(2)).host, sent_word());
        // A Ctrl-C while the first shell is held is still the old case (`cancel`): the machine is not confused.
        let mut r = rig(None);
        r.key(b"a", ms(1));
        assert_eq!(r.key(b"\x03", ms(2)).host, b"\x03");
    }

    #[test]
    fn more_than_64_kb_typed_while_the_shell_starts_is_dropped_with_one_message() {
        let mut r = worded();
        let big = vec![b'k'; 65 * 1024];
        let turn = r.key(&big, s(2) + ms(10));
        assert_eq!(r.h.held.len(), HOLD_LIMIT);
        assert!(text(&turn).contains("more than 64 KB"));
        assert!(
            text(&r.key(b"zz", s(2) + ms(20))).is_empty(),
            "one message only"
        );
        let ok = r.sok(&b2(1), WORD);
        r.out(&ok, s(2) + ms(100));
        let ack = r.sack(&b2(1), LEN);
        let turn = r.out(&ack, s(2) + ms(200));
        assert_eq!(turn.host.len(), HOLD_LIMIT);
        assert!(r.h.held.is_empty());
        // The message comes again in the next request.
        let req = r.req(&b2(2));
        r.out(&req, s(5));
        let rdy = r.srdy(&b2(2));
        r.out(&rdy, s(6));
        assert!(text(&r.key(&big, s(6) + ms(10))).contains("more than 64 KB"));
    }

    #[test]
    fn wipe_overwrites_every_byte_and_counts_the_ones_that_were_not_zero() {
        let mut bytes = *b"\x01\x02\x00\xffhunter2\x00";
        assert_eq!(wipe(&mut bytes), 10);
        assert_eq!(bytes, [0; 12]);
        let mut none: [u8; 0] = [];
        assert_eq!(wipe(&mut none), 0);
        // Null control: a slice that is all zeros has nothing to wipe.
        assert_eq!(wipe(&mut [0; 5]), 0);
    }

    /// The keys that were held come to the host or are thrown away: on every way out the buffer is wiped, and the count
    /// of the bytes that the wipe changed is the count of the bytes that were held. (The capacity of a `Vec` after
    /// `clear()` cannot be read without `unsafe`, so the wipe says what it did.)
    #[test]
    fn what_is_held_is_wiped_on_every_way_out_and_not_before() {
        let held = b"hunter2";
        type Way = (&'static str, fn() -> Rig);
        let ways: [Way; 7] = [
            ("the 5 s end of the first shell", || {
                let mut r = rig(None);
                r.key(b"hunter2", ms(1));
                let rdy = r.rdy();
                r.out(&rdy, ms(2));
                r.tick(s(8));
                r
            }),
            ("sent to the host", || {
                let mut r = rig(None);
                r.key(b"hunter2", ms(1));
                let rdy = r.rdy();
                r.out(&rdy, ms(2));
                let ack = r.ack(LEN);
                r.out(&ack, ms(3));
                r
            }),
            ("Ctrl-C in the first shell", || {
                let mut r = rig(None);
                r.key(b"hunter2", ms(1));
                r.key(b"\x03", ms(2));
                r
            }),
            ("a new request", || {
                let mut r = worded();
                r.key(b"hunter2", s(3));
                let new = r.req(&b2(2));
                r.out(&new, s(6));
                r
            }),
            ("the end of a request", || {
                let mut r = worded();
                r.key(b"hunter2", s(3));
                let end = r.end(&b2(1));
                r.out(&end, s(4));
                r
            }),
            ("no answer in 5 s to a request", || {
                let mut r = sent();
                r.key(b"hunter2", s(3));
                r.tick(s(8));
                r
            }),
            ("Ctrl-C in a request", || {
                let mut r = worded();
                r.key(b"hunter2", s(3));
                r.key(b"\x03", s(4));
                r
            }),
        ];
        for (way, run) in ways {
            let r = run();
            assert_eq!(r.h.wiped, held.len(), "{way}");
            assert!(r.h.held.is_empty(), "{way}");
        }
        // Null control: while the keys are only held, nothing was wiped.
        let mut r = sent();
        r.key(held, s(3));
        assert_eq!((r.h.wiped, r.h.held.as_slice()), (0, held.as_slice()));
    }

    #[test]
    fn every_mark_of_shsu_split_at_every_byte_is_seen_once_and_never_shown() {
        for kind in ["req", "rdy", "ok", "ack", "end"] {
            let probe = requested();
            let len = match kind {
                "req" => probe.req(&b2(2)),
                "rdy" => probe.srdy(&b2(1)),
                "ok" => probe.sok(&b2(1), WORD),
                "ack" => probe.ack(LEN),
                _ => probe.end(&b2(1)),
            }
            .len();
            for at in 0..=len {
                let mut r = match kind {
                    "ok" => worded(),
                    "ack" => sent(),
                    _ => requested(),
                };
                let mark = match kind {
                    "req" => r.req(&b2(2)),
                    "rdy" => r.srdy(&b2(1)),
                    "ok" => r.sok(&b2(1), WORD),
                    "ack" => r.sack(&b2(1), LEN),
                    _ => r.end(&b2(1)),
                };
                let base = if kind == "ok" || kind == "ack" {
                    s(3)
                } else {
                    s(2)
                };
                let mut data = b"ab".to_vec();
                data.extend_from_slice(&mark);
                data.extend_from_slice(b"cd");
                let (first, second) = data.split_at(2 + at);
                let mut shown = Vec::new();
                let mut host = Vec::new();
                for (chunk, when) in [(first, base + ms(10)), (second, base + ms(20))] {
                    let turn = r.out(chunk, when);
                    shown.extend_from_slice(&turn.terminal);
                    host.extend_from_slice(&turn.host);
                }
                let shown = String::from_utf8_lossy(&shown).into_owned();
                assert_eq!(shown, "abcd", "{kind} at {at}");
                match kind {
                    "rdy" => assert_eq!(host, sent_word(), "{kind} at {at}"),
                    "ok" => assert_eq!(host, PAYLOAD, "{kind} at {at}"),
                    _ => assert!(host.is_empty(), "{kind} at {at}"),
                }
                let after = match kind {
                    "req" => "open",
                    "rdy" => "word",
                    "ok" => "sent",
                    _ => "closed",
                };
                assert_eq!(stage(&r), after, "{kind} at {at}");
            }
        }
    }

    #[test]
    fn marks_of_shsu_are_found_between_other_output_and_other_marks() {
        let mut r = requested();
        let mut data = b"x\x1b[31mred\x1b[0m".to_vec();
        data.extend_from_slice(&r.srdy(&b2(1)));
        data.extend_from_slice(b"\x01SHD:other:RDY\x01 y");
        let turn = r.out(&data, s(2));
        assert_eq!(turn.host, sent_word());
        assert_eq!(
            text(&turn),
            "x\u{1b}[31mred\u{1b}[0m\u{1}SHD:other:RDY\u{1} y"
        );
        // The start of a mark at the end of a read is held back for at most 50 ms: the `B2` form too.
        let mut r = requested();
        let rdy = r.srdy(&b2(1));
        let (a, b) = rdy.split_at(10);
        assert!(r.out(a, s(2)).terminal.is_empty());
        assert_eq!(r.h.marks.deadline(), Some(r.at(s(2) + ms(50))));
        assert_eq!(r.out(b, s(2) + ms(10)).host, sent_word());
        assert!(r.h.marks.deadline().is_none());
    }

    #[test]
    fn without_a_word_from_the_system_nothing_is_sent_and_the_request_is_over() {
        let mut r = requested();
        r.h.words = Box::new(|| None);
        let rdy = r.srdy(&b2(1));
        let turn = r.out(&rdy, s(2));
        assert!(turn.host.is_empty());
        assert_eq!(stage(&r), "closed");
        assert_eq!(r.key(b"x", s(2) + ms(1)).host, b"x");
    }

    #[test]
    fn every_event_in_every_state_of_a_request() {
        type Make = fn() -> Rig;
        let states: [(&str, Make); 5] = [
            ("none", up_rig),
            ("open", requested),
            ("word", worded),
            ("sent", sent),
            ("closed", || {
                let mut r = requested();
                let end = r.end(&b2(1));
                r.out(&end, s(2));
                r
            }),
        ];
        let events = ["rdy", "ok", "ok-wrong", "ack", "ack-wrong", "end", "req"];
        // (state, event) -> (what goes to the host, the stage after)
        let expected = |state: &str, event: &str| -> (Vec<u8>, &'static str) {
            let nothing = |stage| (Vec::new(), stage);
            match (state, event) {
                ("none", "req") | (_, "req") => nothing("open"),
                ("none", _) => nothing("none"),
                ("open", "rdy") => (sent_word(), "word"),
                ("open", "end") => nothing("closed"),
                ("word", "end") | ("sent", "end") => (vec![0x15], "closed"),
                ("open", _) => nothing("open"),
                ("word", "ok") => (PAYLOAD.to_vec(), "sent"),
                ("word", _) => nothing("word"),
                ("sent", "ack") => nothing("closed"),
                ("sent", _) => nothing("sent"),
                _ => nothing("closed"),
            }
        };
        for (state, make) in states {
            for event in events {
                let mut r = make();
                let mark = match event {
                    "rdy" => r.srdy(&b2(1)),
                    "ok" => r.sok(&b2(1), WORD),
                    "ok-wrong" => r.sok(&b2(1), &b2(5)),
                    "ack" => r.sack(&b2(1), LEN),
                    "ack-wrong" => r.sack(&b2(1), LEN + 1),
                    "end" => r.end(&b2(1)),
                    _ => r.req(&b2(2)),
                };
                let mut turn = r.out(&mark, s(3));
                let more = r.tick(s(3) + ms(60));
                turn.terminal.extend_from_slice(&more.terminal);
                let (host, after) = expected(state, event);
                // In `none` and `closed` the identifier is unknown or gone only for `none`: `closed` still knows it.
                let shown = if state == "none" && event != "req" && event != "end" {
                    mark.clone()
                } else {
                    Vec::new()
                };
                assert_eq!(turn.host, host, "{state} + {event}");
                assert_eq!(turn.terminal, shown, "{state} + {event}");
                assert_eq!(stage(&r), after, "{state} + {event}");
            }
        }
    }

    #[test]
    fn the_hold_of_shsu_does_not_disturb_the_first_handshake_and_a_failed_first_one_has_no_requests()
     {
        // A first handshake that failed (case d) closes everything: no request counts.
        let mut r = rig(None);
        r.key(b"x", ms(1));
        let rdy = r.rdy();
        r.out(&rdy, ms(2));
        assert!(r.tick(s(8)).close);
        let req = r.req(&b2(1));
        assert_eq!(r.out(&req, s(9)), Turn::default());
        assert_eq!(stage(&r), "none");
    }

    // --- the marks of the timeline

    use crate::record::event::{Cmd, Event as Rec, StartSource, TextSource};

    type Taken = Vec<(SystemTime, Rec)>;

    impl Rig {
        /// `ESC ] 133 ; <letter> ; <M> ; <body> BEL`
        /// A mark of the login shell.
        fn m(&self, letter: char, body: &str) -> Vec<u8> {
            self.m_in("", letter, body)
        }

        /// A mark of the shell `shell` (empty: the login shell, else the `B2` of its request).
        fn m_in(&self, shell: &str, letter: char, body: &str) -> Vec<u8> {
            format!("\x1b]133;{letter};{};{shell};{body}\x07", self.mark).into_bytes()
        }

        /// What the prompt of the rc prints: `D`, `A`, `B` and the visible prompt.
        fn prompt(&self, seq: u64, hist: u64, status: u8, dir: &str) -> Vec<u8> {
            self.prompt_in("", seq, hist, status, dir)
        }

        fn prompt_in(&self, shell: &str, seq: u64, hist: u64, status: u8, dir: &str) -> Vec<u8> {
            let mut out = self.m_in(shell, 'D', &format!("{seq};{status};{dir}"));
            out.extend(self.m_in(shell, 'A', &format!("{seq};{hist}")));
            out.extend(self.m_in(shell, 'B', &seq.to_string()));
            out.extend_from_slice(b"$ ");
            out
        }

        fn events(&mut self) -> Taken {
            self.h.take_events()
        }
    }

    fn commands_of(events: &Taken) -> Vec<&Cmd> {
        events
            .iter()
            .filter_map(|(_, e)| match e {
                Rec::Cmd(c) => Some(c),
                _ => None,
            })
            .collect()
    }

    fn warnings_of(events: &Taken) -> usize {
        events
            .iter()
            .filter(|(_, e)| matches!(e, Rec::Warn(_)))
            .count()
    }

    /// One command as bash 4.4 or later shows it: the prompt, `C`, the output, the next prompt.
    fn one_command(r: &Rig) -> Vec<u8> {
        let mut data = r.prompt(1, 1, 0, "/home");
        data.extend(r.m('C', "1;1;echo\\ hi"));
        data.extend_from_slice(b"hi\r\n");
        data.extend(r.prompt(2, 2, 0, "/home"));
        data
    }

    #[test]
    fn a_valid_mark_is_taken_and_never_shown_and_gives_a_command() {
        let mut r = rig(None);
        let data = one_command(&r);
        let turn = r.out(&data, ms(10));
        assert_eq!(turn.terminal, b"$ hi\r\n$ ");
        let events = r.events();
        let cmds = commands_of(&events);
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].text.as_deref(), Some("echo hi"));
        assert_eq!(cmds[0].text_source, TextSource::History);
        assert_eq!(cmds[0].start_source, StartSource::Mark);
        assert_eq!(cmds[0].status, Some(0));
        assert_eq!(cmds[0].cwd.as_deref(), Some("/home"));
        // The place of the command is the place of its `C` in the raw stream, which starts at zero here.
        let c_at = r.prompt(1, 1, 0, "/home").len() as u64;
        assert_eq!(cmds[0].off, c_at);
        assert_eq!(warnings_of(&events), 0);
        assert_eq!(r.h.commands(), 1);
    }

    #[test]
    fn the_time_of_a_mark_and_of_the_end_of_the_output_is_on_the_clock_of_the_record() {
        let mut r = rig(None);
        // The record was made 5 s after the handshake began and its clock read 1000 s since the epoch at that moment.
        r.h = r.h.on_clock(std::time::UNIX_EPOCH + s(1000), r.t0 + s(5));
        let data = one_command(&r);
        r.out(&data, s(7));
        let events = r.events();
        let at = events
            .iter()
            .find(|(_, e)| matches!(e, Rec::Cmd(_)))
            .map(|(at, _)| *at);
        assert_eq!(at, Some(std::time::UNIX_EPOCH + s(1002)));
        // What is open at the end gets its time from the same clock.
        r.out(&r.m('C', "2;2;sleep\\ 9"), s(8));
        let (ended, _) = r.h.finish(0, r.t0 + s(9));
        let at = ended
            .iter()
            .find(|(_, e)| matches!(e, Rec::Cmd(_)))
            .map(|(at, _)| *at);
        assert_eq!(at, Some(std::time::UNIX_EPOCH + s(1004)));
    }

    #[test]
    fn every_mark_of_the_timeline_split_at_every_byte_is_taken_once_and_never_shown() {
        let mut r = rig(None);
        let data = one_command(&r);
        let whole = r.out(&data, ms(10)).terminal;
        let want = r.events();
        for at in 0..=data.len() {
            // Each rig has an identifier of its own: the data is built with it.
            let mut r2 = rig(None);
            let data = one_command(&r2);
            let (first, second) = data.split_at(at);
            let mut shown = r2.out(first, ms(10)).terminal;
            shown.extend(r2.out(second, ms(10)).terminal);
            assert_eq!(shown, whole, "split at {at}");
            let got = r2.events();
            assert_eq!(got.len(), want.len(), "split at {at}");
            let (a, b) = (commands_of(&got), commands_of(&want));
            assert_eq!(a[0], b[0], "split at {at}");
        }
    }

    #[test]
    fn a_mark_without_the_identifier_or_with_another_is_ordinary_output_in_every_split() {
        let other = Id::random().unwrap();
        let wrong = |r: &Rig| {
            vec![
                // no identifier
                b"\x1b]133;A;1;1\x07".to_vec(),
                b"\x1b]133;D;0;/x\x07".to_vec(),
                // another identifier
                format!("\x1b]133;A;{};;1;1\x07", other.as_str()).into_bytes(),
                // a letter that is not ours, and the right identifier
                format!("\x1b]133;L;{};1\x07", r.mark).into_bytes(),
                // the identifier of the handshake
                format!("\x1b]133;A;{};;1;1\x07", r.ready).into_bytes(),
                // the other kind with the wrong identifier
                format!("\x1b]7711;{};CONN;1.2.3.4 1 5.6.7.8 2\x07", other.as_str()).into_bytes(),
            ]
        };
        for n in 0..wrong(&rig(None)).len() {
            for at in 0..=wrong(&rig(None))[n].len() {
                let mut r = rig(None);
                let mark = wrong(&r)[n].clone();
                let mut data = b"ab".to_vec();
                data.extend_from_slice(&mark);
                data.extend_from_slice(b"cd");
                let (first, second) = data.split_at(2 + at);
                let mut shown = r.out(first, ms(10)).terminal;
                shown.extend(r.tick(ms(200)).terminal);
                shown.extend(r.out(second, ms(210)).terminal);
                shown.extend(r.tick(ms(400)).terminal);
                assert_eq!(shown, data, "{mark:?} at {at}");
                assert!(r.events().is_empty());
            }
        }
        // Null control: the same with the right identifier is taken.
        let mut r = rig(None);
        let mark = r.m('B', "1");
        let mut data = b"ab".to_vec();
        data.extend_from_slice(&mark);
        data.extend_from_slice(b"cd");
        assert_eq!(r.out(&data, ms(1)).terminal, b"abcd");
    }

    #[test]
    fn a_mark_with_fields_that_do_not_fit_is_kept_from_the_terminal_and_warns() {
        for body in [
            ("A", "x;1"),
            ("A", "1;1;1"),
            ("C", "1;1"),
            ("D", "1;999;/"),
            ("B", ""),
            ("D", "1;0;a b"),
        ] {
            let mut r = rig(None);
            let data = r.m(body.0.chars().next().unwrap(), body.1);
            let turn = r.out(&data, ms(1));
            assert!(turn.terminal.is_empty(), "{body:?}");
            let events = r.events();
            assert_eq!((events.len(), warnings_of(&events)), (1, 1), "{body:?}");
        }
    }

    #[test]
    fn the_place_of_a_mark_is_its_place_in_the_raw_stream_even_cut_by_a_read() {
        let mut r = rig(None);
        let c = r.m('C', "1;1;ls");
        let mut first = r.prompt(1, 1, 0, "/");
        let c_at = 5000 + first.len() as u64;
        r.h.at_offset(5000);
        // The first read ends inside the `C`.
        first.extend_from_slice(&c[..7]);
        r.out(&first, ms(1));
        let mut second = c[7..].to_vec();
        second.extend(r.prompt(2, 2, 0, "/"));
        let place = 5000 + first.len() as u64;
        r.h.at_offset(place);
        r.out(&second, ms(2));
        let events = r.events();
        let cmds = commands_of(&events);
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].off, c_at);
        // The length reaches to the `D` that ended the command.
        assert_eq!(cmds[0].len, c.len() as u64);
        // Without `at_offset` the handshake counts the bytes it was given.
        let mut r = rig(None);
        let mut data = r.prompt(1, 1, 0, "/");
        let c_at = data.len() as u64;
        data.extend(r.m('C', "1;1;ls"));
        data.extend(r.prompt(2, 2, 0, "/"));
        r.out(&data[..10], ms(1));
        r.out(&data[10..], ms(2));
        let events = r.events();
        assert_eq!(commands_of(&events)[0].off, c_at);
    }

    #[test]
    fn the_whole_session_played_again_with_the_right_identifier_changes_nothing() {
        let mut r = rig(None);
        let session = one_command(&r);
        r.out(&session, ms(1));
        let before = r.events();
        assert_eq!(commands_of(&before).len(), 1);
        // The host prints a copy of the session (a `script` file, a `tmux` log): the old numbers are not taken.
        let turn = r.out(&session, ms(2));
        assert_eq!(turn.terminal, b"$ hi\r\n$ ");
        let after = r.events();
        assert_eq!(commands_of(&after).len(), 0);
        assert!(warnings_of(&after) >= 1);
        // The session goes on with the next number, as if nothing had happened.
        let mut next = r.m('C', "2;2;id");
        next.extend(r.prompt(3, 3, 0, "/home"));
        r.out(&next, ms(3));
        let events = r.events();
        let cmds = commands_of(&events);
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].text.as_deref(), Some("id"));
    }

    #[test]
    fn a_long_mark_in_small_reads_costs_no_more_than_in_one_read() {
        // The events and the terminal output of a mark of `size` bytes that comes in reads of `read` bytes, and how the
        // cost of one read changes from the start of the mark to its end: the median of the first quarter of the
        // batches of 256 reads, and of the last quarter. A run that looks at the whole mark again on each read costs
        // more per read the longer the mark is. The time is the processor time of the thread, so that neither a stop
        // of the process (a container with a quarter of a CPU stops it for whole periods) nor other load on the
        // machine moves it.
        let feed = |size: usize, read: usize| {
            let mut r = rig(None);
            let mut data = r.prompt(1, 1, 0, "/");
            data.extend(r.m('C', &format!("1;1;{}", "a".repeat(size))));
            data.extend(r.prompt(2, 2, 0, "/"));
            let mut shown = Vec::new();
            let mut batches = Vec::new();
            // The processor time of this thread, not the wall clock: other processes on the machine do not count (as in
            // `text::growth`).
            let mut started = crate::pty::sys::thread_cpu_micros();
            for (i, chunk) in data.chunks(read).enumerate() {
                shown.extend(r.out(chunk, ms(i as u64 % 1000)).terminal);
                if i % 256 == 255 {
                    let now = crate::pty::sys::thread_cpu_micros();
                    batches.push((now - started) as f64 * 1e-6);
                    started = now;
                }
            }
            let median = |part: &[f64]| {
                let mut part = part.to_vec();
                part.sort_by(f64::total_cmp);
                part.get(part.len() / 2).copied().unwrap_or(0.0)
            };
            let quarter = (batches.len() / 4).max(1);
            let first = median(batches.get(..quarter).unwrap_or(&[]));
            let last = median(
                batches
                    .get(batches.len().saturating_sub(quarter + 1)..batches.len().saturating_sub(1))
                    .unwrap_or(&[]),
            );
            (shown, r.events(), last / first.max(1e-9), batches.len())
        };
        let (shown, events, _, _) = feed(200_000, 16);
        assert_eq!(shown, b"$ $ ");
        let cmds = commands_of(&events);
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].text.as_deref().map(str::len), Some(64 * 1024));
        assert_eq!(warnings_of(&events), 1, "the text was cut");
        // The cost of a read at the end of the mark against one at its start (reads of 16 bytes and of 1).
        for read in [16, 1] {
            let (_, _, ratio, batches) = feed(200_000, read);
            assert!(batches >= 8, "reads of {read}: only {batches} batches");
            assert!(
                ratio < 3.0,
                "reads of {read}: a read costs {ratio:.1} times as much at the end as at the start"
            );
        }
    }

    #[test]
    fn a_mark_over_272_kb_is_dropped_without_a_trace_and_the_output_after_it_is_shown() {
        let mut r = rig(None);
        let mut data = b"before ".to_vec();
        data.extend(r.m('C', &format!("1;1;{}", "a".repeat(300_000))));
        data.extend_from_slice(b"after");
        let mut shown = Vec::new();
        for chunk in data.chunks(1000) {
            shown.extend(r.out(chunk, ms(1)).terminal);
        }
        assert_eq!(shown, b"before after");
        let events = r.events();
        assert_eq!((commands_of(&events).len(), warnings_of(&events)), (0, 1));
        // Null control: a mark that fits (text of 64 KB, four times as long after `%q`) is taken.
        let mut r = rig(None);
        let text = "\\001".repeat(64 * 1024);
        let data = r.m('C', &format!("1;1;$'{text}'"));
        assert!(data.len() < MAX_MARK);
        assert!(r.out(&data, ms(1)).terminal.is_empty());
        assert_eq!(warnings_of(&r.events()), 0);
    }

    /// What a scan made of the data, one word for each piece.
    fn shape(pieces: &[Piece]) -> Vec<String> {
        pieces
            .iter()
            .map(|piece| match piece {
                Piece::Text(text) => format!("text {:?}", String::from_utf8_lossy(text)),
                Piece::Mark(source, event, at) => format!("mark {source:?} {event:?} at {at}"),
                Piece::Warn(text) => format!("warn {text}"),
            })
            .collect()
    }

    /// A call that must end: a scan that loops on its data stops the test and does not hold the run up.
    fn within<T: Send + 'static>(body: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(body());
        });
        // A scan that loops also fills the memory (about 350 MB a second): the time is short on purpose, the call itself
        // takes microseconds.
        rx.recv_timeout(Duration::from_secs(2))
            .unwrap_or_else(|_| panic!("no result within 2 s"))
    }

    #[test]
    fn two_marks_in_one_read_come_out_in_order_with_their_places() {
        let r = rig(None);
        let (ready, mark) = (r.ready.clone(), r.mark.clone());
        let (rdy, ack) = (r.rdy(), r.ack(7));
        let mut data = b"ab".to_vec();
        data.extend(&rdy);
        data.extend_from_slice(b"cde");
        data.extend(&ack);
        data.extend_from_slice(b"f");
        let now = r.t0;
        let new_marks = move || {
            Marks::new(
                &Id::parse(ready.as_bytes()).unwrap(),
                &Id::parse(mark.as_bytes()).unwrap(),
            )
        };
        let (whole, bytes) = (data.clone(), new_marks.clone());
        let pieces = within(move || shape(&bytes().scan(&whole, now, 100)));
        assert_eq!(
            pieces,
            [
                "text \"ab\"".to_string(),
                "mark Login Ready at 102".to_string(),
                "text \"cde\"".to_string(),
                format!("mark Login Ack(7) at {}", 102 + rdy.len() + 3),
                "text \"f\"".to_string(),
            ]
        );
        // The same in reads of one byte: the same marks at the same places, the text in whatever pieces.
        let (marks, text) = within(move || {
            let mut scanner = new_marks();
            let (mut marks, mut text) = (Vec::new(), Vec::new());
            for (i, byte) in data.iter().enumerate() {
                for piece in scanner.scan(&[*byte], now, 100 + i as u64) {
                    match piece {
                        Piece::Text(t) => text.extend(t),
                        Piece::Mark(_, _, at) => marks.push(at),
                        Piece::Warn(_) => panic!("no warning"),
                    }
                }
            }
            (marks, text)
        });
        assert_eq!(marks, [102, 102 + rdy.len() as u64 + 3]);
        assert_eq!(text, b"abcdef");
    }

    #[test]
    fn an_escape_inside_an_open_mark_gives_the_bytes_before_it_back_and_goes_on_at_the_escape() {
        let r = rig(None);
        let head = b"\x1b]7711;m;";
        // The escape came with the read before: it is the text that the mark gives back, and the scan goes on after it.
        let mut open = OpenMark::new(Frame::Short, head, 0, r.t0);
        assert!(matches!(open.feed(b"x"), Fed::More));
        assert!(matches!(open.feed(b"\x1b"), Fed::More));
        assert!(matches!(open.feed(b"q"), Fed::Abort(0)));
        assert_eq!(open.raw, [&head[..], b"x\x1b"].concat());
        // The escape and the next byte in one read: the scan goes on at the escape.
        let mut open = OpenMark::new(Frame::Short, head, 0, r.t0);
        assert!(matches!(open.feed(b"\x1bq"), Fed::Abort(0)));
        assert_eq!(open.raw, head);
        // The escape is inside the read: the bytes before it are text, and the scan goes on at the escape.
        let mut open = OpenMark::new(Frame::Short, head, 0, r.t0);
        assert!(matches!(open.feed(b"xy\x1bq"), Fed::Abort(2)));
        assert_eq!(open.raw, [&head[..], b"xy"].concat());
        // Null control: an escape and a backslash end the mark.
        let mut open = OpenMark::new(Frame::Short, head, 0, r.t0);
        assert!(matches!(open.feed(b"xy\x1b\\z"), Fed::Done(4)));
    }

    #[test]
    fn a_number_of_a_mark_has_one_to_18_digits_and_a_partial_mark_is_compared_to_its_last_byte() {
        for (field, want) in [
            (&b""[..], None),
            (b"0", Some(0)),
            (b"7", Some(7)),
            (b"123456789012345678", Some(123_456_789_012_345_678)),
            (b"1234567890123456789", None),
            (b"12a", None),
            (b"+1", None),
            (b"-1", None),
        ] {
            assert_eq!(number(field), want, "{field:?}");
        }
        // `P` is a line of a command that goes on; it has a number and nothing else.
        let p = mark_of(b'P', b";5").unwrap();
        assert_eq!((p.seq, p.kind), (5, Kind::More));
        assert!(mark_of(b'P', b";5;1").is_none());
        assert_eq!(mark_of(b'B', b";5").unwrap().kind, Kind::Input);
        // A start of a frame that is cut off is a partial one while it is a start of the frame, and not a mark once one
        // byte is wrong, also the last one.
        let want = b"\x1b]7711;abc;";
        for cut in 1..want.len() {
            assert!(matches!(compare(want, &want[..cut]), Compared::Partial));
            let mut wrong = want[..cut].to_vec();
            wrong[cut - 1] ^= 1;
            assert!(matches!(compare(want, &wrong), Compared::Bad), "{cut}");
        }
        assert!(matches!(compare(want, want), Compared::Full));
        let longer = [&want[..], b"body"].concat();
        assert!(matches!(compare(want, &longer), Compared::Full));
        let r = rig(None);
        let mut start = r.up();
        start.truncate(9);
        assert!(matches!(r.h.marks.find(&start), Match::Incomplete));
        start[8] ^= 1;
        assert!(matches!(r.h.marks.find(&start), Match::No));
    }

    #[test]
    fn a_body_is_64_bytes_except_for_conn_and_nomarks_and_the_shell_marks() {
        let r = rig(None);
        let short = OpenMark::new(Frame::Short, b"\x1b]7711;m;", 0, r.t0);
        assert_eq!(short.limit(b"UP"), MAX_OSC_BODY);
        assert_eq!(short.limit(b"CONN"), MAX_OSC_BODY);
        assert_eq!(short.limit(b"NOMARKS"), MAX_OSC_BODY);
        assert_eq!(short.limit(b"CONN;10.0.0.1"), MAX_MARK);
        assert_eq!(short.limit(b"NOMARKS;x"), MAX_MARK);
        // The word may be cut between the reads: what was taken counts with what is new.
        let mut taken = OpenMark::new(Frame::Short, b"\x1b]7711;m;CONN", 0, r.t0);
        taken.prefix = b"\x1b]7711;m;".len();
        assert_eq!(taken.limit(b";1.2"), MAX_MARK);
        assert_eq!(taken.limit(b"x;1.2"), MAX_OSC_BODY);
        let letter = OpenMark::new(Frame::Letter(b'C'), b"\x1b]133;C;m;", 0, r.t0);
        assert_eq!(letter.limit(b"1;1;ls"), MAX_MARK);
        // The same through a scan: a body of 65 bytes in the short frame is text, one of 200 of `CONN;` is a mark.
        let mut r = rig(None);
        let long = format!("\x1b]7711;{};{}\x07", r.mark, "x".repeat(65)).into_bytes();
        assert_eq!(r.out(&long, ms(1)).terminal, long);
        let conn = format!("\x1b]7711;{};CONN;{}\x07", r.mark, "1".repeat(200)).into_bytes();
        assert!(r.out(&conn, ms(2)).terminal.is_empty());
    }

    /// Bytes that a mark of the shell holds, as its body (a command of this text).
    fn long_mark_run(size: usize, read: usize) -> (Vec<u8>, Vec<Cmd>, usize) {
        let mut r = rig(None);
        let mut data = r.prompt(1, 1, 0, "/");
        data.extend(r.m('C', "1;1;ls"));
        data.extend_from_slice(b"before ");
        data.extend(r.prompt(2, 2, 0, "/"));
        data.extend(r.m('C', &format!("2;2;{}", "a".repeat(size))));
        data.extend_from_slice(b"after ");
        data.extend(r.prompt(3, 3, 0, "/"));
        // A normal mark after the long one: a command whose text is short.
        data.extend(r.m('C', "3;3;id"));
        data.extend_from_slice(b"out\r\n");
        data.extend(r.prompt(4, 4, 0, "/"));
        let mut shown = Vec::new();
        for chunk in data.chunks(read) {
            shown.extend(r.out(chunk, ms(1)).terminal);
        }
        let events = r.events();
        let cmds: Vec<Cmd> = commands_of(&events).into_iter().cloned().collect();
        (shown, cmds, warnings_of(&events))
    }

    #[test]
    fn a_mark_of_600_kb_in_reads_of_4_kb_and_of_one_byte_is_swallowed_to_its_limit_and_the_next_one_is_taken()
     {
        // The bytes of a mark that is too long: the first 272 KB are read, what comes after them is thrown away for
        // another 272 KB, and what is left is ordinary output again (the end of the mark among it).
        let size = 600_000;
        let swallowed = 2 * MAX_MARK;
        for read in [1, 4096] {
            let (shown, cmds, warnings) = long_mark_run(size, read);
            let text = String::from_utf8_lossy(&shown).into_owned();
            let tail = text.strip_prefix("$ before $ ").unwrap();
            // `a` is what is left of the body, then the end of the mark, the text after it and the prompts.
            let kept = tail.find(|c| c != 'a').unwrap();
            assert_eq!(&tail[kept..], "\x07after $ out\r\n$ ", "reads of {read}");
            let lost = size - kept;
            // The body starts with the shell, the number and the history number (`;1;1;`), which count for the limit
            // as well. Whole reads are taken or dropped, so the amount that is lost is exact for one byte at a time
            // and within two reads of it for the others.
            let before_the_text = ";1;1;".len();
            assert!(
                lost + before_the_text + 2 * read >= swallowed && lost <= swallowed + 2 * read,
                "reads of {read}: {lost} of {size} bytes lost, {swallowed} swallowed"
            );
            if read == 1 {
                assert_eq!(
                    lost,
                    swallowed + 1 - before_the_text,
                    "the byte that went over the limit is lost with the swallowed ones"
                );
            }
            // The mark of the command after the long one is taken, shown as nothing, and the warning is one.
            assert_eq!(warnings, 1, "reads of {read}");
            let texts: Vec<Option<&str>> = cmds.iter().map(|c| c.text.as_deref()).collect();
            // The command of the long mark is there and has no text; the one before and the one after it are whole.
            assert_eq!(texts, [Some("ls"), None, Some("id")], "reads of {read}");
        }
    }

    #[test]
    fn what_a_swallowed_mark_still_owes_is_counted_down_by_each_read_and_ends_at_the_place_it_runs_out()
     {
        let r = rig(None);
        let mut open = OpenMark::new(Frame::Letter(b'C'), b"\x1b]133;C;m;", 0, r.t0);
        open.discard = Some(10);
        // Exactly what is owed: thrown away, nothing left, the mark goes on.
        assert!(open.take(&[b'x'; 4], 7).is_none());
        assert_eq!(open.discard, Some(6));
        assert!(open.take(&[b'x'; 6], 7).is_none());
        assert_eq!(open.discard, Some(0));
        // One byte more than is owed ends it, at the place in the read where what is owed ran out.
        open.discard = Some(3);
        assert!(matches!(open.take(&[b'x'; 4], 5), Some(Fed::Abort(8))));
        open.discard = Some(0);
        assert!(matches!(open.take(b"x", 5), Some(Fed::Abort(5))));
    }

    #[test]
    fn the_time_of_an_open_mark_is_counted_on_from_the_time_it_was_found_late() {
        let mut r = rig(None);
        let mark = r.m('C', "1;1;ls");
        r.out(&mark[..mark.len() - 3], ms(10));
        let late = r.at(ms(10) + MARK_TIME);
        // Not yet: nothing happens.
        assert_eq!(r.h.marks.expire(late - ms(1)), None);
        assert!(r.h.marks.open.as_ref().unwrap().discard.is_none());
        // Late: dropped and swallowed for a while; the time of the swallowing runs from now.
        assert!(r.h.marks.expire(late).is_some());
        let open = r.h.marks.open.as_ref().unwrap();
        assert_eq!(open.discard, Some(MAX_MARK));
        assert_eq!(open.limit_at, late + MARK_TIME);
        assert_eq!(r.h.marks.expire(late + MARK_TIME - ms(1)), None);
        assert!(r.h.marks.open.is_some(), "still swallowed before the time");
        assert_eq!(r.h.marks.expire(late + MARK_TIME), None);
        assert!(r.h.marks.open.is_none(), "given up at the time");
    }

    #[test]
    fn the_handshake_counts_the_secrets_it_cut_from_the_commands() {
        let mut r = rig(None);
        assert_eq!(r.h.redactions(), 0);
        let mut data = r.prompt(1, 1, 0, "/");
        data.extend(r.m('C', "1;1;echo\\ token=abc"));
        data.extend_from_slice(b"out\r\n");
        data.extend(r.prompt(2, 2, 0, "/"));
        data.extend(r.m('C', "2;2;echo\\ password=x\\ token=y"));
        data.extend(r.prompt(3, 3, 0, "/"));
        r.out(&data, ms(10));
        let events = r.events();
        assert_eq!(commands_of(&events).len(), 2);
        assert_eq!(r.h.redactions(), 3);
    }

    #[test]
    fn a_mark_that_is_too_late_is_dropped_with_the_rest_of_it() {
        let mut r = rig(None);
        let mark = r.m('C', "1;1;ls");
        let mut turn = r.out(b"x", ms(1));
        assert_eq!(turn.terminal, b"x");
        turn = r.out(&mark[..mark.len() - 3], ms(10));
        assert!(turn.terminal.is_empty());
        assert_eq!(r.h.marks.deadline(), Some(r.at(ms(10) + MARK_TIME)));
        // Before the time nothing comes out; at the time the mark is dropped and says so.
        assert!(r.tick(ms(10) + MARK_TIME - ms(1)).terminal.is_empty());
        assert!(r.events().is_empty());
        assert!(r.tick(ms(10) + MARK_TIME).terminal.is_empty());
        assert_eq!(warnings_of(&r.events()), 1);
        // The end of it comes late: swallowed, and the output after it is shown.
        let mut late = mark[mark.len() - 3..].to_vec();
        late.extend_from_slice(b"after");
        let turn = r.out(&late, s(6));
        assert_eq!(turn.terminal, b"after");
        assert!(commands_of(&r.events()).is_empty());
        // Null control: the same mark that ends in time is taken.
        let mut r = rig(None);
        let mark = r.m('C', "1;1;ls");
        r.out(&mark[..mark.len() - 3], ms(10));
        r.tick(ms(4000));
        let turn = r.out(&mark[mark.len() - 3..], ms(4900));
        assert!(turn.terminal.is_empty());
        assert_eq!(warnings_of(&r.events()), 0);
    }

    #[test]
    fn the_output_that_ends_in_a_mark_drops_it_and_says_so() {
        let mut r = rig(None);
        let mark = r.m('C', "1;1;ls");
        r.out(&mark[..mark.len() - 2], ms(1));
        let mut turn = Turn::default();
        r.h.end(&mut turn);
        assert!(turn.terminal.is_empty());
        assert_eq!(warnings_of(&r.events()), 1);
    }

    #[test]
    fn a_mark_that_an_escape_breaks_off_is_ordinary_output_and_the_next_mark_is_taken() {
        // `ESC` and something that is not `\` inside the body: not a mark. What follows is scanned again.
        let total = format!("\x1b]133;A;{};;1;1\x1bXtail", rig(None).mark).len()
            + rig(None).m('B', "1").len()
            + 3;
        for at in 0..=total {
            let mut r2 = rig(None);
            let mut first = format!("\x1b]133;A;{};;1;1", r2.mark).into_bytes();
            first.extend_from_slice(b"\x1bXtail");
            let mut data = first.clone();
            data.extend(r2.m('B', "1"));
            data.extend_from_slice(b"end");
            let (a, b) = data.split_at(at);
            let mut shown = r2.out(a, ms(1)).terminal;
            shown.extend(r2.out(b, ms(2)).terminal);
            shown.extend(r2.tick(ms(200)).terminal);
            let mut want = first.clone();
            want.extend_from_slice(b"end");
            assert_eq!(shown, want, "split at {at}");
            // The `B` after it was a mark.
            assert_eq!(r2.events().len(), 0, "a lone B makes no event, at {at}");
        }
    }

    #[test]
    fn a_mark_that_ends_with_st_is_a_mark_too() {
        let mut r = rig(None);
        let mut data = format!("\x1b]133;B;{};;1\x1b\\", r.mark).into_bytes();
        data.extend_from_slice(b"rest");
        assert_eq!(r.out(&data, ms(1)).terminal, b"rest");
    }

    #[test]
    fn conn_and_nomarks_reach_the_timeline() {
        let mut r = rig(None);
        let conn = format!("\x1b]7711;{};CONN;10.0.0.1 5000 10.0.0.2 22\x07", r.mark).into_bytes();
        assert!(r.out(&conn, ms(1)).terminal.is_empty());
        let events = r.events();
        assert!(matches!(events.as_slice(), [(_, Rec::Conn(c))] if c.server_port == 22));
        let mut r = rig(None);
        let no = format!("\x1b]7711;{};NOMARKS;ps1\x07", r.mark).into_bytes();
        assert!(r.out(&no, ms(1)).terminal.is_empty());
        let (events, coverage) = r.h.finish(0, r.at(ms(2)));
        assert!(events.is_empty());
        assert!(matches!(coverage, Coverage::None { reason } if reason.contains("PS1")));
        // The marks of the first kind keep their limit of 64 bytes.
        let mut r = rig(None);
        let mut long = format!("\x1b]7711;{};UP{}", r.mark, "x".repeat(70)).into_bytes();
        long.push(BEL);
        assert_eq!(r.out(&long, ms(1)).terminal, long);
    }

    #[test]
    fn the_enter_of_the_user_starts_a_command_the_shell_did_not_announce_and_no_key_is_kept() {
        let mut r = rig(None);
        r.handshake();
        r.out(&r.prompt(1, 1, 0, "/"), ms(300));
        // The user types a password-like text and Enter; only the Enter counts.
        let mut turn = Turn::default();
        r.h.input(b"hunter2-secret\r", r.at(ms(5)), &mut turn);
        assert_eq!(turn.host, b"hunter2-secret\r");
        // bash before 4.4: the text comes before the next `D`.
        let mut next = r.m('T', "2;1;id");
        next.extend(r.prompt(2, 2, 0, "/"));
        r.out(&next, ms(10));
        let events = r.events();
        let cmds = commands_of(&events);
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].start_source, StartSource::Enter);
        assert_eq!(cmds[0].start, (std::time::UNIX_EPOCH + ms(5)).into());
        assert_eq!(cmds[0].text.as_deref(), Some("id"));
        let all = format!("{events:?}");
        assert!(!all.contains("hunter2") && !all.contains("secret"));
    }

    #[test]
    fn a_line_feed_after_the_prompt_and_the_first_key_tell_a_line_taken_from_an_answer_to_a_program()
     {
        // Two Enters in one write, the first runs, its prompt comes (bash before 4.4: `T` with its text, then `D`, `A`, `B`).
        let prompt_after_first = |r: &mut Rig, tail: &[u8]| {
            r.handshake();
            r.out(&r.prompt(1, 1, 0, "/"), ms(300));
            r.key(b"one\rtwo\r", ms(5));
            let mut next = r.m('T', "2;1;one");
            next.extend(r.prompt(2, 2, 0, "/"));
            next.extend_from_slice(tail);
            r.out(&next, ms(10));
        };
        let commands = |r: &mut Rig| {
            let (_, coverage) = r.h.finish(0, r.at(ms(50)));
            (r.h.timeline.commands(), coverage)
        };
        // A line feed (readline writes the line it found in its input again) and the session ends: whether `two` ran is
        // not guessed: one command and a gap.
        let mut r = rig(None);
        prompt_after_first(&mut r, b"");
        r.out(b"\n", ms(11));
        let (found, coverage) = commands(&mut r);
        assert!(
            matches!(coverage, Coverage::Gap { enters: 1, .. }),
            "{coverage:?}"
        );
        assert_eq!(found, 1);
        // No line feed and no key: the same, a doubt (the end does not decide).
        let mut r = rig(None);
        prompt_after_first(&mut r, b"");
        r.out(b"\r", ms(11));
        let (found, coverage) = commands(&mut r);
        assert!(
            matches!(coverage, Coverage::Gap { enters: 1, .. }),
            "{coverage:?}"
        );
        assert_eq!(found, 1);
        // A key that is no Enter (Ctrl-D) after the prompt settles it in the same way, and a later line feed is the list
        // of a completion, not a line taken.
        let mut r = rig(None);
        prompt_after_first(&mut r, b"");
        r.key(b"\x04", ms(12));
        r.out(b"\r\nlist\r\n", ms(13));
        let (found, coverage) = commands(&mut r);
        assert_eq!((found, coverage), (1, Coverage::Full));
        // With the line feed first, the key does not settle it: the line was taken, and it stays a doubt.
        let mut r = rig(None);
        prompt_after_first(&mut r, b"");
        r.out(b"\n", ms(11));
        r.key(b"\x04", ms(12));
        let (found, coverage) = commands(&mut r);
        assert!(
            matches!(coverage, Coverage::Gap { enters: 1, .. }),
            "{coverage:?}"
        );
        assert_eq!(found, 1);
        // A line feed in the text, then an Enter: the line was taken and this Enter is one more line typed ahead.
        let mut r = rig(None);
        prompt_after_first(&mut r, b"text\n");
        r.key(b"\r", ms(12));
        let (found, coverage) = commands(&mut r);
        assert!(
            matches!(coverage, Coverage::Gap { enters: 2, .. }),
            "{coverage:?}"
        );
        assert_eq!(found, 1);
        // Null control: without the line feed the Enter is the line of the user at a clean prompt: it runs, and is full.
        let mut r = rig(None);
        prompt_after_first(&mut r, b"text");
        r.key(b"\r", ms(12));
        let (found, coverage) = commands(&mut r);
        assert_eq!((found, coverage), (2, Coverage::Full));
    }

    #[test]
    fn the_end_tells_how_far_the_marks_reach() {
        // Marks stop in the middle (the user changed `PS1`): lines entered after the last mark show in the coverage.
        let mut r = rig(None);
        r.handshake();
        let mut data = r.prompt(1, 1, 0, "/");
        data.extend(r.m('C', "1;1;PS1=x"));
        r.out(&data, ms(300));
        let mut turn = Turn::default();
        r.h.input(b"ls\r", r.at(ms(5)), &mut turn);
        r.h.input(b"id\r", r.at(ms(6)), &mut turn);
        let (events, coverage) = r.h.finish(99, r.at(ms(7)));
        assert!(
            matches!(coverage, Coverage::Gap { enters: 2, .. }),
            "{coverage:?}"
        );
        assert_eq!(commands_of(&events).len(), 1);
        assert_eq!(commands_of(&events)[0].status, None);
        // Null control: a session that ends at a prompt is complete.
        let mut r = rig(None);
        r.out(&one_command(&r), ms(1));
        assert_eq!(r.h.finish(99, r.at(ms(7))).1, Coverage::Full);
        assert_eq!(r.h.redactions(), 0);
    }

    /// Marks stop after `C`; the user then enters the lines `keys` (each a separate read) and the session ends.
    fn enters_after_a_gap(keys: &[&[u8]]) -> Coverage {
        let mut r = rig(None);
        r.handshake();
        let mut data = r.prompt(1, 1, 0, "/");
        data.extend(r.m('C', "1;1;PS1=x"));
        r.out(&data, ms(300));
        let mut turn = Turn::default();
        for (n, key) in keys.iter().enumerate() {
            r.h.input(key, r.at(ms(5 + n as u64)), &mut turn);
        }
        r.h.finish(99, r.at(ms(50))).1
    }

    #[test]
    fn every_key_that_readline_takes_as_enter_counts_in_a_gap() {
        // Enter (CR), Ctrl-J (LF) and Ctrl-O accept a line; a gap must never read as full.
        for key in [&b"ls\r"[..], b"ls\n", b"ls\x0f"] {
            let coverage = enters_after_a_gap(&[key, key]);
            assert!(
                matches!(coverage, Coverage::Gap { enters: 2, .. }),
                "{key:?}: {coverage:?}"
            );
        }
        // A paste of three lines with LF is three Enters.
        let coverage = enters_after_a_gap(&[b"a\nb\nc\n"]);
        assert!(
            matches!(coverage, Coverage::Gap { enters: 3, .. }),
            "{coverage:?}"
        );
        // CR LF is one Enter, also when the two bytes come in different reads.
        let coverage = enters_after_a_gap(&[b"a\r\nb\r\n"]);
        assert!(
            matches!(coverage, Coverage::Gap { enters: 2, .. }),
            "{coverage:?}"
        );
        let coverage = enters_after_a_gap(&[b"a\r", b"\nb\r", b"\n"]);
        assert!(
            matches!(coverage, Coverage::Gap { enters: 2, .. }),
            "{coverage:?}"
        );
        // Null control: text without an Enter key is no line.
        assert_eq!(enters_after_a_gap(&[b"ls", b"id\x03"]), Coverage::Full);
    }

    fn rig_up() -> Rig {
        let mut r = rig(None);
        r.handshake();
        let up = r.up();
        r.out(&up, ms(300));
        r.out(&r.prompt(1, 1, 0, "/home"), ms(400));
        r
    }

    /// What the outer shell (at prompt `n`) and a shell of `shsu` under the name `id` print: `C` of `shsu`, the request,
    /// the inner prompt 1 and then commands up to the inner prompt `upto` (1 to 3).
    fn shsu_part(r: &Rig, id: &str, n: u64, upto: u64) -> Vec<u8> {
        let mut data = r.m('C', &format!("{n};{n};shsu"));
        data.extend(r.req(id));
        data.extend(r.prompt_in(id, 1, 1, 0, "/root"));
        if upto >= 2 {
            data.extend(r.m_in(id, 'C', "1;1;whoami"));
            data.extend(r.prompt_in(id, 2, 2, 0, "/root"));
        }
        if upto >= 3 {
            data.extend(r.m_in(id, 'C', "2;2;id"));
            data.extend(r.prompt_in(id, 3, 3, 0, "/root"));
        }
        data
    }

    /// The whole session of `shsu`: the part up to the inner prompt 3, and with `end` the `END` and the outer prompt
    /// `n + 1`.
    fn shsu_session(r: &Rig, id: &str, n: u64, end: bool) -> Vec<u8> {
        let mut data = shsu_part(r, id, n, 3);
        if end {
            data.extend(r.end(id));
            data.extend(r.prompt(n + 1, n + 1, 0, "/home"));
        }
        data
    }

    /// The outer shell runs `count` plain commands from prompt `from` on.
    fn plain_commands(r: &Rig, from: u64, count: u64) -> Vec<u8> {
        let mut data = Vec::new();
        for n in from..from + count {
            data.extend(r.m('C', &format!("{n};{n};cmd{n}")));
            data.extend(r.prompt(n + 1, n + 1, 0, "/home"));
        }
        data
    }

    fn levels_and_texts(events: &Taken) -> Vec<(u8, String)> {
        commands_of(events)
            .iter()
            .map(|c| (c.level, c.text.clone().unwrap_or_default()))
            .collect()
    }

    fn warn_texts(events: &Taken) -> Vec<String> {
        events
            .iter()
            .filter_map(|(_, e)| match e {
                Rec::Warn(w) => Some(w.text.clone()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_shell_of_shsu_is_a_level_and_its_end_closes_it() {
        let mut r = rig_up();
        r.out(&shsu_session(&r, &b2(1), 1, true), ms(500));
        let events = r.events();
        assert_eq!(
            levels_and_texts(&events),
            [
                (1, "whoami".to_string()),
                (1, "id".to_string()),
                (0, "shsu".to_string())
            ],
            "{events:?}"
        );
        assert!(warn_texts(&events).is_empty());
        // A request before the prompt is up opens no level (null control for the number of levels above).
        let mut r = rig(None);
        let req = r.req(&b2(1));
        r.out(&req, ms(1));
        r.out(&r.prompt(1, 1, 0, "/"), ms(2));
        r.out(&r.m('C', "1;1;ls"), ms(3));
        r.out(&r.prompt(2, 2, 0, "/"), ms(4));
        assert_eq!(commands_of(&r.events())[0].level, 0);
    }

    #[test]
    fn the_requests_of_shsu_are_counted_once_each_and_not_before_the_prompt_is_up() {
        let mut r = rig_up();
        assert_eq!(r.h.shsu_requests(), 0);
        r.out(&shsu_session(&r, &b2(1), 1, true), ms(500));
        assert_eq!(r.h.shsu_requests(), 1);
        // A second real one counts; a copy of the first one (the same identifier) does not.
        r.out(&shsu_session(&r, &b2(2), 2, true), ms(700));
        assert_eq!(r.h.shsu_requests(), 2);
        r.out(&shsu_session(&r, &b2(1), 3, true), ms(900));
        assert_eq!(r.h.shsu_requests(), 2);
        // Null control: a request before the prompt is up is not counted (no `sudo` of the user's is known then).
        let mut r = rig(None);
        let req = r.req(&b2(1));
        r.out(&req, ms(1));
        assert_eq!(r.h.shsu_requests(), 0);
    }

    #[test]
    fn the_shell_is_seen_up_when_up_follows_the_confirmation_and_not_before_or_without_it() {
        // Nothing yet, and the confirmation alone is not the shell.
        let mut r = rig(None);
        assert!(!r.h.up_seen());
        r.handshake();
        assert!(!r.h.up_seen(), "confirmed, but no UP");
        // UP after the confirmation: up, with and without a promise.
        let up = r.up();
        r.out(&up, ms(5));
        assert!(r.h.up_seen());
        let mut r = rig(Some("--ir"));
        r.handshake();
        let up = r.up();
        r.out(&up, ms(5));
        assert!(r.h.up_seen());
        assert!(rig_up().h.up_seen());
        // Null control: UP before the confirmation is nothing.
        let mut r = rig(None);
        let up = r.up();
        r.out(&up, ms(1));
        assert!(!r.h.up_seen());
        let mut r = rig(Some("--ir"));
        let up = r.up();
        r.out(&up, ms(1));
        assert!(!r.h.up_seen());
    }

    #[test]
    fn a_copy_of_a_session_with_shsu_makes_no_entry_and_the_real_session_goes_on() {
        for with_end in [true, false] {
            let mut r = rig_up();
            r.out(&shsu_session(&r, &b2(1), 1, true), ms(500));
            let before = r.events();
            assert_eq!(
                commands_of(&before).len(),
                3,
                "the real session: {before:?}"
            );
            // The host prints a copy of the session with the right identifier, whole or cut off before `END`.
            r.out(&shsu_session(&r, &b2(1), 1, with_end), ms(600));
            let after = r.events();
            assert_eq!(
                commands_of(&after).len(),
                0,
                "with_end {with_end}: {after:?}"
            );
            assert!(warnings_of(&after) >= 1, "with_end {with_end}");
            // The real session goes on with the right numbers and levels: a second `shsu` with a new identifier.
            r.out(&shsu_session(&r, &b2(2), 2, true), ms(700));
            let events = r.events();
            assert_eq!(
                levels_and_texts(&events),
                [
                    (1, "whoami".to_string()),
                    (1, "id".to_string()),
                    (0, "shsu".to_string())
                ],
                "with_end {with_end}"
            );
        }
    }

    #[test]
    fn a_copy_cut_off_before_end_whose_last_number_is_one_of_the_outer_shell_loses_nothing_after_it()
     {
        // The outer shell is at prompt 2. The inner shell of the copy ends at its prompt 2 (the current number of the
        // outer shell) or at its prompt 3 (the next one). Without a name on the marks the copy could not be told from the
        // outer shell, and what followed was swallowed.
        for upto in [2, 3] {
            let mut r = rig_up();
            r.out(&shsu_session(&r, &b2(1), 1, true), ms(500));
            r.events();
            r.out(&shsu_part(&r, &b2(1), 1, upto), ms(600));
            let copy = r.events();
            assert_eq!(commands_of(&copy).len(), 0, "upto {upto}: {copy:?}");
            r.out(&plain_commands(&r, 2, 3), ms(700));
            let events = r.events();
            assert_eq!(
                levels_and_texts(&events),
                [
                    (0, "cmd2".to_string()),
                    (0, "cmd3".to_string()),
                    (0, "cmd4".to_string())
                ],
                "upto {upto}: {events:?}"
            );
            assert!(warn_texts(&events).is_empty(), "{:?}", warn_texts(&events));
        }
    }

    #[test]
    fn a_copy_with_the_end_of_an_earlier_shsu_does_not_close_the_inner_shell_that_runs() {
        let mut r = rig_up();
        r.out(&shsu_session(&r, &b2(1), 1, true), ms(500));
        r.events();
        // The second `shsu` runs: its inner shell has said its first prompt and one command.
        let mut data = r.m('C', "2;2;shsu");
        data.extend(r.req(&b2(2)));
        data.extend(r.prompt_in(&b2(2), 1, 1, 0, "/root"));
        data.extend(r.m_in(&b2(2), 'C', "1;1;date"));
        r.out(&data, ms(600));
        // A copy of the first session is printed, with its `END`.
        r.out(&shsu_session(&r, &b2(1), 1, true), ms(650));
        assert_eq!(commands_of(&r.events()).len(), 0);
        // The inner shell stays open: its next prompt closes `date` at level 1, its `END` and the outer prompt the rest.
        let mut data = r.prompt_in(&b2(2), 2, 2, 0, "/root");
        data.extend(r.end(&b2(2)));
        data.extend(r.prompt(3, 3, 0, "/home"));
        r.out(&data, ms(700));
        let events = r.events();
        assert_eq!(
            levels_and_texts(&events),
            [(1, "date".to_string()), (0, "shsu".to_string())],
            "{events:?}"
        );
    }

    #[test]
    fn two_real_shsu_one_after_the_other_both_get_their_level() {
        let mut r = rig_up();
        r.out(&shsu_session(&r, &b2(1), 1, true), ms(500));
        r.out(&shsu_session(&r, &b2(2), 2, true), ms(600));
        let events = r.events();
        let levels: Vec<u8> = commands_of(&events).iter().map(|c| c.level).collect();
        assert_eq!(levels, [1, 1, 0, 1, 1, 0], "{events:?}");
        assert_eq!(warnings_of(&events), 0);
    }

    #[test]
    fn the_end_of_a_shell_needs_its_own_identifier() {
        let mut r = rig_up();
        let mut data = r.m('C', "1;1;shsu");
        data.extend(r.req(&b2(1)));
        data.extend(r.prompt_in(&b2(1), 1, 1, 0, "/root"));
        data.extend(r.m_in(&b2(1), 'C', "1;1;whoami"));
        r.out(&data, ms(500));
        // An `END` with another identifier, or with none, does nothing but warn.
        let other = r.end(&b2(7));
        r.out(&other, ms(510));
        let bare = format!("\x1b]7711;{};END\x07", r.mark).into_bytes();
        r.out(&bare, ms(520));
        let events = r.events();
        assert_eq!(commands_of(&events).len(), 0, "{events:?}");
        assert_eq!(warnings_of(&events), 2, "{events:?}");
        // Null control: the inner shell is still open, and its own `END` closes it.
        let mut data = r.prompt_in(&b2(1), 2, 2, 0, "/root");
        data.extend(r.end(&b2(1)));
        data.extend(r.prompt(2, 2, 0, "/home"));
        r.out(&data, ms(600));
        let events = r.events();
        assert_eq!(
            levels_and_texts(&events),
            [(1, "whoami".to_string()), (0, "shsu".to_string())]
        );
    }

    #[test]
    fn the_end_of_another_shell_does_not_close_the_request_that_is_open() {
        let mut r = worded();
        r.key(b"hunter2", s(3));
        let other = r.end(&b2(7));
        assert_eq!(r.out(&other, s(4)), Turn::default());
        assert_eq!(stage(&r), "word", "still waiting for its `OK`");
        // Null control: the `END` of its own shell closes it and clears what was typed.
        let own = r.end(&b2(1));
        assert_eq!(r.out(&own, s(5)).host, [0x15]);
        assert_eq!(stage(&r), "closed");
    }

    #[test]
    fn a_host_cannot_fill_the_memory_with_requests() {
        let mut r = rig_up();
        r.out(&r.m('C', "1;1;shsu"), ms(410));
        // 1024 different identifiers are all taken (null control: no warning, a level each time).
        for n in 0..1024u32 {
            let id = format!("{n:032x}");
            let mut data = r.req(&id);
            data.extend(r.end(&id));
            r.out(&data, ms(420));
        }
        let taken = r.events();
        assert!(warn_texts(&taken).is_empty(), "{:?}", warn_texts(&taken));
        // The next one, new as it is, opens no level and is told; the marks of that shell find no level.
        let id = format!("{:032x}", 5000);
        let mut data = r.req(&id);
        data.extend(r.prompt_in(&id, 1, 1, 0, "/root"));
        data.extend(r.m_in(&id, 'C', "1;1;whoami"));
        data.extend(r.prompt_in(&id, 2, 2, 0, "/root"));
        r.out(&data, ms(430));
        let events = r.events();
        let texts = warn_texts(&events);
        assert_eq!(
            texts.iter().filter(|t| t.contains("requests")).count(),
            1,
            "{texts:?}"
        );
        assert!(commands_of(&events).is_empty(), "{events:?}");
    }

    /// Speed: output without a mark takes the fast path; a large mark in small reads is linear. Numbers for the report:
    /// `cargo test --release perf -- --ignored --nocapture`.
    #[test]
    #[ignore = "measurement, run by hand"]
    fn perf_numbers() {
        let mut r = rig(None);
        let block: Vec<u8> = (0..65_536u32)
            .map(|i| match i % 97 {
                0 => b'\n',
                1 => 0x1b,
                2 => b'[',
                _ => b'a' + (i % 26) as u8,
            })
            .collect();
        let started = Instant::now();
        let mut total = 0usize;
        for _ in 0..4096 {
            total += r.out(&block, ms(1)).terminal.len();
        }
        let secs = started.elapsed().as_secs_f64();
        println!(
            "plain output: {} MB in {secs:.3} s = {:.0} MB/s",
            total >> 20,
            (total >> 20) as f64 / secs
        );
        for (size, read) in [
            (100_000usize, 16usize),
            (200_000, 16),
            (400_000, 16),
            (200_000, 4096),
            (200_000, 1),
        ] {
            let mut r = rig(None);
            let mut data = r.prompt(1, 1, 0, "/");
            data.extend(r.m('C', &format!("1;1;{}", "a".repeat(size))));
            data.extend(r.prompt(2, 2, 0, "/"));
            let started = Instant::now();
            for chunk in data.chunks(read) {
                r.out(chunk, ms(1));
            }
            println!(
                "mark of {size} bytes in reads of {read}: {:.4} s",
                started.elapsed().as_secs_f64()
            );
        }
    }
}
