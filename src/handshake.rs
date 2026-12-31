//! The handshake with the host: pure logic, no system call, the time comes in.
//!
//! The start command of the host (see `bootstrap`) answers with marks in its output: `\001SHD:<B>:RDY\001` (ready for the
//! payload), `ACK:<n>` (the payload was read and is `n` characters long), `NO:<reason>` (no bash), and, from the rc,
//! `ESC ] 7711 ; <M> ; UP BEL` (the prompt is set up). This module reads them out of the output of `ssh`, keeps them from the
//! terminal, sends the payload, holds the keyboard back until the host listens again, and decides what happens when the
//! host does not play along. The PTY layer calls it with every chunk of output and of keyboard input.

use std::time::{Duration, Instant};

use crate::bootstrap::{Bootstrap, Id};
use crate::pty::Ending;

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
/// The longest body of a mark of the first kind, and of the second kind. A longer one is not a mark.
const MAX_BODY: usize = 64;
const MAX_OSC_BODY: usize = 64;

const CTRL_C: u8 = 0x03;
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
    /// A mark with the right identifier whose body means nothing (yet): it is kept from the terminal and does nothing.
    Other,
}

/// What `Marks::find` made of the bytes at a candidate.
enum Match {
    /// A whole mark of this many bytes.
    Complete(usize, Event),
    /// The start of one, the rest has not come.
    Incomplete,
    /// Not a mark: the first byte is ordinary output.
    No,
}

enum Piece {
    Text(Vec<u8>),
    Mark(Event),
}

/// The scanner for the marks in the output, with the start of a mark that a read cut off.
struct Marks {
    /// `\001SHD:<B>:`
    soh: Vec<u8>,
    /// `ESC ] 7711 ; <M> ;`
    osc: Vec<u8>,
    pending: Vec<u8>,
    since: Option<Instant>,
}

impl Marks {
    fn new(ready: &Id, mark: &Id) -> Marks {
        let mut soh = vec![SOH];
        soh.extend_from_slice(format!("SHD:{}:", ready.as_str()).as_bytes());
        let mut osc = vec![ESC];
        osc.extend_from_slice(format!("]7711;{};", mark.as_str()).as_bytes());
        Marks {
            soh,
            osc,
            pending: Vec::new(),
            since: None,
        }
    }

    /// Nothing is held back, and the data has no byte that could start a mark: it goes out as it is.
    fn passes(&self, data: &[u8]) -> bool {
        self.pending.is_empty() && self.candidate(data).is_none()
    }

    /// The first place in `data` where a mark could start: `\001`, or an `ESC` that is the start of `ESC ] 7711` (also
    /// cut off by the end of the data).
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
            if tail.get(..n) == osc.get(..n) {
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
            return if self.soh.starts_with(rest) {
                Match::Incomplete
            } else {
                Match::No
            };
        };
        if head != self.soh.as_slice() {
            return Match::No;
        }
        let body = rest.get(n..).unwrap_or(&[]);
        match body.iter().position(|b| *b == SOH) {
            Some(k) if k <= MAX_BODY => {
                Match::Complete(n + k + 1, soh_event(body.get(..k).unwrap_or(&[])))
            }
            Some(_) => Match::No,
            None if body.len() > MAX_BODY => Match::No,
            None => Match::Incomplete,
        }
    }

    fn find_osc(&self, rest: &[u8]) -> Match {
        let n = self.osc.len();
        let Some(head) = rest.get(..n) else {
            return if self.osc.starts_with(rest) {
                Match::Incomplete
            } else {
                Match::No
            };
        };
        if head != self.osc.as_slice() {
            return Match::No;
        }
        let body = rest.get(n..).unwrap_or(&[]);
        for (k, b) in body.iter().enumerate() {
            if k > MAX_OSC_BODY {
                return Match::No;
            }
            let ended = match *b {
                BEL => Some(k + 1),
                ESC => match body.get(k + 1) {
                    Some(b'\\') => Some(k + 2),
                    Some(_) => return Match::No,
                    None => return Match::Incomplete,
                },
                _ => None,
            };
            if let Some(used) = ended {
                return Match::Complete(n + used, osc_event(body.get(..k).unwrap_or(&[])));
            }
        }
        if body.len() > MAX_OSC_BODY {
            Match::No
        } else {
            Match::Incomplete
        }
    }

    /// The text and the marks of `data`, in order. The start of a mark at the end is kept for the next call.
    fn scan(&mut self, data: &[u8], now: Instant) -> Vec<Piece> {
        let had_pending = !self.pending.is_empty();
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
        while let Some(off) = self.candidate(buf.get(i..).unwrap_or(&[])) {
            let at = i + off;
            let rest = buf.get(at..).unwrap_or(&[]);
            match self.find(rest) {
                Match::Complete(len, event) => {
                    push_text(&mut pieces, buf.get(text_from..at));
                    pieces.push(Piece::Mark(event));
                    i = at + len;
                    text_from = i;
                }
                Match::Incomplete => {
                    push_text(&mut pieces, buf.get(text_from..at));
                    self.pending = rest.to_vec();
                    if !(had_pending && at == 0) {
                        self.since = Some(now);
                    }
                    text_from = buf.len();
                    break;
                }
                Match::No => i = at + 1,
            }
        }
        push_text(&mut pieces, buf.get(text_from..));
        if self.pending.is_empty() {
            self.since = None;
        }
        pieces
    }

    fn deadline(&self) -> Option<Instant> {
        self.since.map(|since| since + MARK_HOLD)
    }

    /// What was held back, once the time is up (or the output is over): it was no mark.
    fn flush(&mut self, now: Option<Instant>) -> Vec<u8> {
        let due = match (now, self.deadline()) {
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
    if body == b"NO" {
        return Event::No(String::new());
    }
    if let Some(reason) = body.strip_prefix(b"NO:") {
        if is_code(reason) {
            return Event::No(String::from_utf8_lossy(reason).into_owned());
        }
    }
    Event::Other
}

fn osc_event(body: &[u8]) -> Event {
    if body == b"UP" {
        return Event::Up;
    }
    match body.strip_prefix(b"NO:") {
        Some(reason) if is_code(reason) => {
            Event::Cannot(String::from_utf8_lossy(reason).into_owned())
        }
        _ => Event::Other,
    }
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
    holding: bool,
    dropped: bool,
    /// Anything was typed since the start (held or not).
    typed: bool,
    /// A key reached the host before the payload was confirmed.
    leaked: bool,
    acked: bool,
    up: bool,
    /// The host runs its own shell (`NO`, or the wait is over): the keyboard is free.
    plain: bool,
    notice: bool,
    outcome: Outcome,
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
            holding: true,
            dropped: false,
            typed: false,
            leaked: false,
            acked: false,
            up: false,
            plain: false,
            notice: false,
            outcome: Outcome::Running,
        }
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
        let silent = self.request == Request::Open && !self.typed && !self.plain;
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
        self.held.iter_mut().for_each(|b| *b = 0);
        self.held.clear();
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
            let text = format!(
                "no answer from the host yet: plain session without prompt and colours{}",
                self.tail()
            );
            self.tell(&text, turn);
        }
    }

    fn on_event(&mut self, event: Event, now: Instant, turn: &mut Turn) {
        if self.closed() {
            return;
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
            Event::Other => {}
        }
    }

    fn on_ready(&mut self, now: Instant, turn: &mut Turn) {
        match self.request {
            Request::Open if self.plain => {}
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
            "" => "bash cannot be used".to_string(),
            other => format!("bash cannot be used ({other})"),
        };
        if self.promise.is_some() {
            self.fail(&text, turn);
            return;
        }
        self.request = Request::Done;
        self.plain = true;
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
        if self.closed() {
            return;
        }
        if self.marks.passes(data) {
            turn.terminal.extend_from_slice(data);
            return;
        }
        for piece in self.marks.scan(data, now) {
            match piece {
                Piece::Text(text) => turn.terminal.extend_from_slice(&text),
                Piece::Mark(event) => self.on_event(event, now, turn),
            }
        }
    }

    fn input(&mut self, data: &[u8], _now: Instant, turn: &mut Turn) {
        if self.closed() || data.is_empty() {
            return;
        }
        self.typed = true;
        if self.holding {
            match data.iter().position(|b| *b == CTRL_C) {
                Some(at) => self.cancel(data, at, turn),
                None => self.keep(data, turn),
            }
            return;
        }
        if self.request == Request::Open && !self.plain {
            // The keyboard was let go before the host answered: this goes to whatever runs there.
            self.leaked = true;
            self.late_notice(turn);
        }
        turn.host.extend_from_slice(data);
    }

    fn tick(&mut self, now: Instant, turn: &mut Turn) {
        let flushed = self.marks.flush(Some(now));
        turn.terminal.extend_from_slice(&flushed);
        if self.closed() {
            return;
        }
        let open = self.request == Request::Open && !self.plain;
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
    }

    fn deadline(&self) -> Option<Instant> {
        let mut at = self.marks.deadline();
        let mut earliest = |t: Instant| at = Some(at.map_or(t, |old| old.min(t)));
        if !self.closed() {
            let open = self.request == Request::Open && !self.plain;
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
        }
        at
    }

    fn end(&mut self, turn: &mut Turn) {
        let rest = self.marks.flush(None);
        turn.terminal.extend_from_slice(&rest);
    }
}

fn line(text: &str) -> String {
    format!("shld: {text}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    const PAYLOAD: &[u8] = b"PAYLOAD";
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
            h: Handshake::new(&bootstrap, promise.map(str::to_string), t0).with_tmux(tmux),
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
        assert!(!r.h.plain);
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
            text(&turn).contains("shld: no answer from the host yet"),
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
        assert!(text(&r.tick(s(10))).contains(
            "shld: no answer from the host yet: plain session without prompt and colours"
        ));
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
        assert!(text(&turn).contains("shld: no answer"));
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
            text(&turn).contains(&format!(
                "shld: no answer from the host yet: plain session without prompt and colours{tail}\r\n"
            )),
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
}
