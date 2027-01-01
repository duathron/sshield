//! The handshake with the host: pure logic, no system call, the time comes in.
//!
//! The start command of the host (see `bootstrap`) answers with marks in its output: `\001SHD:<B>:RDY\001` (ready for the
//! payload), `ACK:<n>` (the payload was read and is `n` characters long), `NO:<reason>` (no bash), and, from the rc,
//! `ESC ] 7711 ; <M> ; UP BEL` (the prompt is set up). This module reads them out of the output of `ssh`, keeps them from the
//! terminal, sends the payload, holds the keyboard back until the host listens again, and decides what happens when the
//! host does not play along. The PTY layer calls it with every chunk of output and of keyboard input.
//!
//! After the prompt is up (`UP`) the same machine serves `shsu`: the rc says `REQ;<B2>` with a new identifier of
//! readiness before it starts `sudo`, and `END` when `sudo` is gone. A request lives for 120 s. `RDY` of the request
//! is not authentic (a program on the host can fake it while the user types the password into `sudo`), and a payload
//! is too long for a password prompt (measured: `sudo` with `pwfeedback` takes it for wrong passwords). So the tool
//! answers `RDY` with a word of 32 hex digits and a `%` (no line break), holds the keyboard, and sends the payload only
//! when the shell answers `OK:<word>`. What a fake `RDY` costs is 33 characters in the password prompt, which Ctrl-U
//! clears.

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
/// How long a request of `shsu` (`REQ`) stays open for its `RDY`.
const REQUEST_TIME: Duration = Duration::from_secs(120);
/// The longest body of a mark of the first kind, and of the second kind. A longer one is not a mark.
const MAX_BODY: usize = 64;
const MAX_OSC_BODY: usize = 64;

/// The byte after the word of a request of `shsu`: the shell reads up to it (the word is hex, so it holds none).
const WORD_END: u8 = b'%';
const CTRL_C: u8 = 0x03;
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
    /// From the rc: `sudo` is gone.
    End,
    /// A mark with the right identifier whose body means nothing (yet): it is kept from the terminal and does nothing.
    Other,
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
    /// The start of one, the rest has not come.
    Incomplete,
    /// Not a mark: the first byte is ordinary output.
    No,
}

enum Piece {
    Text(Vec<u8>),
    Mark(Source, Event),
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
            soh_sudo: None,
            osc,
            pending: Vec::new(),
            since: None,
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
                return Match::Complete(
                    n + used,
                    Source::Login,
                    osc_event(body.get(..k).unwrap_or(&[])),
                );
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
                Match::Complete(len, source, event) => {
                    push_text(&mut pieces, buf.get(text_from..at));
                    pieces.push(Piece::Mark(source, event));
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
        return Event::End;
    }
    if let Some(id) = body.strip_prefix(b"REQ;").and_then(Id::parse) {
        return Event::Request(id);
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
    /// A key reached the host before the payload was confirmed.
    leaked: bool,
    acked: bool,
    up: bool,
    notice: bool,
    outcome: Outcome,
    /// `UP` came after `ACK`: a request of `shsu` counts from now on.
    up_seen: bool,
    sudo: Option<Sudo>,
    /// Where the word of a request comes from (32 hex digits); `None` if the system has none.
    words: Box<dyn FnMut() -> Option<Id>>,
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
            leaked: false,
            acked: false,
            up: false,
            notice: false,
            outcome: Outcome::Running,
            up_seen: false,
            sudo: None,
            words: Box::new(|| Id::random().ok()),
        }
    }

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
            Event::End => return self.on_end(turn),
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
            Event::Other | Event::Word(_) | Event::Request(_) | Event::End => {}
        }
    }

    // --- `shsu`

    /// The rc starts `sudo` and says under which identifier the shell will say it is ready. Only a shell that is up has
    /// a say; a request that is open or half done is replaced, and what it held back is thrown away.
    fn on_request(&mut self, id: &Id, now: Instant) {
        if !self.up_seen {
            return;
        }
        if self.sudo_holding() {
            self.holding = false;
            self.discard_held();
        }
        self.marks.set_sudo(id);
        self.sudo = Some(Sudo {
            opened: now,
            stage: Stage::Open,
        });
    }

    /// `sudo` is gone: no request stays open at the prompt. What the user typed while the keyboard was held may be a
    /// password with its Enter (a fake `RDY`, then `sudo` ended by its time limit): it is dropped, and Ctrl-U clears
    /// what of the word or the payload may still stand in the input of the terminal.
    fn on_end(&mut self, turn: &mut Turn) {
        if self.sudo.is_none() {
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
                Piece::Mark(source, event) => self.on_event(source, event, now, turn),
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
                .with_words(|| Id::parse(WORD.as_bytes())),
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

        fn end(&self) -> Vec<u8> {
            format!("\x1b]7711;{};END\x07", self.mark).into_bytes()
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
        let end = r.end();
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
            let end = r.end();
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
        let end = r.end();
        assert_eq!(r.out(&end, s(1) + ms(60)), Turn::default());
        // `END` without a request is nothing.
        let mut r = up_rig();
        let end = r.end();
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
                let end = r.end();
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
                _ => probe.end(),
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
                    _ => r.end(),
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
                let end = r.end();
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
                    "end" => r.end(),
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
}
