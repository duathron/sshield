//! The timeline: the marks of the shell, with their place in `stream.raw` and their time, become the events of the
//! record (`cmd`, `conn`, `warn`).
//!
//! Every mark carries `M` (checked by the reader in `handshake`), the name of its shell and the command number `\#` of
//! that shell. The name is empty in the login shell and the identifier `B2` of its request in a shell that `shsu`
//! started: that shell is a level of its own with its own count, and a mark finds its level by the name alone. A mark of
//! a shell that is not open (never asked for, closed, a copy of old output) changes nothing; it is counted in a `warn`.
//! Inside a level the timeline takes a number only if it is the expected one: the current one (a prompt drawn again) or
//! the next (the command ran). A mark with another number is text that the host printed again and changes nothing
//! either. The next prompt of an outer shell closes the shells above it (their `END` was lost).
//!
//! A typed key reaches this module only as a yes or no for Enter (`key`), with the place and the time of an Enter; its
//! value is never stored.

use std::net::IpAddr;
use std::time::SystemTime;

use crate::record::event::{Cmd, Conn, Coverage, Event, Stamp, StartSource, TextSource, Warn};
use crate::text;

/// The levels at most: the shell of the login and three shells of `shsu`.
pub const MAX_LEVELS: usize = 4;
/// The longest text of a command that is written, in bytes.
pub const MAX_TEXT: usize = 64 * 1024;
/// How many warnings of the timeline are written; one more says that the rest is not.
const MAX_WARNS: u32 = 20;
/// What stands in the place of the text of a command that starts with a space.
pub const HIDDEN: &str = "[hidden: leading space]";

/// One mark: its shell (empty for the login shell, else the `B2` of the request), the command number of that shell and
/// what it says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mark {
    pub shell: String,
    pub seq: u64,
    pub kind: Kind,
}

/// What a mark says. `hist` is the history number (`\!` in a prompt, the number that `history 1` prints in `Start` and
/// `Text`); `None` when the shell did not know it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `A`: the prompt.
    Prompt { hist: Option<u64> },
    /// `P`: a line of a command that goes on.
    More,
    /// `B`: the end of the prompt, the user types.
    Input,
    /// `C`: the command starts (bash 4.4 and later); the text as the history has it.
    Start { hist: Option<u64>, text: Vec<u8> },
    /// `T`: the text of the command that the next `D` closes (bash before 4.4).
    Text { hist: Option<u64>, text: Vec<u8> },
    /// `D`: the command is done; the status and the directory the shell is in now.
    Done { status: Option<u8>, dir: Vec<u8> },
}

/// Where a command of a level begins.
struct Started {
    off: u64,
    time: SystemTime,
    text: Option<(Option<u64>, Vec<u8>)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// After `D` or `A`: the prompt is drawn.
    Prompt,
    /// After `B`: the user types.
    Editing,
    /// After `C`: the command runs.
    Running,
}

/// The state of one shell.
struct Level {
    /// The name of the shell: empty for the login shell, else the `B2` of its request.
    id: String,
    /// The number of the current prompt; `None` until the first mark.
    cur: Option<u64>,
    /// `\!` of the last `A`.
    prompt_hist: Option<u64>,
    phase: Phase,
    /// A `P` came since the last `D`, `A` or `C`: the command goes on over more lines.
    more: bool,
    /// The first Enter after the last `B` of a prompt.
    first_enter: Option<(u64, SystemTime)>,
    /// From `C`.
    started: Option<Started>,
    /// From `T`.
    text: Option<(Option<u64>, Vec<u8>)>,
    /// The directory the shell was in when the command began (from the last `D`).
    dir: Option<String>,
    /// Enters that came while the command before ran, or between `D` and `B`, and that no `D` has answered yet: lines
    /// that the shell reads from its input as soon as it has the prompt. The `C` of a shell that sends it settles them
    /// (each of those commands announces itself); in a shell without `C` a later `D` with no Enter of its own settles
    /// one each, and so does a line of the user at a clean prompt.
    ahead: u64,
    /// When the oldest of those Enters came.
    ahead_since: Option<SystemTime>,
    /// A prompt (`A`) was drawn at least once: the first `D` of a shell answers no Enter.
    booted: bool,
    /// The end of the last prompt (`B`): a line that was typed ahead begins after it.
    input_at: Option<(u64, SystemTime)>,
    /// A line feed came in the output since the last `B`, while lines typed ahead were counted: readline writes a line
    /// that it finds in its input to the screen again, with a line feed, right after the prompt. After an answer to a
    /// program nothing comes after `B` until the user types.
    echoed: bool,
    /// The first key of the user since the last `B` came, and `ahead` was decided by it.
    decided: bool,
    /// That decision: the shell took a line from its input and runs it (no `C` announces it in a shell before bash 4.4).
    taken: bool,
    /// A key that is no Enter came since the last command started: text is on the line, or a completion list may be
    /// drawn, and the prompt that is drawn again for it answers no Enter.
    typed: bool,
}

impl Level {
    fn new(id: &str) -> Level {
        Level {
            id: id.to_string(),
            cur: None,
            prompt_hist: None,
            phase: Phase::Prompt,
            more: false,
            first_enter: None,
            started: None,
            text: None,
            dir: None,
            ahead: 0,
            ahead_since: None,
            booted: false,
            input_at: None,
            echoed: false,
            decided: false,
            taken: false,
            typed: false,
        }
    }

    /// Whether the output is looked at for a line feed: only at a prompt while lines typed ahead are counted. (The first
    /// key without a line feed settles them, so `ahead` is 0 again; after a line feed the flag is set already.)
    fn wants_line_feed(&self) -> bool {
        self.ahead > 0 && self.phase == Phase::Editing
    }

    /// One of the Enters that were typed ahead has an answer.
    fn settle_one_ahead(&mut self) {
        self.ahead = self.ahead.saturating_sub(1);
        if self.ahead == 0 {
            self.ahead_since = None;
        }
    }

    /// Does the mark have a number that this level takes?
    fn fits(&self, mark: &Mark) -> bool {
        let Some(cur) = self.cur else {
            // The first prompt of a shell below bash 4.4 comes with a `T` that has no text and no history number (there
            // is no command before it): it is the start of the shell, not a copy of old output.
            return match &mark.kind {
                Kind::Text { hist, text } => hist.is_none() && text.is_empty(),
                _ => true,
            };
        };
        let next = cur.checked_add(1) == Some(mark.seq);
        // Numbers never go back: a mark with a lower number (a copy of old output printed again) changes nothing. A number
        // that is higher than expected is taken, the level goes on from there (`Timeline::mark` says that a command may be
        // missing when it skipped one). A command that runs (its `C` came) is closed by a higher number only: a prompt
        // with the current number cannot come before it, so a copy of old output cannot reset what runs.
        let higher = mark.seq > cur;
        let running = self.started.is_some();
        match mark.kind {
            Kind::Done { .. } | Kind::Prompt { .. } | Kind::Start { .. } => {
                higher || (mark.seq == cur && !running)
            }
            Kind::Text { .. } => mark.seq == cur || next,
            Kind::More | Kind::Input => mark.seq == cur && !running,
        }
    }

    fn is_open(&self) -> bool {
        self.started.is_some() || self.first_enter.is_some()
    }
}

/// A command that is about to become an event.
struct Pending {
    off: u64,
    time: SystemTime,
    source: StartSource,
    text: Option<(Option<u64>, Vec<u8>)>,
}

pub struct Timeline {
    levels: Vec<Level>,
    /// Commands written so far, over all levels: the `nr` of the next one is this plus one.
    emitted: u64,
    /// An `A` was taken at least once.
    prompt_seen: bool,
    /// The reason that the shell gave for having no marks.
    no_marks: Option<String>,
    /// The time of the last mark that was taken.
    last_mark: Option<SystemTime>,
    /// Enters since the last mark that was taken (the Enter that starts a command is not counted).
    enters: u64,
    /// The time of the first mark that the levels could not place (a number that did not follow, a shell that is not
    /// open): a command may have been lost with it.
    unplaced: Option<SystemTime>,
    /// The time of the first mark with a number that skipped one or more (fewer `C` than the number moved): a command may
    /// have been lost with it. The mark was taken, the timeline went on.
    skipped: Option<SystemTime>,
    /// Lines typed ahead in the shells that are closed now, and not answered.
    closed_ahead: u64,
    conn_seen: bool,
    warns: u32,
    redactions: u64,
}

impl Default for Timeline {
    fn default() -> Timeline {
        Timeline::new()
    }
}

/// The `CONN` of the host: `SSH_CONNECTION` is four words, two addresses and two ports.
fn parse_conn(text: &[u8]) -> Option<Conn> {
    let text = std::str::from_utf8(text).ok()?;
    let mut words = text.split(' ');
    let client_ip: IpAddr = words.next()?.parse().ok()?;
    let client_port: u16 = words.next()?.parse().ok()?;
    let server_ip: IpAddr = words.next()?.parse().ok()?;
    let server_port: u16 = words.next()?.parse().ok()?;
    if words.next().is_some() {
        return None;
    }
    Some(Conn {
        client_ip: client_ip.to_string(),
        client_port,
        server_ip: server_ip.to_string(),
        server_port,
    })
}

impl Timeline {
    pub fn new() -> Timeline {
        Timeline {
            levels: vec![Level::new("")],
            emitted: 0,
            prompt_seen: false,
            no_marks: None,
            last_mark: None,
            enters: 0,
            unplaced: None,
            skipped: None,
            closed_ahead: 0,
            conn_seen: false,
            warns: 0,
            redactions: 0,
        }
    }

    /// The commands that were written.
    pub fn commands(&self) -> u64 {
        self.emitted
    }

    /// The places where `redact` replaced something in the text of a command.
    pub fn redactions(&self) -> u64 {
        self.redactions
    }

    /// A warning as an event; after the limit one last line says that the rest is not written.
    pub fn warn(&mut self, text: &str) -> Vec<Event> {
        self.warns = self.warns.saturating_add(1);
        match self.warns.cmp(&MAX_WARNS) {
            std::cmp::Ordering::Less => vec![Event::Warn(Warn {
                text: text.to_string(),
            })],
            std::cmp::Ordering::Equal => vec![
                Event::Warn(Warn {
                    text: text.to_string(),
                }),
                Event::Warn(Warn {
                    text: "more warnings of the timeline are not written".to_string(),
                }),
            ],
            std::cmp::Ordering::Greater => Vec::new(),
        }
    }

    /// The shell says it cannot set marks (`NOMARKS`): the reason is a short code.
    pub fn no_marks(&mut self, reason: &str) {
        if self.no_marks.is_none() {
            self.no_marks = Some(reason.to_string());
        }
    }

    /// `OSC 7711;M;CONN;<SSH_CONNECTION>`: the connection as the host sees it, once.
    pub fn conn(&mut self, text: &[u8]) -> Vec<Event> {
        if self.conn_seen {
            return self.warn("a second connection mark was ignored");
        }
        match parse_conn(text) {
            Some(conn) => {
                self.conn_seen = true;
                vec![Event::Conn(conn)]
            }
            None => {
                self.warn("a connection mark with an address or port that does not fit was ignored")
            }
        }
    }

    /// An Enter of the user: the place in `stream.raw` and the time. Nothing else of the key.
    ///
    /// At a clean prompt it starts the line. Any other Enter is counted in `enters` (the marks may have stopped) and, when
    /// no command of this shell runs that announced itself by `C` and the line is not the next line of a command over more
    /// lines, it is typed ahead: the shell may read a command from its input that nothing else announces.
    #[cfg(test)]
    pub fn enter(&mut self, off: u64, now: SystemTime) {
        self.key(true, off, now);
    }

    /// The output had a line feed (in text, not in a mark). Only looked at while the first key after `B` is awaited and
    /// lines typed ahead are counted.
    pub fn wants_line_feed(&self) -> bool {
        self.levels.last().is_some_and(Level::wants_line_feed)
    }

    pub fn line_feed(&mut self) {
        if let Some(level) = self.levels.last_mut()
            && level.wants_line_feed()
        {
            level.echoed = true;
        }
    }

    /// A key of the user: the first one after `B` decides what the lines typed ahead were. At a prompt that is clean (no
    /// line feed since `B`) they were answers to a program, or had their prompt: they are settled. With a line feed the
    /// shell has taken a line from its input: it runs now, and this key is typed ahead of it.
    pub fn key(&mut self, enter: bool, off: u64, now: SystemTime) {
        let Some(level) = self.levels.last_mut() else {
            return;
        };
        if level.phase == Phase::Editing && !level.decided {
            level.decided = true;
            if level.ahead > 0 {
                if level.echoed {
                    level.taken = true;
                } else {
                    level.ahead = 0;
                    level.ahead_since = None;
                }
            }
        }
        if !enter {
            level.typed = true;
            return;
        }
        if level.phase == Phase::Editing && level.first_enter.is_none() && !level.taken {
            level.first_enter = Some((off, now));
            level.typed = false;
            return;
        }
        self.enters = self.enters.saturating_add(1);
        if level.phase != Phase::Running && !level.more {
            level.ahead = level.ahead.saturating_add(1);
            level.ahead_since.get_or_insert(now);
        }
    }

    /// `shsu` starts a shell under the identifier `id` of its request: a level of its own. Not more than `MAX_LEVELS`.
    pub fn open_level(&mut self, id: &str) -> Vec<Event> {
        if self.levels.len() >= MAX_LEVELS {
            return self.warn("a request for one more shell was ignored: too many levels");
        }
        self.levels.push(Level::new(id));
        Vec::new()
    }

    /// The shell `id` is gone (`END`): it and the shells above it close, their open commands end without a status.
    pub fn close_level(&mut self, id: &str, off: u64, now: SystemTime) -> Vec<Event> {
        // The position is counted without the login shell, which has no `END`: its level is one more.
        let Some(below) = self.levels.iter().skip(1).position(|l| l.id == id) else {
            return self.warn("the end of a shell that is not open was ignored");
        };
        let mut events = Vec::new();
        while self.levels.len() > below + 1 {
            events.extend(self.close_top(off, now));
        }
        events
    }

    fn close_top(&mut self, off: u64, now: SystemTime) -> Vec<Event> {
        let level = self.levels.len().saturating_sub(1);
        let mut events = Vec::new();
        let cwd = self.levels.get(level).and_then(|l| l.dir.clone());
        if let Some(pending) = self.levels.get_mut(level).and_then(end_of_shell) {
            events = self.command(level, pending, None, None, off, cwd);
        }
        if level > 0
            && let Some(closed) = self.levels.pop()
        {
            self.closed_ahead = self.closed_ahead.saturating_add(closed.ahead);
        }
        let _ = now;
        events
    }

    /// One mark at `off` (the place of its first byte in `stream.raw`) and the time it arrived.
    pub fn mark(&mut self, mark: Mark, off: u64, now: SystemTime) -> Vec<Event> {
        let Some(k) = self.levels.iter().position(|l| l.id == mark.shell) else {
            self.unplaced.get_or_insert(now);
            return self.warn("a mark of a shell that is not open was ignored");
        };
        let Some(level) = self.levels.get(k) else {
            return Vec::new();
        };
        if !level.fits(&mark) {
            if !matches!(mark.kind, Kind::Text { .. }) {
                self.unplaced.get_or_insert(now);
            }
            return self.warn("a mark with a number that was not expected was ignored");
        }
        let higher = level.cur.is_some_and(|c| mark.seq > c);
        let jumped = level.cur.is_some_and(|c| mark.seq > c.saturating_add(1));
        let prompt = matches!(mark.kind, Kind::Done { .. } | Kind::Prompt { .. });
        let silent = level.cur == Some(mark.seq) && matches!(mark.kind, Kind::Text { .. });
        let mut events = Vec::new();
        if jumped {
            self.skipped.get_or_insert(now);
        }
        if higher && prompt {
            // The next prompt of an outer shell: the shells above it are gone (their `END` was lost).
            while self.levels.len() > k + 1 {
                events.extend(self.close_top(off, now));
            }
        }
        if silent {
            return events;
        }
        self.last_mark = Some(now);
        self.enters = 0;
        events.extend(self.apply(k, mark, off, now));
        events
    }

    fn apply(&mut self, k: usize, mark: Mark, off: u64, now: SystemTime) -> Vec<Event> {
        let mut events = Vec::new();
        let Some(level) = self.levels.get_mut(k) else {
            return events;
        };
        let next = level.cur.is_some_and(|c| mark.seq > c);
        if level.cur.is_none() {
            level.cur = Some(mark.seq);
        }
        match mark.kind {
            Kind::Done { status, dir } => {
                let pending = if next {
                    Some(settle(level, off, now))
                } else {
                    // A prompt drawn again answers one Enter: the line of the user, else one that was typed ahead (an
                    // empty line). The first prompt of the shell answers none.
                    // Not after a key that is no Enter: a completion list draws the prompt again as well.
                    if level.booted && level.first_enter.is_none() && !level.typed {
                        level.settle_one_ahead();
                    }
                    None
                };
                let before = level.dir.clone();
                level.cur = Some(mark.seq);
                level.phase = Phase::Prompt;
                level.more = false;
                level.first_enter = None;
                level.started = None;
                level.text = None;
                let dir_text = String::from_utf8_lossy(&dir).into_owned();
                let lossy = std::str::from_utf8(&dir).is_err();
                level.dir = (!dir.is_empty()).then_some(dir_text);
                if let Some(pending) = pending {
                    events.extend(self.command(k, pending, status, Some(now), off, before));
                }
                if lossy {
                    events.extend(self.warn("a directory that is not valid UTF-8 was written with replacement characters"));
                }
            }
            Kind::Prompt { hist } => {
                if next {
                    // The `D` of the command was lost: the command ran, its status is not known.
                    let pending = settle(level, off, now);
                    let before = level.dir.clone();
                    level.cur = Some(mark.seq);
                    level.first_enter = None;
                    level.started = None;
                    level.text = None;
                    events.extend(self.command(k, pending, None, None, off, before));
                }
                let Some(level) = self.levels.get_mut(k) else {
                    return events;
                };
                level.prompt_hist = hist;
                level.booted = true;
                level.phase = Phase::Prompt;
                level.more = false;
                self.prompt_seen = true;
            }
            Kind::More => {
                level.more = true;
            }
            Kind::Input => {
                if !level.more {
                    level.first_enter = None;
                    level.input_at = Some((off, now));
                    level.echoed = false;
                    level.decided = false;
                    level.taken = false;
                }
                level.phase = Phase::Editing;
            }
            Kind::Start { hist, text } => {
                // A command that still runs when the next `C` comes (bash 5.1 and later: lines pasted in one go run one
                // after the other with no prompt between them) ended without a `D`: its status is not known. The text
                // of the next is the history entry after that of the one before.
                let mut closed = None;
                let higher = level.cur.is_some_and(|c| mark.seq > c);
                // (The same when the `C` of the line before was lost: only its Enter started it.)
                if higher && (level.started.is_some() || level.first_enter.is_some()) {
                    let after = level
                        .started
                        .as_ref()
                        .and_then(|s| s.text.as_ref())
                        .and_then(|(h, _)| h.map(|h| h.saturating_add(1)));
                    closed = take_pending(level).map(|p| (p, after));
                }
                let before = level.dir.clone();
                level.cur = Some(mark.seq);
                // A line that was typed ahead announces itself with its own `C`: this one answers one Enter of those,
                // unless it is the line that the first Enter started, or one of a paste (no Enter of its own).
                if level.first_enter.is_none() && closed.is_none() {
                    level.settle_one_ahead();
                }
                level.started = Some(Started {
                    off,
                    time: now,
                    text: Some((hist, text)),
                });
                level.phase = Phase::Running;
                level.first_enter = None;
                level.typed = false;
                level.more = false;
                // A higher number and nothing that ran before it: the number moved for a command that nothing saw.
                if higher && closed.is_none() {
                    self.skipped.get_or_insert(now);
                }
                if let Some((pending, after)) = closed {
                    events.extend(self.command(k, pending, None, Some(now), off, before));
                    if let Some(level) = self.levels.get_mut(k) {
                        level.prompt_hist = after;
                    }
                }
            }
            Kind::Text { hist, text } => {
                level.text = Some((hist, text));
            }
        }
        events
    }

    /// The events of one command: the `cmd` and the warnings about its text.
    fn command(
        &mut self,
        level: usize,
        pending: Pending,
        status: Option<u8>,
        end: Option<SystemTime>,
        off_end: u64,
        cwd: Option<String>,
    ) -> Vec<Event> {
        let prompt_hist = self.levels.get(level).and_then(|l| l.prompt_hist);
        let mut warnings: Vec<String> = Vec::new();
        let text = match pending.text {
            Some((Some(hist), bytes)) if Some(hist) == prompt_hist => {
                let (text, note) = self.text_of(&bytes);
                warnings.extend(note);
                Some(text)
            }
            _ => None,
        };
        self.emitted += 1;
        let cmd = Cmd {
            nr: self.emitted,
            text_source: if text.is_some() {
                TextSource::History
            } else {
                TextSource::None
            },
            text,
            start: pending.time.into(),
            end: end.map(Stamp::from),
            start_source: pending.source,
            status,
            cwd,
            off: pending.off,
            len: off_end.saturating_sub(pending.off),
            level: u8::try_from(level).unwrap_or(u8::MAX),
        };
        let mut events = vec![Event::Cmd(cmd)];
        for w in warnings {
            events.extend(self.warn(&w));
        }
        events
    }

    /// The text of a command as it is written: hidden when it starts with a space, else redacted and cut at 64 KB.
    fn text_of(&mut self, bytes: &[u8]) -> (String, Option<String>) {
        if bytes.first() == Some(&b' ') {
            return (HIDDEN.to_string(), None);
        }
        let lossy = std::str::from_utf8(bytes).is_err();
        let full = String::from_utf8_lossy(bytes);
        let (mut redacted, hits) = text::redact(&full);
        self.redactions = self.redactions.saturating_add(hits as u64);
        let mut note = lossy.then(|| "the text of a command that is not valid UTF-8 was written with replacement characters".to_string());
        if redacted.len() > MAX_TEXT {
            let mut cut = MAX_TEXT;
            while !redacted.is_char_boundary(cut) {
                cut -= 1;
            }
            redacted.truncate(cut);
            note = Some("the text of a command was cut at 64 KB".to_string());
        }
        (redacted, note)
    }

    /// The end of the session at `off` in `stream.raw`: what is open ends without a status, and the timeline says how far
    /// it can be trusted.
    pub fn finish(&mut self, off: u64, now: SystemTime) -> (Vec<Event>, Coverage) {
        let open = self.levels.iter().any(Level::is_open);
        let mut ahead = self.closed_ahead;
        let ahead_since = self.levels.iter().filter_map(|l| l.ahead_since).min();
        let mut events = Vec::new();
        while !self.levels.is_empty() {
            let level = self.levels.len() - 1;
            let cwd = self.levels.get(level).and_then(|l| l.dir.clone());
            if let Some(pending) = self.levels.get_mut(level).and_then(end_of_shell) {
                events.extend(self.command(level, pending, None, None, off, cwd));
            }
            if let Some(l) = self.levels.get(level) {
                ahead = ahead.saturating_add(l.ahead);
            }
            self.levels.pop();
        }
        self.levels.push(Level::new(""));
        let coverage = self.coverage(open, ahead, ahead_since, now);
        (events, coverage)
    }
}

impl Timeline {
    /// How far the record can be trusted: the ONE place that decides it. `Full` is given only when none of the ways is
    /// left in which a command can run and not be in the timeline; every other state is a gap or none. The ways (and the
    /// tests that hold each of them) are in the report of the fix round and in `README.md` (Known limits).
    fn coverage(
        &self,
        open: bool,
        ahead: u64,
        ahead_since: Option<SystemTime>,
        now: SystemTime,
    ) -> Coverage {
        if !self.prompt_seen {
            return Coverage::None {
                reason: match self.no_marks.as_deref() {
                    Some("ps1") => "PS1 is read-only, the shell cannot set marks".to_string(),
                    Some("ps0") => "PS0 is read-only, the shell cannot set marks".to_string(),
                    Some(other) => format!("the shell cannot set marks ({other})"),
                    None => "no marks came from the host".to_string(),
                },
            };
        }
        let since = self.last_mark.unwrap_or(now);
        let gap = |since: SystemTime, enters: u64, cause: Option<&str>| Coverage::Gap {
            since: since.into(),
            enters,
            cause: cause.map(str::to_string),
        };
        if open && self.enters > 0 {
            // The marks stopped while a command was open and lines were entered.
            gap(since, self.enters, None)
        } else if ahead > 0 {
            gap(
                ahead_since.unwrap_or(since),
                ahead,
                Some("lines typed before their prompt may be missing"),
            )
        } else if let Some(at) = self.unplaced {
            gap(at, 0, Some("marks that did not fit were ignored"))
        } else if let Some(at) = self.skipped {
            gap(
                at,
                0,
                Some("a command may be missing: the number of the marks skipped one"),
            )
        } else if self.no_marks.is_some() {
            gap(since, 0, Some("a shell of the session cannot set marks"))
        } else {
            Coverage::Full
        }
    }
}

/// The command that a level has open: one that `C` started, or one that an Enter started.
fn take_pending(level: &mut Level) -> Option<Pending> {
    if let Some(started) = level.started.take() {
        let text = level.text.take();
        level.first_enter = None;
        return Some(Pending {
            off: started.off,
            time: started.time,
            source: StartSource::Mark,
            text: started.text.or(text),
        });
    }
    let (off, time) = level.first_enter.take()?;
    Some(Pending {
        off,
        time,
        source: StartSource::Enter,
        text: level.text.take(),
    })
}

/// The open command of a shell at its end: the one that `C` or an Enter at a clean prompt started. Nothing is guessed:
/// lines typed ahead that are still counted stay in `ahead` and give a gap; no command is made up for them.
fn end_of_shell(level: &mut Level) -> Option<Pending> {
    take_pending(level)
}

/// The command that a `D` (or a `A` of the next number) closes: the one that `C` or the Enter of the user started; else a
/// line that was typed ahead, which began after the prompt before it (its real start is not known); else the end of
/// a command whose start nothing saw.
fn settle(level: &mut Level, off: u64, now: SystemTime) -> Pending {
    if let Some(pending) = take_pending(level) {
        return pending;
    }
    let text = level.text.take();
    if level.ahead > 0 {
        level.settle_one_ahead();
        let (off, time) = level.input_at.unwrap_or((off, now));
        return Pending {
            off,
            time,
            source: StartSource::Ahead,
            text,
        };
    }
    Pending {
        off,
        time: now,
        source: StartSource::Enter,
        text,
    }
}

#[cfg(test)]
mod truth;

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    fn t(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn mark(seq: u64, kind: Kind) -> Mark {
        Mark {
            shell: String::new(),
            seq,
            kind,
        }
    }

    /// The same mark, as the shell of the request `id` says it.
    fn inner(id: &str, mut m: Mark) -> Mark {
        m.shell = id.to_string();
        m
    }

    const B2: &str = "0123456789abcdef0123456789abcdef";
    const B3: &str = "fedcba9876543210fedcba9876543210";

    fn a(seq: u64, hist: u64) -> Mark {
        mark(seq, Kind::Prompt { hist: Some(hist) })
    }

    fn b(seq: u64) -> Mark {
        mark(seq, Kind::Input)
    }

    fn c(seq: u64, hist: u64, text: &str) -> Mark {
        mark(
            seq,
            Kind::Start {
                hist: Some(hist),
                text: text.as_bytes().to_vec(),
            },
        )
    }

    fn d(seq: u64, status: u8, dir: &str) -> Mark {
        mark(
            seq,
            Kind::Done {
                status: Some(status),
                dir: dir.as_bytes().to_vec(),
            },
        )
    }

    fn cmd_list(events: &[Event]) -> Vec<&Cmd> {
        events
            .iter()
            .filter_map(|e| match e {
                Event::Cmd(c) => Some(c),
                _ => None,
            })
            .collect()
    }

    fn warns(events: &[Event]) -> usize {
        events
            .iter()
            .filter(|e| matches!(e, Event::Warn(_)))
            .count()
    }

    /// A shell of bash 4.4 or later at work: the marks of a prompt (`D`, `A`, `B`) and a command (`C`).
    struct Shell {
        tl: Timeline,
        events: Vec<Event>,
        off: u64,
        clock: u64,
    }

    impl Shell {
        fn new() -> Shell {
            let mut s = Shell {
                tl: Timeline::new(),
                events: Vec::new(),
                off: 0,
                clock: 100,
            };
            s.send(d(1, 0, "/home/u"));
            s.send(a(1, 1));
            s.send(b(1));
            s
        }

        /// No mark came yet: the shell is at its start.
        fn bare() -> Shell {
            Shell {
                tl: Timeline::new(),
                events: Vec::new(),
                off: 0,
                clock: 100,
            }
        }

        fn send(&mut self, m: Mark) {
            self.off += 10;
            self.clock += 1;
            let events = self.tl.mark(m, self.off, t(self.clock));
            self.events.extend(events);
        }

        /// The user types a command and Enter; `C` comes; the command runs and `D` with the next prompt.
        fn run(&mut self, seq: u64, hist: u64, text: &str, status: u8, dir: &str) {
            self.tl.enter(self.off, t(self.clock + 1));
            self.send(c(seq, hist, text));
            self.send(d(seq + 1, status, dir));
            self.send(a(seq + 1, hist + 1));
            self.send(b(seq + 1));
        }
    }

    #[test]
    fn a_valid_mark_is_taken_and_gives_a_command() {
        let mut s = Shell::new();
        s.run(1, 1, "echo hi", 0, "/home/u");
        let all = s.events.clone();
        let cmds = cmd_list(&all);
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].nr, 1);
        assert_eq!(cmds[0].text.as_deref(), Some("echo hi"));
        assert_eq!(cmds[0].text_source, TextSource::History);
        assert_eq!(cmds[0].status, Some(0));
        assert_eq!(cmds[0].start_source, StartSource::Mark);
        assert_eq!(cmds[0].cwd.as_deref(), Some("/home/u"));
        assert_eq!(cmds[0].level, 0);
        assert_eq!(warns(&all), 0);
        assert!(cmds[0].len > 0 && cmds[0].off > 0);
    }

    #[test]
    fn the_number_rule_c_then_d_with_the_next_number_closes_the_command() {
        // Null control of the three rows below: the valid sequence 1, (C 1), D 2 gives exactly one command.
        let mut s = Shell::new();
        s.run(1, 1, "true", 0, "/");
        assert_eq!(cmd_list(&s.events).len(), 1);
        // D with the same number as the prompt gives no command, only a directory.
        let mut s = Shell::new();
        s.send(d(1, 0, "/tmp"));
        assert_eq!(cmd_list(&s.events).len(), 0);
        s.run(1, 1, "pwd", 0, "/tmp");
        assert_eq!(cmd_list(&s.events)[0].cwd.as_deref(), Some("/tmp"));
    }

    #[test]
    fn a_mark_with_an_old_or_an_equal_number_changes_nothing_and_warns() {
        let mut s = Shell::new();
        s.run(1, 1, "one", 0, "/");
        s.run(2, 2, "two", 0, "/");
        let before = cmd_list(&s.events).len();
        assert_eq!(before, 2);
        // A copy of an earlier part of the session: C 1, D 2 (old numbers), D with no number that moved on.
        s.tl.enter(s.off, t(500));
        let mut added = Vec::new();
        added.extend(s.tl.mark(c(1, 1, "echo forged"), 900, t(501)));
        added.extend(s.tl.mark(d(2, 0, "/x"), 910, t(502)));
        added.extend(s.tl.mark(d(0, 0, "/y"), 920, t(503)));
        assert_eq!(cmd_list(&added).len(), 0);
        assert_eq!(warns(&added), 3);
        // A command that runs is closed by a higher number only: the same number cannot reset it.
        s.send(c(3, 3, "run"));
        let again = s.tl.mark(d(3, 0, "/z"), 930, t(504));
        assert_eq!((cmd_list(&again).len(), warns(&again)), (0, 1));
        // The real next command is still the next one, with its own text and directory.
        s.send(d(4, 0, "/"));
        s.send(a(4, 4));
        s.send(b(4));
        s.run(4, 4, "four", 0, "/");
        let all = s.events.clone();
        let cmds = cmd_list(&all);
        assert_eq!(cmds.len(), 4);
        assert_eq!(cmds[2].text.as_deref(), Some("run"));
        assert_eq!(cmds[3].text.as_deref(), Some("four"));
        assert_eq!(cmds[3].cwd.as_deref(), Some("/"));
    }

    #[test]
    fn a_number_that_is_higher_than_expected_is_taken_the_level_goes_on_and_a_command_may_be_missing()
     {
        let mut s = Shell::new();
        s.run(1, 1, "one", 0, "/");
        // The marks of commands 2 to 8 did not come: C 9, D 10.
        s.run(9, 9, "far", 0, "/");
        // The next command is the next one.
        s.run(10, 10, "after", 0, "/");
        let all = s.events.clone();
        let texts: Vec<_> = cmd_list(&all).iter().map(|c| c.text.clone()).collect();
        assert_eq!(
            texts,
            vec![
                Some("one".to_string()),
                None,
                None,
                Some("after".to_string())
            ]
        );
        let (_, coverage) = s.tl.finish(s.off, t(1000));
        assert!(
            matches!(coverage, Coverage::Gap { enters: 0, .. }),
            "{coverage:?}"
        );
        assert!(cause_of(&coverage).is_some_and(|c| c.contains("skipped")));
        // Null control: numbers that follow one another are full.
        let mut s = Shell::new();
        s.run(1, 1, "one", 0, "/");
        s.run(2, 2, "two", 0, "/");
        assert_eq!(s.tl.finish(s.off, t(1000)).1, Coverage::Full);
    }

    #[test]
    fn lines_pasted_in_one_go_are_a_command_each_the_one_before_ends_without_a_status_and_the_texts_are_theirs()
     {
        // Bash 5.1 and later: the pasted lines run one after the other, a `C` for each, no prompt between them. The
        // Enter of the user is the only one. The numbers are 1 to 5, the `D` after the last one says 6.
        let mut s = Shell::new();
        s.tl.enter(s.off, t(300));
        for i in 1..=5 {
            s.send(c(i, i, &format!("echo p{i}")));
        }
        s.send(d(6, 0, "/"));
        s.send(a(6, 6));
        s.send(b(6));
        s.run(6, 6, "typed", 0, "/");
        let all = s.events.clone();
        let cmds = cmd_list(&all);
        assert_eq!(cmds.len(), 6);
        let shown: Vec<_> = cmds
            .iter()
            .map(|c| (c.text.clone().unwrap_or_default(), c.status))
            .collect();
        assert_eq!(
            shown,
            vec![
                ("echo p1".to_string(), None),
                ("echo p2".to_string(), None),
                ("echo p3".to_string(), None),
                ("echo p4".to_string(), None),
                ("echo p5".to_string(), Some(0)),
                ("typed".to_string(), Some(0)),
            ]
        );
        assert!(
            cmds.iter()
                .all(|c| c.start_source == StartSource::Mark && c.end.is_some())
        );
        assert!(
            cmds[..5]
                .windows(2)
                .all(|w| w[0].end.as_ref() == Some(&w[1].start))
        );
        assert_eq!(warns(&all), 0);
        assert_eq!(s.tl.finish(s.off, t(1000)).1, Coverage::Full);
    }

    #[test]
    fn a_second_enter_after_a_paste_is_still_a_line_that_may_wait_until_the_prompt_answers_it() {
        // The paste and Enter, then one Enter more: a line typed ahead or an empty one. A pasted `C` is not its answer.
        let mut s = Shell::new();
        s.tl.enter(s.off, t(300));
        s.tl.enter(s.off, t(301));
        s.send(c(1, 1, "echo a"));
        s.send(c(2, 2, "echo b"));
        let (_, coverage) = s.tl.finish(s.off, t(400));
        assert!(matches!(coverage, Coverage::Gap { .. }), "{coverage:?}");
        // The prompt that is drawn again (an empty line) answers it: full.
        let mut s = Shell::new();
        s.tl.enter(s.off, t(300));
        s.tl.enter(s.off, t(301));
        s.send(c(1, 1, "echo a"));
        s.send(c(2, 2, "echo b"));
        s.send(d(3, 0, "/"));
        s.send(a(3, 3));
        s.send(b(3));
        s.send(d(3, 0, "/"));
        s.send(a(3, 3));
        s.send(b(3));
        assert_eq!(s.tl.finish(s.off, t(400)).1, Coverage::Full);
    }

    #[test]
    fn a_pasted_line_that_the_history_did_not_keep_has_no_text_and_the_next_one_has_its_own() {
        // HISTCONTROL=ignoredups: the second line is the first again, `history 1` still says entry 1.
        let mut s = Shell::new();
        s.tl.enter(s.off, t(300));
        s.send(c(1, 1, "echo a"));
        s.send(c(2, 1, "echo a"));
        s.send(c(3, 2, "echo b"));
        s.send(d(4, 0, "/"));
        s.send(a(4, 3));
        s.send(b(4));
        let all = s.events.clone();
        let texts: Vec<_> = cmd_list(&all).iter().map(|c| c.text.clone()).collect();
        assert_eq!(
            texts,
            vec![Some("echo a".to_string()), None, Some("echo b".to_string())]
        );
        assert_eq!(s.tl.finish(s.off, t(1000)).1, Coverage::Full);
    }

    #[test]
    fn a_pasted_line_that_is_missing_is_a_gap_and_the_timeline_goes_on() {
        // C 1, C 3 (the `C` of 2 is lost), D 4: three numbers moved for two commands.
        let mut s = Shell::new();
        s.tl.enter(s.off, t(300));
        s.send(c(1, 1, "echo a"));
        s.send(c(3, 3, "echo c"));
        s.send(d(4, 0, "/"));
        s.send(a(4, 4));
        s.send(b(4));
        s.run(4, 4, "typed", 0, "/");
        let all = s.events.clone();
        assert_eq!(cmd_list(&all).len(), 3);
        let (_, coverage) = s.tl.finish(s.off, t(1000));
        assert!(matches!(coverage, Coverage::Gap { .. }), "{coverage:?}");
        assert!(cause_of(&coverage).is_some());
        // A `C` twice with the same number, and a copy of the last screen printed again: refused, no command more.
        let mut s = Shell::new();
        s.tl.enter(s.off, t(300));
        s.send(c(1, 1, "echo a"));
        let twice = s.tl.mark(c(1, 1, "echo a"), 500, t(500));
        assert_eq!((cmd_list(&twice).len(), warns(&twice)), (0, 1));
        s.send(c(2, 2, "echo b"));
        let back = s.tl.mark(c(1, 1, "echo a"), 600, t(600));
        assert_eq!((cmd_list(&back).len(), warns(&back)), (0, 1));
        s.send(d(3, 0, "/"));
        s.send(a(3, 3));
        s.send(b(3));
        let all = s.events.clone();
        assert_eq!(cmd_list(&all).len(), 2);
        assert!(matches!(
            s.tl.finish(s.off, t(1000)).1,
            Coverage::Gap { .. }
        ));
    }

    #[test]
    fn the_warnings_of_a_flood_of_wrong_marks_are_capped() {
        let mut s = Shell::new();
        let mut warnings = 0;
        for i in 0..1000 {
            warnings += warns(&s.tl.mark(d(0, 0, "/"), 1 + i, t(1)));
        }
        assert_eq!(warnings, MAX_WARNS as usize + 1);
    }

    #[test]
    fn text_of_the_history_belongs_to_the_command_only_if_the_numbers_agree() {
        // Null control: same number, text is written.
        let mut s = Shell::new();
        s.run(1, 1, "echo a", 0, "/");
        assert_eq!(cmd_list(&s.events)[0].text.as_deref(), Some("echo a"));
        // A command that the history did not keep (ignoredups): `history 1` still says 1, the prompt said 2.
        let mut s = Shell::new();
        s.run(1, 1, "echo a", 0, "/");
        s.tl.enter(s.off, t(300));
        s.send(c(2, 1, "echo a"));
        s.send(d(3, 0, "/"));
        let all = s.events.clone();
        let cmds = cmd_list(&all);
        assert_eq!(cmds.len(), 2);
        assert_eq!(cmds[1].text, None);
        assert_eq!(cmds[1].text_source, TextSource::None);
        // No number at all: the text is not known.
        let mut s = Shell::new();
        s.tl.enter(0, t(300));
        s.send(mark(
            1,
            Kind::Start {
                hist: None,
                text: b"x".to_vec(),
            },
        ));
        s.send(d(2, 0, "/"));
        assert_eq!(cmd_list(&s.events)[0].text, None);
    }

    #[test]
    fn the_first_prompt_of_a_shell_below_bash_4_4_comes_with_an_empty_text_and_is_no_warning() {
        let mut s = Shell::bare();
        // T (no number, no text), D, A, B of the first prompt; then a command as usual.
        s.send(mark(
            1,
            Kind::Text {
                hist: None,
                text: Vec::new(),
            },
        ));
        s.send(d(1, 0, "/srv"));
        s.send(a(1, 1));
        s.send(b(1));
        assert!(warns(&s.events.clone()) == 0, "{:?}", s.events);
        assert_eq!(s.tl.commands(), 0);
        s.tl.enter(s.off, t(300));
        s.send(mark(
            2,
            Kind::Text {
                hist: Some(1),
                text: b"ls".to_vec(),
            },
        ));
        s.send(d(2, 0, "/srv"));
        assert_eq!(cmd_list(&s.events)[0].text.as_deref(), Some("ls"));
        // Null control: a first T that has a text (a copy of old output) is still refused with a warning.
        let mut s = Shell::bare();
        s.send(mark(
            1,
            Kind::Text {
                hist: Some(1),
                text: b"id -u".to_vec(),
            },
        ));
        assert_eq!(warns(&s.events.clone()), 1);
    }

    #[test]
    fn text_before_d_belongs_to_the_command_d_closes_bash_before_4_4() {
        let mut s = Shell::new();
        // The user types and presses Enter; nothing comes until the next prompt: T (new number), D, A, B.
        s.tl.enter(s.off, t(300));
        s.send(mark(
            2,
            Kind::Text {
                hist: Some(1),
                text: b"ls -l".to_vec(),
            },
        ));
        s.send(d(2, 0, "/srv"));
        s.send(a(2, 2));
        s.send(b(2));
        let all = s.events.clone();
        let cmds = cmd_list(&all);
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].text.as_deref(), Some("ls -l"));
        assert_eq!(cmds[0].start_source, StartSource::Enter);
        assert_eq!(cmds[0].start, t(300).into());
        // T with the current number (empty Enter, prompt drawn again) is ignored without a warning.
        let before = s.tl.commands();
        let events = s.tl.mark(
            mark(
                2,
                Kind::Text {
                    hist: Some(1),
                    text: b"ls -l".to_vec(),
                },
            ),
            999,
            t(400),
        );
        assert!(events.is_empty());
        assert_eq!(s.tl.commands(), before);
        // And the next command does not pick that text up.
        s.tl.enter(s.off, t(410));
        s.send(mark(
            3,
            Kind::Text {
                hist: Some(2),
                text: b"id".to_vec(),
            },
        ));
        s.send(d(3, 0, "/srv"));
        let all = s.events.clone();
        assert_eq!(cmds_of(&all)[1].text.as_deref(), Some("id"));
    }

    fn cmds_of(events: &[Event]) -> Vec<&Cmd> {
        cmd_list(events)
    }

    #[test]
    fn an_empty_enter_and_a_prompt_drawn_again_give_no_command() {
        let mut s = Shell::new();
        // Empty Enter: first Enter is noted, then D, A, B with the same number.
        s.tl.enter(s.off, t(200));
        s.send(d(1, 0, "/home/u"));
        s.send(a(1, 1));
        s.send(b(1));
        // Ctrl-L, Tab listing, a new size: the marks again.
        for _ in 0..3 {
            s.send(d(1, 0, "/home/u"));
            s.send(a(1, 1));
            s.send(b(1));
        }
        assert_eq!(cmd_list(&s.events).len(), 0);
        assert_eq!(warns(&s.events), 0);
        // Null control: a real command still gives one.
        s.run(1, 1, "id", 0, "/home/u");
        assert_eq!(cmd_list(&s.events).len(), 1);
    }

    #[test]
    fn ctrl_c_at_the_prompt_gives_no_command_and_ctrl_c_in_a_command_gives_its_status() {
        let mut s = Shell::new();
        s.send(d(1, 130, "/home/u"));
        s.send(a(1, 1));
        s.send(b(1));
        assert_eq!(cmd_list(&s.events).len(), 0);
        s.run(1, 1, "sleep 100", 130, "/home/u");
        assert_eq!(cmd_list(&s.events)[0].status, Some(130));
    }

    #[test]
    fn a_command_that_the_shell_did_not_announce_is_found_by_the_enter() {
        // `C` is missing (bash before 4.4, or PS0 was changed): the first Enter after `B` starts the command.
        let mut s = Shell::new();
        s.tl.enter(s.off, t(300));
        s.tl.enter(s.off, t(301));
        s.send(d(2, 3, "/"));
        let all = s.events.clone();
        let cmds = cmd_list(&all);
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].start_source, StartSource::Enter);
        assert_eq!(cmds[0].start, t(300).into());
        assert_eq!(cmds[0].status, Some(3));
        assert_eq!(cmds[0].text, None);
    }

    #[test]
    fn a_command_over_more_lines_starts_at_the_first_enter() {
        let mut s = Shell::new();
        s.tl.enter(s.off, t(300));
        s.send(mark(1, Kind::More));
        s.send(b(1));
        s.tl.enter(s.off, t(305));
        s.send(mark(1, Kind::More));
        s.send(b(1));
        s.send(d(2, 0, "/"));
        let all = s.events.clone();
        assert_eq!(cmd_list(&all)[0].start, t(300).into());
    }

    #[test]
    fn the_directory_is_where_the_command_began() {
        let mut s = Shell::new();
        s.run(1, 1, "cd /etc", 0, "/etc");
        s.run(2, 2, "ls", 0, "/etc");
        let all = s.events.clone();
        let cmds = cmd_list(&all);
        assert_eq!(cmds[0].cwd.as_deref(), Some("/home/u"));
        assert_eq!(cmds[1].cwd.as_deref(), Some("/etc"));
    }

    #[test]
    fn a_directory_that_is_not_utf8_is_written_with_a_warning() {
        let mut s = Shell::new();
        s.tl.enter(s.off, t(300));
        s.send(c(1, 1, "cd x"));
        s.send(mark(
            2,
            Kind::Done {
                status: Some(0),
                dir: b"/home/caf\xe9".to_vec(),
            },
        ));
        assert_eq!(warns(&s.events), 1);
        s.run(2, 2, "ls", 0, "/home/café");
        let all = s.events.clone();
        assert_eq!(cmd_list(&all)[1].cwd.as_deref(), Some("/home/caf\u{fffd}"));
    }

    #[test]
    fn the_text_is_redacted_hidden_or_cut() {
        let mut s = Shell::new();
        s.run(1, 1, "mysql -pSECRET db", 0, "/");
        s.run(2, 2, " export TOKEN=abc", 0, "/");
        let long = format!("echo {}", "a".repeat(70_000));
        s.run(3, 3, &long, 0, "/");
        let all = s.events.clone();
        let cmds = cmd_list(&all);
        assert_eq!(
            cmds[0].text.as_deref(),
            Some("mysql -p[redacted:mysql-password] db")
        );
        assert_eq!(cmds[1].text.as_deref(), Some(HIDDEN));
        assert_eq!(cmds[2].text.as_deref().map(str::len), Some(MAX_TEXT));
        assert_eq!(s.tl.redactions(), 1);
        assert_eq!(warns(&all), 1);
        // Null control: the same text without the secret stays.
        let mut s = Shell::new();
        s.run(1, 1, "mysql -u root db", 0, "/");
        assert_eq!(
            cmd_list(&s.events)[0].text.as_deref(),
            Some("mysql -u root db")
        );
    }

    #[test]
    fn a_text_that_is_not_utf8_is_written_with_a_warning() {
        let mut s = Shell::new();
        s.tl.enter(0, t(300));
        s.send(mark(
            1,
            Kind::Start {
                hist: Some(1),
                text: b"echo caf\xe9".to_vec(),
            },
        ));
        s.send(d(2, 0, "/"));
        let all = s.events.clone();
        assert_eq!(cmd_list(&all)[0].text.as_deref(), Some("echo caf\u{fffd}"));
        assert_eq!(warns(&all), 1);
    }

    #[test]
    fn the_end_in_the_middle_of_a_command_leaves_no_status() {
        let mut s = Shell::new();
        s.tl.enter(s.off, t(300));
        s.send(c(1, 1, "exit"));
        let start = s.off;
        let (events, coverage) = s.tl.finish(start + 50, t(400));
        let cmds = cmd_list(&events);
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].status, None);
        assert_eq!(cmds[0].end, None);
        assert_eq!(cmds[0].text.as_deref(), Some("exit"));
        assert_eq!((cmds[0].off, cmds[0].len), (start, 50));
        assert_eq!(coverage, Coverage::Full);
    }

    #[test]
    fn the_coverage_says_none_gap_or_full() {
        // None: no mark at all, or only `NOMARKS`.
        let mut tl = Timeline::new();
        assert!(matches!(tl.finish(0, t(1)).1, Coverage::None { .. }));
        let mut tl = Timeline::new();
        tl.no_marks("ps1");
        match tl.finish(0, t(1)).1 {
            Coverage::None { reason } => assert!(reason.contains("PS1")),
            other => panic!("{other:?}"),
        }
        // Gap: the marks stop (PS1 was changed), lines are entered after that.
        let mut s = Shell::new();
        s.run(1, 1, "PS1='$ '", 0, "/");
        s.tl.enter(s.off, t(500));
        s.send(c(2, 2, "echo x"));
        s.tl.enter(s.off, t(510));
        s.tl.enter(s.off, t(520));
        match s.tl.finish(s.off, t(600)).1 {
            Coverage::Gap {
                since,
                enters,
                cause: None,
            } => {
                assert_eq!(enters, 2);
                assert_eq!(since, t(s.clock).into());
            }
            other => panic!("{other:?}"),
        }
        // Full: the same session without the lines after the last mark (null control).
        let mut s = Shell::new();
        s.run(1, 1, "PS1='$ '", 0, "/");
        s.tl.enter(s.off, t(500));
        s.send(c(2, 2, "exit"));
        assert_eq!(s.tl.finish(s.off, t(600)).1, Coverage::Full);
        // A normal end at the prompt is full as well.
        let mut s = Shell::new();
        s.run(1, 1, "id", 0, "/");
        assert_eq!(s.tl.finish(s.off, t(600)).1, Coverage::Full);
    }

    #[test]
    fn a_gap_is_found_on_a_shell_without_c_as_well() {
        let mut s = Shell::new();
        s.tl.enter(s.off, t(500));
        s.tl.enter(s.off, t(501));
        s.tl.enter(s.off, t(502));
        assert!(matches!(
            s.tl.finish(s.off, t(600)).1,
            Coverage::Gap { enters: 2, .. }
        ));
    }

    // --- lines typed before their prompt, and every other way in which a command can be missing (F1, A4)

    fn t_mark(seq: u64, hist: Option<u64>, text: &str) -> Mark {
        mark(
            seq,
            Kind::Text {
                hist,
                text: text.as_bytes().to_vec(),
            },
        )
    }

    /// A shell below bash 4.4 at its first prompt: `T` without number and text, `D`, `A`, `B`.
    fn old_shell() -> Shell {
        let mut s = Shell::bare();
        s.send(t_mark(1, None, ""));
        s.send(d(1, 0, "/"));
        s.send(a(1, 1));
        s.send(b(1));
        s
    }

    /// The prompt after command `n` of such a shell: `T` with its text, `D`, `A`, `B`.
    fn old_prompt(s: &mut Shell, n: u64, text: &str) {
        s.send(t_mark(n + 1, Some(n), text));
        s.send(d(n + 1, 0, "/"));
        s.send(a(n + 1, n + 1));
        s.send(b(n + 1));
    }

    fn cause_of(coverage: &Coverage) -> Option<&str> {
        match coverage {
            Coverage::Gap { cause, .. } => cause.as_deref(),
            _ => None,
        }
    }

    /// What the shell writes when it finds a line in its input at its prompt: the line again, with a line feed.
    fn echo(s: &mut Shell) {
        s.tl.line_feed();
    }

    #[test]
    fn a_last_line_typed_before_its_prompt_in_a_shell_without_c_is_a_doubt_and_no_command_is_made_up_for_it()
     {
        // `sleep 1` Enter, `exit` Enter in one write: the second Enter comes while the first runs. At the prompt the shell
        // reads `exit` from its input (a line feed after `B`) and the session ends in it. Nothing at the end says
        // whether that line ran: one command, and a gap with its cause.
        let mut s = old_shell();
        s.tl.enter(s.off, t(300));
        s.tl.enter(s.off, t(300));
        old_prompt(&mut s, 1, "sleep 1");
        echo(&mut s);
        let (events, coverage) = s.tl.finish(s.off + 5, t(400));
        assert!(events.is_empty(), "{events:?}");
        assert_eq!(s.tl.commands(), 1);
        assert!(
            matches!(coverage, Coverage::Gap { enters: 1, .. }) && cause_of(&coverage).is_some(),
            "{coverage:?}"
        );
        // The session is killed while the second runs and a third was typed ahead of it: a doubt, with its cause.
        let mut s = old_shell();
        s.tl.enter(s.off, t(300));
        s.tl.enter(s.off, t(300));
        old_prompt(&mut s, 1, "sleep 1");
        echo(&mut s);
        s.tl.enter(s.off, t(310));
        let (events, coverage) = s.tl.finish(s.off + 5, t(400));
        assert!(events.is_empty(), "{events:?}");
        assert_eq!(s.tl.commands(), 1);
        assert!(
            matches!(coverage, Coverage::Gap { enters: 2, .. }) && cause_of(&coverage).is_some(),
            "{coverage:?}"
        );
        // Without the line feed and without a key the end says nothing either: a doubt (the price of not guessing).
        let mut s = old_shell();
        s.tl.enter(s.off, t(300));
        s.tl.enter(s.off, t(300));
        old_prompt(&mut s, 1, "sleep 1");
        let (events, coverage) = s.tl.finish(s.off + 5, t(400));
        assert!(events.is_empty(), "{events:?}");
        assert!(
            matches!(coverage, Coverage::Gap { enters: 1, .. }),
            "{coverage:?}"
        );
        // Null control: the same session without the second line is full.
        let mut s = old_shell();
        s.tl.enter(s.off, t(300));
        old_prompt(&mut s, 1, "sleep 1");
        assert_eq!(s.tl.finish(s.off + 5, t(400)).1, Coverage::Full);
    }

    #[test]
    fn a_line_typed_ahead_in_the_middle_is_a_command_with_its_text_and_a_start_that_is_the_prompt_before_it()
     {
        let mut s = old_shell();
        s.tl.enter(s.off, t(300));
        s.tl.enter(s.off, t(300));
        old_prompt(&mut s, 1, "sleep 1");
        echo(&mut s);
        let prompt_b = s.off;
        old_prompt(&mut s, 2, "echo two");
        let (events, coverage) = s.tl.finish(s.off, t(400));
        assert!(events.is_empty());
        assert_eq!(coverage, Coverage::Full);
        let all = s.events.clone();
        let cmds = cmd_list(&all);
        assert_eq!(cmds.len(), 2);
        assert_eq!(cmds[1].text.as_deref(), Some("echo two"));
        assert_eq!(cmds[1].start_source, StartSource::Ahead);
        // It began after the `B` of the prompt before it, and its range holds what came after that.
        assert_eq!(cmds[1].off, prompt_b);
        assert!(cmds[1].len > 0);
        assert_eq!(cmds[0].start_source, StartSource::Enter);
    }

    #[test]
    fn a_line_typed_between_d_and_b_is_typed_ahead_as_well() {
        // The shell reads it at `B` (a line feed): it runs, and the session ends in it. Not guessed at the end: a doubt.
        let mut s = old_shell();
        s.tl.enter(s.off, t(300));
        s.send(t_mark(2, Some(1), "ls"));
        s.send(d(2, 0, "/"));
        s.send(a(2, 2));
        s.tl.enter(s.off, t(310));
        s.send(b(2));
        echo(&mut s);
        let (events, coverage) = s.tl.finish(s.off, t(400));
        assert!(events.is_empty(), "{events:?}");
        assert_eq!(s.tl.commands(), 1);
        assert!(
            matches!(coverage, Coverage::Gap { enters: 1, .. }),
            "{coverage:?}"
        );
        // The session ends before the `B` comes: no command is open, the line is the only doubt, and it says why.
        let mut s = old_shell();
        s.tl.enter(s.off, t(300));
        s.send(t_mark(2, Some(1), "ls"));
        s.send(d(2, 0, "/"));
        s.send(a(2, 2));
        s.tl.enter(s.off, t(310));
        let (_, coverage) = s.tl.finish(s.off, t(400));
        assert!(
            matches!(coverage, Coverage::Gap { enters: 1, .. }),
            "{coverage:?}"
        );
        assert!(cause_of(&coverage).is_some());
        // The doubt begins at the Enter of that line, not at the last mark.
        match coverage {
            Coverage::Gap { since, .. } => assert_eq!(since, t(310).into()),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_line_at_a_clean_prompt_settles_an_enter_that_may_have_answered_a_program() {
        // `sudo ls`, its password, then `exit` typed at a clean prompt (no line feed after `B`): full.
        let mut s = old_shell();
        s.tl.enter(s.off, t(300));
        s.tl.enter(s.off, t(301));
        old_prompt(&mut s, 1, "sudo ls");
        s.tl.enter(s.off, t(320));
        assert_eq!(s.tl.finish(s.off + 5, t(400)).1, Coverage::Full);
        // Any key settles it, Ctrl-D too. The end of the session without a key does not: nothing says what the Enter was.
        let mut s = old_shell();
        s.tl.enter(s.off, t(300));
        s.tl.enter(s.off, t(301));
        old_prompt(&mut s, 1, "sudo ls");
        s.tl.key(false, s.off, t(320));
        assert_eq!(s.tl.finish(s.off + 5, t(400)).1, Coverage::Full);
        let mut s = old_shell();
        s.tl.enter(s.off, t(300));
        s.tl.enter(s.off, t(301));
        old_prompt(&mut s, 1, "sudo ls");
        let coverage = s.tl.finish(s.off, t(400)).1;
        assert!(
            matches!(coverage, Coverage::Gap { enters: 1, .. }),
            "{coverage:?}"
        );
        assert_eq!(s.tl.commands(), 1);
        // Null control: with a line feed after `B` a line was waiting, and a key does not settle it.
        let mut s = old_shell();
        s.tl.enter(s.off, t(300));
        s.tl.enter(s.off, t(301));
        old_prompt(&mut s, 1, "sudo ls");
        echo(&mut s);
        s.tl.key(false, s.off, t(320));
        let (events, coverage) = s.tl.finish(s.off, t(400));
        assert!(events.is_empty(), "{events:?}");
        assert!(
            matches!(coverage, Coverage::Gap { enters: 1, .. }),
            "{coverage:?}"
        );
    }

    #[test]
    fn the_output_is_only_looked_at_for_a_line_feed_while_the_first_key_after_a_prompt_is_awaited()
    {
        let mut s = old_shell();
        // No line typed ahead: nothing to tell apart.
        assert!(!s.tl.wants_line_feed());
        s.tl.enter(s.off, t(300));
        assert!(!s.tl.wants_line_feed());
        // A line typed ahead is counted, and the next prompt awaits its first key.
        s.tl.enter(s.off, t(300));
        old_prompt(&mut s, 1, "one");
        assert!(s.tl.wants_line_feed());
        // The first key (no Enter) decides; after it the output is not looked at any more.
        s.tl.key(false, s.off, t(310));
        assert!(!s.tl.wants_line_feed());
    }

    #[test]
    fn a_key_that_is_no_enter_decides_and_a_later_line_feed_is_a_completion_list_not_a_line_taken()
    {
        let mut s = old_shell();
        s.tl.enter(s.off, t(300));
        s.tl.enter(s.off, t(301));
        old_prompt(&mut s, 1, "one");
        s.tl.key(false, s.off, t(310));
        echo(&mut s);
        let (events, coverage) = s.tl.finish(s.off, t(400));
        assert!(cmd_list(&events).is_empty());
        assert_eq!(s.tl.commands(), 1);
        assert_eq!(coverage, Coverage::Full);
    }

    #[test]
    fn the_enter_after_a_line_feed_is_one_more_line_typed_ahead_and_both_are_a_doubt_at_the_end() {
        let mut s = old_shell();
        s.tl.enter(s.off, t(300));
        s.tl.enter(s.off, t(301));
        old_prompt(&mut s, 1, "one");
        echo(&mut s);
        s.tl.enter(s.off, t(310));
        let (events, coverage) = s.tl.finish(s.off, t(400));
        assert!(events.is_empty(), "{events:?}");
        assert_eq!(s.tl.commands(), 1);
        assert!(
            matches!(coverage, Coverage::Gap { enters: 2, .. }),
            "{coverage:?}"
        );
    }

    #[test]
    fn a_completion_list_draws_the_prompt_again_and_answers_no_enter() {
        // `one` and `two` in one write; `ec` and Tab Tab typed while `two` runs, then `exit` typed ahead. The lists draw the
        // prompt again (the same number); that is no empty line. `exit` waits in the input: at the end it is a doubt, not a command.
        let mut s = old_shell();
        s.tl.enter(s.off, t(300));
        s.tl.enter(s.off, t(300));
        old_prompt(&mut s, 1, "one");
        echo(&mut s);
        s.tl.key(false, s.off, t(310));
        s.tl.key(false, s.off, t(311));
        s.tl.enter(s.off, t(320));
        old_prompt(&mut s, 2, "two");
        for _ in 0..2 {
            echo(&mut s);
            s.send(t_mark(3, Some(2), "two"));
            s.send(d(3, 0, "/"));
            s.send(a(3, 3));
            s.send(b(3));
        }
        echo(&mut s);
        let (events, coverage) = s.tl.finish(s.off, t(400));
        assert!(events.is_empty(), "{events:?}");
        assert_eq!(s.tl.commands(), 2);
        assert!(matches!(coverage, Coverage::Gap { .. }), "{coverage:?}");
        // Null control: the same redraws after an empty Enter (no key) answer the Enters that were counted.
        let mut s = old_shell();
        s.tl.enter(s.off, t(300));
        s.tl.enter(s.off, t(300));
        old_prompt(&mut s, 1, "one");
        s.send(t_mark(2, Some(1), "one"));
        s.send(d(2, 0, "/"));
        s.send(a(2, 2));
        s.send(b(2));
        assert_eq!(s.tl.finish(s.off, t(400)).1, Coverage::Full);
        assert_eq!(s.tl.commands(), 1);
    }

    #[test]
    fn keys_before_the_enter_or_before_the_c_of_a_command_do_not_hold_back_the_answer_of_an_empty_line()
     {
        // A key, then the Enter that starts `one`, then one more Enter: an empty line typed ahead. The prompt drawn
        // again for it answers it (the keys belong to the command that started), and the echo after it is no line taken.
        let mut s = old_shell();
        s.tl.key(false, s.off, t(290));
        s.tl.enter(s.off, t(300));
        s.tl.enter(s.off, t(301));
        old_prompt(&mut s, 1, "one");
        s.send(t_mark(2, Some(1), "one"));
        s.send(d(2, 0, "/"));
        s.send(a(2, 2));
        s.send(b(2));
        echo(&mut s);
        let (events, coverage) = s.tl.finish(s.off, t(400));
        assert!(cmd_list(&events).is_empty(), "{events:?}");
        assert_eq!((s.tl.commands(), coverage), (1, Coverage::Full));
        // The same with `C`: the key comes between the Enter and the `C`.
        let mut s = Shell::new();
        s.tl.enter(s.off, t(300));
        s.tl.key(false, s.off, t(301));
        s.tl.enter(s.off, t(302));
        s.send(c(1, 1, "one"));
        s.send(d(2, 0, "/"));
        s.send(a(2, 2));
        s.send(b(2));
        s.send(d(2, 0, "/"));
        s.send(a(2, 2));
        s.send(b(2));
        echo(&mut s);
        let (events, coverage) = s.tl.finish(s.off, t(400));
        assert!(cmd_list(&events).is_empty(), "{events:?}");
        assert_eq!((s.tl.commands(), coverage), (1, Coverage::Full));
    }

    #[test]
    fn a_line_typed_while_a_command_that_was_typed_ahead_runs_is_a_doubt_at_the_end_and_no_command()
    {
        // Three lines ran: `one`, `two` (typed ahead, it runs from its line feed) and `exit` (typed while `two` runs).
        // The Enter of `exit` comes after the line feed: it is one more line typed ahead, not one at a clean prompt.
        let mut s = old_shell();
        s.tl.enter(s.off, t(300));
        s.tl.enter(s.off, t(300));
        old_prompt(&mut s, 1, "one");
        echo(&mut s);
        s.tl.enter(s.off, t(320));
        // `two` ends, and the prompt shows `exit` that is waiting in the input: its line feed, the session ends in it.
        old_prompt(&mut s, 2, "two");
        echo(&mut s);
        let (events, coverage) = s.tl.finish(s.off, t(400));
        assert!(events.is_empty(), "{events:?}");
        assert_eq!(s.tl.commands(), 2);
        assert!(matches!(coverage, Coverage::Gap { .. }), "{coverage:?}");
        // Killed while `two` runs: `exit` may be waiting, may not: a doubt.
        let mut s = old_shell();
        s.tl.enter(s.off, t(300));
        s.tl.enter(s.off, t(300));
        old_prompt(&mut s, 1, "one");
        echo(&mut s);
        s.tl.enter(s.off, t(320));
        let (_, coverage) = s.tl.finish(s.off, t(400));
        assert_eq!(s.tl.commands(), 1);
        assert!(matches!(coverage, Coverage::Gap { .. }), "{coverage:?}");
    }

    #[test]
    fn an_empty_line_typed_ahead_is_answered_by_the_prompt_that_is_drawn_again() {
        let mut s = old_shell();
        s.tl.enter(s.off, t(300));
        s.tl.enter(s.off, t(300));
        old_prompt(&mut s, 1, "true");
        // The empty line: the same number again, T is the old one and is ignored.
        s.send(t_mark(2, Some(1), "true"));
        s.send(d(2, 0, "/"));
        s.send(a(2, 2));
        s.send(b(2));
        assert_eq!(s.tl.finish(s.off, t(400)).1, Coverage::Full);
        assert_eq!(s.tl.commands(), 1);
    }

    #[test]
    fn the_lines_of_a_command_over_more_lines_are_no_lines_typed_ahead() {
        let mut s = old_shell();
        s.tl.enter(s.off, t(300));
        s.send(mark(1, Kind::More));
        s.send(b(1));
        s.tl.enter(s.off, t(305));
        s.send(mark(1, Kind::More));
        s.send(b(1));
        s.tl.enter(s.off, t(306));
        old_prompt(&mut s, 1, "for i in 1; do\n echo\ndone");
        assert_eq!(s.tl.finish(s.off, t(400)).1, Coverage::Full);
    }

    #[test]
    fn in_a_shell_with_c_a_line_typed_during_a_command_is_no_gap_and_each_line_has_its_own_c() {
        let mut s = Shell::new();
        s.tl.enter(s.off, t(300));
        s.send(c(1, 1, "sleep 1"));
        s.tl.enter(s.off, t(301));
        s.tl.enter(s.off, t(302));
        s.send(d(2, 0, "/"));
        s.send(a(2, 2));
        s.send(b(2));
        s.send(c(2, 2, "echo two"));
        s.send(d(3, 0, "/"));
        s.send(a(3, 3));
        s.send(b(3));
        s.send(c(3, 3, "exit"));
        assert_eq!(s.tl.finish(s.off, t(400)).1, Coverage::Full);
        assert_eq!(s.tl.commands(), 3);
        // Typed between D and B: the line feed after `B` says that the shell read it; the C of that line settles it.
        let mut s = Shell::new();
        s.send(d(2, 0, "/"));
        s.send(a(2, 2));
        s.tl.enter(s.off, t(310));
        s.send(b(2));
        echo(&mut s);
        s.send(c(2, 2, "exit"));
        assert_eq!(s.tl.finish(s.off, t(400)).1, Coverage::Full);
        assert_eq!(
            s.tl.commands(),
            2,
            "the first command ended with the D, and `exit`"
        );
        // Without the `C` (lost) nothing at the end says that the line ran: a doubt, and no command made up.
        let mut s = Shell::new();
        s.send(d(2, 0, "/"));
        s.send(a(2, 2));
        s.tl.enter(s.off, t(310));
        s.send(b(2));
        echo(&mut s);
        let coverage = s.tl.finish(s.off, t(400)).1;
        assert!(
            matches!(coverage, Coverage::Gap { enters: 1, .. }),
            "{coverage:?}"
        );
        assert_eq!(s.tl.commands(), 1);
        // The session ends before `B`: the line is a doubt.
        let mut s = Shell::new();
        s.send(d(2, 0, "/"));
        s.send(a(2, 2));
        s.tl.enter(s.off, t(310));
        assert!(matches!(
            s.tl.finish(s.off, t(400)).1,
            Coverage::Gap { enters: 1, .. }
        ));
    }

    #[test]
    fn a_mark_that_does_not_fit_is_a_gap_unless_it_is_only_a_text() {
        // A number that skipped ahead: a command was lost with it.
        let mut s = Shell::new();
        s.run(1, 1, "one", 0, "/");
        s.send(c(5, 5, "far"));
        let (_, coverage) = s.tl.finish(s.off, t(400));
        assert!(matches!(coverage, Coverage::Gap { .. }), "{coverage:?}");
        assert!(cause_of(&coverage).is_some());
        // A mark of a shell that is not open.
        let mut s = Shell::new();
        s.send(inner(B3, d(1, 0, "/")));
        assert!(matches!(s.tl.finish(s.off, t(400)).1, Coverage::Gap { .. }));
        // A `T` with a number that does not fit changes nothing, and is no gap (it loses no command).
        let mut s = Shell::new();
        let events = s.tl.mark(t_mark(9, Some(9), "copy"), 900, t(500));
        assert_eq!(warns(&events), 1);
        assert_eq!(s.tl.finish(s.off, t(600)).1, Coverage::Full);
    }

    #[test]
    fn a_shell_of_the_session_that_cannot_set_marks_is_a_gap_once_marks_have_come() {
        let mut s = Shell::new();
        s.tl.no_marks("ps1");
        let (_, coverage) = s.tl.finish(s.off, t(400));
        assert!(matches!(coverage, Coverage::Gap { .. }), "{coverage:?}");
        assert!(cause_of(&coverage).is_some());
    }

    #[test]
    fn a_line_typed_ahead_in_a_shell_that_is_closed_is_still_in_doubt() {
        let mut s = Shell::new();
        s.tl.enter(s.off, t(300));
        s.send(c(1, 1, "shsu"));
        assert!(s.tl.open_level(B2).is_empty());
        s.send(inner(B2, d(1, 0, "/root")));
        s.send(inner(B2, a(1, 1)));
        s.tl.enter(s.off, t(310));
        let _ = s.tl.close_level(B2, s.off, t(320));
        let (_, coverage) = s.tl.finish(s.off, t(400));
        assert!(
            matches!(coverage, Coverage::Gap { enters: 1, .. }),
            "{coverage:?}"
        );
    }

    #[test]
    fn output_with_a_line_feed_after_the_prompt_and_then_a_key_is_no_command_at_the_end() {
        // An Enter that answered a program is counted; a background job writes a line feed after `B`; the user types a
        // letter and the connection ends. The line feed is no echo of a line: no command is made up, and the end says
        // that an Enter is not explained.
        let mut s = old_shell();
        s.tl.enter(s.off, t(300));
        s.tl.enter(s.off, t(301));
        old_prompt(&mut s, 1, "sudo ls");
        echo(&mut s);
        s.tl.key(false, s.off, t(310));
        let (events, coverage) = s.tl.finish(s.off, t(400));
        assert!(events.is_empty(), "{events:?}");
        assert_eq!(s.tl.commands(), 1);
        assert!(
            matches!(coverage, Coverage::Gap { enters: 1, .. }) && cause_of(&coverage).is_some(),
            "{coverage:?}"
        );
    }

    #[test]
    fn a_connection_that_is_cut_with_lines_waiting_and_no_key_is_a_doubt_with_their_count() {
        let mut s = old_shell();
        for n in 0..4 {
            s.tl.enter(s.off, t(300 + n));
        }
        old_prompt(&mut s, 1, "one");
        let (events, coverage) = s.tl.finish(s.off, t(400));
        assert!(events.is_empty(), "{events:?}");
        assert_eq!(s.tl.commands(), 1);
        assert!(
            matches!(coverage, Coverage::Gap { enters: 3, .. }) && cause_of(&coverage).is_some(),
            "{coverage:?}"
        );
    }

    #[test]
    fn two_lines_typed_at_once_in_a_shell_that_is_closed_after_the_first_stay_a_doubt() {
        // `exit` and one more line in one write at the prompt of a shsu shell: the shell ends in the first, the second
        // was never read. The count of the closed shell goes to the end (else this becomes `full`).
        let run = |lines: u32| {
            let mut s = Shell::new();
            s.tl.enter(s.off, t(300));
            s.send(c(1, 1, "shsu"));
            assert!(s.tl.open_level(B2).is_empty());
            s.send(inner(B2, d(1, 0, "/root")));
            s.send(inner(B2, a(1, 1)));
            s.send(inner(B2, b(1)));
            for n in 0..lines {
                s.tl.enter(s.off, t(310 + u64::from(n)));
            }
            let _ = s.tl.close_level(B2, s.off, t(320));
            // The outer shell has its prompt again: no command is open, only the count of the closed shell is left.
            s.send(d(2, 0, "/"));
            s.send(a(2, 2));
            s.send(b(2));
            s.tl.finish(s.off, t(400)).1
        };
        assert!(
            matches!(run(2), Coverage::Gap { enters: 1, .. }),
            "{:?}",
            run(2)
        );
        // Null control: one line is the command that ended the shell.
        assert_eq!(run(1), Coverage::Full);
    }

    #[test]
    fn several_lines_that_wait_are_all_settled_by_the_first_key_at_a_clean_prompt() {
        // `one`, then two answers to a program (Enters with no line): at the next prompt the first key settles both.
        let run = |key: bool| {
            let mut s = old_shell();
            s.tl.enter(s.off, t(300));
            s.tl.enter(s.off, t(301));
            s.tl.enter(s.off, t(302));
            old_prompt(&mut s, 1, "sudo ls");
            if key {
                s.tl.key(false, s.off, t(310));
            }
            (s.tl.finish(s.off, t(400)).1, s.tl.commands())
        };
        assert_eq!(run(true), (Coverage::Full, 1));
        // Null control: without the key the two Enters are not settled and the end is a doubt with both.
        let (coverage, found) = run(false);
        assert!(
            matches!(coverage, Coverage::Gap { enters: 2, .. }),
            "{coverage:?}"
        );
        assert_eq!(found, 1);
    }

    #[test]
    fn a_text_of_a_line_that_nothing_announced_is_kept_for_its_command() {
        // F1, middle case: no `C`, no first Enter for it, and its text came before its `D`.
        let mut s = old_shell();
        s.tl.enter(s.off, t(300));
        s.tl.enter(s.off, t(300));
        old_prompt(&mut s, 1, "one");
        old_prompt(&mut s, 2, "two");
        let all = s.events.clone();
        let texts: Vec<_> = cmd_list(&all).iter().map(|c| c.text.clone()).collect();
        assert_eq!(
            texts,
            vec![Some("one".to_string()), Some("two".to_string())]
        );
    }

    // --- levels

    #[test]
    fn a_shell_of_shsu_is_a_level_of_its_own() {
        let mut s = Shell::new();
        s.tl.enter(s.off, t(300));
        s.send(c(1, 1, "shsu"));
        assert!(s.tl.open_level(B2).is_empty());
        // The inner shell counts from 1 as well.
        s.send(inner(B2, d(1, 0, "/root")));
        s.send(inner(B2, a(1, 1)));
        s.send(inner(B2, b(1)));
        s.tl.enter(s.off, t(310));
        s.send(inner(B2, c(1, 1, "whoami")));
        s.send(inner(B2, d(2, 0, "/root")));
        s.send(inner(B2, a(2, 2)));
        s.send(inner(B2, b(2)));
        let closed = s.tl.close_level(B2, s.off, t(320));
        assert!(closed.is_empty());
        // Back in the outer shell: its next prompt.
        s.send(d(2, 0, "/home/u"));
        let all = s.events.clone();
        let cmds = cmd_list(&all);
        assert_eq!(cmds.len(), 2);
        assert_eq!(
            (cmds[0].text.as_deref(), cmds[0].level, cmds[0].nr),
            (Some("whoami"), 1, 1)
        );
        assert_eq!(
            (cmds[1].text.as_deref(), cmds[1].level, cmds[1].nr),
            (Some("shsu"), 0, 2)
        );
        assert_eq!(warns(&all), 0);
    }

    #[test]
    fn the_next_prompt_of_the_outer_shell_closes_the_level_without_an_end() {
        // Equal numbers do not matter: the inner shell has its own name.
        let mut s = Shell::new();
        s.tl.enter(s.off, t(300));
        s.send(c(1, 1, "shsu"));
        assert!(s.tl.open_level(B2).is_empty());
        s.send(inner(B2, d(1, 0, "/root")));
        s.send(inner(B2, a(1, 1)));
        s.send(inner(B2, b(1)));
        s.tl.enter(s.off, t(310));
        s.send(inner(B2, c(1, 1, "exit")));
        s.send(d(2, 0, "/home/u"));
        let all = s.events.clone();
        let cmds = cmd_list(&all);
        assert_eq!(cmds.len(), 2);
        assert_eq!((cmds[0].level, cmds[0].status), (1, None));
        assert_eq!((cmds[1].level, cmds[1].status), (0, Some(0)));
        // The inner shell is gone: its marks are not taken any more (null control: before, they were).
        let before = s.events.len();
        s.send(inner(B2, a(2, 2)));
        assert_eq!(s.events.len(), before + 1, "one warn");
        assert_eq!(cmd_list(&s.events).len(), 2);
    }

    #[test]
    fn a_prompt_with_a_number_that_skipped_ahead_also_closes_the_shells_above_it() {
        let mut s = Shell::new();
        s.tl.enter(s.off, t(300));
        s.send(c(1, 1, "shsu"));
        assert!(s.tl.open_level(B2).is_empty());
        s.send(inner(B2, d(1, 0, "/root")));
        s.send(inner(B2, a(1, 1)));
        s.send(inner(B2, b(1)));
        // The `D` 2 of the outer shell did not come, the `D` 3 does: the inner shell is gone.
        s.send(d(3, 0, "/home/u"));
        let again = s.tl.mark(inner(B2, a(2, 2)), s.off + 5, t(900));
        assert_eq!(
            warns(&again),
            1,
            "the inner shell is closed: its name is not open any more"
        );
    }

    #[test]
    fn a_line_whose_c_was_lost_is_closed_by_the_next_c_and_a_number_that_moved_for_nothing_is_a_gap()
     {
        // The Enter started the line, its `C` 1 is lost, the `C` 2 of the next line comes: two commands.
        let mut s = Shell::new();
        s.tl.enter(s.off, t(300));
        s.send(c(2, 2, "echo b"));
        s.send(d(3, 0, "/"));
        s.send(a(3, 3));
        s.send(b(3));
        let all = s.events.clone();
        let cmds = cmd_list(&all);
        assert_eq!(cmds.len(), 2);
        assert_eq!(
            (cmds[0].start_source, cmds[0].status),
            (StartSource::Enter, None)
        );
        assert_eq!(
            cmds[1].text.as_deref(),
            None,
            "history 2 is not the entry the prompt said"
        );
        assert_eq!(s.tl.finish(s.off, t(400)).1, Coverage::Full);
        // A `C` with the next number and nothing that ran before it (no Enter, no `C`): the number moved for a command
        // that nothing saw.
        let mut s = Shell::new();
        s.send(c(2, 2, "echo b"));
        s.send(d(3, 0, "/"));
        let (_, coverage) = s.tl.finish(s.off, t(400));
        assert!(
            matches!(coverage, Coverage::Gap { enters: 0, .. }) && cause_of(&coverage).is_some(),
            "{coverage:?}"
        );
    }

    #[test]
    fn a_prompt_with_the_current_number_cannot_reset_a_command_that_runs() {
        let mut s = Shell::new();
        s.tl.enter(s.off, t(300));
        s.send(c(1, 1, "sleep 9"));
        // A copy of old output: the prompt of the same number again, and a second `C`, `B`, `P`.
        let before = s.events.len();
        for m in [d(1, 0, "/x"), a(1, 1), b(1), c(1, 1, "other")] {
            let added = s.tl.mark(m, 900, t(301));
            assert_eq!((added.len(), warns(&added)), (1, 1));
        }
        assert_eq!(s.events.len(), before);
        // The command still ends with the right text and start (null control: the valid `D` closes it).
        s.send(d(2, 0, "/home/u"));
        let all = s.events.clone();
        let cmds = cmd_list(&all);
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].text.as_deref(), Some("sleep 9"));
        assert_eq!(cmds[0].start_source, StartSource::Mark);
    }

    #[test]
    fn a_mark_of_a_shell_that_is_not_open_makes_no_event_but_a_warn() {
        let mut s = Shell::new();
        // Never requested.
        let added = s.tl.mark(inner(B2, c(1, 1, "id")), 900, t(500));
        assert_eq!((added.len(), warns(&added)), (1, 1));
        let added = s.tl.mark(inner(B2, d(2, 0, "/")), 910, t(501));
        assert_eq!((added.len(), warns(&added)), (1, 1));
        // Null control: after the request the same marks are taken.
        assert!(s.tl.open_level(B2).is_empty());
        s.send(inner(B2, d(1, 0, "/root")));
        s.send(inner(B2, a(1, 1)));
        s.send(inner(B2, b(1)));
        s.send(inner(B2, c(1, 1, "id")));
        s.send(inner(B2, d(2, 0, "/root")));
        assert_eq!(cmd_list(&s.events).len(), 1);
        assert_eq!(cmd_list(&s.events)[0].level, 1);
    }

    #[test]
    fn end_closes_the_shell_with_its_name_and_the_shells_above_it() {
        let mut s = Shell::new();
        s.send(c(1, 1, "shsu"));
        assert!(s.tl.open_level(B2).is_empty());
        s.send(inner(B2, d(1, 0, "/root")));
        s.send(inner(B2, a(1, 1)));
        s.send(inner(B2, c(1, 1, "shsu")));
        assert!(s.tl.open_level(B3).is_empty());
        s.send(inner(B3, d(1, 0, "/root")));
        s.send(inner(B3, a(1, 1)));
        s.send(inner(B3, c(1, 1, "id")));
        // An END with a name that is not open does nothing but warn (null control: the open one closes).
        let wrong =
            s.tl.close_level("00000000000000000000000000000000", s.off, t(400));
        assert_eq!((wrong.len(), warns(&wrong)), (1, 1));
        let not_login = s.tl.close_level("", s.off, t(400));
        assert_eq!((not_login.len(), warns(&not_login)), (1, 1));
        assert_eq!(cmd_list(&s.events).len(), 0);
        // The END of the first inner shell closes both inner shells: two commands end without a status.
        let closed = s.tl.close_level(B2, s.off, t(401));
        let cmds = cmd_list(&closed);
        assert_eq!(cmds.len(), 2);
        assert_eq!((cmds[0].level, cmds[0].text.as_deref()), (2, Some("id")));
        assert_eq!((cmds[1].level, cmds[1].text.as_deref()), (1, Some("shsu")));
    }

    #[test]
    fn a_forged_request_opens_no_more_than_four_levels() {
        let mut tl = Timeline::new();
        let mut warnings = 0;
        for n in 0..5 {
            warnings += warns(&tl.open_level(&format!("{n:032x}")));
        }
        assert_eq!(warnings, 2);
        // Null control: four levels in all are allowed.
        let mut tl = Timeline::new();
        assert_eq!(
            (0..3)
                .map(|n| warns(&tl.open_level(&format!("{n:032x}"))))
                .sum::<usize>(),
            0
        );
    }

    #[test]
    fn a_forged_end_does_not_close_the_first_level() {
        let mut s = Shell::new();
        assert_eq!(warns(&s.tl.close_level(B2, s.off, t(1))), 1);
        s.run(1, 1, "id", 0, "/");
        assert_eq!(cmd_list(&s.events).len(), 1);
    }

    #[test]
    fn a_replay_of_the_whole_session_in_the_same_session_changes_nothing() {
        let mut s = Shell::new();
        s.run(1, 1, "one", 0, "/");
        s.run(2, 2, "two", 0, "/");
        s.run(3, 3, "three", 0, "/");
        let recorded = cmd_list(&s.events).len();
        assert_eq!(recorded, 3);
        let (off, clock) = (s.off, s.clock);
        // The host prints the whole session again (`cat typescript`), marks with a valid M and all.
        let mut replay = Vec::new();
        let script = [
            d(1, 0, "/home/u"),
            a(1, 1),
            b(1),
            c(1, 1, "one"),
            d(2, 0, "/"),
            a(2, 2),
            b(2),
            c(2, 2, "two"),
            d(3, 0, "/"),
            a(3, 3),
            b(3),
            c(3, 3, "three"),
            d(4, 0, "/"),
        ];
        for (i, m) in script.into_iter().enumerate() {
            replay.extend(s.tl.mark(m, off + i as u64, t(clock + 10)));
        }
        // Of the 13 marks, those with the current number (4 after the three commands) are the prompt of the end: none.
        assert_eq!(cmd_list(&replay).len(), 0);
        assert!(warns(&replay) >= 1);
        // The session goes on as if nothing happened.
        s.run(4, 4, "four", 0, "/");
        assert_eq!(cmd_list(&s.events).len(), 4);
    }

    #[test]
    fn a_connection_mark_is_taken_once_and_only_with_addresses_and_ports() {
        let mut tl = Timeline::new();
        let ok = tl.conn(b"10.0.0.1 5000 10.0.0.2 22");
        assert_eq!(
            ok,
            vec![Event::Conn(Conn {
                client_ip: "10.0.0.1".into(),
                client_port: 5000,
                server_ip: "10.0.0.2".into(),
                server_port: 22
            })]
        );
        assert_eq!(warns(&tl.conn(b"10.0.0.1 5000 10.0.0.2 22")), 1);
        for bad in [
            &b"10.0.0.1 5000 10.0.0.2"[..],
            b"10.0.0.1 5000 10.0.0.2 22 x",
            b"a 5000 10.0.0.2 22",
            b"10.0.0.1 99999 10.0.0.2 22",
            b"10.0.0.1 5000 10.0.0.2 22\n",
            b"\xff",
        ] {
            let mut tl = Timeline::new();
            assert_eq!(warns(&tl.conn(bad)), 1, "{bad:?}");
        }
        let mut tl = Timeline::new();
        assert!(matches!(
            tl.conn(b"::1 5000 fe80::1 22").as_slice(),
            [Event::Conn(_)]
        ));
    }

    #[test]
    fn a_key_reaches_the_timeline_only_as_a_yes_or_no_for_enter_and_never_the_events() {
        // `key` takes a yes or no for Enter, a place and a time: what the user typed has no way in.
        let mut s = Shell::new();
        s.tl.key(false, s.off, t(299));
        s.tl.key(true, s.off, t(300));
        s.run(1, 1, "echo a", 0, "/");
        let json = serde_json::to_string(&s.events).unwrap_or_default();
        assert!(!json.contains("typed"), "{json}");
        // Null control: the text that the shell announced is in the events, so the check can see a text.
        assert!(json.contains("echo a"), "{json}");
    }

    #[test]
    fn the_first_text_of_a_shell_is_its_start_only_without_a_number_and_without_a_text() {
        let text = |hist: Option<u64>, text: &[u8]| {
            let mut tl = Timeline::new();
            let added = tl.mark(
                mark(
                    1,
                    Kind::Text {
                        hist,
                        text: text.to_vec(),
                    },
                ),
                10,
                t(1),
            );
            warns(&added)
        };
        // Null control: no number and no text is the start of the shell, and is taken.
        assert_eq!(text(None, b""), 0);
        // A number, or a text, is a copy of old output at the start of a shell: ignored.
        assert_eq!(text(Some(3), b""), 1);
        assert_eq!(text(None, b"ls"), 1);
        assert_eq!(text(Some(3), b"ls"), 1);
    }

    #[test]
    fn a_line_that_nothing_answered_is_open_only_when_a_command_or_an_enter_is_open() {
        // Nothing open, an Enter at a prompt that is drawn but not ended: typed ahead, and the gap says so.
        let mut s = Shell::bare();
        s.send(d(1, 0, "/"));
        s.send(a(1, 1));
        s.tl.enter(s.off, t(500));
        match s.tl.finish(s.off, t(600)).1 {
            Coverage::Gap {
                enters: 1,
                cause: Some(cause),
                ..
            } => assert!(cause.contains("typed before their prompt"), "{cause}"),
            other => panic!("{other:?}"),
        }
        // An Enter is open (no `C` for it): the marks stopped while it was open, and there is no other cause.
        let mut s = Shell::new();
        s.tl.enter(s.off, t(500));
        s.tl.enter(s.off, t(501));
        assert!(matches!(
            s.tl.finish(s.off, t(600)).1,
            Coverage::Gap {
                enters: 1,
                cause: None,
                ..
            }
        ));
        // A command is open (its `C` came), no Enter of the line is left.
        let mut s = Shell::new();
        s.tl.enter(s.off, t(500));
        s.send(c(1, 1, "sleep 9"));
        s.tl.enter(s.off, t(501));
        assert!(matches!(
            s.tl.finish(s.off, t(600)).1,
            Coverage::Gap {
                enters: 1,
                cause: None,
                ..
            }
        ));
        // Nothing is open and no Enter came: full.
        let mut s = Shell::new();
        s.run(1, 1, "id", 0, "/");
        assert_eq!(s.tl.finish(s.off, t(600)).1, Coverage::Full);
    }

    #[test]
    fn a_mark_of_the_outer_shell_closes_the_shells_above_it_only_with_the_next_number_of_a_prompt()
    {
        // The inner shell is open; the outer shell says something that is no "next prompt".
        let open = || {
            let mut s = Shell::new();
            s.tl.enter(s.off, t(300));
            s.send(c(1, 1, "shsu"));
            s.tl.open_level(B2);
            s.send(inner(B2, d(1, 0, "/root")));
            s.send(inner(B2, a(1, 1)));
            s.send(inner(B2, b(1)));
            s
        };
        let inner_is_open = |s: &mut Shell| warns(&s.tl.mark(inner(B2, a(1, 1)), 900, t(900))) == 0;
        // The same prompt again (the same number, no command of this level runs): the inner shell stays.
        let mut s = open();
        assert!(s.tl.levels[0].started.is_some());
        let added = s.tl.mark(text_only(1), 800, t(800));
        assert_eq!(warns(&added), 0, "a text with the current number is silent");
        assert!(inner_is_open(&mut s), "a text with the current number");
        // The next number of a text (no prompt): the inner shell stays.
        let mut s = open();
        let added = s.tl.mark(text_only(2), 800, t(800));
        assert_eq!(warns(&added), 0);
        assert!(inner_is_open(&mut s), "a text with the next number");
        // The same number of a prompt while nothing runs in the outer shell: a prompt drawn again, the inner shell stays.
        let mut s = Shell::new();
        s.tl.open_level(B2);
        s.send(inner(B2, d(1, 0, "/root")));
        s.send(inner(B2, a(1, 1)));
        s.send(a(1, 1));
        assert!(inner_is_open(&mut s), "a prompt with the current number");
        // Null control: the next number of a prompt closes the inner shell, and its marks are not taken any more.
        let mut s = open();
        s.send(d(2, 0, "/home/u"));
        assert!(!inner_is_open(&mut s), "a prompt with the next number");
    }

    fn text_only(seq: u64) -> Mark {
        mark(
            seq,
            Kind::Text {
                hist: Some(seq),
                text: b"x".to_vec(),
            },
        )
    }

    #[test]
    fn a_text_is_cut_at_64_kb_before_the_character_that_does_not_end_there() {
        // A cut that never ends must be red, not a test that waits for the clock of the whole run.
        let run = |text: &str| {
            let text = text.to_string();
            let (done, got) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let mut s = Shell::new();
                s.run(1, 1, &text, 0, "/");
                let all = s.events.clone();
                let cmd = cmd_list(&all)[0].text.clone().unwrap();
                let _ = done.send((cmd.len(), warns(&all)));
            });
            got.recv_timeout(Duration::from_secs(10))
                .expect("the text was not cut in 10 seconds")
        };
        let pad = |n: usize| "a".repeat(n);
        // Exactly the limit: no cut and no note. One byte more: cut, and the note.
        assert_eq!(run(&pad(MAX_TEXT)), (MAX_TEXT, 0));
        assert_eq!(run(&pad(MAX_TEXT + 1)), (MAX_TEXT, 1));
        // A character of three bytes that begins one byte before the limit: the cut goes before it, never inside.
        assert_eq!(
            run(&format!("{}\u{20ac}", pad(MAX_TEXT - 1))),
            (MAX_TEXT - 1, 1)
        );
        // One that ends at the limit is kept whole.
        assert_eq!(
            run(&format!("{}\u{20ac}", pad(MAX_TEXT - 3))),
            (MAX_TEXT, 0)
        );
        // Three bytes over the limit in the middle of characters: the cut takes back to the last boundary.
        assert_eq!(
            run(&format!("{}{}", pad(MAX_TEXT - 2), "\u{20ac}\u{20ac}")),
            (MAX_TEXT - 2, 1)
        );
    }
}
