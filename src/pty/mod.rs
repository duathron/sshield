//! The session: `ssh` runs in a PTY of its own, and this process copies bytes between that PTY and the user's terminal.
//!
//! Three processes:
//! - the main process (this one) stays in the user's process group, so the shell sees ONE job. It owns the terminal.
//! - the monitor is the session leader of the PTY. It keeps the process group of `ssh` from being orphaned (an orphaned
//!   group cannot be stopped), starts `ssh`, and reports over a pipe: its pid, every stop, and its end.
//! - `ssh` runs in a group of its own, the foreground group of the PTY.
//!
//! A second pipe goes the other way and carries no data: the monitor does not reap `ssh` until the main process has read
//! the end and closed it. Until then `ssh` stays a zombie and its pid cannot belong to anyone else, so a signal the main
//! process sends to it can never hit a stranger.
//!
//! The main process says goodbye by writing one byte into that pipe before it closes it. If the pipe ends without the
//! byte, the main process is gone without having ended the session (SIGKILL, a crash): the monitor then runs what the
//! caller gave as `on_death`, once `ssh` has ended (the hang-up of the PTY ends it). This module knows nothing about
//! what that is.

mod escape;
mod job;
#[cfg(test)]
pub(crate) mod support;
pub(crate) mod sys;

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::raw::c_int;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};
use std::time::Instant;

use crate::handshake::{Hook, Turn};
use escape::{Action, Escape};
pub use job::run_job;

/// How the session ended: `ssh` exited with a status, or it was ended by a signal.
#[derive(Debug, PartialEq, Eq)]
pub enum Ending {
    Exit(i32),
    Signal(i32),
}

/// Run `argv` (`argv[0]` is the program, used as it stands) in a PTY of its own and give it the user's terminal.
///
/// `hook` sees every chunk of output of the program before it goes to the terminal, and every key before it goes to the
/// program (see `handshake`). `escape` is the escape character (`None`: none). Returns when the program has ended and
/// all its output is on the terminal; the terminal is back in the mode it was in before. If the tool was asked to end
/// by SIGTERM, SIGHUP, SIGINT or SIGQUIT, the result is that signal, whatever `ssh` did.
///
/// `record` are descriptors of the caller that the monitor (a copy of this process that never executes anything) must
/// not keep: it closes them first thing, so that the last copy of each is in the main process and dies with it.
///
/// `on_death` is a program to run (`argv[0]` as it stands, standard streams on `/dev/null`, at most `DEATH_LIMIT` seconds)
/// if this process is gone without having said goodbye. `None`: nothing is run.
pub fn run(
    argv: &[CString],
    term_name: &str,
    escape: Option<u8>,
    on_death: Option<&[CString]>,
    record: &[sys::Fd],
    hook: &mut dyn Hook,
) -> io::Result<Ending> {
    let mut env = environment();
    env.retain(|entry| !entry.as_bytes().starts_with(b"TERM="));
    env.extend(CString::new(format!("TERM={term_name}")));
    let exec = sys::Exec::new(argv, env)?;
    // Built here, before the fork: the monitor may only call what is async-signal-safe.
    let death = match on_death {
        Some(argv) => Some((sys::Exec::new(argv, environment())?, sys::open_null()?)),
        None => None,
    };
    let mut term = TermGuard::new(sys::STDIN).map_err(|e| match e.raw_os_error() {
        Some(libc::ENOTTY | libc::ENODEV | libc::EINVAL) => {
            io::Error::new(e.kind(), "standard input is not a terminal")
        }
        _ => io::Error::new(e.kind(), format!("cannot read the terminal settings: {e}")),
    })?;
    let original = Original::read()?;

    let (wake_r, wake_w) = sys::pipe_cloexec()?;
    sys::set_nonblocking(wake_r.as_raw_fd())?;
    sys::set_nonblocking(wake_w.as_raw_fd())?;
    PENDING.store(0, Ordering::SeqCst);
    // From here on, whichever way `run` is left, `wiring` puts the signals and the wake-up number back.
    let wiring = Wiring { original, wake_w };
    WAKE_FD.store(wiring.wake_w.as_raw_fd(), Ordering::SeqCst);
    // A signal that was ignored when the tool started stays ignored, like it does for `ssh` (`nohup`).
    for (sig, was) in CAUGHT.iter().zip(wiring.original.caught.iter()) {
        if !was.is_ignored() {
            sys::set_handler(*sig, on_signal)?;
        }
    }

    // Asked to end before this point: nothing is started.
    if let Some(sig) = killed() {
        return Ok(Ending::Signal(sig));
    }

    // Raw mode first: started in the background, this is where the tool stops (SIGTTOU), like `ssh`, before anything else
    // has been started. After `fg` it goes on from here.
    term.enter_raw()?;
    let size = sys::get_winsize(sys::STDIN).unwrap_or_else(|_| sys::Winsize::unknown());
    let (master, slave) = sys::openpty(&term.saved, &size)?;
    sys::set_nonblocking(master.as_raw_fd())?;
    let (ev_r, ev_w) = sys::pipe_cloexec()?;
    let (ack_r, ack_w) = sys::pipe_cloexec()?;
    let out = Output::open();

    let mask = sys::block_all()?;
    let monitor = match sys::fork() {
        Ok(pid) => pid,
        Err(e) => {
            let _ = sys::set_mask(&mask);
            return Err(e);
        }
    };
    if monitor == 0 {
        let child = Child {
            master: master.as_raw_fd(),
            ev_r: ev_r.as_raw_fd(),
            ack_w: ack_w.as_raw_fd(),
            wake_r: wake_r.as_raw_fd(),
            wake_w: wiring.wake_w.as_raw_fd(),
            slave: slave.as_raw_fd(),
            ev_w: ev_w.as_raw_fd(),
            ack_r: ack_r.as_raw_fd(),
            record,
            exec: &exec,
            death: death.as_ref().map(|(exec, null)| (exec, null.as_raw_fd())),
            original: &wiring.original,
            mask: &mask,
        };
        monitor_process(&child);
    }
    sys::set_mask(&mask)?;
    drop((slave, ev_w, ack_r));

    let mut state = State {
        wiring,
        term,
        master,
        events: ev_r,
        ack: Some(ack_w),
        wake: wake_r,
        out,
        monitor,
        ssh: None,
        ended: None,
        killed: 0,
        abandon: false,
        master_open: true,
        events_open: true,
        stdin_open: true,
        terminal_gone: false,
        out_q: Queue::new(),
        in_q: Queue::new(),
        escape: Escape::new(escape),
        hook: Box::new(Borrowed(hook)),
        turn: Turn::default(),
        event_bytes: Vec::new(),
    };
    state.copy_size();
    let result = state.event_loop();
    state.term.leave_raw();
    result?;
    state.finish()
}

// --- the monitor, in the forked process

// The monitor and the code that starts `ssh` run between `fork` and `exec`: only async-signal-safe calls, nothing is
// allocated, nothing is formatted, no destructor runs (the process leaves through `exit_now`). `tests/` scans the text
// between the two marker lines for what must not appear there.

struct Child<'a> {
    master: sys::Fd,
    ev_r: sys::Fd,
    ack_w: sys::Fd,
    wake_r: sys::Fd,
    wake_w: sys::Fd,
    slave: sys::Fd,
    ev_w: sys::Fd,
    ack_r: sys::Fd,
    /// Files of the caller that the monitor closes at once (the lock on the record dies with the last copy).
    record: &'a [sys::Fd],
    exec: &'a sys::Exec,
    /// What to run if the main process is gone without goodbye, and `/dev/null` for its standard streams.
    death: Option<(&'a sys::Exec, sys::Fd)>,
    original: &'a Original,
    mask: &'a sys::Mask,
}

/// What the dispositions of the signals the tool and the monitor change were when the tool started: `ssh` gets them
/// back, and so does this process when it is done.
struct Original {
    /// In the order of `CAUGHT`.
    caught: [sys::Disposition; CAUGHT.len()],
    ttou: sys::Disposition,
}

impl Original {
    fn read() -> io::Result<Original> {
        Ok(Original {
            caught: [
                sys::disposition(CAUGHT[0])?,
                sys::disposition(CAUGHT[1])?,
                sys::disposition(CAUGHT[2])?,
                sys::disposition(CAUGHT[3])?,
                sys::disposition(CAUGHT[4])?,
                sys::disposition(CAUGHT[5])?,
            ],
            ttou: sys::disposition(sys::SIGTTOU)?,
        })
    }

    fn of(&self, sig: c_int) -> Option<&sys::Disposition> {
        CAUGHT
            .iter()
            .position(|s| *s == sig)
            .and_then(|i| self.caught.get(i))
    }

    fn restore_all(&self) {
        for (sig, was) in CAUGHT.iter().zip(self.caught.iter()) {
            let _ = sys::restore(*sig, was);
        }
    }
}

const EV_PID: i32 = 0;
const EV_STOP: i32 = 1;
const EV_END: i32 = 2;
const EV_SIZE: usize = 8;

/// The one byte of goodbye in the pipe from the main process to the monitor.
const GOODBYE: u8 = b'x';
/// How long what `on_death` runs may take: it is ended by SIGALRM after that.
const DEATH_LIMIT: u32 = 5;
/// After the hang-up of the PTY `ssh` has this long (in steps of `STEP_MS`, 0.5 s) to end before it is killed. It would
/// end by itself after about 2 s (measured), and nobody is there to see how: the shared connection is ended next.
const HANGUP_STEPS: u32 = 25;
const STEP_MS: i32 = 20;

/// Set by the hang-up that comes when the main process is gone and nobody holds the master side of the PTY.
static HUNG_UP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_hangup(_: c_int) {
    HUNG_UP.store(true, Ordering::SeqCst);
}

// async-signal-safe: begin

/// The child of `run_job`, between `fork` and `exec`: every signal back to what `exec` would make of it, the mask and
/// the rest as the tool was started, then the program.
fn job_child(exec: &sys::Exec, mask: &sys::Mask) -> ! {
    for sig in CAUGHT {
        if sys::disposition(sig).is_ok_and(|now| !now.is_ignored()) {
            let _ = sys::set_default(sig);
        }
    }
    sys::put_back_start_state();
    if sys::set_mask(mask).is_ok() {
        let _ = exec.run();
    }
    sys::exit_now(255)
}

fn monitor_process(c: &Child) -> ! {
    let code =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| monitor_body(c))).unwrap_or(1);
    sys::exit_now(code)
}

fn monitor_body(c: &Child) -> i32 {
    for fd in [c.master, c.ev_r, c.ack_w, c.wake_r, c.wake_w] {
        sys::close(fd);
    }
    // The record of the session is the main process's alone. The lock on `events.jsonl` ends with the last copy of its
    // descriptor: a monitor that kept one would show a killed tool as "running" for as long as it lives. (The lock in
    // the runtime directory it keeps on purpose.)
    for fd in c.record {
        sys::close(*fd);
    }
    for sig in CAUGHT {
        let _ = sys::set_default(sig);
    }
    // Background writes must not stop the monitor: `ssh` has to be able to take the foreground of the PTY. A hang-up
    // does reach it: if the main process is gone, the monitor notes it (`HUNG_UP`) and goes on until `ssh` has ended.
    let _ = sys::set_ignored(sys::SIGTTOU);
    let _ = sys::set_handler(sys::SIGHUP, on_hangup);
    // Nothing blocked: the hang-up that comes when the PTY is closed must reach the monitor, also if the caller blocked
    // SIGHUP. `ssh` gets the mask of the caller back right before its `exec`.
    if sys::unblock_all().is_err() {
        return 1;
    }
    if sys::setsid().is_err() || sys::set_controlling_tty(c.slave).is_err() {
        return 1;
    }
    // The monitor holds the PTY, not the user's terminal.
    for fd in 0..3 {
        if sys::dup2(c.slave, fd).is_err() {
            return 1;
        }
    }
    let ssh = match sys::fork() {
        Ok(pid) => pid,
        Err(_) => return 1,
    };
    if ssh == 0 {
        ssh_process(c);
    }
    // A report that cannot be written: the main process is gone. `ssh` ends by the hang-up, and the end is handled below.
    let mut main_alive = send_event(c.ev_w, EV_PID, ssh);
    loop {
        match wait_for_ssh(ssh) {
            Ok(None) => {}
            Ok(Some(sys::Peek::Stopped)) => {
                let _ = sys::consume_stop(ssh);
                main_alive = main_alive && send_event(c.ev_w, EV_STOP, 0);
            }
            Ok(Some(sys::Peek::Ended(status))) => {
                if main_alive {
                    let _ = send_event(c.ev_w, EV_END, status);
                }
                let goodbye = wait_for_ack(c.ack_r);
                let _ = sys::reap(ssh);
                if let (false, Some((exec, null))) = (goodbye, c.death) {
                    run_on_death(exec, null);
                }
                return 0;
            }
            Err(_) => return 1,
        }
    }
}

/// Wait for a change of state of `ssh`. `None`: a signal came, look again. After the hang-up of the PTY `ssh` has a
/// limited time to end; then it is killed (it may have ignored the hang-up).
fn wait_for_ssh(ssh: sys::Pid) -> io::Result<Option<sys::Peek>> {
    if !HUNG_UP.load(Ordering::SeqCst) {
        return sys::peek_child_once(ssh);
    }
    for _ in 0..HANGUP_STEPS {
        if let Some(peek) = sys::peek_child_nohang(ssh)? {
            return Ok(Some(peek));
        }
        sys::sleep_ms(STEP_MS);
    }
    let _ = sys::kill(ssh, sys::SIGKILL);
    sys::peek_child(ssh).map(Some)
}

/// The main process is gone without goodbye and `ssh` has ended: become `exec`, with the standard streams on
/// `/dev/null` (the terminal may be in use by the shell again) and a time limit. Returns only if that failed.
fn run_on_death(exec: &sys::Exec, null: sys::Fd) {
    for fd in 0..3 {
        if sys::dup2(null, fd).is_err() {
            return;
        }
    }
    let _ = sys::set_default(sys::SIGPIPE);
    sys::alarm_after(DEATH_LIMIT);
    let _ = exec.run();
}

fn ssh_process(c: &Child) -> ! {
    // A group of its own, and the foreground of the PTY. The monitor ignores SIGTTOU, which is what lets this call
    // through from a group that is not yet the foreground.
    if sys::new_process_group().is_err() || sys::tcsetpgrp(c.slave, sys::getpid()).is_err() {
        sys::exit_now(126);
    }
    c.original.restore_all();
    let _ = sys::restore(sys::SIGTTOU, &c.original.ttou);
    let _ = sys::set_default(sys::SIGPIPE);
    sys::give_back_sigchld();
    // The mask of the caller, but a hang-up must reach this `ssh` (see `without_sighup`).
    if sys::set_mask(&sys::without_sighup(c.mask)).is_err() {
        sys::exit_now(126);
    }
    // Standard input, output and error are the PTY already (the monitor did that); everything else of ours is
    // close-on-exec.
    let _ = c.exec.run();
    sys::exit_now(127)
}

fn send_event(fd: sys::Fd, kind: i32, value: i32) -> bool {
    let mut msg = [0u8; EV_SIZE];
    let (head, tail) = msg.split_at_mut(4);
    head.copy_from_slice(&kind.to_le_bytes());
    tail.copy_from_slice(&value.to_le_bytes());
    sys::write(fd, &msg).is_ok_and(|n| n == EV_SIZE)
}

/// Wait until the main process has read the end and closed its side: the pipe then reads end-of-file. True if it said
/// goodbye first.
fn wait_for_ack(fd: sys::Fd) -> bool {
    let mut b = [0u8; 1];
    let mut goodbye = false;
    while sys::read(fd, &mut b).is_ok_and(|n| n > 0) {
        goodbye |= b.first() == Some(&GOODBYE);
    }
    goodbye
}

/// The main process says goodbye and closes its side of the pipe to the monitor.
fn say_goodbye(ack: Option<OwnedFd>) {
    if let Some(fd) = ack {
        let _ = sys::write(fd.as_raw_fd(), &[GOODBYE]);
    }
}

// async-signal-safe: end

// --- signals of the main process

/// The signals the main process catches. Each one only sets a bit and writes to the wake-up pipe.
const CAUGHT: [c_int; 6] = [
    sys::SIGHUP,
    sys::SIGTERM,
    sys::SIGINT,
    sys::SIGQUIT,
    sys::SIGWINCH,
    sys::SIGTSTP,
];

/// What the signal handlers of the main process rest on, and the one owner that undoes it: the write end of the wake-up
/// pipe (the handler knows its number, `WAKE_FD`) and the dispositions the signals had before. On every way out of `run`,
/// early returns included, the signals are as they were and the number is forgotten first, so that no handler writes to a
/// descriptor that is closed or has been reused.
struct Wiring {
    original: Original,
    wake_w: OwnedFd,
}

impl Drop for Wiring {
    fn drop(&mut self) {
        WAKE_FD.store(-1, Ordering::SeqCst);
        self.original.restore_all();
    }
}

static PENDING: AtomicU32 = AtomicU32::new(0);
static WAKE_FD: AtomicI32 = AtomicI32::new(-1);

/// The first signal that asked the tool to end, 0 for none.
static KILLED: AtomicI32 = AtomicI32::new(0);
/// The child of `run_job` while there is one, 0 otherwise.
static CHILD: AtomicI32 = AtomicI32::new(0);
/// The pid of the tool, once `Signals` is installed.
static OWNER: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_signal(sig: c_int) {
    let owner = OWNER.load(Ordering::SeqCst);
    if owner != 0 && sys::getpid() != owner {
        // A forked child before its `exec`: the signal does what it does by default.
        let _ = sys::set_default(sig);
        let _ = sys::raise(sig);
        return;
    }
    if matches!(sig, sys::SIGHUP | sys::SIGTERM | sys::SIGINT | sys::SIGQUIT) {
        let _ = KILLED.compare_exchange(0, sig, Ordering::SeqCst, Ordering::SeqCst);
    }
    // Ctrl-C and Ctrl-\ reach the child by themselves.
    if matches!(sig, sys::SIGHUP | sys::SIGTERM) {
        let child = CHILD.load(Ordering::SeqCst);
        if child > 0 {
            sys::pass_on(child, sig);
        }
    }
    PENDING.fetch_or(1 << (sig as u32 & 31), Ordering::SeqCst);
    sys::wake(WAKE_FD.load(Ordering::SeqCst));
}

/// The first of SIGHUP, SIGTERM, SIGINT and SIGQUIT that the tool got.
pub fn killed() -> Option<c_int> {
    Some(KILLED.load(Ordering::SeqCst)).filter(|sig| *sig != 0)
}

/// The signals that ask the tool to end are caught for as long as this value lives, so that it can remove what it made.
/// One that was ignored when the tool started stays ignored.
pub struct Signals {
    original: Original,
}

impl Signals {
    pub fn install() -> io::Result<Signals> {
        let signals = Signals {
            original: Original::read()?,
        };
        OWNER.store(sys::getpid(), Ordering::SeqCst);
        for sig in [sys::SIGHUP, sys::SIGTERM, sys::SIGINT, sys::SIGQUIT] {
            if signals
                .original
                .of(sig)
                .is_some_and(|was| !was.is_ignored())
            {
                sys::set_handler(sig, on_signal)?;
            }
        }
        Ok(signals)
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        self.original.restore_all();
    }
}

fn has(pending: u32, sig: c_int) -> bool {
    pending & (1 << (sig as u32 & 31)) != 0
}

// --- the terminal

/// The terminal in raw mode for as long as the session runs, and back as it was on every way out, a panic included.
struct TermGuard {
    fd: sys::Fd,
    saved: sys::Termios,
    raw: sys::Termios,
    in_raw: bool,
}

impl TermGuard {
    fn new(fd: sys::Fd) -> io::Result<TermGuard> {
        let saved = sys::tcgetattr(fd)?;
        Ok(TermGuard {
            fd,
            saved,
            raw: saved.raw(),
            in_raw: false,
        })
    }

    /// Started in the background this stops the process (SIGTTOU), like it does for `ssh`.
    fn enter_raw(&mut self) -> io::Result<()> {
        sys::tcsetattr(self.fd, &self.raw)?;
        self.in_raw = true;
        Ok(())
    }

    /// Take the settings as they are now as the ones to go back to, and the raw mode that goes with them: what a user
    /// changed while the tool was stopped stays (plain `ssh` reads the settings each time it goes into raw mode).
    fn refresh(&mut self) {
        if let Ok(now) = sys::tcgetattr(self.fd) {
            self.saved = now;
            self.raw = now.raw();
        }
    }

    /// Back to the settings from before. SIGTTOU is ignored while it is done: a tool that was put in the background
    /// must still leave the terminal as it found it.
    fn leave_raw(&mut self) {
        if !self.in_raw {
            return;
        }
        self.in_raw = false;
        let before = sys::disposition(sys::SIGTTOU);
        let _ = sys::set_ignored(sys::SIGTTOU);
        let _ = sys::tcsetattr(self.fd, &self.saved);
        if let Ok(d) = before {
            let _ = sys::restore(sys::SIGTTOU, &d);
        }
    }
}

impl Drop for TermGuard {
    fn drop(&mut self) {
        self.leave_raw();
    }
}

// --- output to the terminal

/// Where the output goes: a second, non-blocking open of the terminal, so that a slow terminal never holds the tool up
/// (it goes on reading the keyboard). If the terminal cannot be opened a second time: standard output as it is, in small
/// pieces.
struct Output {
    fd: sys::Fd,
    _own: Option<OwnedFd>,
    piece: usize,
}

const SMALL_PIECE: usize = 1024;

impl Output {
    fn open() -> Output {
        match sys::reopen_nonblocking(sys::STDOUT) {
            Ok(own) => Output {
                fd: own.as_raw_fd(),
                _own: Some(own),
                piece: usize::MAX,
            },
            Err(_) => Output {
                fd: sys::STDOUT,
                _own: None,
                piece: SMALL_PIECE,
            },
        }
    }
}

// --- the state of the loop

/// Bytes waiting to be written; the front is what is written next.
struct Queue {
    buf: Vec<u8>,
    pos: usize,
}

impl Queue {
    fn new() -> Queue {
        Queue {
            buf: Vec::new(),
            pos: 0,
        }
    }

    fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    fn front(&self) -> &[u8] {
        self.buf.get(self.pos..).unwrap_or(&[])
    }

    fn consume(&mut self, n: usize) {
        self.pos = (self.pos + n).min(self.buf.len());
        if self.pos == self.buf.len() {
            self.clear();
        } else if self.pos >= 1 << 16 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    fn len(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn clear(&mut self) {
        self.buf.clear();
        self.pos = 0;
    }
}

/// How much waits before the tool stops reading from the side that fills the queue: the output of `ssh` for the
/// terminal, the keyboard for `ssh`. What is held back stays in the kernel, so nothing is lost.
const OUT_LIMIT: usize = 256 * 1024;
const IN_LIMIT: usize = 256 * 1024;
const READ_SIZE: usize = 16 * 1024;

const I_STDIN: usize = 0;
const I_OUT: usize = 1;
const I_MASTER: usize = 2;
const I_EVENTS: usize = 3;
const I_WAKE: usize = 4;

struct State<'a> {
    /// First: dropped first, the signals go back before the terminal does.
    wiring: Wiring,
    term: TermGuard,
    master: OwnedFd,
    events: OwnedFd,
    /// The write side of the pipe that tells the monitor it may reap `ssh`: closing it is the message.
    ack: Option<OwnedFd>,
    wake: OwnedFd,
    out: Output,
    monitor: sys::Pid,
    /// The pid of `ssh` while it is known and has not ended: the only process this tool sends signals to.
    ssh: Option<sys::Pid>,
    /// The wait status of `ssh`, once the monitor has reported the end.
    ended: Option<c_int>,
    /// The first signal that asked the tool to end; the tool ends by it.
    killed: c_int,
    /// A signal came after `ssh` had ended: stop waiting for the rest of the output.
    abandon: bool,
    master_open: bool,
    events_open: bool,
    stdin_open: bool,
    /// A write to the terminal failed for good: its output is not read, so that the host is held up as it is with plain
    /// `ssh` (and the tool does not spin). It is read again, and thrown away, once the tool is ending (see
    /// `reading_output`).
    terminal_gone: bool,
    out_q: Queue,
    in_q: Queue,
    escape: Escape,
    hook: Box<dyn Hook + 'a>,
    /// What the hook asked for, reused for every call.
    turn: Turn,
    event_bytes: Vec<u8>,
}

/// The hook that `run` was given, as a value that `State` owns.
struct Borrowed<'a>(&'a mut dyn Hook);

impl Hook for Borrowed<'_> {
    fn output(&mut self, data: &[u8], now: Instant, turn: &mut Turn) {
        self.0.output(data, now, turn);
    }

    fn input(&mut self, data: &[u8], now: Instant, turn: &mut Turn) {
        self.0.input(data, now, turn);
    }

    fn tick(&mut self, now: Instant, turn: &mut Turn) {
        self.0.tick(now, turn);
    }

    fn deadline(&self) -> Option<Instant> {
        self.0.deadline()
    }

    fn end(&mut self, turn: &mut Turn) {
        self.0.end(turn);
    }
}

impl State<'_> {
    fn event_loop(&mut self) -> io::Result<()> {
        let mut buf = vec![0u8; READ_SIZE];
        loop {
            self.handle_signals()?;
            if self.finished() {
                return Ok(());
            }
            if !self.events_open && self.ended.is_none() {
                return Err(io::Error::other("the session monitor ended unexpectedly"));
            }
            let mut fds = self.pollfds();
            sys::poll(&mut fds, self.timeout())?;
            self.dispatch(&fds, &mut buf)?;
            self.tick();
        }
    }

    /// How long `poll` may wait: until the hook wants to be called, rounded up to the next millisecond.
    fn timeout(&self) -> i32 {
        let Some(at) = self.hook.deadline() else {
            return -1;
        };
        let wait = at.saturating_duration_since(Instant::now());
        i32::try_from(wait.as_micros().div_ceil(1000)).unwrap_or(i32::MAX)
    }

    /// Time has passed: the hook may have something due.
    fn tick(&mut self) {
        if self.hook.deadline().is_some_and(|at| at <= Instant::now()) {
            let mut turn = std::mem::take(&mut self.turn);
            self.hook.tick(Instant::now(), &mut turn);
            self.apply(&mut turn);
            self.turn = turn;
        }
    }

    /// What the hook asked for: output for the terminal, input for `ssh`, and perhaps the end of this session. The end
    /// is `SIGKILL` for `ssh` (it may have had a signal ignored when the tool started, and it holds nothing that
    /// is worth saving): its channel closes, and the shared connection stays. The tool does not count as asked to end.
    fn apply(&mut self, turn: &mut Turn) {
        if !turn.terminal.is_empty() {
            self.out_q.push(&turn.terminal);
        }
        if !turn.host.is_empty() && self.ended.is_none() {
            self.in_q.push(&turn.host);
        }
        if turn.close
            && let Some(pid) = self.ssh
        {
            let _ = sys::kill(pid, sys::SIGKILL);
        }
        turn.clear();
    }

    /// Done when `ssh` has ended and everything it wrote is on the terminal: the PTY then reads end-of-file (the monitor
    /// gives up the PTY after the end), and the output queue is empty. A signal after the end cuts the wait short.
    fn finished(&self) -> bool {
        self.ended.is_some() && ((!self.master_open && self.out_q.is_empty()) || self.abandon)
    }

    /// Whether the output of `ssh` is read. Not while the terminal is gone and the session goes on. Once `ssh` has
    /// ended, or a signal asks the tool to end, it is read to the end: `ssh` cannot finish exiting (macOS) while
    /// output for its terminal sits unread, and the end of the PTY is what tells that it has.
    fn reading_output(&self) -> bool {
        !self.terminal_gone || self.ended.is_some() || self.killed != 0
    }

    fn pollfds(&self) -> [libc::pollfd; 5] {
        let reading = self.stdin_open && self.ended.is_none() && self.in_q.len() < IN_LIMIT;
        let writing = !self.out_q.is_empty();
        let mut master = 0;
        if self.master_open && self.reading_output() && self.out_q.len() < OUT_LIMIT {
            master |= libc::POLLIN;
        }
        if self.master_open && self.ended.is_none() && !self.in_q.is_empty() {
            master |= libc::POLLOUT;
        }
        let mut fds = [sys::interest(-1, 0); 5];
        fds[I_STDIN] = sys::interest(sys::STDIN, if reading { libc::POLLIN } else { 0 });
        fds[I_OUT] = sys::interest(self.out.fd, if writing { libc::POLLOUT } else { 0 });
        fds[I_MASTER] = sys::interest(self.master.as_raw_fd(), master);
        let events = if self.events_open { libc::POLLIN } else { 0 };
        fds[I_EVENTS] = sys::interest(self.events.as_raw_fd(), events);
        fds[I_WAKE] = sys::interest(self.wake.as_raw_fd(), libc::POLLIN);
        fds
    }

    fn dispatch(&mut self, fds: &[libc::pollfd; 5], buf: &mut [u8]) -> io::Result<()> {
        let seen = |i: usize, mask: i16| fds.get(i).is_some_and(|f| f.revents & mask != 0);
        let hang = libc::POLLHUP | libc::POLLERR | libc::POLLNVAL;
        if seen(I_WAKE, libc::POLLIN | hang) {
            self.drain_wake();
        }
        if seen(I_EVENTS, libc::POLLIN | hang) {
            self.read_events()?;
        }
        if seen(I_MASTER, libc::POLLIN | hang) {
            self.read_master(buf);
        }
        if seen(I_STDIN, libc::POLLIN | hang) {
            self.read_keyboard(buf)?;
        }
        if seen(I_OUT, libc::POLLOUT | hang) {
            self.write_terminal();
        }
        if seen(I_MASTER, libc::POLLOUT | hang) {
            self.write_master();
        }
        Ok(())
    }

    fn drain_wake(&mut self) {
        sys::drain(self.wake.as_raw_fd());
    }

    // --- signals

    fn handle_signals(&mut self) -> io::Result<()> {
        let pending = PENDING.swap(0, Ordering::SeqCst);
        if pending == 0 {
            return Ok(());
        }
        if has(pending, sys::SIGWINCH) {
            self.copy_size();
        }
        for sig in [sys::SIGHUP, sys::SIGTERM, sys::SIGINT, sys::SIGQUIT] {
            if has(pending, sig) {
                self.terminate(sig);
            }
        }
        if has(pending, sys::SIGTSTP) {
            self.suspend()?;
        }
        Ok(())
    }

    fn terminate(&mut self, sig: c_int) {
        if self.killed == 0 {
            self.killed = sig;
        }
        if self.ended.is_some() {
            self.abandon = true;
        } else {
            self.forward(sig);
        }
    }

    /// The signal goes on to `ssh`, and so does SIGCONT: a stopped process gets a signal only when it continues.
    fn forward(&self, sig: c_int) {
        if let Some(pid) = self.ssh {
            let _ = sys::kill(pid, sig);
            let _ = sys::kill(pid, sys::SIGCONT);
        }
    }

    /// Hand the terminal back, stop like a job, and take the terminal again after `fg`: raw mode and size first.
    fn suspend(&mut self) -> io::Result<()> {
        self.term.leave_raw();
        let after = match self.wiring.original.of(sys::SIGTSTP) {
            Some(was) if was.is_ignored() => *was,
            _ => sys::Disposition::caught(on_signal),
        };
        let stopped = sys::stop_self(&after);
        self.term.refresh();
        self.term.enter_raw()?;
        self.copy_size();
        stopped
    }

    fn tstp_ignored(&self) -> bool {
        self.wiring
            .original
            .of(sys::SIGTSTP)
            .is_some_and(sys::Disposition::is_ignored)
    }

    fn copy_size(&self) {
        if let Ok(size) = sys::get_winsize(sys::STDIN) {
            let _ = sys::set_winsize(self.master.as_raw_fd(), &size);
        }
    }

    // --- the monitor's reports

    fn read_events(&mut self) -> io::Result<()> {
        let mut b = [0u8; 64];
        match sys::read_once(self.events.as_raw_fd(), &mut b)? {
            Some(0) => self.events_open = false,
            Some(n) => self
                .event_bytes
                .extend_from_slice(b.get(..n).unwrap_or(&[])),
            None => {}
        }
        while self.event_bytes.len() >= EV_SIZE {
            let msg: Vec<u8> = self.event_bytes.drain(..EV_SIZE).collect();
            let (kind, value) = msg.split_at(4);
            let kind = i32::from_le_bytes(kind.try_into().unwrap_or([0; 4]));
            let value = i32::from_le_bytes(value.try_into().unwrap_or([0; 4]));
            self.on_event(kind, value)?;
        }
        Ok(())
    }

    fn on_event(&mut self, kind: i32, value: i32) -> io::Result<()> {
        match kind {
            EV_PID => {
                self.ssh = Some(value);
                if self.killed != 0 {
                    self.forward(self.killed);
                }
            }
            EV_STOP => {
                self.suspend()?;
                if let (Some(pid), true) = (self.ssh, self.ended.is_none()) {
                    let _ = sys::kill(pid, sys::SIGCONT);
                }
            }
            EV_END => {
                self.ended = Some(value);
                self.ssh = None;
                self.in_q.clear();
                say_goodbye(self.ack.take()); // closing it lets the monitor reap `ssh` and go
            }
            _ => {}
        }
        Ok(())
    }

    // --- bytes

    /// One read of the output of `ssh`.
    fn read_master(&mut self, buf: &mut [u8]) {
        match sys::read_once(self.master.as_raw_fd(), buf) {
            Ok(Some(0)) => self.master_gone(),
            Ok(Some(n)) => {
                let data = buf.get(..n).unwrap_or(&[]);
                let mut turn = std::mem::take(&mut self.turn);
                self.hook.output(data, Instant::now(), &mut turn);
                self.apply(&mut turn);
                self.turn = turn;
            }
            Ok(None) => {}
            Err(_) => self.master_gone(), // EIO: nobody holds the other end any more
        }
    }

    /// The output of `ssh` is over: what the hook held back goes to the terminal.
    fn master_gone(&mut self) {
        self.master_open = false;
        let mut turn = std::mem::take(&mut self.turn);
        self.hook.end(&mut turn);
        self.apply(&mut turn);
        self.turn = turn;
    }

    fn read_keyboard(&mut self, buf: &mut [u8]) -> io::Result<()> {
        let n = match sys::read_once(sys::STDIN, buf.get_mut(..4096).unwrap_or(&mut [])) {
            Ok(Some(0)) => {
                self.stdin_open = false;
                return Ok(());
            }
            Ok(Some(n)) => n,
            Ok(None) => return Ok(()),
            Err(_) => {
                self.stdin_open = false;
                return Ok(());
            }
        };
        let typed = buf.get(..n).unwrap_or(&[]);
        for action in self.escape.feed(typed) {
            match action {
                Action::Send(bytes) => {
                    let mut turn = std::mem::take(&mut self.turn);
                    self.hook.input(&bytes, Instant::now(), &mut turn);
                    self.apply(&mut turn);
                    self.turn = turn;
                }
                // With SIGTSTP ignored at the start, plain `ssh` does not stop for `~^Z` either.
                Action::Suspend if self.tstp_ignored() => {}
                Action::Suspend => {
                    self.flush_input();
                    self.suspend()?;
                }
            }
        }
        Ok(())
    }

    /// What was typed before the stop goes to `ssh` first, as it does with plain `ssh`: written as far as it fits, without
    /// waiting (a full PTY must not hold up the stop).
    fn flush_input(&mut self) {
        while !self.in_q.is_empty() && self.master_open && self.ended.is_none() {
            match sys::write(self.master.as_raw_fd(), self.in_q.front()) {
                Ok(n) => self.in_q.consume(n),
                Err(_) => return,
            }
        }
    }

    fn write_terminal(&mut self) {
        let piece = self.out.piece.min(self.out_q.len());
        match sys::write_once(self.out.fd, self.out_q.front().get(..piece).unwrap_or(&[])) {
            Ok(Some(n)) => self.out_q.consume(n),
            Ok(None) => {}
            Err(_) => {
                // The terminal is gone: the rest of the output has nowhere to go, and no more of it is read.
                self.out_q.clear();
                self.terminal_gone = true;
            }
        }
    }

    fn write_master(&mut self) {
        match sys::write_once(self.master.as_raw_fd(), self.in_q.front()) {
            Ok(Some(n)) => self.in_q.consume(n),
            Ok(None) => {}
            Err(_) => self.in_q.clear(),
        }
    }

    // --- the end

    fn finish(self) -> io::Result<Ending> {
        let _ = sys::reap(self.monitor);
        let ended = match self.ended.map(sys::decode) {
            Some(sys::Ended::Signal(sig)) => Ending::Signal(sig),
            Some(sys::Ended::Exit(code)) => Ending::Exit(code),
            None => Ending::Exit(255),
        };
        Ok(ending_after(
            Some(self.killed).filter(|s| *s != 0),
            ended,
            true,
        ))
    }
}

impl Drop for State<'_> {
    /// Every way out that runs destructors (an error, a panic) says goodbye; only a process that is killed does not.
    fn drop(&mut self) {
        say_goodbye(self.ack.take());
    }
}

/// How the tool ends, given the first signal that asked it to end and how `ssh` ended: the one place that decides.
/// SIGTERM and SIGHUP end it by that signal, whatever `ssh` did. SIGINT and SIGQUIT do too once the session runs
/// (`in_session`); at the login `ssh` ends the same way after Ctrl-C, and its status is kept, unless it is 0.
pub fn ending_after(killed: Option<c_int>, ended: Ending, in_session: bool) -> Ending {
    match killed {
        Some(sig @ (sys::SIGTERM | sys::SIGHUP)) => Ending::Signal(sig),
        Some(sig) if in_session || ended == Ending::Exit(0) => Ending::Signal(sig),
        _ => ended,
    }
}

/// The environment of the tool as `NAME=value` strings, built before the fork: `ssh` gets it unchanged.
fn environment() -> Vec<CString> {
    std::env::vars_os()
        .filter_map(|(name, value)| {
            let mut entry = name.into_vec();
            entry.push(b'=');
            entry.extend_from_slice(value.as_bytes());
            CString::new(entry).ok()
        })
        .collect()
}

/// End the way `ssh` ended. A status becomes the exit code. A signal ends this process by the same signal (the exit
/// status of the shell then shows 128 plus the number, 143 for SIGTERM); only if that does not end it, the code is the
/// same number.
pub fn end_like(ending: Ending) -> ExitCode {
    match ending {
        Ending::Exit(code) => ExitCode::from(exit_status(code)),
        Ending::Signal(sig) => {
            let _ = sys::set_default(sig);
            let _ = sys::raise(sig);
            ExitCode::from(shell_status(sig))
        }
    }
}

/// The exit status of the tool for the status of `ssh`: the low eight bits.
fn exit_status(code: i32) -> u8 {
    u8::try_from(code & 0xff).unwrap_or(255)
}

/// The exit status that a shell shows for a process that a signal ended: 128 plus the number.
fn shell_status(sig: c_int) -> u8 {
    u8::try_from(128 + sig).unwrap_or(255)
}

/// Become the program at `path` with `argv`: same process, environment, working directory, open descriptors, signal mask
/// and ignored signals as this process had when it was started. Returns only when that failed, with the reason.
pub fn replace_process(path: &CString, argv: &[CString]) -> io::Error {
    sys::exec_as_started(path, argv)
}

#[cfg(test)]
mod tests {
    use super::support::{idle_child, in_child, ok_child, own_descriptors};
    use super::*;
    use crate::handshake::Passthrough;

    fn size() -> sys::Winsize {
        sys::Winsize::unknown()
    }

    #[test]
    fn the_terminal_is_restored_when_the_code_panics() {
        let _own = own_descriptors();
        let (_master, slave) = sys::test_pty(&size());
        let fd = slave.as_raw_fd();
        let before = sys::tcgetattr(fd).unwrap();
        let result = std::panic::catch_unwind(|| {
            let mut guard = TermGuard::new(fd).unwrap();
            guard.enter_raw().unwrap();
            assert!(
                !sys::tcgetattr(fd).unwrap().same_as(&before),
                "raw mode is on"
            );
            panic!("the code panics while the terminal is raw");
        });
        assert!(result.is_err());
        assert!(sys::tcgetattr(fd).unwrap().same_as(&before));
    }

    #[test]
    fn null_control_a_guard_that_never_runs_leaves_the_terminal_raw() {
        let _own = own_descriptors();
        let (_master, slave) = sys::test_pty(&size());
        let fd = slave.as_raw_fd();
        let before = sys::tcgetattr(fd).unwrap();
        let mut guard = TermGuard::new(fd).unwrap();
        guard.enter_raw().unwrap();
        std::mem::forget(guard);
        assert!(!sys::tcgetattr(fd).unwrap().same_as(&before));
    }

    #[test]
    fn leaving_raw_mode_twice_is_harmless_and_does_not_touch_a_changed_terminal() {
        let _own = own_descriptors();
        let (_master, slave) = sys::test_pty(&size());
        let fd = slave.as_raw_fd();
        let before = sys::tcgetattr(fd).unwrap();
        let mut guard = TermGuard::new(fd).unwrap();
        guard.enter_raw().unwrap();
        guard.leave_raw();
        let other = before.raw();
        sys::tcsetattr(fd, &other).unwrap();
        guard.leave_raw();
        drop(guard);
        assert!(
            sys::tcgetattr(fd).unwrap().same_as(&other),
            "a guard that is out of raw mode leaves the terminal alone"
        );
    }

    #[test]
    fn every_caught_signal_goes_back_as_it_was_and_ignored_stays_ignored() {
        // In a child: the dispositions belong to the process, and every `State` that another test drops puts the
        // signals of the tool back to what it read when it was made.
        ok_child(in_child(|| {
            sys::set_ignored(sys::SIGWINCH).unwrap();
            let original = Original::read().unwrap();
            assert!(original.of(sys::SIGWINCH).unwrap().is_ignored());
            assert!(!original.of(sys::SIGINT).unwrap().is_ignored());
            sys::set_handler(sys::SIGWINCH, on_signal).unwrap();
            assert!(
                !sys::disposition(sys::SIGWINCH).unwrap().is_ignored(),
                "null control: the handler is in place before the restore"
            );
            original.restore_all();
            assert!(sys::disposition(sys::SIGWINCH).unwrap().is_ignored());
            assert!(original.of(libc::SIGUSR1).is_none());
            true
        }));
    }

    #[test]
    fn the_queue_gives_back_what_was_put_in_across_partial_writes() {
        let mut q = Queue::new();
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        q.push(&data);
        let mut got = Vec::new();
        while !q.is_empty() {
            let n = q.front().len().min(7919);
            got.extend_from_slice(q.front().get(..n).unwrap_or(&[]));
            q.consume(n);
        }
        assert_eq!(got, data);
        assert_eq!(q.len(), 0);
    }

    #[test]
    fn null_control_the_queue_detects_a_lost_byte() {
        let mut q = Queue::new();
        q.push(b"abcdef");
        q.consume(2);
        assert_eq!(q.front(), b"cdef");
        assert_ne!(q.front(), b"bcdef");
    }

    #[test]
    fn an_ending_by_exit_becomes_the_exit_code_and_nothing_else() {
        assert_eq!(
            format!("{:?}", end_like(Ending::Exit(7))),
            format!("{:?}", ExitCode::from(7))
        );
        assert_ne!(
            format!("{:?}", end_like(Ending::Exit(7))),
            format!("{:?}", ExitCode::from(8))
        );
    }

    #[test]
    fn a_signal_in_the_wake_up_pipe_is_a_bit_and_a_byte() {
        // In a child: `WAKE_FD` and `PENDING` belong to the process, and every `State` that another test drops sets
        // `WAKE_FD` back to -1.
        ok_child(in_child(|| {
            let (r, w) = sys::pipe_cloexec().unwrap();
            sys::set_nonblocking(r.as_raw_fd()).unwrap();
            WAKE_FD.store(w.as_raw_fd(), Ordering::SeqCst);
            on_signal(sys::SIGWINCH);
            assert!(has(PENDING.load(Ordering::SeqCst), sys::SIGWINCH));
            assert!(!has(PENDING.load(Ordering::SeqCst), sys::SIGTERM));
            let mut b = [0u8; 4];
            assert_eq!(sys::read(r.as_raw_fd(), &mut b).unwrap(), 1);
            true
        }));
    }

    #[test]
    fn ending_after_decides_by_signal_and_place() {
        use libc::{SIGHUP as H, SIGINT as I, SIGQUIT as Q, SIGTERM as T};
        let (sig, exit) = (Ending::Signal, Ending::Exit);
        for in_session in [false, true] {
            assert_eq!(
                ending_after(None, exit(7), in_session),
                exit(7),
                "no signal"
            );
            assert_eq!(ending_after(None, sig(9), in_session), sig(9));
            for s in [T, H] {
                for ended in [exit(0), exit(255), sig(9)] {
                    assert_eq!(ending_after(Some(s), ended, in_session), sig(s));
                }
            }
            for s in [I, Q] {
                assert_eq!(ending_after(Some(s), exit(0), in_session), sig(s));
            }
        }
        for s in [I, Q] {
            assert_eq!(
                ending_after(Some(s), exit(255), false),
                exit(255),
                "login: the status of ssh"
            );
            assert_eq!(ending_after(Some(s), sig(9), false), sig(9));
            assert_eq!(
                ending_after(Some(s), exit(255), true),
                sig(s),
                "session: the signal"
            );
        }
    }

    #[test]
    fn the_wake_up_descriptor_is_forgotten_when_its_pipe_end_is_dropped_and_when_run_is_left_early()
    {
        ok_child(in_child(|| {
            let (_r, w) = sys::pipe_cloexec().unwrap();
            let end = Wiring {
                original: Original::read().unwrap(),
                wake_w: w,
            };
            WAKE_FD.store(end.wake_w.as_raw_fd(), Ordering::SeqCst);
            drop(end);
            WAKE_FD.load(Ordering::SeqCst) == -1
        }));
        // `run` asked to end before it starts anything: it returns after the pipe is made and the number is stored.
        ok_child(in_child(|| {
            let (_master, slave) = sys::test_pty(&size());
            if sys::dup2(slave.as_raw_fd(), sys::STDIN).is_err() {
                return false;
            }
            KILLED.store(sys::SIGTERM, Ordering::SeqCst);
            let argv = [CString::new("/bin/true").unwrap_or_default()];
            let ended = run(&argv, "xterm", None, None, &[], &mut Passthrough);
            let back = |sig| sys::disposition(sig).is_ok_and(|d| d.is_default());
            matches!(ended, Ok(Ending::Signal(sys::SIGTERM)))
                && WAKE_FD.load(Ordering::SeqCst) == -1
                && back(sys::SIGWINCH)
                && back(sys::SIGTSTP)
                && back(sys::SIGHUP)
        }));
    }

    // --- a State on real descriptors

    /// What a test needs of the other sides of the descriptors of a `State`.
    struct Rig {
        slave: OwnedFd,
        events_w: OwnedFd,
        out_r: OwnedFd,
    }

    fn rig(sink: &mut dyn FnMut(&[u8])) -> (State<'_>, Rig) {
        let (master, slave) = sys::test_pty(&size());
        sys::set_nonblocking(master.as_raw_fd()).unwrap();
        sys::set_nonblocking(slave.as_raw_fd()).unwrap();
        let term = TermGuard::new(slave.as_raw_fd()).unwrap();
        let (events, events_w) = sys::pipe_cloexec().unwrap();
        sys::set_nonblocking(events.as_raw_fd()).unwrap();
        let (wake, wake_w) = sys::pipe_cloexec().unwrap();
        sys::set_nonblocking(wake.as_raw_fd()).unwrap();
        let (out_r, out_w) = sys::pipe_cloexec().unwrap();
        sys::set_nonblocking(out_r.as_raw_fd()).unwrap();
        sys::set_nonblocking(out_w.as_raw_fd()).unwrap();
        let state = State {
            wiring: Wiring {
                original: Original::read().unwrap(),
                wake_w,
            },
            term,
            master,
            events,
            ack: None,
            wake,
            out: Output {
                fd: out_w.as_raw_fd(),
                _own: Some(out_w),
                piece: usize::MAX,
            },
            monitor: 0,
            ssh: None,
            ended: None,
            killed: 0,
            abandon: false,
            master_open: true,
            events_open: true,
            stdin_open: true,
            terminal_gone: false,
            out_q: Queue::new(),
            in_q: Queue::new(),
            escape: Escape::new(None),
            hook: Box::new(Tap(sink)),
            turn: Turn::default(),
            event_bytes: Vec::new(),
        };
        (
            state,
            Rig {
                slave,
                events_w,
                out_r,
            },
        )
    }

    fn ignore(_: &[u8]) {}

    /// A hook that passes everything and lets a closure see the output first.
    struct Tap<'a>(&'a mut dyn FnMut(&[u8]));

    impl Hook for Tap<'_> {
        fn output(&mut self, data: &[u8], _now: Instant, turn: &mut Turn) {
            (self.0)(data);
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

    /// For each of the five entries: whether it is polled, and for what.
    fn polled(s: &State) -> [(bool, i16); 5] {
        s.pollfds().map(|f| (f.fd != -1, f.events))
    }

    const IN: i16 = libc::POLLIN;
    const OUT: i16 = libc::POLLOUT;
    const NO: (bool, i16) = (false, 0);

    #[test]
    fn at_the_start_the_keyboard_the_master_the_reports_and_the_wake_up_pipe_are_polled() {
        let _own = own_descriptors();
        let mut sink = ignore;
        let (s, _rig) = rig(&mut sink);
        assert_eq!(
            polled(&s),
            [(true, IN), NO, (true, IN), (true, IN), (true, IN)]
        );
        let fds = s.pollfds();
        assert_eq!(fds[I_STDIN].fd, sys::STDIN);
        assert_eq!(fds[I_OUT].fd, -1);
        assert_eq!(fds[I_MASTER].fd, s.master.as_raw_fd());
        assert_eq!(fds[I_EVENTS].fd, s.events.as_raw_fd());
        assert_eq!(fds[I_WAKE].fd, s.wake.as_raw_fd());
    }

    #[test]
    fn the_keyboard_is_read_only_while_it_is_open_ssh_runs_and_less_than_the_limit_waits() {
        let _own = own_descriptors();
        let mut sink = ignore;
        let (mut s, _rig) = rig(&mut sink);
        s.stdin_open = false;
        assert_eq!(polled(&s)[I_STDIN], NO);
        s.stdin_open = true;
        s.ended = Some(0);
        assert_eq!(polled(&s)[I_STDIN], NO);
        s.ended = None;
        s.in_q.push(&vec![0u8; 2000]);
        assert_eq!(polled(&s)[I_STDIN], (true, IN), "far below the limit");
        s.in_q.clear();
        s.in_q.push(&vec![0u8; IN_LIMIT - 1]);
        assert_eq!(polled(&s)[I_STDIN], (true, IN));
        s.in_q.push(&[0]);
        assert_eq!(polled(&s)[I_STDIN], NO, "at the limit");
        assert_eq!(IN_LIMIT, 262_144);
    }

    #[test]
    fn the_terminal_is_written_to_only_while_output_waits() {
        let _own = own_descriptors();
        let mut sink = ignore;
        let (mut s, _rig) = rig(&mut sink);
        s.out_q.push(b"x");
        let fds = s.pollfds();
        assert_eq!((fds[I_OUT].fd, fds[I_OUT].events), (s.out.fd, OUT));
    }

    #[test]
    fn the_output_of_ssh_is_read_while_the_master_is_open_the_terminal_is_there_and_less_than_the_limit_waits()
     {
        let _own = own_descriptors();
        let mut sink = ignore;
        let (mut s, _rig) = rig(&mut sink);
        s.master_open = false;
        assert_eq!(polled(&s)[I_MASTER], NO);
        s.master_open = true;
        s.terminal_gone = true;
        assert_eq!(polled(&s)[I_MASTER], NO, "terminal gone, session goes on");
        s.ended = Some(0);
        assert_eq!(
            polled(&s)[I_MASTER],
            (true, IN),
            "ssh has ended: read to the end"
        );
        s.ended = None;
        s.killed = libc::SIGTERM;
        assert_eq!(
            polled(&s)[I_MASTER],
            (true, IN),
            "asked to end: read to the end"
        );
        s.killed = 0;
        s.terminal_gone = false;
        s.out_q.push(&vec![0u8; 2000]);
        assert_eq!(polled(&s)[I_MASTER], (true, IN), "far below the limit");
        s.out_q.clear();
        s.out_q.push(&vec![0u8; OUT_LIMIT - 1]);
        assert_eq!(polled(&s)[I_MASTER], (true, IN));
        s.out_q.push(&[0]);
        let fds = s.pollfds();
        assert_eq!(
            (fds[I_MASTER].fd, fds[I_MASTER].events),
            (-1, 0),
            "at the limit"
        );
        assert_eq!(OUT_LIMIT, 262_144);
    }

    #[test]
    fn the_master_is_written_to_only_while_input_waits_it_is_open_and_ssh_runs() {
        let _own = own_descriptors();
        let mut sink = ignore;
        let (mut s, _rig) = rig(&mut sink);
        s.in_q.push(b"typed");
        assert_eq!(polled(&s)[I_MASTER], (true, IN | OUT));
        s.master_open = false;
        assert_eq!(polled(&s)[I_MASTER], NO);
        s.master_open = true;
        s.ended = Some(0);
        assert_eq!(
            polled(&s)[I_MASTER],
            (true, IN),
            "ssh has ended: nothing more goes in"
        );
    }

    #[test]
    fn the_reports_of_the_monitor_are_polled_while_their_pipe_is_open() {
        let _own = own_descriptors();
        let mut sink = ignore;
        let (mut s, _rig) = rig(&mut sink);
        s.events_open = false;
        assert_eq!(polled(&s)[I_EVENTS], NO);
        assert_eq!(
            polled(&s)[I_WAKE],
            (true, IN),
            "the wake-up pipe is always polled"
        );
    }

    fn fds_with(index: usize, revents: i16) -> [libc::pollfd; 5] {
        let mut fds = [sys::interest(-1, 0); 5];
        fds[index].revents = revents;
        fds
    }

    #[test]
    fn the_wake_up_pipe_is_emptied_for_data_and_for_every_kind_of_hang_up_and_not_for_nothing() {
        let _own = own_descriptors();
        let mut sink = ignore;
        let (mut s, _rig) = rig(&mut sink);
        let mut buf = vec![0u8; 64];
        let mut b = [0u8; 8];
        for revents in [libc::POLLIN, libc::POLLHUP, libc::POLLERR, libc::POLLNVAL] {
            sys::write(s.wiring.wake_w.as_raw_fd(), &[1u8; 200]).unwrap();
            s.dispatch(&fds_with(I_WAKE, 0), &mut buf).unwrap();
            let left = sys::read_once(s.wake.as_raw_fd(), &mut b).unwrap();
            assert!(left.is_some(), "revents 0 must leave it alone");
            s.dispatch(&fds_with(I_WAKE, revents), &mut buf).unwrap();
            assert_eq!(
                sys::read_once(s.wake.as_raw_fd(), &mut b).unwrap(),
                None,
                "revents {revents}"
            );
        }
    }

    #[test]
    fn drain_wake_empties_the_pipe() {
        let _own = own_descriptors();
        let mut sink = ignore;
        let (mut s, _rig) = rig(&mut sink);
        sys::write(s.wiring.wake_w.as_raw_fd(), &[1u8; 200]).unwrap();
        s.drain_wake();
        let mut b = [0u8; 8];
        assert_eq!(sys::read_once(s.wake.as_raw_fd(), &mut b).unwrap(), None);
    }

    fn event(kind: i32, value: i32) -> Vec<u8> {
        let mut msg = kind.to_le_bytes().to_vec();
        msg.extend(value.to_le_bytes());
        msg
    }

    #[test]
    fn a_report_of_the_monitor_is_read_when_its_pipe_has_data_or_hangs_up() {
        let _own = own_descriptors();
        let child = idle_child();
        let mut sink = ignore;
        let (mut s, rig) = rig(&mut sink);
        let mut buf = vec![0u8; 64];
        sys::write(rig.events_w.as_raw_fd(), &event(EV_PID, child)).unwrap();
        s.dispatch(&fds_with(I_EVENTS, 0), &mut buf).unwrap();
        assert_eq!(s.ssh, None, "revents 0 must leave it alone");
        s.dispatch(&fds_with(I_EVENTS, libc::POLLIN), &mut buf)
            .unwrap();
        assert_eq!(s.ssh, Some(child));
        drop(rig.events_w);
        s.dispatch(&fds_with(I_EVENTS, libc::POLLHUP), &mut buf)
            .unwrap();
        assert!(!s.events_open, "end of the pipe");
        let _ = sys::kill(child, libc::SIGKILL);
        let _ = sys::reap(child);
    }

    #[test]
    fn output_of_ssh_goes_to_the_sink_and_the_queue_and_input_and_output_are_written_when_the_descriptors_say_so()
     {
        let _own = own_descriptors();
        let mut seen: Vec<u8> = Vec::new();
        let mut sink = |data: &[u8]| seen.extend_from_slice(data);
        let (mut s, rig) = rig(&mut sink);
        let mut buf = vec![0u8; 64];
        sys::write(rig.slave.as_raw_fd(), b"hello").unwrap();
        s.dispatch(&fds_with(I_MASTER, 0), &mut buf).unwrap();
        assert!(s.out_q.is_empty());
        s.dispatch(&fds_with(I_MASTER, libc::POLLIN), &mut buf)
            .unwrap();
        assert_eq!(s.out_q.front(), b"hello");
        // The queue goes to the terminal, which is a pipe here.
        s.dispatch(&fds_with(I_OUT, 0), &mut buf).unwrap();
        assert_eq!(s.out_q.front(), b"hello");
        s.dispatch(&fds_with(I_OUT, libc::POLLOUT), &mut buf)
            .unwrap();
        assert!(s.out_q.is_empty());
        let mut got = [0u8; 16];
        let n = sys::read_once(rig.out_r.as_raw_fd(), &mut got)
            .unwrap()
            .unwrap();
        assert_eq!(&got[..n], b"hello");
        // The input goes to ssh.
        s.in_q.push(b"typed\n");
        s.dispatch(&fds_with(I_MASTER, 0), &mut buf).unwrap();
        assert!(!s.in_q.is_empty());
        s.dispatch(&fds_with(I_MASTER, libc::POLLOUT), &mut buf)
            .unwrap();
        assert!(s.in_q.is_empty());
        let n = sys::read_once(rig.slave.as_raw_fd(), &mut got)
            .unwrap()
            .unwrap();
        assert_eq!(&got[..n], b"typed\n");
        drop(s);
        assert_eq!(seen, b"hello");
    }

    #[test]
    fn a_hang_up_on_the_master_is_noticed_as_data_would_be() {
        let _own = own_descriptors();
        let mut sink = ignore;
        let (mut s, rig) = rig(&mut sink);
        let mut buf = vec![0u8; 64];
        drop(rig.slave);
        for revents in [libc::POLLHUP, libc::POLLERR, libc::POLLNVAL] {
            s.master_open = true;
            s.dispatch(&fds_with(I_MASTER, revents), &mut buf).unwrap();
            assert!(
                !s.master_open,
                "revents {revents}: the closed slave reads as the end"
            );
        }
    }

    extern "C" fn nothing(_sig: c_int) {}

    #[test]
    fn handlers_are_put_back_on_an_early_return_of_run_and_not_before() {
        // Null control: while `run` is going, SIGWINCH is caught. It ends by the first signal, after the handlers are set.
        ok_child(in_child(|| {
            let (_r, w) = sys::pipe_cloexec().unwrap();
            let wiring = Wiring {
                original: Original::read().unwrap(),
                wake_w: w,
            };
            sys::set_handler(sys::SIGWINCH, on_signal).unwrap();
            let caught = sys::disposition(sys::SIGWINCH).is_ok_and(|d| d.is_caught_by(on_signal));
            drop(wiring);
            caught && sys::disposition(sys::SIGWINCH).is_ok_and(|d| d.is_default())
        }));
    }

    #[test]
    fn a_signal_or_an_empty_stdin_is_not_the_end_of_the_input() {
        ok_child(in_child(|| {
            let (r, w) = sys::pipe_cloexec().unwrap();
            sys::set_nonblocking(r.as_raw_fd()).unwrap();
            if sys::dup2(r.as_raw_fd(), sys::STDIN).is_err() {
                return false;
            }
            let mut sink = ignore;
            let (mut s, _rig) = rig(&mut sink);
            let mut buf = vec![0u8; READ_SIZE];
            // would block: nothing typed yet
            s.read_keyboard(&mut buf).unwrap();
            let empty_is_open = s.stdin_open;
            // null control: something typed arrives, and the end of the pipe is the end
            sys::write(w.as_raw_fd(), b"x").unwrap();
            s.read_keyboard(&mut buf).unwrap();
            let typed = !s.in_q.is_empty() && s.stdin_open;
            drop(w);
            s.read_keyboard(&mut buf).unwrap();
            let end_is_end = !s.stdin_open;
            // a signal interrupts a read that waits
            let (r2, _w2) = sys::pipe_cloexec().unwrap();
            if sys::dup2(r2.as_raw_fd(), sys::STDIN).is_err() {
                return false;
            }
            s.stdin_open = true;
            sys::alarm_after(1);
            sys::set_handler(libc::SIGALRM, nothing).unwrap();
            s.read_keyboard(&mut buf).unwrap();
            empty_is_open && typed && end_is_end && s.stdin_open
        }));
    }

    #[test]
    fn a_stopped_ssh_gets_the_signal_that_forward_sends() {
        let _own = own_descriptors();
        for sig in [libc::SIGTERM, libc::SIGHUP] {
            let child = idle_child();
            sys::kill(child, libc::SIGSTOP).unwrap();
            while !matches!(sys::peek_child(child), Ok(sys::Peek::Stopped)) {}
            let mut sink = ignore;
            let (mut s, _rig) = rig(&mut sink);
            s.ssh = Some(child);
            s.forward(sig);
            assert_eq!(
                super::support::outcome(child),
                Some(sys::Ended::Signal(sig)),
                "signal {sig}"
            );
        }
    }

    #[test]
    fn dispatch_writes_to_the_terminal_when_it_hangs_up_as_when_it_can_take_data() {
        let _own = own_descriptors();
        let mut sink = ignore;
        let (mut s, rig) = rig(&mut sink);
        let mut buf = vec![0u8; 64];
        for revents in [libc::POLLHUP, libc::POLLERR, libc::POLLNVAL] {
            s.out_q.push(b"hello");
            s.dispatch(&fds_with(I_OUT, revents), &mut buf).unwrap();
            assert!(s.out_q.is_empty(), "revents {revents}: the write was tried");
            let mut got = [0u8; 16];
            let _ = sys::read_once(rig.out_r.as_raw_fd(), &mut got);
        }
    }

    // --- signals and the reports of the monitor

    #[test]
    fn a_signal_goes_on_to_ssh_as_ssh_gets_it_and_the_tool_remembers_the_first_one() {
        let _own = own_descriptors();
        for (sig, got) in [
            (libc::SIGTERM, libc::SIGTERM),
            (libc::SIGHUP, libc::SIGHUP),
            (libc::SIGINT, libc::SIGINT),
            (libc::SIGQUIT, libc::SIGQUIT),
        ] {
            let child = idle_child();
            let mut sink = ignore;
            let (mut s, _rig) = rig(&mut sink);
            s.ssh = Some(child);
            s.terminate(sig);
            s.terminate(libc::SIGWINCH);
            assert_eq!(
                s.killed, sig,
                "the first signal is the one the tool ends by"
            );
            assert_eq!(
                sys::ended_within(child, 3000),
                Some(sys::Ended::Signal(got)),
                "sent {sig}"
            );
            let _ = sys::kill(child, libc::SIGKILL);
        }
    }

    #[test]
    fn after_the_end_of_ssh_a_signal_only_cuts_the_wait_short() {
        let _own = own_descriptors();
        let child = idle_child();
        let mut sink = ignore;
        let (mut s, _rig) = rig(&mut sink);
        s.ssh = Some(child);
        s.ended = Some(0);
        s.terminate(libc::SIGTERM);
        assert!(s.abandon);
        assert_eq!(
            sys::ended_within(child, 300),
            None,
            "nothing is sent to a process that has ended"
        );
        let _ = sys::kill(child, libc::SIGKILL);
        let _ = sys::reap(child);
    }

    #[test]
    fn the_pid_of_ssh_gets_the_signal_that_came_before_it_was_known_and_nothing_else() {
        let _own = own_descriptors();
        let mut sink = ignore;
        let (mut s, _rig) = rig(&mut sink);
        let child = idle_child();
        s.killed = libc::SIGTERM;
        s.on_event(EV_PID, child).unwrap();
        assert_eq!(s.ssh, Some(child));
        assert_eq!(
            sys::ended_within(child, 3000),
            Some(sys::Ended::Signal(libc::SIGTERM))
        );
        // Nothing came: a stopped ssh is not continued by the report of its pid.
        let stopped = idle_child();
        sys::kill(stopped, libc::SIGSTOP).unwrap();
        assert!(matches!(
            sys::peek_child(stopped).unwrap(),
            sys::Peek::Stopped
        ));
        s.killed = 0;
        s.on_event(EV_PID, stopped).unwrap();
        assert!(!sys::continued_within(stopped, 300), "it was continued");
        sys::kill(stopped, libc::SIGCONT).unwrap();
        assert!(
            sys::continued_within(stopped, 3000),
            "null control: SIGCONT is seen"
        );
        let _ = sys::kill(stopped, libc::SIGKILL);
        let _ = sys::reap(stopped);
    }

    #[test]
    fn a_state_that_is_dropped_says_goodbye_to_the_monitor() {
        let _own = own_descriptors();
        let (r, w) = sys::pipe_cloexec().unwrap();
        let mut sink = ignore;
        let (mut s, _rig) = rig(&mut sink);
        s.ack = Some(w);
        drop(s);
        assert!(wait_for_ack(r.as_raw_fd()), "the byte of goodbye was sent");
        // Null control: a state that has no pipe left says nothing, and the reader sees no goodbye.
        let (r, w) = sys::pipe_cloexec().unwrap();
        drop(w);
        assert!(!wait_for_ack(r.as_raw_fd()));
    }

    /// A hook that notes that `end` reached it and when it wants to be called.
    struct Noting {
        ended: bool,
        due: Option<Instant>,
    }

    impl Hook for Noting {
        fn output(&mut self, _data: &[u8], _now: Instant, _turn: &mut Turn) {}
        fn input(&mut self, _data: &[u8], _now: Instant, _turn: &mut Turn) {}
        fn tick(&mut self, _now: Instant, _turn: &mut Turn) {}
        fn deadline(&self) -> Option<Instant> {
            self.due
        }
        fn end(&mut self, _turn: &mut Turn) {
            self.ended = true;
        }
    }

    #[test]
    fn the_end_of_the_output_reaches_the_hook_behind_borrowed() {
        let mut inner = Noting {
            ended: false,
            due: None,
        };
        let mut turn = Turn::default();
        Borrowed(&mut inner).end(&mut turn);
        assert!(inner.ended);
    }

    #[test]
    fn the_poll_waits_for_the_deadline_of_the_hook_and_for_ever_without_one() {
        let _own = own_descriptors();
        let mut sink = ignore;
        let (mut s, _rig) = rig(&mut sink);
        s.hook = Box::new(Noting {
            ended: false,
            due: None,
        });
        assert_eq!(s.timeout(), -1, "no deadline: wait until something comes");
        s.hook = Box::new(Noting {
            ended: false,
            due: Some(Instant::now() + std::time::Duration::from_secs(5)),
        });
        let wait = s.timeout();
        assert!(
            (4000..=5000).contains(&wait),
            "a deadline in 5 s: wait that long, not {wait} ms"
        );
        s.hook = Box::new(Noting {
            ended: false,
            due: Some(Instant::now() - std::time::Duration::from_secs(1)),
        });
        assert_eq!(s.timeout(), 0, "a deadline that has passed: do not wait");
    }

    #[test]
    fn input_typed_after_ssh_has_ended_is_not_queued_and_before_it_is() {
        let _own = own_descriptors();
        let mut sink = ignore;
        let (mut s, _rig) = rig(&mut sink);
        let mut turn = Turn::default();
        turn.host.extend_from_slice(b"early");
        s.apply(&mut turn);
        assert_eq!(s.in_q.len(), 5, "null control: while ssh runs it is queued");
        s.in_q.consume(5);
        s.ended = Some(0);
        let mut turn = Turn::default();
        turn.host.extend_from_slice(b"late");
        s.apply(&mut turn);
        assert!(s.in_q.is_empty(), "after the end nothing is queued");
    }

    /// `wait_for_ssh` after a hang-up, for a child that ends after `life_ms` (0: at once; None: never). Returns how
    /// it ended and how long the wait took. In a child process: `HUNG_UP` belongs to the process.
    fn after_hangup(life_ms: Option<i32>) -> (sys::Ended, u128) {
        HUNG_UP.store(true, Ordering::SeqCst);
        let pid = sys::fork().unwrap();
        if pid == 0 {
            match life_ms {
                Some(ms) => sys::sleep_ms(ms),
                None => loop {
                    sys::sleep_ms(1000);
                },
            }
            sys::exit_now(0);
        }
        let t = Instant::now();
        let peek = wait_for_ssh(pid).unwrap().unwrap();
        let took = t.elapsed().as_millis();
        let sys::Peek::Ended(status) = peek else {
            panic!("stopped");
        };
        let _ = sys::reap(pid);
        (sys::decode(status), took)
    }

    #[test]
    fn after_a_hang_up_ssh_gets_its_time_to_end_and_is_not_waited_for_longer() {
        // Ends at once: found at the first look, no sleeping (the limit is 500 ms).
        ok_child(in_child(|| {
            let (ended, took) = after_hangup(Some(0));
            ended == sys::Ended::Exit(0) && took < 300
        }));
        // Needs a moment (200 ms): it gets it, and is not killed.
        ok_child(in_child(|| {
            let (ended, took) = after_hangup(Some(200));
            ended == sys::Ended::Exit(0) && (150..450).contains(&took)
        }));
        // Never ends: killed once the time is over, not before.
        ok_child(in_child(|| {
            let (ended, took) = after_hangup(None);
            ended == sys::Ended::Signal(sys::SIGKILL) && (450..3000).contains(&took)
        }));
    }

    #[test]
    fn the_end_of_ssh_is_noted_typed_input_is_dropped_and_the_monitor_is_let_go() {
        let _own = own_descriptors();
        let (_r, w) = sys::pipe_cloexec().unwrap();
        let mut sink = ignore;
        let (mut s, _rig) = rig(&mut sink);
        s.ack = Some(w);
        s.ssh = Some(4242);
        s.in_q.push(b"typed");
        s.on_event(EV_END, 9 << 8).unwrap();
        assert_eq!(s.ended, Some(9 << 8));
        assert_eq!(s.ssh, None);
        assert!(s.in_q.is_empty(), "typed input is dropped");
        assert!(s.ack.is_none(), "closing it lets the monitor go");
        s.on_event(99, 0).unwrap();
        assert_eq!(s.ended, Some(9 << 8), "an unknown report changes nothing");
    }

    #[test]
    fn consumed_bytes_are_dropped_at_the_end_of_the_queue_and_after_sixty_four_kib_and_not_before()
    {
        let mut q = Queue::new();
        q.push(&vec![1u8; 200_000]);
        q.consume(10);
        assert_eq!(
            (q.pos, q.buf.len()),
            (10, 200_000),
            "a small step moves nothing"
        );
        q.consume(65_535 - 10);
        assert_eq!((q.pos, q.buf.len()), (65_535, 200_000));
        q.consume(1);
        assert_eq!(
            (q.pos, q.buf.len()),
            (0, 200_000 - 65_536),
            "64 KiB are gone"
        );
        q.consume(200_000);
        assert_eq!(
            (q.pos, q.buf.len()),
            (0, 0),
            "all consumed: the buffer is empty"
        );
        assert!(q.is_empty());
    }

    // --- the state of the process: in a child, so that the test process keeps its own

    #[test]
    fn the_signals_go_back_as_they_were_and_the_wake_up_descriptor_is_forgotten_when_the_state_is_dropped()
     {
        ok_child(in_child(|| {
            let mut sink = ignore;
            let (s, _rig) = rig(&mut sink);
            sys::set_handler(sys::SIGWINCH, on_signal).unwrap();
            WAKE_FD.store(7, Ordering::SeqCst);
            drop(s);
            WAKE_FD.load(Ordering::SeqCst) == -1
                && sys::disposition(sys::SIGWINCH).is_ok_and(|d| d.is_default())
        }));
    }

    #[test]
    fn the_signals_of_the_tool_are_caught_while_signals_lives_and_back_as_they_were_after_it() {
        ok_child(in_child(|| {
            let _ = sys::set_ignored(sys::SIGHUP);
            let Ok(signals) = Signals::install() else {
                return false;
            };
            let caught = |sig| sys::disposition(sig).is_ok_and(|d| d.is_caught_by(on_signal));
            let during = caught(sys::SIGTERM)
                && caught(sys::SIGINT)
                && caught(sys::SIGQUIT)
                && sys::disposition(sys::SIGHUP).is_ok_and(|d| d.is_ignored());
            drop(signals);
            let default = |sig| sys::disposition(sig).is_ok_and(|d| d.is_default());
            during
                && default(sys::SIGTERM)
                && default(sys::SIGINT)
                && default(sys::SIGQUIT)
                && sys::disposition(sys::SIGHUP).is_ok_and(|d| d.is_ignored())
        }));
    }

    #[test]
    fn a_stop_leaves_sigtstp_ignored_when_it_was_ignored_at_the_start_and_caught_when_it_was_not() {
        for ignored in [true, false] {
            let pid = in_child(move || {
                if ignored {
                    let _ = sys::set_ignored(sys::SIGTSTP);
                }
                let mut sink = ignore;
                let (mut s, _rig) = rig(&mut sink);
                if s.suspend().is_err() {
                    return false;
                }
                let now = sys::disposition(sys::SIGTSTP);
                if ignored {
                    now.is_ok_and(|d| d.is_ignored())
                } else {
                    now.is_ok_and(|d| d.is_caught_by(on_signal))
                }
            });
            assert!(
                matches!(sys::peek_child(pid).unwrap(), sys::Peek::Stopped),
                "the tool stops like a job (ignored {ignored})"
            );
            assert!(sys::consume_stop(pid).unwrap());
            sys::kill(pid, libc::SIGCONT).unwrap();
            ok_child(pid);
        }
    }

    #[test]
    fn standard_input_that_is_no_terminal_gives_the_message_for_it() {
        ok_child(in_child(|| {
            let Ok(null) = std::fs::File::open("/dev/null") else {
                return false;
            };
            if sys::dup2(null.as_raw_fd(), sys::STDIN).is_err() {
                return false;
            }
            let argv = [CString::new("/bin/true").unwrap_or_default()];
            run(&argv, "xterm", None, None, &[], &mut Passthrough)
                .err()
                .is_some_and(|e| e.to_string() == "standard input is not a terminal")
        }));
    }

    #[test]
    fn the_exit_status_of_the_tool_follows_ssh() {
        for (code, want) in [
            (0, 0),
            (7, 7),
            (255, 255),
            (256, 0),
            (257, 1),
            (-1, 255),
            (-256, 0),
        ] {
            assert_eq!(exit_status(code), want, "code {code}");
        }
        assert_eq!(shell_status(libc::SIGTERM), 143);
        assert_eq!(shell_status(libc::SIGHUP), 129);
        assert_eq!(shell_status(libc::SIGWINCH), 128 + libc::SIGWINCH as u8);
        assert_eq!(shell_status(127), 255);
        assert_eq!(shell_status(128), 255, "a number that does not fit");
    }

    #[test]
    fn the_monitor_does_not_let_ssh_go_before_the_main_process_has_read_the_end() {
        let _own = own_descriptors();
        let (r, w) = sys::pipe_cloexec().unwrap();
        let closed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = closed.clone();
        let closer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            sys::write(w.as_raw_fd(), b"x").unwrap(); // a byte is no end
            std::thread::sleep(std::time::Duration::from_millis(200));
            flag.store(true, Ordering::SeqCst);
            drop(w);
        });
        assert!(wait_for_ack(r.as_raw_fd()), "the byte of goodbye was sent");
        assert!(
            closed.load(Ordering::SeqCst),
            "returned before the other side was closed"
        );
        closer.join().unwrap();
    }

    #[test]
    fn the_end_of_the_pipe_without_the_byte_of_goodbye_is_no_goodbye() {
        let _own = own_descriptors();
        let (r, w) = sys::pipe_cloexec().unwrap();
        sys::write(w.as_raw_fd(), b"y").unwrap(); // some other byte
        drop(w);
        assert!(!wait_for_ack(r.as_raw_fd()));
        let (r, w) = sys::pipe_cloexec().unwrap();
        say_goodbye(Some(w));
        assert!(wait_for_ack(r.as_raw_fd()), "null control: goodbye is seen");
    }

    #[test]
    fn a_payload_of_32_kb_is_queued_in_one_go_and_reaches_ssh_whole_in_order() {
        use crate::bootstrap::{Bootstrap, Id};
        use crate::handshake::Handshake;
        let _own = own_descriptors();
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let payload: Vec<u8> = (0..32 * 1024)
            .map(|i: usize| alphabet[(i * 7 + i / 64) % 64])
            .collect();
        let bootstrap = Bootstrap {
            command: std::ffi::OsString::new(),
            payload: payload.clone(),
            decoded_len: 1,
            ready: Id::random().unwrap(),
            mark: Id::random().unwrap(),
        };
        let mut sink = ignore;
        let (mut s, rig) = rig(&mut sink);
        s.hook = Box::new(Handshake::new(&bootstrap, None, Instant::now()));
        let slave = rig.slave.as_raw_fd();
        sys::tcsetattr(slave, &sys::tcgetattr(slave).unwrap().raw()).unwrap();
        let rdy = format!("\x01SHD:{}:RDY\x01", bootstrap.ready.as_str());
        sys::write(slave, rdy.as_bytes()).unwrap();
        let mut buf = vec![0u8; 256];
        s.dispatch(&fds_with(I_MASTER, libc::POLLIN), &mut buf)
            .unwrap();
        assert!(s.out_q.is_empty(), "the mark is not shown");
        assert_eq!(s.in_q.len(), payload.len(), "one go");
        let mut got = Vec::new();
        let mut chunk = vec![0u8; 4096];
        for _ in 0..10_000 {
            if got.len() == payload.len() {
                break;
            }
            s.dispatch(&fds_with(I_MASTER, libc::POLLOUT), &mut buf)
                .unwrap();
            if let Ok(Some(n)) = sys::read_once(slave, &mut chunk) {
                got.extend_from_slice(&chunk[..n]);
            }
        }
        assert_eq!(got.len(), payload.len());
        assert!(got == payload, "every byte, in order");
        assert!(s.in_q.is_empty());
    }

    #[test]
    fn a_report_is_eight_bytes_and_a_report_that_cannot_be_written_says_so() {
        let _own = own_descriptors();
        let (r, w) = sys::pipe_cloexec().unwrap();
        assert!(send_event(w.as_raw_fd(), EV_STOP, 7));
        let mut got = [0u8; 16];
        let n = sys::read(r.as_raw_fd(), &mut got).unwrap();
        assert_eq!(&got[..n], &event(EV_STOP, 7)[..]);
        drop(r);
        assert!(!send_event(w.as_raw_fd(), EV_STOP, 7), "nobody reads");
    }
}
