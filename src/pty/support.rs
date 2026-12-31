//! Helpers of the unit tests that need a process of their own (signals, stops).
//!
//! The tests of a binary run as threads of one process. A child made with `fork` gets a copy of every descriptor that
//! any test thread holds at that moment, and keeps it until it has closed it: a test that waits for the end of a pipe,
//! for the hang-up of a PTY, or for `EPIPE` then waits for a child that is not its own. Two rules keep that apart:
//!
//! - A test that makes descriptors and looks at what happens when they are closed holds `own_descriptors()` for its
//!   whole run. A child is forked only when no other test thread holds it, and no test starts to hold it while a child
//!   is being made (`fork_alone`).
//! - A program that a test writes and then starts (a stand-in for `ssh`) is written with `write_program`. While a file
//!   is open for writing, a child that was forked at that moment holds the descriptor until its own `exec`, and the
//!   `exec` of that file fails with `ETXTBSY`. So `write_program` waits until no test is between `fork` and `exec`,
//!   and every test that starts a process through the code under test holds `forking()` for that call.
//! - The child unblocks every signal: the mask of the caller (the caller may have blocked some) is no
//!   business of a test.
//! - The child closes every descriptor but the three standard ones, then sets its signals, and only then tells the
//!   parent that it is ready. The parent goes on after that message, so a signal that it sends next meets the
//!   dispositions that the child has set, not those of the test process (a handler of another test, say).

use super::{CAUGHT, CHILD, KILLED, OWNER, PENDING, WAKE_FD, sys};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Condvar, Mutex, MutexGuard, RwLock, RwLockReadGuard};
use std::thread::ThreadId;

struct Gate {
    /// One entry for each `own_descriptors()` that is alive.
    holders: Vec<ThreadId>,
    /// The thread that makes a child just now.
    forking: Option<ThreadId>,
}

static GATE: Mutex<Gate> = Mutex::new(Gate {
    holders: Vec::new(),
    forking: None,
});
static CHANGED: Condvar = Condvar::new();

fn gate() -> MutexGuard<'static, Gate> {
    GATE.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn wait_for_change(held: MutexGuard<'static, Gate>) -> MutexGuard<'static, Gate> {
    CHANGED
        .wait(held)
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Held by whoever forks (and starts a program) while a program file may be written; `write_program` is the writer.
static EXEC: RwLock<()> = RwLock::new(());

/// Hold this while a process is made: `write_program` does not write while it is held.
pub fn forking() -> RwLockReadGuard<'static, ()> {
    EXEC.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Writes `body` to `path` and makes it executable, while no test thread is between `fork` and `exec`. Call it before
/// `forking()` in the same thread, never while holding it.
pub fn write_program(path: &Path, body: &str) {
    let _alone = EXEC
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Alive while a test holds descriptors whose closing it looks at.
pub struct OwnDescriptors(ThreadId);

/// Hold descriptors: no child is made by another thread while the value lives.
pub fn own_descriptors() -> OwnDescriptors {
    let me = std::thread::current().id();
    let mut g = gate();
    while g.forking.is_some_and(|t| t != me) {
        g = wait_for_change(g);
    }
    g.holders.push(me);
    OwnDescriptors(me)
}

impl Drop for OwnDescriptors {
    fn drop(&mut self) {
        let mut g = gate();
        if let Some(i) = g.holders.iter().position(|t| *t == self.0) {
            g.holders.remove(i);
        }
        drop(g);
        CHANGED.notify_all();
    }
}

/// Makes a child that is ready (see the head of this file) and returns its pid. `setup` runs in the child with all
/// descriptors closed but 0, 1 and 2; then `body` runs, and the child ends with its result.
pub fn test_child(setup: impl FnOnce(), body: impl FnOnce() -> i32) -> sys::Pid {
    let me = std::thread::current().id();
    // The holds of this thread are put aside while it waits and forks: its own descriptors are not in the way of a
    // thread that holds nothing, and two threads that both hold and both want to fork do not wait for each other.
    let mine = {
        let mut g = gate();
        let n = g.holders.iter().filter(|t| **t == me).count();
        g.holders.retain(|t| *t != me);
        CHANGED.notify_all();
        while g.forking.is_some() || !g.holders.is_empty() {
            g = wait_for_change(g);
        }
        g.forking = Some(me);
        n
    };
    // Taken only now: a thread that holds this guard waits for nobody (a thread that waited for another test while it
    // held it, and a writer that waits behind it, would block that other test's own `forking()` for good).
    let _fork = forking();
    let (r, w) = sys::pipe_cloexec().unwrap();
    let pid = sys::fork().unwrap();
    if pid == 0 {
        sys::close_all_but(w.as_raw_fd());
        let _ = sys::unblock_all();
        setup();
        let _ = sys::write(w.as_raw_fd(), &[1]);
        sys::close(w.as_raw_fd());
        sys::exit_now(body());
    }
    drop(w);
    let mut ready = [0u8; 1];
    let _ = sys::read(r.as_raw_fd(), &mut ready);
    drop(r);
    let mut g = gate();
    g.forking = None;
    for _ in 0..mine {
        g.holders.push(me);
    }
    drop(g);
    CHANGED.notify_all();
    pid
}

/// A child process that waits until a signal ends it.
pub fn idle_child() -> sys::Pid {
    test_child(
        || {
            for sig in [
                sys::SIGHUP,
                sys::SIGTERM,
                sys::SIGINT,
                sys::SIGQUIT,
                sys::SIGCONT,
            ] {
                let _ = sys::set_default(sig);
            }
            // SIGQUIT ends it, and its default action writes a core file: not from a test.
            let _ = sys::forbid_core_file();
            sys::alarm_after(60);
        },
        || loop {
            sys::wait_for_a_signal();
        },
    )
}

/// Marks, in this process, that a signal has asked the tool to end (as the handler does for SIGTERM). Call it only in
/// a child made by `in_child`: the mark is of the whole process.
pub fn ask_to_end() {
    KILLED.store(sys::SIGTERM, Ordering::SeqCst);
}

/// A child that ends with `code` and nothing else.
pub fn child_ending_with(code: i32) -> sys::Pid {
    test_child(|| {}, || code)
}

/// Runs `body` in a child that leads a process group of its own (so that it can be stopped by a signal), with the
/// signals of the tool at their default and the state of the signal handler as at the start of the process. The child
/// ends with status 0 when `body` returns true, 1 otherwise.
pub fn in_child(body: impl FnOnce() -> bool) -> sys::Pid {
    test_child(
        || {
            let _ = sys::new_process_group();
            for sig in CAUGHT {
                let _ = sys::set_default(sig);
            }
            PENDING.store(0, Ordering::SeqCst);
            WAKE_FD.store(-1, Ordering::SeqCst);
            KILLED.store(0, Ordering::SeqCst);
            CHILD.store(0, Ordering::SeqCst);
            OWNER.store(0, Ordering::SeqCst);
            sys::alarm_after(60);
        },
        || {
            let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)).unwrap_or(false);
            i32::from(!ok)
        },
    )
}

/// How the child went on: ended (with that), or stopped (then it is killed and the result is `None`).
pub fn outcome(pid: sys::Pid) -> Option<sys::Ended> {
    match sys::peek_child(pid).unwrap() {
        sys::Peek::Ended(status) => {
            sys::reap(pid).unwrap();
            Some(sys::decode(status))
        }
        sys::Peek::Stopped => {
            let _ = sys::kill(pid, libc::SIGKILL);
            let _ = sys::reap(pid);
            None
        }
    }
}

pub fn ok_child(pid: sys::Pid) {
    assert_eq!(outcome(pid), Some(sys::Ended::Exit(0)));
}

/// The child has stopped (and the stop is taken off).
pub fn stopped(pid: sys::Pid) -> bool {
    let stopped = matches!(sys::peek_child(pid), Ok(sys::Peek::Stopped));
    if stopped {
        let _ = sys::consume_stop(pid);
    }
    stopped
}
