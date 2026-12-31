//! Helpers of the unit tests that need a process of their own (signals, stops).

use super::{CAUGHT, sys};

/// Runs `body` in a child that leads a process group of its own (so that it can be stopped by a signal), with the
/// signals of the tool at their default. The child ends with status 0 when `body` returns true, 1 otherwise.
pub fn in_child(body: impl FnOnce() -> bool) -> sys::Pid {
    let pid = sys::fork().unwrap();
    if pid == 0 {
        let _ = sys::new_process_group();
        for sig in CAUGHT {
            let _ = sys::set_default(sig);
        }
        sys::alarm_after(60);
        let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)).unwrap_or(false);
        sys::exit_now(if ok { 0 } else { 1 });
    }
    pid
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
