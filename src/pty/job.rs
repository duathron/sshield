//! A program that runs in the tool's own process group, on the user's terminal as it is: the login. The tool waits for
//! it and takes part in job control with it, so that the shell sees one job that stops, continues and ends as a whole.

use std::ffi::CString;
use std::io;
use std::sync::atomic::Ordering;

use super::{CHILD, Ending, environment, job_child, killed, sys};

/// Catches SIGTSTP and does nothing: the tool must not stop before the program has put the terminal back and stopped.
/// Unlike an ignored signal, a caught one is back at its default in the program after `exec`.
extern "C" fn wait_for_the_child(_sig: std::os::raw::c_int) {}

/// Run `argv` (`argv[0]` is the program, used as it stands) and wait for its end.
///
/// SIGTERM and SIGHUP sent to the tool alone go on to it (with `Signals` installed). When it stops, the tool stops
/// itself, and continues it after its own `fg`.
pub fn run_job(argv: &[CString]) -> io::Result<Ending> {
    let exec = sys::Exec::new(argv, environment())?;
    let before = sys::disposition(sys::SIGTSTP)?;
    if !before.is_ignored() {
        sys::set_handler(sys::SIGTSTP, wait_for_the_child)?;
    }
    let ended = start_and_wait(&exec);
    let restored = sys::restore(sys::SIGTSTP, &before);
    ended.and_then(|ending| restored.map(|()| ending))
}

fn start_and_wait(exec: &sys::Exec) -> io::Result<Ending> {
    // Blocked until the pid is stored: a signal that comes in between is delivered then, and goes on to the program.
    let mask = sys::block_all()?;
    let pid = match sys::fork() {
        Ok(0) => job_child(exec, &mask),
        Ok(pid) => pid,
        Err(e) => {
            let _ = sys::set_mask(&mask);
            return Err(e);
        }
    };
    CHILD.store(pid, Ordering::SeqCst);
    sys::set_mask(&mask)?;
    // One that came before the signals were blocked.
    if let Some(sig @ (sys::SIGTERM | sys::SIGHUP)) = killed() {
        let _ = sys::kill(pid, sig);
        let _ = sys::kill(pid, sys::SIGCONT);
    }
    let status = wait(pid);
    // Before the pid is given back to the system, the handler must no longer send to it.
    CHILD.store(0, Ordering::SeqCst);
    let status = status?;
    sys::reap(pid)?;
    Ok(match sys::decode(status) {
        sys::Ended::Exit(code) => Ending::Exit(code),
        sys::Ended::Signal(sig) => Ending::Signal(sig),
    })
}

/// Wait until the program has ended; it is not reaped yet. Returns its wait status.
fn wait(pid: sys::Pid) -> io::Result<std::os::raw::c_int> {
    loop {
        match sys::peek_child(pid) {
            Ok(sys::Peek::Ended(status)) => return Ok(status),
            // A report can be out of date: started in the background, the kernel stops the whole group, this process
            // too, and after `fg` both run again. Only a stop that is still there stops the tool.
            Ok(sys::Peek::Stopped) => {
                if sys::consume_stop(pid)? {
                    let caught = sys::disposition(sys::SIGTSTP)?;
                    if !caught.is_ignored() {
                        sys::stop_self(&caught)?;
                    }
                    let _ = sys::kill(pid, sys::SIGCONT);
                }
            }
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::support::{in_child, ok_child, outcome, stopped};
    use super::*;

    fn sh(script: &str) -> Vec<CString> {
        ["/bin/sh", "-c", script]
            .iter()
            .map(|a| CString::new(*a).unwrap_or_default())
            .collect()
    }

    /// The child of the test runs the job and ends with status 0 when the job ended with `code`.
    fn job_ends_with(script: &'static str, code: i32, ignored: &'static [i32]) -> sys::Pid {
        in_child(move || {
            for sig in ignored {
                let _ = sys::set_ignored(*sig);
            }
            matches!(run_job(&sh(script)), Ok(Ending::Exit(c)) if c == code)
                && sys::disposition(sys::SIGTSTP)
                    .is_ok_and(|d| d.is_ignored() == ignored.contains(&sys::SIGTSTP))
        })
    }

    #[test]
    fn sigtstp_sent_to_the_tool_while_the_job_runs_does_not_stop_it() {
        ok_child(job_ends_with("kill -TSTP $PPID; sleep 0.3; exit 3", 3, &[]));
    }

    #[test]
    fn an_ignored_sigtstp_stays_ignored_during_and_after_the_job() {
        ok_child(job_ends_with(
            "kill -TSTP $PPID; sleep 0.3; exit 3",
            3,
            &[sys::SIGTSTP],
        ));
    }

    #[test]
    fn a_job_that_stops_stops_the_tool_and_both_go_on_after_the_continue() {
        let pid = job_ends_with("kill -STOP $$; exit 4", 4, &[]);
        assert!(stopped(pid), "the tool stops like the job");
        sys::kill(pid, libc::SIGCONT).unwrap();
        ok_child(pid);
    }

    #[test]
    fn with_sigtstp_ignored_a_job_that_stops_does_not_stop_the_tool() {
        let pid = job_ends_with("kill -STOP $$; exit 4", 4, &[sys::SIGTSTP]);
        // The job is continued by the tool at once; the tool never stops.
        assert_eq!(outcome(pid), Some(sys::Ended::Exit(0)));
    }

    #[test]
    fn a_signal_that_was_ignored_stays_ignored_in_the_job_and_one_that_was_not_is_default() {
        ok_child(in_child(|| {
            let _ = sys::set_ignored(sys::SIGHUP);
            matches!(run_job(&sh("kill -HUP $$; exit 5")), Ok(Ending::Exit(5)))
        }));
        ok_child(in_child(|| {
            let _ = sys::set_handler(sys::SIGHUP, super::super::on_signal);
            matches!(run_job(&sh("kill -HUP $$; exit 5")), Ok(Ending::Signal(s)) if s == sys::SIGHUP)
        }));
    }
}
