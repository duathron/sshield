//! The login: `ssh` logs in on the user's terminal, so the tool never sees a passphrase, and stays in the background as
//! the shared connection that the session then uses.

use std::ffi::{CString, OsStr, OsString};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::Duration;

use crate::args::Request;
use crate::pty::{self, Ending};
use crate::runtime_dir::RuntimeDir;
use crate::ssh::{EXIT_LIMIT, Wait, control, control_args};

/// How long `ssh` may take to answer whether the shared connection is there.
const CHECK_LIMIT: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub enum LoginError {
    /// `ssh` could not be run.
    Run(io::Error),
    /// `ssh` reported success, but there is no shared connection. There is no second login.
    Gone,
}

/// Log in. `Ending::Exit(0)`: the shared connection is there. Anything else is how `ssh` failed, or the signal that
/// asked the tool to end.
pub fn open(
    ssh: &Path,
    request: &Request,
    dir: &RuntimeDir,
    host_key_command: Option<&OsStr>,
) -> Result<Ending, LoginError> {
    let mut words: Vec<&OsStr> = vec![ssh.as_os_str(), OsStr::new("-M"), OsStr::new("-S")];
    words.push(dir.socket().as_os_str());
    words.extend(["-o", "ControlPersist=60", "-fN"].map(OsStr::new));
    // Before the options of the user: `ssh` keeps the first value it gets (a command of his own is never overridden, the
    // caller leaves this out then). The host key helper only reads what `ssh` is offered.
    let option = host_key_command.map(|value| {
        let mut option = OsString::from("KnownHostsCommand=");
        option.push(value);
        option
    });
    if let Some(option) = &option {
        words.extend([OsStr::new("-o"), option.as_os_str()]);
    }
    words.extend(request.ssh_args.iter().map(|a| a.as_os_str()));
    words.extend([OsStr::new("--"), request.host.as_os_str()]);
    let ending =
        pty::run_job(&c_strings(&words).map_err(LoginError::Run)?).map_err(LoginError::Run)?;
    if ending != Ending::Exit(0) || pty::killed().is_some() {
        return Ok(ending);
    }
    if !control(ssh, dir.socket(), "check", CHECK_LIMIT, Wait::UntilSignal)
        && pty::killed().is_none()
    {
        return Err(LoginError::Gone);
    }
    Ok(ending)
}

/// Whether the shared connection is still there.
pub fn connected(ssh: &Path, dir: &RuntimeDir) -> bool {
    control(ssh, dir.socket(), "check", CHECK_LIMIT, Wait::UntilSignal)
}

/// End the shared connection, if there is one.
pub fn close(ssh: &Path, dir: &RuntimeDir) {
    if dir.socket().exists() {
        control(ssh, dir.socket(), "exit", EXIT_LIMIT, Wait::ToTheEnd);
    }
}

/// What the monitor of a session runs if the tool is killed: the same call as `close`, as a list of words.
pub fn exit_words(ssh: &Path, dir: &RuntimeDir) -> io::Result<Vec<CString>> {
    let args = control_args(dir.socket(), "exit");
    let mut words: Vec<&OsStr> = vec![ssh.as_os_str()];
    words.extend(args.iter().map(|a| a.as_os_str()));
    c_strings(&words)
}

pub fn c_strings(words: &[&OsStr]) -> io::Result<Vec<CString>> {
    words
        .iter()
        .map(|word| CString::new(word.as_bytes()))
        .collect::<Result<_, _>>()
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "an argument contains a NUL byte",
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_limits_of_the_waits_are_the_ones_of_the_spec() {
        assert_eq!(CHECK_LIMIT, Duration::from_secs(10));
        assert_eq!(
            EXIT_LIMIT,
            Duration::from_secs(2),
            "one limit, in ssh.rs, for the login and the leftovers"
        );
    }
}
