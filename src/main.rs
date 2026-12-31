mod args;
// The session code does not use the start command and the colour table yet; the next change connects them.
#[allow(dead_code)]
mod bootstrap;
mod login;
mod pty;
mod runtime_dir;
mod ssh;
#[cfg(test)]
mod testdir;
#[allow(dead_code)]
mod theme;

use std::ffi::{CString, OsStr, OsString};
use std::io::IsTerminal;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::process::ExitCode;

use args::{Outcome, Plan, Request};
use login::LoginError;
use pty::Ending;
use runtime_dir::RuntimeDir;

/// The exit status of a failure of the tool itself, the one `ssh` uses for its own errors.
const FAILED: u8 = 255;
/// The exit status for a command line that this tool refuses.
const REFUSED: u8 = 2;

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let tty = [
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
        std::io::stderr().is_terminal(),
    ];
    let term = std::env::var_os("TERM");
    match args::parse(&args, tty, term.as_deref()) {
        Plan::Version => {
            println!("shld {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Plan::Usage(text) => {
            eprintln!("{text}");
            ExitCode::from(REFUSED)
        }
        Plan::PassThrough => pass_through(&args),
        Plan::Session(request) => session(&args, &request),
    }
}

/// Become `ssh`, with the arguments the user gave (the own `--plain` taken out). Does not return when that works.
fn pass_through(args: &[OsString]) -> ExitCode {
    let ssh = match ssh::find() {
        Ok(ssh) => ssh,
        Err(message) => return fail(&message),
    };
    let mut words: Vec<Vec<u8>> = vec![b"ssh".to_vec()];
    words.extend(
        args::passthrough_args(args)
            .into_iter()
            .map(OsStringExt::into_vec),
    );
    let argv: Result<Vec<CString>, _> = words.into_iter().map(CString::new).collect();
    let (Ok(argv), Ok(path)) = (argv, CString::new(ssh.as_os_str().as_bytes())) else {
        return fail("shld: an argument contains a NUL byte");
    };
    let error = pty::replace_process(&path, &argv);
    fail(&format!("shld: cannot run ssh: {error}"))
}

/// An interactive session: `ssh -t` in a PTY of its own, unless the configuration of `ssh` says that the user asked for
/// something else.
fn session(args: &[OsString], request: &Request) -> ExitCode {
    let ssh = match ssh::find() {
        Ok(ssh) => ssh,
        Err(message) => return fail(&message),
    };
    let outcome = ssh::configuration(&ssh, &request.ssh_args, &request.host)
        .map_or(Outcome::PassThrough, |output| args::read_config(&output));
    match outcome {
        Outcome::PassThrough => pass_through(args),
        Outcome::Session { escape } => run_session(&ssh, request, escape),
    }
}

/// Log in on the user's terminal, then run the session over that connection, and leave nothing behind.
fn run_session(ssh: &Path, request: &Request, escape: Option<u8>) -> ExitCode {
    match shared_session(ssh, request, escape) {
        Ok(ending) => pty::end_like(ending),
        Err(message) => fail(&message),
    }
}

fn shared_session(ssh: &Path, request: &Request, escape: Option<u8>) -> Result<Ending, String> {
    let own = |e: std::io::Error| format!("shld: {e}");
    // The memory of the tool and of every program it starts for the session holds text of it: no core file, whatever a
    // signal does by default. The children inherit the limit; the hard limit stays. First of all.
    let _ = pty::sys::forbid_core_file();
    // First, so that no signal ends the tool while there is something to remove. Dropped after the directory.
    let _signals = pty::Signals::install().map_err(own)?;
    let dir = RuntimeDir::create()
        .map_err(|e| format!("shld: cannot create a directory in /tmp: {e}"))?;
    if let Some(sig) = pty::killed() {
        return Ok(Ending::Signal(sig));
    }
    let result = match login::open(ssh, request, &dir) {
        // Asked to end during the login: `run` starts nothing then, and returns that signal.
        Ok(Ending::Exit(0)) => session_over(ssh, request, &dir, escape).map_err(own),
        Ok(ending) => Ok(ending),
        Err(LoginError::Run(e)) => Err(format!("shld: cannot run ssh: {e}")),
        Err(LoginError::Gone) => {
            Err("shld: the connection closed before the session started".to_string())
        }
    };
    login::close(ssh, &dir);
    ended_by(pty::killed(), result)
}

/// A failed login ends the way `ssh` ended, also after Ctrl-C; the rest is decided in `pty::ending_after`. SIGTERM and
/// SIGHUP win over an error of the tool.
fn ended_by(killed: Option<i32>, result: Result<Ending, String>) -> Result<Ending, String> {
    match result {
        Ok(ending) => Ok(pty::ending_after(killed, ending, false)),
        Err(_) if matches!(killed, Some(pty::sys::SIGTERM | pty::sys::SIGHUP)) => {
            Ok(pty::ending_after(killed, Ending::Exit(255), false))
        }
        Err(message) => Err(message),
    }
}

fn session_over(
    ssh: &Path,
    request: &Request,
    dir: &RuntimeDir,
    escape: Option<u8>,
) -> std::io::Result<Ending> {
    let mut words: Vec<&OsStr> = vec![ssh.as_os_str(), OsStr::new("-S"), dir.socket().as_os_str()];
    // The own options come first: `ssh` keeps the first value it gets. If the shared connection is gone, `ProxyCommand`
    // makes a new one impossible. `ClearAllForwardings` covers `Tunnel` too.
    for option in [
        "ControlMaster=no",
        "ProxyCommand=false",
        "ClearAllForwardings=yes",
        "PermitLocalCommand=no",
    ] {
        words.extend([OsStr::new("-o"), OsStr::new(option)]);
    }
    let users = args::session_args(&request.ssh_args);
    words.extend(users.iter().map(|a| a.as_os_str()));
    words.extend([OsStr::new("-t"), OsStr::new("--"), request.host.as_os_str()]);
    let term = args::session_term(std::env::var_os("TERM").as_deref());
    pty::run(&login::c_strings(&words)?, term, escape, &mut |_output| {})
}

fn fail(message: &str) -> ExitCode {
    eprintln!("{message}");
    ExitCode::from(FAILED)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signal_and_the_result_of_the_tool_give_the_ending() {
        use pty::sys::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};
        let err = || Err("shld: x".to_string());
        // no signal: as it is
        assert_eq!(ended_by(None, Ok(Ending::Exit(255))), Ok(Ending::Exit(255)));
        assert_eq!(ended_by(None, err()), err());
        // an error of the tool: only SIGTERM and SIGHUP turn it into the end by the signal
        for sig in [SIGTERM, SIGHUP] {
            assert_eq!(ended_by(Some(sig), err()), Ok(Ending::Signal(sig)));
            assert_eq!(
                ended_by(Some(sig), Ok(Ending::Exit(255))),
                Ok(Ending::Signal(sig))
            );
        }
        for sig in [SIGINT, SIGQUIT] {
            assert_eq!(ended_by(Some(sig), err()), err());
            assert_eq!(
                ended_by(Some(sig), Ok(Ending::Exit(255))),
                Ok(Ending::Exit(255))
            );
            assert_eq!(
                ended_by(Some(sig), Ok(Ending::Exit(0))),
                Ok(Ending::Signal(sig))
            );
        }
    }
}
