mod args;
mod pty;
#[allow(dead_code)] // wired up with the login
mod runtime_dir;
mod ssh;

use std::ffi::{CString, OsString};
use std::io::IsTerminal;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::process::ExitCode;

use args::{Outcome, Plan, Request};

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

fn run_session(ssh: &Path, request: &Request, escape: Option<u8>) -> ExitCode {
    let mut words: Vec<&[u8]> = vec![ssh.as_os_str().as_bytes()];
    words.extend(request.ssh_args.iter().map(|a| a.as_bytes()));
    words.extend([&b"-t"[..], b"--", request.host.as_bytes()]);
    let argv: Result<Vec<CString>, _> = words.into_iter().map(CString::new).collect();
    let Ok(argv) = argv else {
        return fail("shld: an argument contains a NUL byte");
    };
    match pty::run(&argv, escape, &mut |_output| {}) {
        Ok(ending) => pty::end_like(ending),
        Err(e) => fail(&format!("shld: {e}")),
    }
}

fn fail(message: &str) -> ExitCode {
    eprintln!("{message}");
    ExitCode::from(FAILED)
}
