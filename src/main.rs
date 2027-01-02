mod args;
mod bootstrap;
mod case;
mod clock;
mod handshake;
mod hostcheck;
mod hostkey;
mod list;
mod login;
mod pty;
mod receipt;
mod record;
mod recording;
mod runtime_dir;
mod ssh;
#[cfg(test)]
mod testdir;
mod text;
mod theme;
mod timeline;

use std::ffi::{CString, OsStr, OsString};
use std::io::IsTerminal;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::process::ExitCode;
use std::time::Instant;

use args::{Plan, Request};
use handshake::{Handshake, Hook, Next, Passthrough};
use login::LoginError;
use pty::Ending;
use recording::{Closed, Ran, Record, Tap};
use runtime_dir::RuntimeDir;

/// The text when the shared connection is gone before the session.
const GONE: &str = "shld: the connection closed before the session started";
/// The exit status of a failure of the tool itself, the one `ssh` uses for its own errors.
const FAILED: u8 = 255;
/// The exit status for a command line that this tool refuses.
const REFUSED: u8 = 2;

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    // The helper that `ssh` starts for the host key. First of all: before any look at a terminal, and before the search
    // for `ssh`, or the call would be taken for a host named `__hostkey`. It prints nothing and always ends with 0.
    if args.first().is_some_and(|a| a == "__hostkey") {
        hostkey::helper(&args[1..]);
        return ExitCode::SUCCESS;
    }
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
        Plan::PassThrough => {
            let note = args::plain_only(&args, tty, term.as_deref()).then_some("--plain");
            pass_through(&args, note)
        }
        Plan::Session(request) => session(&args, &request),
        Plan::List { case } => list::ls(case.as_ref()),
        Plan::Verify { session } => list::verify_command(&session),
    }
}

/// Become `ssh`, with the arguments the user gave (the own `--plain` taken out). Does not return when that works.
/// `not_recorded` is why a session of our own was not made, when one would have been: the user is told. Both ways to
/// here (a session of our own that was not made, `--plain`) need all three of stdin, stdout and stderr to be terminals,
/// so nothing is ever said into a pipe.
fn pass_through(args: &[OsString], not_recorded: Option<&str>) -> ExitCode {
    if let Some(why) = not_recorded {
        say(&format!("shld: not recorded ({why})"));
    }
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
    // A file size limit of the user (`ulimit -f`) makes a write to the record fail, and the record goes on without it;
    // it must not end the tool, and with it the session. The programs of the tool get the signal as it was at the start.
    let _ = pty::sys::survive_size_limit();
    // A caller that ignores SIGCHLD would make the kernel reap `ssh -G` and the monitor before the tool can wait for
    // them. `ssh` and every program that the tool becomes get the disposition of the caller back.
    let _ = pty::sys::reap_normally();
    let ssh = match ssh::find() {
        Ok(ssh) => ssh,
        Err(message) => return fail(&message),
    };
    let output = ssh::configuration(&ssh, &request.ssh_args, &request.host);
    let verdict = match &output {
        Some(output) => args::config_verdict(output),
        None => Err(args::CONFIG_FAILED),
    };
    match verdict {
        // Own options that promise something on the host cannot be kept by `ssh` run as it is.
        Err(why) => match args::refusal(&request.modes) {
            Some(message) => refused(&message),
            None => pass_through(args, Some(why)),
        },
        Ok(escape) => run_session(args, &ssh, request, escape, output.as_deref()),
    }
}

fn refused(message: &str) -> ExitCode {
    eprintln!("{message}");
    ExitCode::from(REFUSED)
}

/// Log in on the user's terminal, then run the session over that connection, and leave nothing behind.
fn run_session(
    args: &[OsString],
    ssh: &Path,
    request: &Request,
    escape: Option<u8>,
    config: Option<&[u8]>,
) -> ExitCode {
    // The record is sealed inside `shared_session`: a signal that ended the session ends the tool only after that.
    match shared_session(args, ssh, request, escape, config) {
        Ok(Finished::Ending(ending)) => pty::end_like(ending),
        Ok(Finished::Refused(message)) => refused(&message),
        Err(message) => fail(&message),
    }
}

/// The record of the session, made before anything else (and so before the login); `None` with `--no-record`.
fn record_of(request: &Request) -> Result<Option<Record>, String> {
    if request.record {
        Record::open(request).map(Some)
    } else {
        Ok(None)
    }
}

/// The host as the user typed it, without a user part.
fn host_of(request: &Request) -> String {
    let host = request.host.to_string_lossy();
    host.rsplit('@').next().unwrap_or("").to_string()
}

/// The line before the session: what is shown, and whether it is kept.
fn status_line(request: &Request) -> String {
    let state = if request.record {
        "recording"
    } else {
        "not recorded (--no-record)"
    };
    format!("shld  {}  case {}  {state}", host_of(request), request.case)
}

/// How the session part of the run ended.
enum Finished {
    Ending(Ending),
    /// A promise of the user (`--ir`, `--no-history`) could not be kept, and no session was opened.
    Refused(String),
}

/// How far a run came, for the end of the record.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reached {
    /// Nothing worth a session: the record was made, the login did not start.
    Nothing,
    /// The login ended without a shared connection.
    LoginFailed,
    /// The shared connection was there.
    Connected,
}

/// What the run knows of itself for the end: how far it came, when the session began, and what it did.
struct Progress {
    reached: Reached,
    /// When the first session began (after the login).
    started: Option<Instant>,
    /// Set when the output of the session was over.
    ran: Option<Ran>,
    /// The user said no to a question before the session (`hostcheck`): why, for the end of the record.
    declined: Option<&'static str>,
    /// Why no host key was read, for the receipt.
    hostkey_note: Option<String>,
}

fn shared_session(
    args: &[OsString],
    ssh: &Path,
    request: &Request,
    escape: Option<u8>,
    config: Option<&[u8]>,
) -> Result<Finished, String> {
    let own = |e: std::io::Error| format!("shld: {e}");
    // The memory of the tool and of every program it starts for the session holds text of it: no core file, whatever a
    // signal does by default. The children inherit the limit; the hard limit stays. First of all.
    let _ = pty::sys::forbid_core_file();
    // First, so that no signal ends the tool while there is something to remove. Dropped after the directory.
    let _signals = pty::Signals::install().map_err(own)?;
    // The record before the login (no record, no login). It is sealed on every way out from here on, a signal that
    // ended the session included: the signal ends the tool after this function.
    let mut record = match record_of(request) {
        Ok(record) => record,
        Err(message) => return Ok(Finished::Refused(message)),
    };
    let mut progress = Progress {
        reached: Reached::Nothing,
        started: None,
        ran: None,
        declined: None,
        hostkey_note: None,
    };
    let result = run_recorded(
        args,
        ssh,
        request,
        escape,
        config,
        &mut record,
        &mut progress,
    );
    let ended = Instant::now();
    let closed = record.map(|record| {
        let status = match &result {
            Ok(Finished::Ending(Ending::Exit(code))) => Some(*code),
            _ => None,
        };
        let reason = if progress.reached == Reached::LoginFailed {
            Some(record::event::LOGIN_FAILED)
        } else {
            // A signal that ended the question is not an answer: the end has the reason of any end by a signal.
            progress
                .declined
                .filter(|_| pty::killed().is_none())
                .or_else(|| refusal_reason(&result))
        };
        record.seal(status, reason)
    });
    // The terminal is back to normal here. The receipt is the one place that says what the record is; where there is
    // none (no session, or a signal that ends the tool), a record that is not whole is said in one line.
    let shown = match (&progress.ran, progress.started) {
        (Some(ran), Some(started)) if receipt_due(&result, pty::killed()) => {
            receipt::show(&receipt::Facts {
                host: &host_of(request),
                duration: ended.saturating_duration_since(started),
                commands: ran.commands,
                coverage: &ran.coverage,
                modes: &request.modes,
                shsu: ran.shsu,
                up: ran.up,
                hostkey: progress.hostkey_note.as_deref(),
                record: closed.as_ref(),
            });
            true
        }
        _ => false,
    };
    if !shown && let Some(problem) = closed.as_ref().and_then(Closed::problem) {
        say(&format!("shld: {problem}"));
    }
    result
}

/// Whether a session that ran ends with a receipt: not after an error of the tool or a refusal, and not when SIGTERM or
/// SIGHUP ended the tool (the record is sealed, nobody is waiting for a receipt).
fn receipt_due(result: &Result<Finished, String>, killed: Option<i32>) -> bool {
    matches!(result, Ok(Finished::Ending(_)))
        && !matches!(killed, Some(pty::sys::SIGTERM | pty::sys::SIGHUP))
}

/// Why no session ran, for the end of the record; `None` when one did or the login failed (that has its own reason).
fn refusal_reason(result: &Result<Finished, String>) -> Option<&'static str> {
    match result {
        Ok(Finished::Refused(_)) => Some("no session was opened"),
        Err(_) => Some("the tool failed"),
        Ok(Finished::Ending(_)) => None,
    }
}

/// Everything from the directory of the runtime to the end of the session.
fn run_recorded(
    args: &[OsString],
    ssh: &Path,
    request: &Request,
    escape: Option<u8>,
    config: Option<&[u8]>,
    record: &mut Option<Record>,
    progress: &mut Progress,
) -> Result<Finished, String> {
    let own = |e: std::io::Error| format!("shld: {e}");
    let depth = theme::depth(
        std::env::var_os("COLORTERM").as_deref(),
        std::env::var_os("NO_COLOR").as_deref(),
    );
    // Once: the record says it, and the host key helper needs it (the option is from OpenSSH 8.5).
    let version = ssh::version(ssh);
    let built = bootstrap::build(&request.modes, &theme::CATPPUCCIN, depth);
    // The first line of the record, before anything that can fail: a record without it reads as changed, not as failed.
    if let Some(record) = record.as_mut() {
        let payload = built.as_ref().ok().map(|b| b.payload.as_slice());
        let user = recording::config_user(config);
        record.start(request, args, &user, payload, version.clone());
    }
    let bootstrap = built.map_err(own)?;
    let dir = RuntimeDir::create()
        .map_err(|e| format!("shld: cannot create a directory in /tmp: {e}"))?;
    if let Some(sig) = pty::killed() {
        return Ok(Finished::Ending(Ending::Signal(sig)));
    }
    progress.reached = Reached::LoginFailed;
    let kit = hostcheck::Login::prepare(
        config,
        version.as_deref(),
        hostcheck::own_binary().as_deref(),
        dir.path(),
    );
    let result = match login::open(ssh, request, &dir, kit.option()) {
        // Asked to end during the login: `run` starts nothing then, and returns that signal.
        Ok(Ending::Exit(0)) => {
            progress.reached = Reached::Connected;
            match check_host_key(&kit, request, record, true, progress) {
                // The user said no: no session, and the end is the one of a failed login.
                Some(done) if done.stop.is_some() => {
                    progress.declined = done.stop;
                    Ok(Finished::Ending(Ending::Exit(FAILED.into())))
                }
                // The answer may have taken long: the shared connection is looked at again.
                Some(done) if done.asked && !login::connected(ssh, &dir) => Err(GONE.to_string()),
                _ => session_over(ssh, request, &dir, escape, &bootstrap, record, progress)
                    .map_err(own),
            }
        }
        Ok(ending) => {
            // The explanation of a changed key is given also when `ssh` stopped at it.
            check_host_key(&kit, request, record, false, progress);
            Ok(Finished::Ending(ending))
        }
        Err(LoginError::Run(e)) => Err(format!("shld: cannot run ssh: {e}")),
        Err(LoginError::Gone) => Err(GONE.to_string()),
    };
    login::close(ssh, &dir);
    match result {
        Ok(Finished::Refused(message)) => Ok(Finished::Refused(message)),
        Ok(Finished::Ending(ending)) => ended_by(pty::killed(), Ok(ending)).map(Finished::Ending),
        Err(message) => ended_by(pty::killed(), Err(message)).map(Finished::Ending),
    }
}

/// What the tool does with the host key after the login: the check of `hostcheck` on the terminal of the user. `None`
/// when the tool was asked to end (nothing is said or asked then).
fn check_host_key(
    kit: &hostcheck::Login,
    request: &Request,
    record: &mut Option<Record>,
    succeeded: bool,
    progress: &mut Progress,
) -> Option<hostcheck::Done> {
    if pty::killed().is_some() {
        return None;
    }
    let store = hostcheck::store_from_env();
    let recorder = record.as_mut().map(|r| &mut r.recorder);
    let done = hostcheck::after(
        kit,
        &request.case,
        store.as_deref(),
        recorder,
        succeeded,
        &mut hostcheck::Terminal,
    );
    progress.hostkey_note.clone_from(&done.note);
    Some(done)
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
    bootstrap: &bootstrap::Bootstrap,
    record: &mut Option<Record>,
    progress: &mut Progress,
) -> std::io::Result<Finished> {
    let mut handshake = Handshake::new(bootstrap, request.modes.promise(), Instant::now())
        .with_tmux(request.modes.tmux.is_some())
        .with_events(record.is_some());
    if let Some(record) = record.as_ref() {
        let (wall, at) = record.recorder.clock();
        handshake = handshake.on_clock(wall, at);
    }
    progress.started = Some(Instant::now());
    say(&status_line(request));
    let first = hooked(
        ssh,
        request,
        dir,
        escape,
        Some(&bootstrap.command),
        &mut handshake,
        record,
    );
    // The output of the first session is over, whatever its result: what the timeline holds open ends here.
    progress.ran = Some(recording::finish(&mut handshake, record.as_mut()));
    let first = first?;
    // Asked to end: the signal decides, whatever the handshake wanted.
    if pty::killed().is_some() {
        return Ok(Finished::Ending(first));
    }
    match handshake.next(&first, || login::connected(ssh, dir)) {
        Next::Done => Ok(Finished::Ending(first)),
        Next::Refused(message) => Ok(Finished::Refused(message)),
        Next::PlainSession(line) => {
            eprintln!("{line}");
            if let Some(record) = record.as_mut() {
                record.warn(&format!("the session went on as a plain session: {line}"));
            }
            let second = hooked(ssh, request, dir, escape, None, &mut Passthrough, record)?;
            Ok(Finished::Ending(second))
        }
    }
}

/// One session whose output goes to the record (if there is one) before the reader of the marks sees it.
fn hooked<H: recording::Marked>(
    ssh: &Path,
    request: &Request,
    dir: &RuntimeDir,
    escape: Option<u8>,
    command: Option<&OsString>,
    hook: &mut H,
    record: &mut Option<Record>,
) -> std::io::Result<Ending> {
    match record {
        Some(record) => {
            let fds = record.fds();
            let mut tap = Tap {
                recorder: &mut record.recorder,
                inner: hook,
            };
            session_run(ssh, request, dir, escape, command, &fds, &mut tap)
        }
        None => session_run(ssh, request, dir, escape, command, &[], hook),
    }
}

/// One session over the shared connection: with `command` it is the start command, without it the shell of the user.
/// `record` are the files of the record, which the monitor must not keep.
fn session_run(
    ssh: &Path,
    request: &Request,
    dir: &RuntimeDir,
    escape: Option<u8>,
    command: Option<&OsString>,
    record: &[pty::sys::Fd],
    hook: &mut dyn Hook,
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
    words.extend(command.map(|c| c.as_os_str()));
    let term = args::session_term(std::env::var_os("TERM").as_deref());
    // If the tool is killed, the monitor of the session ends the shared connection (and with it the login on the host).
    let on_death = login::exit_words(ssh, dir)?;
    pty::run(
        &login::c_strings(&words)?,
        term,
        escape,
        Some(&on_death),
        record,
        hook,
    )
}

/// A line on stderr. A terminal that is gone (the hang-up that ends the session) is no reason to panic: `eprintln!` would.
fn say(text: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "{text}");
}

fn fail(message: &str) -> ExitCode {
    eprintln!("{message}");
    ExitCode::from(FAILED)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_receipt_follows_a_session_that_ended_and_not_a_refusal_an_error_or_a_signal_of_the_tool() {
        use pty::sys::{SIGHUP, SIGINT, SIGTERM};
        let ended = |status| Ok(Finished::Ending(Ending::Exit(status)));
        // null control: a session that ended, with any status, and the ending of ssh by a signal of its own
        assert!(receipt_due(&ended(0), None));
        assert!(receipt_due(&ended(255), None));
        assert!(receipt_due(&Ok(Finished::Ending(Ending::Signal(9))), None));
        // a signal that is not the end of the tool (Ctrl-C reaches ssh) still gets the receipt
        assert!(receipt_due(&ended(130), Some(SIGINT)));
        // SIGTERM and SIGHUP end the tool: the record is sealed, and no receipt is written
        assert!(!receipt_due(&ended(0), Some(SIGTERM)));
        assert!(!receipt_due(&ended(0), Some(SIGHUP)));
        assert!(!receipt_due(
            &Ok(Finished::Ending(Ending::Signal(SIGTERM))),
            Some(SIGTERM)
        ));
        // no session: a refusal and an error of the tool
        assert!(!receipt_due(&Ok(Finished::Refused("x".into())), None));
        assert!(!receipt_due(&Err("shld: x".to_string()), None));
    }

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
    #[test]
    fn a_tool_that_was_asked_to_end_checks_no_host_key_and_else_the_check_runs() {
        let dir = testdir::fresh("shl-mck-");
        let kit = hostcheck::Login::prepare(None, None, None, &dir);
        let request = request_for("web01", false, "default");
        let mut record = None;
        let mut progress = Progress {
            reached: Reached::Nothing,
            started: None,
            ran: None,
            declined: None,
            hostkey_note: None,
        };
        // null control: without the request to end, the check runs (and finds no key)
        let pid = pty::support::in_child(|| {
            let mut progress = Progress {
                reached: Reached::Nothing,
                started: None,
                ran: None,
                declined: None,
                hostkey_note: None,
            };
            check_host_key(&kit, &request, &mut None, true, &mut progress).is_some()
        });
        pty::support::ok_child(pid);
        // asked to end: nothing is checked, said or asked
        let pid = pty::support::in_child(|| {
            pty::support::ask_to_end();
            check_host_key(&kit, &request, &mut record, true, &mut progress).is_none()
                && progress.hostkey_note.is_none()
        });
        pty::support::ok_child(pid);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn request_for(host: &str, record: bool, case: &str) -> Request {
        Request {
            ssh_args: Vec::new(),
            host: OsString::from(host),
            modes: bootstrap::Modes::default(),
            record,
            case: record::event::CaseName::new(case).unwrap(),
        }
    }

    #[test]
    fn the_host_is_what_stands_after_the_last_at_sign_and_nothing_else() {
        for (typed, host) in [
            ("web01", "web01"),
            ("root@web01", "web01"),
            ("a@b@web01", "web01"),
            ("web01.example.org", "web01.example.org"),
            ("user@", ""),
            ("", ""),
        ] {
            assert_eq!(
                host_of(&request_for(typed, true, "default")),
                host,
                "{typed:?}"
            );
        }
    }

    #[test]
    fn the_line_before_the_session_names_the_host_the_case_and_whether_it_is_kept() {
        assert_eq!(
            status_line(&request_for("root@web01", true, "acme-0142")),
            "shld  web01  case acme-0142  recording"
        );
        assert_eq!(
            status_line(&request_for("web01", false, "default")),
            "shld  web01  case default  not recorded (--no-record)"
        );
    }

    #[test]
    fn a_record_is_made_only_when_the_session_is_recorded() {
        assert!(
            record_of(&request_for("web01", false, "default"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn a_session_that_did_not_run_says_why_and_one_that_ran_says_nothing() {
        assert_eq!(
            refusal_reason(&Ok(Finished::Refused("x".into()))),
            Some("no session was opened")
        );
        assert_eq!(
            refusal_reason(&Err("shld: x".to_string())),
            Some("the tool failed")
        );
        assert_eq!(refusal_reason(&Ok(Finished::Ending(Ending::Exit(0)))), None);
        assert_eq!(
            refusal_reason(&Ok(Finished::Ending(Ending::Signal(9)))),
            None
        );
    }
}
