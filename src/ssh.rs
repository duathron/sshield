//! Finding the real `ssh`, and asking it for the configuration of a session.

use std::ffi::{OsStr, OsString};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::pty::{killed, sys};
use crate::text::{Lines, sanitize};

/// The first executable file called `ssh` in an absolute directory of PATH that is not this program itself (same device
/// and inode: a link `ssh` that leads to `shld` would otherwise start itself again for ever). The error is the text
/// to tell the user.
pub fn find() -> Result<PathBuf, String> {
    let own = std::env::current_exe()
        .and_then(std::fs::metadata)
        .map(|m| (m.dev(), m.ino()))
        .map_err(|e| format!("shld: cannot tell which program this is: {e}"))?;
    let path = std::env::var_os("PATH").unwrap_or_default();
    find_in(&path, "ssh", own).ok_or_else(|| "shld: cannot find ssh in PATH".to_string())
}

fn find_in(path: &OsStr, name: &str, own: (u64, u64)) -> Option<PathBuf> {
    std::env::split_paths(path)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|candidate| is_program(candidate, own))
}

fn is_program(path: &Path, own: (u64, u64)) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| {
        m.is_file() && m.permissions().mode() & 0o111 != 0 && (m.dev(), m.ino()) != own
    })
}

/// How long `ssh -G` may take. After that the session is plain `ssh` (as for a failure), which then says what is wrong.
const CONFIG_LIMIT: Duration = Duration::from_secs(10);
/// The most that `ssh -G` may say: the whole answer is needed, so one that is longer is no answer.
const CONFIG_MAX: usize = 1 << 20;

/// The output of `ssh -G` for these arguments, or `None` when it failed or did not end, with all of its output, within
/// ten seconds (`ssh` says why on a real start). The standard input is closed and the error output is dropped: nothing
/// of it reaches the user. It runs in the group of the tool, as it does when a shell starts `ssh -G`: Ctrl-C ends it and
/// the `Match exec` programs of the configuration together with the tool, Ctrl-Z stops them together, and a `Match
/// exec` program that asks the user on the terminal can. (A process of it that holds the output is not ended at the
/// limit; only `ssh` is.)
pub fn configuration(ssh: &Path, ssh_args: &[OsString], host: &OsStr) -> Option<Vec<u8>> {
    configuration_within(ssh, ssh_args, host, CONFIG_LIMIT)
}

fn configuration_within(
    ssh: &Path,
    ssh_args: &[OsString],
    host: &OsStr,
    limit: Duration,
) -> Option<Vec<u8>> {
    let mut args = ssh_args.to_vec();
    args.extend(["-G", "--"].map(OsString::from));
    args.push(host.to_owned());
    let call = call(
        ssh,
        &args,
        Capture::Stdout(CONFIG_MAX),
        limit,
        Wait::ToTheEnd,
        Group::Shared,
    )?;
    (call.success && call.whole).then_some(call.said)
}

/// How long `ssh -V` may take; after that the record says `null`.
const VERSION_LIMIT: Duration = Duration::from_secs(1);
/// The longest version line that is kept, in bytes as `ssh` printed them.
const VERSION_MAX: usize = 200;

/// The version of `ssh` for the record: the first line that `ssh -V` prints on stderr, at most 200 bytes, with every
/// control character shown. `None` for an error, no answer within a second, or an empty line; never a reason to stop.
pub fn version(ssh: &Path) -> Option<String> {
    version_within(ssh, VERSION_LIMIT)
}

fn version_within(ssh: &Path, limit: Duration) -> Option<String> {
    let call = call(
        ssh,
        &[OsString::from("-V")],
        Capture::Stderr(VERSION_READ),
        limit,
        Wait::UntilSignal,
        Group::Own,
    )?;
    if !call.success {
        return None;
    }
    let said = String::from_utf8_lossy(&call.said);
    let line = said.lines().next()?;
    let mut cut = line.len().min(VERSION_MAX);
    while !line.is_char_boundary(cut) {
        cut -= 1;
    }
    let line = sanitize(line[..cut].trim(), Lines::One);
    (!line.is_empty()).then_some(line)
}

/// How much of what `ssh -V` says is read.
const VERSION_READ: usize = 4096;

/// How long the shared connection may take to end (`-O exit`): at the end of a login, and for one a killed tool left.
pub const EXIT_LIMIT: Duration = Duration::from_secs(2);

/// Whether a signal that asks the tool to end cuts the wait of `control` short.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Wait {
    UntilSignal,
    ToTheEnd,
}

/// The arguments of `ssh` (after the program) for `control`: one list for the call here and for the one a killed tool
/// leaves to its monitor.
pub fn control_args(socket: &Path, request: &str) -> Vec<OsString> {
    let mut args: Vec<OsString> = ["-F", "/dev/null", "-S"].map(OsString::from).into();
    args.push(socket.as_os_str().to_owned());
    args.extend(["-O", request, "--", "shld"].map(OsString::from));
    args
}

/// `ssh -S <socket> -O <request>` against a shared connection, with a time limit. No configuration file is read (nothing
/// of the user's, a `Match exec` for one, runs again), nothing reaches the terminal, and a process group of its own keeps
/// Ctrl-C and Ctrl-Z of the terminal away from it. True when `ssh` ended with status 0 in time. With
/// `Wait::UntilSignal` a signal that asks the tool to end cuts the wait short (false); with `Wait::ToTheEnd` it does
/// not: the clean-up after a signal needs the call.
pub fn control(ssh: &Path, socket: &Path, request: &str, limit: Duration, wait: Wait) -> bool {
    call(
        ssh,
        &control_args(socket, request),
        Capture::Nothing,
        limit,
        wait,
        Group::Own,
    )
    .is_some_and(|call| call.success)
}

/// What of the output of a call of `ssh` is kept.
#[derive(Clone, Copy)]
enum Capture {
    Nothing,
    /// The standard output, at most this many bytes.
    Stdout(usize),
    /// The error output, at most this many bytes.
    Stderr(usize),
}

/// What a call of `ssh` handed back.
struct Call {
    /// `ssh` ended with status 0 within the limit.
    success: bool,
    /// What it wrote on the captured stream: at most one byte more than the limit (which `whole` then says).
    said: Vec<u8>,
    /// The stream came to its end and nothing of it was cut off (no other process of the call holds it any more).
    whole: bool,
}

/// Which process group a call of `ssh` runs in.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Group {
    /// A group of its own: Ctrl-C and Ctrl-Z of the terminal do not reach it, and the whole group is ended with the call.
    Own,
    /// The group of the tool, as a program that a shell started: Ctrl-C and Ctrl-Z of the terminal reach it and the
    /// programs it starts (`Match exec`), and these may read the terminal. Only `ssh` itself is ended at the limit.
    Shared,
}

/// One call of `ssh` with a time limit that holds for the waiting for the process and for the reading of its output.
/// Its standard input is closed and what is not captured is dropped. When the limit has passed, or a signal that asks
/// the tool to end cuts the wait short (`Wait::UntilSignal`), `ssh` is ended, and with `Group::Own` the whole group of
/// it: a wrapper script that leaves a process behind, holding the output, does not hold the tool up. `None` when `ssh`
/// could not be started.
///
/// The tool stays single-threaded (see `pty/sys.rs`): the output is read from a non-blocking pipe between looks at the
/// process, which is not waited for (`peek_child_nohang`) until the end, so that its number, and the number of its
/// group, cannot be given to another process while the group is signalled.
fn call(
    ssh: &Path,
    args: &[OsString],
    capture: Capture,
    limit: Duration,
    wait: Wait,
    group: Group,
) -> Option<Call> {
    let mut command = Command::new(ssh);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if group == Group::Own {
        command.process_group(0);
    }
    match capture {
        Capture::Nothing => {}
        Capture::Stdout(_) => {
            command.stdout(Stdio::piped());
        }
        Capture::Stderr(_) => {
            command.stderr(Stdio::piped());
        }
    }
    let mut child = command.spawn().ok()?;
    let Ok(pid) = sys::Pid::try_from(child.id()) else {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };
    let (keep, stream): (usize, Option<OwnedFd>) = match capture {
        Capture::Nothing => (0, None),
        Capture::Stdout(keep) => (keep, child.stdout.take().map(OwnedFd::from)),
        Capture::Stderr(keep) => (keep, child.stderr.take().map(OwnedFd::from)),
    };
    let fd = stream.as_ref().map(AsRawFd::as_raw_fd);
    if fd.is_some_and(|fd| sys::set_nonblocking(fd).is_err()) {
        end(&mut child, pid, group);
        return None;
    }
    // The limit counts the time in which the tool ran. A stop of the group (Ctrl-Z, then `fg`) is a gap between two looks
    // that is far longer than one wait: it does not count, as plain `ssh` does not lose its time while it is stopped.
    let mut awake = Duration::ZERO;
    let mut last = Instant::now();
    let mut said = Vec::new();
    let mut open = fd.is_some();
    let mut ended = None;
    let in_time = loop {
        if let Some(fd) = fd.filter(|_| open) {
            open = read_some(fd, keep, &mut said);
        }
        if ended.is_none() {
            match sys::peek_child_nohang(pid) {
                Ok(Some(sys::Peek::Ended(status))) => ended = Some(status),
                Ok(Some(sys::Peek::Stopped) | None) => {}
                Err(_) => break false,
            }
        }
        if ended.is_some() && !open {
            break true;
        }
        let cut_short = wait == Wait::UntilSignal && killed().is_some();
        let now = Instant::now();
        let gap = now.saturating_duration_since(last);
        last = now;
        if gap < STOPPED_GAP {
            awake += gap;
        }
        if awake >= limit || cut_short {
            break false;
        }
        match fd.filter(|_| open) {
            // The end of the output (every holder of the pipe gone) wakes the wait at once; the end of `ssh` is looked
            // at again after a few milliseconds.
            Some(fd) => {
                let _ = sys::poll(&mut [sys::interest(fd, libc::POLLIN)], POLL_MS);
            }
            None => sys::sleep_ms(POLL_MS),
        }
    };
    // Every way out but the one in which `ssh` ended and its output came to the end.
    if in_time {
        let _ = child.wait();
    } else {
        end(&mut child, pid, group);
    }
    let whole = !open && said.len() <= keep;
    Some(Call {
        success: ended == Some(0),
        said,
        whole,
    })
}

/// A gap between two looks at the call that is longer than this was a stop of the tool (or a machine that did not run it),
/// and it does not count for the limit: one wait lasts `POLL_MS`.
const STOPPED_GAP: Duration = Duration::from_millis(500);

/// How long one wait for the output or for the end of `ssh` lasts, at most, in milliseconds.
const POLL_MS: i32 = 5;

/// Read what the pipe holds now into `said` (at most one byte more than `keep`, which says that there was more) and
/// throw the rest away, so that a full pipe never holds `ssh` up. False when the pipe has come to its end (or failed).
fn read_some(fd: sys::Fd, keep: usize, said: &mut Vec<u8>) -> bool {
    let mut buffer = [0u8; 4096];
    // A bound, so that a process that writes without end cannot keep the tool from looking at its limit.
    for _ in 0..256 {
        match sys::read_once(fd, &mut buffer) {
            Ok(Some(0)) | Err(_) => return false,
            Ok(Some(n)) => {
                let room = (keep + 1).saturating_sub(said.len());
                said.extend_from_slice(&buffer[..n.min(room)]);
            }
            Ok(None) => return true,
        }
    }
    true
}

/// End a call and reap it. `ssh` has not been waited for yet, so its number (and the number of its group) is still its
/// own while it is signalled, also when it has ended already and only a process that holds the output is left.
fn end(child: &mut Child, pid: sys::Pid, group: Group) {
    let _ = match group {
        Group::Own => sys::kill_group(pid, sys::SIGKILL),
        Group::Shared => sys::kill(pid, sys::SIGKILL),
    };
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pty::support::{forking, write_program};

    #[test]
    fn find_in_finds_a_program_that_exists_and_not_one_that_does_not() {
        let own = (0, 0);
        // `sh` exists on every system this tool supports.
        assert!(find_in(OsStr::new("/bin:/usr/bin"), "sh", own).is_some());
        assert!(find_in(OsStr::new("/bin:/usr/bin"), "no-such-program-for-shld", own).is_none());
    }

    /// A program in a directory of its own that stands in for `ssh`: it runs `body` as a shell script.
    fn stand_in(name: &str, body: &str) -> (PathBuf, PathBuf) {
        let dir = crate::testdir::fresh(&format!("shl-ssh-{name}-"));
        let program = dir.join("ssh");
        write_program(&program, &format!("#!/bin/sh\n{body}\n"));
        (dir, program)
    }

    #[test]
    fn control_answers_by_the_status_of_ssh() {
        let (dir, ok) = stand_in("ok", "exit 0");
        let (dir2, failing) = stand_in("failing", "exit 1");
        let socket = dir.join("s");
        let limit = Duration::from_secs(20);
        let _fork = forking();
        assert!(control(&ok, &socket, "check", limit, Wait::ToTheEnd));
        assert!(!control(&failing, &socket, "check", limit, Wait::ToTheEnd));
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir2);
    }

    #[test]
    fn control_gives_up_on_an_ssh_that_hangs_when_the_limit_has_passed() {
        let (dir, hanging) = stand_in("hang", "exec sleep 60");
        let started = Instant::now();
        let limit = Duration::from_millis(300);
        let _fork = forking();
        assert!(!control(
            &hanging,
            &dir.join("s"),
            "check",
            limit,
            Wait::ToTheEnd
        ));
        let waited = started.elapsed();
        assert!(waited >= limit, "{waited:?}: not before the limit");
        assert!(
            waited < Duration::from_secs(20),
            "{waited:?}: the limit cut the wait"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_version_is_the_first_line_that_ssh_prints_on_stderr() {
        let (dir, ssh) = stand_in(
            "version",
            r#"echo "OpenSSH_9.9p1, OpenSSL 3.0" >&2; echo "second line" >&2"#,
        );
        // Null control: the same text on stdout is not the answer (`ssh -V` prints on stderr).
        let (dir2, on_stdout) = stand_in("version-out", r#"echo "OpenSSH_9.9p1""#);
        let _fork = forking();
        assert_eq!(
            version_within(&ssh, Duration::from_secs(20)).as_deref(),
            Some("OpenSSH_9.9p1, OpenSSL 3.0")
        );
        assert_eq!(version_within(&on_stdout, Duration::from_secs(20)), None);
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir2);
    }

    #[test]
    fn the_version_is_null_for_an_error_an_empty_answer_and_a_program_that_cannot_start() {
        let (dir, failing) = stand_in("version-fail", r#"echo "OpenSSH_9.9" >&2; exit 1"#);
        let (dir2, silent) = stand_in("version-silent", "exit 0");
        let _fork = forking();
        let limit = Duration::from_secs(20);
        assert_eq!(version_within(&failing, limit), None);
        assert_eq!(version_within(&silent, limit), None);
        assert_eq!(version_within(&dir.join("no-such-ssh"), limit), None);
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir2);
    }

    #[test]
    fn the_version_has_no_blanks_around_it_and_is_null_for_a_line_of_blanks() {
        let (dir, padded) = stand_in("version-padded", r#"printf '  \t OpenSSH_9.9 \t \n' >&2"#);
        let (dir2, blank) = stand_in("version-blank", r#"printf '   \t  \nOpenSSH_9.9\n' >&2"#);
        let _fork = forking();
        let limit = Duration::from_secs(20);
        // The blanks go (the tab is shown as a visible escape by the cleaning, so it is cut before: `trim`)
        assert_eq!(
            version_within(&padded, limit).as_deref(),
            Some("OpenSSH_9.9")
        );
        // The first line is the answer, also when it is empty: the second is not looked at.
        assert_eq!(version_within(&blank, limit), None);
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir2);
    }

    #[test]
    fn a_program_that_writes_a_lot_on_stdout_does_not_hold_the_answer_up() {
        // 2 MB on stdout (nobody reads it), then the line on stderr: with a pipe for stdout the program would block.
        let (dir, ssh) = stand_in(
            "version-flood-out",
            r#"head -c 2097152 /dev/zero | tr '\0' a; echo "OpenSSH_9.9" >&2"#,
        );
        let _fork = forking();
        assert_eq!(
            version_within(&ssh, Duration::from_secs(20)).as_deref(),
            Some("OpenSSH_9.9")
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_version_is_cut_at_200_bytes_and_shows_no_control_character() {
        // 150 two-byte letters: 300 bytes in one line; an ESC and a bidi character before them.
        let (dir, ssh) = stand_in(
            "version-long",
            r#"printf 'OpenSSH_\033[31m\342\200\256x' >&2; i=0; while [ $i -lt 150 ]; do printf '\303\251' >&2; i=$((i+1)); done; echo >&2"#,
        );
        // Null control below: a short line is not cut.
        let (dir2, short) = stand_in("version-short", r#"echo "OpenSSH_9.9" >&2"#);
        let _fork = forking();
        let text = version_within(&ssh, Duration::from_secs(20)).unwrap_or_default();
        assert!(text.starts_with("OpenSSH_"), "{text:?}");
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{202e}'),
            "{text:?}"
        );
        assert!(
            text.contains("\\x1b") && text.contains("\\u{202e}"),
            "{text:?}"
        );
        // The cut is on the bytes as `ssh` printed them: 17 bytes before the letters, then 91 letters of two bytes make 199.
        assert_eq!(text.matches('é').count(), 91, "{text:?}");
        assert_eq!(
            version_within(&short, Duration::from_secs(20)).as_deref(),
            Some("OpenSSH_9.9")
        );
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir2);
    }

    #[test]
    fn the_version_gives_up_on_an_ssh_that_does_not_answer_and_a_flood_does_not_block_it() {
        let (dir, hanging) = stand_in("version-hang", "exec sleep 60");
        let (dir2, flood) = stand_in(
            "version-flood",
            "while :; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx >&2; done",
        );
        let _fork = forking();
        let limit = Duration::from_millis(300);
        for program in [&hanging, &flood] {
            let started = Instant::now();
            assert_eq!(version_within(program, limit), None);
            let waited = started.elapsed();
            assert!(waited >= limit, "{waited:?}: not before the limit");
            assert!(waited < Duration::from_secs(20), "{waited:?}");
        }
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir2);
    }

    /// The number that a stand-in wrote to a file of its directory (`echo $! > "$(dirname "$0")/NAME"`), if it did.
    fn pid_of(dir: &Path, name: &str) -> Option<i32> {
        std::fs::read_to_string(dir.join(name))
            .ok()
            .and_then(|text| text.trim().parse().ok())
    }

    /// Whether the process has ended, within ten seconds: it is not there, or only as a zombie that nobody has taken away
    /// yet (in a container without an init the parent of an orphan never does).
    fn gone(pid: i32) -> bool {
        let end = Instant::now() + Duration::from_secs(10);
        while Instant::now() < end {
            let state = Command::new("ps")
                .args(["-o", "stat=", "-p", &pid.to_string()])
                .output()
                .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
                .unwrap_or_else(|_| "ps cannot be run".to_string());
            if state.is_empty() || state.starts_with('Z') {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    /// A wrapper script that leaves a process behind which holds the output of the call for a minute.
    const HOLDER: &str = r#"sleep 60 &
echo $! > "$(dirname "$0")/holder.pid"
echo $$ > "$(dirname "$0")/script.pid""#;

    #[test]
    fn a_process_that_is_left_behind_and_holds_the_output_does_not_hold_the_version_up() {
        let (dir, wrapper) = stand_in(
            "version-holder",
            &format!("{HOLDER}\necho OpenSSH_9.9 >&2\nexit 0"),
        );
        // Null control: without the holder the answer comes at once, long before the limit.
        let (dir2, plain) = stand_in("version-no-holder", "echo OpenSSH_9.9 >&2\nexit 0");
        let _fork = forking();
        // The limit is long enough for a busy machine to start the script: its numbers are written at once.
        let limit = Duration::from_millis(2500);
        let started = Instant::now();
        let fast = version_within(&plain, Duration::from_secs(20));
        assert_eq!(fast.as_deref(), Some("OpenSSH_9.9"));
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{:?}",
            started.elapsed()
        );
        let started = Instant::now();
        let held = version_within(&wrapper, limit);
        let took = started.elapsed();
        assert_eq!(held.as_deref(), Some("OpenSSH_9.9"), "what it said is kept");
        assert!(took >= limit, "{took:?}: the output may still come");
        assert!(took < Duration::from_secs(10), "{took:?}: not the minute");
        let holder = pid_of(&dir, "holder.pid");
        assert!(holder.is_some_and(gone), "the process left behind is ended");
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir2);
    }

    /// One try of the scenario with this limit. `None` when a script had not even started when its call was given up (a
    /// machine so busy that the limit ran out first: nothing can be said about the group then); else the directories.
    fn group_try(limit: Duration) -> Option<[PathBuf; 3]> {
        let body = format!("{HOLDER}\nsleep 60");
        let (dir, version) = stand_in("group-version", &body);
        let (dir2, control_) = stand_in("group-control", &body);
        let (dir3, configuration_) = stand_in("group-config", &body);
        let _fork = forking();
        assert_eq!(version_within(&version, limit), None);
        assert!(!control(
            &control_,
            &dir2.join("s"),
            "check",
            limit,
            Wait::ToTheEnd
        ));
        assert_eq!(
            configuration_within(&configuration_, &[], OsStr::new("h"), limit),
            None
        );
        let dirs = [dir, dir2, dir3];
        let started = dirs
            .iter()
            .all(|d| pid_of(d, "holder.pid").is_some() && pid_of(d, "script.pid").is_some());
        if started {
            return Some(dirs);
        }
        for d in dirs {
            let _ = std::fs::remove_dir_all(d);
        }
        None
    }

    #[test]
    fn a_call_that_is_given_up_ends_the_whole_group_of_the_call_but_the_one_of_ssh_dash_g() {
        // The limit grows until every script has started (its numbers are written at once): the test waits for that
        // state, not for a fixed time. What is said about the groups is said only once the scripts ran.
        let mut limit = Duration::from_millis(2500);
        let dirs = loop {
            if let Some(dirs) = group_try(limit) {
                break dirs;
            }
            assert!(limit < Duration::from_secs(40), "the scripts never started");
            limit *= 2;
        };
        let [dir, dir2, dir3] = dirs;
        for d in [&dir, &dir2] {
            let holder = pid_of(d, "holder.pid");
            let script = pid_of(d, "script.pid");
            assert!(holder.is_some_and(gone), "{d:?}: the process left behind");
            assert!(script.is_some_and(gone), "{d:?}: the script");
        }
        // `ssh -G` runs in the group of the tool (Ctrl-C and the terminal work as with a shell): only `ssh` is ended,
        // a process that it left behind is not, and the test ends it.
        assert!(
            pid_of(&dir3, "script.pid").is_some_and(gone),
            "the script of ssh -G"
        );
        if let Some(holder) = pid_of(&dir3, "holder.pid") {
            let _ = sys::kill(holder, sys::SIGKILL);
            assert!(gone(holder));
        }
        for d in [dir, dir2, dir3] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    /// The process group of a process, as `ps` says it.
    fn group_of(pid: &str) -> String {
        let out = Command::new("ps")
            .args(["-o", "pgid=", "-p", pid])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[test]
    fn ssh_dash_g_runs_in_the_group_of_the_tool_and_the_other_calls_in_a_group_of_their_own() {
        // The script says which group it is in (`ps` of its own number); `-G` answers with it on stdout, `-V` on stderr.
        let (dir, ssh) = stand_in(
            "groups",
            r#"g=$(ps -o pgid= -p $$ | tr -d ' ')
echo "$g"
echo "OpenSSH_$g" >&2"#,
        );
        let _fork = forking();
        let ours = group_of(&std::process::id().to_string());
        let limit = Duration::from_secs(20);
        let said = configuration_within(&ssh, &[], OsStr::new("h"), limit).unwrap();
        assert_eq!(String::from_utf8_lossy(&said).trim(), ours, "-G: ours");
        let version = version_within(&ssh, limit).unwrap();
        let theirs = version.trim_start_matches("OpenSSH_");
        assert_ne!(theirs, ours, "-V: a group of its own");
        assert!(theirs.parse::<i32>().is_ok_and(|group| group > 1));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_call_that_waits_sleeps_and_does_not_spin() {
        let (dir, hanging) = stand_in("sleeps", "exec sleep 60");
        let (dir2, holding) = stand_in("sleeps-holding", "sleep 60 &\nexit 0");
        let _fork = forking();
        let limit = Duration::from_millis(800);
        for (program, what) in [(&hanging, "a hanging ssh"), (&holding, "a held pipe")] {
            let before = sys::thread_cpu_micros();
            let started = Instant::now();
            let _ = version_within(program, limit);
            let used = sys::thread_cpu_micros() - before;
            assert!(started.elapsed() >= limit, "{what}: the wait was cut short");
            // Spinning would use all of the 800 ms; the tool looks every 5 ms and needs a few hundred microseconds each time.
            assert!(
                used < 300_000,
                "{what}: {used} microseconds of processor time"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir2);
    }

    #[test]
    fn the_calls_of_ssh_start_no_thread() {
        // The tool is single-threaded (`pty/sys.rs` says why); the reading of the output polls.
        let source = include_str!("ssh.rs");
        let code = source.split("#[cfg(test)]").next().unwrap_or(source);
        assert!(
            source.contains("std::thread::sleep"),
            "the text is searched"
        );
        for word in ["thread::", "mpsc"] {
            assert!(!code.contains(word), "{word}");
        }
    }

    #[test]
    fn the_configuration_is_the_whole_output_of_ssh_dash_g_for_these_arguments() {
        let (dir, asked) = stand_in("config-args", r#"echo "$@""#);
        let (dir2, failing) = stand_in("config-fail", "echo host x\nexit 1");
        let (dir3, noisy) = stand_in("config-noise", "echo 'error text' >&2\necho host x");
        let _fork = forking();
        let limit = Duration::from_secs(20);
        let args = [OsString::from("-p"), OsString::from("22")];
        assert_eq!(
            configuration_within(&asked, &args, OsStr::new("web"), limit),
            Some(b"-p 22 -G -- web\n".to_vec()),
            "the words and their order"
        );
        // The call that the tool makes has a limit that lets a quick `ssh` answer.
        assert_eq!(
            configuration(&asked, &args, OsStr::new("web")),
            Some(b"-p 22 -G -- web\n".to_vec())
        );
        assert_eq!(
            configuration_within(&failing, &[], OsStr::new("h"), limit),
            None,
            "a status that is not 0 is no configuration"
        );
        assert_eq!(
            configuration_within(&noisy, &[], OsStr::new("h"), limit),
            Some(b"host x\n".to_vec()),
            "what ssh says on the error output is not part of it"
        );
        assert_eq!(
            configuration_within(&dir.join("no-such-ssh"), &[], OsStr::new("h"), limit),
            None
        );
        for d in [dir, dir2, dir3] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[test]
    fn a_configuration_that_is_longer_than_the_limit_of_bytes_is_no_configuration() {
        // The limit is a mebibyte (the output of `ssh -G` is a few kilobytes).
        assert_eq!(CONFIG_MAX, 1024 * 1024);
        let (dir, exact) = stand_in(
            "config-exact",
            &format!("head -c {CONFIG_MAX} /dev/zero | tr '\\0' a"),
        );
        let (dir2, more) = stand_in(
            "config-more",
            &format!("head -c {} /dev/zero | tr '\\0' a", CONFIG_MAX + 1),
        );
        let _fork = forking();
        let limit = Duration::from_secs(20);
        let got = configuration_within(&exact, &[], OsStr::new("h"), limit);
        assert_eq!(got.map(|bytes| bytes.len()), Some(CONFIG_MAX));
        assert_eq!(
            configuration_within(&more, &[], OsStr::new("h"), limit),
            None
        );
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir2);
    }

    #[test]
    fn a_signal_that_asks_the_tool_to_end_cuts_the_wait_short_only_when_the_call_says_so() {
        let (dir, hanging) = stand_in("signal-hang", "exec sleep 60");
        let (dir2, slow) = stand_in("signal-slow", "sleep 0.3\necho OpenSSH_9.9 >&2");

        // In a child: the mark that a signal has come is of the whole process.
        crate::pty::support::ok_child(crate::pty::support::in_child(|| {
            crate::pty::support::ask_to_end();
            let started = Instant::now();
            let cut = version_within(&hanging, Duration::from_secs(30)).is_none()
                && !control(
                    &hanging,
                    &hanging,
                    "check",
                    Duration::from_secs(30),
                    Wait::UntilSignal,
                );
            // Waiting to the end goes on to the end of the call, whatever was asked.
            let done = control(
                &slow,
                &slow,
                "check",
                Duration::from_secs(30),
                Wait::ToTheEnd,
            );
            cut && done && started.elapsed() < Duration::from_secs(25)
        }));
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir2);
    }

    #[test]
    fn find_in_skips_the_program_that_is_this_one_and_relative_and_empty_entries() {
        let sh = std::fs::metadata("/bin/sh")
            .map(|m| (m.dev(), m.ino()))
            .unwrap_or((1, 1));
        assert!(
            find_in(OsStr::new("/bin"), "sh", sh).is_none(),
            "the program itself is skipped"
        );
        assert!(
            find_in(OsStr::new("bin:.::"), "sh", (0, 0)).is_none(),
            "relative entries are not searched"
        );
    }

    #[test]
    fn a_caller_that_ignores_sigchld_does_not_take_the_answer_of_ssh_dash_g_away() {
        let (dir, ok) = stand_in("chld", "echo user lab");
        crate::pty::support::ok_child(crate::pty::support::in_child(|| {
            if sys::set_ignored(libc::SIGCHLD).is_err() {
                return false;
            }
            // Null control: the kernel reaps the call at once; the tool cannot tell how it ended.
            let lost =
                configuration_within(&ok, &[], OsStr::new("h"), Duration::from_secs(20)).is_none();
            // The tool takes the default back for itself.
            let fixed = sys::reap_normally().is_ok()
                && sys::disposition(libc::SIGCHLD).is_ok_and(|d| d.is_default())
                && configuration_within(&ok, &[], OsStr::new("h"), Duration::from_secs(20))
                    .is_some_and(|said| said == b"user lab\n");
            lost && fixed
        }));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `ssh -G` that stops the tool and itself (as Ctrl-Z does to a group), and the tool is continued `stop_for` later.
    fn configuration_over_a_stop(limit: Duration, stop_for: Duration) -> bool {
        let (dir, ssh) = stand_in(
            "stop",
            "kill -STOP $PPID\nkill -STOP $$\nsleep 1\necho user lab",
        );
        let pid = crate::pty::support::in_child(move || {
            configuration_within(&ssh, &[], OsStr::new("h"), limit)
                .is_some_and(|said| said == b"user lab\n")
        });
        // The tool stops with the call; it is `fg` after a while.
        let deadline = Instant::now() + Duration::from_secs(30);
        while !crate::pty::support::stopped(pid) {
            assert!(Instant::now() < deadline, "the tool did not stop");
            sys::sleep_ms(20);
        }
        sys::sleep_ms(i32::try_from(stop_for.as_millis()).unwrap_or(i32::MAX));
        sys::kill_group(pid, libc::SIGCONT).unwrap();
        let ok = matches!(crate::pty::support::outcome(pid), Some(sys::Ended::Exit(0)));
        let _ = std::fs::remove_dir_all(dir);
        ok
    }

    #[test]
    fn the_time_in_which_the_tool_is_stopped_does_not_count_for_the_limit_of_ssh_dash_g() {
        // The limit is 2 s, the stop lasts 3 s, the call itself needs 1 s.
        assert!(configuration_over_a_stop(
            Duration::from_secs(2),
            Duration::from_secs(3)
        ));
        // Null control: the time in which the tool runs still counts: 1 s of run is more than a limit of 0.5 s.
        assert!(!configuration_over_a_stop(
            Duration::from_millis(500),
            Duration::from_secs(1)
        ));
        // Null control: without a stop the same call needs more than a limit of 0.5 s.
        let (dir, slow) = stand_in("slow", "sleep 1\necho user lab");
        assert!(
            configuration_within(&slow, &[], OsStr::new("h"), Duration::from_millis(500)).is_none()
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
