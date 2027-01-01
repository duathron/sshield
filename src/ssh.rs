//! Finding the real `ssh`, and asking it for the configuration of a session.

use std::ffi::{OsStr, OsString};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::pty::killed;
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

/// The output of `ssh -G` for these arguments, or `None` when it failed (`ssh` says why on a real start). The standard
/// input is closed and the error output is dropped: nothing of it reaches the user.
pub fn configuration(ssh: &Path, ssh_args: &[OsString], host: &OsStr) -> Option<Vec<u8>> {
    let output = Command::new(ssh)
        .args(ssh_args)
        .arg("-G")
        .arg("--")
        .arg(host)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    output.status.success().then_some(output.stdout)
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
    use std::io::Read;
    let mut child = Command::new(ssh)
        .arg("-V")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .ok()?;
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if start.elapsed() < limit && killed().is_none() => {
                std::thread::sleep(Duration::from_millis(1));
            }
            _ => break None,
        }
    };
    let answered = status.is_some_and(|s| s.success());
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    if !answered {
        return None;
    }
    let mut said = Vec::new();
    child
        .stderr
        .take()?
        .take(4096)
        .read_to_end(&mut said)
        .ok()?;
    let said = String::from_utf8_lossy(&said);
    let line = said.lines().next()?;
    let mut cut = line.len().min(VERSION_MAX);
    while !line.is_char_boundary(cut) {
        cut -= 1;
    }
    let line = sanitize(line[..cut].trim(), Lines::One);
    (!line.is_empty()).then_some(line)
}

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
    let spawned = Command::new(ssh)
        .args(control_args(socket, request))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn();
    let Ok(mut child) = spawned else {
        return false;
    };
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if wait == Wait::UntilSignal && killed().is_some() => break,
            Ok(None) if start.elapsed() < limit => std::thread::sleep(Duration::from_millis(5)),
            _ => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    false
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
}
