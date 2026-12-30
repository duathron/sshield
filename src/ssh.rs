//! Finding the real `ssh`, and asking it for the configuration of a session.

use std::ffi::{OsStr, OsString};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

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

/// `ssh -S <socket> -O <request>` against a shared connection, with a time limit. No configuration file is read (nothing
/// of the user's, a `Match exec` for one, runs again), nothing reaches the terminal, and a process group of its own keeps
/// Ctrl-C and Ctrl-Z of the terminal away from it. True when `ssh` ended with status 0 in time.
pub fn control(ssh: &Path, socket: &Path, request: &str, limit: Duration) -> bool {
    let spawned = Command::new(ssh)
        .args(["-F", "/dev/null", "-S"])
        .arg(socket)
        .args(["-O", request, "--", "shld"])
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

    #[test]
    fn find_in_finds_a_program_that_exists_and_not_one_that_does_not() {
        let own = (0, 0);
        // `sh` exists on every system this tool supports.
        assert!(find_in(OsStr::new("/bin:/usr/bin"), "sh", own).is_some());
        assert!(find_in(OsStr::new("/bin:/usr/bin"), "no-such-program-for-shld", own).is_none());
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
