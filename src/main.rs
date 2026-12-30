mod pty;

use std::ffi::{CString, OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// The exit status of a failure of the tool itself, the one `ssh` uses for its own errors.
const FAILED: u8 = 255;

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [flag] if flag == "--version" => {
            println!("shld {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        // The one session form of this part; the argument rules come with the next one.
        [flag, config, host] if flag == "-F" => session(config, host),
        _ => {
            eprintln!("shld: not implemented yet");
            ExitCode::from(2)
        }
    }
}

/// Until the login moves out of the PTY, the session is `ssh -t` started in a PTY of its own.
fn session(config: &OsStr, host: &OsStr) -> ExitCode {
    let Some(ssh) = find_in_path("ssh") else {
        eprintln!("shld: cannot find ssh in PATH");
        return ExitCode::from(FAILED);
    };
    let words: [&[u8]; 6] = [
        ssh.as_os_str().as_bytes(),
        b"-F",
        config.as_bytes(),
        b"-t",
        b"--",
        host.as_bytes(),
    ];
    let argv: Result<Vec<CString>, _> = words.iter().map(|w| CString::new(*w)).collect();
    let Ok(argv) = argv else {
        eprintln!("shld: an argument contains a NUL byte");
        return ExitCode::from(FAILED);
    };
    match pty::run(&argv, Some(b'~'), &mut |_output| {}) {
        Ok(ending) => pty::end_like(ending),
        Err(e) => {
            eprintln!("shld: {e}");
            ExitCode::from(FAILED)
        }
    }
}

/// The first executable file called `name` in an absolute directory of PATH.
fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|candidate| is_executable(candidate))
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_in_path_finds_a_program_that_exists_and_not_one_that_does_not() {
        // `sh` exists on every system this tool supports.
        assert!(find_in_path("sh").is_some());
        assert!(find_in_path("no-such-program-for-shld").is_none());
    }
}
