//! The directory that holds the socket of the shared connection: `/tmp/sshield-<uid>-<8 hex>`, mode 0700, with a file
//! `lock` that the running tool holds with `flock`. It is removed at the end, and what a tool that was killed left behind
//! is removed by a later start.

use std::ffi::{CStr, CString};
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::pty::sys;
use crate::ssh;

/// The names the tool makes in its directory.
const LOCK: &CStr = c"lock";
const SOCKET: &CStr = c"s";
/// The file of the host key helper (`hostkey::FILE_NAME`).
const HOSTKEY: &CStr = c"hostkey";
/// Younger directories are never touched: another instance may be about to take its lock.
const LEFTOVER_AGE: Duration = Duration::from_secs(600);

/// `N` random bytes from the system. The one place that asks for them: the names of the directory here and the
/// identifiers of the start command (`bootstrap`).
pub fn random_bytes<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0u8; N];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub struct RuntimeDir {
    path: PathBuf,
    socket: PathBuf,
    dir: File,
    /// Holds the `flock` as long as this value lives. Close-on-exec (the standard library opens every file so), so no
    /// program that is started with `exec` keeps it, the `ssh` children above all. The monitor process is forked and
    /// never executes anything: it keeps the lock too, until it ends.
    _lock: File,
}

impl RuntimeDir {
    /// Remove what earlier runs left behind, then make the directory of this run.
    pub fn create() -> io::Result<RuntimeDir> {
        RuntimeDir::create_in(Path::new("/tmp"), ssh::find().ok().as_deref())
    }

    fn create_in(base: &Path, ssh: Option<&Path>) -> io::Result<RuntimeDir> {
        let uid = sys::geteuid();
        remove_leftovers(base, uid, ssh);
        let bytes = random_bytes::<4>()?;
        // A name that is taken (one chance in 2^32) is an error like any other: the start fails and the user starts again.
        let path = base.join(format!("sshield-{uid}-{:08x}", u32::from_ne_bytes(bytes)));
        DirBuilder::new().mode(0o700).create(&path)?;
        match lock_new_directory(&path) {
            Ok((dir, lock)) => Ok(RuntimeDir {
                socket: path.join("s"),
                path,
                dir,
                _lock: lock,
            }),
            Err(e) => {
                let _ = fs::remove_file(path.join("lock"));
                let _ = fs::remove_dir(&path);
                Err(e)
            }
        }
    }

    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// The directory itself.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for RuntimeDir {
    fn drop(&mut self) {
        remove(&self.path, &self.dir);
    }
}

fn lock_new_directory(path: &Path) -> io::Result<(File, File)> {
    // The mode given to `mkdir` is cut by the umask of the user.
    fs::set_permissions(path, Permissions::from_mode(0o700))?;
    let dir = open_directory(path)?;
    let lock = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path.join("lock"))?;
    lock.try_lock()?;
    Ok((dir, lock))
}

fn open_directory(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
}

/// Exactly `sshield-<uid>-<8 hex digits>`, as this tool writes it.
pub(crate) fn is_runtime_name(name: &str, uid: u32) -> bool {
    name.strip_prefix(&format!("sshield-{uid}-"))
        .is_some_and(|hex| {
            hex.len() == 8 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

/// The name of the socket that `ssh` makes first and renames to the control path: the control path, a dot and 16
/// letters or digits. A killed `ssh` can leave it behind.
fn is_temporary_socket_name(name: &str) -> bool {
    name.strip_prefix("s.")
        .is_some_and(|rest| rest.len() == 16 && rest.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// The one decision about what belongs to the tool in its directory: the three names it makes, and temporary sockets of
/// `ssh` (those are returned, the three names are not). `None` when the directory cannot be read or holds anything else:
/// then all of it stays.
fn own_contents(path: &Path) -> Option<Vec<CString>> {
    let mut temporary = Vec::new();
    for entry in fs::read_dir(path).ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name();
        if [LOCK, SOCKET, HOSTKEY]
            .iter()
            .any(|k| name.as_encoded_bytes() == k.to_bytes())
        {
            continue;
        }
        let is_socket = entry.file_type().is_ok_and(|t| t.is_socket());
        match (name.to_str(), CString::new(name.as_encoded_bytes())) {
            (Some(text), Ok(name)) if is_socket && is_temporary_socket_name(text) => {
                temporary.push(name);
            }
            _ => return None,
        }
    }
    Some(temporary)
}

/// Delete the directory and the files the tool makes in it (see `own_contents`).
fn remove(path: &Path, dir: &File) {
    let Some(temporary) = own_contents(path) else {
        return;
    };
    // The lock last: what cannot be removed now is still recognised as a leftover by a later start.
    for name in temporary
        .iter()
        .map(CString::as_c_str)
        .chain([SOCKET, HOSTKEY, LOCK])
    {
        match sys::unlink_at(dir.as_raw_fd(), name) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return,
            _ => {}
        }
    }
    // Removes only an empty directory, and does not follow a symbolic link.
    let _ = fs::remove_dir(path);
}

/// What runs that were killed left behind. No error here stops the start.
fn remove_leftovers(base: &Path, uid: u32, ssh: Option<&Path>) {
    let Ok(entries) = fs::read_dir(base) else {
        return;
    };
    for entry in entries.flatten() {
        if entry
            .file_name()
            .to_str()
            .is_some_and(|n| is_runtime_name(n, uid))
        {
            let _ = remove_leftover(&entry.path(), uid, ssh);
        }
    }
}

/// Only a directory that is older than `LEFTOVER_AGE` can be a leftover.
fn is_old_enough(age: Duration) -> bool {
    age > LEFTOVER_AGE
}

fn remove_leftover(path: &Path, uid: u32, ssh: Option<&Path>) -> io::Result<()> {
    // Refuses a link and anything that is not a directory; the owner is read from the open directory, not from the name.
    let dir = open_directory(path)?;
    let opened = dir.metadata()?;
    let old = opened.modified()?.elapsed().is_ok_and(is_old_enough);
    if opened.uid() != uid || !old {
        return Ok(());
    }
    let lock = File::from(open_entry(&dir, LOCK)?);
    if !lock.metadata()?.is_file() || lock.try_lock().is_err() {
        return Ok(());
    }
    let socket = path.join("s");
    let is_socket = fs::symlink_metadata(&socket).is_ok_and(|m| m.file_type().is_socket());
    if let (true, Some(_), Some(ssh)) = (is_socket, own_contents(path), ssh) {
        ssh::control(ssh, &socket, "exit", ssh::EXIT_LIMIT, ssh::Wait::ToTheEnd);
    }
    remove(path, &dir);
    Ok(())
}

fn open_entry(dir: &File, name: &CStr) -> io::Result<OwnedFd> {
    sys::open_at(dir.as_raw_fd(), name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pty::support::{forking, in_child, ok_child, write_program};
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;
    use std::time::{Duration, SystemTime};

    /// A directory of our own in place of `/tmp`, removed at the end: the clean-up under test never sees the real one.
    struct Base(PathBuf);

    impl Base {
        fn new() -> Base {
            Base(crate::testdir::fresh("shl-rt-"))
        }

        fn dir(&self, name: &str) -> PathBuf {
            let path = self.0.join(name);
            fs::create_dir(&path).unwrap();
            path
        }

        /// A leftover as a killed tool leaves it: `lock` and the socket, both old.
        fn leftover(&self, name: &str) -> PathBuf {
            let dir = self.dir(name);
            File::create(dir.join("lock")).unwrap();
            drop(UnixListener::bind(dir.join("s")).unwrap());
            age(&dir.join("lock"), 700);
            age(&dir, 700);
            dir
        }

        fn run(&self) -> RuntimeDir {
            RuntimeDir::create_in(&self.0, None).unwrap()
        }
    }

    impl Drop for Base {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn age(path: &Path, seconds: u64) {
        let then = SystemTime::now() - Duration::from_secs(seconds);
        File::open(path).unwrap().set_modified(then).unwrap();
    }

    fn name(hex: &str) -> String {
        format!("sshield-{}-{hex}", crate::pty::sys::geteuid())
    }

    #[test]
    fn the_start_goes_on_after_the_limit_when_the_ssh_for_a_leftover_hangs() {
        let base = Base::new();
        let leftover = base.leftover(&name("0123abcd"));
        let bin = base.dir("bin");
        let program = bin.join("ssh");
        write_program(&program, "#!/bin/sh\nexec sleep 60\n");
        let fork = forking();
        let started = std::time::Instant::now();
        let made = RuntimeDir::create_in(&base.0, Some(&program)).unwrap();
        let took = started.elapsed();
        drop(fork);
        assert!(
            took >= Duration::from_secs(2),
            "{took:?}: the limit was not waited for"
        );
        assert!(
            took < Duration::from_secs(10),
            "{took:?}: the start waited for much longer than the limit (the age limit is {LEFTOVER_AGE:?})"
        );
        assert!(
            !leftover.exists(),
            "the leftover is removed after the limit"
        );
        drop(made);
    }

    #[test]
    fn the_end_of_the_ssh_for_a_leftover_is_waited_for_when_a_signal_asks_the_tool_to_end() {
        let base = Base::new();
        let leftover = base.leftover(&name("0123abce"));
        let done = base.0.join("done");
        let program = base.0.join("ssh");
        write_program(
            &program,
            &format!("#!/bin/sh\nsleep 0.3\necho x > {}\n", done.display()),
        );
        // A signal that asks the tool to end is pending (in the child: the mark is of the whole process).
        ok_child(in_child(|| {
            crate::pty::support::ask_to_end();
            RuntimeDir::create_in(&base.0, Some(&program)).is_ok()
        }));
        assert!(
            done.exists(),
            "the clean-up cut the wait for `-O exit` short"
        );
        assert!(!leftover.exists(), "the leftover is removed");
    }

    #[test]
    fn a_new_directory_is_private_locked_and_gone_at_the_end() {
        let base = Base::new();
        let made = base.run();
        let dir = made.socket().parent().unwrap().to_path_buf();
        assert_eq!(made.socket().file_name().unwrap(), "s");
        let file_name = dir.file_name().unwrap().to_str().unwrap().to_string();
        assert!(
            is_runtime_name(&file_name, crate::pty::sys::geteuid()),
            "the directory does not have the name of a runtime directory"
        );
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        let lock = File::open(dir.join("lock")).unwrap();
        assert!(lock.try_lock().is_err(), "the lock must be held");
        assert!("/tmp/".len() + file_name.len() + "/s".len() <= 86);
        drop(made);
        assert!(!dir.exists());
    }

    #[test]
    fn an_old_leftover_with_a_free_lock_goes() {
        let base = Base::new();
        let old = base.leftover(&name("0000000a"));
        let _made = base.run();
        assert!(!old.exists());
    }

    #[test]
    fn a_temporary_socket_of_a_killed_ssh_goes_with_the_leftover() {
        let base = Base::new();
        let old = base.leftover(&name("0000000d"));
        drop(UnixListener::bind(old.join("s.aZ09aZ09aZ09aZ09")).unwrap());
        age(&old, 700);
        let _made = base.run();
        assert!(!old.exists());
    }

    #[test]
    fn null_control_other_names_and_kinds_next_to_the_socket_keep_the_directory() {
        let base = Base::new();
        let mut kept = Vec::new();
        for (n, extra) in ["s.aZ09aZ09aZ0", "s.aZ09aZ09aZ09aZ09x", "s.aZ09aZ09aZ09aZ-9"]
            .iter()
            .enumerate()
        {
            let dir = base.leftover(&name(&format!("0000001{n}")));
            drop(UnixListener::bind(dir.join(extra)).unwrap());
            age(&dir, 700);
            kept.push(dir);
        }
        let plain = base.leftover(&name("00000019"));
        File::create(plain.join("s.aZ09aZ09aZ09aZ09")).unwrap();
        age(&plain, 700);
        kept.push(plain);
        let _made = base.run();
        for dir in kept {
            assert!(dir.join("lock").exists(), "{}", dir.display());
        }
    }

    #[test]
    fn everything_else_stays() {
        let base = Base::new();
        let held = base.leftover(&name("00000001"));
        let holder = File::open(held.join("lock")).unwrap();
        holder.try_lock().unwrap();
        let young_dir = base.leftover(&name("00000003"));
        age(&young_dir, 500);
        let no_lock = base.dir(&name("00000004"));
        age(&no_lock, 700);
        let unknown = base.leftover(&name("00000005"));
        File::create(unknown.join("notes")).unwrap();
        age(&unknown, 700);
        let other_names = [
            name("0000006"),
            name("000000007"),
            name("0000000A"),
            name("0000000g"),
            format!("{}.bak", name("00000008")),
            format!("sshield-{}-00000009", crate::pty::sys::geteuid() + 1),
        ]
        .map(|n| base.leftover(&n));
        let target = base.leftover("elsewhere");
        let link = base.0.join(name("0000000b"));
        symlink(&target, &link).unwrap();
        let lock_link = base.dir(&name("0000000c"));
        symlink(target.join("lock"), lock_link.join("lock")).unwrap();
        age(&lock_link, 700);
        let _made = base.run();
        let mut kept = vec![held, young_dir, unknown.clone(), target, lock_link];
        kept.extend(other_names);
        for dir in kept {
            assert!(dir.join("lock").exists(), "{}", dir.display());
        }
        for file in ["s", "notes"] {
            assert!(unknown.join(file).exists(), "{file}");
        }
        assert!(no_lock.exists());
        assert!(link.symlink_metadata().is_ok());
    }

    /// A program that stands in for `ssh` and writes its arguments to a file of the base directory.
    fn recording_ssh(base: &Base) -> (PathBuf, PathBuf) {
        let log = base.0.join("ssh-calls");
        let program = base.0.join("ssh");
        write_program(
            &program,
            &format!("#!/bin/sh\necho \"$@\" >> {}\n", log.display()),
        );
        (program, log)
    }

    #[test]
    fn the_connection_of_a_leftover_is_ended_only_when_everything_in_it_is_the_tools_own() {
        let base = Base::new();
        let (program, log) = recording_ssh(&base);
        // Ended: the socket and a temporary socket of a killed ssh.
        let plain = base.leftover(&name("00000021"));
        let with_temporary = base.leftover(&name("00000022"));
        drop(UnixListener::bind(with_temporary.join("s.aZ09aZ09aZ09aZ09")).unwrap());
        age(&with_temporary, 700);
        // Not ended: an unknown file, `s` that is no socket, no `s`.
        let unknown = base.leftover(&name("00000023"));
        File::create(unknown.join("notes")).unwrap();
        age(&unknown, 700);
        let no_socket = base.dir(&name("00000024"));
        File::create(no_socket.join("lock")).unwrap();
        File::create(no_socket.join("s")).unwrap();
        age(&no_socket, 700);
        let none = base.dir(&name("00000025"));
        File::create(none.join("lock")).unwrap();
        age(&none, 700);
        let fork = forking();
        let _made = RuntimeDir::create_in(&base.0, Some(&program)).unwrap();
        drop(fork);
        let calls = fs::read_to_string(&log).unwrap();
        let sockets: Vec<String> = calls
            .lines()
            .map(|l| l.split(' ').nth(3).unwrap().to_string())
            .collect();
        let mut wanted = vec![
            plain.join("s").display().to_string(),
            with_temporary.join("s").display().to_string(),
        ];
        wanted.sort();
        let mut got = sockets.clone();
        got.sort();
        assert_eq!(got, wanted, "{calls}");
        assert!(calls.lines().all(|l| l.contains("-O exit")), "{calls}");
        assert!(!plain.exists() && !with_temporary.exists());
        assert!(unknown.join("notes").exists());
    }

    #[test]
    fn a_leftover_is_old_enough_only_after_ten_minutes() {
        assert!(!is_old_enough(Duration::ZERO));
        assert!(!is_old_enough(LEFTOVER_AGE - Duration::from_nanos(1)));
        assert!(!is_old_enough(LEFTOVER_AGE));
        assert!(is_old_enough(LEFTOVER_AGE + Duration::from_nanos(1)));
        assert_eq!(LEFTOVER_AGE, Duration::from_secs(600));
    }

    #[test]
    fn a_directory_is_opened_but_a_link_and_a_file_are_refused() {
        let base = Base::new();
        let dir = base.dir("d");
        assert!(open_directory(&dir).is_ok());
        let link = base.0.join("link");
        symlink(&dir, &link).unwrap();
        assert!(open_directory(&link).is_err(), "a link to a directory");
        let file = base.0.join("file");
        File::create(&file).unwrap();
        assert!(open_directory(&file).is_err(), "a file");
    }

    #[test]
    fn an_own_directory_with_an_unknown_file_stays() {
        let base = Base::new();
        let made = base.run();
        let dir = made.socket().parent().unwrap().to_path_buf();
        File::create(dir.join("notes")).unwrap();
        drop(made);
        assert!(dir.join("notes").exists() && dir.join("lock").exists());
    }

    #[test]
    fn when_the_socket_cannot_be_removed_the_lock_stays_to_mark_the_leftover() {
        let base = Base::new();
        let dir = base.dir(&name("00000031"));
        File::create(dir.join("lock")).unwrap();
        fs::create_dir(dir.join("s")).unwrap(); // a directory cannot be taken off with `unlinkat`
        let handle = open_directory(&dir).unwrap();
        remove(&dir, &handle);
        assert!(dir.join("lock").exists(), "the lock goes last");
        assert!(dir.join("s").exists());
    }

    #[test]
    fn the_file_of_the_host_key_helper_goes_with_the_directory_and_an_unknown_file_still_stays() {
        assert_eq!(HOSTKEY.to_bytes(), crate::hostkey::FILE_NAME.as_bytes());
        let base = Base::new();
        let made = base.run();
        let dir = made.socket().parent().unwrap().to_path_buf();
        // null control: a file with another name keeps the directory (test above); the name of the helper does not
        File::create(dir.join(crate::hostkey::FILE_NAME)).unwrap();
        drop(made);
        assert!(
            !dir.exists(),
            "the directory is taken off with the helper file in it"
        );
        // the same for a leftover of a killed run
        let leftover = base.dir(&name("00000033"));
        File::create(leftover.join("lock")).unwrap();
        File::create(leftover.join(crate::hostkey::FILE_NAME)).unwrap();
        let handle = open_directory(&leftover).unwrap();
        remove(&leftover, &handle);
        assert!(!leftover.exists());
    }

    #[test]
    fn a_directory_with_only_the_two_names_is_taken_off() {
        let base = Base::new();
        let dir = base.dir(&name("00000032"));
        File::create(dir.join("lock")).unwrap();
        File::create(dir.join("s")).unwrap();
        let handle = open_directory(&dir).unwrap();
        remove(&dir, &handle);
        assert!(!dir.exists());
    }
}
