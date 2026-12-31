//! Safe wrappers around the system calls of the PTY layer. This is the only file with `unsafe`: one safe function per
//! call, the error as a value, and a `// SAFETY:` sentence for each block.
//!
//! Only Linux and macOS are supported.
#![allow(unsafe_code)]

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
compile_error!("shld supports Linux and macOS only");

use std::ffi::{CStr, CString};
use std::io;
use std::mem::zeroed;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::raw::{c_char, c_int};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

pub type Fd = c_int;
pub type Pid = libc::pid_t;

pub const STDIN: Fd = 0;
pub const STDOUT: Fd = 1;

fn check(result: c_int) -> io::Result<c_int> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

fn check_len(result: isize) -> io::Result<usize> {
    usize::try_from(result).map_err(|_| io::Error::last_os_error())
}

// --- descriptors

/// Take over the ownership of a descriptor this process holds and nobody else closes.
fn owned(fd: Fd) -> OwnedFd {
    // SAFETY: the caller got `fd` from a call that made it, and hands it over here exactly once.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

pub fn close(fd: Fd) {
    // SAFETY: closing a descriptor number has no memory effect; an invalid number only gives EBADF, ignored here.
    unsafe { libc::close(fd) };
}

pub fn read(fd: Fd, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: pointer and length come from one live, writable slice.
    check_len(unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) })
}

pub fn write(fd: Fd, buf: &[u8]) -> io::Result<usize> {
    // SAFETY: pointer and length come from one live slice.
    check_len(unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) })
}

pub fn dup2(from: Fd, to: Fd) -> io::Result<()> {
    // SAFETY: duplicating descriptor numbers has no memory effect.
    check(unsafe { libc::dup2(from, to) }).map(|_| ())
}

fn set_cloexec(fd: Fd) -> io::Result<()> {
    // SAFETY: fcntl with FD_CLOEXEC takes no pointer.
    check(unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) }).map(|_| ())
}

pub fn set_nonblocking(fd: Fd) -> io::Result<()> {
    // SAFETY: fcntl with F_GETFL takes no pointer.
    let flags = check(unsafe { libc::fcntl(fd, libc::F_GETFL) })?;
    // SAFETY: fcntl with F_SETFL takes an int and no pointer.
    check(unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) }).map(|_| ())
}

/// A pipe whose two ends are closed on `exec`. Single-threaded caller: no other thread can `exec` between the two calls.
pub fn pipe_cloexec() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut ends = [0 as c_int; 2];
    // SAFETY: `ends` holds the two ints that pipe fills in.
    check(unsafe { libc::pipe(ends.as_mut_ptr()) })?;
    let pair = (owned(ends[0]), owned(ends[1]));
    set_cloexec(ends[0])?;
    set_cloexec(ends[1])?;
    Ok(pair)
}

/// Move a descriptor above the three standard ones, close-on-exec, so that a later `dup2` onto 0, 1 or 2 cannot hit it.
fn move_above_stdio(fd: OwnedFd) -> io::Result<OwnedFd> {
    use std::os::fd::AsRawFd;
    // SAFETY: fcntl with F_DUPFD_CLOEXEC takes an int and no pointer.
    let moved = check(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) })?;
    Ok(owned(moved))
}

pub fn poll(fds: &mut [libc::pollfd], timeout_ms: c_int) -> io::Result<usize> {
    // SAFETY: pointer and length come from one live slice of pollfd.
    let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout_ms) };
    check(n).map(|n| n as usize)
}

// --- terminal

#[derive(Clone, Copy)]
pub struct Termios(libc::termios);

impl Termios {
    /// The same settings in raw mode (`cfmakeraw`).
    pub fn raw(&self) -> Termios {
        let mut t = self.0;
        // SAFETY: `t` is a valid termios that cfmakeraw only edits.
        unsafe { libc::cfmakeraw(&mut t) };
        Termios(t)
    }

    /// Whether two settings are the same, flag by flag. For the tests.
    #[cfg(test)]
    pub fn same_as(&self, other: &Termios) -> bool {
        let (a, b) = (&self.0, &other.0);
        a.c_iflag == b.c_iflag
            && a.c_oflag == b.c_oflag
            && a.c_cflag == b.c_cflag
            // PENDIN is set by the system after a change of mode ("input must be retyped"); it is not a setting
            && a.c_lflag & !libc::PENDIN == b.c_lflag & !libc::PENDIN
            && a.c_cc == b.c_cc
    }
}

pub fn tcgetattr(fd: Fd) -> io::Result<Termios> {
    // SAFETY: termios is a plain C struct; all zero bytes are a valid value that tcgetattr then overwrites.
    let mut t: libc::termios = unsafe { zeroed() };
    // SAFETY: `t` is a valid termios for tcgetattr to fill in.
    check(unsafe { libc::tcgetattr(fd, &mut t) })?;
    Ok(Termios(t))
}

/// Set the terminal after the output is written (`TCSADRAIN`). A call that a signal interrupts is made again.
pub fn tcsetattr(fd: Fd, t: &Termios) -> io::Result<()> {
    loop {
        // SAFETY: `t.0` is a valid termios.
        match check(unsafe { libc::tcsetattr(fd, libc::TCSADRAIN, &t.0) }) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            other => return other.map(|_| ()),
        }
    }
}

#[derive(Clone, Copy)]
pub struct Winsize(libc::winsize);

impl Winsize {
    /// "Size unknown": zero rows and columns, what a terminal without a size reports.
    pub fn unknown() -> Winsize {
        Winsize(libc::winsize {
            ws_row: 0,
            ws_col: 0,
            ws_xpixel: 0,
            ws_ypixel: 0,
        })
    }
}

pub fn get_winsize(fd: Fd) -> io::Result<Winsize> {
    // SAFETY: winsize is a plain C struct; all zero bytes are a valid value that the ioctl overwrites.
    let mut w: libc::winsize = unsafe { zeroed() };
    // SAFETY: TIOCGWINSZ writes one winsize through the pointer.
    check(unsafe { libc::ioctl(fd, libc::TIOCGWINSZ as _, &mut w) })?;
    Ok(Winsize(w))
}

pub fn set_winsize(fd: Fd, w: &Winsize) -> io::Result<()> {
    // SAFETY: TIOCSWINSZ reads one winsize through the pointer.
    check(unsafe { libc::ioctl(fd, libc::TIOCSWINSZ as _, &w.0) }).map(|_| ())
}

/// A new PTY with the given settings and size. Both ends are close-on-exec and above descriptor 2.
pub fn openpty(term: &Termios, size: &Winsize) -> io::Result<(OwnedFd, OwnedFd)> {
    let (mut master, mut slave) = (0 as c_int, 0 as c_int);
    // openpty reads the termios and the winsize. libc declares them `*mut` on macOS and `*const` on Linux, so they
    // go in as raw `*mut` pointers to copies (a `*mut` coerces to `*const`; a `&mut` would trip clippy on Linux).
    let (mut t, mut w) = (term.0, size.0);
    // SAFETY: the two ints and the two structs are valid for openpty; the name buffer is not wanted (null).
    check(unsafe { libc::openpty(&mut master, &mut slave, null_mut(), &raw mut t, &raw mut w) })?;
    let (master, slave) = (owned(master), owned(slave));
    Ok((move_above_stdio(master)?, move_above_stdio(slave)?))
}

/// Open the terminal that `fd` is a second time, non-blocking, as a separate open file description: its flags are its
/// own, so the `O_NONBLOCK` does not reach the shell and other programs that share the terminal on `fd`. Writing to
/// it never waits for a slow reader. Fails when `fd` is not a terminal.
pub fn reopen_nonblocking(fd: Fd) -> io::Result<OwnedFd> {
    let mut name = [0 as c_char; 256];
    // SAFETY: the pointer and the length come from one live buffer.
    let r = unsafe { libc::ttyname_r(fd, name.as_mut_ptr(), name.len()) };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r));
    }
    // SAFETY: ttyname_r wrote a NUL-terminated string into `name`.
    let new = unsafe {
        libc::open(
            name.as_ptr(),
            libc::O_WRONLY | libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    Ok(owned(check(new)?))
}

/// Make `fd` (the slave of a PTY) the controlling terminal of this process. Only a session leader can.
pub fn set_controlling_tty(fd: Fd) -> io::Result<()> {
    // SAFETY: TIOCSCTTY takes an int argument, no pointer.
    check(unsafe { libc::ioctl(fd, libc::TIOCSCTTY as _, 0) }).map(|_| ())
}

pub fn tcsetpgrp(fd: Fd, pgrp: Pid) -> io::Result<()> {
    // SAFETY: no pointer, no memory effect.
    check(unsafe { libc::tcsetpgrp(fd, pgrp) }).map(|_| ())
}

// --- processes

/// Fork. The caller is single-threaded; the child calls only async-signal-safe functions until it execs or exits.
pub fn fork() -> io::Result<Pid> {
    // SAFETY: see above; fork has no other precondition.
    check(unsafe { libc::fork() })
}

pub fn setsid() -> io::Result<()> {
    // SAFETY: no pointer, no memory effect.
    check(unsafe { libc::setsid() }).map(|_| ())
}

/// Put this process in a process group of its own.
pub fn new_process_group() -> io::Result<()> {
    // SAFETY: no pointer, no memory effect.
    check(unsafe { libc::setpgid(0, 0) }).map(|_| ())
}

pub fn getpid() -> Pid {
    // SAFETY: no precondition.
    unsafe { libc::getpid() }
}

/// End this process at once, without destructors or `atexit` handlers (for a forked child).
pub fn exit_now(code: i32) -> ! {
    // SAFETY: _exit has no precondition and does not return.
    unsafe { libc::_exit(code) }
}

/// Send a signal to ONE process. Refuses pid 0 (own group), 1 (init) and -1 (every process): a process this tool
/// started always has a pid above 1.
pub fn kill(pid: Pid, sig: c_int) -> io::Result<()> {
    if pid <= 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to signal pid 1 or lower",
        ));
    }
    // SAFETY: no pointer, no memory effect.
    check(unsafe { libc::kill(pid, sig) }).map(|_| ())
}

/// What `ssh` is started with, built before the fork: `execve` itself is async-signal-safe, building its arguments is not.
pub struct Exec {
    path: CString,
    argv: Vec<*const c_char>,
    envp: Vec<*const c_char>,
    // The pointers above point into these; they live as long as the Exec.
    _args: Vec<CString>,
    _env: Vec<CString>,
}

impl Exec {
    /// `args[0]` is the program that is run, as given (no search in PATH).
    pub fn new(args: &[CString], env: Vec<CString>) -> io::Result<Exec> {
        let path = args
            .first()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no program to run"))?
            .clone();
        let args = args.to_vec();
        let mut argv: Vec<*const c_char> = args.iter().map(|a| a.as_ptr()).collect();
        argv.push(null());
        let mut envp: Vec<*const c_char> = env.iter().map(|e| e.as_ptr()).collect();
        envp.push(null());
        Ok(Exec {
            path,
            argv,
            envp,
            _args: args,
            _env: env,
        })
    }

    /// Replace this process. Returns only when that failed, with the reason.
    pub fn run(&self) -> io::Error {
        // SAFETY: `path` is a NUL-terminated string; `argv` and `envp` are NULL-terminated arrays of pointers into
        // CStrings that this struct owns and that are not changed.
        unsafe { libc::execve(self.path.as_ptr(), self.argv.as_ptr(), self.envp.as_ptr()) };
        io::Error::last_os_error()
    }
}

// --- becoming `ssh` as the process was started

/// Whether SIGPIPE was ignored when the process was started, before the Rust runtime set it to ignored.
static SIGPIPE_IGNORED_AT_START: AtomicBool = AtomicBool::new(false);
/// Bit n is set when the standard descriptor n was closed at the start. The runtime opens `/dev/null` for each.
static CLOSED_AT_START: AtomicU8 = AtomicU8::new(0);

/// Runs before the Rust runtime does: records the two things that the runtime changes in a way that `exec` hands on.
/// Only `fcntl` and `sigaction`; nothing here allocates.
extern "C" fn read_start_state() {
    let mut closed = 0u8;
    for fd in 0..3 {
        // SAFETY: `fcntl` with `F_GETFD` only reads a flag of a descriptor number; a closed one gives -1.
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
            closed |= 1 << fd;
        }
    }
    CLOSED_AT_START.store(closed, Ordering::Relaxed);
    if let Ok(was) = disposition(SIGPIPE) {
        SIGPIPE_IGNORED_AT_START.store(was.is_ignored(), Ordering::Relaxed);
    }
}

// SAFETY: a table entry that the loader calls once before `main`, with the argument types of a C `main` that it
// does not need; the function is `extern "C"`, takes nothing and cannot unwind.
#[cfg(target_os = "linux")]
#[unsafe(link_section = ".init_array")]
#[used]
static START_STATE: extern "C" fn() = read_start_state;

// SAFETY: as above, in the section that the macOS loader runs before `main`.
#[cfg(target_os = "macos")]
#[unsafe(link_section = "__DATA,__mod_init_func")]
#[used]
static START_STATE: extern "C" fn() = read_start_state;

/// Give back to the process what it had at the start, as far as the Rust runtime changed it.
pub fn put_back_start_state() {
    let _ = if SIGPIPE_IGNORED_AT_START.load(Ordering::Relaxed) {
        set_ignored(SIGPIPE)
    } else {
        set_default(SIGPIPE)
    };
    let closed = CLOSED_AT_START.load(Ordering::Relaxed);
    for fd in 0..3 {
        if closed & (1 << fd) != 0 {
            close(fd);
        }
    }
}

/// Replace this process by the program at `path`, with `argv` as given, the environment as it is and the signal mask
/// as it is (the standard `exec` of Rust resets the mask). Returns only when that failed, with the reason.
pub fn exec_as_started(path: &CString, argv: &[CString]) -> io::Error {
    put_back_start_state();
    let mut pointers: Vec<*const c_char> = argv.iter().map(|a| a.as_ptr()).collect();
    pointers.push(null());
    // SAFETY: `path` is a NUL-terminated string; `pointers` is a NULL-terminated array of pointers into CStrings that
    // live through the call.
    unsafe { libc::execv(path.as_ptr(), pointers.as_ptr()) };
    io::Error::last_os_error()
}

/// How a child ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Ended {
    Exit(i32),
    Signal(i32),
}

/// What `peek_child` saw.
pub enum Peek {
    Stopped,
    Ended(c_int),
}

/// Wait for a change of state of one child: it stopped, or it ended. An ended child is NOT reaped (`WNOWAIT`): it stays
/// a zombie, so its pid cannot be given to another process until `reap` is called. The result of an end is a wait
/// status, the same value `waitpid` would give.
pub fn peek_child(pid: Pid) -> io::Result<Peek> {
    // SAFETY: siginfo_t is a plain C struct; all zero bytes are a valid value that waitid overwrites.
    let mut info: libc::siginfo_t = unsafe { zeroed() };
    // SAFETY: `info` is a valid siginfo_t for waitid to fill in.
    check(unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WSTOPPED | libc::WNOWAIT,
        )
    })?;
    let status = info_status(&info);
    Ok(match info.si_code {
        libc::CLD_EXITED => Peek::Ended((status & 0xff) << 8),
        libc::CLD_KILLED => Peek::Ended(status & 0x7f),
        libc::CLD_DUMPED => Peek::Ended((status & 0x7f) | 0x80),
        _ => Peek::Stopped,
    })
}

#[cfg(target_os = "linux")]
fn info_status(info: &libc::siginfo_t) -> c_int {
    // SAFETY: the accessor reads the union member that waitid filled in for a child's change of state.
    unsafe { info.si_status() }
}

#[cfg(not(target_os = "linux"))]
fn info_status(info: &libc::siginfo_t) -> c_int {
    info.si_status
}

/// Take the report of a stop off a child, so that `peek_child` does not give it again.
pub fn consume_stop(pid: Pid) -> io::Result<bool> {
    let mut status: c_int = 0;
    // SAFETY: `status` is a valid int for waitpid to fill in.
    check(unsafe { libc::waitpid(pid, &mut status, libc::WUNTRACED | libc::WNOHANG) })
        .map(|found| found == pid)
}

/// Reap a child that has ended. Returns when it is gone.
pub fn reap(pid: Pid) -> io::Result<()> {
    loop {
        let mut status: c_int = 0;
        // SAFETY: `status` is a valid int for waitpid to fill in.
        match check(unsafe { libc::waitpid(pid, &mut status, 0) }) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            other => return other.map(|_| ()),
        }
    }
}

/// Split a wait status into "exited with" and "ended by signal".
pub fn decode(status: c_int) -> Ended {
    if libc::WIFSIGNALED(status) {
        Ended::Signal(libc::WTERMSIG(status))
    } else {
        Ended::Exit(libc::WEXITSTATUS(status))
    }
}

// --- files of the runtime directory

/// The user whose files this process makes.
pub fn geteuid() -> u32 {
    // SAFETY: no precondition.
    unsafe { libc::geteuid() }
}

/// Open the entry `name` of the open directory `dir` for reading. A symbolic link is refused, and a pipe does not hold
/// the call up.
pub fn open_at(dir: Fd, name: &CStr) -> io::Result<OwnedFd> {
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    // SAFETY: `name` is a NUL-terminated string.
    check(unsafe { libc::openat(dir, name.as_ptr(), flags) }).map(owned)
}

/// Remove the entry `name` (not a directory) of the open directory `dir`.
pub fn unlink_at(dir: Fd, name: &CStr) -> io::Result<()> {
    // SAFETY: `name` is a NUL-terminated string.
    check(unsafe { libc::unlinkat(dir, name.as_ptr(), 0) }).map(|_| ())
}

// --- signals

pub const SIGHUP: c_int = libc::SIGHUP;
pub const SIGINT: c_int = libc::SIGINT;
pub const SIGQUIT: c_int = libc::SIGQUIT;
pub const SIGTERM: c_int = libc::SIGTERM;
pub const SIGTSTP: c_int = libc::SIGTSTP;
pub const SIGCONT: c_int = libc::SIGCONT;
pub const SIGWINCH: c_int = libc::SIGWINCH;
pub const SIGTTOU: c_int = libc::SIGTTOU;
pub const SIGPIPE: c_int = libc::SIGPIPE;

/// The way a process reacts to one signal, as it was read; `restore` puts it back.
#[derive(Clone, Copy)]
pub struct Disposition(libc::sigaction);

impl Disposition {
    /// Whether the signal is ignored (`nohup`, or `trap '' SIG` in a shell).
    pub fn is_ignored(&self) -> bool {
        self.0.sa_sigaction == libc::SIG_IGN
    }

    /// "Caught by `handler`", as `set_handler` sets it.
    pub fn caught(handler: extern "C" fn(c_int)) -> Disposition {
        Disposition(action_for(handler as libc::sighandler_t))
    }
}

fn action_for(handler: libc::sighandler_t) -> libc::sigaction {
    // SAFETY: sigaction is a plain C struct; all zero bytes are a valid value (no flags, no handler).
    let mut a: libc::sigaction = unsafe { zeroed() };
    a.sa_sigaction = handler;
    // SAFETY: `sa_mask` is a valid sigset_t to empty.
    unsafe { libc::sigemptyset(&mut a.sa_mask) };
    a
}

fn set_action(sig: c_int, a: &libc::sigaction) -> io::Result<()> {
    // SAFETY: `a` is a valid sigaction; the old action is not wanted (null).
    check(unsafe { libc::sigaction(sig, a, null_mut()) }).map(|_| ())
}

pub fn disposition(sig: c_int) -> io::Result<Disposition> {
    let mut a = action_for(libc::SIG_DFL);
    // SAFETY: `a` is a valid sigaction for the old action to be written to; no new action is set (null).
    check(unsafe { libc::sigaction(sig, null(), &mut a) })?;
    Ok(Disposition(a))
}

pub fn restore(sig: c_int, d: &Disposition) -> io::Result<()> {
    set_action(sig, &d.0)
}

pub fn set_default(sig: c_int) -> io::Result<()> {
    set_action(sig, &action_for(libc::SIG_DFL))
}

pub fn set_ignored(sig: c_int) -> io::Result<()> {
    set_action(sig, &action_for(libc::SIG_IGN))
}

/// Catch a signal with `handler`. Without `SA_RESTART`: a system call that waits is interrupted (EINTR), so that the
/// loops that repeat it are exercised and a signal is seen at once.
pub fn set_handler(sig: c_int, handler: extern "C" fn(c_int)) -> io::Result<()> {
    set_action(sig, &action_for(handler as libc::sighandler_t))
}

/// All signals blocked. Returns what was blocked before, for `set_mask`.
pub struct Mask(libc::sigset_t);

pub fn block_all() -> io::Result<Mask> {
    // SAFETY: sigset_t is a plain C struct; all zero bytes are a valid value that sigfillset then sets.
    let mut all: libc::sigset_t = unsafe { zeroed() };
    // SAFETY: as above.
    let mut old: libc::sigset_t = unsafe { zeroed() };
    // SAFETY: `all` is a valid sigset_t to fill.
    unsafe { libc::sigfillset(&mut all) };
    // SAFETY: both sets are valid sigset_t.
    let r = unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &all, &mut old) };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r));
    }
    Ok(Mask(old))
}

pub fn set_mask(m: &Mask) -> io::Result<()> {
    // SAFETY: `m.0` is a valid sigset_t.
    let r = unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &m.0, null_mut()) };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r));
    }
    Ok(())
}

/// Stop like a job: SIGTSTP with its default action. Returns when the shell continues the process; SIGTSTP is then as
/// `after` says.
pub fn stop_self(after: &Disposition) -> io::Result<()> {
    set_default(SIGTSTP)?;
    let stopped = raise(SIGTSTP);
    let restored = restore(SIGTSTP, after);
    stopped.and(restored)
}

/// Send a signal to this process. Used to stop ourselves (SIGTSTP) and to end by the signal `ssh` ended by.
pub fn raise(sig: c_int) -> io::Result<()> {
    kill(getpid(), sig)
}

/// No core file of this process any more: the soft limit of `RLIMIT_CORE` goes to 0 (the hard limit stays). The memory
/// of the tool holds text of the session, and a signal whose default action dumps core would write it to a file.
/// Only this process is changed; a child that is started later gets this limit, so it is called when the tool ends.
pub fn forbid_core_file() -> io::Result<()> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid `rlimit` that the call fills in.
    check(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) })?;
    limit.rlim_cur = 0;
    // SAFETY: `limit` is a valid `rlimit`; the call only reads it.
    check(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) }).map(|_| ())
}

#[cfg(target_os = "linux")]
fn errno_location() -> *mut c_int {
    // SAFETY: returns the address of this thread's errno.
    unsafe { libc::__errno_location() }
}

#[cfg(target_os = "macos")]
fn errno_location() -> *mut c_int {
    // SAFETY: returns the address of this thread's errno.
    unsafe { libc::__error() }
}

/// For a signal handler: write one byte to `fd`, and leave `errno` as it was, so that the code the signal interrupted
/// reads the error of its own call. Uses only `write`, which is async-signal-safe. A full pipe is no problem: it
/// holds a wake-up already.
pub fn wake(fd: Fd) {
    let place = errno_location();
    // SAFETY: `place` is the address of this thread's errno.
    let saved = unsafe { *place };
    let _ = write(fd, &[1]);
    // SAFETY: as above.
    unsafe { *place = saved };
}

/// Send `sig` to a child from inside a signal handler, followed by SIGCONT: a stopped process gets a signal only when it
/// continues. Leaves `errno` as it was. A pid of 1 or less is refused, as in `kill`.
pub fn pass_on(pid: Pid, sig: c_int) {
    let place = errno_location();
    // SAFETY: `place` is the address of this thread's errno.
    let saved = unsafe { *place };
    let _ = kill(pid, sig);
    let _ = kill(pid, SIGCONT);
    // SAFETY: as above.
    unsafe { *place = saved };
}

/// A PTY for tests, in the usual cooked mode (line editing, echo, signals from the keyboard).
#[cfg(test)]
pub fn test_pty(ws: &Winsize) -> (OwnedFd, OwnedFd) {
    // SAFETY: termios is a plain C struct; all zero bytes are a valid value, filled in right below.
    let mut cooked: libc::termios = unsafe { zeroed() };
    cooked.c_iflag = libc::ICRNL;
    cooked.c_oflag = libc::OPOST | libc::ONLCR;
    cooked.c_cflag = libc::CS8 | libc::CREAD;
    cooked.c_lflag = libc::ICANON | libc::ECHO | libc::ISIG;
    cooked.c_cc[libc::VMIN] = 1;
    openpty(&Termios(cooked), ws).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    fn core_limit() -> libc::rlimit {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` is a valid `rlimit` that the call fills in.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) }, 0);
        limit
    }

    #[test]
    fn forbid_core_file_sets_the_soft_limit_to_zero_and_keeps_the_hard_limit() {
        let before = core_limit();
        // The test process is shared with other tests: the limit is put back, as far as the hard limit allows.
        let raised = libc::rlimit {
            rlim_cur: before.rlim_max,
            rlim_max: before.rlim_max,
        };
        // SAFETY: `raised` is a valid `rlimit`; the call only reads it.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raised) }, 0);
        assert_eq!(core_limit().rlim_cur, before.rlim_max, "null control");
        forbid_core_file().unwrap();
        let after = core_limit();
        assert_eq!(after.rlim_cur, 0);
        assert_eq!(after.rlim_max, before.rlim_max);
        // SAFETY: as above.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &before) }, 0);
    }

    #[test]
    fn kill_refuses_pid_0_1_and_minus_1_without_sending_anything() {
        for pid in [0, 1, -1, -2, i32::MIN] {
            let err = kill(pid, 0).err().map(|e| e.kind());
            assert_eq!(err, Some(io::ErrorKind::InvalidInput), "pid {pid}");
        }
    }

    #[test]
    fn null_control_kill_of_an_own_process_goes_through() {
        // signal 0 only checks that the process exists; the refusal above is not a refusal of everything
        assert!(kill(getpid(), 0).is_ok());
    }

    #[test]
    fn an_ended_child_stays_a_zombie_until_it_is_reaped() {
        let pid = fork().unwrap();
        if pid == 0 {
            exit_now(7);
        }
        match peek_child(pid).unwrap() {
            Peek::Ended(status) => assert_eq!(decode(status), Ended::Exit(7)),
            Peek::Stopped => panic!("the child was only expected to end"),
        }
        assert!(
            kill(pid, 0).is_ok(),
            "peek must not reap: the pid is still ours"
        );
        reap(pid).unwrap();
        assert!(
            kill(pid, 0).is_err(),
            "null control: after the reap the pid is gone"
        );
    }

    #[test]
    fn a_child_that_ends_by_a_signal_is_decoded_as_a_signal() {
        let pid = fork().unwrap();
        if pid == 0 {
            let _ = raise(libc::SIGUSR1);
            exit_now(0);
        }
        match peek_child(pid).unwrap() {
            Peek::Ended(status) => assert_eq!(decode(status), Ended::Signal(libc::SIGUSR1)),
            Peek::Stopped => panic!("the child was only expected to end"),
        }
        reap(pid).unwrap();
    }

    #[test]
    fn a_stopped_child_is_reported_once_after_consume_stop() {
        let pid = fork().unwrap();
        if pid == 0 {
            let _ = raise(libc::SIGSTOP);
            exit_now(0);
        }
        assert!(matches!(peek_child(pid).unwrap(), Peek::Stopped));
        consume_stop(pid).unwrap();
        kill(pid, libc::SIGCONT).unwrap();
        assert!(matches!(peek_child(pid).unwrap(), Peek::Ended(_)));
        reap(pid).unwrap();
    }

    #[test]
    fn both_pipe_ends_are_close_on_exec() {
        let (r, w) = pipe_cloexec().unwrap();
        for fd in [r.as_raw_fd(), w.as_raw_fd()] {
            // SAFETY: F_GETFD takes no pointer.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0, "fd {fd}");
        }
    }

    #[test]
    fn a_pty_has_both_ends_above_stdio_and_close_on_exec() {
        let ws = Winsize(libc::winsize {
            ws_row: 7,
            ws_col: 33,
            ws_xpixel: 0,
            ws_ypixel: 0,
        });
        let (master, slave) = test_pty(&ws);
        for fd in [master.as_raw_fd(), slave.as_raw_fd()] {
            assert!(fd > 2, "fd {fd}");
            // SAFETY: F_GETFD takes no pointer.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0, "fd {fd}");
        }
        let got = get_winsize(slave.as_raw_fd()).unwrap().0;
        assert_eq!((got.ws_row, got.ws_col), (7, 33));
    }

    #[test]
    fn tcsetattr_sets_and_tcgetattr_reads_back() {
        let ws = Winsize(libc::winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        });
        let (_master, slave) = test_pty(&ws);
        let fd = slave.as_raw_fd();
        let before = tcgetattr(fd).unwrap();
        let raw = before.raw();
        assert!(
            !before.same_as(&raw),
            "null control: raw mode differs from the start"
        );
        tcsetattr(fd, &raw).unwrap();
        assert!(tcgetattr(fd).unwrap().same_as(&raw));
        tcsetattr(fd, &before).unwrap();
        assert!(tcgetattr(fd).unwrap().same_as(&before));
    }

    #[test]
    fn wake_keeps_errno() {
        let (r, w) = pipe_cloexec().unwrap();
        // SAFETY: sets this thread's errno to a known value.
        unsafe { *errno_location() = libc::ENOENT };
        wake(w.as_raw_fd());
        // SAFETY: reads this thread's errno.
        assert_eq!(unsafe { *errno_location() }, libc::ENOENT);
        let mut b = [0u8; 4];
        assert_eq!(read(r.as_raw_fd(), &mut b).unwrap(), 1);
    }
}
