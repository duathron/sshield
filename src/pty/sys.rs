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

/// Make the call again as long as a signal interrupts it (EINTR). The one place that decides this.
fn restarting<T>(mut call: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match call() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            other => return other,
        }
    }
}

/// Turn "nothing can be done now" (a signal interrupted the call, or it would block) into `None`.
fn soft<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

fn read_raw(fd: Fd, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: pointer and length come from one live, writable slice.
    check_len(unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) })
}

fn write_raw(fd: Fd, buf: &[u8]) -> io::Result<usize> {
    // SAFETY: pointer and length come from one live slice.
    check_len(unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) })
}

/// A read that goes on after a signal.
pub fn read(fd: Fd, buf: &mut [u8]) -> io::Result<usize> {
    restarting(|| read_raw(fd, buf))
}

/// A write that goes on after a signal.
pub fn write(fd: Fd, buf: &[u8]) -> io::Result<usize> {
    restarting(|| write_raw(fd, buf))
}

/// One read for the loop of the main process: `None` when there is nothing to read now (would block) or a signal came,
/// so that the loop looks at its signals first.
pub fn read_once(fd: Fd, buf: &mut [u8]) -> io::Result<Option<usize>> {
    soft(read_raw(fd, buf))
}

/// One write for the loop of the main process, like `read_once`.
pub fn write_once(fd: Fd, buf: &[u8]) -> io::Result<Option<usize>> {
    soft(write_raw(fd, buf))
}

/// Read what is in a non-blocking descriptor, until it is empty or closed.
pub fn drain(fd: Fd) {
    let mut b = [0u8; 64];
    while let Ok(n) = read(fd, &mut b) {
        if n == 0 {
            break;
        }
    }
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

/// Wait until one of the descriptors is ready, at most `timeout_ms` (-1: no limit). A signal ends the wait too (0 ready:
/// the caller looks at its signals and polls again).
pub fn poll(fds: &mut [libc::pollfd], timeout_ms: i32) -> io::Result<usize> {
    // SAFETY: pointer and length come from one live slice of pollfd.
    let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout_ms) };
    match check(n) {
        Err(e) if e.kind() == io::ErrorKind::Interrupted => Ok(0),
        other => other.map(|n| n as usize),
    }
}

/// One entry for `poll`: the events wanted on `fd`; none wanted means that the entry is skipped (descriptor -1).
pub fn interest(fd: Fd, events: i16) -> libc::pollfd {
    libc::pollfd {
        fd: if events == 0 { -1 } else { fd },
        events,
        revents: 0,
    }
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
    // SAFETY: `t.0` is a valid termios.
    restarting(|| check(unsafe { libc::tcsetattr(fd, libc::TCSADRAIN, &t.0) })).map(|_| ())
}

/// Throw away what was typed on the terminal and not yet read (`TCIFLUSH`): an answer to a question must be typed after the
/// question.
pub fn flush_input(fd: Fd) -> io::Result<()> {
    // SAFETY: tcflush takes a descriptor and an int and no pointer.
    check(unsafe { libc::tcflush(fd, libc::TCIFLUSH) }).map(|_| ())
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

    /// Columns and rows.
    pub fn size(&self) -> (u16, u16) {
        (self.0.ws_col, self.0.ws_row)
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

/// Send a signal to every process of the process group `group`, one that this tool made for a child (`process_group(0)`:
/// the group has the pid of the child, above 1). Refuses 0 (own group), 1 and -1 like `kill`.
pub fn kill_group(group: Pid, sig: c_int) -> io::Result<()> {
    if group <= 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to signal group 1 or lower",
        ));
    }
    // SAFETY: no pointer, no memory effect.
    check(unsafe { libc::killpg(group, sig) }).map(|_| ())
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
/// Whether SIGCHLD was ignored when the process was started (`trap '' CHLD`, some launchers): the kernel then reaps every
/// child at once and `wait` finds nothing, so the tool must not run with it; `ssh` gets it back.
static SIGCHLD_IGNORED_AT_START: AtomicBool = AtomicBool::new(false);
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
    if let Ok(was) = disposition(libc::SIGCHLD) {
        SIGCHLD_IGNORED_AT_START.store(was.is_ignored(), Ordering::Relaxed);
    }
}

/// The tool waits for its own children, so SIGCHLD must have its default action in the tool (and in what it forks). What
/// the caller had is given back to `ssh` and to the programs that the tool becomes (`put_back_start_state`).
pub fn reap_normally() -> io::Result<()> {
    if disposition(libc::SIGCHLD)?.is_ignored() {
        set_default(libc::SIGCHLD)?;
    }
    Ok(())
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

/// SIGCHLD as the caller had it, for a process that is about to become `ssh` or another program.
pub fn give_back_sigchld() {
    if SIGCHLD_IGNORED_AT_START.load(Ordering::Relaxed) {
        let _ = set_ignored(libc::SIGCHLD);
    }
}

/// Give back to the process what it had at the start, as far as the Rust runtime changed it.
pub fn put_back_start_state() {
    give_back_sigchld();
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
    loop {
        if let Some(peek) = peek_child_once(pid)? {
            return Ok(peek);
        }
    }
}

/// Like `peek_child`, but a signal that interrupts the wait gives `None`, so that the caller can look at what the
/// signal set.
pub fn peek_child_once(pid: Pid) -> io::Result<Option<Peek>> {
    soft(waitid_peek(pid, 0)).map(Option::flatten)
}

/// Like `peek_child`, but it does not wait: `None` when the child has not changed its state.
pub fn peek_child_nohang(pid: Pid) -> io::Result<Option<Peek>> {
    restarting(|| waitid_peek(pid, libc::WNOHANG))
}

fn waitid_peek(pid: Pid, extra: c_int) -> io::Result<Option<Peek>> {
    // SAFETY: siginfo_t is a plain C struct; all zero bytes are a valid value that waitid overwrites.
    let mut info: libc::siginfo_t = unsafe { zeroed() };
    // SAFETY: `info` is a valid siginfo_t for waitid to fill in.
    check(unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WSTOPPED | libc::WNOWAIT | extra,
        )
    })?;
    if info_pid(&info) != pid {
        return Ok(None);
    }
    Ok(Some(peek_of(info.si_code, info_status(&info))))
}

/// What a report of `waitid` (`si_code` and `si_status`) says, as a wait status: the exit status is the high byte, a
/// signal the low bits, and 0x80 says that a core file was written.
fn peek_of(code: c_int, status: c_int) -> Peek {
    match code {
        libc::CLD_EXITED => Peek::Ended(status << 8),
        libc::CLD_KILLED => Peek::Ended(status),
        libc::CLD_DUMPED => Peek::Ended(status | 0x80),
        _ => Peek::Stopped,
    }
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

#[cfg(target_os = "linux")]
fn info_pid(info: &libc::siginfo_t) -> Pid {
    // SAFETY: the accessor reads the union member that waitid filled in for a child's change of state.
    unsafe { info.si_pid() }
}

#[cfg(not(target_os = "linux"))]
fn info_pid(info: &libc::siginfo_t) -> Pid {
    info.si_pid
}

/// Take the report of a stop off a child, so that `peek_child` does not give it again. Only a stop is taken (`WSTOPPED`,
/// never `WEXITED`): a child that has ended in the meantime stays a zombie until `reap`, and its pid is not given away.
pub fn consume_stop(pid: Pid) -> io::Result<bool> {
    // SAFETY: siginfo_t is a plain C struct; all zero bytes are a valid value that waitid overwrites when it reports.
    let mut info: libc::siginfo_t = unsafe { zeroed() };
    // SAFETY: `info` is a valid siginfo_t for waitid to fill in.
    let waited = check(unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            &mut info,
            libc::WSTOPPED | libc::WNOHANG,
        )
    });
    match waited {
        Ok(_) => Ok(info_pid(&info) == pid),
        // Linux: a child that has ended is no child to wait for with WSTOPPED alone. There is no stop to take.
        Err(e) if e.raw_os_error() == Some(libc::ECHILD) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Reap a child that has ended. Returns when it is gone.
pub fn reap(pid: Pid) -> io::Result<()> {
    let mut status: c_int = 0;
    // SAFETY: `status` is a valid int for waitpid to fill in.
    restarting(|| check(unsafe { libc::waitpid(pid, &mut status, 0) })).map(|_| ())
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

/// The offset of the local time zone from UTC at `secs` seconds since 1970, in seconds, east positive; 0 when the system
/// cannot tell. Called while this process has one thread (`localtime_r` reads the environment for `TZ`).
pub fn local_offset(secs: i64) -> i32 {
    // SAFETY: an all-zero `tm` is a valid value (plain integers, and a pointer that `localtime_r` overwrites or leaves).
    let mut tm: libc::tm = unsafe { zeroed() };
    let at: libc::time_t = secs;
    // SAFETY: both pointers are to live values of the right type; `localtime_r` writes only into `tm`.
    let done = unsafe { libc::localtime_r(&at, &mut tm) };
    if done.is_null() {
        return 0;
    }
    i32::try_from(tm.tm_gmtoff).unwrap_or(0)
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

/// Set the file creation mask of the whole process. For a test in a child process only.
#[cfg(test)]
pub fn umask(mask: u32) {
    // SAFETY: no precondition; cannot fail.
    unsafe { libc::umask(libc::mode_t::try_from(mask).unwrap_or(0o077)) };
}

/// The bytes that a user without privileges can still write on the file system of the open file `fd`.
pub fn free_bytes(fd: Fd) -> io::Result<u64> {
    // SAFETY: an all-zero `statvfs` is a valid value of the type (plain integers).
    let mut stat: libc::statvfs = unsafe { zeroed() };
    // SAFETY: `stat` is a live, writable `statvfs`.
    check(unsafe { libc::fstatvfs(fd, &mut stat) })?;
    // The field types differ between the systems (32 or 64 bits), so the conversions are written as `as`.
    #[allow(clippy::unnecessary_cast, clippy::cast_lossless)]
    Ok((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
}

// --- signals

pub const SIGHUP: c_int = libc::SIGHUP;
pub const SIGINT: c_int = libc::SIGINT;
pub const SIGQUIT: c_int = libc::SIGQUIT;
pub const SIGTERM: c_int = libc::SIGTERM;
pub const SIGTSTP: c_int = libc::SIGTSTP;
pub const SIGCONT: c_int = libc::SIGCONT;
pub const SIGKILL: c_int = libc::SIGKILL;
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

    /// Whether the signal has its default action. For the tests.
    #[cfg(test)]
    pub fn is_default(&self) -> bool {
        self.0.sa_sigaction == libc::SIG_DFL
    }

    /// Whether `handler` catches the signal. For the tests.
    #[cfg(test)]
    pub fn is_caught_by(&self, handler: extern "C" fn(c_int)) -> bool {
        self.0.sa_sigaction == handler as libc::sighandler_t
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

pub const SIGXFSZ: c_int = libc::SIGXFSZ;

extern "C" fn catch_size_limit(_: c_int) {}

/// A write past a file size limit (`ulimit -f`, `LimitFSIZE`) ends a process with SIGXFSZ, unless the signal is ignored
/// or caught; with either the write fails with EFBIG, which the record takes as a failed write and goes on without.
/// The signal is caught, not ignored: a caught signal is reset to its default action by `exec`, so that `ssh` and every
/// program the tool starts get the signal as the user started the tool with it. What was ignored at the start stays
/// ignored (and is inherited as it was).
pub fn survive_size_limit() -> io::Result<()> {
    if disposition(SIGXFSZ)?.is_ignored() {
        return Ok(());
    }
    set_handler(SIGXFSZ, catch_size_limit)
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

/// The mask of the caller without SIGHUP, for the `ssh` of a session. It sits in the PTY that the tool made, and a hang-up
/// there means one thing only: the tool is gone. So it must arrive, whatever the caller blocked; closing the user's own
/// terminal hits the tool, not this `ssh`. Async-signal-safe (a copy and `sigdelset`).
pub fn without_sighup(m: &Mask) -> Mask {
    let mut copy = m.0;
    // SAFETY: `copy` is a valid sigset_t.
    unsafe { libc::sigdelset(&mut copy, libc::SIGHUP) };
    Mask(copy)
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
/// A child that is started later inherits the limit, so it is called once, when a session starts.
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

/// The processor time that the calling thread has used so far, in microseconds. For the tests: a wait that should sleep
/// must not spin.
#[cfg(test)]
pub fn thread_cpu_micros() -> u64 {
    // SAFETY: timespec is a plain C struct; all zero bytes are a valid value that clock_gettime overwrites.
    let mut now: libc::timespec = unsafe { zeroed() };
    // SAFETY: `now` is a valid timespec for clock_gettime to fill in.
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut now) };
    (now.tv_sec as u64) * 1_000_000 + (now.tv_nsec as u64) / 1_000
}

/// The process ends by SIGALRM after `seconds`. The timer stays through `exec`.
pub fn alarm_after(seconds: u32) {
    let _ = set_default(libc::SIGALRM);
    // SAFETY: `alarm` has no precondition.
    unsafe { libc::alarm(seconds) };
}

/// Wait `ms` milliseconds (a signal ends the wait early).
pub fn sleep_ms(ms: i32) {
    let _ = poll(&mut [], ms);
}

/// `/dev/null`, open for reading and writing, closed on `exec`.
pub fn open_null() -> io::Result<OwnedFd> {
    // SAFETY: the path is a NUL-terminated string.
    check(unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) }).map(owned)
}

/// Wait up to `ms` milliseconds for the child to end (not to stop). Does not reap a child that is still there. For the
/// tests.
#[cfg(test)]
pub fn ended_within(pid: Pid, ms: u64) -> Option<Ended> {
    for _ in 0..=ms / 10 {
        let mut status: c_int = 0;
        // SAFETY: `status` is a valid int for waitpid to fill in.
        let found = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if found == pid {
            return Some(decode(status));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    None
}

/// Whether the child was continued (SIGCONT after a stop) within `ms` milliseconds. For the tests.
#[cfg(test)]
pub fn continued_within(pid: Pid, ms: u64) -> bool {
    for _ in 0..=ms / 10 {
        let mut status: c_int = 0;
        // SAFETY: `status` is a valid int for waitpid to fill in.
        let found = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG | libc::WCONTINUED) };
        if found == pid && libc::WIFCONTINUED(status) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    false
}

/// No signal blocked. The monitor starts from here, whatever mask the caller had (the caller may have blocked some):
/// the hang-up that ends it when the main process is gone must arrive. A test child starts from here too.
pub fn unblock_all() -> io::Result<()> {
    // SAFETY: sigset_t is a plain C struct; all zero bytes are a valid value that sigemptyset then sets.
    let mut none: libc::sigset_t = unsafe { zeroed() };
    // SAFETY: `none` is a valid sigset_t to fill.
    unsafe { libc::sigemptyset(&mut none) };
    set_mask(&Mask(none))
}

/// Wait until a signal comes. For the tests.
#[cfg(test)]
pub fn wait_for_a_signal() {
    // SAFETY: `pause` has no precondition; it returns after a handler ran.
    unsafe { libc::pause() };
}

/// Close every descriptor but 0, 1, 2 and `keep`. A forked child of a test calls it first: it got a copy of what the
/// other test threads hold. For the tests.
#[cfg(test)]
pub fn close_all_but(keep: Fd) {
    // SAFETY: `sysconf` has no precondition.
    let limit = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
    let limit = c_int::try_from(limit).unwrap_or(1024).min(65_536);
    for fd in 3..limit {
        if fd != keep {
            close(fd);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::support::{child_ending_with, own_descriptors, test_child};
    use super::*;
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;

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
    fn kill_group_refuses_group_0_1_and_minus_1_and_takes_a_group_of_a_child() {
        // Signal 0 only: nothing is sent, whatever the group is.
        for group in [0, 1, -1, -2, i32::MIN] {
            let err = kill_group(group, 0).err().map(|e| e.kind());
            assert_eq!(err, Some(io::ErrorKind::InvalidInput), "group {group}");
        }
        // Null control: 2 is not refused by the tool (the system may have no such group, or not let us: no refusal kind).
        let not_refused = kill_group(2, 0).err().map(|e| e.kind());
        assert_ne!(not_refused, Some(io::ErrorKind::InvalidInput));
        // A group of a child that leads it goes through, and the signal ends every process of it.
        let _fork = super::super::support::forking();
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .process_group(0)
            .spawn()
            .unwrap();
        let group = Pid::try_from(child.id()).unwrap();
        assert!(kill_group(group, 0).is_ok());
        assert!(kill_group(group, SIGKILL).is_ok());
        assert!(!child.wait().unwrap().success());
    }

    /// The exit status of a program that writes 4 KiB into a file when files may not grow past 512 bytes: 153 when the
    /// signal ended it (128 + 25), 1 when the write only failed.
    fn status_of_a_program_that_writes_past_the_limit() -> Option<i32> {
        let dir = crate::testdir::fresh("shl-xfsz-");
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg("ulimit -f 1; head -c 4096 /dev/zero > \"$0\" 2>/dev/null")
            .arg(dir.join("out"))
            .stderr(std::process::Stdio::null())
            .status()
            .ok()
            .and_then(|s| s.code());
        let _ = std::fs::remove_dir_all(dir);
        status
    }

    #[test]
    fn a_file_size_limit_does_not_end_the_tool_and_leaves_its_programs_the_signal_it_had() {
        let _fork = super::super::support::forking();
        let before = disposition(SIGXFSZ).unwrap();
        // Started with the default action: the tool catches the signal, a program it starts has the default again.
        set_default(SIGXFSZ).unwrap();
        assert_eq!(
            status_of_a_program_that_writes_past_the_limit(),
            Some(128 + SIGXFSZ),
            "null control: a program with the default action is ended by the signal"
        );
        survive_size_limit().unwrap();
        assert!(disposition(SIGXFSZ).unwrap().is_caught_by(catch_size_limit));
        assert_eq!(
            status_of_a_program_that_writes_past_the_limit(),
            Some(128 + SIGXFSZ),
            "a program that the tool starts is ended by the signal, as it would be without the tool"
        );
        // Started ignored: it stays ignored, and a program of the tool inherits that.
        set_ignored(SIGXFSZ).unwrap();
        assert_eq!(status_of_a_program_that_writes_past_the_limit(), Some(1));
        survive_size_limit().unwrap();
        assert!(disposition(SIGXFSZ).unwrap().is_ignored());
        assert_eq!(status_of_a_program_that_writes_past_the_limit(), Some(1));
        restore(SIGXFSZ, &before).unwrap();
    }

    #[test]
    fn sigchld_that_the_caller_ignored_is_default_in_the_tool_and_ignored_again_in_ssh() {
        let ok = crate::pty::support::in_child(|| {
            SIGCHLD_IGNORED_AT_START.store(true, Ordering::Relaxed);
            set_ignored(libc::SIGCHLD).unwrap();
            reap_normally().unwrap();
            let tool = disposition(libc::SIGCHLD).unwrap().is_default();
            // What `ssh` is started with (an ignored signal stays ignored over `exec`).
            give_back_sigchld();
            let given_back = disposition(libc::SIGCHLD).unwrap().is_ignored();
            // The same for a program that the tool becomes (`--plain`, a program of `run_job`).
            set_default(libc::SIGCHLD).unwrap();
            put_back_start_state();
            let program = disposition(libc::SIGCHLD).unwrap().is_ignored();
            // Null control: a caller that did not ignore it gets nothing changed.
            set_default(libc::SIGCHLD).unwrap();
            SIGCHLD_IGNORED_AT_START.store(false, Ordering::Relaxed);
            reap_normally().unwrap();
            give_back_sigchld();
            let untouched = disposition(libc::SIGCHLD).unwrap().is_default();
            tool && given_back && program && untouched
        });
        crate::pty::support::ok_child(ok);
    }

    #[test]
    fn null_control_kill_of_an_own_process_goes_through() {
        // signal 0 only checks that the process exists; the refusal above is not a refusal of everything
        assert!(kill(getpid(), 0).is_ok());
    }

    #[test]
    fn an_ended_child_stays_a_zombie_until_it_is_reaped() {
        let pid = child_ending_with(7);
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
        let pid = test_child(
            || {},
            || {
                let _ = raise(libc::SIGUSR1);
                0
            },
        );
        match peek_child(pid).unwrap() {
            Peek::Ended(status) => assert_eq!(decode(status), Ended::Signal(libc::SIGUSR1)),
            Peek::Stopped => panic!("the child was only expected to end"),
        }
        reap(pid).unwrap();
    }

    #[test]
    fn a_stopped_child_is_reported_once_after_consume_stop() {
        let pid = test_child(
            || {},
            || {
                let _ = raise(libc::SIGSTOP);
                0
            },
        );
        assert!(matches!(peek_child(pid).unwrap(), Peek::Stopped));
        assert!(consume_stop(pid).unwrap(), "the stop is taken off");
        assert!(!consume_stop(pid).unwrap(), "and there is no second one");
        kill(pid, libc::SIGCONT).unwrap();
        assert!(matches!(peek_child(pid).unwrap(), Peek::Ended(_)));
        reap(pid).unwrap();
    }

    #[test]
    fn consume_stop_leaves_a_child_that_has_ended_as_a_zombie() {
        let pid = child_ending_with(3);
        assert!(matches!(peek_child(pid).unwrap(), Peek::Ended(_)));
        assert!(
            !consume_stop(pid).unwrap(),
            "there is no stop to take, only an end"
        );
        assert!(kill(pid, 0).is_ok(), "the pid is still ours");
        reap(pid).unwrap();
        assert!(
            kill(pid, 0).is_err(),
            "null control: after the reap the pid is gone"
        );
    }

    #[test]
    fn both_pipe_ends_are_close_on_exec() {
        let _own = own_descriptors();
        let (r, w) = pipe_cloexec().unwrap();
        for fd in [r.as_raw_fd(), w.as_raw_fd()] {
            // SAFETY: F_GETFD takes no pointer.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0, "fd {fd}");
        }
    }

    #[test]
    fn a_pty_has_both_ends_above_stdio_and_close_on_exec() {
        let _own = own_descriptors();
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
        let _own = own_descriptors();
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
    fn wake_keeps_errno_also_when_its_write_fails() {
        let _own = own_descriptors();
        let (r, w) = nonblocking_pipe();
        fill(w.as_raw_fd());
        // Null control: a write into the full pipe fails, and sets errno to EAGAIN.
        // SAFETY: sets this thread's errno to a known value.
        unsafe { *errno_location() = libc::ENOENT };
        assert!(write_raw(w.as_raw_fd(), &[1]).is_err());
        // SAFETY: reads this thread's errno.
        assert_eq!(unsafe { *errno_location() }, libc::EAGAIN);
        // SAFETY: sets this thread's errno to a known value.
        unsafe { *errno_location() = libc::ENOENT };
        wake(w.as_raw_fd());
        // SAFETY: reads this thread's errno.
        assert_eq!(unsafe { *errno_location() }, libc::ENOENT);
        drop(r);
    }

    /// Write into a non-blocking pipe until it is full.
    fn fill(fd: Fd) {
        while matches!(write_once(fd, &[0u8; 4096]), Ok(Some(_))) {}
    }

    fn make_blocking(fd: Fd) {
        // SAFETY: fcntl with F_GETFL takes no pointer.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        // SAFETY: fcntl with F_SETFL takes an int and no pointer.
        unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) };
    }

    #[test]
    fn a_write_into_a_full_pipe_goes_on_after_a_signal_and_is_done_when_the_pipe_is_drained() {
        let _own = own_descriptors();
        let (r, w) = nonblocking_pipe();
        fill(w.as_raw_fd());
        make_blocking(w.as_raw_fd());
        let signal = interrupt_me_in(100);
        let rfd = r.as_raw_fd();
        let reader = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(400));
            let mut b = [0u8; 65536];
            while matches!(read_once(rfd, &mut b), Ok(Some(n)) if n > 0) {}
        });
        // Interrupted after 100 ms (EINTR), drained after 400 ms: the write is made again and is complete.
        assert_eq!(write(w.as_raw_fd(), &[7u8; 10]).unwrap(), 10);
        signal.join().unwrap();
        reader.join().unwrap();
    }

    #[test]
    fn tcsetattr_goes_on_after_a_signal_while_the_output_is_not_yet_taken() {
        let _own = own_descriptors();
        let (master, slave) = test_pty(&Winsize::unknown());
        let t = tcgetattr(slave.as_raw_fd()).unwrap();
        set_nonblocking(slave.as_raw_fd()).unwrap();
        set_nonblocking(master.as_raw_fd()).unwrap();
        fill(slave.as_raw_fd());
        let signal = interrupt_me_in(100);
        let mfd = master.as_raw_fd();
        let reader = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(400));
            let mut b = [0u8; 65536];
            for _ in 0..200 {
                let _ = read_once(mfd, &mut b);
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        });
        // TCSADRAIN waits until the output is taken: interrupted after 100 ms, it is made again.
        #[cfg(target_os = "macos")]
        let started = std::time::Instant::now();
        tcsetattr(slave.as_raw_fd(), &t).unwrap();
        // Null control, where the system lets the call wait at all: macOS does (410 ms measured), Linux does not (the
        // call came back after microseconds), so there a signal never interrupts it and a missing restart cannot show.
        #[cfg(target_os = "macos")]
        assert!(started.elapsed() >= std::time::Duration::from_millis(300));
        signal.join().unwrap();
        reader.join().unwrap();
    }

    #[test]
    fn pass_on_continues_a_stopped_child_so_that_it_gets_the_signal() {
        let _own = own_descriptors();
        let child = crate::pty::support::idle_child();
        kill(child, libc::SIGSTOP).unwrap();
        while !matches!(peek_child(child), Ok(Peek::Stopped)) {}
        pass_on(child, libc::SIGTERM);
        assert_eq!(
            crate::pty::support::outcome(child),
            Some(Ended::Signal(libc::SIGTERM))
        );
    }

    extern "C" fn nothing(_sig: c_int) {}

    /// SIGUSR2 goes to the calling thread after `ms` milliseconds: a call that waits is interrupted (the handler does
    /// nothing, and `set_handler` sets no `SA_RESTART`). Join the thread at the end.
    fn interrupt_me_in(ms: u64) -> std::thread::JoinHandle<()> {
        set_handler(libc::SIGUSR2, nothing).unwrap();
        // SAFETY: `pthread_self` has no precondition.
        let me = unsafe { libc::pthread_self() } as usize;
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(ms));
            // SAFETY: `me` is the thread of the test; it waits for this signal and lives until the thread is joined.
            unsafe { libc::pthread_kill(me as libc::pthread_t, libc::SIGUSR2) };
        })
    }

    /// A child that ends with status `code` after `ms` milliseconds.
    fn child_ending_in(ms: u32, code: i32) -> Pid {
        test_child(
            || {},
            || {
                // SAFETY: `usleep` has no precondition.
                unsafe { libc::usleep(ms * 1000) };
                code
            },
        )
    }

    fn nonblocking_pipe() -> (OwnedFd, OwnedFd) {
        let (r, w) = pipe_cloexec().unwrap();
        set_nonblocking(r.as_raw_fd()).unwrap();
        set_nonblocking(w.as_raw_fd()).unwrap();
        (r, w)
    }

    fn interrupted() -> io::Error {
        io::Error::from(io::ErrorKind::Interrupted)
    }

    #[test]
    fn a_call_is_repeated_after_an_interruption_and_after_nothing_else() {
        let mut calls = 0;
        let got = restarting(|| {
            calls += 1;
            if calls < 3 {
                Err(interrupted())
            } else {
                Ok(calls)
            }
        });
        assert_eq!(got.unwrap(), 3);
        let mut tries = 0;
        let err = restarting(|| -> io::Result<()> {
            tries += 1;
            assert!(tries < 2, "an error that is no interruption was repeated");
            Err(io::Error::from(io::ErrorKind::NotFound))
        });
        assert_eq!(err.unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn soft_turns_an_interruption_and_would_block_into_nothing_and_keeps_every_other_result() {
        assert_eq!(soft(Ok(5)).unwrap(), Some(5));
        assert_eq!(soft::<u8>(Err(interrupted())).unwrap(), None);
        let blocked = io::Error::from(io::ErrorKind::WouldBlock);
        assert_eq!(soft::<u8>(Err(blocked)).unwrap(), None);
        let other = io::Error::from(io::ErrorKind::NotFound);
        assert_eq!(
            soft::<u8>(Err(other)).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn read_once_gives_nothing_for_an_empty_pipe_the_bytes_when_there_are_some_and_an_error_for_a_bad_descriptor()
     {
        let _own = own_descriptors();
        let (r, w) = nonblocking_pipe();
        let mut b = [0u8; 8];
        assert_eq!(read_once(r.as_raw_fd(), &mut b).unwrap(), None);
        write(w.as_raw_fd(), b"ab").unwrap();
        assert_eq!(read_once(r.as_raw_fd(), &mut b).unwrap(), Some(2));
        drop(w);
        assert_eq!(read_once(r.as_raw_fd(), &mut b).unwrap(), Some(0));
        assert!(read_once(-1, &mut b).is_err());
    }

    #[test]
    fn write_once_gives_nothing_for_a_full_pipe_and_an_error_for_a_bad_descriptor() {
        let _own = own_descriptors();
        let (_r, w) = nonblocking_pipe();
        let chunk = [7u8; 4096];
        assert!(write_once(w.as_raw_fd(), &chunk).unwrap().is_some());
        let mut full = false;
        for _ in 0..1_000_000 {
            if write_once(w.as_raw_fd(), &chunk).unwrap().is_none() {
                full = true;
                break;
            }
        }
        assert!(full, "the pipe never filled up");
        assert!(write_once(-1, &chunk).is_err());
    }

    #[test]
    fn drain_empties_a_pipe_and_returns_at_its_end() {
        let _own = own_descriptors();
        let (r, w) = nonblocking_pipe();
        write(w.as_raw_fd(), &[1u8; 200]).unwrap();
        drain(r.as_raw_fd());
        let mut b = [0u8; 8];
        assert_eq!(
            read_once(r.as_raw_fd(), &mut b).unwrap(),
            None,
            "bytes are left"
        );
        write(w.as_raw_fd(), &[1u8; 10]).unwrap();
        drop(w);
        drain(r.as_raw_fd());
        assert_eq!(read_once(r.as_raw_fd(), &mut b).unwrap(), Some(0));
    }

    #[test]
    fn a_read_goes_on_after_a_signal() {
        let _own = own_descriptors();
        let (r, w) = pipe_cloexec().unwrap();
        let signal = interrupt_me_in(100);
        let writer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(400));
            write(w.as_raw_fd(), b"x").unwrap();
        });
        let mut b = [0u8; 4];
        assert_eq!(
            read(r.as_raw_fd(), &mut b).unwrap(),
            1,
            "the signal ended the read"
        );
        signal.join().unwrap();
        writer.join().unwrap();
    }

    #[test]
    fn the_wait_for_a_child_goes_on_after_a_signal() {
        let signal = interrupt_me_in(100);
        let pid = child_ending_in(400, 5);
        match peek_child(pid).unwrap() {
            Peek::Ended(status) => assert_eq!(decode(status), Ended::Exit(5)),
            Peek::Stopped => panic!("the child was only expected to end"),
        }
        signal.join().unwrap();
        let signal = interrupt_me_in(100);
        let pid = child_ending_in(400, 0);
        reap(pid).unwrap();
        signal.join().unwrap();
    }

    #[test]
    fn poll_waits_without_a_limit_for_a_descriptor_to_be_ready() {
        let _own = own_descriptors();
        let (r, w) = pipe_cloexec().unwrap();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            write(w.as_raw_fd(), b"x").unwrap();
        });
        let mut fds = [interest(r.as_raw_fd(), libc::POLLIN)];
        assert_eq!(
            poll(&mut fds, -1).unwrap(),
            1,
            "poll came back before anything was ready"
        );
        assert!(fds[0].revents & libc::POLLIN != 0);
        writer.join().unwrap();
    }

    #[test]
    fn poll_comes_back_with_nothing_ready_when_a_signal_comes() {
        let _own = own_descriptors();
        let (r, _w) = pipe_cloexec().unwrap();
        let signal = interrupt_me_in(100);
        let mut fds = [interest(r.as_raw_fd(), libc::POLLIN)];
        assert_eq!(poll(&mut fds, -1).unwrap(), 0);
        signal.join().unwrap();
    }

    #[test]
    fn poll_reports_an_error_that_is_no_signal() {
        // More entries than the limit of open descriptors allows: EINVAL. In a child, so that the limit stays.
        let pid = test_child(
            || {},
            || {
                let mut limit = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                // SAFETY: `limit` is a valid `rlimit` that the call fills in.
                unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) };
                limit.rlim_cur = 1;
                // SAFETY: `limit` is a valid `rlimit`; the call only reads it.
                unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) };
                let mut fds = [interest(0, libc::POLLIN); 5];
                let invalid =
                    poll(&mut fds, -1).is_err_and(|e| e.raw_os_error() == Some(libc::EINVAL));
                i32::from(!invalid)
            },
        );
        match peek_child(pid).unwrap() {
            Peek::Ended(status) => assert_eq!(decode(status), Ended::Exit(0)),
            Peek::Stopped => panic!("the child was only expected to end"),
        }
        reap(pid).unwrap();
    }

    #[test]
    fn an_entry_that_wants_nothing_is_skipped_and_one_that_wants_something_keeps_its_descriptor() {
        assert_eq!(interest(7, 0).fd, -1);
        let wanted = interest(7, libc::POLLIN);
        assert_eq!(
            (wanted.fd, wanted.events, wanted.revents),
            (7, libc::POLLIN, 0)
        );
    }

    #[test]
    fn a_report_of_waitid_becomes_the_wait_status_waitpid_would_give() {
        let exited = |s| match peek_of(libc::CLD_EXITED, s) {
            Peek::Ended(status) => status,
            Peek::Stopped => -1,
        };
        assert!(libc::WIFEXITED(exited(7)) && libc::WEXITSTATUS(exited(7)) == 7);
        assert!(libc::WIFEXITED(exited(0)) && libc::WEXITSTATUS(exited(0)) == 0);
        let killed = match peek_of(libc::CLD_KILLED, libc::SIGTERM) {
            Peek::Ended(status) => status,
            Peek::Stopped => -1,
        };
        assert!(libc::WIFSIGNALED(killed) && libc::WTERMSIG(killed) == libc::SIGTERM);
        assert!(!libc::WCOREDUMP(killed));
        let dumped = match peek_of(libc::CLD_DUMPED, libc::SIGQUIT) {
            Peek::Ended(status) => status,
            Peek::Stopped => -1,
        };
        assert!(libc::WIFSIGNALED(dumped) && libc::WTERMSIG(dumped) == libc::SIGQUIT);
        assert!(libc::WCOREDUMP(dumped));
        for code in [libc::CLD_STOPPED, libc::CLD_TRAPPED, libc::CLD_CONTINUED] {
            assert!(
                matches!(peek_of(code, libc::SIGSTOP), Peek::Stopped),
                "{code}"
            );
        }
    }

    #[test]
    fn the_effective_user_is_the_owner_of_a_file_that_this_process_makes() {
        use std::os::unix::fs::MetadataExt;
        let dir = crate::testdir::fresh("shl-euid-");
        let path = dir.join("file");
        std::fs::write(&path, b"").unwrap();
        let owner = std::fs::metadata(&path).unwrap().uid();
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
        assert_eq!(geteuid(), owner);
    }

    #[test]
    fn the_effective_user_is_what_seteuid_made_it() {
        // Only root can become another user; the test then runs in a child, so that this process stays as it is.
        let pid = test_child(
            || {},
            || {
                // SAFETY: `seteuid` has no pointer argument.
                let changed = unsafe { libc::seteuid(12345) } == 0;
                match (changed, geteuid()) {
                    (true, 12345) => 0,
                    (true, _) => 1,
                    (false, _) => 2, // not root: nothing to look at here
                }
            },
        );
        match peek_child(pid).unwrap() {
            Peek::Ended(status) => assert!(matches!(decode(status), Ended::Exit(0 | 2))),
            Peek::Stopped => panic!("the child was only expected to end"),
        }
        reap(pid).unwrap();
    }

    #[test]
    fn set_nonblocking_sets_the_flag_and_setting_it_again_keeps_it() {
        let _own = own_descriptors();
        let (r, _w) = pipe_cloexec().unwrap();
        let mut b = [0u8; 4];
        for _ in 0..2 {
            set_nonblocking(r.as_raw_fd()).unwrap();
            assert_eq!(read_once(r.as_raw_fd(), &mut b).unwrap(), None);
        }
    }

    #[test]
    fn the_terminal_is_opened_a_second_time_for_a_terminal_and_refused_for_anything_else() {
        let _own = own_descriptors();
        let (_master, slave) = test_pty(&Winsize::unknown());
        let second = reopen_nonblocking(slave.as_raw_fd()).unwrap();
        assert_ne!(second.as_raw_fd(), slave.as_raw_fd());
        // SAFETY: F_GETFL takes no pointer.
        let flags = unsafe { libc::fcntl(second.as_raw_fd(), libc::F_GETFL) };
        assert!(flags & libc::O_NONBLOCK != 0, "non-blocking");
        // SAFETY: F_GETFD takes no pointer.
        let fd_flags = unsafe { libc::fcntl(second.as_raw_fd(), libc::F_GETFD) };
        assert!(fd_flags & libc::FD_CLOEXEC != 0, "close-on-exec");
        let (r, _w) = pipe_cloexec().unwrap();
        assert!(
            reopen_nonblocking(r.as_raw_fd()).is_err(),
            "a pipe is no terminal"
        );
    }

    #[test]
    fn open_at_refuses_a_link_does_not_wait_for_a_pipe_and_closes_on_exec() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let dir = crate::testdir::fresh("shl-openat-");
        std::fs::write(dir.join("file"), b"x").unwrap();
        std::os::unix::fs::symlink(dir.join("file"), dir.join("link")).unwrap();
        let fifo = CString::new(dir.join("fifo").as_os_str().as_bytes()).unwrap();
        // SAFETY: `fifo` is a NUL-terminated string.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let handle = std::fs::File::open(&dir).unwrap();
        let at = |name: &CStr| open_at(handle.as_raw_fd(), name);
        let file = at(c"file").unwrap();
        // SAFETY: F_GETFD takes no pointer.
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
        assert!(flags & libc::FD_CLOEXEC != 0, "close-on-exec");
        assert!(at(c"link").is_err(), "a link is refused");
        // A pipe with nobody on the other side: without O_NONBLOCK this call would not return.
        let (done, got) = std::sync::mpsc::channel();
        let raw = handle.as_raw_fd();
        std::thread::spawn(move || {
            let _ = done.send(open_at(raw, c"fifo").is_ok());
        });
        assert_eq!(
            got.recv_timeout(std::time::Duration::from_secs(5)),
            Ok(true),
            "the open of a pipe waited"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn a_size_has_the_columns_first_and_the_rows_second() {
        let size = Winsize(libc::winsize {
            ws_row: 30,
            ws_col: 100,
            ws_xpixel: 7,
            ws_ypixel: 9,
        });
        assert_eq!(size.size(), (100, 30));
        assert_eq!(Winsize::unknown().size(), (0, 0));
    }

    #[test]
    fn the_free_bytes_of_a_file_are_more_than_nothing_and_less_than_the_disk() {
        let dir = crate::testdir::fresh("shl-free-");
        let file = std::fs::File::create(dir.join("f")).unwrap();
        let free = free_bytes(file.as_raw_fd()).unwrap();
        // SAFETY: an all-zero `statvfs` is a valid value of the type (plain integers).
        let mut stat: libc::statvfs = unsafe { zeroed() };
        // SAFETY: `stat` is a live, writable `statvfs`.
        assert_eq!(unsafe { libc::fstatvfs(file.as_raw_fd(), &mut stat) }, 0);
        #[allow(clippy::unnecessary_cast, clippy::cast_lossless)]
        let size = (stat.f_blocks as u64) * (stat.f_frsize as u64);
        assert!(free > 0, "a disk with room for a test");
        assert!(free <= size, "{free} of {size}");
        #[allow(clippy::unnecessary_cast, clippy::cast_lossless)]
        let unit = stat.f_frsize as u64;
        assert_eq!(free % unit, 0, "whole blocks of {unit} bytes");
        assert!(size > 0);
        // Null control: a file that is not a file of a disk (a closed descriptor) is an error, not a number.
        assert!(free_bytes(-1).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_offset_of_the_local_time_zone_follows_the_zone_and_the_season() {
        const WINTER: i64 = 1_799_971_200; // 2027-01-15, midnight UTC
        const SUMMER: i64 = 1_815_609_600; // 2027-07-15
        let zone = |name: &'static CStr| {
            move || {
                // SAFETY: both strings are NUL-terminated; the child has one thread.
                unsafe {
                    libc::setenv(c"TZ".as_ptr(), name.as_ptr(), 1);
                    libc::tzset();
                }
            }
        };
        let cases: [(&'static CStr, i32, i32); 3] = [
            (c"UTC0", 0, 0),
            (c"EST5EDT,M3.2.0,M11.1.0", -5 * 3600, -4 * 3600),
            (c"IST-5:30", 19_800, 19_800),
        ];
        for (name, winter, summer) in cases {
            let pid = test_child(zone(name), || {
                // A time that no calendar holds: the system cannot tell, and the answer is 0 (not the zone).
                i32::from(
                    local_offset(WINTER) != winter
                        || local_offset(SUMMER) != summer
                        || local_offset(i64::MAX) != 0,
                )
            });
            match peek_child(pid).unwrap() {
                Peek::Ended(status) => assert_eq!(
                    decode(status),
                    Ended::Exit(0),
                    "{name:?}: {winter} in winter, {summer} in summer"
                ),
                Peek::Stopped => panic!("the child was only expected to end"),
            }
            reap(pid).unwrap();
        }
        // Null control: the same check with a wrong expectation ends with 1.
        let pid = test_child(zone(c"IST-5:30"), || i32::from(local_offset(WINTER) != 0));
        match peek_child(pid).unwrap() {
            Peek::Ended(status) => assert_eq!(decode(status), Ended::Exit(1)),
            Peek::Stopped => panic!("the child was only expected to end"),
        }
        reap(pid).unwrap();
    }
}
