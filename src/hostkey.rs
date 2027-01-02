//! The host key that `ssh` was offered.
//!
//! `ssh` starts `shld __hostkey <file> %I %H %t %f` (`KnownHostsCommand`) twice per connection, before it decides about
//! the key. The helper only writes one line to a small file in the runtime directory; it never prints, never waits and
//! never fails: whatever is wrong, the key stays "unknown" and `ssh` decides as it would without the helper. The tool
//! reads the file after the login (`offered`) and compares the key with the case (`case`).
//!
//! The helper has only five values, so it cannot know the target of the session. It stores every well-formed
//! `HOSTNAME` line, and `offered` keeps the lines whose `%H` is a name of the target from `ssh -G` (`Target`).

use std::ffi::{OsStr, OsString};
use std::fs::{File, Metadata, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::args::value_of;
use crate::pty::sys;
use crate::record::new_file;
use crate::record::verify::open_dir;
use crate::runtime_dir::is_runtime_name;

/// The name of the file in the runtime directory.
pub const FILE_NAME: &str = "hostkey";
/// The size of the file at most. A connection writes two lines of at most 400 bytes; this is far more than needed.
const FILE_MAX: u64 = 64 << 10;
const HOST_MAX: usize = 255;
const TYPE_MAX: usize = 64;
/// The length of the base 64 text of a SHA-256 hash without padding.
const PRINT_LEN: usize = 43;
const SSH_PORT: u16 = 22;
const CERTIFICATE: &str = "-cert-v01@openssh.com";
/// A file is opened without following a link and without waiting for a writer or a reader of a pipe.
const OPEN_FLAGS: i32 = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
// The three flags are separate bits, so `|` and `^` give the same value (this is the proof that no test has to tell them apart).
const _: () = assert!(
    libc::O_NOFOLLOW & libc::O_NONBLOCK == 0
        && (libc::O_NOFOLLOW | libc::O_NONBLOCK) & libc::O_CLOEXEC == 0
);

/// The key that `ssh` was offered: the key type (a certificate counts as its base type) and the fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offered {
    pub key_type: String,
    pub fingerprint: String,
}

/// A name as `ssh` writes it in `%H`: printable ASCII without a blank, at most 255 bytes.
pub(crate) fn is_host(text: &str) -> bool {
    (1..=HOST_MAX).contains(&text.len()) && text.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// A key type as `ssh` names it: letters, digits and `@ . _ -`, at most 64 bytes, and something before the suffix of a
/// certificate. A type that this tool does not know is a type like the others.
pub(crate) fn is_type(text: &str) -> bool {
    (1..=TYPE_MAX).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'_' | b'-'))
        && !base_type(text).is_empty()
}

/// `SHA256:` and 43 characters of base 64 (no padding): what `ssh` prints for `%f` with its default hash.
pub(crate) fn is_fingerprint(text: &str) -> bool {
    text.strip_prefix("SHA256:").is_some_and(|hash| {
        hash.len() == PRINT_LEN
            && hash
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    })
}

/// The type that a certificate type stands for (`ssh-ed25519-cert-v01@openssh.com` is `ssh-ed25519`; the types for
/// security keys keep their `@openssh.com`); any other type as it is.
pub fn base_type(key_type: &str) -> String {
    match key_type.strip_suffix(CERTIFICATE) {
        Some(base) if base.starts_with("sk-") => format!("{base}@openssh.com"),
        Some(base) => base.to_string(),
        None => key_type.to_string(),
    }
}

/// The target of a session as `ssh -G` reports it, and so the names that `ssh` gives the helper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    hostname: String,
    port: u16,
    alias: Option<String>,
}

impl Target {
    pub fn new(hostname: &str, port: u16, alias: Option<&str>) -> Target {
        Target {
            hostname: hostname.to_string(),
            port,
            alias: alias.map(str::to_string),
        }
    }

    /// The `%H` of `ssh`, in lower case: `HostKeyAlias` as it is; else the host name alone at port 22; else
    /// `[host]:port`. It is also the name under which a case keeps the host.
    pub fn name(&self) -> String {
        let name = match &self.alias {
            Some(alias) => alias.clone(),
            None if self.port == SSH_PORT => self.hostname.clone(),
            None => format!("[{}]:{}", self.hostname, self.port),
        };
        name.to_ascii_lowercase()
    }

    /// Whether `name` (the `%H` of a line of the file) is the name of this target.
    pub fn matches(&self, name: &str) -> bool {
        is_host(name) && name.eq_ignore_ascii_case(&self.name())
    }
}

/// What the tool needs from `ssh -G` for the host key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub target: Target,
    /// The user has a `KnownHostsCommand` of his own (`none` is none).
    pub own_command: bool,
    /// `FingerprintHash md5`: `%f` is then not a SHA256 fingerprint.
    pub md5: bool,
}

/// Reads the output of `ssh -G` (for the arguments of the user, without the options of the tool). `None` when the
/// host name or the port is not there or not understood.
pub fn parse_config(output: &[u8]) -> Option<Config> {
    let text = |key: &[u8]| value_of(output, key).and_then(|v| std::str::from_utf8(v).ok());
    let port = text(b"port")?.parse::<u16>().ok()?;
    let target = Target::new(text(b"hostname")?, port, text(b"hostkeyalias"));
    let own_command = value_of(output, b"knownhostscommand")
        .is_some_and(|value| !value.eq_ignore_ascii_case(b"none"));
    let md5 = value_of(output, b"fingerprinthash")
        .is_some_and(|value| value.eq_ignore_ascii_case(b"md5"));
    Some(Config {
        target,
        own_command,
        md5,
    })
}

/// Why the helper is left out of a session (the key then counts as unknown).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Omitted {
    /// The user has a `KnownHostsCommand`; ours would replace it.
    OwnCommand,
    /// A path that `ssh` could not split the way the tool wants.
    UnsafePath,
}

impl Omitted {
    /// One line for the receipt.
    pub fn text(self) -> String {
        match self {
            Omitted::OwnCommand => "host key not read: you have a KnownHostsCommand of your own, the key counts as unknown",
            Omitted::UnsafePath => "host key not read: a path has a quote, a backslash or a control character, the key counts as unknown",
        }
        .to_string()
    }
}

/// A path for the command line of `ssh`: absolute, without `"`, `\` and control characters (`ssh` splits the command
/// at blanks and quotes). `ssh` expands `%` in the arguments but not in the program (measured with OpenSSH 10.5): an
/// argument has every `%` doubled, the program none.
fn quoted(path: &Path, expanded: bool) -> Result<Vec<u8>, Omitted> {
    let bytes = path.as_os_str().as_bytes();
    let odd = |b: &u8| matches!(b, b'"' | b'\\') || *b < 0x20 || *b == 0x7f;
    if !path.is_absolute() || bytes.iter().any(odd) {
        return Err(Omitted::UnsafePath);
    }
    let mut out = Vec::with_capacity(bytes.len() + 2);
    out.push(b'"');
    for b in bytes {
        out.push(*b);
        if expanded && *b == b'%' {
            out.push(b'%');
        }
    }
    out.push(b'"');
    Ok(out)
}

/// The value of the `KnownHostsCommand` option for `ssh`: `"<binary>" __hostkey "<file>" %I %H %t %f`.
pub fn helper_option(binary: &Path, file: &Path, config: &Config) -> Result<OsString, Omitted> {
    if config.own_command {
        return Err(Omitted::OwnCommand);
    }
    let mut out = quoted(binary, false)?;
    out.extend_from_slice(b" __hostkey ");
    out.extend(quoted(file, true)?);
    out.extend_from_slice(b" %I %H %t %f");
    Ok(OsString::from_vec(out))
}

/// Make the file of the helper in the runtime directory, exclusively, mode 0600. The helper itself never makes it.
pub fn prepare_file(dir: &Path) -> std::io::Result<PathBuf> {
    let path = dir.join(FILE_NAME);
    new_file(&path)?;
    Ok(path)
}

/// Why the helper stored nothing. Only the tests read it; the caller of `helper` gets nothing.
#[derive(Debug, PartialEq, Eq)]
enum Skip {
    /// Not exactly five values.
    Count,
    /// Not the call that names the key (`HOSTNAME`).
    Kind,
    /// A value that is not what `ssh` gives.
    Shape,
    /// The file is not the file of a runtime directory of this user.
    Path,
    /// The file could not be opened (it is missing, a link, a directory, a pipe without a reader).
    Open,
    /// The file has no room left.
    Full,
    /// The write failed (a full disk).
    Write,
}

/// What the hidden argument `__hostkey` does, with the values after it. Returns at once in every case; the caller ends
/// the process with 0 (any other status makes `ssh` stop the login), and prints nothing.
pub fn helper(args: &[OsString]) {
    // `ssh` ends the login when the helper does not exit with 0. A write past `ulimit -f` raises SIGXFSZ, which ends a
    // process that does not catch it; caught (or left ignored), the write fails with an error and nothing more. The
    // other ways to end it: SIGPIPE is ignored by the runtime and nothing is written to a pipe; a panic is denied by
    // the lints and the helper prints nothing, so closed descriptors 0 to 2 do not matter; a CPU limit or a signal of
    // the terminal ends `ssh` with it.
    let _ = sys::survive_size_limit();
    let _ = store(args, sys::geteuid());
}

fn store(args: &[OsString], uid: u32) -> Result<(), Skip> {
    let [file, kind, host, key_type, print] = args else {
        return Err(Skip::Count);
    };
    if kind.as_os_str() != OsStr::new("HOSTNAME") {
        return Err(Skip::Kind);
    }
    let line = line_of(host, key_type, print).ok_or(Skip::Shape)?;
    let mut out = open_for_append(Path::new(file), uid)?;
    let size = out.metadata().map_err(|_| Skip::Open)?.len();
    append_line(&mut out, size, &line)
}

/// The line of the file for three values, or `None` when one of them is not what `ssh` gives.
fn line_of(host: &OsStr, key_type: &OsStr, print: &OsStr) -> Option<String> {
    let (host, key_type, print) = (host.to_str()?, key_type.to_str()?, print.to_str()?);
    (is_host(host) && is_type(key_type) && is_fingerprint(print))
        .then(|| format!("{key_type} {print} {host}\n"))
}

/// A regular file of `uid` that others cannot write to.
pub(crate) fn own_regular_file(meta: &Metadata, uid: u32) -> bool {
    meta.is_file() && meta.uid() == uid && meta.mode() & 0o022 == 0
}

/// The file of the runtime directory of `uid`, open for appending. Never made here, no link followed, and no wait.
fn open_for_append(path: &Path, uid: u32) -> Result<File, Skip> {
    let runtime = path
        .parent()
        .filter(|_| path.is_absolute() && path.file_name() == Some(OsStr::new(FILE_NAME)))
        .filter(|dir| {
            dir.file_name()
                .and_then(OsStr::to_str)
                .is_some_and(|name| is_runtime_name(name, uid))
        })
        .ok_or(Skip::Path)?;
    open_dir(runtime, uid).map_err(|_| Skip::Path)?;
    let file = OpenOptions::new()
        .append(true)
        .custom_flags(OPEN_FLAGS)
        .open(path)
        .map_err(|_| Skip::Open)?;
    match file.metadata() {
        Ok(meta) if own_regular_file(&meta, uid) => Ok(file),
        _ => Err(Skip::Path),
    }
}

/// One write of the whole line, when the file has room for it.
fn append_line(out: &mut impl Write, size: u64, line: &str) -> Result<(), Skip> {
    let len = u64::try_from(line.len()).unwrap_or(u64::MAX);
    if size.saturating_add(len) > FILE_MAX {
        return Err(Skip::Full);
    }
    out.write_all(line.as_bytes()).map_err(|_| Skip::Write)
}

/// One line of the file: type, fingerprint, host; or `None` when it is not what the helper writes.
fn parse_line(line: &[u8]) -> Option<(&str, &str, &str)> {
    let mut parts = std::str::from_utf8(line).ok()?.split(' ');
    let (key_type, print, host) = (parts.next()?, parts.next()?, parts.next()?);
    (parts.next().is_none() && is_type(key_type) && is_fingerprint(print) && is_host(host))
        .then_some((key_type, print, host))
}

/// The key that `ssh` was offered for `target`: the last line of the file for it. The last, because a later
/// connection is the one that `ssh` went on with. `None` when the file is not there, is not ours, is too large, or has
/// no line for the target. A line that is cut (no line end) or joined with junk is not read.
pub fn offered(file: &Path, target: &Target) -> Option<Offered> {
    offered_as(file, target, sys::geteuid())
}

fn offered_as(file: &Path, target: &Target, uid: u32) -> Option<Offered> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(OPEN_FLAGS)
        .open(file)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !own_regular_file(&meta, uid) {
        return None;
    }
    // At most one byte more than the limit is read, whatever the size of the file.
    let mut bytes = Vec::new();
    file.take(FILE_MAX + 1).read_to_end(&mut bytes).ok()?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > FILE_MAX {
        return None;
    }
    let complete = bytes.iter().rposition(|b| *b == b'\n')?;
    bytes[..complete]
        .split(|b| *b == b'\n')
        .filter_map(parse_line)
        .rfind(|(_, _, host)| target.matches(host))
        .map(|(key_type, print, _)| Offered {
            key_type: base_type(key_type),
            fingerprint: print.to_string(),
        })
}

#[cfg(test)]
mod tests;
