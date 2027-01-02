//! The cases and `case.json`.
//!
//! A case remembers the host keys of its hosts in `<store>/cases/<case>/case.json`: for each host and key type the
//! fingerprint and when it was first and last seen. The file is read with the same care as the files of a session (no
//! link, own user, others cannot write, a size limit) and written atomically under a lock. A file that cannot be
//! used is never overwritten: the user gets a message and the session goes on. The file of another case never stops a
//! session.
//!
//! A key is learned only by `Cases::learn`, which the tool calls after a login that succeeded, and, for a key that
//! differs from the one the case remembers, after the user said yes. `decide` is the one place that turns what is known
//! and what was offered into a decision.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::hostkey::{Offered, base_type, is_fingerprint, is_host, is_type, own_regular_file};
use crate::pty::sys;
use crate::record::event::{CaseName, Stamp};
use crate::record::verify::{open_dir, open_file};
use crate::record::{hex, new_file};
use crate::runtime_dir::random_bytes;
use crate::text::{Lines, sanitize};

/// The name of the file in the folder of a case.
pub const FILE_NAME: &str = "case.json";
/// The file that two sessions of one case lock while they change `case.json`.
const LOCK_NAME: &str = "case.lock";
/// The size of `case.json` at most (the limit of a state of the record format).
const FILE_MAX: u64 = 1 << 20;
/// Other cases that are looked at (for the question which case a host belongs to), and the bytes that are read of them.
const OTHERS_MAX: usize = 1000;
const OTHERS_BYTES_MAX: u64 = 16 << 20;
/// How long a session waits for the lock of a case. The keys are stored after the login, so a wait costs nothing in it.
const LOCK_WAIT: Duration = Duration::from_secs(5);
const LOCK_POLL: Duration = Duration::from_millis(10);
const VERSION: u32 = 1;

/// When a key of a host was first and last seen in the case (`Stamp` text: UTC, milliseconds).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seen {
    pub fingerprint: String,
    pub first_seen: String,
    pub last_seen: String,
}

/// The content of `case.json`: host, then key type (a certificate counts as its base type), then what was seen. A file
/// with a field that this tool does not know is refused, so that a newer file is never written back without it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseFile {
    v: u32,
    pub hosts: BTreeMap<String, BTreeMap<String, Seen>>,
}

impl CaseFile {
    pub fn empty() -> CaseFile {
        CaseFile {
            v: VERSION,
            hosts: BTreeMap::new(),
        }
    }

    /// The file as it is read: `Err` is why it cannot be used, a fixed text (nothing of the file is in it).
    fn parse(bytes: &[u8]) -> Result<CaseFile, &'static str> {
        let file: CaseFile = serde_json::from_slice(bytes)
            .map_err(|_| "it is not a case file of this version of the tool")?;
        let fits = file.v == VERSION
            && file.hosts.iter().all(|(host, types)| {
                is_host(host)
                    && types.iter().all(|(key_type, seen)| {
                        is_type(key_type)
                            && base_type(key_type) == *key_type
                            && is_fingerprint(&seen.fingerprint)
                            && Stamp::parse(&seen.first_seen).is_some()
                            && Stamp::parse(&seen.last_seen).is_some()
                    })
            });
        if fits {
            Ok(file)
        } else {
            Err("it holds an entry that is not what this tool writes")
        }
    }
}

/// A case other than the one of the session, as far as it could be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtherCase {
    pub name: String,
    pub file: CaseFile,
}

/// The other cases, and one line for each place that was skipped (for the user; never a reason to stop).
#[derive(Debug, Default)]
pub struct Others {
    pub cases: Vec<OtherCase>,
    pub notes: Vec<String>,
}

/// What the case knows of the host and the offered key. The names are the `state` of the event `hostkey`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// The case remembers this key (same type, same fingerprint).
    Known,
    /// The case remembers no key of this host.
    New,
    /// The case remembers another key of the same type: what it remembers, and when it was last seen.
    Changed {
        fingerprint: String,
        last_seen: Stamp,
    },
    /// The case remembers keys of this host, but none of this type: the types it remembers.
    OtherType { known: Vec<String> },
    /// No key was offered (the helper was left out, or did not run).
    Unknown,
}

impl State {
    pub fn as_str(&self) -> &'static str {
        match self {
            State::Known => "known",
            State::New => "new",
            State::Changed { .. } => "changed",
            State::OtherType { .. } => "other_type",
            State::Unknown => "unknown",
        }
    }
}

/// Another case that holds the key that is offered, and the name of the host under which it holds it there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Elsewhere {
    pub case: String,
    pub host: String,
}

/// The decision about a key: what the case knows, and which other cases (not `default`) hold this very key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub state: State,
    /// In order of the names of the cases. Empty for a key that the case knows and for an unknown key.
    pub elsewhere: Vec<Elsewhere>,
}

fn entry<'a>(file: &'a CaseFile, host: &str, key_type: &str) -> Option<&'a Seen> {
    file.hosts.get(host)?.get(key_type)
}

/// The one decision. `host` is the name of the target (`hostkey::Target::name`), the key is what `ssh` was offered, or
/// `None`. The case `default` never binds (its entries are not looked at), and a key that is not known never binds.
pub fn decide(
    this: &CaseFile,
    others: &[OtherCase],
    host: &str,
    offered: Option<&Offered>,
) -> Decision {
    let Some(offered) = offered else {
        return Decision {
            state: State::Unknown,
            elsewhere: Vec::new(),
        };
    };
    let host = host.to_ascii_lowercase();
    let state = match entry(this, &host, &offered.key_type) {
        Some(seen) if seen.fingerprint == offered.fingerprint => State::Known,
        Some(seen) => State::Changed {
            fingerprint: seen.fingerprint.clone(),
            last_seen: Stamp::parse(&seen.last_seen).unwrap_or(Stamp::from(UNIX_EPOCH)),
        },
        None => match this.hosts.get(&host).filter(|types| !types.is_empty()) {
            Some(types) => State::OtherType {
                known: types.keys().cloned().collect(),
            },
            None => State::New,
        },
    };
    let mut elsewhere: Vec<Elsewhere> = if state == State::Known {
        Vec::new()
    } else {
        others
            .iter()
            .filter(|case| case.name != CaseName::DEFAULT)
            .filter_map(|case| {
                holder(&case.file, &host, offered).map(|held| Elsewhere {
                    case: case.name.clone(),
                    host: held.to_string(),
                })
            })
            .collect()
    };
    elsewhere.sort_by(|a, b| a.case.cmp(&b.case));
    Decision { state, elsewhere }
}

/// The keys of a host as a decision sees them: key type and fingerprint. What a yes of the user covers.
pub type Shown = BTreeMap<String, String>;

/// The yes of the user (or none) and what it covers: `None` is no comparison with what was shown.
#[derive(Clone, Copy)]
struct Answer<'a> {
    confirmed: bool,
    shown: Option<&'a Shown>,
}

pub fn shown(file: &CaseFile, host: &str) -> Shown {
    file.hosts
        .get(&host.to_ascii_lowercase())
        .map(|types| {
            types
                .iter()
                .map(|(key_type, seen)| (key_type.clone(), seen.fingerprint.clone()))
                .collect()
        })
        .unwrap_or_default()
}

/// The name under which the case holds this key (same type, same fingerprint): `host` if the case holds it under that
/// name, else the first name in order. The key belongs to the case whatever the host is called.
fn holder<'a>(file: &'a CaseFile, host: &str, offered: &Offered) -> Option<&'a str> {
    let holds = |types: &BTreeMap<String, Seen>| {
        types
            .get(&offered.key_type)
            .is_some_and(|seen| seen.fingerprint == offered.fingerprint)
    };
    file.hosts
        .get_key_value(host)
        .filter(|(_, types)| holds(types))
        .or_else(|| file.hosts.iter().find(|(_, types)| holds(types)))
        .map(|(name, _)| name.as_str())
}

/// Why a case could not be read or written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cause {
    /// The file or the folder exists but cannot be used. It is never overwritten.
    Broken(String),
    /// A key that differs from the remembered one, and no yes.
    NotConfirmed,
    /// The file holds something else than what the user was shown (another session wrote meanwhile): the yes does not
    /// cover it, and the key is decided again.
    Moved,
    /// Another session holds the lock for longer than the wait.
    Busy,
    /// The file would pass its size limit.
    TooLarge,
    /// Anything else that went wrong with the folder, the lock or the write.
    Write(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseError {
    pub case: String,
    pub cause: Cause,
}

impl fmt::Display for CaseError {
    /// One line for the user, made safe (the reason can hold text of the file system).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let case = &self.case;
        let text = match &self.cause {
            Cause::Broken(why) => {
                format!(
                    "shld: {FILE_NAME} of case {case} cannot be used: {why}; it is left as it is"
                )
            }
            Cause::NotConfirmed => format!(
                "shld: a changed key is not stored in case {case} without a yes ({FILE_NAME} is not changed)"
            ),
            Cause::Moved => format!(
                "shld: case {case} changed while the question was open; the key is decided again"
            ),
            Cause::Busy => format!(
                "shld: {FILE_NAME} of case {case} is in use by another session; the key is not stored"
            ),
            Cause::TooLarge => {
                format!("shld: {FILE_NAME} of case {case} is full; the key is not stored")
            }
            Cause::Write(why) => {
                format!(
                    "shld: {FILE_NAME} of case {case} cannot be written: {why}; it is left as it is"
                )
            }
        };
        f.write_str(&sanitize(&text, Lines::One))
    }
}

/// What `learn` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Learned {
    /// A host or a key type that the case did not have.
    Added,
    /// The same key: only the time it was last seen moved.
    Refreshed,
    /// Another key of the same type took the place of the remembered one.
    Replaced,
}

/// The files of the cases of one store.
pub struct Cases {
    /// `<store>/cases`.
    root: PathBuf,
    uid: u32,
}

/// Why a file cannot be opened, as a text that has nothing of the file in it.
fn why_file(error: &io::Error) -> String {
    match (error.raw_os_error(), error.kind()) {
        (Some(libc::ELOOP), _) => "it is a symbolic link",
        (_, io::ErrorKind::InvalidData) => {
            "it is not a regular file of this user, or others can write to it"
        }
        (_, io::ErrorKind::PermissionDenied) => "this user may not read it",
        _ => "it cannot be opened",
    }
    .to_string()
}

fn why_folder(error: &io::Error) -> String {
    match (error.raw_os_error(), error.kind()) {
        (_, io::ErrorKind::InvalidData) => {
            "its folder is not a folder of this user, or others can write to it"
        }
        _ => "its folder is a link, is not a folder or cannot be opened",
    }
    .to_string()
}

impl Cases {
    /// The cases of `store` (`record::store_dir`), as the user of this process.
    pub fn new(store: &Path) -> Cases {
        Cases {
            root: store.join("cases"),
            uid: sys::geteuid(),
        }
    }

    /// As another user: what every file must belong to (tests).
    #[cfg(test)]
    fn as_user(store: &Path, uid: u32) -> Cases {
        Cases {
            root: store.join("cases"),
            uid,
        }
    }

    fn broken(case: &CaseName, why: impl Into<String>) -> CaseError {
        CaseError {
            case: case.to_string(),
            cause: Cause::Broken(why.into()),
        }
    }

    /// `case.json` of the folder that is held open: `None` when there is no file. The size is that of the file.
    fn read_in(&self, dir: &File, case: &CaseName) -> Result<Option<(CaseFile, u64)>, CaseError> {
        let file = match open_file(dir, c"case.json", self.uid) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(Cases::broken(case, why_file(&e))),
        };
        let len = file
            .metadata()
            .map_err(|e| Cases::broken(case, why_file(&e)))?
            .len();
        if len > FILE_MAX {
            return Err(Cases::broken(case, "it is larger than 1 MiB"));
        }
        let mut bytes = Vec::new();
        file.take(FILE_MAX + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| Cases::broken(case, why_file(&e)))?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > FILE_MAX {
            return Err(Cases::broken(case, "it is larger than 1 MiB"));
        }
        CaseFile::parse(&bytes)
            .map(|file| Some((file, len)))
            .map_err(|why| Cases::broken(case, why))
    }

    /// What the case remembers. `Ok(None)`: nothing (no folder, no file). `Err`: the file cannot be used.
    pub fn read(&self, case: &CaseName) -> Result<Option<CaseFile>, CaseError> {
        let dir = match open_dir(&self.root.join(case.as_str()), self.uid) {
            Ok(dir) => dir,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(Cases::broken(case, why_folder(&e))),
        };
        Ok(self.read_in(&dir, case)?.map(|(file, _)| file))
    }

    /// The cases other than `except` and `default`, with the notes for those that were skipped. At most 1000 folders
    /// and 16 MiB are looked at. A file of another case that is broken never stops the session.
    pub fn read_others(&self, except: &CaseName) -> Others {
        let mut out = Others::default();
        let entries = match fs::read_dir(&self.root) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return out,
            Err(_) => {
                out.notes
                    .push("shld: the folder of the cases cannot be read".to_string());
                return out;
            }
        };
        let mut names: Vec<String> = entries
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| CaseName::new(name).is_some())
            .filter(|name| name != except.as_str() && name != CaseName::DEFAULT)
            .collect();
        names.sort();
        self.read_named(&names, out)
    }

    /// The cases of these folders, added to `out`. A folder that is gone by now (another session, a clean-up) is not
    /// a case any more and says nothing.
    fn read_named(&self, names: &[String], mut out: Others) -> Others {
        let mut total = 0u64;
        for (at, name) in names.iter().enumerate() {
            if at >= OTHERS_MAX {
                out.notes.push(format!(
                    "shld: more than {OTHERS_MAX} cases: the rest is not looked at"
                ));
                break;
            }
            let Some(case) = CaseName::new(name) else {
                continue;
            };
            let read = match open_dir(&self.root.join(name), self.uid) {
                Ok(dir) => self.read_in(&dir, &case),
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => Err(Cases::broken(&case, why_folder(&e))),
            };
            match read {
                Ok(None) => {}
                Ok(Some((file, len))) => {
                    total += len;
                    if total > OTHERS_BYTES_MAX {
                        out.notes.push(
                            "shld: the other cases are read up to 16 MiB: the rest is not looked at"
                                .to_string(),
                        );
                        break;
                    }
                    out.cases.push(OtherCase {
                        name: name.clone(),
                        file,
                    });
                }
                Err(CaseError {
                    cause: Cause::Broken(why),
                    ..
                }) => out.notes.push(sanitize(
                    &format!("shld: {FILE_NAME} of case {name} is skipped: {why}"),
                    Lines::One,
                )),
                Err(_) => {}
            }
        }
        out
    }

    /// Remember the key of a host. Call it only after a login that succeeded. `confirmed` is the yes of the user to
    /// the question about a key that differs from the remembered one (a changed key, a key of another type): without
    /// it such a key is refused and nothing is written. `shown` is what the decision saw of this host: a yes covers
    /// only that. When the file holds something else under the lock (another session wrote meanwhile), nothing is
    /// written and the answer is `Moved`; the same key already there is only refreshed. A file that cannot be used is
    /// never overwritten.
    pub fn learn_as(
        &self,
        case: &CaseName,
        host: &str,
        key: &Offered,
        now: SystemTime,
        confirmed: bool,
        shown: &Shown,
    ) -> Result<Learned, CaseError> {
        self.learn_in(
            case,
            host,
            key,
            now,
            Answer {
                confirmed,
                shown: Some(shown),
            },
            LOCK_WAIT,
        )
    }

    /// `learn_as` for a file that nobody else writes to (tests): no comparison with what was shown.
    #[cfg(test)]
    pub fn learn(
        &self,
        case: &CaseName,
        host: &str,
        key: &Offered,
        now: SystemTime,
        confirmed: bool,
    ) -> Result<Learned, CaseError> {
        self.learn_in(
            case,
            host,
            key,
            now,
            Answer {
                confirmed,
                shown: None,
            },
            LOCK_WAIT,
        )
    }

    fn learn_in(
        &self,
        case: &CaseName,
        host: &str,
        key: &Offered,
        now: SystemTime,
        answer: Answer<'_>,
        wait: Duration,
    ) -> Result<Learned, CaseError> {
        let Answer { confirmed, shown } = answer;
        let fail = |cause: Cause| CaseError {
            case: case.to_string(),
            cause,
        };
        let host = host.to_ascii_lowercase();
        // Only what can be read back again is written.
        if !(is_host(&host)
            && is_type(&key.key_type)
            && base_type(&key.key_type) == key.key_type
            && is_fingerprint(&key.fingerprint))
        {
            return Err(fail(Cause::Write(
                "the key is not in a form that can be stored".to_string(),
            )));
        }
        let folder = self.root.join(case.as_str());
        let dir = match open_dir(&folder, self.uid) {
            Ok(dir) => dir,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(fail(Cause::Write(
                    "the folder of the case is missing".to_string(),
                )));
            }
            Err(e) => return Err(Cases::broken(case, why_folder(&e))),
        };
        let _lock = lock(&folder, self.uid, wait).map_err(fail)?;
        let mut file = self
            .read_in(&dir, case)?
            .map_or_else(CaseFile::empty, |(file, _)| file);
        let same_key = entry(&file, &host, &key.key_type)
            .is_some_and(|seen| seen.fingerprint == key.fingerprint);
        if !same_key && shown.is_some_and(|shown| *shown != self::shown(&file, &host)) {
            return Err(fail(Cause::Moved));
        }
        pause();
        let stamp = Stamp::from(now).text();
        let types = file.hosts.entry(host).or_default();
        let learned = match types.get_mut(&key.key_type) {
            Some(seen) if seen.fingerprint == key.fingerprint => {
                seen.last_seen = stamp;
                Learned::Refreshed
            }
            known => {
                let replaces = known.is_some();
                if !(confirmed || (!replaces && types.is_empty())) {
                    return Err(fail(Cause::NotConfirmed));
                }
                types.insert(
                    key.key_type.clone(),
                    Seen {
                        fingerprint: key.fingerprint.clone(),
                        first_seen: stamp.clone(),
                        last_seen: stamp,
                    },
                );
                if replaces {
                    Learned::Replaced
                } else {
                    Learned::Added
                }
            }
        };
        let mut bytes = serde_json::to_vec_pretty(&file)
            .map_err(|_| fail(Cause::Write("not storable".into())))?;
        bytes.push(b'\n');
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > FILE_MAX {
            return Err(fail(Cause::TooLarge));
        }
        replace(&folder, &dir, &bytes).map_err(|e| {
            fail(Cause::Write(match e.raw_os_error() {
                Some(libc::ENOSPC) => "the disk is full".to_string(),
                _ => "the file could not be replaced".to_string(),
            }))
        })?;
        Ok(learned)
    }
}

/// The lock of a case: one file in its folder, held with `flock` while `case.json` is read and replaced, so that two
/// sessions of one case never lose an entry. The file is opened without following a link and without waiting for a pipe.
/// A lock that another session holds is waited for `wait`, then it is `Busy`.
fn lock(folder: &Path, uid: u32, wait: Duration) -> Result<Option<File>, Cause> {
    // Separate bits: `|` and `^` of the two flags below give the same value.
    const _: () = assert!(libc::O_NOFOLLOW & libc::O_NONBLOCK == 0);
    if skip_lock() {
        return Ok(None);
    }
    let unusable = || Cause::Write("the lock file cannot be used".to_string());
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(folder.join(LOCK_NAME))
        .map_err(|_| unusable())?;
    match file.metadata() {
        Ok(meta) if own_regular_file(&meta, uid) => {}
        _ => return Err(unusable()),
    }
    let started = Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(Some(file)),
            Err(TryLockError::WouldBlock) if started.elapsed() < wait => {
                std::thread::sleep(LOCK_POLL)
            }
            Err(TryLockError::WouldBlock) => return Err(Cause::Busy),
            Err(TryLockError::Error(_)) => return Err(unusable()),
        }
    }
}

/// `case.json` replaced at once: the bytes go to a new file next to it (exclusive, mode 0600), which is synced and
/// renamed over it. A failure leaves `case.json` as it was; the new file is removed.
fn replace(folder: &Path, dir: &File, bytes: &[u8]) -> io::Result<()> {
    let temp = folder.join(format!("{FILE_NAME}.{}.tmp", hex(&random_bytes::<4>()?)));
    let done = new_file(&temp).and_then(|mut file| {
        put(&mut file, bytes)?;
        file.sync_all()?;
        fs::rename(&temp, folder.join(FILE_NAME))
    });
    if done.is_err() {
        let _ = fs::remove_file(&temp);
    }
    // The rename is done; a failed sync of the folder is not a reason to report that it was not.
    let _ = dir.sync_all();
    done
}

fn put(file: &mut File, bytes: &[u8]) -> io::Result<()> {
    if disk_full() {
        return Err(io::Error::from_raw_os_error(libc::ENOSPC));
    }
    file.write_all(bytes)
}

// The seams of the tests: a full disk, and the two processes of the race test (no lock; a pause between the read and the
// write so that the race is certain). In the program they are constants.
#[cfg(test)]
thread_local! {
    static DISK_FULL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn disk_full() -> bool {
    DISK_FULL.get()
}

#[cfg(not(test))]
fn disk_full() -> bool {
    false
}

#[cfg(test)]
fn skip_lock() -> bool {
    std::env::var_os("SHLD_CASE_NO_LOCK").is_some()
}

#[cfg(not(test))]
fn skip_lock() -> bool {
    false
}

#[cfg(test)]
fn pause() {
    if std::env::var_os("SHLD_CASE_SLOW").is_some() {
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(not(test))]
fn pause() {}

// --- the texts

fn one(text: &str) -> String {
    sanitize(text, Lines::One)
}

/// `2026-12-27 10:15 UTC`.
fn minute(stamp: Stamp) -> String {
    let text = stamp.text();
    format!("{} UTC", text.get(..16).unwrap_or(&text).replace('T', " "))
}

/// What the tool says about a key that differs from what the case remembers (§ the changed key), or `None` when the
/// decision needs no explanation. Lines are joined with line breaks; everything from the host or the file is made safe.
/// It never suggests to switch a check off and never touches `known_hosts`.
pub fn explanation(host: &str, decision: &Decision, offered: &Offered) -> Option<String> {
    let (host, kind, print) = (one(host), one(&offered.key_type), one(&offered.fingerprint));
    let pad = "      ";
    let lines = match &decision.state {
        State::Changed {
            fingerprint,
            last_seen,
        } => vec![
            format!("shld  the host key of {host} changed"),
            format!(
                "{pad}seen until   {}  {kind} {}",
                minute(*last_seen),
                one(fingerprint)
            ),
            format!("{pad}offered now                        {kind} {print}"),
            format!(
                "{pad}Normal after a reinstall or a planned key change. It looks the same when someone sits between you and the host."
            ),
            format!(
                "{pad}Get the new fingerprint from the system owner on another channel first. SSHield does not touch known_hosts."
            ),
        ],
        State::OtherType { known } => vec![
            format!("shld  {host} offers a key of another type than this case remembers"),
            format!("{pad}offered now  {kind} {print}"),
            format!(
                "{pad}remembered   {}",
                known.iter().map(|t| one(t)).collect::<Vec<_>>().join(", ")
            ),
            format!(
                "{pad}A host can have more than one key. If you did not expect this, get the fingerprint from the system owner on another channel first. SSHield does not touch known_hosts."
            ),
        ],
        State::Known | State::New | State::Unknown => return None,
    };
    Some(lines.join("\n"))
}

/// The question when the key belongs to another case: `web01 belongs to case acme-0142. Continue in case beta? [y/N]`.
/// When the other case knows the key under another name it says both: `10.0.0.5 has the host key of web01 in case
/// acme-0142. Continue in case beta? [y/N]`. `None` when it belongs to no other case. With several cases the first (in
/// order) is named.
pub fn binding_question(host: &str, decision: &Decision, case: &CaseName) -> Option<String> {
    let other = decision.elsewhere.first()?;
    let (name, held) = (&other.case, &other.host);
    let text = if held.eq_ignore_ascii_case(host) {
        format!("{host} belongs to case {name}. Continue in case {case}? [y/N]")
    } else {
        format!("{host} has the host key of {held} in case {name}. Continue in case {case}? [y/N]")
    };
    Some(one(&text))
}

#[cfg(test)]
mod tests;
