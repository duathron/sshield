//! The host key and the case around the login: what `ssh` is given before it logs in (the helper that reads the key it was
//! offered), and what the tool does with that key after the login (compare it with the case, say what changed, ask,
//! remember it).
//!
//! The tool only looks. `ssh` decides about the key as it always did, and `known_hosts` is never touched. Whatever goes
//! wrong here, the key counts as unknown and the session goes on; only a "no" of the user ends it.

use std::ffi::{OsStr, OsString};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::case::{self, CaseFile, Cases, Cause, Decision, State};
use crate::hostkey::{self, Config, Offered};
use crate::pty::{self, sys};
use crate::record::event::{CaseName, Event, HostKey};
use crate::record::{Recorder, store_dir};

/// `end.reason` of a session that stopped at the question about a key that differs from the remembered one.
pub const KEY_DECLINED: &str = "host key not confirmed";
/// `end.reason` of a session that stopped at the question about a key that belongs to another case.
pub const CASE_DECLINED: &str = "case not confirmed";
/// The end reason when the case changed under the question in every round: nothing was decided again, and the yes of the
/// user covered what was shown, not what was there then.
pub const KEY_MOVED: &str = "case changed during the question, host key not accepted";
/// The longest answer that is read; a longer line is a no.
const ANSWER_MAX: usize = 256;
/// How often the decision is made again when the case changed under an open question.
const ROUNDS: usize = 3;

/// What the login is given, made before it starts.
pub struct Login {
    /// The value of the option `KnownHostsCommand`, when the helper is used.
    option: Option<OsString>,
    /// The file of the helper in the runtime directory.
    file: Option<PathBuf>,
    /// The target of the session, as `ssh -G` says.
    config: Option<Config>,
    /// One line for the receipt: why no key is read.
    notice: Option<String>,
}

impl Login {
    /// `config` is the output of `ssh -G` for the arguments of the user, `version` the line of `ssh -V`, `binary` the
    /// absolute path of this program with every link resolved, `dir` the runtime directory.
    pub fn prepare(
        config: Option<&[u8]>,
        version: Option<&str>,
        binary: Option<&Path>,
        dir: &Path,
    ) -> Login {
        let parsed = config.and_then(hostkey::parse_config);
        let mut login = Login {
            option: None,
            file: None,
            config: parsed.clone(),
            notice: None,
        };
        login.notice = login.arm(version, parsed.as_ref(), binary, dir).err();
        login
    }

    fn arm(
        &mut self,
        version: Option<&str>,
        parsed: Option<&Config>,
        binary: Option<&Path>,
        dir: &Path,
    ) -> Result<(), String> {
        let not_read = |why: &str| format!("host key not read: {why}, the key counts as unknown");
        let parsed =
            parsed.ok_or_else(|| not_read("the configuration of ssh has no host or port"))?;
        // `%f` is the fingerprint in the form of this hash; the tool reads only SHA256.
        if parsed.md5 {
            return Err(not_read("FingerprintHash md5 gives no SHA256 fingerprint"));
        }
        // Before OpenSSH 8.5 the option is unknown, and the login would fail with it.
        if version.is_none() {
            return Err(not_read(
                "the version of ssh could not be read, so it is not known whether it has KnownHostsCommand",
            ));
        }
        if !has_known_hosts_command(version) {
            return Err(not_read(
                "this ssh is not OpenSSH 8.5 or later, it has no KnownHostsCommand",
            ));
        }
        let binary = binary.ok_or_else(|| not_read("the path of this program is not known"))?;
        let file = hostkey::prepare_file(dir)
            .map_err(|_| not_read("its file cannot be made in the runtime directory"))?;
        let option = hostkey::helper_option(binary, &file, parsed).map_err(|why| why.text())?;
        self.file = Some(file);
        self.option = Some(option);
        Ok(())
    }

    /// The value for `-o KnownHostsCommand=`, or nothing when the helper is left out.
    pub fn option(&self) -> Option<&OsStr> {
        self.option.as_deref()
    }

    fn offered(&self) -> Option<Offered> {
        hostkey::offered(self.file.as_deref()?, &self.config.as_ref()?.target)
    }
}

/// Whether the `ssh` of this version line (`OpenSSH_9.9p1, ...`) has the option `KnownHostsCommand` (8.5 and later). A
/// line that is not from OpenSSH, or not there, says no: the option is then not given.
fn has_known_hosts_command(version: Option<&str>) -> bool {
    let Some(numbers) = version.and_then(|line| line.strip_prefix("OpenSSH_")) else {
        return false;
    };
    let mut parts = numbers.split(|c: char| !c.is_ascii_digit());
    let mut next = || parts.next().and_then(|n| n.parse::<u32>().ok());
    matches!((next(), next()), (Some(major), Some(minor)) if (major, minor) >= (8, 5))
}

/// This program, as a path that `ssh` can start: absolute, links resolved.
pub fn own_binary() -> Option<PathBuf> {
    std::env::current_exe().ok()?.canonicalize().ok()
}

/// The store of the records, where the cases are (`None` when the home directory is not known).
pub fn store_from_env() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|home| home.is_absolute())?;
    Some(store_dir(
        &home,
        std::env::var_os("XDG_DATA_HOME").as_deref(),
    ))
}

/// What the user sees and answers.
pub trait Console {
    /// A text for the user, on stderr.
    fn tell(&mut self, text: &str);
    /// A question; only a clear yes is `true`.
    fn ask(&mut self, question: &str) -> bool;
}

/// What the check decided.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Done {
    /// The user said no: the reason for the end of the record. The session is not opened.
    pub stop: Option<&'static str>,
    /// A question was asked. The user may have taken long: the shared connection must be looked at again.
    pub asked: bool,
    /// One line for the receipt when no key was read.
    pub note: Option<String>,
}

/// After the login. `succeeded` is false when `ssh` ended with an error: then only the explanation is given (and the
/// event written), nothing is asked and nothing is remembered. `recorder` is `None` with `--no-record`: the explanation
/// and the questions remain, the event and the entry in the case do not. `store` is the store of the records.
pub fn after(
    login: &Login,
    case: &CaseName,
    store: Option<&Path>,
    mut recorder: Option<&mut Recorder>,
    succeeded: bool,
    console: &mut dyn Console,
) -> Done {
    let offered = login.offered();
    let name = login
        .config
        .as_ref()
        .map_or_else(String::new, |config| config.target.name());
    let mut done = Done::default();
    if offered.is_none() && login.notice.is_none() && succeeded {
        done.note = Some(
            "host key not read: ssh gave the helper none, the key counts as unknown".to_string(),
        );
    }
    done.note = done.note.or_else(|| login.notice.clone());
    if offered.is_some() && store.is_none() {
        done.note = Some(
            "host key read but not compared: the home directory is not known, so there is no case"
                .to_string(),
        );
    }
    let cases = store.map(Cases::new);
    // The decision is made again, from the fresh file, when another session changed the case while a question was
    // open (`Moved`); after `ROUNDS` such rounds the key counts as not confirmed, so that no session opens on a key that
    // the user did not say yes to.
    for round in 0..ROUNDS {
        let (this, others) = match (&cases, &offered) {
            (Some(cases), Some(_)) => compare_with(cases, case, console),
            _ => (None, Default::default()),
        };
        // A case file that cannot be used means no comparison: the key counts as unknown, and nothing is remembered.
        let decision = match (&this, &offered) {
            (Some(file), Some(_)) => case::decide(file, &others, &name, offered.as_ref()),
            _ => Decision {
                state: State::Unknown,
                elsewhere: Vec::new(),
            },
        };
        // A login that failed and showed no key has nothing to record.
        if let Some(recorder) = recorder.as_deref_mut()
            && (succeeded || offered.is_some())
        {
            let at = recorder.now();
            recorder.event(
                Event::HostKey(HostKey {
                    key_type: offered.as_ref().map(|o| o.key_type.clone()),
                    fingerprint: offered.as_ref().map(|o| o.fingerprint.clone()),
                    state: decision.state.as_str().to_string(),
                }),
                at,
            );
        }
        let Some(offered) = offered.as_ref() else {
            return done;
        };
        if let Some(text) = case::explanation(&name, &decision, offered) {
            console.tell(&text);
        }
        let Some(this) = this.filter(|_| succeeded) else {
            return done;
        };
        let differs = matches!(
            decision.state,
            State::Changed { .. } | State::OtherType { .. }
        );
        if differs {
            done.asked = true;
            if !console.ask("Continue? [y/N] ") {
                done.stop = Some(KEY_DECLINED);
                return done;
            }
        }
        if let Some(question) = case::binding_question(&name, &decision, case) {
            done.asked = true;
            if !console.ask(&format!("{question} ")) {
                done.stop = Some(CASE_DECLINED);
                return done;
            }
        }
        let (true, Some(cases)) = (recorder.is_some(), &cases) else {
            return done;
        };
        let shown = case::shown(&this, &name);
        match cases.learn_as(case, &name, offered, SystemTime::now(), differs, &shown) {
            Ok(_) => return done,
            Err(error) if error.cause == Cause::Moved && round + 1 == ROUNDS => {
                console.tell(&format!(
                    "shld: case {case} changed again while the question was open; the key is not accepted"
                ));
            }
            Err(error) => {
                console.tell(&error.to_string());
                if error.cause != Cause::Moved {
                    return done;
                }
            }
        }
    }
    done.stop = Some(KEY_MOVED);
    done
}

/// The case of the session and the other cases. The first is `None` when its file cannot be used (said on the console).
fn compare_with(
    cases: &Cases,
    case: &CaseName,
    console: &mut dyn Console,
) -> (Option<CaseFile>, Vec<case::OtherCase>) {
    let this = match cases.read(case) {
        Ok(file) => Some(file.unwrap_or_else(CaseFile::empty)),
        Err(error) => {
            console.tell(&error.to_string());
            None
        }
    };
    if this.is_none() {
        return (None, Vec::new());
    }
    let others = cases.read_others(case);
    for note in &others.notes {
        console.tell(note);
    }
    (this, others.cases)
}

/// The real console: texts on stderr, answers from the terminal as it is at a login.
pub struct Terminal;

impl Console for Terminal {
    fn tell(&mut self, text: &str) {
        let _ = writeln!(std::io::stderr(), "{text}");
    }

    fn ask(&mut self, question: &str) -> bool {
        if !std::io::stdin().is_terminal() {
            self.tell("shld: there is no terminal to answer on, counted as no");
            return false;
        }
        // An answer is typed after the question, never before it.
        let _ = sys::flush_input(sys::STDIN);
        let mut err = std::io::stderr();
        let _ = err.write_all(question.as_bytes());
        let _ = err.flush();
        let line = read_line(next_byte);
        if line.is_none() {
            let _ = err.write_all(b"\n");
        }
        line.is_some_and(|line| is_yes(&line))
    }
}

/// How long the wait for the terminal lasts before the tool looks at its signals again.
const LOOK_EVERY_MS: i32 = 100;

/// One byte from the terminal, read alone so that nothing typed ahead is taken. `None` at the end of the input, at an
/// error and when the tool was asked to end (Ctrl-C). A stop by Ctrl-Z and the continue after it go on with the read. A
/// signal that comes between the look and the wait is seen at the next look, at most `LOOK_EVERY_MS` later.
fn next_byte() -> Option<u8> {
    let mut byte = [0u8; 1];
    loop {
        if pty::killed().is_some() {
            return None;
        }
        // Wait first, and read only when there is something to read: a read that blocks would not see a signal that
        // came after the look above.
        let mut wait = [sys::interest(sys::STDIN, libc::POLLIN)];
        match sys::poll(&mut wait, LOOK_EVERY_MS) {
            Ok(0) => {}
            Ok(_) => match sys::read_once(sys::STDIN, &mut byte) {
                Ok(Some(1)) => return Some(byte[0]),
                Ok(Some(_)) | Err(_) => return None,
                Ok(None) => {}
            },
            Err(_) => return None,
        }
    }
}

/// The line up to the line end (Enter is `\n`, or `\r` on a terminal that is not in line mode). `None` when the input
/// ends before that, or the line is longer than `ANSWER_MAX`: then the rest of that line is read and thrown away, so
/// that it does not reach the shell. Lines after it stay, as with `ssh`.
fn read_line(mut next: impl FnMut() -> Option<u8>) -> Option<Vec<u8>> {
    let mut line = Vec::new();
    let mut too_long = false;
    loop {
        match next()? {
            b'\n' | b'\r' => return (!too_long).then_some(line),
            byte if line.len() < ANSWER_MAX => line.push(byte),
            _ => too_long = true,
        }
    }
}

/// Only `y` and `yes`, in any case, blanks around them allowed.
fn is_yes(line: &[u8]) -> bool {
    let text = line.trim_ascii();
    text.eq_ignore_ascii_case(b"y") || text.eq_ignore_ascii_case(b"yes")
}

#[cfg(test)]
mod tests;
