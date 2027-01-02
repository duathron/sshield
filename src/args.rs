//! How `shld` reads its command line: like OpenSSH. Pure logic, no system calls.
//!
//! `parse` decides, from the arguments alone, whether this is a session of our own or `ssh` unchanged (group 1 of the
//! rules). A session is then checked once more against the output of `ssh -G` (group 2, `read_config`), which only the
//! caller can obtain.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;

use crate::bootstrap::{Modes, tmux_name};
use crate::record::event::CaseName;

/// What to do with a command line.
#[derive(Debug, PartialEq, Eq)]
pub enum Plan {
    /// Print the version of the tool.
    Version,
    /// Print this text on stderr and end with status 2.
    Usage(String),
    /// Become `ssh` with the arguments of `passthrough_args`.
    PassThrough,
    /// An interactive session of our own.
    Session(Request),
    /// `shld ls [--case NAME]`: the sessions of the store, oldest first.
    List { case: Option<CaseName> },
    /// `shld verify SESSION`: check one record. The word is not looked at here (a name, a beginning of one, `last`).
    Verify { session: OsString },
}

/// The arguments of a session.
#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    /// The options for `ssh` in the order the user gave them, also those after the host; without the host, without `--`.
    pub ssh_args: Vec<OsString>,
    pub host: OsString,
    /// The own options `--ir`, `--no-history` and `--tmux`.
    pub modes: Modes,
    /// Whether the session is recorded (not with `--no-record`).
    pub record: bool,
    /// The case the record belongs to (`--case`, else `default`).
    pub case: CaseName,
}

/// What the output of `ssh -G` says about a session (the tests read it; the session reads `config_verdict`).
#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    PassThrough,
    /// Stay in the session; `escape` is the escape character of `ssh` (`None`: switched off).
    Session {
        escape: Option<u8>,
    },
}

/// Options of `ssh` with a value, and without one. The value is the rest of the word or, when nothing follows the letter,
/// the next word, whatever that looks like. `lab/tests/test_ssh_options.py` checks both against the installed `ssh`.
pub const WITH_VALUE: &str = "BbcDEeFIiJLlmOoPpQRSWw";
pub const WITHOUT_VALUE: &str = "46AaCfGgKkMNnqsTtVvXxYy";

/// Options that make `ssh` run as it is: no session of our own can follow them.
const PASS_THROUGH_OPTIONS: &str = "fGMNnOQSsTVW";
/// Own options that are not built yet.
const NOT_YET_OPTIONS: [&str; 3] = ["--facts", "--no-facts", "--no-filter"];
/// What these own options ask of the host: a session that stays with the user, which `ssh` run as it is cannot give.
const NEEDS_SESSION: &str =
    "an interactive session on a terminal, and this command line runs plain ssh";
const SUBCOMMANDS: [&str; 8] = [
    "get", "put", "facts", "diff", "note", "out", "play", "report",
];

const USAGE: &str = "usage: shld [options] [user@]host [command]";
const HOST_MESSAGE: &str = "shld: this host name is not supported in a session, use --plain";

/// What the arguments hold, read once. The decisions are in `parse` and `passthrough_args`.
#[derive(Default)]
struct Scan {
    ssh_args: Vec<OsString>,
    host: Option<OsString>,
    command: bool,
    /// An option that `ssh` has to judge: a letter or a long option that is not in the tables, or a missing value.
    unknown: bool,
    /// One of the options in `PASS_THROUGH_OPTIONS`.
    group_1: bool,
    version: bool,
    not_yet: Option<&'static str>,
    /// Places of the own `--plain` in the arguments.
    plain_at: Vec<usize>,
    ir: bool,
    no_history: bool,
    /// The word after `--tmux`; `None` when there was none (`tmux_given` says that the option was there).
    tmux: Option<OsString>,
    tmux_given: bool,
    /// The word after each `--case`; `None` when there was none.
    case: Vec<Option<OsString>>,
    no_record: bool,
}

fn scan(args: &[OsString]) -> Scan {
    let mut s = Scan::default();
    if let Some(name) = args
        .first()
        .and_then(|first| SUBCOMMANDS.iter().find(|n| first == **n))
    {
        s.not_yet = Some(name);
        return s;
    }
    let mut ended = false; // `--` was seen: every word is a word, not an option
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let bytes = arg.as_bytes();
        i += 1;
        if !ended && bytes == b"--" {
            ended = true;
        } else if !ended && bytes.len() > 1 && bytes[0] == b'-' {
            if bytes.starts_with(b"--") {
                i += long_option(&mut s, i - 1, bytes, args.get(i));
            } else {
                let value_next = short_options(&mut s, bytes);
                s.ssh_args.push(arg.clone());
                if value_next {
                    match args.get(i) {
                        Some(value) => s.ssh_args.push(value.clone()),
                        None => s.unknown = true,
                    }
                    i += 1;
                }
            }
        } else if s.host.is_none() {
            s.host = Some(arg.clone());
        } else {
            s.command = true;
            break;
        }
    }
    s
}

/// A `--name` at `at`; `next` is the word after it, if any. Returns how many words after it belong to it.
fn long_option(s: &mut Scan, at: usize, bytes: &[u8], next: Option<&OsString>) -> usize {
    if s.host.is_some() {
        s.unknown = true; // after the host nothing is ours
        return 0;
    }
    if bytes == b"--plain" {
        s.plain_at.push(at);
    } else if bytes == b"--version" {
        s.version = true;
    } else if bytes == b"--ir" {
        s.ir = true;
    } else if bytes == b"--no-history" {
        s.no_history = true;
    } else if bytes == b"--tmux" {
        s.tmux_given = true;
        s.tmux = next.cloned();
        return usize::from(next.is_some());
    } else if bytes == b"--no-record" {
        s.no_record = true;
    } else if bytes == b"--case" {
        s.case.push(next.cloned());
        return usize::from(next.is_some());
    } else if let Some(name) = NOT_YET_OPTIONS.iter().find(|n| n.as_bytes() == bytes) {
        s.not_yet.get_or_insert(name);
    } else {
        s.unknown = true;
    }
    0
}

/// The letters of one `-xyz` word. Returns true when the next word is the value of the last letter.
fn short_options(s: &mut Scan, bytes: &[u8]) -> bool {
    for (at, letter) in bytes.iter().enumerate().skip(1) {
        let known_with_value = WITH_VALUE.as_bytes().contains(letter);
        if known_with_value || WITHOUT_VALUE.as_bytes().contains(letter) {
            s.group_1 |= PASS_THROUGH_OPTIONS.as_bytes().contains(letter);
        } else {
            s.unknown = true;
        }
        if known_with_value {
            return at + 1 == bytes.len();
        }
    }
    false
}

/// Whether the command line makes a session of our own, runs `ssh` as it is, or has to be refused. `tty` says for
/// stdin, stdout and stderr whether it is a terminal.
pub fn parse(args: &[OsString], tty: [bool; 3], term: Option<&OsStr>) -> Plan {
    if args.is_empty() {
        return Plan::Usage(USAGE.to_string());
    }
    // `ls` and `verify` are commands only as the very first word; anywhere else they are a host or a command for it.
    match args.first().and_then(|first| first.to_str()) {
        Some("ls") => return read_list(&args[1..]),
        Some("verify") => return read_verify(&args[1..]),
        _ => {}
    }
    let s = scan(args);
    if let Some(name) = s.not_yet {
        return Plan::Usage(format!("shld: {name} is not available yet"));
    }
    if s.version {
        return Plan::Version;
    }
    let no_terminal = tty.contains(&false) || term.is_none_or(|t| t.is_empty() || t == "dumb");
    let modes = match read_modes(&s) {
        Ok(modes) => modes,
        Err(message) => return Plan::Usage(message),
    };
    let case = match read_case(&s) {
        Ok(case) => case,
        Err(message) => return Plan::Usage(message),
    };
    let Some(host) = s.host else {
        return refuse_or(&modes, Plan::PassThrough);
    };
    if !s.plain_at.is_empty() || s.unknown || s.command || s.group_1 || no_terminal {
        return refuse_or(&modes, Plan::PassThrough);
    }
    if !valid_host(host.as_bytes()) {
        return Plan::Usage(HOST_MESSAGE.to_string());
    }
    Plan::Session(Request {
        ssh_args: s.ssh_args,
        host,
        modes,
        record: !s.no_record,
        case,
    })
}

const LIST_USAGE: &str = "usage: shld ls [--case NAME]";
const VERIFY_USAGE: &str = "usage: shld verify SESSION";

/// The words after `ls`: nothing, or `--case NAME`.
fn read_list(rest: &[OsString]) -> Plan {
    let case = |name: Option<&OsString>| match read_case_name(name.map(OsString::as_os_str)) {
        Ok(case) => Plan::List { case: Some(case) },
        Err(message) => Plan::Usage(message),
    };
    match rest {
        [] => Plan::List { case: None },
        [option] if option == "--case" => case(None),
        [option, name] if option == "--case" => case(Some(name)),
        _ => Plan::Usage(LIST_USAGE.to_string()),
    }
}

/// The words after `verify`: exactly one, the session.
fn read_verify(rest: &[OsString]) -> Plan {
    match rest {
        [session] => Plan::Verify {
            session: session.clone(),
        },
        _ => Plan::Usage(VERIFY_USAGE.to_string()),
    }
}

/// The case of the record: `--case NAME`, else `default`; or the message that refuses it.
fn read_case(s: &Scan) -> Result<CaseName, String> {
    match s.case.as_slice() {
        [] => Ok(CaseName::default_case()),
        [name] => read_case_name(name.as_deref()),
        _ => Err("shld: --case was given twice".to_string()),
    }
}

/// The name after `--case`, or the message that refuses it.
fn read_case_name(name: Option<&OsStr>) -> Result<CaseName, String> {
    match name {
        None => Err("shld: --case needs a name".to_string()),
        Some(name) => name.to_str().and_then(CaseName::new).ok_or_else(|| {
            "shld: --case needs a name of letters a-z, digits, . _ and -, at most 64 characters, not starting with . _ or -"
                .to_string()
        }),
    }
}

/// The own options `--ir`, `--no-history` and `--tmux` of the arguments, or the message that refuses them.
fn read_modes(s: &Scan) -> Result<Modes, String> {
    let tmux = match (&s.tmux, s.tmux_given) {
        (Some(name), _) => Some(tmux_name(name).ok_or_else(|| {
            "shld: --tmux needs a session name of letters, digits, - and _".to_string()
        })?),
        (None, true) => return Err("shld: --tmux needs a session name".to_string()),
        (None, false) => None,
    };
    if s.ir && tmux.is_some() {
        return Err(
            "shld: --tmux cannot be combined with --ir: the session would stay on the host"
                .to_string(),
        );
    }
    // The shells inside `tmux` are not started by this tool: they write their history, so the promise would be false.
    if s.no_history && tmux.is_some() {
        return Err(
            "shld: --tmux cannot be combined with --no-history: shells inside tmux write their history"
                .to_string(),
        );
    }
    Ok(Modes {
        ir: s.ir,
        no_history: s.no_history,
        tmux,
    })
}

/// The message for own options that no session carries (`None` when there are none).
pub fn refusal(modes: &Modes) -> Option<String> {
    let names = modes.names();
    let verb = if names.contains(" and ") {
        "need"
    } else {
        "needs"
    };
    (!names.is_empty()).then(|| format!("shld: {names} {verb} {NEEDS_SESSION}"))
}

/// Own options that no session carries are refused: passing the command line on would break what they promise.
fn refuse_or(modes: &Modes, plan: Plan) -> Plan {
    match refusal(modes) {
        Some(message) => Plan::Usage(message),
        None => plan,
    }
}

/// The arguments for `ssh` when the plan is `PassThrough`: the user's, without the own `--plain`.
pub fn passthrough_args(args: &[OsString]) -> Vec<OsString> {
    let plain = scan(args).plain_at;
    args.iter()
        .enumerate()
        .filter(|(at, _)| !plain.contains(at))
        .map(|(_, arg)| arg.clone())
        .collect()
}

fn valid_host(name: &[u8]) -> bool {
    !name.is_empty()
        && name[0] != b'-'
        && name
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"._:@%[]-".contains(b))
}

/// Group 2: what the output of `ssh -G` says. A key that is not printed has its default.
#[cfg(test)]
pub fn read_config(output: &[u8]) -> Outcome {
    match config_verdict(output) {
        Ok(escape) => Outcome::Session { escape },
        Err(_) => Outcome::PassThrough,
    }
}

/// The one decision of group 2: the escape character of the session, or the reason why `ssh` runs as it is.
pub fn config_verdict(output: &[u8]) -> Result<Option<u8>, &'static str> {
    let is =
        |key: &[u8], values: &[&[u8]]| value_of(output, key).is_some_and(|v| values.contains(&v));
    if !value_of(output, b"remotecommand").is_none_or(|v| v == b"none") {
        return Err("the configuration of ssh has a remote command");
    }
    if !value_of(output, b"sessiontype").is_none_or(|v| v == b"default") {
        return Err("the configuration of ssh has another session type");
    }
    if is(b"forkafterauthentication", &[b"yes"]) {
        return Err("the configuration of ssh forks after the login");
    }
    if is(b"stdinnull", &[b"yes"]) {
        return Err("the configuration of ssh closes the input");
    }
    if is(b"requesttty", &[b"no", b"false"]) {
        return Err("the configuration of ssh asks for no terminal");
    }
    value_of(output, b"escapechar")
        .map_or(Some(Some(b'~')), escape_char)
        .ok_or("the escape character of ssh is not understood")
}

/// What the tool says when `ssh -G` failed and the session is not made.
pub const CONFIG_FAILED: &str = "ssh could not read its configuration";

/// For `--plain`: whether this command line would have been a session without it (the only reason it is not).
pub fn plain_only(args: &[OsString], tty: [bool; 3], term: Option<&OsStr>) -> bool {
    let s = scan(args);
    let no_terminal = tty.contains(&false) || term.is_none_or(|t| t.is_empty() || t == "dumb");
    s.not_yet.is_none()
        && !s.plain_at.is_empty()
        && !s.unknown
        && !s.command
        && !s.group_1
        && !no_terminal
        && s.host.as_deref().is_some_and(|h| valid_host(h.as_bytes()))
}

/// The value of the first line `key value` (or `key` alone, with an empty value).
pub fn value_of<'a>(output: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    output.split(|b| *b == b'\n').find_map(|line| {
        let rest = line.strip_prefix(key)?;
        if rest.is_empty() {
            Some(rest)
        } else {
            rest.strip_prefix(b" ")
        }
    })
}

/// How `ssh -G` prints the escape character: `none`, one character, or `^X` (as `ssh` reads it, with a backslash
/// before it in the output of current OpenSSH). `None` for anything else.
fn escape_char(value: &[u8]) -> Option<Option<u8>> {
    match value {
        b"none" => Some(None),
        [c] => Some(Some(*c)),
        [b'^', c] | [b'\\', b'^', c] if (64..128).contains(c) => Some(Some(c & 31)),
        _ => None,
    }
}

/// The options whose work the login has done, and that must not be asked for a second time over the shared connection.
const LOGIN_ONLY: &[u8] = b"JLRDw";

/// The user's options for the session over the shared connection: all of them but `-J -L -R -D -w` and their values.
pub fn session_args(ssh_args: &[OsString]) -> Vec<OsString> {
    let mut kept = Vec::new();
    let mut words = ssh_args.iter();
    while let Some(word) = words.next() {
        let bytes = word.as_bytes();
        let with_value =
            bytes.iter().enumerate().skip(1).find(|(_, letter)| {
                bytes.starts_with(b"-") && WITH_VALUE.as_bytes().contains(letter)
            });
        let Some((at, letter)) = with_value else {
            kept.push(word.clone());
            continue;
        };
        // The value is the rest of the word, or the next word whatever it looks like.
        let value = (at + 1 == bytes.len()).then(|| words.next()).flatten();
        if !LOGIN_ONLY.contains(letter) {
            kept.push(word.clone());
            kept.extend(value.cloned());
        } else if let Some(before) = bytes.get(..at).filter(|before| before.len() > 1) {
            kept.push(OsStr::from_bytes(before).to_os_string());
        }
    }
    kept
}

/// `TERM` for the session.
pub fn session_term(current: Option<&OsStr>) -> &'static str {
    match current.and_then(OsStr::to_str) {
        Some("screen-256color") => "screen-256color",
        Some("tmux-256color") => "tmux-256color",
        _ => "xterm-256color",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;

    const TTY: [bool; 3] = [true; 3];

    fn os(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    fn plan(words: &[&str]) -> Plan {
        parse(&os(words), TTY, Some(OsStr::new("xterm")))
    }

    fn session(ssh_args: &[&str], host: &str) -> Plan {
        Plan::Session(Request {
            ssh_args: os(ssh_args),
            host: OsString::from(host),
            modes: Modes::default(),
            record: true,
            case: CaseName::default_case(),
        })
    }

    fn usage(text: &str) -> Plan {
        Plan::Usage(text.to_string())
    }

    /// The letters of the table that make `ssh` run directly (`f G M N n O Q S s T V W`).
    const GROUP_1: &str = "fGMNnOQSsTVW";

    fn letters(table: &str) -> Vec<char> {
        table.chars().collect()
    }

    #[test]
    fn fork_after_authentication_and_stdin_null_pass_through() {
        for key in ["forkafterauthentication", "stdinnull"] {
            assert_eq!(
                read_config(&conf(&[&format!("{key} yes")])),
                Outcome::PassThrough,
                "{key}"
            );
            assert_eq!(read_config(&conf(&[&format!("{key} no")])), STAY, "{key}");
        }
    }

    #[test]
    fn the_session_gets_the_users_options_without_those_of_the_login() {
        for l in ["J", "L", "R", "D", "w"] {
            let apart = format!("-{l}");
            let joined = format!("-{l}a,b");
            let bundled = format!("-vC{l}");
            for (words, left) in [
                (vec![apart.as_str(), "x"], vec![]),
                (vec![joined.as_str()], vec![]),
                (vec![bundled.as_str(), "x"], vec!["-vC"]),
                (vec![apart.as_str(), "-v"], vec![]),
            ] {
                let mut given = words.clone();
                given.extend(["-l", "-L"]);
                let mut wanted = left.clone();
                wanted.extend(["-l", "-L"]);
                assert_eq!(session_args(&os(&given)), os(&wanted), "{given:?}");
                let mut given = vec!["-p22", "-o", "-Jx"];
                given.extend(&words);
                let mut wanted = vec!["-p22", "-o", "-Jx"];
                wanted.extend(&left);
                assert_eq!(session_args(&os(&given)), os(&wanted), "{given:?}");
            }
        }
        let kept = [
            "-4",
            "-i",
            "key",
            "-oProxyJump=a",
            "-o",
            "LocalForward 1 h:2",
            "-F",
            "-L",
            "-vvl",
            "-D",
        ];
        assert_eq!(session_args(&os(&kept)), os(&kept));
    }

    #[test]
    fn the_session_term_is_xterm_except_for_screen_and_tmux() {
        for (given, wanted) in [
            (Some("screen-256color"), "screen-256color"),
            (Some("tmux-256color"), "tmux-256color"),
            (Some("screen"), "xterm-256color"),
            (Some("vt100"), "xterm-256color"),
            (None, "xterm-256color"),
        ] {
            assert_eq!(session_term(given.map(OsStr::new)), wanted, "{given:?}");
        }
    }

    // --- rule 1: the table of options

    #[test]
    fn the_two_tables_hold_every_letter_of_the_spec_once() {
        let mut all: Vec<char> = letters(WITH_VALUE);
        all.extend(letters(WITHOUT_VALUE));
        let mut sorted = all.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(
            sorted.len(),
            all.len(),
            "a letter is in both tables or twice"
        );
        assert_eq!(WITH_VALUE.len(), 22);
        assert_eq!(WITHOUT_VALUE.len(), 23);
        for g in letters(GROUP_1) {
            assert!(all.contains(&g), "{g}");
        }
    }

    #[test]
    fn an_option_with_a_value_takes_the_next_word_whatever_it_looks_like() {
        for l in letters(WITH_VALUE) {
            let flag = format!("-{l}");
            for odd in ["--case", "--plain", "-G", "get", "--"] {
                let got = plan(&[&flag, odd, "web01"]);
                if GROUP_1.contains(l) {
                    assert_eq!(got, Plan::PassThrough, "{flag} {odd}");
                } else {
                    assert_eq!(got, session(&[&flag, odd], "web01"), "{flag} {odd}");
                }
            }
        }
    }

    #[test]
    fn an_option_with_a_value_takes_the_rest_of_the_word_when_it_is_attached() {
        for l in letters(WITH_VALUE) {
            let word = format!("-{l}22");
            let got = plan(&[&word, "web01"]);
            if GROUP_1.contains(l) {
                assert_eq!(got, Plan::PassThrough, "{word}");
            } else {
                assert_eq!(got, session(&[&word], "web01"), "{word}");
            }
        }
        // The attached value may look like anything: it is not read as an option.
        assert_eq!(plan(&["-o-G", "web01"]), session(&["-o-G"], "web01"));
        assert_eq!(
            plan(&["-F--plain", "web01"]),
            session(&["-F--plain"], "web01")
        );
    }

    #[test]
    fn an_option_without_a_value_leaves_the_next_word_to_be_the_host() {
        for l in letters(WITHOUT_VALUE) {
            let flag = format!("-{l}");
            let got = plan(&[&flag, "web01"]);
            if GROUP_1.contains(l) {
                assert_eq!(got, Plan::PassThrough, "{flag}");
            } else {
                assert_eq!(got, session(&[&flag], "web01"), "{flag}");
            }
        }
    }

    #[test]
    fn bundles_are_read_letter_by_letter() {
        assert_eq!(plan(&["-tt", "web01"]), session(&["-tt"], "web01"));
        assert_eq!(plan(&["-vA", "web01"]), session(&["-vA"], "web01"));
        assert_eq!(plan(&["-vp22", "web01"]), session(&["-vp22"], "web01"));
        assert_eq!(plan(&["-4p22", "web01"]), session(&["-4p22"], "web01"));
        // The value letter ends the bundle: what follows it is the value, not letters.
        assert_eq!(
            plan(&["-vp", "22", "web01"]),
            session(&["-vp", "22"], "web01")
        );
        assert_eq!(plan(&["-pN", "web01"]), session(&["-pN"], "web01"));
        assert_eq!(plan(&["-oN=1", "web01"]), session(&["-oN=1"], "web01"));
        assert_eq!(plan(&["-lget", "web01"]), session(&["-lget"], "web01"));
    }

    #[test]
    fn each_option_of_group_1_alone_in_a_bundle_and_after_the_host_makes_ssh_run_directly() {
        for l in letters(GROUP_1) {
            // A value letter needs its value as the next word; the others need nothing.
            let value: Vec<&str> = if WITH_VALUE.contains(l) {
                vec!["x"]
            } else {
                vec![]
            };
            let alone = format!("-{l}");
            let bundle = format!("-v{l}");
            let attached = format!("-{l}v");
            let words = |parts: &[&[&str]]| -> Vec<String> {
                parts
                    .iter()
                    .flat_map(|p| p.iter().map(|s| s.to_string()))
                    .collect()
            };
            let cases = [
                words(&[&[&alone], &value, &["web01"]]),
                words(&[&[&bundle], &value, &["web01"]]),
                words(&[&[&attached], &["web01"]]),
                words(&[&["web01"], &[&alone], &value]),
                words(&[&["web01"], &[&bundle], &value]),
                words(&[&["-v", "web01"], &[&alone], &value]),
            ];
            for case in cases {
                let refs: Vec<&str> = case.iter().map(String::as_str).collect();
                assert_eq!(plan(&refs), Plan::PassThrough, "{case:?}");
            }
        }
    }

    #[test]
    fn options_after_the_host_are_kept_in_order() {
        assert_eq!(plan(&["web01", "-v"]), session(&["-v"], "web01"));
        assert_eq!(
            plan(&["web01", "-p", "22"]),
            session(&["-p", "22"], "web01")
        );
        assert_eq!(
            plan(&["-v", "web01", "-p", "22", "-A"]),
            session(&["-v", "-p", "22", "-A"], "web01")
        );
        assert_eq!(plan(&["web01", "-vp22"]), session(&["-vp22"], "web01"));
    }

    #[test]
    fn a_word_after_the_host_starts_the_command_and_ends_the_options() {
        assert_eq!(plan(&["web01", "ls"]), Plan::PassThrough);
        assert_eq!(plan(&["web01", "-v", "ls"]), Plan::PassThrough);
        assert_eq!(plan(&["web01", "ls", "-v"]), Plan::PassThrough);
        assert_eq!(plan(&["-v", "web01", "uname", "-a"]), Plan::PassThrough);
    }

    #[test]
    fn double_dash_ends_the_options() {
        assert_eq!(plan(&["--", "web01"]), session(&[], "web01"));
        assert_eq!(plan(&["-v", "--", "web01"]), session(&["-v"], "web01"));
        assert_eq!(plan(&["web01", "--"]), session(&[], "web01"));
        assert_eq!(plan(&["web01", "--", "ls"]), Plan::PassThrough);
        assert_eq!(plan(&["--", "web01", "ls"]), Plan::PassThrough);
        // A word after `--` is never an option, whatever it looks like.
        assert_eq!(plan(&["--", "--plain"]), usage(HOST_MESSAGE));
        assert_eq!(plan(&["web01", "--", "-v"]), Plan::PassThrough);
    }

    #[test]
    fn a_missing_value_or_host_or_an_unknown_letter_passes_through() {
        assert_eq!(plan(&["-p"]), Plan::PassThrough);
        assert_eq!(plan(&["web01", "-p"]), Plan::PassThrough);
        assert_eq!(plan(&["-v"]), Plan::PassThrough);
        assert_eq!(plan(&["-h", "web01"]), Plan::PassThrough);
        assert_eq!(plan(&["-?", "web01"]), Plan::PassThrough);
        assert_eq!(plan(&["-Z", "web01"]), Plan::PassThrough);
        assert_eq!(plan(&["-vZ", "web01"]), Plan::PassThrough);
        assert_eq!(plan(&["-1", "web01"]), Plan::PassThrough);
        assert_eq!(plan(&["web01", "-Z"]), Plan::PassThrough);
    }

    #[test]
    fn an_option_value_that_looks_like_a_flag_or_a_host_is_a_value() {
        assert_eq!(
            plan(&["-o", "-G", "web01"]),
            session(&["-o", "-G"], "web01")
        );
        assert_eq!(
            plan(&["-l", "get", "web01"]),
            session(&["-l", "get"], "web01")
        );
        assert_eq!(
            plan(&["-F", "--plain", "web01"]),
            session(&["-F", "--plain"], "web01")
        );
        assert_eq!(
            plan(&["-i", "-N", "web01"]),
            session(&["-i", "-N"], "web01")
        );
        assert_eq!(
            plan(&["-p", "--", "web01"]),
            session(&["-p", "--"], "web01")
        );
        assert_eq!(
            plan(&["-J", "bad host", "web01"]),
            session(&["-J", "bad host"], "web01")
        );
    }

    // --- rule 4 and 5: own options, subcommands, other long options

    const HOST_MESSAGE: &str = "shld: this host name is not supported in a session, use --plain";

    #[test]
    fn version_prints_the_version_only_before_the_host() {
        assert_eq!(plan(&["--version"]), Plan::Version);
        assert_eq!(plan(&["-v", "--version"]), Plan::Version);
        assert_eq!(plan(&["-p", "22", "--version", "web01"]), Plan::Version);
        assert_eq!(plan(&["web01", "--version"]), Plan::PassThrough);
        assert_eq!(plan(&["-V"]), Plan::PassThrough);
        assert_eq!(
            plan(&["-o", "--version", "web01"]),
            session(&["-o", "--version"], "web01")
        );
    }

    #[test]
    fn an_option_that_is_not_built_yet_ends_with_a_message_before_anything_is_started() {
        for name in ["--facts", "--no-facts", "--no-filter"] {
            let message = format!("shld: {name} is not available yet");
            assert_eq!(plan(&[name, "web01"]), usage(&message), "{name}");
            assert_eq!(
                plan(&["-p", "22", name, "web01"]),
                usage(&message),
                "{name}"
            );
            assert_eq!(plan(&["--plain", name, "web01"]), usage(&message), "{name}");
            assert_eq!(plan(&[name, "web01", "ls"]), usage(&message), "{name}");
            assert_eq!(plan(&["-N", name, "web01"]), usage(&message), "{name}");
            assert_eq!(plan(&["--version", name]), usage(&message), "{name}");
        }
    }

    fn recorded(case: &str, record: bool) -> Plan {
        Plan::Session(Request {
            ssh_args: vec![],
            host: OsString::from("web01"),
            modes: Modes::default(),
            record,
            case: CaseName::new(case).unwrap(),
        })
    }

    #[test]
    fn case_and_no_record_are_read_before_the_host() {
        assert_eq!(plan(&["web01"]), recorded("default", true));
        assert_eq!(
            plan(&["--case", "acme-0142", "web01"]),
            recorded("acme-0142", true)
        );
        assert_eq!(plan(&["--no-record", "web01"]), recorded("default", false));
        assert_eq!(
            plan(&["--no-record", "--case", "x", "web01"]),
            recorded("x", false)
        );
        // The value is the next word, whatever it looks like: a name that does not fit is refused, not skipped.
        assert_eq!(plan(&["--case", "--plain", "web01"]), usage(CASE_RULE));
        // Null control: after the host they belong to the command or to `ssh`.
        assert_eq!(plan(&["web01", "--no-record"]), Plan::PassThrough);
        assert_eq!(plan(&["web01", "--case", "x"]), Plan::PassThrough);
    }

    const CASE_RULE: &str = "shld: --case needs a name of letters a-z, digits, . _ and -, at most 64 characters, not starting with . _ or -";

    #[test]
    fn a_case_name_that_does_not_fit_is_refused_before_anything_is_started() {
        let long = "a".repeat(65);
        for bad in [
            "",
            "A",
            "a/b",
            "..",
            ".x",
            "-x",
            "_x",
            "a b",
            "ä",
            long.as_str(),
        ] {
            assert_eq!(plan(&["--case", bad, "web01"]), usage(CASE_RULE), "{bad:?}");
            assert_eq!(
                plan(&["--plain", "--case", bad, "web01", "ls"]),
                usage(CASE_RULE),
                "{bad:?}"
            );
        }
        assert_eq!(plan(&["--case"]), usage("shld: --case needs a name"));
        assert_eq!(
            plan(&["--case", "a", "--case", "b", "web01"]),
            usage("shld: --case was given twice")
        );
        assert_eq!(
            plan(&["--case", "a", "--case"]),
            usage("shld: --case was given twice")
        );
        // A name with a byte that is not UTF-8 does not fit either.
        let raw = vec![
            OsString::from("--case"),
            OsString::from_vec(vec![0xff]),
            OsString::from("web01"),
        ];
        assert_eq!(
            parse(&raw, TTY, Some(OsStr::new("xterm"))),
            usage(CASE_RULE)
        );
        // Null control: the longest good name is taken.
        let longest = "a".repeat(64);
        assert_eq!(
            plan(&["--case", &longest, "web01"]),
            recorded(&longest, true)
        );
    }

    #[test]
    fn own_options_count_only_before_the_host() {
        for name in ["--ir", "--case", "--tmux", "--plain", "--no-record"] {
            assert_eq!(plan(&["web01", name]), Plan::PassThrough, "{name}");
            assert_eq!(plan(&["web01", "ls", name]), Plan::PassThrough, "{name}");
            assert_eq!(plan(&["web01", "--", name]), Plan::PassThrough, "{name}");
            assert_eq!(plan(&["--", "web01", name]), Plan::PassThrough, "{name}");
        }
        // A value of an ssh option is never an own option.
        assert_eq!(
            plan(&["-o", "--ir", "web01"]),
            session(&["-o", "--ir"], "web01")
        );
    }

    #[test]
    fn a_subcommand_counts_only_as_the_very_first_argument() {
        for name in [
            "get", "put", "facts", "diff", "note", "out", "play", "report",
        ] {
            let message = format!("shld: {name} is not available yet");
            assert_eq!(plan(&[name]), usage(&message), "{name}");
            assert_eq!(plan(&[name, "x", "--plain"]), usage(&message), "{name}");
            assert_eq!(plan(&["--", name]), session(&[], name), "{name}");
            assert_eq!(
                plan(&["-p", "22", name]),
                session(&["-p", "22"], name),
                "{name}"
            );
            assert_eq!(plan(&["web01", name]), Plan::PassThrough, "{name}");
        }
        assert_eq!(plan(&["getx"]), session(&[], "getx"));
        assert_eq!(plan(&["GET"]), session(&[], "GET"));
    }

    fn list(case: Option<&str>) -> Plan {
        Plan::List {
            case: case.map(|name| CaseName::new(name).unwrap()),
        }
    }

    fn verify(session: &str) -> Plan {
        Plan::Verify {
            session: OsString::from(session),
        }
    }

    #[test]
    fn ls_lists_all_cases_or_one() {
        assert_eq!(plan(&["ls"]), list(None));
        assert_eq!(
            plan(&["ls", "--case", "acme-0142"]),
            list(Some("acme-0142"))
        );
        // Null control: a name that fits is taken as it is, one that does not is refused with the reason of `--case`.
        let bad = "shld: --case needs a name of letters a-z, digits, . _ and -, at most 64 characters, not starting with . _ or -";
        for name in ["Acme", "a/b", "", "-x", ".x", "a b", &"a".repeat(65)] {
            assert_eq!(plan(&["ls", "--case", name]), usage(bad), "{name:?}");
        }
        assert_eq!(plan(&["ls", "--case"]), usage("shld: --case needs a name"));
        assert_eq!(
            plan(&["ls", "--case", "a", "b"]),
            usage("usage: shld ls [--case NAME]")
        );
        for words in [
            vec!["ls", "acme"],
            vec!["ls", "--case=acme"],
            vec!["ls", "--plain"],
            vec!["ls", "-v"],
            vec!["ls", "web01"],
            vec!["ls", "--", "--case", "a"],
        ] {
            assert_eq!(
                plan(&words),
                usage("usage: shld ls [--case NAME]"),
                "{words:?}"
            );
        }
        // The same name in the case of a session is the same rule.
        assert_eq!(
            plan(&["--case", "Acme", "web01"]),
            usage(bad),
            "one rule for `ls --case` and a session"
        );
    }

    #[test]
    fn an_option_that_is_not_case_before_a_name_is_no_case_filter() {
        let usage_text = "usage: shld ls [--case NAME]";
        for words in [
            vec!["ls", "--bogus", "x"],
            vec!["ls", "--bogus", "acme"],
            vec!["ls", "-case", "acme"],
            vec!["ls", "--Case", "acme"],
            vec!["ls", "--cas", "acme"],
            vec!["ls", "--case-", "acme"],
            vec!["ls", "--bogus"],
        ] {
            assert_eq!(plan(&words), usage(usage_text), "{words:?}");
        }
        // Null control: the same shape with the right option is a case filter.
        assert_eq!(plan(&["ls", "--case", "x"]), list(Some("x")));
    }

    /// `--plain` is only what makes this command line no session: every other reason has its own row, the rest of the
    /// line is as good as it gets (a host, a terminal, no command, no option that runs `ssh` itself).
    #[test]
    fn plain_only_is_true_only_when_the_option_is_the_one_reason_for_plain_ssh() {
        let xterm = Some(OsStr::new("xterm"));
        let only = |words: &[&str], tty: [bool; 3], term: Option<&OsStr>| {
            plain_only(&os(words), tty, term)
        };
        assert!(only(&["--plain", "web01"], TTY, xterm));
        assert!(only(&["-p", "22", "--plain", "user@web01"], TTY, xterm));
        // the terminal
        for term in [Some(OsStr::new("dumb")), Some(OsStr::new("")), None] {
            assert!(!only(&["--plain", "web01"], TTY, term), "{term:?}");
        }
        for tty in [
            [false, true, true],
            [true, false, true],
            [true, true, false],
            [false; 3],
        ] {
            assert!(!only(&["--plain", "web01"], tty, xterm), "{tty:?}");
        }
        // the command line
        for (why, words) in [
            ("no --plain", vec!["web01"]),
            ("no --plain, with an option", vec!["-p", "22", "web01"]),
            (
                "an option that is not known",
                vec!["--plain", "--bogus", "web01"],
            ),
            ("a command for the host", vec!["--plain", "web01", "ls"]),
            (
                "what follows the host is a command",
                vec!["web01", "--plain"],
            ),
            (
                "an option that runs ssh itself",
                vec!["--plain", "-N", "web01"],
            ),
            (
                "an option that runs ssh itself",
                vec!["--plain", "-W", "x:1", "web01"],
            ),
            (
                "an option of ours that is not there yet",
                vec!["--plain", "--facts", "web01"],
            ),
            ("no host", vec!["--plain"]),
            ("a host that is not one", vec!["--plain", "we$b01"]),
            (
                "a host that starts with a dash",
                vec!["--plain", "--", "-web01"],
            ),
        ] {
            assert!(!only(&words, TTY, xterm), "{why}: {words:?}");
        }
    }

    #[test]
    fn verify_takes_one_word_and_does_not_read_it() {
        assert_eq!(plan(&["verify", "last"]), verify("last"));
        assert_eq!(
            plan(&["verify", "20270101T101500Z-web01-7f3a"]),
            verify("20270101T101500Z-web01-7f3a")
        );
        // What the word is, is the business of the code that looks for the session.
        assert_eq!(plan(&["verify", "../x"]), verify("../x"));
        assert_eq!(plan(&["verify", "-x"]), verify("-x"));
        assert_eq!(plan(&["verify", ""]), verify(""));
        assert_eq!(plan(&["verify"]), usage("usage: shld verify SESSION"));
        assert_eq!(
            plan(&["verify", "a", "b"]),
            usage("usage: shld verify SESSION")
        );
    }

    #[test]
    fn ls_and_verify_are_a_host_anywhere_but_the_first_word() {
        for name in ["ls", "verify"] {
            assert_eq!(plan(&["--", name]), session(&[], name), "{name}");
            assert_eq!(
                plan(&["-p", "22", name]),
                session(&["-p", "22"], name),
                "{name}"
            );
            assert_eq!(
                plan(&["-l", "x", name]),
                session(&["-l", "x"], name),
                "{name}"
            );
            assert_eq!(plan(&["web01", name]), Plan::PassThrough, "{name}");
            assert_eq!(plan(&["--plain", name]), Plan::PassThrough, "{name}");
            assert_eq!(
                plan(&["--no-record", name]),
                recorded_on(name, false),
                "{name}"
            );
            // Other case and other spelling: a host.
            let upper = name.to_uppercase();
            assert_eq!(plan(&[&upper]), session(&[], &upper), "{upper}");
            assert_eq!(
                plan(&[&format!("{name}x")]),
                session(&[], &format!("{name}x"))
            );
        }
        assert_eq!(
            plan(&["--case", "acme", "ls"]),
            Plan::Session(Request {
                ssh_args: vec![],
                host: OsString::from("ls"),
                modes: Modes::default(),
                record: true,
                case: CaseName::new("acme").unwrap(),
            })
        );
    }

    fn recorded_on(host: &str, record: bool) -> Plan {
        Plan::Session(Request {
            ssh_args: vec![],
            host: OsString::from(host),
            modes: Modes::default(),
            record,
            case: CaseName::default_case(),
        })
    }

    #[test]
    fn any_other_long_option_passes_through() {
        assert_eq!(plan(&["--frobnicate", "web01"]), Plan::PassThrough);
        assert_eq!(plan(&["--case=acme", "web01"]), Plan::PassThrough);
        assert_eq!(plan(&["--version=1", "web01"]), Plan::PassThrough);
        assert_eq!(plan(&["--help"]), Plan::PassThrough);
        // Own options are checked first, wherever the unknown one is.
        assert_eq!(
            plan(&["--frobnicate", "--facts"]),
            usage("shld: --facts is not available yet")
        );
        assert_eq!(plan(&["--frobnicate", "--case", "x"]), Plan::PassThrough);
    }

    #[test]
    fn plain_passes_through_and_is_taken_out() {
        assert_eq!(plan(&["--plain", "web01"]), Plan::PassThrough);
        assert_eq!(plan(&["--plain"]), Plan::PassThrough);
        assert_eq!(passthrough_args(&os(&["--plain", "web01"])), os(&["web01"]));
        assert_eq!(
            passthrough_args(&os(&["-v", "--plain", "web01", "ls"])),
            os(&["-v", "web01", "ls"])
        );
        assert_eq!(
            passthrough_args(&os(&["--plain", "--plain", "web01"])),
            os(&["web01"])
        );
        assert_eq!(
            passthrough_args(&os(&["--plain", "--", "web01"])),
            os(&["--", "web01"])
        );
    }

    #[test]
    fn only_the_own_plain_is_taken_out() {
        for words in [
            vec!["web01", "--plain"],
            vec!["-o", "--plain", "web01"],
            vec!["-F", "--plain", "web01"],
            vec!["--", "--plain"],
            vec!["web01", "ls", "--plain"],
            vec!["-F--plain", "web01"],
        ] {
            assert_eq!(passthrough_args(&os(&words)), os(&words), "{words:?}");
        }
        let odd = vec![
            OsString::from_vec(vec![0xff, 0xfe]),
            OsString::new(),
            OsString::from("a\nb"),
        ];
        assert_eq!(passthrough_args(&odd), odd);
    }

    // --- rule 6: no arguments

    #[test]
    fn no_arguments_gives_one_line_of_usage() {
        assert_eq!(
            plan(&[]),
            usage("usage: shld [options] [user@]host [command]")
        );
    }

    // --- rule 7: host names of a session

    #[test]
    fn host_names_of_a_session_use_a_small_alphabet() {
        for host in [
            "web01",
            "user@web01",
            "web-01.example.com",
            "10.0.0.1",
            "[::1]",
            "fe80::1%en0",
            "a_b",
            "A.B",
            "u@h:22",
            "x@[2001:db8::1]",
        ] {
            assert_eq!(plan(&[host]), session(&[], host), "{host}");
        }
    }

    #[test]
    fn other_host_names_end_with_a_message_that_does_not_show_the_name() {
        for host in [
            "",
            "-x",
            "--",
            "-",
            "a b",
            "a;b",
            "a\nb",
            "a/b",
            "$(id)",
            "`id`",
            "é",
            "a=b",
            "a,b",
            "a'b",
            "a\"b",
            "a\\b",
            "a\tb",
            "a\u{1b}[31m",
            "a|b",
            "a&b",
            "a*",
            "a?",
            "~",
            "a\u{7f}",
            "-oProxyCommand=x",
        ] {
            // After `--` a word is the host whatever it looks like; the text is the same for every name.
            assert_eq!(plan(&["-v", "--", host]), usage(HOST_MESSAGE), "{host:?}");
        }
        let bad = OsString::from_vec(vec![b'a', 0xff]);
        assert_eq!(
            parse(&[bad], TTY, Some(OsStr::new("xterm"))),
            usage(HOST_MESSAGE)
        );
    }

    #[test]
    fn the_host_rule_is_for_the_session_only() {
        assert_eq!(plan(&["a b", "ls"]), Plan::PassThrough);
        assert_eq!(plan(&["-N", "a;b"]), Plan::PassThrough);
        assert_eq!(plan(&["--plain", "a;b"]), Plan::PassThrough);
        let none = parse(
            &os(&["a;b"]),
            [true, false, true],
            Some(OsStr::new("xterm")),
        );
        assert_eq!(none, Plan::PassThrough);
        let dumb = parse(&os(&["a;b"]), TTY, Some(OsStr::new("dumb")));
        assert_eq!(dumb, Plan::PassThrough);
    }

    // --- rule 2: terminal handles and TERM

    #[test]
    fn each_handle_without_a_terminal_passes_through() {
        let words = os(&["web01"]);
        let term = Some(OsStr::new("xterm"));
        assert_eq!(
            parse(&words, [true, true, true], term),
            session(&[], "web01")
        );
        for (i, name) in ["stdin", "stdout", "stderr"].iter().enumerate() {
            let mut tty = TTY;
            tty[i] = false;
            assert_eq!(parse(&words, tty, term), Plan::PassThrough, "{name}");
        }
        assert_eq!(parse(&words, [false; 3], term), Plan::PassThrough);
    }

    #[test]
    fn a_missing_empty_or_dumb_term_passes_through() {
        let words = os(&["web01"]);
        assert_eq!(parse(&words, TTY, None), Plan::PassThrough);
        assert_eq!(parse(&words, TTY, Some(OsStr::new(""))), Plan::PassThrough);
        assert_eq!(
            parse(&words, TTY, Some(OsStr::new("dumb"))),
            Plan::PassThrough
        );
        assert_eq!(
            parse(&words, TTY, Some(OsStr::new("xterm-256color"))),
            session(&[], "web01")
        );
        assert_eq!(
            parse(&words, TTY, Some(OsStr::new("DUMB"))),
            session(&[], "web01")
        );
    }

    #[test]
    fn own_options_win_over_the_terminal_check() {
        let words = os(&["--case", "X", "web01"]);
        assert_eq!(parse(&words, [false; 3], None), usage(CASE_RULE));
        let words = os(&["--facts", "web01"]);
        assert_eq!(
            parse(&words, [false; 3], None),
            usage("shld: --facts is not available yet")
        );
        assert_eq!(parse(&os(&["--version"]), [false; 3], None), Plan::Version);
    }

    fn with_modes(words: &[&str], ir: bool, no_history: bool, tmux: Option<&str>) -> Plan {
        let mut kept = vec![];
        let mut rest = words.to_vec();
        if let Some(at) = rest.iter().position(|w| *w == "web01") {
            kept.extend(rest.drain(..at));
        }
        Plan::Session(Request {
            ssh_args: os(&kept),
            host: OsString::from("web01"),
            modes: Modes {
                ir,
                no_history,
                tmux: tmux.map(str::to_string),
            },
            record: true,
            case: CaseName::default_case(),
        })
    }

    #[test]
    fn ir_no_history_and_tmux_are_read_before_the_host() {
        assert_eq!(
            plan(&["--ir", "web01"]),
            with_modes(&["web01"], true, false, None)
        );
        assert_eq!(
            plan(&["--no-history", "web01"]),
            with_modes(&["web01"], false, true, None)
        );
        assert_eq!(
            plan(&["--tmux", "work-1", "web01"]),
            with_modes(&["web01"], false, false, Some("work-1"))
        );
        assert_eq!(
            plan(&["-p", "22", "--ir", "--no-history", "web01"]),
            Plan::Session(Request {
                ssh_args: os(&["-p", "22"]),
                host: OsString::from("web01"),
                modes: Modes {
                    ir: true,
                    no_history: true,
                    tmux: None
                },
                record: true,
                case: CaseName::default_case(),
            })
        );
        // Null control: without them the modes are all off.
        assert_eq!(plan(&["web01"]), session(&[], "web01"));
    }

    #[test]
    fn tmux_needs_a_valid_name_and_does_not_go_with_ir() {
        let name = "shld: --tmux needs a session name of letters, digits, - and _";
        for bad in ["a;b", "$(id)", "", "a b", "a\nb", "x/y"] {
            assert_eq!(plan(&["--tmux", bad, "web01"]), usage(name), "{bad:?}");
        }
        assert_eq!(
            plan(&["--tmux"]),
            usage("shld: --tmux needs a session name")
        );
        assert_eq!(
            plan(&["web01", "--tmux"]),
            Plan::PassThrough,
            "after the host it is not ours"
        );
        let both =
            usage("shld: --tmux cannot be combined with --ir: the session would stay on the host");
        assert_eq!(plan(&["--ir", "--tmux", "a", "web01"]), both);
        assert_eq!(plan(&["--tmux", "a", "--ir", "web01"]), both);
        // Null control: the same name without `--ir` is fine.
        assert_eq!(
            plan(&["--tmux", "a", "web01"]),
            with_modes(&["web01"], false, false, Some("a"))
        );
    }

    #[test]
    fn tmux_does_not_go_with_no_history_because_shells_inside_tmux_write_their_history() {
        let message = usage(
            "shld: --tmux cannot be combined with --no-history: shells inside tmux write their history",
        );
        assert_eq!(plan(&["--no-history", "--tmux", "a", "web01"]), message);
        assert_eq!(plan(&["--tmux", "a", "--no-history", "web01"]), message);
        // With `--ir` as well, the message about `--ir` comes first.
        assert_eq!(
            plan(&["--ir", "--no-history", "--tmux", "a", "web01"]),
            usage("shld: --tmux cannot be combined with --ir: the session would stay on the host")
        );
        // Null control: each of the two without `--tmux` is fine, and `--tmux` without `--no-history` too.
        assert_eq!(
            plan(&["--no-history", "web01"]),
            with_modes(&["web01"], false, true, None)
        );
        assert_eq!(
            plan(&["--tmux", "a", "web01"]),
            with_modes(&["web01"], false, false, Some("a"))
        );
    }

    #[test]
    fn own_options_that_promise_something_refuse_a_command_line_that_runs_plain_ssh() {
        let ir = "shld: --ir needs an interactive session on a terminal, and this command line runs plain ssh";
        let both = "shld: --ir and --no-history need an interactive session on a terminal, and this command line runs plain ssh";
        let tmux = "shld: --tmux needs an interactive session on a terminal, and this command line runs plain ssh";
        // a command, a pass-through option, an unknown option, --plain, no host, no terminal
        for words in [
            vec!["--ir", "web01", "ls"],
            vec!["--ir", "-N", "web01"],
            vec!["--ir", "--frobnicate", "web01"],
            vec!["--ir", "--plain", "web01"],
            vec!["--ir"],
        ] {
            assert_eq!(plan(&words), usage(ir), "{words:?}");
        }
        assert_eq!(
            parse(
                &os(&["--ir", "web01"]),
                [true, false, true],
                Some(OsStr::new("xterm"))
            ),
            usage(ir)
        );
        assert_eq!(
            parse(&os(&["--ir", "web01"]), TTY, Some(OsStr::new("dumb"))),
            usage(ir)
        );
        assert_eq!(plan(&["--ir", "--no-history", "web01", "ls"]), usage(both));
        assert_eq!(plan(&["--tmux", "a", "web01", "ls"]), usage(tmux));
        // Null control: without own options the same lines run `ssh` as they are.
        assert_eq!(plan(&["web01", "ls"]), Plan::PassThrough);
        assert_eq!(plan(&["-N", "web01"]), Plan::PassThrough);
        assert_eq!(plan(&["--plain", "web01"]), Plan::PassThrough);
        // `ssh -G` can say it too: the caller asks `refusal`.
        let modes = |ir| Modes {
            ir,
            ..Modes::default()
        };
        assert_eq!(refusal(&modes(true)).as_deref(), Some(ir));
        assert_eq!(refusal(&modes(false)), None);
    }

    // --- rule 3: the output of `ssh -G`

    fn conf(lines: &[&str]) -> Vec<u8> {
        let mut out = lines.join("\n").into_bytes();
        out.push(b'\n');
        out
    }

    const STAY: Outcome = Outcome::Session { escape: Some(b'~') };

    #[test]
    fn an_ordinary_configuration_stays_in_the_session() {
        assert_eq!(read_config(b""), STAY);
        let usual = conf(&[
            "host web01",
            "remotecommand none",
            "sessiontype default",
            "requesttty auto",
            "escapechar ~",
        ]);
        assert_eq!(read_config(&usual), STAY);
        // A key that older OpenSSH does not print counts as its default.
        assert_eq!(read_config(&conf(&["host web01", "requesttty yes"])), STAY);
        assert_eq!(read_config(&conf(&["requesttty force"])), STAY);
    }

    #[test]
    fn a_remote_command_passes_through() {
        assert_eq!(
            read_config(&conf(&["remotecommand ls -l"])),
            Outcome::PassThrough
        );
        assert_eq!(
            read_config(&conf(&["remotecommand none x"])),
            Outcome::PassThrough
        );
        assert_eq!(read_config(&conf(&["remotecommand"])), Outcome::PassThrough);
        assert_eq!(
            read_config(&conf(&["remotecommand "])),
            Outcome::PassThrough
        );
    }

    #[test]
    fn a_session_type_other_than_default_passes_through() {
        for value in ["none", "subsystem", "other", ""] {
            let line = format!("sessiontype {value}");
            assert_eq!(
                read_config(&conf(&[&line])),
                Outcome::PassThrough,
                "{value}"
            );
        }
    }

    #[test]
    fn no_terminal_requested_passes_through() {
        for value in ["no", "false"] {
            let line = format!("requesttty {value}");
            assert_eq!(
                read_config(&conf(&[&line])),
                Outcome::PassThrough,
                "{value}"
            );
        }
        for value in ["auto", "yes", "true", "force"] {
            let line = format!("requesttty {value}");
            assert_eq!(read_config(&conf(&[&line])), STAY, "{value}");
        }
    }

    #[test]
    fn the_escape_character_comes_from_the_output() {
        let escape = |value: &[u8]| {
            let mut out = b"escapechar ".to_vec();
            out.extend_from_slice(value);
            out.push(b'\n');
            read_config(&out)
        };
        let stay = |c: Option<u8>| Outcome::Session { escape: c };
        assert_eq!(escape(b"~"), stay(Some(b'~')));
        assert_eq!(escape(b"x"), stay(Some(b'x')));
        assert_eq!(escape(b" "), stay(Some(b' ')));
        assert_eq!(escape(b"none"), stay(None));
        assert_eq!(escape(b"\\^A"), stay(Some(1)));
        assert_eq!(escape(b"^A"), stay(Some(1)));
        assert_eq!(escape(b"^["), stay(Some(0x1b)));
        assert_eq!(escape(b"\\^]"), stay(Some(0x1d)));
        assert_eq!(escape(b"^a"), stay(Some(1)));
        assert_eq!(escape(b"^"), stay(Some(b'^')));
        assert_eq!(escape(b"\\"), stay(Some(b'\\')));
        assert_eq!(escape(&[0x01]), stay(Some(1)));
        assert_eq!(escape(&[0xe9]), stay(Some(0xe9)));
        for bad in [
            &b"^?"[..],
            b"^^^",
            b"ab",
            b"None",
            b"",
            "é".as_bytes(),
            b"\\^",
            b"^\xe9",
        ] {
            assert_eq!(escape(bad), Outcome::PassThrough, "{bad:?}");
        }
        assert_eq!(read_config(b"escapechar"), Outcome::PassThrough);
    }

    #[test]
    fn the_first_line_of_a_key_counts_and_a_longer_key_does_not() {
        assert_eq!(
            read_config(&conf(&["requesttty no", "requesttty yes"])),
            Outcome::PassThrough
        );
        assert_eq!(
            read_config(&conf(&["requesttty yes", "requesttty no"])),
            STAY
        );
        assert_eq!(
            read_config(&conf(&["remotecommandx ls", "xremotecommand ls"])),
            STAY
        );
        assert_eq!(read_config(&conf(&["hostname remotecommand ls"])), STAY);
    }

    #[test]
    fn a_single_dash_is_a_word_and_not_an_option() {
        let found = scan(&os(&["-"]));
        assert_eq!(found.host, Some(OsString::from("-")));
        assert!(found.ssh_args.is_empty() && !found.unknown);
        let found = scan(&os(&["-4"]));
        assert_eq!(found.host, None);
        assert_eq!(found.ssh_args, os(&["-4"]));
    }
}
