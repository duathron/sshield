//! The start command that opens bash on the host without a file there, and the payload that it reads.
//!
//! The command is run by the login shell of the user (sh, dash, bash, zsh, ksh, csh, tcsh, fish): it is one `exec sh -c '…'`
//! with single quotes and no single quote inside. It starts `bash`, tells the tool that it is ready (`RDY`), reads the
//! payload (Base64, no line break) from the terminal, confirms the length of what it decoded (`ACK`) and starts the last
//! shell with the payload as its rc from a pipe. Why the shell cannot be started, the command says in `NO:<reason>`.
//!
//! The payload is ASCII: a head of assignments made here, then `rc.bash`. Only checked values reach it: numbers, hex
//! identifiers, the checked name of a `tmux` session and the characters of the colour table.

use std::ffi::{OsStr, OsString};
use std::fmt::Write;
use std::io;

use crate::runtime_dir::random_bytes;
use crate::theme::{Depth, Rgb, Sign, Theme, foreground};

const RC: &str = include_str!("rc.bash");

/// The number of digits of the length of the payload in the bash part. Fixed, so that a payload which holds the bash
/// part (and so its own length) does not change its length when the number is filled in.
const LENGTH_WIDTH: usize = 8;

/// How long the bash part of a second shell waits for each of the two answers of the tool (the word, the payload).
const READ_SECONDS: u32 = 6;

/// How long bash 3 looks for its one-line start file in the pipe before it gives up, by the clock of bash (`SECONDS`: whole
/// seconds, so the real wait is between this number minus one and this number). A count of looks would take 3.4 s on a fast
/// machine and more than 8 s on a slow one (each look starts `sleep`).
const PIPE_SECONDS: u32 = 5;

/// The variable that tells the rc of a shell that it is a second one (`shsu`); its value is the identifier of the request
/// (`B2`), which the marks of that shell name. The rc takes it out of the environment.
const SECOND_MARK: &str = "__shld_sub";

/// The `PATH` of the clean environment of `--ir`.
const CLEAN_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// 128 random bits as 32 lower-case hex digits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Id(String);

impl Id {
    pub fn random() -> io::Result<Id> {
        Ok(Id::from_bytes(&random_bytes::<16>()?))
    }

    fn from_bytes(bytes: &[u8; 16]) -> Id {
        let mut text = String::with_capacity(32);
        for byte in bytes {
            // Writing to a `String` cannot fail.
            let _ = write!(text, "{byte:02x}");
        }
        Id(text)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The text of 32 characters that stands for the identifier in the bash part that the rc keeps for `shsu`: the
    /// rc puts the identifier of the request in its place (see `rc.bash`).
    pub(crate) fn placeholder() -> Id {
        Id("B".repeat(32))
    }

    /// 32 characters that are an identifier: lower-case hex digits.
    pub fn parse(text: &[u8]) -> Option<Id> {
        let valid = text.len() == 32 && text.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if valid {
            String::from_utf8(text.to_vec()).ok().map(Id)
        } else {
            None
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Modes {
    /// Incident response: a clean environment, no start files of the host, the history of the host kept whole.
    pub ir: bool,
    /// The shell writes no history on the host.
    pub no_history: bool,
    /// The name of a `tmux` session to open first. Checked again by `build`.
    pub tmux: Option<String>,
}

pub struct Bootstrap {
    /// What `ssh` runs on the host.
    pub command: OsString,
    /// What the tool sends after `RDY`: Base64, one line without the line break.
    pub payload: Vec<u8>,
    /// The length of what bash reads from it, as bash counts it (`${#p}`).
    pub decoded_len: usize,
    /// `B`: in the command, so known to the host. Only says that the command is ready.
    pub ready: Id,
    /// `M`: only in the payload. Marks the lines of the shell that the tool may trust.
    pub mark: Id,
}

impl Modes {
    /// The options of the user that have no fallback: `--ir` and `--no-history`, as the user typed them.
    pub fn promise(&self) -> Option<String> {
        match (self.ir, self.no_history) {
            (true, true) => Some("--ir and --no-history".to_string()),
            (true, false) => Some("--ir".to_string()),
            (false, true) => Some("--no-history".to_string()),
            (false, false) => None,
        }
    }

    /// All own options that are set, as the user typed them, joined by `and`; empty for none.
    pub fn names(&self) -> String {
        let mut names: Vec<&str> = Vec::new();
        if self.ir {
            names.push("--ir");
        }
        if self.no_history {
            names.push("--no-history");
        }
        if self.tmux.is_some() {
            names.push("--tmux");
        }
        names.join(" and ")
    }
}

/// The name of a `tmux` session: `[A-Za-z0-9_-]+`, nothing else (it goes into the payload as it is).
pub fn tmux_name(name: &OsStr) -> Option<String> {
    let text = name.to_str()?;
    let valid = !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    valid.then(|| text.to_string())
}

pub fn build(modes: &Modes, theme: &Theme, depth: Depth) -> io::Result<Bootstrap> {
    let ids = [Id::random()?, Id::random()?, Id::random()?];
    let [ready, mark, session] = ids;
    assemble(modes, theme, depth, ready, mark, &session)
}

/// `build` with the three identifiers given.
fn assemble(
    modes: &Modes,
    theme: &Theme,
    depth: Depth,
    ready: Id,
    mark: Id,
    session: &Id,
) -> io::Result<Bootstrap> {
    let tmux = match &modes.tmux {
        Some(name) => Some(tmux_name(OsStr::new(name)).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid tmux session name")
        })?),
        None => None,
    };
    // The payload holds the bash part of `shsu`, and that holds the length of the payload (as Base64). The digits have a
    // fixed width, so the length is the same for any number in them: made once with zeros, then with the length.
    let probe = bash_part(&Id::placeholder(), 0, modes.ir, true)?;
    let probe = payload_text(modes, tmux.as_deref(), theme, depth, &mark, &probe);
    let length = probe.len().div_ceil(3) * 4;
    let part = bash_part(&Id::placeholder(), length, modes.ir, true)?;
    let text = payload_text(modes, tmux.as_deref(), theme, depth, &mark, &part);
    let payload = base64(text.as_bytes());
    if payload.len() != length {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the length of the payload changed",
        ));
    }
    // `p=$(…)` takes the line breaks off the end.
    let decoded_len = text.trim_end_matches('\n').len();
    let command = start_command(modes, &ready, session, payload.len())?;
    Ok(Bootstrap {
        command: OsString::from(command),
        payload,
        decoded_len,
        ready,
        mark,
    })
}

/// The payload before Base64: assignments, then the rc. ASCII only; the colours and signs as `$'\ooo'` (bash 3.2 has no
/// `\u`).
fn payload_text(
    modes: &Modes,
    tmux: Option<&str>,
    theme: &Theme,
    depth: Depth,
    mark: &Id,
    part: &str,
) -> String {
    let flag = |on: bool| if on { "1" } else { "0" };
    let colour = |rgb: Rgb| ansi_c(foreground(depth, rgb).as_deref().unwrap_or(""));
    let sign = |s: Sign| (ansi_c(s.utf8), ansi_c(s.ascii));
    let (top, top_ascii) = sign(theme.top);
    let (bottom, bottom_ascii) = sign(theme.bottom);
    let (arrow, arrow_ascii) = sign(theme.arrow);
    let off = if depth == Depth::None { "" } else { "\x1b[0m" };
    let mut text = String::new();
    for (name, value) in [
        ("__shld_m", mark.as_str().to_string()),
        ("__shld_ir", flag(modes.ir).to_string()),
        ("__shld_nh", flag(modes.no_history).to_string()),
        ("__shld_tmux", tmux.unwrap_or("").to_string()),
        ("__shld_c_user", colour(theme.user)),
        ("__shld_c_host", colour(theme.host)),
        ("__shld_c_path", colour(theme.path)),
        ("__shld_c_frame", colour(theme.frame)),
        ("__shld_c_alarm", colour(theme.alarm)),
        ("__shld_c_off", ansi_c(off)),
        ("__shld_s_top", top),
        ("__shld_s_top_ascii", top_ascii),
        ("__shld_s_bottom", bottom),
        ("__shld_s_bottom_ascii", bottom_ascii),
        ("__shld_s_arrow", arrow),
        ("__shld_s_arrow_ascii", arrow_ascii),
        // For `shsu`: the bash part of the second shell, and the text in it that the identifier of a request replaces.
        ("__shld_part", format!("'{part}'")),
        ("__shld_ph", Id::placeholder().as_str().to_string()),
    ] {
        // Writing to a `String` cannot fail.
        let _ = writeln!(text, "{name}={value}");
    }
    text.push_str(RC);
    text
}

/// `$'…'` for bash: every byte that is not a letter or a digit as three octal digits. Bash 3.2 reads this, and the
/// result holds no quote, no backslash-letter and no byte above 0x7e.
fn ansi_c(text: &str) -> String {
    let mut out = String::from("$'");
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() {
            out.push(char::from(byte));
        } else {
            // Writing to a `String` cannot fail.
            let _ = write!(out, "\\{byte:03o}");
        }
    }
    out.push('\'');
    out
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Base64 (RFC 4648, with `=`), no line break.
fn base64(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let [a, b, c] = [0, 1, 2].map(|i| chunk.get(i).copied().unwrap_or(0));
        let bits = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(ALPHABET[(bits >> shift & 0x3f) as usize]);
            } else {
                out.push(b'=');
            }
        }
    }
    out
}

/// The digits of the length for the bash part, `None` when they do not fit in `LENGTH_WIDTH`.
fn length_field(length: usize) -> Option<String> {
    let digits = format!("{length:0LENGTH_WIDTH$}");
    (digits.len() == LENGTH_WIDTH).then_some(digits)
}

/// The part of bash 3 that runs before anything is asked of the terminal. Bash 3.2 asks `fstat` for the size of its start
/// file and reads that many bytes, no more; for a pipe that is what is in it at that moment (on Linux always 0, so
/// nothing is read). A start file that is the payload would be read in part, or not at all, whenever its writer is late.
/// So the start file is one short line, one write far below `PIPE_BUF`, and bash starts only when `-s` sees that line in
/// the pipe. The line reads the payload from a second pipe up to its end (`read -d ""`: that waits for a late writer),
/// closes both descriptors and runs the text by `eval`. No file is made: a here-string would be one in `/tmp` on bash 3.2.
/// The line is put into a variable first (bash 3.2 handles `\"` badly inside `<(…)`). Its quote and dollar sign come from
/// `printf` with octal codes: the part must hold no backslash before a quote, a dollar sign or a backslash, because `fish`
/// (a login shell of the host) reads `\\` in single quotes as one backslash and the command would break. Every expansion
/// is quoted, because `BASH_ENV` of the host may set `IFS` (to digits, for example). A pipe that reports no size, or a
/// line that does not come, ends it: `say` is the statement for that, run before anything was read from the terminal,
/// after both pipes are closed. The trial with `xy` finds a system with no size at once (the first byte is read, so one
/// is left; that read has a limit of two seconds); only a line that is late for a few seconds is waited for.
fn bash3_setup(say: &str) -> String {
    // The one place of the refusal: both pipes are closed first, so that a login shell after it has only what `sshd`
    // gave it.
    let say = format!("exec 3<&- 5<&-; {say}");
    format!(
        r#"if [ "${{BASH_VERSINFO[0]}}" -lt 4 ]; then exec 5< <(printf xy); read -r -t 2 -n 1 __shld_c <&5; [ -s /dev/fd/5 ] || {{ {say}; }}; exec 5<&-; __shld_q=$(printf "\042"); __shld_d=$(printf "\044"); __shld_l="IFS= read -r -d ${{__shld_q}}${{__shld_q}} __shld_e <&4; exec 3<&- 4<&-; eval ${{__shld_q}}unset __shld_e; ${{__shld_d}}__shld_e${{__shld_q}}"; exec 3< <(printf "%s\n" "$__shld_l"); __shld_n=$SECONDS; until [ -s /dev/fd/3 ]; do [ "$((SECONDS-__shld_n))" -lt {PIPE_SECONDS} ] || {{ {say}; }}; sleep 0.01; done; fi; "#
    )
}

/// The start of the last shell on bash 3: the one-line start file on descriptor 3 (see `bash3_setup`), the payload on 4.
const BASH3_EXEC: &str = r#"exec bash --rcfile /dev/fd/3 -i 4< <(printf %s "$p")"#;

/// The part that runs in bash, as the text for `bash -c '…'`: it holds no single quote. Both the start command and the
/// rc of a later shell use it, so it is made here only. The line `RDY` asks for the payload (`length` bytes of Base64), `ACK`
/// reports what bash decoded, then the last shell starts with the payload as its rc: from bash 4 on as `ENV` of a
/// shell in POSIX mode (the rc switches back at once), on bash 3 as `--rcfile` with a start file that is one line (why:
/// `bash3_setup`). With `ir`, bash 3 is refused before anything is read: `--rcfile` reads `/etc/bash.bashrc` on some
/// systems, which `ir` must not run.
///
/// `second` is the part of the shell that `shsu` starts under `sudo`. A program on the host can fake `RDY` while the user
/// types the password, and `sudo` takes a long payload badly there (measured: with `pwfeedback` it counts as wrong
/// passwords, and the rest reaches the next prompt). So the tool answers `RDY` with a word of 32 characters and a `%`
/// first; this part reads up to the `%` and sends the last 32 characters of that back as `OK:<word>`, and only then does
/// the tool send the payload. Keys that the user typed ahead (after `shsu`, before this prompt) are read before the word
/// and dropped with it, as `sudo` itself drops them when it asks for a password; a `%` among them ends the read early
/// and the answer is wrong, so the request fails and nothing is sent. Each read has a time limit: a tool
/// that does not answer leaves the user at the old prompt, not in a shell that waits. The shell is told that it is a second
/// one by a variable that its rc takes out of the environment at once. The session and the connection come as `$1` and
/// `$2`, because `sudo` does not pass the environment.
pub(crate) fn bash_part(ready: &Id, length: usize, ir: bool, second: bool) -> io::Result<String> {
    bash_part_then(ready, length, ir, second, "exit 1")
}

/// `bash_part`, where `then` is what the first shell does after it said `NO:pipe`: `exit 1` when an option of the user has
/// no fallback, else the login shell of the user (the same words as after a refusal of the command, see `start_command`).
fn bash_part_then(
    ready: &Id,
    length: usize,
    ir: bool,
    second: bool,
    then: &str,
) -> io::Result<String> {
    let length = length_field(length)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the payload is too long"))?;
    let b = ready.as_str();
    let four = r#"[ "${BASH_VERSINFO[0]}" -ge 4 ]"#;
    if !second {
        let refuse = if ir {
            format!(r#"{four} || {{ printf "\001SHD:{b}:NO:bash3\001"; exit 1; }}; "#)
        } else {
            bash3_setup(&format!(r#"printf "\001SHD:{b}:NO:pipe\001"; {then}"#))
        };
        return Ok(format!(
            r#"{refuse}s=$(stty -g); stty raw -echo; printf "\001SHD:{b}:RDY\001"; p=$(head -c {length} | base64 -d); stty "$s"; printf "\001SHD:{b}:ACK:${{#p}}\001"; if {four}; then ENV=/dev/fd/3 exec bash --posix -i 3< <(printf %s "$p"); fi; {BASH3_EXEC}"#
        ));
    }
    let lead = r#"export SSHIELD_SESSION=$1; [ -z "$2" ] || export SSH_CONNECTION=$2; "#;
    let refuse = if ir {
        format!(r#"{four} || {{ printf "shld: --ir needs bash 4 or newer\n" >&2; exit 1; }}; "#)
    } else {
        bash3_setup(
            r#"printf "shld: this bash 3 cannot read its start from a pipe here, no shell was started\n" >&2; exit 1"#,
        )
    };
    let give_up = r#"{ stty "$s"; exit 1; }"#;
    // The payload read also ends at a newline, which the terminal makes of an Enter that was typed ahead, so what it gave
    // may be short: then the terminal comes back, one line says why, and no shell starts.
    // Before it leaves, the part reads what of the tool's word (32 characters and the `%`) is still to come, because the
    // word is the tool's answer to `RDY` and reaches the terminal at any time until then. A word that arrives in the
    // instant that `sudo` sees its command exit leaves `sudo` waiting for input for ever (sudo 1.9.16, `use_pty`; the
    // user sees no prompt, and Ctrl-C does not end it): what helps is this read, by the builder's measurement, not the
    // `stty` and `printf` after it (they only come between the read and the exit). The chunk of 32 or more is the word,
    // a `%` that was typed ahead gives a shorter one. The loop ends at `READ_SECONDS` by the clock and each read has the
    // same limit, so the whole cut takes about twice `READ_SECONDS` (about 12 s) in the worst case, not 6 s.
    let cut = format!(
        r#"{{ k=; e=$((SECONDS+{READ_SECONDS})); while [ "${{#k}}" -lt 32 ] && [ "$SECONDS" -lt "$e" ]; do IFS= read -r -t {READ_SECONDS} -d % k || break; done; stty "$s"; printf "shld: keys typed ahead cut the start short, no shell was started\n" >&2; exit 1; }}"#
    );
    let get = format!(
        r#"s=$(stty -g); stty raw -echo; printf "\001SHD:{b}:RDY\001"; IFS= read -r -t {READ_SECONDS} -d % w || {give_up}; printf "\001SHD:{b}:OK:%s\001" "${{w: -32}}"; IFS= read -r -t {READ_SECONDS} -n {length} r || {give_up}; [ ${{#r}} -eq {length} ] || {cut}; p=$(printf %s "$r" | base64 -d); stty "$s"; printf "\001SHD:{b}:ACK:${{#p}}\001"; "#
    );
    let start = if ir {
        format!(
            r#"exec env -i HOME="$HOME" USER="$USER" LOGNAME="$LOGNAME" SHELL="$SHELL" TERM="$TERM" LANG="$LANG" SSH_CONNECTION="$SSH_CONNECTION" SSHIELD_SESSION="$SSHIELD_SESSION" PATH={CLEAN_PATH} {SECOND_MARK}={b} ENV=/dev/fd/3 bash --posix -i 3< <(printf %s "$p")"#
        )
    } else {
        format!(
            r#"if {four}; then {SECOND_MARK}={b} ENV=/dev/fd/3 exec bash --posix -i 3< <(printf %s "$p"); fi; {SECOND_MARK}={b} {BASH3_EXEC}"#
        )
    };
    Ok(format!("{lead}{refuse}{get}{start}"))
}

/// The text of `text` inside `"…"` of `sh`.
fn in_double_quotes(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        if matches!(c, '\\' | '"' | '$' | '`') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// `env -i` with exactly the variables of `--ir` and the clean `PATH`, and a space after it.
fn clean_environment(session: &Id) -> String {
    format!(
        r#"env -i HOME="$HOME" USER="$USER" LOGNAME="$LOGNAME" SHELL="$SHELL" TERM="$TERM" LANG="$LANG" SSH_CONNECTION="$SSH_CONNECTION" SSHIELD_SESSION={} PATH={CLEAN_PATH} "#,
        session.as_str()
    )
}

/// The choice of the shell, in one place. In this order: a trial start of bash (`bash --norc -c :`, because `command -v`
/// finds a bash that is locked or broken), `base64`, `/dev/fd` (without it bash would make a named pipe in `/tmp` for `<(…)`).
/// The first that fails gives its name as the reason, `NO:bash`, `NO:base64` or `NO:fd`. After that the login shell of
/// the user runs; with `ir` or `no_history` nothing runs, because their promise cannot be kept without this bash.
/// `SSHIELD_SESSION` is exported to every shell that this command starts. Both starts of bash have `--norc`: a bash built
/// with `SSH_SOURCE_BASHRC` (Debian, RHEL) reads `~/.bashrc` for `bash -c` when `sshd` started it, and it would run the
/// file of the host two times more than plain `ssh` does; the environment stays as `sshd` made it.
fn start_command(modes: &Modes, ready: &Id, session: &Id, length: usize) -> io::Result<String> {
    let (pre, path) = if modes.ir {
        // The clean `PATH` comes first, so that `env` itself is not taken from the `PATH` of the host user.
        (clean_environment(session), format!("PATH={CLEAN_PATH}; "))
    } else {
        (String::new(), String::new())
    };
    let after = if modes.ir || modes.no_history {
        "exit 1"
    } else {
        r#"exec "${SHELL:-/bin/sh}" -l"#
    };
    let part = in_double_quotes(&bash_part_then(ready, length, modes.ir, false, after)?);
    let b = ready.as_str();
    let s = session.as_str();
    Ok(format!(
        r#"exec sh -c '{path}SSHIELD_SESSION={s}; export SSHIELD_SESSION; R=bash; if {pre}bash --norc -c : >/dev/null 2>&1; then R=base64; if {pre}sh -c "command -v base64 >/dev/null 2>&1"; then R=fd; if [ -e /dev/fd/0 ]; then exec {pre}bash --norc -c "{part}"; fi; fi; fi; printf "\001SHD:{b}:NO:$R\001"; {after}'"#
    ))
}

/// The programs that the start command, the bash part of `shsu` and the rc start on the host, and when. One table, so
/// that the receipt can say under `visible` what a host with a process log sees; a test compares it with the text of the
/// command, the bash parts and the rc. Builtins of `sh` and bash (`printf`, `read`, `exec`, `command`) are not programs.
pub struct HostProgram {
    pub name: &'static str,
    /// What has to have happened for the program to have been started.
    pub needs: Needs,
}

/// What has to have happened in a session for a program of the table to have been started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Needs {
    /// A session of the tool that was opened: the start command ran.
    Always,
    /// A host with bash 3: the tool cannot tell whether it is one.
    Bash3,
    /// `--ir`.
    Ir,
    /// A `shsu` in the session.
    Shsu,
    /// `--tmux`.
    Tmux,
}

pub const HOST_PROGRAMS: &[HostProgram] = &[
    HostProgram {
        name: "sh",
        needs: Needs::Always,
    },
    HostProgram {
        name: "bash",
        needs: Needs::Always,
    },
    HostProgram {
        name: "base64",
        needs: Needs::Always,
    },
    HostProgram {
        name: "stty",
        needs: Needs::Always,
    },
    HostProgram {
        name: "head",
        needs: Needs::Always,
    },
    HostProgram {
        name: "sleep",
        needs: Needs::Bash3,
    },
    HostProgram {
        name: "env",
        needs: Needs::Ir,
    },
    HostProgram {
        name: "sudo",
        needs: Needs::Shsu,
    },
    HostProgram {
        name: "tmux",
        needs: Needs::Tmux,
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::CATPPUCCIN;
    use std::process::Command;

    fn modes(ir: bool, no_history: bool, tmux: Option<&str>) -> Modes {
        Modes {
            ir,
            no_history,
            tmux: tmux.map(str::to_string),
        }
    }

    fn id(fill: u8) -> Id {
        Id::from_bytes(&[fill; 16])
    }

    fn made(m: &Modes, depth: Depth) -> Bootstrap {
        assemble(m, &CATPPUCCIN, depth, id(0x11), id(0x22), &id(0x33)).unwrap()
    }

    fn text(b: &Bootstrap) -> String {
        String::from_utf8(b.command.clone().into_vec()).unwrap()
    }

    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn base64_matches_the_vectors_of_rfc_4648() {
        for (plain, coded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(plain.as_bytes()), coded.as_bytes(), "{plain:?}");
        }
        // The two characters that differ from the URL alphabet, and every value of a byte once.
        assert_eq!(base64(&[0xfb, 0xff]), b"+/8=");
        let all: Vec<u8> = (0..=255).collect();
        let coded = base64(&all);
        assert!(coded.iter().all(|b| ALPHABET.contains(b) || *b == b'='));
        assert_eq!(coded.len(), 344);
        assert_eq!(&coded[..8], b"AAECAwQF");
    }

    #[test]
    fn an_identifier_is_32_lower_case_hex_digits_and_two_differ() {
        let a = Id::random().unwrap();
        let b = Id::random().unwrap();
        assert_ne!(a, b);
        for one in [&a, &b] {
            assert_eq!(one.as_str().len(), 32);
            assert!(
                one.as_str()
                    .bytes()
                    .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
            );
        }
        assert_eq!(
            Id::from_bytes(&[
                0x00, 0x01, 0x0a, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xab, 0xcd
            ])
            .as_str(),
            "00010aff00000000000000000000abcd"
        );
    }

    #[test]
    fn build_makes_three_different_identifiers_each_time() {
        let m = modes(false, false, None);
        let one = build(&m, &CATPPUCCIN, Depth::TrueColor).unwrap();
        let two = build(&m, &CATPPUCCIN, Depth::TrueColor).unwrap();
        assert_ne!(one.ready, two.ready);
        assert_ne!(one.mark, two.mark);
        assert_ne!(one.ready, one.mark);
        assert_ne!(one.command, two.command);
        assert_ne!(one.payload, two.payload);
    }

    #[test]
    fn a_tmux_name_is_letters_digits_underscore_and_hyphen_only() {
        for good in ["a", "work", "A-b_9", "0"] {
            assert_eq!(tmux_name(OsStr::new(good)).as_deref(), Some(good));
        }
        for bad in [
            "", "$(id)", "a;b", "a b", "a\nb", "a\n", "\n", "a.b", "a:b", "`id`", "a'b", "a\"b",
            "ä", "a/b", "a|b", "a&b", "a\0b",
        ] {
            assert_eq!(tmux_name(OsStr::new(bad)), None, "{bad:?}");
        }
        assert_eq!(tmux_name(OsStr::new("-")).as_deref(), Some("-"));
        use std::os::unix::ffi::OsStrExt;
        assert_eq!(tmux_name(OsStr::from_bytes(&[0xff])), None);
    }

    #[test]
    fn build_refuses_a_tmux_name_that_was_not_checked() {
        for bad in ["$(id)", "a;b", "", "a\nb"] {
            let result = build(&modes(false, false, Some(bad)), &CATPPUCCIN, Depth::None);
            assert_eq!(
                result.err().map(|e| e.kind()),
                Some(io::ErrorKind::InvalidInput),
                "{bad:?}"
            );
        }
        let ok = made(&modes(false, false, Some("work-1")), Depth::None);
        let decoded = String::from_utf8(decode(&ok.payload)).unwrap();
        assert!(decoded.contains("\n__shld_tmux=work-1\n"));
        let none = made(&modes(false, false, None), Depth::None);
        assert!(
            String::from_utf8(decode(&none.payload))
                .unwrap()
                .contains("\n__shld_tmux=\n")
        );
    }

    /// The decoding of the system, not the function under test.
    fn decode(payload: &[u8]) -> Vec<u8> {
        use std::io::Write as _;
        use std::process::Stdio;
        let mut child = Command::new("base64")
            .arg("-d")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let data = payload.to_vec();
        let writer = std::thread::spawn(move || stdin.write_all(&data));
        let out = child.wait_with_output().unwrap();
        writer.join().unwrap().unwrap();
        assert!(out.status.success());
        out.stdout
    }

    #[test]
    fn the_payload_is_ascii_without_a_line_break_and_decodes_to_the_head_and_the_rc() {
        for (m, depth) in [
            (modes(false, false, None), Depth::TrueColor),
            (modes(true, false, None), Depth::Ansi256),
            (modes(false, true, Some("t_1")), Depth::None),
        ] {
            let b = made(&m, depth);
            assert!(b.payload.is_ascii());
            assert!(!b.payload.contains(&b'\n') && !b.payload.contains(&b'\r'));
            let decoded = decode(&b.payload);
            assert!(decoded.is_ascii());
            let decoded = String::from_utf8(decoded).unwrap();
            assert!(decoded.ends_with(RC));
            assert!(decoded.starts_with(&format!("__shld_m={}\n", b.mark.as_str())));
            assert!(RC.ends_with('\n') && !RC.ends_with("\n\n"));
            // What `$(…)` gives: the line break at the end is gone.
            assert_eq!(b.decoded_len, decoded.len() - 1);
            assert_eq!(b.decoded_len, decoded.trim_end_matches('\n').len());
        }
    }

    #[test]
    fn the_head_carries_the_modes_the_colours_and_both_forms_of_each_sign() {
        let all = String::from_utf8(decode(
            &made(&modes(true, false, None), Depth::TrueColor).payload,
        ))
        .unwrap();
        let head: Vec<&str> = all.lines().take(16).collect();
        assert_eq!(head[1], "__shld_ir=1");
        assert_eq!(head[2], "__shld_nh=0");
        assert_eq!(head[3], "__shld_tmux=");
        // Mauve as 24 bit: ESC [ 3 8 ; 2 ; 203 ; 166 ; 247 m
        assert_eq!(
            head[4],
            r"__shld_c_user=$'\033\13338\0732\073203\073166\073247m'"
        );
        assert_eq!(head[9], r"__shld_c_off=$'\033\1330m'");
        assert_eq!(head[10], r"__shld_s_top=$'\342\225\255\342\224\200'");
        assert_eq!(head[11], r"__shld_s_top_ascii=$'\053\055'");
        assert_eq!(head[12], r"__shld_s_bottom=$'\342\225\260\342\224\200'");
        assert_eq!(head[13], r"__shld_s_bottom_ascii=$'\053\055'");
        assert_eq!(head[14], r"__shld_s_arrow=$'\342\235\257'");
        assert_eq!(head[15], r"__shld_s_arrow_ascii=$'\076'");
        let nh = String::from_utf8(decode(
            &made(&modes(false, true, None), Depth::None).payload,
        ))
        .unwrap();
        assert!(nh.contains("\n__shld_ir=0\n__shld_nh=1\n"));
        // No colours at all: the values are empty and so is the reset.
        for name in [
            "__shld_c_user",
            "__shld_c_host",
            "__shld_c_path",
            "__shld_c_frame",
            "__shld_c_alarm",
            "__shld_c_off",
        ] {
            assert!(nh.contains(&format!("\n{name}=$''\n")), "{name}");
        }
    }

    #[test]
    fn ansi_c_writes_every_byte_but_letters_and_digits_in_octal() {
        assert_eq!(ansi_c(""), "$''");
        assert_eq!(ansi_c("aZ09"), "$'aZ09'");
        assert_eq!(ansi_c("a b'\\\n"), r"$'a\040b\047\134\012'");
        assert_eq!(ansi_c("\u{276f}"), r"$'\342\235\257'");
    }

    #[test]
    fn the_length_has_a_fixed_width_and_the_bash_part_keeps_its_length() {
        let ready = id(0x11);
        assert_eq!(length_field(0).as_deref(), Some("00000000"));
        assert_eq!(length_field(1234).as_deref(), Some("00001234"));
        assert_eq!(length_field(99_999_999).as_deref(), Some("99999999"));
        assert_eq!(length_field(100_000_000), None);
        for ir in [false, true] {
            let short = bash_part(&ready, 7, ir, false).unwrap();
            let long = bash_part(&ready, 99_999_999, ir, false).unwrap();
            assert_eq!(short.len(), long.len());
            assert!(short.contains("head -c 00000007 |"));
            assert!(long.contains("head -c 99999999 |"));
            assert!(bash_part(&ready, 100_000_000, ir, false).is_err());
        }
    }

    #[test]
    fn the_bash_part_holds_no_single_quote_no_line_break_and_no_history_character() {
        for ir in [false, true] {
            let part = bash_part(&id(0x44), 1234, ir, false).unwrap();
            assert!(part.is_ascii());
            assert!(!part.contains(['\'', '\n', '!']), "{part}");
            assert_eq!(part.contains("NO:bash3"), ir);
            assert!(part.contains(&format!("SHD:{}:RDY", "44".repeat(16))));
            assert!(part.contains(&format!("SHD:{}:ACK:${{#p}}", "44".repeat(16))));
            // The refusal of bash 3 comes first, before anything is read from the terminal.
            if ir {
                assert!(part.find("NO:bash3") < part.find("stty raw"));
            }
        }
    }

    #[test]
    fn the_command_is_one_exec_sh_with_two_single_quotes_and_nothing_a_shell_would_change() {
        for (m, depth) in [
            (modes(false, false, None), Depth::TrueColor),
            (modes(true, false, None), Depth::Ansi256),
            (modes(false, true, Some("t")), Depth::None),
        ] {
            let command = text(&made(&m, depth));
            assert!(command.starts_with("exec sh -c '") && command.ends_with('\''));
            assert_eq!(command.matches('\'').count(), 2, "{command}");
            assert!(command.is_ascii());
            assert!(!command.contains(['\n', '\r', '!']));
            // The payload and the mark are not in it.
            assert!(!command.contains(&"22".repeat(16)));
            assert!(command.contains(&"11".repeat(16)));
            assert!(command.contains(&format!("SSHIELD_SESSION={}", "33".repeat(16))));
        }
    }

    #[test]
    fn the_checks_come_in_the_order_bash_base64_fd_and_each_names_its_reason() {
        let command = text(&made(&modes(false, false, None), Depth::None));
        let at = |needle: &str| command.find(needle).unwrap_or_else(|| panic!("{needle}"));
        assert!(at("R=bash;") < at("bash --norc -c : >/dev/null 2>&1"));
        assert!(at("bash --norc -c : >/dev/null 2>&1") < at("R=base64;"));
        assert!(at("R=base64;") < at("command -v base64"));
        assert!(at("command -v base64") < at("R=fd;"));
        assert!(at("R=fd;") < at("[ -e /dev/fd/0 ]"));
        assert!(at("[ -e /dev/fd/0 ]") < at("exec bash --norc -c \""));
        assert!(at("exec bash --norc -c \"") < at(":NO:$R"));
        assert!(!command.contains("command -v bash"));
    }

    #[test]
    fn after_a_refusal_the_login_shell_runs_but_with_ir_or_no_history_nothing_does() {
        let login = r#"exec "${SHELL:-/bin/sh}" -l"#;
        let plain = text(&made(&modes(false, false, Some("a")), Depth::None));
        assert!(plain.ends_with(&format!("; {login}'")));
        assert!(!plain.contains("exit 1"));
        for m in [
            modes(true, false, None),
            modes(false, true, None),
            modes(true, true, None),
        ] {
            let strict = text(&made(&m, Depth::None));
            assert!(strict.ends_with("; exit 1'"), "{strict}");
            assert!(!strict.contains("${SHELL:-/bin/sh}"));
        }
    }

    #[test]
    fn only_ir_starts_with_a_clean_environment_and_each_start_of_bash_in_it() {
        let plain = text(&made(&modes(false, true, None), Depth::None));
        assert!(!plain.contains("env -i"));
        let ir = text(&made(&modes(true, false, None), Depth::None));
        let clean = format!(
            r#"env -i HOME="$HOME" USER="$USER" LOGNAME="$LOGNAME" SHELL="$SHELL" TERM="$TERM" LANG="$LANG" SSH_CONNECTION="$SSH_CONNECTION" SSHIELD_SESSION={} PATH=/usr/sbin:/usr/bin:/sbin:/bin "#,
            "33".repeat(16)
        );
        // The trial start, the check of base64 and the bash part: three starts, none without it.
        assert_eq!(ir.matches(&clean).count(), 3, "{ir}");
        assert!(ir.contains(&format!("if {clean}bash --norc -c : >/dev/null")));
        assert!(ir.contains(&format!("if {clean}sh -c \"command -v base64")));
        assert!(ir.contains(&format!("exec {clean}bash --norc -c \"")));
        assert!(ir.contains("NO:bash3"));
        assert!(!plain.contains("NO:bash3"));
    }

    #[test]
    fn the_bash_part_comes_out_of_double_quotes_of_sh_as_it_went_in() {
        let part = bash_part(&id(0x55), 4321, true, false).unwrap();
        let quoted = in_double_quotes(&part);
        let out = Command::new("sh")
            .arg("-c")
            .arg(format!("printf %s \"{quoted}\""))
            .output()
            .unwrap();
        assert_eq!(String::from_utf8(out.stdout).unwrap(), part);
        // Null control: without the quoting `sh` changes the text.
        let raw = Command::new("sh")
            .arg("-c")
            .arg(format!("printf %s \"{part}\""))
            .output()
            .unwrap();
        assert_ne!(String::from_utf8_lossy(&raw.stdout), part);
        assert_eq!(in_double_quotes(r#"a\"$`b"#), r#"a\\\"\$\`b"#);
        assert_eq!(in_double_quotes("plain ${x}"), "plain \\${x}");
    }

    #[test]
    fn with_ir_the_clean_path_is_the_very_first_statement_so_env_is_not_taken_from_the_host_path() {
        let ir = text(&made(&modes(true, false, None), Depth::None));
        assert!(
            ir.starts_with("exec sh -c 'PATH=/usr/sbin:/usr/bin:/sbin:/bin; SSHIELD_SESSION="),
            "{ir}"
        );
        // Null control: without `ir` the `PATH` of the host user stays what it is.
        for m in [modes(false, false, None), modes(false, true, Some("t"))] {
            let plain = text(&made(&m, Depth::None));
            assert!(plain.starts_with("exec sh -c 'SSHIELD_SESSION="), "{plain}");
            assert!(!plain.contains("PATH="));
        }
    }

    #[test]
    fn an_identifier_is_parsed_from_32_lower_case_hex_digits_only() {
        let good = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            Id::parse(good.as_bytes()).as_ref().map(Id::as_str),
            Some(good)
        );
        for bad in [
            "",
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0",
            "0123456789ABCDEF0123456789ABCDEF",
            "0123456789abcdef0123456789abcdeg",
            "0123456789abcdef0123456789abcde\n",
        ] {
            assert_eq!(Id::parse(bad.as_bytes()), None, "{bad:?}");
        }
        assert_eq!(Id::parse(&[0xff; 32]), None);
    }

    #[test]
    fn the_part_of_a_second_shell_holds_no_single_quote_no_line_break_and_no_history_character() {
        for ir in [false, true] {
            let part = bash_part(&id(0x44), 1234, ir, true).unwrap();
            assert!(part.is_ascii());
            assert!(!part.contains(['\'', '\n', '!']), "{part}");
            // The word first, sent back as `OK`, and only then the payload is read.
            let at = |needle: &str| {
                part.find(needle)
                    .unwrap_or_else(|| panic!("{needle}: {part}"))
            };
            assert!(at("RDY") < at("-d % w"));
            assert!(at("-d % w") < at(":OK:%s"));
            // Up to the `%` that the tool sends after the word, and the last 32 characters of that are the answer: what
            // the user typed before is not part of it.
            assert!(part.contains(r#""${w: -32}""#), "{part}");
            assert!(at(":OK:%s") < at("-n 00001234 r"));
            assert!(at("-n 00001234 r") < at(":ACK:"));
            assert!(at("stty raw") < at("RDY"));
            // Every read has a time limit, and a failed read gives the terminal back and ends with status 1.
            assert_eq!(part.matches("read -r -t 6 -d % w").count(), 1);
            assert_eq!(part.matches("read -r -t 6 -n 00001234 r").count(), 1);
            // A read that ended early (a newline or a `%` that was typed ahead) is not a payload: the part gives up.
            // But first it reads the rest of the word that the tool sent (up to the next `%`, bounded by the same limit):
            // the tool's last byte must be in the part before the part leaves, or `sudo` can be left waiting.
            assert_eq!(
                part.matches(r#"[ ${#r} -eq 00001234 ] || { k=; e=$((SECONDS+6)); while [ "${#k}" -lt 32 ] && [ "$SECONDS" -lt "$e" ]; do IFS= read -r -t 6 -d % k || break; done; stty "$s"; printf "shld: keys typed ahead cut the start short, no shell was started\n" >&2; exit 1; }"#)
                    .count(),
                1,
                "{part}"
            );
            assert!(at("-n 00001234 r") < at("${#r} -eq 00001234"));
            assert!(at("${#r} -eq 00001234") < at("base64 -d"));
            assert!(!part.contains("-n 32"));
            assert_eq!(part.matches(r#"|| { stty "$s"; exit 1; }"#).count(), 2);
            assert!(part.contains(&format!("__shld_sub={}", id(0x44).as_str())));
            assert_eq!(part.contains("env -i"), ir);
            assert!(part.contains("export SSHIELD_SESSION=$1"));
        }
    }

    #[test]
    fn the_part_of_a_second_shell_keeps_its_length_and_the_part_of_the_first_login_has_none_of_it()
    {
        let ready = id(0x11);
        for ir in [false, true] {
            let short = bash_part(&ready, 7, ir, true).unwrap();
            let long = bash_part(&ready, 99_999_999, ir, true).unwrap();
            assert_eq!(short.len(), long.len());
            assert!(bash_part(&ready, 100_000_000, ir, true).is_err());
            // Null control: the first login asks for no word, has no time limit and sets no mark of a second shell.
            let first = bash_part(&ready, 7, ir, false).unwrap();
            for only_second in [":OK:", "read -r -t 6", "__shld_sub", "SSHIELD_SESSION=$1"] {
                assert!(!first.contains(only_second), "{only_second}");
                assert!(short.contains(only_second), "{only_second}");
            }
            assert!(first.contains("head -c 00000007 |"));
        }
    }

    #[test]
    fn the_payload_holds_the_part_for_shsu_with_the_length_of_the_payload_and_the_place_for_the_identifier()
     {
        for (m, depth) in [
            (modes(false, false, None), Depth::TrueColor),
            (modes(true, false, None), Depth::Ansi256),
            (modes(false, true, Some("t_1")), Depth::None),
        ] {
            let b = made(&m, depth);
            let decoded = String::from_utf8(decode(&b.payload)).unwrap();
            let part = decoded
                .lines()
                .find_map(|l| l.strip_prefix("__shld_part='"))
                .and_then(|l| l.strip_suffix('\''))
                .unwrap_or_else(|| panic!("{decoded}"));
            let place = Id::placeholder();
            assert!(decoded.contains(&format!("\n__shld_ph={}\n", place.as_str())));
            // The three words of the handshake, and the identifier of the shell in each way of starting it (one with `--ir`).
            assert_eq!(
                part.matches(place.as_str()).count(),
                if m.ir { 4 } else { 5 }
            );
            assert_eq!(
                part,
                bash_part(&place, b.payload.len(), m.ir, true).unwrap()
            );
            assert!(part.contains(&format!("-n {:08} r", b.payload.len())));
            // Null control: the length of another payload is another number.
            assert_ne!(
                part,
                bash_part(&place, b.payload.len() + 4, m.ir, true).unwrap()
            );
        }
    }

    #[test]
    fn no_bash_of_the_tool_reads_the_bashrc_of_the_host_for_its_own_start() {
        // A bash built with `SSH_SOURCE_BASHRC` reads `~/.bashrc` for `bash -c` when `sshd` started it.
        let sudo = RC
            .lines()
            .filter(|l| l.contains("command sudo -H"))
            .collect::<Vec<_>>();
        assert_eq!(sudo.len(), 2);
        for line in sudo {
            assert!(line.contains(" bash --norc -c "), "{line}");
        }
        // The interactive shell is meant to read nothing but the payload: `-i` and `--rcfile`/`ENV`, never a plain `bash -c`.
        for ir in [false, true] {
            for second in [false, true] {
                let part = bash_part(&Id::placeholder(), 8, ir, second).unwrap();
                assert!(!part.contains("bash -c"), "{part}");
            }
        }
    }

    /// The one-line start file of bash 3, as bash reads it: the text of `__shld_l` in a part, without the quoting.
    fn start_line(part: &str) -> String {
        let begin =
            part.find("__shld_l=\"").unwrap_or_else(|| panic!("{part}")) + "__shld_l=\"".len();
        let end = part
            .find("\"; exec 3< <(")
            .unwrap_or_else(|| panic!("{part}"));
        part[begin..end]
            .replace("${__shld_q}", "\"")
            .replace("${__shld_d}", "$")
    }

    #[test]
    fn bash_3_starts_from_a_one_line_start_file_and_reads_the_text_from_a_second_pipe() {
        let first = bash_part(&id(0x44), 1234, false, false).unwrap();
        let second = bash_part(&id(0x44), 1234, false, true).unwrap();
        let own = format!("__shld_sub={} ", id(0x44).as_str());
        for (part, mark) in [(&first, ""), (&second, own.as_str())] {
            let at = |needle: &str| {
                part.find(needle)
                    .unwrap_or_else(|| panic!("{needle}: {part}"))
            };
            // Only bash 3 takes this way; the way for bash 4 and newer is the old one.
            assert!(
                part.contains(r#"if [ "${BASH_VERSINFO[0]}" -lt 4 ]; then exec 5< <(printf xy); "#)
            );
            // In this order: the trial, the line, the wait, and all of it before anything is asked of the terminal.
            assert!(at("printf xy") < at("read -r -t 2 -n 1 __shld_c <&5"));
            assert!(at("read -r -t 2 -n 1 __shld_c <&5") < at("[ -s /dev/fd/5 ] ||"));
            assert!(at("[ -s /dev/fd/5 ] ||") < at("exec 5<&-;"));
            assert!(at("exec 5<&-;") < at("__shld_l=\""));
            assert!(at("__shld_l=\"") < at(r#"exec 3< <(printf "%s\n" "$__shld_l")"#));
            assert!(at(r#"exec 3< <(printf "%s\n" "$__shld_l")"#) < at("until [ -s /dev/fd/3 ]"));
            assert!(at("until [ -s /dev/fd/3 ]") < at("stty raw"));
            assert!(at("sleep 0.01; done; fi; ") < at("stty raw"));
            assert_eq!(part.matches("-s /dev/fd/").count(), 2);
            // The limit: 5 seconds by the clock of bash, looked at every 10 ms (quoted: `IFS` may hold digits).
            assert!(
                part.contains(r#"[ "$((SECONDS-__shld_n))" -lt 5 ] ||"#),
                "{part}"
            );
            assert!(part.contains("sleep 0.01;"));
            assert!(part.contains("__shld_n=$SECONDS; until [ -s /dev/fd/3 ]"));
            assert!(!part.contains("__shld_n+1"), "{part}");
            // The last shell: the line on 3, the text on 4, and no start file from a process substitution any more.
            assert!(part.ends_with(&format!(
                r#"{mark}exec bash --rcfile /dev/fd/3 -i 4< <(printf %s "$p")"#
            )));
            assert!(!part.contains("--rcfile <("), "{part}");
            // No file: no here-string and no here-document (bash 3.2 writes both to a file in `/tmp`).
            assert!(!part.contains("<<"), "{part}");
        }
        // Null control: the part of a shell that is bash 4 or newer has the old start and none of this.
        assert!(first.contains("ENV=/dev/fd/3 exec bash --posix -i 3< <(printf %s \"$p\")"));
        assert_eq!(first.matches("exec bash --rcfile").count(), 1);
    }

    #[test]
    fn the_one_line_start_file_reads_to_the_end_closes_both_pipes_runs_the_text_and_keeps_nothing()
    {
        for second in [false, true] {
            let part = bash_part(&id(0x44), 1234, false, second).unwrap();
            let line = start_line(&part);
            assert_eq!(
                line,
                r#"IFS= read -r -d "" __shld_e <&4; exec 3<&- 4<&-; eval "unset __shld_e; $__shld_e""#
            );
            // One write far below `PIPE_BUF` (512 on macOS), so that the size that bash 3 asks for is the whole line.
            assert!(line.len() + 1 < 128, "{line}");
            // The variable of the text goes first, inside the text that `eval` gets, so that `$?` is the one of the rc.
            assert!(line.find("unset __shld_e") < line.find("$__shld_e\""));
            // The quote and the dollar sign of the line are made by `printf` with octal codes, as `"` and `$`.
            assert!(part.contains(r#"__shld_q=$(printf "\042"); __shld_d=$(printf "\044"); "#));
        }
    }

    #[test]
    fn no_part_holds_a_backslash_before_a_quote_a_dollar_sign_a_backtick_or_a_backslash() {
        // `fish`, a login shell of the host, reads `\\` inside single quotes as one backslash, so the command that `sh`
        // gets would differ from the one that was built (measured in the lab container: `unexpected EOF`).
        for ir in [false, true] {
            for second in [false, true] {
                let part = bash_part(&id(0x44), 1234, ir, second).unwrap();
                let bytes = part.as_bytes();
                for pair in bytes.windows(2) {
                    assert!(
                        !(pair[0] == b'\\'
                            && matches!(pair[1], b'"' | b'$' | b'`' | b'\\' | b'\'')),
                        "{part}"
                    );
                }
            }
        }
        // Null control: the windows do see such a pair.
        assert!(
            "a\\\"b"
                .as_bytes()
                .windows(2)
                .any(|p| p[0] == b'\\' && p[1] == b'"')
        );
    }

    #[test]
    fn the_part_of_ir_has_no_way_for_bash_3_at_all_it_refuses_bash_3_first() {
        for second in [false, true] {
            let part = bash_part(&id(0x44), 1234, true, second).unwrap();
            assert!(!part.contains("printf xy"), "{part}");
            assert!(!part.contains("__shld_l"), "{part}");
        }
        // Null control: without `ir` both have it.
        for second in [false, true] {
            assert!(
                bash_part(&id(0x44), 1234, false, second)
                    .unwrap()
                    .contains("printf xy")
            );
        }
    }

    #[test]
    fn a_pipe_that_does_not_work_is_said_before_anything_is_asked_of_the_terminal() {
        // First shell: the reason for the tool, then what the command was told to do after a refusal.
        let login = r#"exec "${SHELL:-/bin/sh}" -l"#;
        let part = bash_part_then(&id(0x44), 1234, false, false, login).unwrap();
        let say = format!(
            r#"printf "\001SHD:{}:NO:pipe\001"; {login}"#,
            "44".repeat(16)
        );
        assert_eq!(
            part.matches(&format!("{{ exec 3<&- 5<&-; {say}; }}"))
                .count(),
            2,
            "{part}"
        );
        assert!(part.find("NO:pipe") < part.find("RDY"));
        assert!(part.find("NO:pipe") < part.find("stty"));
        // The plain `bash_part` ends the shell.
        let plain = bash_part(&id(0x44), 1234, false, false).unwrap();
        // (`\x7d` is the closing brace: a brace in a string would confuse the text scan of lab/tests/test_source_rules.py)
        assert!(plain.contains("NO:pipe\\001\"; exit 1; \x7d"), "{plain}");
        assert!(!plain.contains("SHELL"));
        // A second shell says it in one line on the error output, and ends with status 1: no root shell that looks started.
        let second = bash_part(&id(0x44), 1234, false, true).unwrap();
        let line = r#"printf "shld: this bash 3 cannot read its start from a pipe here, no shell was started\n" >&2; exit 1"#;
        assert_eq!(
            second
                .matches(&format!("{{ exec 3<&- 5<&-; {line}; }}"))
                .count(),
            2,
            "{second}"
        );
        assert!(second.find("no shell was started") < second.find("RDY"));
        assert!(!second.contains("NO:pipe"));
    }

    #[test]
    fn the_command_gives_the_login_shell_after_a_refusal_of_the_pipe_only_without_a_promise() {
        for (m, login) in [
            (modes(false, false, None), true),
            (modes(false, true, None), false),
            (modes(true, false, None), false),
        ] {
            let command = text(&made(&m, Depth::None));
            // Inside the double quotes of `sh`, so `"` and `$` carry a backslash.
            // (The closing brace of the group is written as a character code: a lone brace in a string would confuse the
            // text scan of lab/tests/test_source_rules.py.)
            let close = char::from(0x7d);
            let inside = format!(r#"NO:pipe\\001\"; exec \"\${{SHELL:-/bin/sh}}\" -l; {close}"#);
            assert_eq!(command.contains(&inside), login, "{command}");
            assert_eq!(
                command.contains(&format!(r#"NO:pipe\\001\"; exit 1; {close}"#)),
                !login && !m.ir
            );
        }
    }
    /// The words in command position of a piece of shell text, quotes and comments taken out: the first word of each
    /// simple command, after assignments and `exec`, `if`, `then`, `do`, `else`, `!`.
    fn command_words(text: &str) -> std::collections::BTreeSet<String> {
        let mut bare = String::new();
        let mut quote: Option<char> = None;
        for line in text.lines() {
            if line.trim_start().starts_with('#') {
                continue;
            }
            for c in line.chars() {
                match (quote, c) {
                    (None, '\'' | '"') => quote = Some(c),
                    (Some(q), c) if c == q => quote = None,
                    (Some(_), _) => {}
                    (None, ';' | '&' | '|' | '(' | ')' | '{' | '}' | '`') => bare.push('\n'),
                    (None, c) => bare.push(c),
                }
            }
            bare.push('\n');
        }
        let skip = ["exec", "if", "then", "do", "else", "elif", "!", "time"];
        bare.lines()
            .filter_map(|segment| {
                segment
                    .split_whitespace()
                    .find(|w| !skip.contains(w) && !(w.contains('=') && !w.starts_with('=')))
                    .map(str::to_string)
            })
            .collect()
    }

    #[test]
    fn the_table_of_programs_is_what_the_text_of_the_command_the_bash_parts_and_the_rc_start() {
        use std::collections::BTreeSet;
        // Builtins and keywords of `sh` and bash that stand in command position in these texts.
        let builtins: BTreeSet<&str> = [
            "printf", "read", "exit", "command", "[", "[[", "until", "for", "while", "fi", "done",
            "local", "export", "unset", "set", "shopt", "builtin", "case", "esac", "return",
            "eval", "declare", "alias", "bind", "history", "type", "printf-", "shsu", "in", "true",
            "false", "break", "continue", "shift", "trap", "source", ".", ":", "echo", "cd",
        ]
        .into();
        let mut found = BTreeSet::new();
        for ir in [false, true] {
            for second in [false, true] {
                let part = bash_part(&id(0x44), 1234, ir, second).unwrap();
                found.extend(command_words(&part));
            }
        }
        // The start command wraps the first part: the programs around it (`sh`, `env`, `bash`).
        found.extend(command_words(
            "exec sh -c 'R=bash; bash --norc -c :; sh -c x; exec env -i A=1 bash --norc -c y'",
        ));
        let table: BTreeSet<&str> = HOST_PROGRAMS.iter().map(|p| p.name).collect();
        let programs: BTreeSet<&str> = found
            .iter()
            .map(String::as_str)
            .filter(|w| {
                !builtins.contains(w)
                    && !w.starts_with("__shld")
                    && w.starts_with(|c: char| c.is_ascii_lowercase())
                    && w.chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c))
            })
            .collect();
        // Everything the parts start is in the table, and every program of the table but the two of the rc is started.
        assert!(
            programs.is_subset(&table),
            "not in the table: {:?}",
            programs.difference(&table)
        );
        for name in ["sh", "bash", "base64", "stty", "head", "sleep", "env"] {
            assert!(
                programs.contains(name) || name == "sleep",
                "{name} not started: {programs:?}"
            );
        }
        // `sleep` is in a command substitution of the bash 3 setup, `sudo` and `tmux` are in the rc.
        let all = text(&made(&modes(false, false, None), Depth::None));
        assert!(all.contains("sleep 0.01"), "{all}");
        for (name, call) in [("sudo", "command sudo"), ("tmux", "command tmux")] {
            assert!(table.contains(name));
            assert!(RC.contains(call), "{call}");
        }
        // Null control: a program that the rc would start and the table does not know is found by the same reading.
        let bad = command_words("a=1; curl http://x | sh");
        assert!(bad.contains("curl") && !table.contains("curl"));
    }

    #[test]
    fn the_condition_of_each_program_is_the_one_the_text_of_the_tool_has_for_it() {
        let needs = |name: &str| {
            HOST_PROGRAMS
                .iter()
                .find(|p| p.name == name)
                .map(|p| p.needs)
        };
        for name in ["sh", "bash", "base64", "stty", "head"] {
            assert_eq!(needs(name), Some(Needs::Always), "{name}");
        }
        assert_eq!(needs("sleep"), Some(Needs::Bash3));
        assert_eq!(needs("env"), Some(Needs::Ir));
        assert_eq!(needs("sudo"), Some(Needs::Shsu));
        assert_eq!(needs("tmux"), Some(Needs::Tmux));
        assert_eq!(HOST_PROGRAMS.len(), 9);
        // `env` is only in the text of the `--ir` start, `sudo` and `tmux` only behind their own words in the rc.
        let plain = text(&made(&modes(false, false, None), Depth::None));
        let ir = text(&made(&modes(true, false, None), Depth::None));
        assert!(
            !plain.contains("env -i") && ir.contains("env -i"),
            "{plain}\n{ir}"
        );
        // Null control: the five conditions all occur.
        for n in [
            Needs::Always,
            Needs::Bash3,
            Needs::Ir,
            Needs::Shsu,
            Needs::Tmux,
        ] {
            assert!(HOST_PROGRAMS.iter().any(|p| p.needs == n), "{n:?}");
        }
    }
}
