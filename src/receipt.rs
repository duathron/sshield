//! The receipt at the end of a session, on stderr: what the tool did on the host, what the owner of the host can see,
//! and where the record is. It says only what happened in this session; where the tool does not know whether something
//! happened, it says `may`. It never says "none found" about a check that did not run.
//!
//! Everything that comes from the record or the host goes through `sanitize` (one line) before it is printed.

use std::ffi::OsStr;
use std::io::{IsTerminal, Write};
use std::time::Duration;

use crate::bootstrap::{HOST_PROGRAMS, Modes, Needs};
use crate::clock;
use crate::record::event::Coverage;
use crate::record::{hex, verify::missing};
use crate::recording::Closed;
use crate::text::{Lines, sanitize};

/// What the receipt is made of.
pub struct Facts<'a> {
    pub host: &'a str,
    pub duration: Duration,
    /// How many commands the timeline wrote (or counted, with `--no-record`).
    pub commands: u64,
    pub coverage: &'a Coverage,
    pub modes: &'a Modes,
    /// How many times `shsu` ran in the session.
    pub shsu: usize,
    /// The shell of the tool came up on the host (the handshake saw `UP`). Only then is it known that the programs of the
    /// start command ran; before that they were asked for.
    pub up: bool,
    /// Why no host key was read (a line of the tool), when it was not.
    pub hostkey: Option<&'a str>,
    /// The record as it was closed; `None` with `--no-record`.
    pub record: Option<&'a Closed>,
}

/// The width of the label column.
const LABEL: usize = 9;

/// One line: the label (empty for a line that goes on), the text, and whether it is a warning.
struct Line {
    label: &'static str,
    text: String,
    warn: bool,
}

fn line(label: &'static str, text: impl Into<String>) -> Line {
    Line {
        label,
        text: text.into(),
        warn: false,
    }
}

fn warning(label: &'static str, text: impl Into<String>) -> Line {
    Line {
        label,
        text: text.into(),
        warn: true,
    }
}

/// A piece of text from outside, safe to print in one line.
fn one(text: &str) -> String {
    sanitize(text, Lines::One)
}

/// The receipt as text. With `color` the labels are bold and the warnings yellow; the words are the same without it.
pub fn text(facts: &Facts, color: bool) -> String {
    let paint = |text: &str, code: &str| {
        if color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    };
    let mut out = String::new();
    for line in lines(facts) {
        let label = format!("{:<LABEL$}", line.label);
        let label = if line.label.is_empty() {
            label
        } else {
            paint(&label, "1")
        };
        let body = if line.warn {
            paint(&line.text, "33")
        } else {
            line.text
        };
        out.push_str(&label);
        out.push_str(&body);
        out.push('\n');
    }
    out
}

/// Print the receipt on stderr: once, in one write, in colour only when stderr is a terminal and `NO_COLOR` is not set.
/// Nothing that goes wrong here reaches the user or changes the exit status of the session.
pub fn show(facts: &Facts) {
    let color = in_color(
        std::io::stderr().is_terminal(),
        std::env::var_os("COLORTERM").as_deref(),
        std::env::var_os("NO_COLOR").as_deref(),
    );
    let _ = std::io::stderr()
        .lock()
        .write_all(text(facts, color).as_bytes());
}

/// Colour only on a terminal, and not when `NO_COLOR` says no.
fn in_color(terminal: bool, colorterm: Option<&OsStr>, no_color: Option<&OsStr>) -> bool {
    terminal && crate::theme::depth(colorterm, no_color) != crate::theme::Depth::None
}

fn lines(f: &Facts) -> Vec<Line> {
    let mut out = vec![line(
        "shld",
        format!(
            "{}  {}  {}",
            one(f.host),
            clock::hms(f.duration),
            counted(f)
        ),
    )];
    out.push(line("host", "sshield files: none written by design"));
    out.push(line("", "sshield processes: not checked"));
    out.extend(visible(f));
    out.extend(f.hostkey.map(|text| warning("hostkey", one(text))));
    out.extend(record(f));
    out
}

fn counted(f: &Facts) -> String {
    match f.coverage {
        Coverage::None { .. } => "no commands counted".to_string(),
        _ if f.commands == 1 => "1 command (host report)".to_string(),
        _ => format!("{} commands (host report)", f.commands),
    }
}

/// What the owner of the host can see of the session.
fn visible(f: &Facts) -> Vec<Line> {
    let mut out = Vec::new();
    if f.modes.no_history {
        out.push(line("visible", "to the system owner: login records"));
        out.push(warning(
            "",
            "shell history is NOT written on this host (--no-history); logins and audit logs still are",
        ));
        out.push(line(
            "",
            "not covered: shells you started yourself (sudo -i), history files of other programs (.viminfo, .lesshst, .mysql_history), a host that calls history -a with its own path or sets HISTFILE in PROMPT_COMMAND",
        ));
    } else {
        out.push(line(
            "visible",
            "to the system owner: login records, shell history (kept as the host keeps it)",
        ));
    }
    // What the tool asked of the host is known from what it sent; that it ran is known only when the shell came up. A
    // host that does not run the command (a forced command, a device, no bash) gives a session without it.
    let named: Vec<String> = HOST_PROGRAMS
        .iter()
        .filter_map(|p| match p.needs {
            Needs::Always => Some(p.name.to_string()),
            Needs::Ir => f.modes.ir.then(|| format!("{} (--ir)", p.name)),
            // Whether `sudo` ran is not known to the tool: a request is a report of the host, said below.
            Needs::Shsu => None,
            // Whether `tmux` started is not reported by the host: it has a line of its own below.
            Needs::Tmux | Needs::Bash3 => None,
        })
        .collect();
    let programs = named.join(", ");
    if f.up {
        out.push(line(
            "",
            format!("programs shld started on the host: {programs}"),
        ));
    } else {
        out.push(warning(
            "",
            format!("shld asked the host to start: {programs}; whether they ran is not known"),
        ));
    }
    // What the host reported is named as such: a program of the same user on the host can send it too.
    if f.up && f.shsu > 0 {
        out.push(line(
            "",
            format!(
                "the host reported {} request{} for a shell with sudo (shsu); not checked",
                f.shsu,
                if f.shsu == 1 { "" } else { "s" }
            ),
        ));
    }
    // A host with bash 3 is not known to the tool; `--ir` is refused there, so with it no program of this kind ran.
    let may: Vec<&str> = HOST_PROGRAMS
        .iter()
        .filter(|p| p.needs == Needs::Bash3 && !f.modes.ir)
        .map(|p| p.name)
        .collect();
    if !may.is_empty() {
        out.push(line(
            "",
            format!(
                "may also have been started: {} (a host with bash 3 only)",
                may.join(", ")
            ),
        ));
    }
    if let Some(name) = &f.modes.tmux {
        let name = one(name);
        out.push(if f.up {
            line(
                "",
                format!("tmux session {name}: asked for (--tmux), whether it started is not known"),
            )
        } else {
            line(
                "",
                format!("tmux session {name}: not started, the session is a plain one"),
            )
        });
    }
    out
}

/// How far the count of commands can be trusted: said with a record and without one.
fn timeline(f: &Facts) -> Option<Line> {
    match f.coverage {
        Coverage::Full => None,
        Coverage::Gap {
            cause: Some(cause), ..
        } => Some(warning(
            "",
            format!("timeline: may be incomplete, {}", one(cause)),
        )),
        Coverage::Gap {
            since,
            enters,
            cause: None,
        } => Some(warning(
            "",
            format!(
                "timeline: may be incomplete, no marks after {}, {} lines entered since",
                clock::local_text(since.time()),
                enters
            ),
        )),
        Coverage::None { reason } => Some(warning("", format!("timeline: none ({})", one(reason)))),
    }
}

/// Where the record is, how far the timeline can be trusted, and the seal.
fn record(f: &Facts) -> Vec<Line> {
    let Some(closed) = f.record else {
        let mut out = vec![line("record", "not recorded (--no-record)")];
        out.extend(timeline(f));
        return out;
    };
    let mut out = vec![warning(
        "record",
        format!(
            "{}   may contain secrets shown on screen",
            one(&closed.dir.to_string_lossy())
        ),
    )];
    out.extend(timeline(f));
    let sealed = &closed.sealed;
    if sealed.dropped > 0 || sealed.errors > 0 {
        out.push(warning(
            "",
            format!("incomplete: {}", missing(sealed.dropped, sealed.errors)),
        ));
    }
    out.push(match &sealed.seal {
        Some(seal) => line(
            "seal",
            format!("{}   keep it separately to prove later changes", hex(seal)),
        ),
        None => warning(
            "seal",
            format!(
                "NOT written ({})",
                one(sealed.reason.as_deref().unwrap_or("unknown reason"))
            ),
        ),
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::Sealed;
    use crate::record::event::Stamp;
    use std::path::PathBuf;
    use std::time::UNIX_EPOCH;

    const DIR: &str = "/home/u/.local/share/sshield/cases/default/20270101T101500Z-web01-7f3a";

    fn closed(seal: Option<[u8; 32]>, dropped: u64, errors: u64) -> Closed {
        Closed {
            sealed: Sealed {
                reason: seal.is_none().then(|| "the disk is full".to_string()),
                seal,
                dropped,
                errors,
            },
            dir: PathBuf::from(DIR),
        }
    }

    fn receipt(
        modes: &Modes,
        coverage: &Coverage,
        shsu: usize,
        record: Option<&Closed>,
        color: bool,
    ) -> String {
        text(
            &Facts {
                host: "web01",
                duration: Duration::from_secs(2472),
                commands: 37,
                coverage,
                modes,
                shsu,
                up: true,
                hostkey: None,
                record,
            },
            color,
        )
    }

    /// The receipt of a session in which the shell of the tool never came up.
    fn not_up(modes: &Modes, shsu: usize) -> String {
        not_up_in(modes, shsu, false)
    }

    fn not_up_in(modes: &Modes, shsu: usize, color: bool) -> String {
        text(
            &Facts {
                host: "web01",
                duration: Duration::from_secs(5),
                commands: 0,
                coverage: &Coverage::None {
                    reason: "no marks came from the host".into(),
                },
                modes,
                shsu,
                up: false,
                hostkey: None,
                record: Some(&closed(Some([0xab; 32]), 0, 0)),
            },
            color,
        )
    }

    fn plain(modes: &Modes) -> String {
        receipt(
            modes,
            &Coverage::Full,
            0,
            Some(&closed(Some([0xab; 32]), 0, 0)),
            false,
        )
    }

    #[test]
    fn a_normal_session_has_exactly_these_lines() {
        assert_eq!(
            plain(&Modes::default()),
            "shld     web01  00:41:12  37 commands (host report)\n\
             host     sshield files: none written by design\n\
             \x20        sshield processes: not checked\n\
             visible  to the system owner: login records, shell history (kept as the host keeps it)\n\
             \x20        programs shld started on the host: sh, bash, base64, stty, head\n\
             \x20        may also have been started: sleep (a host with bash 3 only)\n\
             record   /home/u/.local/share/sshield/cases/default/20270101T101500Z-web01-7f3a   may contain secrets shown on screen\n\
             seal     abababababababababababababababababababababababababababababababab   keep it separately to prove later changes\n"
        );
    }

    #[test]
    fn a_program_is_named_only_when_it_ran_in_this_session() {
        let base = Modes::default();
        let text = plain(&base);
        for name in ["env", "sudo", "tmux"] {
            assert!(
                !text.contains(name),
                "{name} named without the reason:\n{text}"
            );
        }
        // `env` only with `--ir`; with it the bash 3 program is not even possible.
        let ir = plain(&Modes {
            ir: true,
            ..Modes::default()
        });
        assert!(ir.contains("head, env (--ir)\n"), "{ir}");
        assert!(!ir.contains("sleep") && !ir.contains("may also"), "{ir}");
        // `tmux` only with `--tmux`, and it is asked for, not claimed: the host does not say that it started.
        let tmux = plain(&Modes {
            tmux: Some("work".into()),
            ..Modes::default()
        });
        assert!(!tmux.contains("tmux (--tmux)"), "{tmux}");
        assert!(
            tmux.contains(
                "         tmux session work: asked for (--tmux), whether it started is not known\n"
            ),
            "{tmux}"
        );
        // `sudo` only after `shsu`.
        let shsu = receipt(
            &base,
            &Coverage::Full,
            2,
            Some(&closed(Some([1; 32]), 0, 0)),
            false,
        );
        assert!(!shsu.contains("sudo (shsu)\n"), "{shsu}");
        assert!(
            shsu.contains(
                "the host reported 2 requests for a shell with sudo (shsu); not checked\n"
            ),
            "{shsu}"
        );
        // Null control: the bash 3 program is never a plain claim.
        assert!(text.contains("may also have been started: sleep"), "{text}");
        assert!(!text.contains("head, sleep"), "{text}");
    }

    #[test]
    fn the_programs_are_said_to_have_started_only_when_the_shell_came_up() {
        let ir = Modes {
            ir: true,
            ..Modes::default()
        };
        // Up: started. Not up: asked for, and it is not known that they ran.
        let up = plain(&ir);
        assert!(
            up.contains("         programs shld started on the host: sh, bash, base64, stty, head, env (--ir)\n"),
            "{up}"
        );
        assert!(!up.contains("asked the host"), "{up}");
        let down = not_up(&ir, 0);
        assert!(
            down.contains("         shld asked the host to start: sh, bash, base64, stty, head, env (--ir); whether they ran is not known\n"),
            "{down}"
        );
        assert!(
            !down.contains("started on the host") && !down.contains("programs shld"),
            "{down}"
        );
        // Without `--ir` the bash 3 line stays, it is a `may` in both.
        let plain_down = not_up(&Modes::default(), 0);
        assert!(
            plain_down.contains("asked the host to start: sh, bash, base64, stty, head; whether"),
            "{plain_down}"
        );
        assert!(
            plain_down.contains("may also have been started: sleep"),
            "{plain_down}"
        );
    }

    #[test]
    fn the_claims_of_the_receipt_for_every_combination_of_up_ir_shsu_and_tmux() {
        for up in [true, false] {
            for ir in [true, false] {
                for shsu in [0, 2] {
                    for tmux in [None, Some("w1".to_string())] {
                        let modes = Modes {
                            ir,
                            tmux: tmux.clone(),
                            ..Modes::default()
                        };
                        let text = receipt_of_up(&modes, shsu, up);
                        let why = format!("up {up} ir {ir} shsu {shsu} tmux {tmux:?}\n{text}");
                        // `started` is said with `UP` and never without it.
                        assert_eq!(text.contains("started on the host:"), up, "{why}");
                        assert_eq!(text.contains("asked the host to start:"), !up, "{why}");
                        // `sudo` only for a request of `shsu` that the shell took, so only when it is up.
                        assert!(
                            !text.contains(
                                "started on the host: sh, bash, base64, stty, head, sudo"
                            ),
                            "{why}"
                        );
                        assert_eq!(
                            text.contains("the host reported 2 requests"),
                            up && shsu > 0,
                            "{why}"
                        );
                        // `env` is asked for with `--ir`, in both.
                        assert_eq!(text.contains("env (--ir)"), ir, "{why}");
                        // `tmux` is never among the programs that started.
                        assert!(!text.contains("tmux (--tmux)"), "{why}");
                        assert_eq!(
                            text.contains("tmux session w1: asked for"),
                            up && tmux.is_some(),
                            "{why}"
                        );
                        assert_eq!(
                            text.contains("tmux session w1: not started"),
                            !up && tmux.is_some(),
                            "{why}"
                        );
                    }
                }
            }
        }
    }

    /// A receipt with the given answer to: did the shell of the tool come up.
    fn receipt_of_up(modes: &Modes, shsu: usize, up: bool) -> String {
        if up {
            receipt(
                modes,
                &Coverage::Full,
                shsu,
                Some(&closed(Some([0xab; 32]), 0, 0)),
                false,
            )
        } else {
            not_up(modes, shsu)
        }
    }

    #[test]
    fn a_shell_that_is_up_without_marks_has_its_programs_started_all_the_same() {
        // `UP` and no marks (a read-only prompt variable): the timeline says none, the programs did run.
        let text = text(
            &Facts {
                host: "web01",
                duration: Duration::from_secs(5),
                commands: 0,
                coverage: &Coverage::None {
                    reason: "PROMPT_COMMAND is read-only".into(),
                },
                modes: &Modes::default(),
                shsu: 0,
                up: true,
                hostkey: None,
                record: None,
            },
            false,
        );
        assert!(
            text.contains("programs shld started on the host: sh, bash"),
            "{text}"
        );
        assert!(
            text.contains("timeline: none (PROMPT_COMMAND is read-only)"),
            "{text}"
        );
    }

    #[test]
    fn no_history_is_said_with_the_cases_it_does_not_cover_and_its_absence_is_not() {
        let with = plain(&Modes {
            no_history: true,
            ..Modes::default()
        });
        assert!(
            with.contains(
                "         shell history is NOT written on this host (--no-history); logins and audit logs still are\n"
            ),
            "{with}"
        );
        for not_covered in [
            "sudo -i",
            ".viminfo",
            ".lesshst",
            ".mysql_history",
            "history -a",
            "HISTFILE",
        ] {
            assert!(with.contains(not_covered), "{not_covered}: {with}");
        }
        assert!(!with.contains("kept as the host keeps it"), "{with}");
        let without = plain(&Modes::default());
        assert!(!without.contains("NOT written on this host"), "{without}");
        assert!(
            without.contains("shell history (kept as the host keeps it)"),
            "{without}"
        );
    }

    #[test]
    fn with_no_record_there_is_no_path_and_no_seal_and_it_says_so() {
        let text = receipt(&Modes::default(), &Coverage::Full, 0, None, false);
        assert!(
            text.contains("record   not recorded (--no-record)\n"),
            "{text}"
        );
        assert!(
            !text.contains(DIR) && !text.contains("seal") && !text.contains("secrets"),
            "{text}"
        );
        // the rest is the receipt of a recorded session
        assert!(text.starts_with("shld     web01  00:41:12  37 commands (host report)\nhost     sshield files: none written by design\n"));
    }

    #[test]
    fn without_a_record_the_count_is_still_said_to_be_doubtful_when_it_is() {
        let since = Stamp::from(UNIX_EPOCH + Duration::from_secs(1_798_804_800));
        let gap = receipt(
            &Modes::default(),
            &Coverage::Gap {
                since,
                enters: 3,
                cause: None,
            },
            0,
            None,
            false,
        );
        assert!(
            gap.ends_with(&format!(
                "record   not recorded (--no-record)\n         timeline: may be incomplete, no marks after {}, 3 lines entered since\n",
                clock::local_text(since.time())
            )),
            "{gap}"
        );
        let none = receipt(
            &Modes::default(),
            &Coverage::None {
                reason: "no marks".into(),
            },
            0,
            None,
            false,
        );
        assert!(
            none.ends_with(
                "record   not recorded (--no-record)\n         timeline: none (no marks)\n"
            ),
            "{none}"
        );
        // Null control: a whole timeline has no line, with or without a record.
        assert!(!receipt(&Modes::default(), &Coverage::Full, 0, None, false).contains("timeline"));
    }

    #[test]
    fn a_gap_with_a_cause_says_the_cause_and_not_a_count_of_lines_after_a_mark() {
        let since = Stamp::from(UNIX_EPOCH + Duration::from_secs(1_798_804_800));
        let gap = receipt(
            &Modes::default(),
            &Coverage::Gap {
                since,
                enters: 1,
                cause: Some("lines typed before their prompt may be missing".into()),
            },
            0,
            Some(&closed(Some([2; 32]), 0, 0)),
            false,
        );
        assert!(
            gap.contains("         timeline: may be incomplete, lines typed before their prompt may be missing\n"),
            "{gap}"
        );
        assert!(!gap.contains("no marks after"), "{gap}");
    }

    #[test]
    fn the_timeline_is_named_when_it_may_be_incomplete_and_is_silent_when_it_is_whole() {
        let since = Stamp::from(UNIX_EPOCH + Duration::from_secs(1_798_804_800));
        let gap = receipt(
            &Modes::default(),
            &Coverage::Gap {
                since,
                enters: 3,
                cause: None,
            },
            0,
            Some(&closed(Some([2; 32]), 0, 0)),
            false,
        );
        let wanted = format!(
            "         timeline: may be incomplete, no marks after {}, 3 lines entered since\n",
            clock::local_text(since.time())
        );
        assert!(gap.contains(&wanted), "{gap}");
        let none = receipt(
            &Modes::default(),
            &Coverage::None {
                reason: "PS1 is read-only, the shell cannot set marks".into(),
            },
            0,
            Some(&closed(Some([2; 32]), 0, 0)),
            false,
        );
        assert!(
            none.contains(
                "         timeline: none (PS1 is read-only, the shell cannot set marks)\n"
            ),
            "{none}"
        );
        assert!(
            none.starts_with("shld     web01  00:41:12  no commands counted\n"),
            "{none}"
        );
        // Null control: a whole timeline has no such line.
        assert!(
            !plain(&Modes::default()).contains("timeline"),
            "{}",
            plain(&Modes::default())
        );
    }

    #[test]
    fn a_record_that_is_not_whole_says_what_is_missing_and_a_missing_seal_is_not_a_seal() {
        let modes = Modes::default();
        let dropped = receipt(
            &modes,
            &Coverage::Full,
            0,
            Some(&closed(Some([3; 32]), 5, 1)),
            false,
        );
        assert!(
            dropped.contains(
                "         incomplete: 5 bytes of output and 1 lines or blocks not written\n"
            ),
            "{dropped}"
        );
        assert!(dropped.contains("\nseal     030303"), "{dropped}");
        let unsealed = receipt(&modes, &Coverage::Full, 0, Some(&closed(None, 0, 0)), false);
        assert!(
            unsealed.contains("\nseal     NOT written (the disk is full)\n"),
            "{unsealed}"
        );
        assert!(!unsealed.contains("keep it separately"), "{unsealed}");
        // Null control: a whole record has neither line.
        let whole = plain(&modes);
        assert!(
            !whole.contains("incomplete") && !whole.contains("NOT written"),
            "{whole}"
        );
    }

    #[test]
    fn one_command_is_not_commands() {
        let modes = Modes::default();
        let text = text(
            &Facts {
                host: "web01",
                duration: Duration::ZERO,
                commands: 1,
                coverage: &Coverage::Full,
                modes: &modes,
                shsu: 0,
                up: true,
                hostkey: None,
                record: None,
            },
            false,
        );
        assert!(
            text.starts_with("shld     web01  00:00:00  1 command (host report)\n"),
            "{text}"
        );
    }

    /// Whatever comes from the record or the host is one safe line: no control character, no line break inside a line.
    #[test]
    fn text_from_outside_is_cleaned_in_every_place() {
        let evil = "a\u{1b}[31m\nb\u{202e}c\u{9b}d\te";
        let closed = Closed {
            sealed: Sealed {
                seal: None,
                reason: Some(evil.into()),
                dropped: 0,
                errors: 0,
            },
            dir: PathBuf::from(format!("/x/{evil}")),
        };
        let modes = Modes {
            tmux: Some(evil.into()),
            ..Modes::default()
        };
        let text = receipt(
            &modes,
            &Coverage::None {
                reason: evil.into(),
            },
            0,
            Some(&closed),
            false,
        );
        for bad in ['\u{1b}', '\u{202e}', '\u{9b}', '\t'] {
            assert!(!text.contains(bad), "{bad:?} in {text}");
        }
        assert_eq!(text.lines().count(), text.matches('\n').count(), "{text}");
        assert_eq!(
            text.matches('\n').count(),
            10,
            "a line break of the input made a line:\n{text}"
        );
        assert!(
            text.contains("a\\x1b[31m\\nb\\u{202e}c\\x9bd\\te"),
            "{text}"
        );
        // Null control: the same text without the evil parts has the same number of lines.
        let calm = Closed {
            sealed: Sealed {
                seal: None,
                reason: Some("r".into()),
                dropped: 0,
                errors: 0,
            },
            dir: PathBuf::from("/x/y"),
        };
        let modes = Modes {
            tmux: Some("t".into()),
            ..Modes::default()
        };
        let calm_text = receipt(
            &modes,
            &Coverage::None { reason: "r".into() },
            0,
            Some(&calm),
            false,
        );
        assert_eq!(calm_text.matches('\n').count(), 10, "{calm_text}");
    }

    #[test]
    fn colour_changes_no_word_and_is_there_only_when_asked_for() {
        let modes = Modes {
            no_history: true,
            ..Modes::default()
        };
        let coloured = receipt(&modes, &Coverage::Full, 0, Some(&closed(None, 0, 0)), true);
        let plain_text = receipt(&modes, &Coverage::Full, 0, Some(&closed(None, 0, 0)), false);
        assert!(coloured.contains('\u{1b}'), "{coloured}");
        assert!(!plain_text.contains('\u{1b}'), "{plain_text}");
        let mut stripped = String::new();
        let mut rest = coloured.as_str();
        while let Some(at) = rest.find('\u{1b}') {
            stripped.push_str(&rest[..at]);
            let end = rest[at..].find('m').map_or(rest.len(), |m| at + m + 1);
            rest = &rest[end..];
        }
        stripped.push_str(rest);
        assert_eq!(stripped, plain_text);
    }

    #[test]
    fn colour_is_bold_on_the_labels_and_yellow_on_the_warnings_and_nowhere_else() {
        let plain_session = receipt(
            &Modes::default(),
            &Coverage::Full,
            0,
            Some(&closed(Some([0xab; 32]), 0, 0)),
            true,
        );
        let lines: Vec<&str> = plain_session.lines().collect();
        // a label is bold, the text after it is not coloured; a line that goes on has no label to paint
        assert!(
            lines[0].starts_with("\x1b[1mshld     \x1b[0mweb01  "),
            "{}",
            lines[0]
        );
        assert!(
            lines[2].starts_with("         sshield processes"),
            "{}",
            lines[2]
        );
        // the record line is a warning (the secrets), the seal line is not
        assert!(
            lines[6].starts_with("\x1b[1mrecord   \x1b[0m\x1b[33m/home/u/")
                && lines[6].ends_with("\x1b[0m"),
            "{}",
            lines[6]
        );
        assert!(
            lines[7].starts_with("\x1b[1mseal     \x1b[0mabab"),
            "{}",
            lines[7]
        );
        assert!(
            !lines[7].contains("\x1b[33m") && !lines[1].contains("\x1b[33m"),
            "{plain_session}"
        );
        // what the tool only asked of the host is a warning: it is not known that it ran
        let asked = not_up_in(&Modes::default(), 0, true);
        assert!(
            asked.lines().any(|line| line
                == "         \x1b[33mshld asked the host to start: sh, bash, base64, stty, head; whether they ran is not known\x1b[0m"),
            "{asked}"
        );
        // a seal that was not written is a warning
        let unsealed = receipt(
            &Modes::default(),
            &Coverage::Full,
            0,
            Some(&closed(None, 0, 0)),
            true,
        );
        assert!(
            unsealed
                .lines()
                .last()
                .unwrap()
                .starts_with("\x1b[1mseal     \x1b[0m\x1b[33mNOT written ("),
            "{unsealed}"
        );
    }

    #[test]
    fn an_incomplete_record_is_said_when_either_number_is_above_zero() {
        for (dropped, errors, said) in [(5, 0, true), (0, 1, true), (5, 1, true), (0, 0, false)] {
            let text = receipt(
                &Modes::default(),
                &Coverage::Full,
                0,
                Some(&closed(Some([1; 32]), dropped, errors)),
                false,
            );
            assert_eq!(
                text.contains(&format!("incomplete: {dropped} bytes of output and {errors} lines or blocks not written\n")),
                said,
                "{dropped} {errors}\n{text}"
            );
        }
    }

    #[test]
    fn the_host_of_the_first_line_is_clean_too() {
        let modes = Modes::default();
        let text = text(
            &Facts {
                host: "we\u{1b}[31mb\n01",
                duration: Duration::ZERO,
                commands: 1,
                coverage: &Coverage::Full,
                modes: &modes,
                shsu: 0,
                up: true,
                hostkey: None,
                record: None,
            },
            false,
        );
        assert!(
            text.starts_with("shld     we\\x1b[31mb\\n01  00:00:00  1 command (host report)\n"),
            "{text}"
        );
    }
    #[test]
    fn the_receipt_is_in_colour_only_on_a_terminal_and_not_against_no_color() {
        let term = Some(OsStr::new("truecolor"));
        let empty = Some(OsStr::new(""));
        let set = Some(OsStr::new("1"));
        // Null control: a terminal with nothing said against it.
        assert!(in_color(true, None, None));
        assert!(in_color(true, term, None));
        // No terminal: no colour, whatever else is said.
        assert!(!in_color(false, None, None));
        assert!(!in_color(false, term, None));
        // `NO_COLOR` that is set and not empty switches it off; an empty one does not.
        assert!(!in_color(true, None, set));
        assert!(!in_color(true, term, set));
        assert!(in_color(true, None, empty));
    }

    #[test]
    fn show_writes_the_receipt_once_on_stderr_and_without_colour_when_it_is_no_terminal() {
        use crate::pty::support::{ok_child, test_child};
        let dir = crate::testdir::fresh("shl-receipt-");
        let file = dir.join("stderr");
        let target = file.clone();
        let pid = test_child(
            move || {
                if let Ok(out) = std::fs::File::create(&target) {
                    let _ = crate::pty::sys::dup2(std::os::fd::AsRawFd::as_raw_fd(&out), 2);
                }
            },
            || {
                let modes = Modes::default();
                show(&Facts {
                    host: "web01",
                    duration: Duration::from_secs(2472),
                    commands: 37,
                    coverage: &Coverage::Full,
                    modes: &modes,
                    shsu: 0,
                    up: true,
                    hostkey: None,
                    record: Some(&closed(Some([0xab; 32]), 0, 0)),
                });
                0
            },
        );
        ok_child(pid);
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            plain(&Modes::default())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn a_host_key_that_was_not_read_is_a_warning_line_and_otherwise_there_is_no_line() {
        let modes = Modes::default();
        let with = |hostkey| {
            text(
                &Facts {
                    host: "web01",
                    duration: Duration::from_secs(1),
                    commands: 1,
                    coverage: &Coverage::Full,
                    modes: &modes,
                    shsu: 0,
                    up: true,
                    hostkey,
                    record: None,
                },
                false,
            )
        };
        assert!(!with(None).contains("hostkey"));
        let said = with(Some("host key not read: x\u{1b}[31m"));
        assert!(said.contains("hostkey  host key not read: x"), "{said}");
        assert!(!said.contains('\u{1b}'), "a text is made safe");
    }
}
