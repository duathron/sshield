//! A property test with the ground truth: a small simulation of a shell and of a user makes sessions (commands, lines
//! typed before their prompt, empty lines, answers to a program, marks that are lost, the end of the session in every
//! way) and the number of commands that really ran is known. It must hold: `Full` means that the number in the record
//! is the real one.
//!
//! The wire of a shell before bash 4.4 is simulated with its echo: when the shell reads a line at its prompt it writes a
//! line feed (`tl.line_feed()`), for a line typed ahead right after `B`, for a line of the user after the key. After an
//! answer to a program nothing comes after `B` until the user types (a key, Ctrl-D too).
//!
//! What the simulation does not make, and the timeline does not see either (a residual named in `README.md`): a key of
//! the user that arrives between `B` and the echo of a line that waits.

use std::collections::VecDeque;
use std::time::{Duration, UNIX_EPOCH};

use super::*;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn percent(&mut self, p: u64) -> bool {
        self.below(100) < p
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Line {
    Cmd,
    Empty,
    Exit,
}

/// The world of one run.
#[derive(Clone, Copy, Debug)]
pub struct World {
    /// Bash 4.4 or later: a `C` mark for each command. Else the start of a command is the Enter.
    pub with_c: bool,
    /// Percent of the marks that do not arrive.
    pub lose: u64,
    /// The marks stop for good at some point (the user changed `PS1`).
    pub silence: bool,
    /// The user presses Enter also to answer a program (a password, `read`): no line.
    pub answers: bool,
    /// The session may end at any moment (killed), not only after `exit` or at a prompt.
    pub kill: bool,
    /// The shell writes a line feed when it reads a line from its input (readline does). Off: a null control.
    pub echo: bool,
    /// Bash 5.1 or later (`with_c` too): lines that the user pastes in one go run one after the other, a `C` for each, no
    /// prompt between them, and the user's Enter is the only one.
    pub paste: bool,
    /// The user also presses keys that are no Enter (a letter, Tab, an arrow), which leave no line.
    pub keys: bool,
    /// Output of something else (a background job, a message) writes a line feed at the prompt, while the shell waits.
    pub noise: bool,
}

#[derive(Debug)]
pub struct Outcome {
    pub recorded: u64,
    pub real: u64,
    pub coverage: Coverage,
}

enum Sh {
    Prompting(VecDeque<Mark>),
    /// The prompt is drawn, the shell waits for a line.
    Waiting,
    /// A command runs.
    Running(u8),
    Gone,
}

fn t(millis: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_millis(millis)
}

fn text_mark(seq: u64, hist: Option<u64>, text: String) -> Mark {
    Mark {
        shell: String::new(),
        seq,
        kind: Kind::Text {
            hist,
            text: text.into_bytes(),
        },
    }
}

fn plain(seq: u64, kind: Kind) -> Mark {
    Mark {
        shell: String::new(),
        seq,
        kind,
    }
}

/// The marks of the prompt with the number `p`: what the shell prints before it waits for a line. `first` is the
/// prompt at the start of the shell.
fn prompt(w: World, p: u64, first: bool) -> VecDeque<Mark> {
    let mut marks = VecDeque::new();
    if !w.with_c {
        marks.push_back(if first {
            text_mark(p, None, String::new())
        } else {
            text_mark(
                p,
                Some(p.saturating_sub(1)),
                format!("c{}", p.saturating_sub(1)),
            )
        });
    }
    marks.push_back(plain(
        p,
        Kind::Done {
            status: Some(0),
            dir: b"/".to_vec(),
        },
    ));
    marks.push_back(plain(p, Kind::Prompt { hist: Some(p) }));
    marks.push_back(plain(p, Kind::Input));
    marks
}

pub fn simulate(seed: u64, w: World) -> Outcome {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    for _ in 0..4 {
        rng.next();
    }
    let mut tl = Timeline::new();
    let (mut off, mut clock) = (0_u64, 1000_u64);
    let count = 1 + rng.below(6) as usize;
    let mut lines: Vec<Line> = (0..count)
        .map(|_| {
            if rng.percent(20) {
                Line::Empty
            } else {
                Line::Cmd
            }
        })
        .collect();
    if rng.percent(50)
        && let Some(last) = lines.last_mut()
    {
        *last = Line::Exit;
    }
    let silence_at = if w.silence { Some(rng.below(40)) } else { None };
    let mut next_user = 0_usize;
    let mut buffer: VecDeque<(Line, bool)> = VecDeque::new();
    let mut p = 1_u64;
    let mut real = 0_u64;
    let mut silenced = false;
    // An empty line was read and its prompt is not drawn yet: the record has the line open, and ends in it, for a moment.
    let mut empty_read = false;
    let mut sh = Sh::Prompting(prompt(w, p, true));
    for step in 0..300_u64 {
        if matches!(sh, Sh::Gone) {
            break;
        }
        let idle = matches!(sh, Sh::Waiting) && buffer.is_empty();
        // Natural end: every line is typed and read, the shell waits at its prompt.
        if !w.kill && next_user >= lines.len() && idle {
            // The user ends the session at the prompt with Ctrl-D, or just stops.
            if rng.percent(50) {
                clock += 1;
                tl.key(false, off, t(clock));
            }
            break;
        }
        // The session ends at any moment but one: between the Enter and the read of the line, which takes no time.
        if w.kill
            && step > 0
            && !empty_read
            && !(matches!(sh, Sh::Waiting) && !buffer.is_empty())
            && rng.percent(3)
        {
            break;
        }
        // The marks stop for good. Not made: in a shell with `C`, while lines that were typed during a command wait in
        // its input (a residual named in `README.md`: the `C` of each comes, so nothing is missing until the marks stop).
        if silence_at.is_some_and(|at| step >= at) && !(w.with_c && !buffer.is_empty()) {
            silenced = true;
        }
        let pick = rng.below(100);
        // The residual: a key between `B` and the echo of a line that waits.
        let burst_allowed = !(matches!(sh, Sh::Waiting) && !buffer.is_empty());
        if pick < 40 && next_user < lines.len() && burst_allowed {
            for _ in 0..1 + rng.below(3) {
                if next_user >= lines.len() {
                    break;
                }
                let ahead = !(matches!(sh, Sh::Waiting) && buffer.is_empty());
                clock += 1;
                tl.enter(off, t(clock));
                buffer.push_back((lines[next_user], ahead));
                next_user += 1;
            }
            continue;
        }
        if pick < 48 && w.answers && matches!(sh, Sh::Running(_)) {
            clock += 1;
            tl.enter(off, t(clock));
            continue;
        }
        if pick < 62 && w.noise && matches!(sh, Sh::Waiting) && buffer.is_empty() {
            // Not the echo of a line: nothing waits, yet the output has a line feed after `B`.
            tl.line_feed();
            continue;
        }
        if pick < 56 && w.keys && burst_allowed {
            // A key that is no Enter (a letter, Tab, an arrow): no line.
            clock += 1;
            tl.key(false, off, t(clock));
            continue;
        }
        if pick >= 70
            && w.paste
            && w.with_c
            && matches!(sh, Sh::Waiting)
            && buffer.is_empty()
            && next_user < lines.len()
        {
            let mut block = 0;
            while block < 4 && lines.get(next_user + block) == Some(&Line::Cmd) {
                block += 1;
            }
            let exit_last = lines.get(next_user + block) == Some(&Line::Exit);
            if block >= 2 {
                clock += 1;
                tl.enter(off, t(clock));
                let count = block + usize::from(exit_last);
                for i in 0..count {
                    let start = plain(
                        p + i as u64,
                        Kind::Start {
                            hist: Some(p + i as u64),
                            text: format!("c{}", p + i as u64).into_bytes(),
                        },
                    );
                    // The last `C` is the one mark whose loss leaves nothing behind when the session ends in it.
                    if !(silenced || (i + 1 < count && rng.percent(w.lose))) {
                        off += 10;
                        clock += 1;
                        let _ = tl.mark(start, off, t(clock));
                    }
                }
                real += count as u64;
                next_user += count;
                p += count as u64 - 1;
                sh = if exit_last {
                    Sh::Gone
                } else {
                    Sh::Running(rng.below(3) as u8)
                };
                continue;
            }
        }
        let mut emit = |m: Mark, rng: &mut Rng, tl: &mut Timeline, sure: bool| {
            if silenced || (!sure && rng.percent(w.lose)) {
                return;
            }
            off += 10;
            clock += 1;
            let _ = tl.mark(m, off, t(clock));
        };
        sh = match sh {
            Sh::Prompting(mut queue) => {
                if let Some(m) = queue.pop_front() {
                    emit(m, &mut rng, &mut tl, false);
                }
                if queue.is_empty() {
                    empty_read = false;
                    Sh::Waiting
                } else {
                    Sh::Prompting(queue)
                }
            }
            Sh::Waiting => match buffer.pop_front() {
                None => Sh::Waiting,
                Some((Line::Empty, _)) => {
                    if w.echo {
                        tl.line_feed();
                    }
                    empty_read = true;
                    Sh::Prompting(prompt(w, p, false))
                }
                Some((line, ahead)) => {
                    if w.echo {
                        tl.line_feed();
                    }
                    real += 1;
                    if w.with_c {
                        let start = plain(
                            p,
                            Kind::Start {
                                hist: Some(p),
                                text: format!("c{p}").into_bytes(),
                            },
                        );
                        // The `C` of a line typed ahead in a shell with `C` is the one mark whose loss leaves nothing behind when the
                        // session ends in that command: the wire does not lose marks, a broken or forged stream does.
                        emit(start, &mut rng, &mut tl, ahead);
                    }
                    if line == Line::Exit {
                        Sh::Gone
                    } else {
                        Sh::Running(rng.below(3) as u8)
                    }
                }
            },
            Sh::Running(0) => {
                p += 1;
                Sh::Prompting(prompt(w, p, false))
            }
            Sh::Running(left) => Sh::Running(left - 1),
            Sh::Gone => Sh::Gone,
        };
    }
    let (_events, coverage) = tl.finish(off, t(clock + 1));
    Outcome {
        recorded: tl.commands(),
        real,
        coverage,
    }
}

const WORLDS: [World; 19] = [
    World {
        with_c: true,
        lose: 0,
        silence: false,
        answers: false,
        kill: false,
        echo: true,
        paste: false,
        keys: true,
        noise: false,
    },
    World {
        with_c: false,
        lose: 0,
        silence: false,
        answers: false,
        kill: false,
        echo: true,
        paste: false,
        keys: true,
        noise: false,
    },
    World {
        with_c: true,
        lose: 0,
        silence: false,
        answers: false,
        kill: true,
        echo: true,
        paste: false,
        keys: true,
        noise: false,
    },
    World {
        with_c: false,
        lose: 0,
        silence: false,
        answers: false,
        kill: true,
        echo: true,
        paste: false,
        keys: true,
        noise: false,
    },
    World {
        with_c: true,
        lose: 0,
        silence: false,
        answers: true,
        kill: true,
        echo: true,
        paste: false,
        keys: true,
        noise: false,
    },
    World {
        with_c: false,
        lose: 0,
        silence: false,
        answers: true,
        kill: true,
        echo: true,
        paste: false,
        keys: true,
        noise: false,
    },
    World {
        with_c: true,
        lose: 6,
        silence: false,
        answers: false,
        kill: true,
        echo: true,
        paste: false,
        keys: true,
        noise: false,
    },
    World {
        with_c: false,
        lose: 6,
        silence: false,
        answers: false,
        kill: true,
        echo: true,
        paste: false,
        keys: true,
        noise: false,
    },
    World {
        with_c: true,
        lose: 0,
        silence: true,
        answers: false,
        kill: true,
        echo: true,
        paste: false,
        keys: true,
        noise: false,
    },
    World {
        with_c: false,
        lose: 0,
        silence: true,
        answers: false,
        kill: true,
        echo: true,
        paste: false,
        keys: true,
        noise: false,
    },
    World {
        with_c: true,
        lose: 6,
        silence: true,
        answers: true,
        kill: true,
        echo: true,
        paste: false,
        keys: true,
        noise: false,
    },
    World {
        with_c: false,
        lose: 6,
        silence: true,
        answers: true,
        kill: true,
        echo: true,
        paste: false,
        keys: true,
        noise: false,
    },
    World {
        with_c: true,
        lose: 0,
        silence: false,
        answers: false,
        kill: false,
        echo: true,
        paste: true,
        keys: true,
        noise: false,
    },
    World {
        with_c: true,
        lose: 0,
        silence: false,
        answers: false,
        kill: true,
        echo: true,
        paste: true,
        keys: true,
        noise: false,
    },
    World {
        with_c: true,
        lose: 6,
        silence: false,
        answers: false,
        kill: true,
        echo: true,
        paste: true,
        keys: true,
        noise: false,
    },
    World {
        with_c: true,
        lose: 6,
        silence: true,
        answers: true,
        kill: true,
        echo: true,
        paste: true,
        keys: true,
        noise: false,
    },
    World {
        with_c: false,
        lose: 0,
        silence: false,
        answers: true,
        kill: true,
        echo: true,
        paste: false,
        keys: true,
        noise: true,
    },
    World {
        with_c: false,
        lose: 0,
        silence: false,
        answers: false,
        kill: false,
        echo: true,
        paste: false,
        keys: true,
        noise: true,
    },
    World {
        with_c: true,
        lose: 0,
        silence: false,
        answers: true,
        kill: true,
        echo: true,
        paste: false,
        keys: true,
        noise: true,
    },
];

const SEEDS: u64 = 4000;

#[test]
fn full_means_that_no_command_that_ran_is_missing_and_without_lost_marks_the_number_is_the_real_one()
 {
    let (mut full, mut gap) = (0_u32, 0_u32);
    let mut wrong: Vec<(u64, World, Outcome)> = Vec::new();
    for w in WORLDS {
        for seed in 0..SEEDS {
            let o = simulate(seed, w);
            match o.coverage {
                Coverage::Full => {
                    full += 1;
                    // Marks that are lost on the wire can leave one line open at the end (an empty line whose prompt
                    // marks are gone, or never came): one more than ran, never fewer. Without losses the number is exact.
                    let most = if w.lose > 0 || w.silence {
                        o.real + 1
                    } else {
                        o.real
                    };
                    if o.recorded < o.real || o.recorded > most {
                        wrong.push((seed, w, o));
                    }
                }
                Coverage::Gap { .. } => gap += 1,
                Coverage::None { .. } => {}
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} runs of {} say full and are wrong, the first: {:?}",
        wrong.len(),
        full,
        wrong.first()
    );
    // The test is not empty: both answers occur, in numbers.
    assert!(full > 10_000 && gap > 2_000, "full {full} gap {gap}");
}

#[test]
fn in_a_shell_with_c_marks_lines_of_the_user_alone_never_make_a_gap_and_every_command_is_in_the_record()
 {
    let w = World {
        with_c: true,
        lose: 0,
        silence: false,
        answers: false,
        kill: false,
        echo: true,
        paste: false,
        keys: false,
        noise: false,
    };
    for seed in 0..SEEDS {
        let o = simulate(seed, w);
        assert_eq!(o.coverage, Coverage::Full, "seed {seed}");
        assert_eq!(o.recorded, o.real, "seed {seed}");
    }
}

#[test]
fn in_a_shell_without_c_marks_every_line_is_in_the_record_and_without_the_echo_the_test_sees_the_difference()
 {
    let mut w = World {
        with_c: false,
        lose: 0,
        silence: false,
        answers: false,
        kill: true,
        echo: true,
        paste: false,
        keys: true,
        noise: false,
    };
    let (mut typed_ahead_runs, mut wrong_without_echo) = (0_u32, 0_u32);
    for seed in 0..SEEDS {
        let o = simulate(seed, w);
        if o.coverage == Coverage::Full {
            assert_eq!(o.recorded, o.real, "seed {seed}");
        }
        typed_ahead_runs += u32::from(matches!(o.coverage, Coverage::Gap { .. }));
    }
    // Null control: without the echo the same sessions are a gap or a wrong `full`.
    w.echo = false;
    for seed in 0..SEEDS {
        let o = simulate(seed, w);
        if o.coverage == Coverage::Full && o.recorded != o.real {
            wrong_without_echo += 1;
        }
    }
    assert!(typed_ahead_runs > 100, "gaps {typed_ahead_runs}");
    assert!(wrong_without_echo > 100, "wrong {wrong_without_echo}");
}
