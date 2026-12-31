//! The escape sequence `~^Z` of the session, as pure logic: bytes in, actions out. No system calls.
//!
//! The escape character (default `~`) is only special at the start of a line, that is at the start of the session and
//! after a CR or LF. `~` then `^Z` (0x1a) suspends the tool. Every other byte after the escape character goes on to
//! `ssh` unchanged together with the escape character, so `~~`, `~.`, `~?`, `~#` and the rest are handled by `ssh`.

const SUSPEND: u8 = 0x1a;

/// What the caller must do with what was typed.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// Bytes for `ssh`, in the order typed.
    Send(Vec<u8>),
    /// The user asked for `~^Z`: hand the terminal back and stop.
    Suspend,
}

/// State between two reads: whether the next byte starts a line, and whether an escape character is held back.
pub struct Escape {
    ch: Option<u8>,
    at_line_start: bool,
    held: bool,
}

impl Escape {
    /// `ch` is the escape character; `None` switches the whole logic off (`-e none`).
    pub fn new(ch: Option<u8>) -> Escape {
        Escape {
            ch,
            at_line_start: true,
            held: false,
        }
    }

    /// Feed one read of keyboard input. A held escape character is carried over to the next call.
    pub fn feed(&mut self, input: &[u8]) -> Vec<Action> {
        let Some(esc) = self.ch else {
            return if input.is_empty() {
                Vec::new()
            } else {
                vec![Action::Send(input.to_vec())]
            };
        };
        let mut actions = Vec::new();
        let mut out = Vec::new();
        for &byte in input {
            if self.held {
                self.held = false;
                if byte == SUSPEND {
                    if !out.is_empty() {
                        actions.push(Action::Send(std::mem::take(&mut out)));
                    }
                    actions.push(Action::Suspend);
                    self.at_line_start = true;
                    continue;
                }
                out.push(esc);
            } else if self.at_line_start && byte == esc {
                self.held = true;
                continue;
            }
            out.push(byte);
            self.at_line_start = byte == b'\r' || byte == b'\n';
        }
        if !out.is_empty() {
            actions.push(Action::Send(out));
        }
        actions
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const Z: u8 = 0x1a;

    fn send(bytes: &[u8]) -> Action {
        Action::Send(bytes.to_vec())
    }

    fn feed(ch: Option<u8>, chunks: &[&[u8]]) -> Vec<Action> {
        let mut e = Escape::new(ch);
        let mut all = Vec::new();
        for chunk in chunks {
            all.extend(e.feed(chunk));
        }
        all
    }

    /// The bytes of all `Send` actions in one piece, to compare input and output byte by byte.
    fn sent(actions: &[Action]) -> Vec<u8> {
        let mut out = Vec::new();
        for a in actions {
            if let Action::Send(b) = a {
                out.extend_from_slice(b);
            }
        }
        out
    }

    #[test]
    fn tilde_ctrl_z_at_the_start_of_the_session_suspends() {
        assert_eq!(feed(Some(b'~'), &[&[b'~', Z]]), vec![Action::Suspend]);
    }

    #[test]
    fn tilde_ctrl_z_in_the_middle_of_a_line_goes_through_unchanged() {
        let actions = feed(Some(b'~'), &[&[b'a', b'~', Z]]);
        assert_eq!(actions, vec![send(&[b'a', b'~', Z])]);
    }

    #[test]
    fn null_control_the_same_bytes_at_the_start_of_a_line_do_suspend() {
        // `a~^Z` above must not suspend, `~^Z` must: the two together prove that the line start is what decides.
        assert!(
            feed(Some(b'~'), &[&[b'a', b'~', Z]])
                .iter()
                .all(|a| *a != Action::Suspend)
        );
        assert!(feed(Some(b'~'), &[&[b'~', Z]]).contains(&Action::Suspend));
    }

    #[test]
    fn start_of_line_after_cr_and_after_lf() {
        for eol in *b"\r\n" {
            let actions = feed(Some(b'~'), &[&[b'x', eol, b'~', Z]]);
            assert_eq!(
                actions,
                vec![send(&[b'x', eol]), Action::Suspend],
                "after {eol:#x}"
            );
        }
    }

    #[test]
    fn a_tilde_after_a_non_newline_byte_does_not_start_a_line() {
        assert_eq!(
            feed(Some(b'~'), &[&[b' ', b'~', Z]]),
            vec![send(&[b' ', b'~', Z])]
        );
    }

    #[test]
    fn tilde_at_the_end_of_one_read_and_ctrl_z_in_the_next() {
        let actions = feed(Some(b'~'), &[b"~", &[Z]]);
        assert_eq!(actions, vec![Action::Suspend]);
    }

    #[test]
    fn a_held_tilde_is_not_sent_before_the_next_byte_decides() {
        let mut e = Escape::new(Some(b'~'));
        assert_eq!(e.feed(b"~"), Vec::<Action>::new());
        assert_eq!(e.feed(b"x"), vec![send(b"~x")]);
    }

    #[test]
    fn the_escapes_of_ssh_go_on_to_ssh() {
        for second in *b"~.?#" {
            let actions = feed(Some(b'~'), &[&[b'~', second]]);
            assert_eq!(actions, vec![send(&[b'~', second])], "~{}", second as char);
        }
    }

    #[test]
    fn after_a_tilde_pair_the_next_line_start_needs_a_newline_again() {
        let actions = feed(Some(b'~'), &[&[b'~', b'~', b'~', Z]]);
        assert_eq!(actions, vec![send(&[b'~', b'~', b'~', Z])]);
    }

    #[test]
    fn a_newline_right_after_the_tilde_starts_the_next_line() {
        let actions = feed(Some(b'~'), &[&[b'~', b'\r', b'~', Z]]);
        assert_eq!(actions, vec![send(b"~\r"), Action::Suspend]);
    }

    #[test]
    fn another_escape_character_replaces_the_tilde() {
        assert_eq!(feed(Some(b'!'), &[&[b'!', Z]]), vec![Action::Suspend]);
        // the old character is now an ordinary byte
        assert_eq!(feed(Some(b'!'), &[&[b'~', Z]]), vec![send(&[b'~', Z])]);
        // and the new one goes through when something else follows
        assert_eq!(feed(Some(b'!'), &[b"!."]), vec![send(b"!.")]);
    }

    #[test]
    fn none_switches_everything_off() {
        let input = [b'\r', b'~', Z, b'~', b'.', Z];
        let actions = feed(None, &[&input]);
        assert_eq!(actions, vec![send(&input)]);
    }

    #[test]
    fn suspend_comes_after_the_bytes_typed_before_it_and_the_rest_goes_on() {
        let actions = feed(
            Some(b'~'),
            &[&[b'l', b's', b'\r', b'~', Z, b'p', b'w', b'd']],
        );
        assert_eq!(actions, vec![send(b"ls\r"), Action::Suspend, send(b"pwd")]);
    }

    #[test]
    fn after_a_suspend_the_next_byte_starts_a_line() {
        let actions = feed(Some(b'~'), &[&[b'~', Z, b'~', Z]]);
        assert_eq!(actions, vec![Action::Suspend, Action::Suspend]);
    }

    #[test]
    fn nothing_is_lost_or_invented_for_any_split_of_the_input() {
        // Every split of one input into two reads gives the same actions as the whole input, except that a `Send` may be
        // cut in two: the bytes sent and the number of suspends are the same.
        let input = b"ab\r~\x1ac~~d\r~.\n~\x1a~x";
        let whole = feed(Some(b'~'), &[input]);
        for cut in 0..=input.len() {
            let (a, b) = input.split_at(cut);
            let split = feed(Some(b'~'), &[a, b]);
            assert_eq!(sent(&split), sent(&whole), "cut at {cut}");
            let suspends = |v: &[Action]| v.iter().filter(|x| **x == Action::Suspend).count();
            assert_eq!(suspends(&split), suspends(&whole), "cut at {cut}");
        }
        assert_eq!(whole.iter().filter(|x| **x == Action::Suspend).count(), 2);
    }

    #[test]
    fn empty_input_gives_no_action() {
        assert_eq!(feed(Some(b'~'), &[&[]]), Vec::<Action>::new());
    }
}
