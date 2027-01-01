//! The colour table: one colour per role and each sign in UTF-8 and in ASCII. Data only; what a prompt does with it is
//! decided where the prompt is made.

use std::ffi::OsStr;

/// How many colours the local terminal shows. Decided once, from the local environment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Depth {
    None,
    Ansi256,
    TrueColor,
}

/// 24 bit only with `COLORTERM=truecolor`, otherwise the 256 colours; `NO_COLOR` set and not empty switches all off and
/// goes before everything else.
pub fn depth(colorterm: Option<&OsStr>, no_color: Option<&OsStr>) -> Depth {
    if no_color.is_some_and(|value| !value.is_empty()) {
        Depth::None
    } else if colorterm == Some(OsStr::new("truecolor")) {
        Depth::TrueColor
    } else {
        Depth::Ansi256
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rgb(pub u8, pub u8, pub u8);

/// A sign of the prompt: the form for a UTF-8 terminal and the one for any other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sign {
    pub utf8: &'static str,
    pub ascii: &'static str,
}

pub struct Theme {
    pub user: Rgb,
    pub host: Rgb,
    pub path: Rgb,
    /// The lines and signs around the prompt.
    pub frame: Rgb,
    /// Root and every error: the one colour that stands out from all others.
    pub alarm: Rgb,
    pub top: Sign,
    pub bottom: Sign,
    /// The sign before the cursor; the prompt gives it a colour of its own (red for root).
    pub arrow: Sign,
}

/// Catppuccin Mocha.
pub const CATPPUCCIN: Theme = Theme {
    user: Rgb(0xcb, 0xa6, 0xf7),
    host: Rgb(0xb4, 0xbe, 0xfe),
    path: Rgb(0x89, 0xb4, 0xfa),
    frame: Rgb(0x6c, 0x70, 0x86),
    alarm: Rgb(0xf3, 0x8b, 0xa8),
    top: Sign {
        utf8: "\u{256d}\u{2500}",
        ascii: "+-",
    },
    bottom: Sign {
        utf8: "\u{2570}\u{2500}",
        ascii: "+-",
    },
    arrow: Sign {
        utf8: "\u{276f}",
        ascii: ">",
    },
};

/// The escape sequence that sets `colour` as the foreground colour, or `None` when the terminal shows no colours.
pub fn foreground(depth: Depth, colour: Rgb) -> Option<String> {
    match depth {
        Depth::None => None,
        Depth::TrueColor => Some(format!("\x1b[38;2;{};{};{}m", colour.0, colour.1, colour.2)),
        Depth::Ansi256 => Some(format!("\x1b[38;5;{}m", nearest_256(colour))),
    }
}

/// The levels of the colour cube of the 256 colours (16 to 231) on each axis.
const CUBE: [u8; 6] = [0, 95, 135, 175, 215, 255];

/// The nearest of the 256 colours: the best of the cube and of the grey ramp (232 to 255, levels 8, 18 ... 238), by the
/// squared distance in RGB. At a tie the cube wins.
fn nearest_256(colour: Rgb) -> u8 {
    let axis = |value: u8| {
        CUBE.iter()
            .enumerate()
            .min_by_key(|(_, level)| level.abs_diff(value))
            .map_or(0, |(index, _)| index)
    };
    let (r, g, b) = (axis(colour.0), axis(colour.1), axis(colour.2));
    let in_cube = Rgb(CUBE[r], CUBE[g], CUBE[b]);
    // The grey level with the least distance to any colour is its mean.
    let mean = (u16::from(colour.0) + u16::from(colour.1) + u16::from(colour.2) + 1) / 3;
    let step = (mean.saturating_sub(8) + 5) / 10;
    let step = step.min(23);
    let level = u8::try_from(8 + 10 * step).unwrap_or(238);
    let grey = Rgb(level, level, level);
    if distance(colour, grey) < distance(colour, in_cube) {
        u8::try_from(232 + step).unwrap_or(255)
    } else {
        u8::try_from(16 + 36 * r + 6 * g + b).unwrap_or(231)
    }
}

fn distance(a: Rgb, b: Rgb) -> u32 {
    let part = |x: u8, y: u8| u32::from(x.abs_diff(y)).pow(2);
    part(a.0, b.0) + part(a.1, b.1) + part(a.2, b.2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    fn os(text: &str) -> OsString {
        OsString::from(text)
    }

    // The 256-colour step, worked out by hand. Grey level of step n is 8 + 10n (index 232 + n); the cube levels are
    // 0, 95, 135, 175, 215, 255 (index 16 + 36r + 6g + b).

    #[test]
    fn the_mean_of_the_three_parts_is_rounded_to_the_nearest_grey() {
        // (0,0,38): sum 38, mean (38+1)/3 = 13, step (13-8+5)/10 = 1, grey 18. Distance to grey 18,18,18:
        // 324+324+400 = 1048. The cube gives (0,0,0) (38 is nearer to 0 than to 95): 38*38 = 1444. Grey wins: 232+1.
        assert_eq!(nearest_256(Rgb(0, 0, 38)), 233);
        // Without the +1 the mean would be 12 and the step 0 (index 232).
        assert_ne!(nearest_256(Rgb(0, 0, 38)), 232);
    }

    #[test]
    fn at_a_tie_between_grey_and_cube_the_cube_wins() {
        // (0,0,12): mean (12+1)/3 = 4, step 0, grey 8: 64+64+16 = 144. Cube (0,0,0): 12*12 = 144. A tie: index 16.
        assert_eq!(nearest_256(Rgb(0, 0, 12)), 16);
    }

    #[test]
    fn the_distance_adds_the_squares_of_the_three_parts() {
        assert_eq!(distance(Rgb(0, 0, 0), Rgb(2, 3, 5)), 4 + 9 + 25);
        assert_eq!(distance(Rgb(2, 3, 5), Rgb(0, 0, 0)), 4 + 9 + 25);
        // (0,0,13): mean (13+1)/3 = 4, step 0, grey 8: 64+64+25 = 153. Cube (0,0,0): 169. Grey is nearer: 232.
        assert_eq!(nearest_256(Rgb(0, 0, 13)), 232);
    }

    #[test]
    fn the_depth_comes_from_the_two_variables() {
        let truecolor = os("truecolor");
        let none: Option<&OsStr> = None;
        assert_eq!(depth(Some(&truecolor), none), Depth::TrueColor);
        assert_eq!(depth(none, none), Depth::Ansi256);
        for other in ["24bit", "256color", "", "TRUECOLOR", "truecolor "] {
            assert_eq!(
                depth(Some(&os(other)), none),
                Depth::Ansi256,
                "COLORTERM={other}"
            );
        }
    }

    #[test]
    fn no_color_that_is_set_and_not_empty_wins_over_everything() {
        let truecolor = os("truecolor");
        for set in ["1", "0", "no", " "] {
            assert_eq!(
                depth(Some(&truecolor), Some(&os(set))),
                Depth::None,
                "NO_COLOR={set:?}"
            );
            assert_eq!(depth(None, Some(&os(set))), Depth::None);
        }
        // Null control: empty is as good as not set.
        assert_eq!(depth(Some(&truecolor), Some(&os(""))), Depth::TrueColor);
        assert_eq!(depth(None, Some(&os(""))), Depth::Ansi256);
    }

    #[test]
    fn the_values_are_those_of_the_published_palette() {
        let t = &CATPPUCCIN;
        assert_eq!(t.user, Rgb(0xcb, 0xa6, 0xf7));
        assert_eq!(t.host, Rgb(0xb4, 0xbe, 0xfe));
        assert_eq!(t.path, Rgb(0x89, 0xb4, 0xfa));
        assert_eq!(t.frame, Rgb(0x6c, 0x70, 0x86));
        assert_eq!(t.alarm, Rgb(0xf3, 0x8b, 0xa8));
        assert_eq!(t.top.utf8, "╭─");
        assert_eq!(t.bottom.utf8, "╰─");
        assert_eq!(t.arrow.utf8, "❯");
        for sign in [t.top, t.bottom, t.arrow] {
            assert!(sign.ascii.is_ascii() && !sign.ascii.is_empty());
        }
        // The arrow is the one sign of three bytes that the rc counts to decide on UTF-8.
        assert_eq!(t.arrow.utf8.len(), 3);
        assert_eq!(t.arrow.utf8.chars().count(), 1);
    }

    #[test]
    fn the_foreground_is_24_bit_256_colours_or_nothing() {
        let mauve = CATPPUCCIN.user;
        assert_eq!(
            foreground(Depth::TrueColor, mauve).as_deref(),
            Some("\x1b[38;2;203;166;247m")
        );
        assert_eq!(
            foreground(Depth::Ansi256, mauve).as_deref(),
            Some("\x1b[38;5;183m")
        );
        assert_eq!(foreground(Depth::None, mauve), None);
    }

    #[test]
    fn the_nearest_of_the_256_colours_for_each_role() {
        // Worked out by hand: cube level per axis, and for Overlay0 the grey ramp is nearer than the cube.
        let t = &CATPPUCCIN;
        assert_eq!(nearest_256(t.user), 183);
        assert_eq!(nearest_256(t.host), 147);
        assert_eq!(nearest_256(t.path), 111);
        assert_eq!(nearest_256(t.frame), 243);
        assert_eq!(nearest_256(t.alarm), 211);
    }

    #[test]
    fn the_cube_and_the_grey_ramp_at_their_ends_and_at_a_tie() {
        assert_eq!(nearest_256(Rgb(0, 0, 0)), 16);
        assert_eq!(nearest_256(Rgb(255, 255, 255)), 231);
        assert_eq!(nearest_256(Rgb(255, 0, 0)), 196);
        // Grey 128 is exactly a level of the ramp (index 244), the cube has only 135.
        assert_eq!(nearest_256(Rgb(128, 128, 128)), 244);
        // 8 is the first level of the ramp; 238 the last one.
        assert_eq!(nearest_256(Rgb(8, 8, 8)), 232);
        assert_eq!(nearest_256(Rgb(238, 238, 238)), 255);
        // 95 is a level of the cube and also near the ramp (98): the cube wins at the smaller distance.
        assert_eq!(nearest_256(Rgb(95, 95, 95)), 59);
    }
}
