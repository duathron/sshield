//! Times and durations as the tool shows them to the user.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::pty::sys;
use crate::record::event::Stamp;

/// Local time with the offset, whole seconds: `2027-01-01T11:15:00+01:00`. The record itself is in UTC.
pub fn local_text(time: SystemTime) -> String {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
    Stamp::from(time).local(sys::local_offset(secs))
}

/// `HH:MM:SS`; the hours grow past two digits, the fractions of a second are dropped.
pub fn hms(duration: Duration) -> String {
    let secs = duration.as_secs();
    format!(
        "{:02}:{:02}:{:02}",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_duration_is_hours_minutes_seconds_and_drops_the_fraction() {
        assert_eq!(hms(Duration::ZERO), "00:00:00");
        assert_eq!(hms(Duration::from_millis(999)), "00:00:00");
        assert_eq!(hms(Duration::from_secs(2472)), "00:41:12");
        assert_eq!(hms(Duration::from_secs(3599)), "00:59:59");
        assert_eq!(hms(Duration::from_secs(3600)), "01:00:00");
        assert_eq!(hms(Duration::from_secs(100 * 3600 + 61)), "100:01:01");
    }

    #[test]
    fn the_local_time_has_the_shape_of_the_record_and_an_offset_of_the_zone() {
        let text = local_text(UNIX_EPOCH + Duration::from_secs(1_798_804_800));
        let b = text.as_bytes();
        assert_eq!(b.len(), 25, "{text}");
        assert!(b[19] == b'+' || b[19] == b'-', "{text}");
        assert_eq!(b[22], b':', "{text}");
    }
}
