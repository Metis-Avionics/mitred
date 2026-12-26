//! A minimal proleptic-Gregorian calendar date. The board timeline
//! takes its start date from the caller and derives every other date
//! by adding whole days — **no wall clock is read anywhere in this
//! crate**, so identical inputs render byte-identical artefacts and
//! no date is ever fabricated. No date dependency is taken for one
//! addition operation; the conversion is the standard
//! days-from-civil algorithm (Howard Hinnant's, public domain
//! arithmetic), pinned by hand-checked tests including leap years.

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::fmt;

use crate::BoardError;

/// A calendar date, validated on construction. Serializes as an ISO
/// `YYYY-MM-DD` string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Date {
    year: i32,
    month: u32,
    day: u32,
}

fn is_leap(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Days from civil date (Hinnant): days since 1970-01-01.
fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let y_adj = if m <= 2 {
        i64::from(y) - 1
    } else {
        i64::from(y)
    };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400; // [0, 399]
    let mp = i64::from((m + 9) % 12); // Mar=0 .. Feb=11
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Civil date from days since 1970-01-01 (Hinnant, inverse).
fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153; // Mar=0 .. Feb=11
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if m <= 2 { y + 1 } else { y };
    (year as i32, m, d)
}

impl Date {
    pub fn new(year: i32, month: u32, day: u32) -> Result<Self, BoardError> {
        if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
            return Err(BoardError::InvalidText {
                field: "date",
                reason: format!("{year:04}-{month:02}-{day:02} is not a calendar date"),
            });
        }
        Ok(Date { year, month, day })
    }

    /// Parse an ISO `YYYY-MM-DD` date. Anything else is refused,
    /// never guessed.
    pub fn parse(text: &str) -> Result<Self, BoardError> {
        let bad = || BoardError::InvalidText {
            field: "date",
            reason: format!("{text:?} is not an ISO YYYY-MM-DD date"),
        };
        let mut parts = text.split('-');
        let (Some(y), Some(m), Some(d), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(bad());
        };
        if y.len() != 4 || m.len() != 2 || d.len() != 2 {
            return Err(bad());
        }
        let year: i32 = y.parse().map_err(|_| bad())?;
        let month: u32 = m.parse().map_err(|_| bad())?;
        let day: u32 = d.parse().map_err(|_| bad())?;
        Date::new(year, month, day)
    }

    #[must_use]
    pub fn year(&self) -> i32 {
        self.year
    }

    #[must_use]
    pub fn month(&self) -> u32 {
        self.month
    }

    #[must_use]
    pub fn day(&self) -> u32 {
        self.day
    }

    /// The date `days` whole days after this one (the only date
    /// arithmetic the timeline needs).
    #[must_use]
    pub fn add_days(&self, days: u32) -> Date {
        let (year, month, day) =
            civil_from_days(days_from_civil(self.year, self.month, self.day) + i64::from(days));
        Date { year, month, day }
    }
}

impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

impl Serialize for Date {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Date {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Date::parse(&text).map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn date_arithmetic_hand_cases() {
        // Year boundary: 2026-12-18 + 14 days = 2027-01-01
        // (13 days to 2026-12-31, one more to 2027-01-01).
        let start = Date::parse("2026-12-18").expect("date");
        assert_eq!(start.add_days(0).to_string(), "2026-12-18");
        assert_eq!(start.add_days(13).to_string(), "2026-12-31");
        assert_eq!(start.add_days(14).to_string(), "2027-01-01");
        // Leap year: 2028 is divisible by 4 and not by 100.
        assert_eq!(
            Date::parse("2028-02-28")
                .expect("date")
                .add_days(1)
                .to_string(),
            "2028-02-29"
        );
        // 2100 is divisible by 100 but not 400: not a leap year.
        assert_eq!(
            Date::parse("2100-02-28")
                .expect("date")
                .add_days(1)
                .to_string(),
            "2100-03-01"
        );
        // A full non-leap year.
        assert_eq!(
            Date::parse("2026-01-01")
                .expect("date")
                .add_days(365)
                .to_string(),
            "2027-01-01"
        );
    }

    #[test]
    fn invalid_dates_are_refused_not_guessed() {
        for text in ["2026-02-30", "2026-13-01", "18/12/2026", "2026-12", ""] {
            assert!(Date::parse(text).is_err(), "{text:?} refused");
        }
    }
}
