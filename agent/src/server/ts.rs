//! 时间戳：JSON 中按 RFC 3339（与 Go time.Time 的 RFC3339Nano 互通）读写。

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::time::{SystemTime, UNIX_EPOCH};

/// Unix 纳秒时间戳。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ts(pub i128);

pub const SEC: i128 = 1_000_000_000;
pub const HOUR: i128 = 3600 * SEC;

impl Ts {
    pub fn now() -> Ts {
        Ts(SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i128)
            .unwrap_or(0))
    }
    pub fn add(self, ns: i128) -> Ts {
        Ts(self.0 + ns)
    }

    pub fn to_rfc3339(self) -> String {
        let secs = self.0.div_euclid(SEC) as i64;
        let nanos = self.0.rem_euclid(SEC) as u32;
        let (y, mo, d) = civil_from_days(secs.div_euclid(86400));
        let rem = secs.rem_euclid(86400);
        let mut s = format!(
            "{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}",
            rem / 3600,
            rem % 3600 / 60,
            rem % 60
        );
        if nanos != 0 {
            let f = format!("{nanos:09}");
            s.push('.');
            s.push_str(f.trim_end_matches('0'));
        }
        s.push('Z');
        s
    }

    /// 解析 RFC 3339：`2006-01-02T15:04:05[.frac](Z|±hh:mm)`。
    pub fn parse(s: &str) -> Option<Ts> {
        let b = s.as_bytes();
        if b.len() < 20
            || b[4] != b'-'
            || b[7] != b'-'
            || !matches!(b[10], b'T' | b't' | b' ')
            || b[13] != b':'
            || b[16] != b':'
        {
            return None;
        }
        let num = |r: std::ops::Range<usize>| -> Option<i64> { s.get(r)?.parse().ok() };
        let (y, mo, d, h, mi, se) = (
            num(0..4)?,
            num(5..7)?,
            num(8..10)?,
            num(11..13)?,
            num(14..16)?,
            num(17..19)?,
        );
        if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
            return None;
        }
        let mut i = 19;
        let mut nanos: i128 = 0;
        if b.get(i) == Some(&b'.') {
            i += 1;
            let st = i;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            let frac = &s[st..i];
            if frac.is_empty() {
                return None;
            }
            let mut f = frac.chars().take(9).collect::<String>();
            while f.len() < 9 {
                f.push('0');
            }
            nanos = f.parse().ok()?;
        }
        let offset = match b.get(i)? {
            b'Z' | b'z' if i + 1 == b.len() => 0,
            c @ (b'+' | b'-') if i + 6 == b.len() && b[i + 3] == b':' => {
                let o = num(i + 1..i + 3)? * 3600 + num(i + 4..i + 6)? * 60;
                if *c == b'+' {
                    o
                } else {
                    -o
                }
            }
            _ => return None,
        };
        let secs = days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + se - offset;
        Some(Ts(secs as i128 * SEC + nanos))
    }
}

// Howard Hinnant 的公历换算
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + if m <= 2 { 1 } else { 0 }, m, d)
}

impl Serialize for Ts {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_rfc3339())
    }
}

impl<'de> Deserialize<'de> for Ts {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Ts::parse(&s).ok_or_else(|| de::Error::custom(format!("无效时间 {s}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_go_formats() {
        let t = Ts::parse("2026-12-02T04:30:00.123456789Z").unwrap();
        assert_eq!(t.to_rfc3339(), "2026-12-02T04:30:00.123456789Z");
        assert_eq!(
            Ts::parse("2026-12-02T12:30:00+08:00").unwrap().to_rfc3339(),
            "2026-12-02T04:30:00Z"
        );
        assert_eq!(
            Ts::parse("2026-12-02T04:30:00.5-01:00")
                .unwrap()
                .to_rfc3339(),
            "2026-12-02T05:30:00.5Z"
        );
        assert_eq!(
            Ts::parse("0001-01-01T00:00:00Z").unwrap().to_rfc3339(),
            "0001-01-01T00:00:00Z"
        );
        assert!(Ts::parse("2026-13-02T04:30:00Z").is_none());
        assert!(Ts::parse("garbage").is_none());
        let now = Ts::now();
        assert_eq!(Ts::parse(&now.to_rfc3339()), Some(now));
    }
}
