//! The 60 s change window and the change id (128-bit, hex).

use super::rule::RuleId;
use std::time::{Duration, Instant};

pub const WINDOW: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowEnd {
    Kept,
    Reverted,
    Timeout,
    Stopped,
}

#[derive(Debug, Clone, Copy)]
pub struct Window {
    rule: RuleId,
    id: [u8; 16],
    deadline: Instant,
}

impl Window {
    #[must_use]
    pub fn open(rule: RuleId, id: [u8; 16], now: Instant) -> Window {
        Window {
            rule,
            id,
            deadline: now + WINDOW,
        }
    }
    #[must_use]
    pub fn rule(&self) -> RuleId {
        self.rule
    }
    #[must_use]
    pub fn id(&self) -> [u8; 16] {
        self.id
    }
    #[must_use]
    pub fn deadline(&self) -> Instant {
        self.deadline
    }
    #[must_use]
    pub fn expired(&self, now: Instant) -> bool {
        now >= self.deadline
    }
}

#[must_use]
pub fn change_hex(id: &[u8; 16]) -> String {
    use std::fmt::Write;
    id.iter().fold(String::with_capacity(32), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Exactly 32 hex digits; upper case accepted.
#[must_use]
pub fn parse_change(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_ends_at_sixty_seconds() {
        let t0 = Instant::now();
        let w = Window::open(RuleId(2), [7; 16], t0);
        assert_eq!(w.rule(), RuleId(2));
        assert_eq!(w.id(), [7; 16]);
        assert_eq!(w.deadline(), t0 + Duration::from_secs(60));
        assert!(!w.expired(t0 + Duration::from_secs(59)));
        assert!(w.expired(t0 + Duration::from_secs(60)));
    }

    #[test]
    fn change_id_hex_round_trips() {
        let id: [u8; 16] = std::array::from_fn(|i| u8::try_from(i * 17).unwrap_or(0));
        let h = change_hex(&id);
        assert_eq!(h.len(), 32);
        assert_eq!(parse_change(&h), Some(id));
        assert!(parse_change(&h[..31]).is_none());
        assert!(parse_change(&format!("{h}0")).is_none());
        assert!(parse_change(&"g".repeat(32)).is_none());
    }
}
