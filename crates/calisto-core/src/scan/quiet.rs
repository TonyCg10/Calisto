//! When the daily pass may run: mains, idle or locked, battery above the floor, none in 20 h.

use crate::config::AvConfig;

const PASS_INTERVAL_SECONDS: u64 = 20 * 3600;

/// Times are Unix seconds. `idle_since` is when logind's `IdleHint` turned true.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuietInputs {
    pub on_battery: bool,
    /// `None`: the machine has no battery.
    pub battery_pct: Option<u8>,
    pub idle_since: Option<u64>,
    pub locked: bool,
    pub last_complete: Option<u64>,
    pub now: u64,
}

#[must_use]
pub fn quiet_ok(inputs: &QuietInputs, config: &AvConfig) -> bool {
    if !config.enabled || inputs.on_battery {
        return false;
    }
    if inputs
        .battery_pct
        .is_some_and(|pct| u32::from(pct) <= config.battery_floor)
    {
        return false;
    }
    let idle = inputs.locked
        || inputs.idle_since.is_some_and(|since| {
            inputs.now.saturating_sub(since) >= u64::from(config.idle_minutes) * 60
        });
    let due = inputs
        .last_complete
        .is_none_or(|last| inputs.now.saturating_sub(last) >= PASS_INTERVAL_SECONDS);
    idle && due
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_000_000;

    type Case = (&'static str, fn(&mut QuietInputs), bool);

    fn base() -> QuietInputs {
        QuietInputs {
            on_battery: false,
            battery_pct: Some(80),
            idle_since: Some(NOW - 11 * 60),
            locked: false,
            last_complete: Some(NOW - 21 * 3600),
            now: NOW,
        }
    }

    #[test]
    fn conditions_table() {
        let cfg = AvConfig::default();
        let cases: &[Case] = &[
            ("all hold", |_| {}, true),
            ("29 percent", |i| i.battery_pct = Some(29), false),
            (
                "30 percent is not above the floor",
                |i| i.battery_pct = Some(30),
                false,
            ),
            ("31 percent", |i| i.battery_pct = Some(31), true),
            ("on battery", |i| i.on_battery = true, false),
            ("59 seconds idle", |i| i.idle_since = Some(NOW - 59), false),
            ("1 minute idle", |i| i.idle_since = Some(NOW - 60), true),
            ("never idle", |i| i.idle_since = None, false),
            (
                "locked on mains",
                |i| {
                    i.idle_since = None;
                    i.locked = true;
                },
                true,
            ),
            ("no battery", |i| i.battery_pct = None, true),
            (
                "pass 19 h ago",
                |i| i.last_complete = Some(NOW - 19 * 3600),
                false,
            ),
            ("never passed", |i| i.last_complete = None, true),
            (
                "idle since the future",
                |i| i.idle_since = Some(NOW + 5),
                false,
            ),
        ];
        for (name, edit, want) in cases {
            let mut inputs = base();
            edit(&mut inputs);
            assert_eq!(quiet_ok(&inputs, &cfg), *want, "{name}");
        }
    }

    #[test]
    fn an_own_idle_minutes_wins() {
        let cfg = AvConfig {
            idle_minutes: 10,
            ..AvConfig::default()
        };
        let mut inputs = base();
        inputs.idle_since = Some(NOW - 9 * 60);
        assert!(!quiet_ok(&inputs, &cfg));
        inputs.idle_since = Some(NOW - 10 * 60);
        assert!(quiet_ok(&inputs, &cfg));
    }

    #[test]
    fn disabled_never_runs() {
        let cfg = AvConfig {
            enabled: false,
            ..AvConfig::default()
        };
        assert!(!quiet_ok(&base(), &cfg));
    }
}
