//! F7 network rule model: rules, validation, name matching, change window, persistence (pure).

mod matching;
mod rule;
mod store;
mod validate;
mod window;

pub use matching::{element_timeout, name_matches};
pub use rule::{Dest, IpNet, Rule, RuleId, next_id};
pub use store::{
    HEALTHY_AFTER, MAX_FILE, MAX_PER_APP, MAX_RULES, decode, encode, parse_starts, starts_after,
};
pub use validate::{Refusal, normalize_name, validate};
pub use window::{WINDOW, Window, WindowEnd, change_hex, parse_change};
