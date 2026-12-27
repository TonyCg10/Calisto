//! The refusal notice (spec 5.6): «Abrir sin perfil esta vez» and «Ver en Barita», answered within 60 s.

use std::collections::HashMap;
use std::sync::mpsc;
use std::time::Duration;

use zbus::MatchRule;
use zbus::blocking::{Connection, MessageIterator};
use zbus::message::{Flags, Message, Type as MessageType};
use zbus::zvariant::Value;

use crate::{Choice, copy};

pub const WAIT: Duration = Duration::from_secs(60);
const NAME: &str = "org.freedesktop.Notifications";
const PATH: &str = "/org/freedesktop/Notifications";
/// The start of the action key; a random part follows, new for each notice.
pub const UNPROFILED: &str = "unprofiled";
/// The key the shell opens Barita on, as in `calisto-session`'s notices.
pub const BARITA: &str = "view";

/// Shows the notice and waits for an answer. No server, or no answer in [`WAIT`]: [`Choice::Dismissed`].
#[must_use]
pub fn refuse(connection: &Connection, summary: &str, body: &str, app_id: &str) -> Choice {
    let Ok(rule) = MatchRule::builder()
        .msg_type(MessageType::Signal)
        .sender(NAME)
        .and_then(|b| b.interface(NAME))
        .and_then(|b| b.path(PATH))
        .map(zbus::match_rule::Builder::build)
    else {
        return Choice::Dismissed;
    };
    // Subscribe before showing, so an instant click is not lost.
    let Ok(signals) = MessageIterator::for_match_rule(rule, connection, Some(16)) else {
        return Choice::Dismissed;
    };
    let mut hints: HashMap<&str, Value<'_>> = HashMap::new();
    hints.insert("x-calisto-app", Value::from(app_id));
    hints.insert("urgency", Value::from(1u8));
    // An application allowed to talk to the server can replace this notice by its number with one of its
    // own; it cannot name an action whose key it never saw.
    let Ok(nonce) = crate::launch::instance_id() else {
        return Choice::Dismissed;
    };
    let unprofiled = format!("{UNPROFILED}-{nonce}");
    let actions = [
        unprofiled.as_str(),
        copy::UNPROFILED_ACTION,
        BARITA,
        copy::BARITA_ACTION,
    ];
    let Ok(reply) = connection.call_method(
        Some(NAME),
        PATH,
        Some(NAME),
        "Notify",
        &(
            copy::APP_NAME,
            0u32,
            "",
            summary,
            escape_markup(body).as_str(),
            &actions[..],
            hints,
            i32::try_from(WAIT.as_millis()).unwrap_or(i32::MAX),
        ),
    ) else {
        return Choice::Dismissed;
    };
    let Ok(id) = reply.body().deserialize::<u32>() else {
        return Choice::Dismissed;
    };
    // Any client may broadcast an `ActionInvoked`, a box included: only the server that showed this
    // notice answers it, by its unique name.
    let Some(server) = reply.header().sender().map(|s| s.as_str().to_owned()) else {
        return Choice::Dismissed;
    };
    let (send, receive) = mpsc::channel();
    // The iterator blocks; the thread is left behind when the wait ends, and goes with the process.
    std::thread::spawn(move || {
        for message in signals.flatten() {
            let header = message.header();
            if header.sender().map(zbus::names::UniqueName::as_str) != Some(server.as_str()) {
                continue;
            }
            let member = header.member().map(|m| m.as_str().to_owned());
            let choice = match member.as_deref() {
                Some("ActionInvoked") => match message.body().deserialize::<(u32, String)>() {
                    Ok((n, action)) if n == id => Some(choice_of(&action, &unprofiled)),
                    _ => None,
                },
                Some("NotificationClosed") => match message.body().deserialize::<(u32, u32)>() {
                    Ok((n, _)) if n == id => Some(Choice::Dismissed),
                    _ => None,
                },
                _ => None,
            };
            if let Some(choice) = choice {
                let _ = send.send(choice);
                return;
            }
        }
    });
    receive.recv_timeout(WAIT).unwrap_or(Choice::Dismissed)
}

/// A notice to read, with «Ver en Barita» for the shell and nothing to wait for.
pub fn warn(connection: &Connection, summary: &str, body: &str, app_id: &str) {
    let mut hints: HashMap<&str, Value<'_>> = HashMap::new();
    hints.insert("x-calisto-app", Value::from(app_id));
    hints.insert("urgency", Value::from(1u8));
    let actions = [BARITA, copy::BARITA_ACTION];
    let text = escape_markup(body);
    let arguments = (
        copy::APP_NAME,
        0u32,
        "",
        summary,
        text.as_str(),
        &actions[..],
        hints,
        -1i32,
    );
    // No reply asked: a notification server that hangs must not hold the launch.
    let message = Message::method_call(PATH, "Notify")
        .and_then(|m| m.destination(NAME))
        .and_then(|m| m.interface(NAME))
        .and_then(|m| m.with_flags(Flags::NoReplyExpected))
        .and_then(|m| m.build(&arguments));
    if let Ok(message) = message {
        let _ = connection.send(&message);
    }
}

fn choice_of(action: &str, unprofiled: &str) -> Choice {
    match action {
        a if a == unprofiled => Choice::Unprofiled,
        BARITA => Choice::Barita,
        _ => Choice::Dismissed,
    }
}

/// Notification bodies may carry markup; a profile's text must not.
fn escape_markup(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actions_map_to_choices() {
        assert_eq!(
            choice_of("unprofiled-12", "unprofiled-12"),
            Choice::Unprofiled
        );
        assert_eq!(choice_of(BARITA, "unprofiled-12"), Choice::Barita);
        assert_eq!(choice_of("default", "unprofiled-12"), Choice::Dismissed);
        // What a replaced notice would send.
        assert_eq!(choice_of(UNPROFILED, "unprofiled-12"), Choice::Dismissed);
        assert_eq!(escape_markup("<b>&"), "&lt;b&gt;&amp;");
    }
}
