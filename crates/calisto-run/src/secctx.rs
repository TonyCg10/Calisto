//! The box's restricted Wayland socket (spec 4.5): a `wp_security_context_v1` listener kept open while the
//! box runs; dropping [`Listener`] closes `close_fd` and the compositor stops accepting on the socket.

use std::fs;
use std::os::fd::AsFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use wayland_client::protocol::wl_registry;
use wayland_client::{Connection, Dispatch, EventQueue, QueueHandle};
use wayland_protocols::wp::security_context::v1::client::wp_security_context_manager_v1::WpSecurityContextManagerV1;
use wayland_protocols::wp::security_context::v1::client::wp_security_context_v1::WpSecurityContextV1;

use crate::{Refusal, copy};

pub const MANAGER: &str = "wp_security_context_manager_v1";
pub const ENGINE: &str = "org.calisto";

#[derive(Default)]
struct Globals {
    list: Vec<(u32, String, u32)>,
}

impl Dispatch<wl_registry::WlRegistry, ()> for Globals {
    fn event(
        state: &mut Self,
        _: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
        {
            // A compositor announcing thousands of globals is not one to trust; stop listing.
            if state.list.len() < 4096 {
                state.list.push((name, interface, version));
            }
        }
    }
}

wayland_client::delegate_noop!(Globals: ignore WpSecurityContextManagerV1);
wayland_client::delegate_noop!(Globals: ignore WpSecurityContextV1);

/// Holds what keeps the context alive. Field order is drop order: the close end goes first.
pub struct Listener {
    _close: UnixStream,
    _context: WpSecurityContextV1,
    _listener: UnixListener,
    _connection: Connection,
}

/// The globals of the compositor `WAYLAND_DISPLAY` names, as `(interface, version)`.
///
/// # Errors
/// No compositor answered.
pub fn globals() -> Result<Vec<(String, u32)>, Refusal> {
    let session = connect()?;
    Ok(session
        .globals
        .list
        .into_iter()
        .map(|(_, i, v)| (i, v))
        .collect())
}

struct Session {
    connection: Connection,
    queue: EventQueue<Globals>,
    registry: wl_registry::WlRegistry,
    globals: Globals,
}

fn connect() -> Result<Session, Refusal> {
    let connection = Connection::connect_to_env().map_err(|_| Refusal::new(copy::NO_COMPOSITOR))?;
    let mut queue = connection.new_event_queue();
    let registry = connection.display().get_registry(&queue.handle(), ());
    let mut globals = Globals::default();
    queue
        .roundtrip(&mut globals)
        .map_err(|_| Refusal::new(copy::NO_COMPOSITOR))?;
    Ok(Session {
        connection,
        queue,
        registry,
        globals,
    })
}

/// Creates the listening socket at `socket` and hands it to the compositor for `app_id`.
///
/// # Errors
/// No compositor, no security-context global, or the socket could not be created.
pub fn listen(socket: &Path, app_id: &str, instance: &str) -> Result<Listener, Refusal> {
    let Session {
        connection,
        mut queue,
        registry,
        mut globals,
    } = connect()?;
    let handle = queue.handle();
    let Some(&(name, _, _)) = globals.list.iter().find(|g| g.1 == MANAGER) else {
        return Err(Refusal::new(copy::NO_SECURITY_CONTEXT));
    };
    let manager: WpSecurityContextManagerV1 = registry.bind(name, 1, &handle, ());
    let _ = fs::remove_file(socket);
    let listener = UnixListener::bind(socket)
        .map_err(|e| Refusal::new(copy::host_failed(&format!("{}: {e}", socket.display()))))?;
    let (close, close_peer) =
        UnixStream::pair().map_err(|e| Refusal::new(copy::host_failed(&e.to_string())))?;
    let context = manager.create_listener(listener.as_fd(), close_peer.as_fd(), &handle, ());
    context.set_sandbox_engine(ENGINE.to_owned());
    context.set_app_id(app_id.to_owned());
    context.set_instance_id(instance.to_owned());
    context.commit();
    // The manager is not needed once the context is committed.
    manager.destroy();
    queue
        .roundtrip(&mut globals)
        .map_err(|_| Refusal::new(copy::NO_SECURITY_CONTEXT))?;
    // The compositor holds its own copy of the peer end; ours goes so only `close` keeps it open.
    drop(close_peer);
    Ok(Listener {
        _close: close,
        _context: context,
        _listener: listener,
        _connection: connection,
    })
}
