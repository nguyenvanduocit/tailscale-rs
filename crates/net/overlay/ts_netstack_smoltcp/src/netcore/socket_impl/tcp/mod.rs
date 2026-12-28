use alloc::vec;

use smoltcp::socket::tcp;

use crate::netcore;

mod close;
mod listener;
mod stream;

pub use close::PendingClose;
pub use listener::{ListenerHandle, TcpListenerState};

/// A new TCP socket with the configured buffer size and retransmission timeout floor.
///
/// Takes the config rather than the netstack so callers can hold other netstack fields mutably.
fn tcp_socket(config: &netcore::Config) -> tcp::Socket<'static> {
    let mut sock = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; config.tcp_buffer_size]),
        tcp::SocketBuffer::new(vec![0; config.tcp_buffer_size]),
    );
    sock.set_min_rto(config.tcp_min_rto.into());
    sock
}
