//! Closing TCP sockets that no program holds any more.

use smoltcp::{iface::SocketHandle, socket::tcp, time::Instant};

use crate::netcore::Netstack;

/// A TCP socket that no program holds any more, on its way to `CLOSED`.
pub struct PendingClose {
    handle: SocketHandle,
    /// Bytes the peer had not acknowledged when `deadline` was set.
    unacked: usize,
    /// When to give up on the peer. `None` until the first look at the socket, and once it was aborted.
    deadline: Option<Instant>,
}

impl PendingClose {
    pub fn new(handle: SocketHandle) -> Self {
        Self {
            handle,
            unacked: 0,
            deadline: None,
        }
    }
}

impl Netstack {
    /// Close the TCP socket `handle`, which no program holds any more.
    pub(crate) fn close_tcp(&mut self, handle: SocketHandle) {
        self.socket_set.get_mut::<tcp::Socket>(handle).close();
        self.pending_tcp_closes.push(PendingClose::new(handle));
    }

    /// Abort the closing TCP sockets whose peer did not take anything for
    /// [`Config::tcp_orphan_timeout`][crate::netcore::Config::tcp_orphan_timeout].
    ///
    /// `smoltcp` retransmits to a peer that is gone for good, and waits in `FIN-WAIT-2` without
    /// any limit. Its own socket timeout does not fit here: it counts from the last packet
    /// received, so it would reset a connection that was idle before it was closed.
    ///
    /// Call this before [`Netstack::poll_at`], which reports the next deadline set here.
    pub(crate) fn expire_tcp_closes(&mut self, now: Instant) {
        let timeout: smoltcp::time::Duration = self.config.tcp_orphan_timeout.into();

        for close in &mut self.pending_tcp_closes {
            let sock = self.socket_set.get_mut::<tcp::Socket>(close.handle);

            if sock.state() == tcp::State::Closed {
                close.deadline = None;
                continue;
            }

            let unacked = sock.send_queue();

            match close.deadline {
                Some(deadline) if unacked >= close.unacked => {
                    if now >= deadline {
                        tracing::debug!(state = %sock.state(), unacked, "peer is gone, aborting");
                        sock.abort();
                        close.deadline = None;
                    }
                }
                _ => {
                    close.unacked = unacked;
                    close.deadline = Some(now + timeout);
                }
            }
        }
    }

    /// The next time [`Netstack::expire_tcp_closes`] has something to do.
    pub(crate) fn next_tcp_close_deadline(&self) -> Option<Instant> {
        self.pending_tcp_closes
            .iter()
            .filter_map(|close| close.deadline)
            .min()
    }

    /// Drop all TCP sockets that have finished closing.
    #[tracing::instrument(skip_all)]
    pub(crate) fn drain_tcp_closes(&mut self) {
        self.pending_tcp_closes.retain(|close| {
            let state = self.socket_set.get::<tcp::Socket>(close.handle).state();
            let closed = state == tcp::State::Closed;

            if closed {
                self.socket_set.remove(close.handle);
            }

            !closed
        });
    }
}

#[cfg(test)]
mod tests {
    use core::net::SocketAddr;

    use smoltcp::phy::Medium;

    use super::*;
    use crate::netcore::{Command, Config, Pipe, PipeDev, Request, Response, tcp};

    /// A netstack with its device, driven by hand at chosen times.
    struct Side {
        stack: Netstack,
        dev: PipeDev,
    }

    impl Side {
        fn new(pipe: Pipe, addr: SocketAddr) -> Self {
            let mut side = Self {
                stack: Netstack::new(Config::default(), Instant::ZERO),
                dev: PipeDev {
                    pipe,
                    medium: Medium::Ip,
                    mtu: 1280,
                },
            };
            assert!(side.stack.direct_set_ips([addr.ip()]));
            side
        }

        fn ask(
            &mut self,
            handle: Option<SocketHandle>,
            command: impl Into<Command>,
        ) -> flume::Receiver<Response> {
            let (resp, answer) = flume::bounded(1);
            self.stack.process_one_cmd(Request {
                handle,
                command: command.into(),
                resp,
                complete_if_channel_dropped: false,
            });
            answer
        }

        fn poll(&mut self, now: Instant) {
            self.stack.poll_device_io(now, &mut self.dev);
        }

        fn sockets(&self) -> usize {
            self.stack.socket_set.iter().count()
        }

        /// Lets time pass as the run loops do, until only `sockets` are left.
        fn run_until(&mut self, sockets: usize) -> Instant {
            let mut now = Instant::ZERO;
            for _ in 0..1000 {
                self.poll(now);
                if self.sockets() == sockets {
                    return now;
                }
                now += self
                    .stack
                    .poll_delay(now)
                    .expect("nothing more to do")
                    .into();
            }
            panic!("{} sockets left at {now}", self.sockets());
        }
    }

    fn addrs() -> (SocketAddr, SocketAddr) {
        (
            "100.64.0.2:32768".parse().unwrap(),
            "100.64.0.1:80".parse().unwrap(),
        )
    }

    fn pair() -> (Side, Side) {
        let (client_addr, server_addr) = addrs();
        let (p1, p2) = Pipe::unbounded();
        (Side::new(p1, client_addr), Side::new(p2, server_addr))
    }

    fn connect() -> tcp::stream::Command {
        let (local_endpoint, remote_endpoint) = addrs();
        tcp::stream::Command::Connect {
            local_endpoint,
            remote_endpoint,
        }
    }

    fn listen(server: &mut Side) -> flume::Receiver<Response> {
        let local_endpoint = addrs().1;
        let answer = server.ask(None, tcp::listen::Command::Listen { local_endpoint });
        let Ok(Response::TcpListen(tcp::listen::Response::Listening { handle })) =
            answer.try_recv()
        else {
            panic!("not listening");
        };
        server.ask(None, tcp::listen::Command::Accept { handle })
    }

    /// A client's connected stream, and the server that accepted it.
    fn connected() -> (Side, SocketHandle, Side) {
        let (mut client, mut server) = pair();
        let accepted = listen(&mut server);
        let answer = client.ask(None, connect());
        for _ in 0..4 {
            client.poll(Instant::ZERO);
            server.poll(Instant::ZERO);
        }
        assert!(accepted.try_recv().is_ok());
        let Ok(Response::TcpStream(tcp::stream::Response::Connected { handle })) =
            answer.try_recv()
        else {
            panic!("not connected");
        };
        (client, handle, server)
    }

    #[test]
    fn a_dial_that_is_given_up_leaves_no_socket() {
        let (mut client, _peer) = pair();
        let answer = client.ask(None, connect());
        client.poll(Instant::ZERO);
        assert_eq!(client.sockets(), 1);

        drop(answer);
        assert!(client.run_until(0) < Instant::from_secs(2));
    }

    #[test]
    fn a_stream_closed_after_its_peer_vanished_ends() {
        let (mut client, handle, _gone) = connected();
        client.ask(
            Some(handle),
            tcp::stream::Command::Send {
                buf: b"never acknowledged".as_slice().into(),
            },
        );
        client.ask(Some(handle), tcp::stream::Command::Close);

        let end = client.run_until(0);
        assert_eq!(end, Instant::from_secs(60));
    }

    #[test]
    fn a_stream_idle_before_it_is_closed_ends_with_a_fin() {
        let (mut client, handle, mut server) = connected();
        let later = Instant::from_secs(3600);
        client.ask(Some(handle), tcp::stream::Command::Close);
        client.poll(later);
        server.poll(later);

        let states = server.stack.socket_set.iter().map(|(_, socket)| {
            let smoltcp::socket::Socket::Tcp(socket) = socket else {
                panic!("not tcp");
            };
            socket.state()
        });
        assert!(
            states
                .into_iter()
                .any(|s| s == smoltcp::socket::tcp::State::CloseWait)
        );
    }

    #[test]
    fn a_half_open_connection_whose_peer_vanished_ends() {
        let (mut client, mut server) = pair();
        let _accept = listen(&mut server);
        let _answer = client.ask(None, connect());
        client.poll(Instant::ZERO);
        server.poll(Instant::ZERO);
        // The next listener, and the connection that waits for the client.
        assert_eq!(server.sockets(), 2);

        assert!(server.run_until(1) <= Instant::from_secs(61));
    }
}
