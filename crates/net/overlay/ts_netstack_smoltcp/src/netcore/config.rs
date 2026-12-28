/// Netstack configuration.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Config {
    /// Capacity of the command channel.
    ///
    /// If `None`, the channel is unbounded.
    pub command_channel_capacity: Option<usize>,

    /// Maximum transmission unit of the underlying net device.
    pub mtu: usize,

    /// Assign the IPv4 and IPv6 loopback addresses to the interface.
    pub loopback: bool,

    /// The default size of buffer allocated for each UDP socket created.
    pub udp_buffer_size: usize,
    /// The default number of pending messages supported for each UDP socket created.
    pub udp_message_count: usize,

    /// The default size of buffer allocated for each TCP socket created.
    pub tcp_buffer_size: usize,
    /// The shortest retransmission timeout of each TCP socket created.
    ///
    /// On a link that loses packets (Wi-Fi), this floor rather than the RTT estimate decides how
    /// long a lost segment stalls the connection. Keep it well above the peer's delayed-ACK timer.
    pub tcp_min_rto: core::time::Duration,
    /// How long a TCP socket that no program holds (closed and not finished, or not accepted yet) waits
    /// for a peer that takes nothing, before it is dropped.
    pub tcp_orphan_timeout: core::time::Duration,

    /// The default size of buffer allocated for each raw socket.
    pub raw_buffer_size: usize,
    /// The default number of pending messages supported for each raw socket.
    pub raw_message_count: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            command_channel_capacity: Some(32),

            mtu: 1280,

            loopback: false,

            udp_buffer_size: 1024 * 4,
            udp_message_count: 32,

            tcp_buffer_size: 1024 * 16,
            tcp_min_rto: core::time::Duration::from_secs(1),
            tcp_orphan_timeout: core::time::Duration::from_secs(60),

            raw_buffer_size: 1024 * 4,
            raw_message_count: 32,
        }
    }
}
