//! Functionality for connecting to and communicating with the Tailscale control server.

use core::time::Duration;

use futures_util::Stream;
use tokio_util::future::FutureExt;
use ts_http_util::{BytesBody, Http2};
use url::Url;

use crate::{Error, map_request_builder::MapRequestBuilder};

mod connect;
mod map_stream;
mod ping;
mod prefixed_reader;
mod register;

pub use connect::{
    CONTROL_PROTOCOL_VERSION, connect, fetch_control_key, read_challenge_packet, upgrade_ts2021,
};
pub use map_stream::{FilterUpdate, PeerUpdate, StateUpdate, map_stream, send_map_request};
pub use ping::handle_ping;
pub use register::{RegistrationError, register};

/// The longest control may take to answer a request. A connection that died without a close or a
/// reset never fails a request by itself.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Wait for the answer to a request, for at most [`REQUEST_TIMEOUT`].
async fn answered<T>(
    request: impl Future<Output = Result<T, ts_http_util::Error>>,
) -> Result<T, ts_http_util::Error> {
    request
        .timeout(REQUEST_TIMEOUT)
        .await
        .unwrap_or(Err(ts_http_util::Error::Io))
}

/// Type of the underlying http2 connection to the control server.
pub type HttpConn = Http2<BytesBody>;

/// Start the netmap stream. This connection should already be registered successfully.
///
/// This is a convenience helper for callers without a strong opinion on the information
/// included in their initial map request: sophisticated callers that have hostinfo/netinfo or other
/// fields to populate should manually [`send_map_request`] with their desired request and
/// [`map_stream`] on the result.
pub async fn start_stream(
    control_url: &Url,
    node_keys: &ts_keys::NodeState,
    config: &crate::Config,
    conn: HttpConn,
) -> Result<impl Stream<Item = StateUpdate> + use<>, Error> {
    let builder = MapRequestBuilder::new(node_keys).as_stream();

    let request = if let Some(hostname) = &config.hostname {
        builder.hostname(hostname)
    } else {
        builder
    }
    .build();

    let map_url = control_url.join("machine/map").unwrap();

    let reader = send_map_request(request, &map_url, &conn).await?;
    tracing::info!("netmap stream started");
    Ok(map_stream(reader))
}
