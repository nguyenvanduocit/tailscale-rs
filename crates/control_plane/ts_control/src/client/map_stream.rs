use alloc::collections::BTreeMap;
use core::time::Duration;

use bytes::Bytes;
use futures_util::Stream;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio_util::future::FutureExt;
use ts_control_serde::{MapRequest, MapResponse, PingRequest};
use ts_http_util::{BytesBody, ClientExt, Http2, ResponseExt};
use ts_packet::PacketMut;
use ts_packetfilter as pf;
use ts_packetfilter_state as pf_state;
use url::Url;

use crate::{DialPlan, NodeId, NodeStatus};

#[derive(Debug, thiserror::Error, Clone, Copy, Eq, PartialEq)]
pub enum MapStreamError {
    #[error("serialization error")]
    SerDe,
    #[error("unsuccessful HTTP request or upgrade")]
    Http,
    #[error("Network error")]
    NetworkError,
}

impl From<serde_json::Error> for MapStreamError {
    fn from(error: serde_json::Error) -> Self {
        tracing::error!(%error, "serialization error sending map request");
        MapStreamError::SerDe
    }
}

impl From<ts_http_util::Error> for MapStreamError {
    fn from(error: ts_http_util::Error) -> Self {
        tracing::error!(%error, "http error sending map request");

        if crate::http_error_is_recoverable(error) {
            MapStreamError::NetworkError
        } else {
            MapStreamError::Http
        }
    }
}

impl From<MapStreamError> for crate::Error {
    fn from(e: MapStreamError) -> Self {
        match e {
            MapStreamError::SerDe => crate::Error::Internal(
                crate::InternalErrorKind::SerDe,
                crate::Operation::MapRequest,
            ),
            MapStreamError::Http => {
                crate::Error::Internal(crate::InternalErrorKind::Http, crate::Operation::MapRequest)
            }
            MapStreamError::NetworkError => {
                crate::Error::NetworkError(crate::Operation::MapRequest)
            }
        }
    }
}

/// An update to the peers recorded in the netmap.
#[derive(Debug)]
pub enum PeerUpdate {
    /// Complete peer state.
    Full(Vec<crate::Node>),

    /// Delta update to the peer state.
    Delta {
        /// Peers with a few changed fields in the state.
        patch: Vec<crate::NodeUpdate>,
        /// Peers added to or completely changed in the state.
        upsert: Vec<crate::Node>,
        /// Peer [`NodeId`]s removed from the state.
        remove: Vec<NodeId>,
    },
}

/// The components of a packet filter update.
///
/// These can't be merged into a single map due to the update rules.
pub type FilterUpdate = (Option<pf::Ruleset>, BTreeMap<String, Option<pf::Ruleset>>);

/// An update to the netmap state produced from a mapresponse.
#[derive(Debug)]
pub struct StateUpdate {
    /// New derp map is available (the control runner in ts_runtime feeds this into the kv store,
    /// other users should subscribe to the kv store rather than use this directly. Note(nrc): I
    /// didn't see a good way to separate this out from the rest of `StateUpdate`, but I feel
    /// like it should be).
    pub derp: Option<crate::DerpMap>,
    /// New self-node.
    pub node: Option<crate::Node>,
    /// Updates to the set of peers in the netmap.
    pub peer_update: Option<PeerUpdate>,
    /// Send a ping request.
    pub ping: Option<PingRequest>,
    /// Update to the packet filter.
    pub packetfilter: Option<FilterUpdate>,
    /// This URL should be displayed to the user or opened in their browser automatically.
    pub pop_browser_url: Option<Url>,
    /// New dial plan sent by control.
    pub dial_plan: Option<DialPlan>,
}

/// The longest the netmap stream may go without a complete message from control, which sends a
/// keepalive every minute. A connection that died without a close or a reset would otherwise stay
/// "open" for good: this node writes to it too rarely for TCP to notice. The Go client uses the
/// same limit (`watchdogTimeout`).
const READ_TIMEOUT: Duration = Duration::from_secs(120);

/// Read one length-prefixed netmap message.
async fn read_message(reader: &mut (impl AsyncRead + Unpin)) -> std::io::Result<PacketMut> {
    let msg_len = reader.read_u32_le().await.inspect_err(|e| {
        tracing::error!(error = %e, "could not read netmap length");
    })?;

    let mut buf = PacketMut::new(msg_len as usize);
    tracing::trace!(?msg_len, "reading netmap");

    reader.read_exact(buf.as_mut()).await.inspect_err(|e| {
        tracing::error!(error = %e, "could not read netmap");
    })?;

    Ok(buf)
}

/// Read a stream of netmap responses from `reader`, converting them into `StateUpdate`s.
///
/// The stream ends when `reader` fails, or when no message arrives within [`READ_TIMEOUT`].
pub fn map_stream(reader: impl AsyncRead + Unpin) -> impl Stream<Item = StateUpdate> {
    futures_util::stream::unfold(reader, async |mut reader| {
        let buf = read_message(&mut reader)
            .timeout(READ_TIMEOUT)
            .await
            .inspect_err(|_| {
                tracing::error!(limit = ?READ_TIMEOUT, "control server went silent");
            })
            .ok()?
            .ok()?;

        let map_response: MapResponse = serde_json::from_slice(buf.as_ref())
            .inspect_err(|e| {
                tracing::error!(error = %e, "deserializing netmap");
            })
            .ok()?;

        tracing::trace!(msg_len = buf.as_ref().len(), ?map_response);

        let packetfilter = packet_filter(&map_response);

        fn nonempty<T>(x: &Option<Vec<T>>) -> bool {
            x.as_ref().is_some_and(|x| !x.is_empty())
        }

        let peer_update = if let Some(full_map) = map_response.peers {
            Some(PeerUpdate::Full(full_map.iter().map(Into::into).collect()))
        } else if nonempty(&map_response.peers_removed)
            || nonempty(&map_response.peers_changed)
            || !map_response.peer_seen_change.is_empty()
            || !map_response.online_change.is_empty()
            || nonempty(&map_response.peers_changed_patch)
        {
            let mut updates: BTreeMap<NodeId, crate::NodeUpdate> = BTreeMap::new();
            for (id, seen) in map_response.peer_seen_change {
                let status = if seen {
                    // Not online, and no timestamp provided by control, so we have to estimate.
                    NodeStatus::new(Some(false), None)
                } else {
                    // We don't know whether the node is online or offline from this field.
                    NodeStatus::Unknown
                };
                updates
                    .entry(id)
                    .and_modify(|u| u.status = status)
                    .or_insert(crate::NodeUpdate {
                        id,
                        status,
                        ..Default::default()
                    });
            }

            for (id, online) in map_response.online_change {
                let status = NodeStatus::new(Some(online), None);
                updates
                    .entry(id)
                    .and_modify(|u| u.status = status)
                    .or_insert(crate::NodeUpdate {
                        id,
                        status,
                        ..Default::default()
                    });
            }

            let mut patches = map_response
                .peers_changed_patch
                .unwrap_or_default()
                .iter()
                .map(|x| (x.node_id, crate::NodeUpdate::from(x)))
                .collect();
            updates.append(&mut patches);

            Some(PeerUpdate::Delta {
                patch: updates.values().cloned().collect(),
                remove: map_response.peers_removed.unwrap_or_default(),
                upsert: map_response
                    .peers_changed
                    .unwrap_or_default()
                    .iter()
                    .map(Into::into)
                    .collect(),
            })
        } else {
            None
        };

        Some((
            StateUpdate {
                peer_update,
                node: map_response.node.as_ref().map(Into::into),
                derp: map_response
                    .derp_map
                    .as_ref()
                    .map(|x| crate::convert_derp_map(x).collect()),
                ping: map_response.ping_request,
                packetfilter,
                pop_browser_url: map_response.pop_browser_url.and_then(|u| {
                    u.parse()
                        .inspect_err(|e| tracing::error!(error = %e, "invalid pop browser url"))
                        .ok()
                }),
                dial_plan: map_response.control_dial_plan.map(Into::into),
            },
            reader,
        ))
    })
}

fn packet_filter(map_response: &MapResponse<'_>) -> Option<FilterUpdate> {
    if map_response.packet_filter.is_none() && map_response.packet_filters.is_empty() {
        return None;
    }

    Some((
        map_response
            .packet_filter
            .as_ref()
            .map(|x| pf_state::rules_to_pf(x).collect()),
        map_response
            .packet_filters
            .iter()
            .map(|(rule_name, rules)| {
                (
                    rule_name.to_string(),
                    rules
                        .as_ref()
                        .map(|x| Some(pf_state::rules_to_pf(x).collect()))
                        .unwrap_or_default(),
                )
            })
            .collect(),
    ))
}

/// Send a [`MapRequest`] on the given HTTP2 connection.
#[tracing::instrument(skip_all, fields(map_url = %url.as_str()))]
pub async fn send_map_request(
    map_request: MapRequest<'_>,
    url: &Url,
    http2_conn: &Http2<BytesBody>,
) -> Result<impl AsyncRead + 'static + use<>, MapStreamError> {
    tracing::debug!("sending map request to control server...");

    let body = if cfg!(debug_assertions) {
        serde_json::to_string_pretty(&map_request)?
    } else {
        serde_json::to_string(&map_request)?
    };
    tracing::trace!(
        %body,
        "sending map request"
    );

    let resp = super::answered(http2_conn.post(url, None, Bytes::from(body).into())).await?;

    let status = resp.status();
    tracing::trace!(?status, "received map response");

    if !status.is_success() {
        tracing::error!(
            status = status.as_u16(),
            "failed to register map updates with unsuccessful HTTP status code"
        );
        return Err(MapStreamError::Http);
    }

    Ok(resp.into_read())
}

#[cfg(test)]
mod tests {
    use futures_util::StreamExt;
    use tokio::{
        io::{AsyncWriteExt, duplex},
        time::{Instant, sleep},
    };

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn stream_ends_when_control_goes_silent() {
        let (client, mut server) = duplex(1024);
        let server = tokio::spawn(async move {
            for _ in 0..3 {
                sleep(Duration::from_secs(60)).await;
                let msg = br#"{"KeepAlive":true}"#;
                server.write_u32_le(msg.len() as u32).await.unwrap();
                server.write_all(msg).await.unwrap();
            }
            // Still open, and nothing more arrives.
            core::future::pending::<()>().await;
        });

        let start = Instant::now();
        let updates = map_stream(client).count().await;

        assert_eq!(updates, 3);
        assert_eq!(start.elapsed(), Duration::from_secs(180) + READ_TIMEOUT);
        assert!(!server.is_finished());
    }
}
