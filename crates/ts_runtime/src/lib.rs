#![doc = include_str!("../README.md")]

extern crate ts_netstack_smoltcp as netstack;

use std::sync::Arc;

use kameo::{message::Context, reply::DelegatedReply};
use tokio::sync::Mutex;

use crate::{
    control_runner::ControlRunner, dataplane::DataplaneActor, env::RegForwarded,
    multiderp::Multiderp, netstack_actor::NetstackActor, peer_tracker::PeerTracker,
};

/// Control runner.
pub mod control_runner;
mod dataplane;
mod derp_latency;
mod direct;
mod disco;
mod env;
mod error;
mod kv;
mod multiderp;
mod netmon;
mod sleep;
mod netstack_actor;
mod packetfilter;
mod path_discoverer;
pub mod peer_tracker;
mod registry;
mod retained_bus;
mod route_updater;
mod src_filter;
mod stunner;
mod task;

pub(crate) use env::Env;
pub use error::{Error, ErrorKind};
pub use kameo::actor::{ActorRef, Spawn};
pub use registry::Registry;
pub use task::{ErasedTask, Task};

/// The runtime for a tailscale device.
pub struct Runtime {
    env: Env,
}

/// Configuration for starting a [`Runtime`].
#[derive(Debug, Clone)]
pub struct Config {
    /// The control configuration to use.
    pub control_config: ts_control::Config,
    /// The auth key to use to connect to the control server.
    pub auth_key: Option<String>,
    /// The keys to use.
    pub keys: ts_keys::NodeState,
}

impl kameo::Actor for Runtime {
    type Error = Error;
    type Args = Config;

    async fn on_start(config: Config, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        let env = Env::new(config.keys);

        env.bus.link(&slf).await;
        env.scheduler.link(&slf).await;
        env.registry.link(&slf).await;

        #[cfg(feature = "console")]
        {
            // Runs detached.
            if let Err(e) =
                kameo::console::serve((core::net::Ipv4Addr::new(127, 0, 0, 1), 9999)).await
            {
                tracing::error!(error = %e, "console died");
            };
        }

        DataplaneActor::supervise(&slf, env.clone()).spawn().await;

        let (netstack_id, netstack_up, netstack_down) = env
            .ask::<DataplaneActor, _>(None, dataplane::NewOverlayTransport, true)
            .await?;

        disco::Disco::supervise(&slf, env.clone()).spawn().await;

        Multiderp::supervise(&slf, env.clone()).spawn().await;
        direct::DirectActor::supervise(&slf, env.clone())
            .spawn()
            .await;

        route_updater::RouteUpdater::supervise(&slf, (env.clone(), netstack_id))
            .spawn()
            .await;
        packetfilter::PacketfilterUpdater::supervise(&slf, env.clone())
            .spawn()
            .await;
        src_filter::SourceFilterUpdater::supervise(&slf, env.clone())
            .spawn()
            .await;
        stunner::Stunner::supervise(&slf, env.clone()).spawn().await;
        path_discoverer::PathDiscoverer::supervise(&slf, env.clone())
            .spawn()
            .await;

        sleep::SleepWatch::supervise(&slf, env.clone())
            .spawn()
            .await;

        if let Some(mon) = ts_netmon::platform_mon() {
            netmon::NetmonActor::supervise(&slf, (env.clone(), Arc::new(mon)))
                .spawn()
                .await;
        }

        PeerTracker::supervise(&slf, env.clone()).spawn().await;

        NetstackActor::supervise(
            &slf,
            (
                env.clone(),
                netstack::netcore::Config {
                    // Over Wi-Fi (~0.1% loss), a 1s RTO floor stalls a connection on every lost
                    // segment, which forced a small window. A 200ms floor lets a 256 KiB window
                    // run without stalls: +66% upload, +56% download, measured over a LAN tailnet.
                    tcp_buffer_size: 256 * 1024,
                    tcp_min_rto: core::time::Duration::from_millis(200),
                    command_channel_capacity: Some(128),
                    ..Default::default()
                },
                netstack_id,
                netstack_up,
                Arc::new(Mutex::new(netstack_down)),
            ),
        )
        .spawn()
        .await;

        control_runner::DialerActor::supervise(&slf, env.clone())
            .spawn()
            .await;

        ControlRunner::supervise(
            &slf,
            control_runner::Params {
                config: config.control_config,
                auth_key: config.auth_key,
                env: env.clone(),
                failed_attempts: Default::default(),
            },
        )
        .spawn()
        .await;

        // Actors we forward messages for. `ControlRunner` is not waited for here: it registers only
        // once control answers. Callers wait for it with `ControlConnected`.
        env.wait::<NetstackActor>(None).await?;
        env.wait::<PeerTracker>(None).await?;

        Ok(Self { env })
    }
}

/// Replies once the control server has been reached. Pending for as long as it cannot be.
#[derive(Debug, Clone, Copy, Default)]
pub struct ControlConnected;

impl kameo::message::Message<ControlConnected> for Runtime {
    type Reply = DelegatedReply<Result<(), Error>>;

    async fn handle(
        &mut self,
        _msg: ControlConnected,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let env = self.env.clone();
        ctx.spawn(async move { env.wait::<ControlRunner>(None).await })
    }
}

/// The network may have changed: an address or the default route came or went, the machine slept,
/// or the app returned from the background. Every relay link is closed and redialed instead of
/// waiting for a dead one to time out, and a redial that waits after a failure goes on at once.
#[derive(Debug, Clone, Copy, Default)]
pub struct NetworkChanged;

impl kameo::message::Message<NetworkChanged> for Runtime {
    type Reply = Result<(), Error>;

    async fn handle(
        &mut self,
        _: NetworkChanged,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Result<(), Error> {
        self.env.network_changed().await
    }
}

/// Replies with a counter that changes with each [`NetworkChanged`], whoever noticed it.
#[derive(Debug, Clone, Copy, Default)]
pub struct NetworkChanges;

impl kameo::message::Message<NetworkChanges> for Runtime {
    type Reply = Result<tokio::sync::watch::Receiver<u64>, Error>;

    async fn handle(
        &mut self,
        _: NetworkChanges,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        Ok(self.env.network_changes())
    }
}

macro_rules! forward {
    ($actor:ty, $($msg:ty),* $(,)?) => {
        $(
            pub use $msg;

            impl kameo::message::Message<$msg> for Runtime {
                type Reply = RegForwarded<$actor, $msg>;

                async fn handle(
                    &mut self,
                    msg: $msg,
                    ctx: &mut Context<Self, Self::Reply>,
                ) -> RegForwarded<$actor, $msg> {
                    self.env.forward(ctx, None, msg).await
                }
            }
        )*
    };
}

forward!(NetstackActor, netstack_actor::GetChannel);
forward!(
    ControlRunner,
    control_runner::Ipv4,
    control_runner::Ipv6,
    control_runner::SelfNode,
    control_runner::AuthUrl,
);
forward!(
    PeerTracker,
    peer_tracker::PeerByName,
    peer_tracker::PeerByTailnetIp,
    peer_tracker::PeerByAcceptedRoute,
    peer_tracker::AllPeers
);
