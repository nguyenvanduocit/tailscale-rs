use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use futures::FutureExt;
use kameo::{
    actor::{ActorRef, Spawn, WeakActorRef},
    error::ActorStopReason,
    message::{Context, Message, StreamMessage},
};
use smol_str::SmolStr;
use tokio::sync::{Mutex, watch};
use ts_control::DerpRegion;
use ts_dataplane::async_tokio::{FromUnderlay, Rx, ToUnderlay, Tx};
use ts_derp::RegionId;
use ts_keys::NodeKeyPair;
use ts_packet::PacketMut;
use ts_transport::{BatchRecvIter, DynEndpoint, UnderlayTransport, UnderlayTransportId};

use crate::{
    NetworkChanged, Task,
    dataplane::{DataplaneActor, NewUnderlayTransport},
    derp_latency,
    env::Env,
    kv,
    multiderp::{Multiderp, SetRegionTransportId},
    task::ErasedTask,
};

#[derive(Clone)]
pub struct Args {
    pub region_id: RegionId,
    pub region: DerpRegion,
    pub env: Env,
}

/// Single-region derp client.
pub struct Uniderp {
    /// Current state to spawn a runner task.
    ///
    /// Retained here because we may need to kill and restart the runner if we get updated region
    /// info.
    runner_state: Runner,

    /// The transport id this region is responsible for.
    transport_id: UnderlayTransportId,

    /// The task runner handling the transport for this region.
    task: ActorRef<ErasedTask>,

    home_derp_tx: watch::Sender<bool>,

    /// Bumped on [`NetworkChanged`]; the runner closes its relay link, gives up a dial and ends a
    /// wait when it sees a new value.
    reset_tx: watch::Sender<u64>,

    env: Env,
}

impl Uniderp {
    pub fn name(region_id: RegionId) -> SmolStr {
        smol_str::format_smolstr!("derp_region:{region_id}")
    }
}

#[kameo::messages]
impl Uniderp {
    #[message]
    pub fn transport_id(&self) -> Option<UnderlayTransportId> {
        Some(self.transport_id)
    }
}

const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("uniderp");

impl kameo::Actor for Uniderp {
    type Args = Args;
    type Error = crate::Error;

    async fn on_start(args: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        args.env.subscribe_store::<kv::DerpLatency>(&slf, KV_OWNER);

        let (home_derp_tx, home_derp_rx) = watch::channel(false);
        let (reset_tx, reset_rx) = watch::channel(0u64);
        args.env.subscribe::<NetworkChanged>(&slf).await?;

        let (transport_id, from_dataplane, to_dataplane) = args
            .env
            .ask::<DataplaneActor, _>(Option::<SmolStr>::None, NewUnderlayTransport, true)
            .await?;

        args.env
            .ask::<Multiderp, _>(
                None,
                SetRegionTransportId(args.region_id, Some(transport_id)),
                true,
            )
            .await?;

        let runner = Runner {
            region_id: args.region_id,
            region: args.region,
            transport_id,
            home_derp_rx,
            reset_rx,
            to_dataplane,
            keys: args.env.keys.node_keys.clone(),
            from_dataplane: Arc::new(Mutex::new(from_dataplane)),
        };

        let task = Task::spawn_link(&slf, runner.clone().run().boxed()).await;

        args.env.subscribe_store::<kv::DerpMap>(&slf, KV_OWNER);

        args.env
            .register(Some(Self::name(args.region_id)), &slf)
            .await?;

        Ok(Self {
            runner_state: runner,
            transport_id,
            home_derp_tx,
            reset_tx,
            task,
            env: args.env,
        })
    }

    async fn on_stop(
        &mut self,
        _: WeakActorRef<Self>,
        _: ActorStopReason,
    ) -> Result<(), Self::Error> {
        self.env
            .tell::<Multiderp, _>(
                None,
                SetRegionTransportId(self.runner_state.region_id, None),
            )
            .await?;

        Ok(())
    }
}

impl Message<NetworkChanged> for Uniderp {
    type Reply = ();

    async fn handle(&mut self, _: NetworkChanged, _: &mut Context<Self, Self::Reply>) {
        self.reset_tx.send_modify(|generation| *generation += 1);
    }
}

impl Message<ts_kv_store_kameo::Message<kv::Notification>> for Uniderp {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: ts_kv_store_kameo::Message<kv::Notification>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        match msg {
            StreamMessage::Next(notifications) => {
                if kv::has_derp_latency(&notifications) {
                    let preferred = derp_latency::preferred_region(self.env.kv_store(), KV_OWNER);
                    self.home_derp_tx.send_if_modified(|x| {
                        let new_val = preferred == Some(self.runner_state.region_id);
                        let changed = new_val != *x;
                        *x = new_val;

                        changed
                    });
                }

                if kv::has_derp_map(&notifications) {
                    let Some(region) = self
                        .env
                        .kv_store()
                        .DerpMap
                        .get(KV_OWNER, &self.runner_state.region_id)
                    else {
                        tracing::debug!(
                            region_id = ?self.runner_state.region_id,
                            "derp region disappeared from map, stopping"
                        );
                        ctx.stop();
                        return;
                    };

                    if self.runner_state.region != region {
                        tracing::debug!(id = %self.runner_state.region_id, "region changed, restarting task");
                        self.runner_state.region = region;

                        self.task.unlink(ctx.actor_ref()).await;
                        self.task.stop_gracefully().await.unwrap();
                        self.task
                            .wait_for_shutdown_with_result(|e| {
                                if let Err(e) = e {
                                    tracing::error!(error = ?e, "shutting down derp task on region update");
                                }
                            })
                            .await;

                        self.task = Task::spawn_link(
                            ctx.actor_ref(),
                            self.runner_state.clone().run().boxed(),
                        )
                        .await;
                    }
                }
            }
            StreamMessage::Finished(()) => {
                tracing::error!("kv store subscription ended, restarting");
                ctx.stop();
            }
            _ => {}
        }
    }
}

enum Activity {
    Home,
    Packet(DynEndpoint, Vec<PacketMut>),
}

#[derive(Clone)]
struct Runner {
    region_id: RegionId,
    region: DerpRegion,
    transport_id: UnderlayTransportId,
    home_derp_rx: watch::Receiver<bool>,
    reset_rx: watch::Receiver<u64>,
    to_dataplane: Tx<FromUnderlay>,
    from_dataplane: Arc<Mutex<Rx<ToUnderlay>>>,
    keys: NodeKeyPair,
}

impl Runner {
    const INACTIVITY_TIMEOUT: Duration = Duration::from_secs(10);
    /// The least time from one dial to the next, however often the network changes.
    const BETWEEN_DIALS: Duration = Duration::from_secs(1);
    /// The longest wait after a failed dial. An outage beyond this machine's own router ends
    /// without a change that the machine sees.
    const LONGEST_WAIT: Duration = Duration::from_secs(10);

    #[tracing::instrument(skip_all, fields(region_id = %self.region_id))]
    async fn run(mut self) {
        // A normal task exit leaves the region registered without a transport.
        // Retry here so map updates can still cancel the single linked task.
        let mut delay = Duration::from_secs(1);
        let mut last_dial: Option<Instant> = None;
        while let Some(activity) = self.wait_for_activity().await {
            if let Some(at) = last_dial {
                tokio::time::sleep_until((at + Self::BETWEEN_DIALS).into()).await;
            }
            last_dial = Some(Instant::now());
            // This dial answers every change up to now. One during it ends it.
            self.reset_rx.borrow_and_update();
            let mut changes = self.reset_rx.clone();
            let connected = tokio::select! {
                connected = self.connect(activity) => connected,
                () = changed(&mut changes) => {
                    tracing::debug!("network changed, dialing derp anew");
                    delay = Duration::from_secs(1);
                    continue;
                }
            };
            let error = match connected {
                Ok(transport) => {
                    let connected = Instant::now();
                    let result = self.run_transport(transport).await;
                    if connected.elapsed() >= Self::INACTIVITY_TIMEOUT {
                        delay = Duration::from_secs(1);
                    }
                    match result {
                        Ok(()) => continue,
                        Err(error) => error,
                    }
                }
                Err(error) => error,
            };

            tracing::warn!(%error, ?delay, "retrying derp connection after backoff");
            tokio::select! {
                () = tokio::time::sleep(delay) => {
                    delay = (delay * 2).min(Self::LONGEST_WAIT);
                }
                () = changed(&mut self.reset_rx) => {
                    tracing::debug!("network changed, not waiting longer to dial derp");
                    delay = Duration::from_secs(1);
                }
            }
        }
    }

    #[tracing::instrument(skip_all, level = "trace")]
    async fn wait_for_activity(&mut self) -> Option<Activity> {
        tracing::trace!("waiting for packet activity or for this to become home derp");

        let mut from_dataplane = self.from_dataplane.lock().await;

        loop {
            if from_dataplane.is_closed()
                || self.to_dataplane.is_closed()
                || self.home_derp_rx.has_changed().is_err()
            {
                return None;
            }
            if *self.home_derp_rx.borrow_and_update() {
                return Some(Activity::Home);
            }

            tokio::select! {
                _ = self.home_derp_rx.changed() => {
                    tracing::trace!(is_home_derp = *self.home_derp_rx.borrow());
                },

                from_net = from_dataplane.recv() => {
                    tracing::trace!("received packet to send");
                    return from_net.map(|(ep, packets)| Activity::Packet(ep, packets));
                }
            }
        }
    }

    #[tracing::instrument(skip_all, level = "trace")]
    async fn connect(
        &self,
        activity: Activity,
    ) -> Result<impl UnderlayTransport<Error = ts_derp::Error> + 'static, ts_derp::Error> {
        tracing::trace!("establishing derp connection");

        let transport = ts_derp::DefaultClient::connect(&self.region.servers, &self.keys).await?;

        if let Activity::Packet(info, pending) = activity {
            tracing::trace!("sending queued packet");
            transport.send([(info, pending)]).await?;
        }

        Ok(transport)
    }

    #[tracing::instrument(skip_all, fields(transport_id = ?self.transport_id), level = "trace")]
    async fn run_transport(
        &mut self,
        transport: impl UnderlayTransport<Error = ts_derp::Error>,
    ) -> Result<(), ts_derp::Error> {
        let mut last_activity = Instant::now();
        let mut from_dataplane = self.from_dataplane.lock().await;

        loop {
            let span = tracing::trace_span!("derp_loop");

            let inactivity_timeout =
                (!*self.home_derp_rx.borrow()).then(|| last_activity + Self::INACTIVITY_TIMEOUT);

            tokio::select! {
                from_derp = transport.recv() => {
                    last_activity = Instant::now();

                    for ret in from_derp.batch_iter() {
                        let (ep, pkts) = ret?;
                        let pkts = pkts.into_iter().collect::<Vec<_>>();

                        tracing::trace!(parent: &span, ?ep, len = pkts.len(), "packets from derp server");

                        let Ok(()) = self.to_dataplane.send((self.transport_id, ep, pkts)) else {
                            tracing::error!(parent: &span, "underlay receive channel closed");
                            return Ok(());
                        };
                    }
                },

                from_net = from_dataplane.recv() => {
                    last_activity = Instant::now();

                    let Some((ep, pkts)) = from_net else {
                        tracing::warn!(parent: &span, "transport queue closed");
                        return Ok(());
                    };

                    tracing::trace!(parent: &span, ?ep, packets = pkts.len(), "packets to derp server");

                    transport.send([(ep, pkts)]).await?;
                },

                _ = option_timeout(inactivity_timeout) => {
                    if !*self.home_derp_rx.borrow_and_update() {
                        tracing::trace!(parent: &span, "timed out and not home derp, closing derp conn");
                        return Ok(());
                    }
                },

                _ = self.home_derp_rx.changed() => {
                    tracing::trace!(is_home_derp = *self.home_derp_rx.borrow());
                },

                () = changed(&mut self.reset_rx) => {
                    tracing::debug!(parent: &span, "network changed, closing derp conn to redial");
                    return Ok(());
                },
            }
        }
    }
}

/// Resolves on the next change of the network; never once nobody can tell of one.
async fn changed(changes: &mut watch::Receiver<u64>) {
    if changes.changed().await.is_err() {
        core::future::pending().await
    }
}

async fn option_timeout(duration: Option<Instant>) {
    match duration {
        Some(dur) => tokio::time::sleep_until(dur.into()).await,
        None => core::future::pending().await,
    }
}
