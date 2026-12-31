//! Notices that the machine slept, or that the system suspended this program. The network may look
//! the same afterwards, with every connection on it dead.

use std::time::{Duration, SystemTime};

use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};
use kameo_actors::scheduler::SetInterval;
use tokio::time::MissedTickBehavior;

use crate::{Error, env::Env};

const LOOK_EVERY: Duration = Duration::from_secs(5);
/// Time between two looks that passed without this program running. Relays and peers forget a
/// silent connection later than that.
const SLEPT: Duration = Duration::from_secs(20);

pub struct SleepWatch {
    env: Env,
    /// By the clock on the wall: the one that timers use stands still during sleep on some systems.
    last: SystemTime,
}

#[derive(Clone)]
struct Look;

impl kameo::Actor for SleepWatch {
    type Args = Env;
    type Error = Error;

    async fn on_start(env: Env, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.scheduler
            .ask(
                SetInterval::new(slf.downgrade(), LOOK_EVERY, Look)
                    .set_missed_tick_behaviour(MissedTickBehavior::Skip),
            )
            .send()
            .await?;

        Ok(Self {
            env,
            last: SystemTime::now(),
        })
    }
}

impl Message<Look> for SleepWatch {
    type Reply = ();

    async fn handle(&mut self, _: Look, _: &mut Context<Self, Self::Reply>) {
        let now = SystemTime::now();
        // A clock set back is no sleep.
        let passed = now.duration_since(self.last).unwrap_or_default();
        self.last = now;
        if passed < LOOK_EVERY + SLEPT {
            return;
        }
        tracing::info!(seconds = passed.as_secs(), "this program did not run for a while");
        if let Err(e) = self.env.network_changed().await {
            tracing::error!(error = %e, "telling of a network change after sleep");
        }
    }
}
