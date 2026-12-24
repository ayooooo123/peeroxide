//! What a host reads to see whether a swarm still reaches the DHT: when each
//! server topic last announced, and how many connections were dialled and
//! received. Reading it sends nothing and changes nothing.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

/// The announce history of one topic joined as a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TopicAnnounce {
    /// The joined topic.
    pub topic: [u8; 32],
    /// When the DHT last accepted an announce of this topic. `None` until the
    /// first one lands. One node that stored it is enough, so this does not
    /// prove that peers can connect.
    pub last_ok: Option<SystemTime>,
    /// When an announce of this topic last failed.
    pub last_failed: Option<SystemTime>,
}

/// A snapshot from [`SwarmHandle::health`](crate::SwarmHandle::health). The
/// counters only grow, from the moment the swarm was spawned.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SwarmHealth {
    /// Outbound connection attempts started.
    pub dials_attempted: u64,
    /// Outbound connection attempts that completed their handshake.
    pub dials_succeeded: u64,
    /// Inbound connections whose handshake reached the swarm.
    pub inbound_connections: u64,
    /// One entry for each topic joined as a server, in no fixed order. A topic
    /// joined while the swarm is suspended appears once it resumes.
    pub announces: Vec<TopicAnnounce>,
}

#[derive(Debug, Default)]
pub(crate) struct HealthCounters {
    pub(crate) dials_attempted: AtomicU64,
    pub(crate) dials_succeeded: AtomicU64,
    pub(crate) inbound_connections: AtomicU64,
    announces: Mutex<HashMap<[u8; 32], TopicAnnounce>>,
}

impl HealthCounters {
    fn announces(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], TopicAnnounce>> {
        self.announces
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    /// A topic joined as a server keeps its history across a rejoin; any other
    /// topic has none.
    pub(crate) fn track(&self, topic: [u8; 32], server: bool) {
        let mut announces = self.announces();
        if server {
            announces.entry(topic).or_insert(TopicAnnounce {
                topic,
                last_ok: None,
                last_failed: None,
            });
        } else {
            announces.remove(&topic);
        }
    }

    /// Records one announce result. A topic left meanwhile stays forgotten.
    pub(crate) fn announced(&self, topic: &[u8; 32], ok: bool) {
        if let Some(entry) = self.announces().get_mut(topic) {
            let now = Some(SystemTime::now());
            if ok {
                entry.last_ok = now;
            } else {
                entry.last_failed = now;
            }
        }
    }

    pub(crate) fn snapshot(&self) -> SwarmHealth {
        SwarmHealth {
            dials_attempted: self.dials_attempted.load(Ordering::Relaxed),
            dials_succeeded: self.dials_succeeded.load(Ordering::Relaxed),
            inbound_connections: self.inbound_connections.load(Ordering::Relaxed),
            announces: self.announces().values().copied().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOPIC: [u8; 32] = [7; 32];

    #[test]
    fn a_failed_announce_keeps_the_last_good_one() {
        let counters = HealthCounters::default();
        counters.track(TOPIC, true);
        counters.announced(&TOPIC, true);
        let ok = counters.snapshot().announces[0];
        assert!(ok.last_ok.is_some());
        assert_eq!(ok.last_failed, None);

        counters.announced(&TOPIC, false);
        let failed = counters.snapshot().announces[0];
        assert_eq!(failed.last_ok, ok.last_ok);
        assert!(failed.last_failed.is_some());
    }

    #[test]
    fn an_announce_that_lands_after_the_leave_does_not_bring_the_topic_back() {
        let counters = HealthCounters::default();
        counters.track(TOPIC, true);
        counters.track(TOPIC, false);
        counters.announced(&TOPIC, true);
        assert_eq!(counters.snapshot().announces, []);
    }
}
