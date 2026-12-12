//! NAT hole-punching coordination for peer-to-peer connections.
//!
//! The `Holepuncher` drives the active-side hole-punching state machine
//! used by [`crate::hyperdht::HyperDhtHandle::connect`] to traverse symmetric
//! NATs and reach peers that cannot be dialed directly. It owns the local
//! [`crate::socket_pool::SocketPool`] used for birthday-attack probes, the
//! NAT classification analyzer, and the punch-message dispatch loop that
//! cooperates with the remote peer over a relayed control channel.
//!
//! Most consumers reach this module indirectly through `connect()` and the
//! resulting [`crate::hyperdht::PeerConnection`]; direct use is only needed
//! when building custom DHT clients that orchestrate the punch sequence
//! themselves. See `hyperdht/lib/holepuncher.js` in the Node.js reference
//! implementation for the protocol shape.

#![allow(missing_docs)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use libudx::UdxSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{Duration, sleep};

use crate::hyperdht_messages::{FIREWALL_CONSISTENT, FIREWALL_RANDOM, FIREWALL_UNKNOWN};
use crate::messages::Ipv4Peer;
use crate::nat::Nat;
use crate::socket_pool::{
    HolepunchEvent as ProbeEvent, SocketPool, SocketRef, coerce_firewall, random_port,
};

const BIRTHDAY_SOCKETS: usize = 256;
/// hyperdht `holepuncher.js` `MAX_REOPENS`.
const MAX_REOPENS: usize = 3;

/// Cooldown period after a randomized punch finishes (or after startup/resume
/// deferral) before another randomized punch may start.
pub(crate) const RANDOM_PUNCH_COOLDOWN: Duration = Duration::from_secs(20);

/// hyperdht allows one randomized punch and waits 20 s after it finishes.
#[derive(Default)]
pub(crate) struct RandomPunchBudget {
    active: bool,
    last_finished: Option<tokio::time::Instant>,
}

impl RandomPunchBudget {
    /// Create a budget that starts in cooldown, deferring randomized punches
    /// for [`RANDOM_PUNCH_COOLDOWN`] after node startup.
    pub fn new_deferred() -> Self {
        Self {
            active: false,
            last_finished: Some(tokio::time::Instant::now()),
        }
    }

    /// Start a cooldown window from now, deferring randomized punches for
    /// [`RANDOM_PUNCH_COOLDOWN`] (used on startup and after suspend/resume).
    pub fn defer_now(&mut self) {
        self.last_finished = Some(tokio::time::Instant::now());
    }

    #[cfg(test)]
    pub(crate) fn is_in_cooldown(&self) -> bool {
        self.last_finished
            .is_some_and(|at| at.elapsed() < RANDOM_PUNCH_COOLDOWN)
    }
}

struct RandomPunch {
    budget: Arc<Mutex<RandomPunchBudget>>,
    started: bool,
}

impl RandomPunch {
    fn reserve(budget: &Arc<Mutex<RandomPunchBudget>>) -> Option<Self> {
        let mut state = budget.lock().unwrap_or_else(|err| err.into_inner());
        if state.active
            || state
                .last_finished
                .is_some_and(|at| at.elapsed() < RANDOM_PUNCH_COOLDOWN)
        {
            return None;
        }
        state.active = true;
        Some(Self {
            budget: Arc::clone(budget),
            started: false,
        })
    }
}

impl Drop for RandomPunch {
    fn drop(&mut self) {
        let mut state = self.budget.lock().unwrap_or_else(|err| err.into_inner());
        state.active = false;
        if self.started {
            state.last_finished = Some(tokio::time::Instant::now());
        }
    }
}

#[non_exhaustive]
pub enum HolepunchEvent {
    Connected { addr: SocketAddr, socket: UdxSocket },
    Aborted,
}

pub struct RemoteAddress {
    pub host: String,
    pub port: u16,
    pub verified: bool,
}

pub struct Holepuncher {
    pub(crate) nat: Nat,
    pub is_initiator: bool,
    pub punching: bool,
    pub connected: bool,
    pub destroyed: bool,

    pub remote_firewall: u64,
    pub remote_addresses: Vec<RemoteAddress>,
    pub remote_holepunching: bool,

    sockets: Vec<SocketRef>,
    event_tx: mpsc::UnboundedSender<HolepunchEvent>,

    /// Shared with the recv-adapter task; the initiator branch CAS-flips
    /// this on the first inbound probe so that subsequent probes are
    /// idempotent no-ops. Also consulted by `destroy()` so an Aborted
    /// event isn't emitted on top of a Connected one.
    connected_flag: Arc<AtomicBool>,

    /// Handles to every spawned recv-adapter task: one per socket in
    /// `self.sockets` (the primary socket plus every birthday-attack
    /// socket opened by `open_birthday_sockets`). `destroy()` aborts all
    /// of them so cleanup is bounded and no task outlives the Holepuncher.
    recv_tasks: Vec<JoinHandle<()>>,
    random_budget: Option<Arc<Mutex<RandomPunchBudget>>>,
    random_punch: Option<RandomPunch>,

    /// What `reset()` needs to reroll the primary socket (`_reopen`).
    pool: SocketPool,
    runtime: libudx::UdxRuntime,
    firewalled: bool,
    dht: Option<crate::rpc::DhtHandle>,
    /// Feeds DHT replies that land on the primary socket (NAT pings and
    /// holepunch rounds) back to the DHT actor for TID matching.
    reply_forwarder: Option<JoinHandle<()>>,
    /// Invoked on every extra socket acquired during birthday-attack punching
    /// before any probe leaves it (so passive servers can arm their UDX stream
    /// firewall hook on all 256 sockets, matching Node's per-UDX-instance hook).
    on_socket: Option<OnSocketCallback>,
}

type OnSocketCallback = Arc<dyn Fn(&UdxSocket) + Send + Sync>;

/// Probe loop selected by [`Holepuncher::start_punch`] to run after
/// any initial birthday sockets are opened.
pub(crate) enum PunchPlan {
    Consistent,
    RandomProbes(Ipv4Peer),
    KeepAliveRandomNat(Ipv4Peer),
}

impl Holepuncher {
    pub async fn new(
        pool: &SocketPool,
        runtime: &libudx::UdxRuntime,
        firewalled: bool,
        is_initiator: bool,
        remote_firewall: u64,
        event_tx: mpsc::UnboundedSender<HolepunchEvent>,
    ) -> Result<Self, crate::socket_pool::SocketPoolError> {
        let mut socket = pool.acquire(runtime).await?;

        let connected_flag = Arc::new(AtomicBool::new(false));
        let recv_task = spawn_recv_adapter_for_socket(
            &mut socket,
            is_initiator,
            event_tx.clone(),
            Arc::clone(&connected_flag),
        );

        Ok(Self {
            nat: Nat::new(firewalled),
            is_initiator,
            punching: false,
            connected: false,
            destroyed: false,
            remote_firewall,
            remote_addresses: Vec::new(),
            remote_holepunching: false,
            sockets: vec![socket],
            event_tx,
            connected_flag,
            recv_tasks: recv_task.into_iter().collect(),
            random_budget: None,
            random_punch: None,
            pool: pool.clone(),
            runtime: libudx::UdxRuntime::shared(runtime.handle()),
            firewalled,
            dht: None,
            reply_forwarder: None,
            on_socket: None,
        })
    }

    /// Register a callback invoked for every birthday socket opened by
    /// `open_birthday_sockets`, before the first probe leaves it.
    pub(crate) fn set_on_socket<F>(&mut self, f: F)
    where
        F: Fn(&UdxSocket) + Send + Sync + 'static,
    {
        self.on_socket = Some(Arc::new(f));
    }

    pub fn update_remote(
        &mut self,
        punching: bool,
        firewall: u64,
        addresses: &[Ipv4Peer],
        verified_host: Option<&str>,
    ) {
        let mut remote_addrs = Vec::new();
        for addr in addresses {
            let is_verified =
                verified_host == Some(addr.host.as_str()) || self.is_verified(&addr.host);
            remote_addrs.push(RemoteAddress {
                host: addr.host.clone(),
                port: addr.port,
                verified: is_verified,
            });
        }
        self.remote_firewall = firewall;
        self.remote_addresses = remote_addrs;
        self.remote_holepunching = punching;
    }

    fn is_verified(&self, host: &str) -> bool {
        self.remote_addresses
            .iter()
            .any(|a| a.verified && a.host == host)
    }

    pub fn primary_socket(&self) -> Option<&SocketRef> {
        self.sockets.first()
    }

    /// Enumerate IPv4 addresses of local network interfaces, paired with
    /// the supplied port, for advertising to remote peers. Mirrors Node
    /// `hyperdht/lib/holepuncher.js Holepuncher.localAddresses` — keeps
    /// only `family === 4 && !internal` (i.e. skips loopback). Falls back
    /// to `[127.0.0.1:port]` when no usable interface is found.
    pub fn local_addresses(port: u16) -> Vec<Ipv4Peer> {
        let mut out = Vec::new();
        if let Ok(ifs) = if_addrs::get_if_addrs() {
            for iface in ifs {
                if iface.is_loopback() {
                    continue;
                }
                if let std::net::IpAddr::V4(v4) = iface.ip() {
                    out.push(Ipv4Peer {
                        host: v4.to_string(),
                        port,
                    });
                }
            }
        }
        if out.is_empty() {
            out.push(Ipv4Peer {
                host: "127.0.0.1".to_string(),
                port,
            });
        }
        out
    }

    /// Return the address list to advertise as the holepunch payload's
    /// `addresses` field. Combines:
    ///
    /// 1. Reflexive samples accumulated by [`Self::auto_sample`] in
    ///    `self.nat.addresses` (the Node `addresses` source per
    ///    `hyperdht/lib/holepuncher.js:221-227`). These let off-host
    ///    peers punch through their respective NATs.
    /// 2. Local IPv4 interface addresses from [`Self::local_addresses`],
    ///    paired with `fallback_port`. These let same-host and same-LAN
    ///    peers reach us directly without requiring NAT hairpin.
    ///
    /// The reflexive samples come first because off-host punching is the
    /// hot path; the LAN entries serve as a hairpin-free fallback that
    /// Node achieves via its receiver-side `clientAddress.host ===
    /// serverAddress.host` shortcut (which we do not yet implement).
    ///
    /// If autoSample produced nothing, only the LAN entries are returned
    /// (which itself falls back to `[127.0.0.1:port]` if no usable
    /// interface is found).
    pub fn punch_addresses(&self, fallback_port: u16) -> Vec<Ipv4Peer> {
        // `holepuncher.js:339-341`: a socket bound to loopback advertises
        // only loopback, never the host's LAN interfaces.
        if self.pool.host() == "127.0.0.1" {
            let mut out = self.nat.addresses.clone().unwrap_or_default();
            out.push(Ipv4Peer {
                host: "127.0.0.1".to_string(),
                port: fallback_port,
            });
            return out;
        }
        Self::select_punch_addresses(self.nat.addresses.as_ref(), fallback_port)
    }

    /// [`Self::punch_addresses`] with the local part passed through the
    /// DHT's `validateLocalAddresses` once [`Self::auto_sample`] has tied
    /// the puncher to a DHT.
    pub(crate) async fn advertised_addresses(&self, fallback_port: u16) -> Vec<Ipv4Peer> {
        let mut out = self.nat.addresses.clone().unwrap_or_default();
        let local = if self.pool.host() == "127.0.0.1" {
            vec![Ipv4Peer {
                host: "127.0.0.1".to_string(),
                port: fallback_port,
            }]
        } else {
            Self::local_addresses(fallback_port)
        };
        match &self.dht {
            Some(dht) => out.extend(dht.validate_local_addresses(local).await),
            None => out.extend(local),
        }
        out
    }

    pub(crate) fn select_punch_addresses(
        nat_addresses: Option<&Vec<Ipv4Peer>>,
        fallback_port: u16,
    ) -> Vec<Ipv4Peer> {
        let mut out = Vec::new();
        if let Some(addrs) = nat_addresses {
            out.extend(addrs.iter().cloned());
        }
        out.extend(Self::local_addresses(fallback_port));
        out
    }

    /// Seed `self.nat` with reflexive samples from the puncher socket's
    /// own NAT mapping by sending DHT pings via `dht.ping_via_socket(...)`.
    /// Mirrors Node `lib/holepuncher.js:13-20` + `lib/nat.js:25-79`. Must
    /// run BEFORE [`Self::punch`] or the NAT classification stays
    /// `UNKNOWN` and no punch strategy fires.
    ///
    /// From here on every DHT reply that lands on the primary socket is
    /// forwarded to the DHT actor, so holepunch rounds sent from this
    /// socket get their replies too. Returns the number of new samples.
    pub async fn auto_sample(&mut self, dht: &crate::rpc::DhtHandle) -> usize {
        self.random_budget = Some(Arc::clone(&dht.random_punch_budget));
        self.dht = Some(dht.clone());
        let Some(socket_ref) = self.sockets.first_mut() else {
            return 0;
        };
        let socket = socket_ref.socket.clone();
        if let Some(mut rx) = socket_ref.dht_reply_rx.take() {
            let forward = dht.clone();
            let inbound = socket.clone();
            if let Some(old) = self.reply_forwarder.replace(tokio::spawn(async move {
                while let Some(dgram) = rx.recv().await {
                    forward.forward_inbound_reply_bytes(dgram.addr, dgram.data, inbound.clone());
                }
            })) {
                old.abort();
            }
        }
        self.nat
            .auto_sample(dht, socket, crate::nat::NAT_MIN_SAMPLES as usize)
            .await
    }

    /// The socket every holepunch round and probe leaves from.
    pub(crate) fn socket(&self) -> Option<UdxSocket> {
        self.sockets.first().map(|s| s.socket.clone())
    }

    /// A low-TTL packet that opens our NAT toward `addr` without reaching
    /// the remote's NAT (`holepuncher.js` `openSession`).
    pub(crate) fn open_session(&self, addr: &Ipv4Peer) {
        if let (Some(socket), Ok(target)) = (
            self.sockets.first(),
            format!("{}:{}", addr.host, addr.port).parse::<SocketAddr>(),
        ) {
            let _ = socket.send_holepunch(target, true);
        }
    }

    fn unstable(&self) -> bool {
        let fw = self.nat.firewall;
        (self.remote_firewall >= FIREWALL_RANDOM && fw >= FIREWALL_RANDOM) || fw == FIREWALL_UNKNOWN
    }

    /// `holepuncher.js` `analyze`: wait for sampling, and with
    /// `allow_reopen` reroll the socket up to three times while the NAT
    /// looks unstable (`_reopen`). With reopen, true means our class is
    /// consistent.
    pub async fn analyze(&mut self, allow_reopen: bool) -> bool {
        self.nat.analyzing().await;
        if !self.unstable() {
            return true;
        }
        if !allow_reopen {
            return false;
        }
        for _ in 0..MAX_REOPENS {
            if !self.unstable() || self.done() || self.punching || !self.reset().await {
                break;
            }
            self.nat.analyzing().await;
        }
        coerce_firewall(self.nat.firewall) == FIREWALL_CONSISTENT
    }

    /// `holepuncher.js` `_reset`: swap the primary socket for a fresh one,
    /// drop the old NAT view and sample again from the new socket.
    async fn reset(&mut self) -> bool {
        let Some(dht) = self.dht.clone() else {
            return false;
        };
        let Ok(mut socket) = self.pool.acquire(&self.runtime).await else {
            return false;
        };
        if let Some(task) = spawn_recv_adapter_for_socket(
            &mut socket,
            self.is_initiator,
            self.event_tx.clone(),
            Arc::clone(&self.connected_flag),
        ) {
            self.recv_tasks.push(task);
        }
        match self.sockets.first_mut() {
            Some(primary) => *primary = socket,
            None => self.sockets.push(socket),
        }
        self.nat.destroy();
        self.nat = Nat::new(self.firewalled);
        self.auto_sample(&dht).await;
        true
    }

    pub(crate) fn reserve_random_punch(&mut self) -> bool {
        if self.random_punch.is_some()
            || (self.nat.firewall < FIREWALL_RANDOM && self.remote_firewall < FIREWALL_RANDOM)
        {
            return true;
        }
        let Some(budget) = &self.random_budget else {
            return true;
        };
        self.random_punch = RandomPunch::reserve(budget);
        tracing::debug!(
            nat = self.nat.firewall,
            remote = self.remote_firewall,
            granted = self.random_punch.is_some(),
            "random punch reservation"
        );
        self.random_punch.is_some()
    }

    pub(crate) async fn retry_random_punch(
        &mut self,
        has_relay: bool,
        deadline: tokio::time::Instant,
    ) -> bool {
        self.random_punch = None;
        if !has_relay || tokio::time::Instant::now() >= deadline {
            return false;
        }
        let delay = Duration::from_millis(rand::random_range(10_000..=20_000));
        tokio::time::sleep_until(deadline.min(tokio::time::Instant::now() + delay)).await;
        tokio::time::Instant::now() < deadline
    }

    pub async fn punch(&mut self, pool: &SocketPool, runtime: &libudx::UdxRuntime) -> bool {
        let Some(plan) = self.start_punch(pool, runtime).await else {
            return false;
        };
        self.run_punch(plan).await;
        true
    }

    /// Commit to a punch strategy and, for a randomized local NAT, open and
    /// arm all birthday sockets before returning the background probe plan.
    /// Mirrors Node `Holepuncher#_punch`, which awaits `_openBirthdaySockets`
    /// before returning `true` to the server's `PEER_HOLEPUNCH` handler.
    pub(crate) async fn start_punch(
        &mut self,
        pool: &SocketPool,
        runtime: &libudx::UdxRuntime,
    ) -> Option<PunchPlan> {
        if self.done() || self.remote_addresses.is_empty() {
            return None;
        }
        if !self.reserve_random_punch() {
            self.destroy();
            return None;
        }

        self.punching = true;

        let local = coerce_firewall(self.nat.firewall);
        let remote = coerce_firewall(self.remote_firewall);

        let verified = self.first_verified_address();

        if local == FIREWALL_CONSISTENT && remote == FIREWALL_CONSISTENT {
            return Some(PunchPlan::Consistent);
        }

        let verified_addr = verified?;

        if local == FIREWALL_CONSISTENT && remote >= FIREWALL_RANDOM {
            if let Some(lease) = &mut self.random_punch {
                lease.started = true;
            }
            return Some(PunchPlan::RandomProbes(verified_addr));
        }

        if local >= FIREWALL_RANDOM && remote == FIREWALL_CONSISTENT {
            if let Some(lease) = &mut self.random_punch {
                lease.started = true;
            }
            self.open_birthday_sockets(pool, runtime, &verified_addr)
                .await;
            return Some(PunchPlan::KeepAliveRandomNat(verified_addr));
        }

        None
    }

    /// Run the probe loop selected by [`Self::start_punch`].
    pub(crate) async fn run_punch(&mut self, plan: PunchPlan) {
        match plan {
            PunchPlan::Consistent => self.consistent_probe().await,
            PunchPlan::RandomProbes(addr) => self.random_probes(&addr).await,
            PunchPlan::KeepAliveRandomNat(addr) => {
                if self.punching {
                    self.keep_alive_random_nat(&addr).await;
                }
            }
        }
    }

    fn first_verified_address(&self) -> Option<Ipv4Peer> {
        self.remote_addresses
            .iter()
            .find(|a| a.verified)
            .map(|a| Ipv4Peer {
                host: a.host.clone(),
                port: a.port,
            })
    }

    async fn consistent_probe(&mut self) {
        if !self.is_initiator {
            sleep(Duration::from_secs(1)).await;
        }

        for tries in 0..10 {
            if !self.punching {
                break;
            }

            for addr in &self.remote_addresses {
                if !addr.verified && (tries & 3) != 0 {
                    continue;
                }
                let target: SocketAddr = match format!("{}:{}", addr.host, addr.port).parse() {
                    Ok(a) => a,
                    Err(_) => continue,
                };
                if let Some(socket) = self.sockets.first() {
                    let _ = socket.send_holepunch(target, false);
                }
            }

            if self.punching {
                sleep(Duration::from_secs(1)).await;
            }
        }

        self.auto_destroy();
    }

    async fn random_probes(&mut self, remote_addr: &Ipv4Peer) {
        for _ in 0..1750 {
            if !self.punching {
                break;
            }

            let port = random_port();
            let target: SocketAddr = match format!("{}:{port}", remote_addr.host).parse() {
                Ok(a) => a,
                Err(_) => continue,
            };
            if let Some(socket) = self.sockets.first() {
                let _ = socket.send_holepunch(target, false);
            }

            if self.punching {
                sleep(Duration::from_millis(20)).await;
            }
        }

        self.auto_destroy();
    }

    async fn open_birthday_sockets(
        &mut self,
        pool: &SocketPool,
        runtime: &libudx::UdxRuntime,
        remote_addr: &Ipv4Peer,
    ) {
        let target: SocketAddr = match format!("{}:{}", remote_addr.host, remote_addr.port).parse()
        {
            Ok(a) => a,
            Err(_) => return,
        };

        while self.punching && self.sockets.len() < BIRTHDAY_SOCKETS {
            match pool.acquire(runtime).await {
                Ok(mut socket) => {
                    if let Some(on_socket) = &self.on_socket {
                        on_socket(&socket.socket);
                    }
                    let _ = socket.send_holepunch(target, true);
                    // Cover this birthday socket's probe stream with its own
                    // recv-adapter task so a probe landing on it (rather than
                    // the primary socket) still fires `Connected`.
                    if let Some(handle) = spawn_recv_adapter_for_socket(
                        &mut socket,
                        self.is_initiator,
                        self.event_tx.clone(),
                        Arc::clone(&self.connected_flag),
                    ) {
                        self.recv_tasks.push(handle);
                    }
                    self.sockets.push(socket);
                }
                Err(_) => break,
            }
        }
    }

    async fn keep_alive_random_nat(&mut self, remote_addr: &Ipv4Peer) {
        let target: SocketAddr = match format!("{}:{}", remote_addr.host, remote_addr.port).parse()
        {
            Ok(a) => a,
            Err(_) => return,
        };

        sleep(Duration::from_millis(100)).await;

        let mut i = 0;
        let mut low_ttl_rounds: u32 = 1;

        for _ in 0..1750 {
            if !self.punching {
                break;
            }

            if i == self.sockets.len() {
                i = 0;
                low_ttl_rounds = low_ttl_rounds.saturating_sub(1);
            }

            if let Some(socket) = self.sockets.get(i) {
                let _ = socket.send_holepunch(target, low_ttl_rounds > 0);
            }
            i += 1;

            if self.punching {
                sleep(Duration::from_millis(20)).await;
            }
        }

        self.auto_destroy();
    }

    /// **Note:** This method is retained for API compatibility but is not
    /// called by the production recv path. The internal recv-adapter task
    /// (spawned in `Holepuncher::new`) implements equivalent semantics with
    /// interior mutability via `connected_flag: Arc<AtomicBool>`.
    pub fn on_holepunch_message(&mut self, addr: SocketAddr, socket_idx: usize) {
        if !self.is_initiator {
            if let Some(socket) = self.sockets.get(socket_idx) {
                let _ = socket.send_holepunch(addr, false);
            }
            return;
        }

        if self.connected {
            return;
        }

        let Some(socket) = self
            .sockets
            .get(socket_idx)
            .map(|holder| holder.socket.clone())
        else {
            return;
        };
        self.connected = true;
        self.punching = false;

        let _ = self
            .event_tx
            .send(HolepunchEvent::Connected { addr, socket });
    }

    fn done(&self) -> bool {
        self.destroyed || self.connected
    }

    fn auto_destroy(&mut self) {
        if !self.connected {
            self.destroy();
        }
    }

    pub fn destroy(&mut self) {
        if self.destroyed {
            return;
        }
        self.destroyed = true;
        self.punching = false;
        self.random_punch = None;
        self.sockets.clear();
        self.nat.destroy();

        if let Some(forwarder) = self.reply_forwarder.take() {
            forwarder.abort();
        }
        for h in self.recv_tasks.drain(..) {
            h.abort();
        }

        if !self.connected && !self.connected_flag.load(Ordering::Acquire) {
            let _ = self.event_tx.send(HolepunchEvent::Aborted);
        }
    }
}

impl Drop for Holepuncher {
    fn drop(&mut self) {
        self.destroy();
    }
}

/// Take ownership of `socket_ref`'s holepunch-probe receiver and spawn a
/// [`run_recv_adapter`] task for it, sharing the same `connected_flag` and
/// `event_tx` as every other socket belonging to the same [`Holepuncher`].
/// Every socket that can receive a `PEER_HOLEPUNCH` probe — the primary
/// socket acquired in `Holepuncher::new`, and each birthday-attack socket
/// opened by `open_birthday_sockets` — must be covered this way, or a probe
/// landing on an uncovered socket will silently never fire `Connected`.
///
/// Returns `None` (spawning nothing) if `socket_ref`'s `holepunch_rx` has
/// already been taken; this should not happen for a freshly acquired
/// `SocketRef` but is handled defensively rather than panicking.
fn spawn_recv_adapter_for_socket(
    socket_ref: &mut SocketRef,
    is_initiator: bool,
    event_tx: mpsc::UnboundedSender<HolepunchEvent>,
    connected_flag: Arc<AtomicBool>,
) -> Option<JoinHandle<()>> {
    let hp_rx = socket_ref.take_holepunch_rx()?;
    let socket_clone = socket_ref.socket.clone();
    Some(tokio::spawn(run_recv_adapter(
        hp_rx,
        socket_clone,
        is_initiator,
        event_tx,
        connected_flag,
    )))
}

async fn run_recv_adapter(
    mut hp_rx: mpsc::UnboundedReceiver<ProbeEvent>,
    socket: UdxSocket,
    is_initiator: bool,
    event_tx: mpsc::UnboundedSender<HolepunchEvent>,
    connected_flag: Arc<AtomicBool>,
) {
    while let Some(probe) = hp_rx.recv().await {
        if is_initiator {
            if connected_flag
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                tracing::info!(
                    target: "peeroxide::_events::holepunch::probe_received",
                    addr = %probe.addr,
                    "holepuncher(initiator): probe received, firing Connected"
                );
                let _ = event_tx.send(HolepunchEvent::Connected {
                    addr: probe.addr,
                    socket,
                });
                return;
            }
        } else {
            tracing::info!(
                target: "peeroxide::_events::holepunch::passive_reflected",
                addr = %probe.addr,
                "holepuncher(passive): probe received, reflecting"
            );
            let _ = socket.send_to(&[0u8], probe.addr);
        }
    }
}

pub fn match_address(
    local_addresses: &[Ipv4Peer],
    remote_local_addresses: &[Ipv4Peer],
) -> Option<Ipv4Peer> {
    if remote_local_addresses.is_empty() {
        return None;
    }

    let mut best_segment = 1u8;
    let mut best_addr: Option<&Ipv4Peer> = None;

    for local in local_addresses {
        let a: Vec<&str> = local.host.split('.').collect();
        if a.len() != 4 {
            continue;
        }

        for remote in remote_local_addresses {
            let b: Vec<&str> = remote.host.split('.').collect();
            if b.len() != 4 {
                continue;
            }

            if a[0] == b[0] {
                if best_segment == 1 {
                    best_segment = 2;
                    best_addr = Some(remote);
                }

                if a[1] == b[1] {
                    if best_segment == 2 {
                        best_segment = 3;
                        best_addr = Some(remote);
                    }

                    if a[2] == b[2] {
                        return Some(remote.clone());
                    }
                }
            }
        }
    }

    best_addr.cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn assert_birthday_punch_drop(connected: bool) {
        let runtime = libudx::UdxRuntime::new().unwrap();
        let pool = SocketPool::new("127.0.0.1".into());
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut puncher = Holepuncher::new(&pool, &runtime, true, true, FIREWALL_CONSISTENT, tx)
            .await
            .unwrap();
        puncher.punching = true;
        puncher
            .open_birthday_sockets(&pool, &runtime, &peer("127.0.0.1", 9))
            .await;
        assert_eq!(puncher.sockets.len(), BIRTHDAY_SOCKETS);
        let mut addresses = Vec::new();
        for socket in &puncher.sockets {
            addresses.push(socket.socket.local_addr().await.unwrap());
        }
        let adapters: Vec<_> = puncher
            .recv_tasks
            .iter()
            .map(JoinHandle::abort_handle)
            .collect();
        let kept = if connected {
            let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            probe.send_to(&[0], addresses[0]).await.unwrap();
            let events = &mut rx;
            Some(
                async move {
                    let _owner = puncher;
                    if let Some(HolepunchEvent::Connected { socket, .. }) =
                        tokio::time::timeout(Duration::from_secs(2), events.recv())
                            .await
                            .unwrap()
                    {
                        return socket;
                    }
                    panic!("expected connected probe");
                }
                .await,
            )
        } else {
            drop(puncher);
            None
        };
        let released = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if adapters.iter().all(|task| task.is_finished())
                    && addresses
                        .iter()
                        .skip(usize::from(connected))
                        .all(|addr| std::net::UdpSocket::bind(addr).is_ok())
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
        assert!(
            released.is_ok(),
            "dropping the puncher retained adapters or UDP sockets"
        );
        if connected {
            assert!(std::net::UdpSocket::bind(addresses[0]).is_err());
            assert!(!matches!(rx.try_recv(), Ok(HolepunchEvent::Aborted)));
        }
        drop(kept);
        tokio::time::timeout(Duration::from_secs(2), async {
            while std::net::UdpSocket::bind(addresses[0]).is_err() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn dropping_birthday_punch_aborts_all_adapters() {
        assert_birthday_punch_drop(false).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn connected_early_return_keeps_only_primary_socket() {
        assert_birthday_punch_drop(true).await;
    }
    #[tokio::test(start_paused = true)]
    async fn randomized_punches_share_a_limit_and_completion_cooldown() {
        let budget = Arc::new(Mutex::new(RandomPunchBudget::default()));
        let mut lease = RandomPunch::reserve(&budget).unwrap();
        lease.started = true;
        for _ in 0..8 {
            assert!(RandomPunch::reserve(&budget).is_none());
        }
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(
            RandomPunch::reserve(&budget).is_none(),
            "active punch never expires"
        );
        drop(lease);
        assert!(RandomPunch::reserve(&budget).is_none());
        tokio::time::advance(Duration::from_millis(19_999)).await;
        assert!(RandomPunch::reserve(&budget).is_none());
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(RandomPunch::reserve(&budget).is_some());
    }

    #[test]
    fn cancelled_reservation_does_not_start_a_cooldown() {
        let budget = Arc::new(Mutex::new(RandomPunchBudget::default()));
        drop(RandomPunch::reserve(&budget).unwrap());
        assert!(RandomPunch::reserve(&budget).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn random_punch_budget_new_deferred_blocks_until_cooldown() {
        let budget = Arc::new(Mutex::new(RandomPunchBudget::new_deferred()));
        assert!(
            RandomPunch::reserve(&budget).is_none(),
            "deferred budget must block immediate random punch"
        );
        tokio::time::advance(Duration::from_millis(19_999)).await;
        assert!(
            RandomPunch::reserve(&budget).is_none(),
            "deferred budget must still block 1 ms before cooldown expires"
        );
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(
            RandomPunch::reserve(&budget).is_some(),
            "deferred budget must allow random punch once cooldown elapses"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn random_punch_budget_defer_now_blocks_and_allows_after_cooldown() {
        let budget = Arc::new(Mutex::new(RandomPunchBudget::default()));
        budget
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .defer_now();
        assert!(
            RandomPunch::reserve(&budget).is_none(),
            "defer_now must block immediate random punch"
        );
        tokio::time::advance(Duration::from_millis(19_999)).await;
        assert!(
            RandomPunch::reserve(&budget).is_none(),
            "defer_now must still block before 20 s cooldown elapses"
        );
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(
            RandomPunch::reserve(&budget).is_some(),
            "defer_now must allow random punch after 20 s cooldown"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn busy_random_punch_retries_only_with_a_relay_and_before_deadline() {
        let runtime = libudx::UdxRuntime::new().unwrap();
        let pool = SocketPool::new("127.0.0.1".into());
        let (tx, _rx) = mpsc::unbounded_channel();
        let mut puncher = Holepuncher::new(&pool, &runtime, true, true, FIREWALL_RANDOM, tx)
            .await
            .unwrap();
        let start = tokio::time::Instant::now();
        assert!(
            !puncher
                .retry_random_punch(false, start + Duration::from_secs(60))
                .await
        );
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert!(
            puncher
                .retry_random_punch(true, start + Duration::from_secs(60))
                .await
        );
        assert!((Duration::from_secs(10)..=Duration::from_secs(20)).contains(&start.elapsed()));
        let start = tokio::time::Instant::now();
        assert!(
            !puncher
                .retry_random_punch(true, start + Duration::from_secs(5))
                .await
        );
        assert_eq!(start.elapsed(), Duration::from_secs(5));
        puncher.destroy();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "socket-budget performance benchmark"]
    async fn randomized_punch_socket_benchmark() {
        let limited = std::env::var("UDX_BUDGET").as_deref() != Ok("0");
        let runtime = libudx::UdxRuntime::new().unwrap();
        let pool = SocketPool::new("127.0.0.1".into());
        let budget = Arc::new(Mutex::new(RandomPunchBudget::default()));
        let mut punchers = Vec::new();
        let start = std::time::Instant::now();
        for _ in 0..4 {
            let (tx, _rx) = mpsc::unbounded_channel();
            let mut puncher =
                Holepuncher::new(&pool, &runtime, true, true, FIREWALL_CONSISTENT, tx)
                    .await
                    .unwrap();
            puncher.nat.firewall = FIREWALL_RANDOM;
            if limited {
                puncher.random_budget = Some(Arc::clone(&budget));
            }
            if puncher.reserve_random_punch() {
                puncher.punching = true;
                puncher
                    .open_birthday_sockets(&pool, &runtime, &peer("127.0.0.1", 9))
                    .await;
            }
            punchers.push(puncher);
        }
        let sockets: usize = punchers.iter().map(|puncher| puncher.sockets.len()).sum();
        assert_eq!(
            sockets,
            if limited {
                BIRTHDAY_SOCKETS + 3
            } else {
                BIRTHDAY_SOCKETS * 4
            }
        );
        println!(
            "PUNCH budget={limited} sockets={sockets} seconds={:.6}",
            start.elapsed().as_secs_f64()
        );
        for puncher in &mut punchers {
            puncher.destroy();
        }
        tokio::task::yield_now().await;
    }

    fn peer(host: &str, port: u16) -> Ipv4Peer {
        Ipv4Peer {
            host: host.into(),
            port,
        }
    }

    #[test]
    fn match_address_exact_subnet() {
        let local = vec![peer("192.168.1.100", 5000)];
        let remote = vec![peer("192.168.1.50", 6000)];
        let result = match_address(&local, &remote).unwrap();
        assert_eq!(result.host, "192.168.1.50");
    }

    #[test]
    fn match_address_partial_subnet() {
        let local = vec![peer("192.168.1.100", 5000)];
        let remote = vec![peer("192.168.2.50", 6000)];
        let result = match_address(&local, &remote).unwrap();
        assert_eq!(result.host, "192.168.2.50");
    }

    #[test]
    fn match_address_different_network() {
        let local = vec![peer("192.168.1.100", 5000)];
        let remote = vec![peer("10.0.0.1", 6000)];
        assert!(match_address(&local, &remote).is_none());
    }

    #[test]
    fn match_address_empty_remote() {
        let local = vec![peer("192.168.1.100", 5000)];
        assert!(match_address(&local, &[]).is_none());
    }

    #[test]
    fn match_address_picks_closest() {
        let local = vec![peer("192.168.1.100", 5000)];
        let remote = vec![peer("192.168.2.50", 6000), peer("192.168.1.99", 7000)];
        let result = match_address(&local, &remote).unwrap();
        assert_eq!(result.host, "192.168.1.99");
    }

    #[test]
    fn match_address_first_octet_only() {
        let local = vec![peer("10.0.0.1", 5000)];
        let remote = vec![peer("10.1.2.3", 6000)];
        let result = match_address(&local, &remote).unwrap();
        assert_eq!(result.host, "10.1.2.3");
    }
}

#[cfg(test)]
mod recv_adapter_tests {
    use super::*;
    use libudx::UdxRuntime;
    use std::time::Duration;
    use tokio::time::timeout;

    #[tokio::test]
    async fn recv_adapter_initiator_emits_connected_on_first_probe() {
        let runtime = UdxRuntime::new().expect("runtime");
        let pool = SocketPool::new("127.0.0.1".to_string());

        let (event_tx, mut event_rx) = mpsc::unbounded_channel();

        let puncher = Holepuncher::new(&pool, &runtime, true, true, FIREWALL_CONSISTENT, event_tx)
            .await
            .expect("puncher");

        let primary = puncher.primary_socket().expect("primary socket");
        let target_addr = primary.socket.local_addr().await.expect("local_addr");

        let probe_socket = pool
            .acquire(&runtime)
            .await
            .expect("acquire")
            .socket
            .clone();
        let probe_local = probe_socket.local_addr().await.expect("probe local_addr");
        probe_socket
            .send_to(&[0u8], target_addr)
            .expect("send probe");

        let evt = timeout(Duration::from_secs(2), event_rx.recv())
            .await
            .expect("Connected within 2s")
            .expect("event_rx open");
        match evt {
            HolepunchEvent::Connected { addr, .. } => {
                assert_eq!(addr, probe_local, "Connected.addr matches probe source");
            }
            _ => panic!("expected Connected, got something else"),
        }

        probe_socket
            .send_to(&[0u8], target_addr)
            .expect("send second probe");
        let evt2 = timeout(Duration::from_millis(500), event_rx.recv()).await;
        assert!(evt2.is_err(), "second probe should not emit a second event");
    }

    /// Regression test for the birthday-socket recv-adapter coverage gap:
    /// previously only the primary socket's probe stream was watched, so a
    /// probe landing on a birthday-attack socket (opened by
    /// `open_birthday_sockets` for RANDOM-class NAT punching) never fired
    /// `Connected`. Registers a second socket exactly as
    /// `open_birthday_sockets` does and confirms a probe delivered to *that*
    /// socket (not the primary) still resolves the initiator's Connected
    /// event.
    #[tokio::test]
    async fn recv_adapter_covers_birthday_sockets() {
        let runtime = UdxRuntime::new().expect("runtime");
        let pool = SocketPool::new("127.0.0.1".to_string());
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();

        let mut puncher = Holepuncher::new(&pool, &runtime, true, true, FIREWALL_RANDOM, event_tx)
            .await
            .expect("puncher");

        // Register a second ("birthday") socket exactly as
        // `open_birthday_sockets` would, without running the full punch loop.
        let mut extra = pool.acquire(&runtime).await.expect("acquire extra socket");
        let extra_addr = extra.socket.local_addr().await.expect("extra local_addr");
        if let Some(handle) = spawn_recv_adapter_for_socket(
            &mut extra,
            puncher.is_initiator,
            puncher.event_tx.clone(),
            Arc::clone(&puncher.connected_flag),
        ) {
            puncher.recv_tasks.push(handle);
        }
        puncher.sockets.push(extra);
        assert_eq!(puncher.sockets.len(), 2, "primary + one birthday socket");

        // Send a probe to the SECOND (birthday) socket, not the primary one.
        let probe_socket = pool
            .acquire(&runtime)
            .await
            .expect("acquire probe socket")
            .socket
            .clone();
        let probe_local = probe_socket.local_addr().await.expect("probe local_addr");
        probe_socket
            .send_to(&[0u8], extra_addr)
            .expect("send probe to birthday socket");

        let evt = timeout(Duration::from_secs(2), event_rx.recv())
            .await
            .expect("Connected within 2s")
            .expect("event_rx open");
        match evt {
            HolepunchEvent::Connected { addr, socket } => {
                assert_eq!(
                    addr, probe_local,
                    "Connected fires from a probe landing on the birthday socket"
                );
                assert_eq!(socket.local_addr().await.unwrap(), extra_addr);
                drop(puncher);
                let mut packets = probe_socket.recv_start().unwrap();
                let stream = runtime.create_stream(500).await.unwrap();
                stream.connect(&socket, 501, probe_local).await.unwrap();
                let abort = stream.abort_handle();
                let writer = tokio::spawn(async move {
                    let result = stream.write(b"birthday path").await;
                    (stream, result)
                });
                let source = timeout(Duration::from_secs(2), async {
                    loop {
                        let packet = packets.recv().await.unwrap();
                        if packet.data.len() >= 20 && packet.data[2] & 1 != 0 {
                            break packet.addr;
                        }
                    }
                })
                .await
                .unwrap();
                assert_eq!(
                    source, extra_addr,
                    "stream must use the winning birthday port"
                );
                abort.abort();
                let _ = writer.await.unwrap();
            }
            _ => panic!("expected Connected, got something else"),
        }
    }

    #[tokio::test]
    async fn recv_adapter_passive_reflects_probe() {
        let runtime = UdxRuntime::new().expect("runtime");
        let pool = SocketPool::new("127.0.0.1".to_string());

        let (event_tx, _event_rx) = mpsc::unbounded_channel();

        let puncher = Holepuncher::new(&pool, &runtime, true, false, FIREWALL_CONSISTENT, event_tx)
            .await
            .expect("puncher");

        let primary = puncher.primary_socket().expect("primary socket");
        let puncher_addr = primary.socket.local_addr().await.expect("local_addr");

        let mut probe_socket_ref = pool.acquire(&runtime).await.expect("acquire");
        let probe_socket = probe_socket_ref.socket.clone();
        let mut probe_hp_rx = probe_socket_ref.take_holepunch_rx().expect("rx");

        probe_socket
            .send_to(&[0u8], puncher_addr)
            .expect("send probe");

        let reflection = timeout(Duration::from_secs(2), probe_hp_rx.recv())
            .await
            .expect("reflection within 2s")
            .expect("rx open");

        assert_eq!(
            reflection.addr, puncher_addr,
            "reflection comes from puncher's address"
        );
    }

    #[test]
    fn local_addresses_assigns_input_port_to_every_entry() {
        let addrs = Holepuncher::local_addresses(49737);
        assert!(!addrs.is_empty(), "must return at least loopback fallback");
        for a in &addrs {
            assert_eq!(a.port, 49737, "every entry uses the supplied port");
        }
    }

    #[test]
    fn local_addresses_excludes_loopback_when_other_ifaces_exist() {
        // On any host with a real network interface (CI runners, dev boxes),
        // the result must NOT contain only loopback. If only loopback is
        // returned, the host literally has no non-internal IPv4 interface
        // and the fallback path was taken — that's allowed but documented.
        let addrs = Holepuncher::local_addresses(1234);
        let has_real = addrs.iter().any(|a| a.host != "127.0.0.1");
        let only_loopback = !has_real;
        // We can't *force* a real interface to exist in CI, but we can at
        // least assert the function emits non-loopback when one is present.
        // If only_loopback, document that path was taken (test still passes).
        if only_loopback {
            assert_eq!(
                addrs.len(),
                1,
                "loopback fallback must be exactly one entry"
            );
            assert_eq!(addrs[0].host, "127.0.0.1");
        } else {
            assert!(
                addrs.iter().all(|a| a.host != "127.0.0.1"),
                "when real interfaces exist, loopback must be excluded entirely"
            );
        }
    }

    #[test]
    fn local_addresses_returns_only_ipv4_strings() {
        let addrs = Holepuncher::local_addresses(0);
        for a in &addrs {
            let parsed: std::net::Ipv4Addr = a.host.parse().expect("must parse as IPv4");
            assert_eq!(parsed.to_string(), a.host, "canonical form expected");
        }
    }

    #[test]
    fn local_addresses_fallback_is_loopback_zero_port_ok() {
        // The fallback path uses port=0 if requested; verify shape.
        let addrs = Holepuncher::local_addresses(0);
        assert!(!addrs.is_empty());
        for a in &addrs {
            assert_eq!(a.port, 0);
        }
    }

    #[test]
    fn select_punch_addresses_prepends_autosample_then_appends_local() {
        let nat_addrs = vec![
            Ipv4Peer {
                host: "47.197.162.13".into(),
                port: 49737,
            },
            Ipv4Peer {
                host: "47.197.162.13".into(),
                port: 49738,
            },
        ];
        let result = Holepuncher::select_punch_addresses(Some(&nat_addrs), 1234);
        let local = Holepuncher::local_addresses(1234);
        // First N entries are reflexive (in order), trailing entries are local.
        assert_eq!(result[..2], nat_addrs[..], "reflexive entries come first");
        assert_eq!(result[2..], local[..], "local entries appended after");
    }

    #[test]
    fn select_punch_addresses_falls_back_to_local_when_autosample_empty() {
        let empty: Vec<Ipv4Peer> = Vec::new();
        let result = Holepuncher::select_punch_addresses(Some(&empty), 1234);
        let expected = Holepuncher::local_addresses(1234);
        assert_eq!(result, expected, "empty nat.addresses → local only");
    }

    #[test]
    fn select_punch_addresses_falls_back_to_local_when_autosample_none() {
        let result = Holepuncher::select_punch_addresses(None, 5678);
        let expected = Holepuncher::local_addresses(5678);
        assert_eq!(result, expected, "None nat.addresses → local only");
    }
}
