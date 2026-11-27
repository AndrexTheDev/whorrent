//! Network abstraction.
//!
//! Two implementations are provided:
//!
//! * [`SimNetwork`] - a deterministic, in process network with a virtual
//!   clock.  It is used by the loopback overlay that ships with the app and by
//!   the adversarial QA scenarios.
//! * [`UdpNet`] - a thin UDP transport used when the node joins a real
//!   private routing network.

use std::collections::{HashMap, VecDeque};
use std::net::UdpSocket;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::crypto::SeededRng;
use crate::error::{Error, Result};
use crate::transport::NodeAddr;

/// Sleep for the given duration.
///
/// The browser build (`wasm32-unknown-unknown`) has neither threads nor a
/// clock, `std::thread::sleep` panics there.  The delay is skipped instead:
/// the simulated network works with a virtual clock, so the timing of the
/// packets is still deterministic.
pub fn sleep(duration: Duration) {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = duration;
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::thread::sleep(duration);
    }
}

/// A packet transport.
pub trait Net: Send + Sync {
    /// The address of this node.
    fn my_addr(&self) -> NodeAddr;
    /// Send a packet to a peer.
    fn send(&self, to: &NodeAddr, data: &[u8]);
    /// Wait for the next inbound packet.
    fn poll(&self, timeout: Duration) -> Option<(NodeAddr, Vec<u8>)>;
    /// Current time of the transport in milliseconds.
    fn now_ms(&self) -> u64;
}

/// Configuration of a simulated endpoint.
#[derive(Clone, Copy, Debug)]
pub struct EndpointState {
    /// Whether the endpoint is reachable.
    pub alive: bool,
    /// Probability in percent that a packet is dropped.
    pub loss_percent: u32,
    /// Base latency in milliseconds.
    pub latency_ms: u64,
    /// Additional jitter in milliseconds.
    pub jitter_ms: u64,
    /// Partition identifier (packets inside a partition are delivered, packets
    /// across partitions are dropped).
    pub partition: Option<u32>,
}

impl Default for EndpointState {
    fn default() -> Self {
        EndpointState {
            alive: true,
            loss_percent: 0,
            latency_ms: 5,
            jitter_ms: 2,
            partition: None,
        }
    }
}

struct SimPacket {
    deliver_at: u64,
    from: NodeAddr,
    data: Vec<u8>,
}

struct SimState {
    clock: u64,
    rng: SeededRng,
    inboxes: HashMap<NodeAddr, VecDeque<SimPacket>>,
    endpoints: HashMap<NodeAddr, EndpointState>,
    dropped: u64,
    log: Vec<PacketRecord>,
}

/// A recorded packet of the simulated network.
#[derive(Clone, Debug)]
pub struct PacketRecord {
    /// Sender.
    pub from: NodeAddr,
    /// Receiver.
    pub to: NodeAddr,
    /// Size of the packet in bytes.
    pub size: usize,
    /// Virtual time of the transmission.
    pub at: u64,
}

/// A deterministic in process network shared by several nodes.
#[derive(Clone)]
pub struct SimNetwork {
    inner: Arc<Mutex<SimState>>,
}

impl SimNetwork {
    /// Create a network with the given seed.
    pub fn new(seed: [u8; 32]) -> Self {
            SimNetwork {
            inner: Arc::new(Mutex::new(SimState {
                clock: 0,
                rng: SeededRng::from_seed(seed),
                inboxes: HashMap::new(),
                endpoints: HashMap::new(),
                dropped: 0,
                log: Vec::new(),
            })),
        }
    }

    /// Register a new endpoint and return its handle.
    pub fn create_node(&self, host: &str) -> SimHandle {
        let mut state = self.inner.lock().expect("sim network poisoned");
        let port = 40_000 + state.endpoints.len() as u16;
        let addr = NodeAddr::new(host, port);
        state.endpoints.insert(addr.clone(), EndpointState::default());
        state.inboxes.insert(addr.clone(), VecDeque::new());
        SimHandle {
            network: self.clone(),
            addr,
        }
    }

    /// Change the behaviour of an endpoint (used by the QA scenarios).
    pub fn set_endpoint(&self, addr: &NodeAddr, state: EndpointState) {
        let mut guard = self.inner.lock().expect("sim network poisoned");
        guard.endpoints.insert(addr.clone(), state);
    }

    /// Split the network into two partitions (or merge them again with
    /// `partition: None`).
    pub fn set_partition(&self, addr: &NodeAddr, partition: Option<u32>) {
        let mut guard = self.inner.lock().expect("sim network poisoned");
        if let Some(endpoint) = guard.endpoints.get_mut(addr) {
            endpoint.partition = partition;
        }
    }

    /// Current virtual time in milliseconds.
    pub fn now_ms(&self) -> u64 {
        self.inner.lock().expect("sim network poisoned").clock
    }

    /// Total number of packets that were dropped so far.
    pub fn dropped_packets(&self) -> u64 {
        self.inner.lock().expect("sim network poisoned").dropped
    }

    /// The recorded packets (used by the QA scenarios).
    pub fn log(&self) -> Vec<PacketRecord> {
        self.inner.lock().expect("sim network poisoned").log.clone()
    }

    /// Forget the recorded packets.
    pub fn clear_log(&self) {
        self.inner.lock().expect("sim network poisoned").log.clear();
    }
}

/// A node handle of the simulated network.
pub struct SimHandle {
    network: SimNetwork,
    addr: NodeAddr,
}

impl Net for SimHandle {
    fn my_addr(&self) -> NodeAddr {
        self.addr.clone()
    }

    fn send(&self, to: &NodeAddr, data: &[u8]) {
        let mut state = self.network.inner.lock().expect("sim network poisoned");
        let (alive, loss, latency, jitter, partition_a, partition_b) = {
            let from = state.endpoints.get(&self.addr).copied().unwrap_or_default();
            let to_state = state.endpoints.get(to).copied().unwrap_or_default();
            (
                from.alive && to_state.alive,
                to_state.loss_percent,
                to_state.latency_ms,
                to_state.jitter_ms,
                from.partition,
                to_state.partition,
            )
        };
        if !alive {
            state.dropped += 1;
            return;
        }
        if partition_a.is_some() && partition_a != partition_b {
            state.dropped += 1;
            return;
        }
        if loss > 0 && (state.rng.below(100) as u32) < loss {
            state.dropped += 1;
            return;
        }
        let extra = state.rng.below((jitter as usize).max(1) + 1) as u64;
        let now = state.clock;
        let deliver_at = now + latency + extra;
        state.log.push(PacketRecord {
            from: self.addr.clone(),
            to: to.clone(),
            size: data.len(),
            at: now,
        });
        if let Some(inbox) = state.inboxes.get_mut(to) {
            inbox.push_back(SimPacket {
                deliver_at,
                from: self.addr.clone(),
                data: data.to_vec(),
            });
        }
    }

    fn poll(&self, _timeout: Duration) -> Option<(NodeAddr, Vec<u8>)> {
        let mut state = self.network.inner.lock().expect("sim network poisoned");
        let now = state.clock;
        // Find the packet with the smallest delivery time.
        let mut best: Option<(usize, u64)> = None;
        if let Some(inbox) = state.inboxes.get(&self.addr) {
            for (index, packet) in inbox.iter().enumerate() {
                match best {
                    Some((_, best_time)) if best_time <= packet.deliver_at => {}
                    _ => best = Some((index, packet.deliver_at)),
                }
            }
        }
        match best {
            Some((index, deliver_at)) => {
                if deliver_at > now {
                    state.clock = deliver_at;
                }
                let inbox = state.inboxes.get_mut(&self.addr).expect("inbox");
                let packet = inbox.remove(index)?;
                Some((packet.from, packet.data))
            }
            None => {
                state.clock += 1;
                None
            }
        }
    }

    fn now_ms(&self) -> u64 {
        self.network.now_ms()
    }
}

/// A real UDP transport.
pub struct UdpNet {
    socket: UdpSocket,
    addr: NodeAddr,
    inbound: Mutex<Receiver<(NodeAddr, Vec<u8>)>>,
    outbound: Sender<(NodeAddr, Vec<u8>)>,
    start: std::time::Instant,
}

impl UdpNet {
    /// Bind a UDP socket.
    pub fn bind(host: &str, port: u16) -> Result<Self> {
        let socket = UdpSocket::bind((host, port))?;
        socket.set_read_timeout(Some(Duration::from_millis(200)))?;
        let local = socket.local_addr()?;
        let addr = NodeAddr::new(host, local.port());
        let (tx, rx) = channel::<(NodeAddr, Vec<u8>)>();
        let reader = socket.try_clone()?;
        std::thread::spawn(move || {
            let mut buffer = vec![0u8; 65_535];
            while let Ok((read, from)) = reader.recv_from(&mut buffer) {
                if tx.send((NodeAddr::new(from.ip().to_string(), from.port()), buffer[..read].to_vec())).is_err() {
                    break;
                }
            }
        });
        let (out_tx, out_rx) = channel::<(NodeAddr, Vec<u8>)>();
        let writer = socket.try_clone()?;
        std::thread::spawn(move || {
            while let Ok((to, data)) = out_rx.recv() {
                let target = match to.host.parse::<std::net::IpAddr>() {
                    Ok(ip) => std::net::SocketAddr::new(ip, to.port),
                    Err(_) => continue,
                };
                let _ = writer.send_to(&data, target);
            }
        });
        Ok(UdpNet {
            socket,
            addr,
            inbound: Mutex::new(rx),
            outbound: out_tx,
            start: std::time::Instant::now(),
        })
    }

    /// Local address of the socket.
    pub fn local_addr(&self) -> Result<NodeAddr> {
        let local = self.socket.local_addr()?;
        Ok(NodeAddr::new(local.ip().to_string(), local.port()))
    }
}

impl Net for UdpNet {
    fn my_addr(&self) -> NodeAddr {
        self.addr.clone()
    }

    fn send(&self, to: &NodeAddr, data: &[u8]) {
        let _ = self.outbound.send((to.clone(), data.to_vec()));
    }

    fn poll(&self, timeout: Duration) -> Option<(NodeAddr, Vec<u8>)> {
        self.inbound
            .lock()
            .expect("inbound poisoned")
            .recv_timeout(timeout)
            .ok()
    }

    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
}

/// Resolve a host name into an IP address (helper for the UDP transport).
pub fn resolve(host: &str) -> Result<std::net::IpAddr> {
    host.parse::<std::net::IpAddr>()
        .or_else(|_| {
            use std::net::ToSocketAddrs;
            (host, 0)
                .to_socket_addrs()
                .map_err(|e| Error::InvalidArgument(format!("cannot resolve '{host}': {e}")))
                .and_then(|mut addrs| {
                    addrs
                        .next()
                        .map(|addr| addr.ip())
                        .ok_or_else(|| Error::InvalidArgument(format!("cannot resolve '{host}'")))
                })
        })
}
