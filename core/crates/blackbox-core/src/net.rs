//! Network abstraction.
//!
//! Two implementations are provided:
//!
//! * [`SimNetwork`] - a deterministic, in process network with a virtual
//!   clock.  It is used by the loopback overlay that ships with the app and by
//!   the adversarial QA scenarios.
//! * [`UdpNet`] - a thin direct UDP transport. Creating it requires explicit
//!   consent to IP exposure; it is not an anonymity network.

use std::collections::{HashMap, VecDeque};
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::crypto::SeededRng;
use crate::error::{Error, Result};
use crate::transport::NodeAddr;

/// Number of packets that the UDP transport keeps in its queues.
///
/// A queue that grows without a bound lets a peer that floods the node
/// exhaust its memory.  The packets are dropped when the queue is full,
/// exactly as a socket drops them when its own buffer overflows.
pub const MAX_QUEUED_PACKETS: usize = 1024;

/// Largest number of packets that the simulator keeps in its log.
///
/// The log is a sample of the traffic that the QA scenarios inspect.  It
/// must not grow for the whole lifetime of a client that runs the
/// simulator.
pub const MAX_RECORDED_PACKETS: usize = 4096;

/// A bounded queue of packets.
///
/// The queue never grows beyond its capacity: a packet that does not fit is
/// dropped instead of being kept in memory.
struct PacketQueue {
    sender: SyncSender<(NodeAddr, Vec<u8>)>,
}

impl PacketQueue {
    /// Create a queue that holds at most `capacity` packets.
    fn new(capacity: usize) -> (Self, Receiver<(NodeAddr, Vec<u8>)>) {
        let (sender, receiver) = sync_channel(capacity);
        (PacketQueue { sender }, receiver)
    }

    /// Hand a packet over to the node.
    ///
    /// The answer is `false` when the packet was dropped because the queue
    /// is full.
    fn push(&self, packet: (NodeAddr, Vec<u8>)) -> bool {
        self.sender.try_send(packet).is_ok()
    }
}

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
    /// The packets that the transport could not hand over.
    ///
    /// A transport drops a packet when its queue is full or when the
    /// socket refuses to send it.  Such a packet never reaches the node,
    /// so the node cannot count it: the transport counts it itself.
    fn dropped_packets(&self) -> u64 {
        0
    }
    /// Packets that are on their way and not yet polled by their receiver.
    fn waiting_packets(&self) -> u64 {
        0
    }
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
    log: VecDeque<PacketRecord>,
    /// Number of packets that were recorded in total.
    ///
    /// The log itself only holds the most recent packets, the counter
    /// keeps the total number.
    recorded: u64,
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
                log: VecDeque::new(),
                recorded: 0,
            })),
        }
    }

    /// Register a new endpoint and return its handle.
    pub fn create_node(&self, host: &str) -> SimHandle {
        let mut state = crate::guard::lock(&*self.inner);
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
        let mut guard = crate::guard::lock(&*self.inner);
        guard.endpoints.insert(addr.clone(), state);
    }

    /// Split the network into two partitions (or merge them again with
    /// `partition: None`).
    pub fn set_partition(&self, addr: &NodeAddr, partition: Option<u32>) {
        let mut guard = crate::guard::lock(&*self.inner);
        if let Some(endpoint) = guard.endpoints.get_mut(addr) {
            endpoint.partition = partition;
        }
    }

    /// Current virtual time in milliseconds.
    pub fn now_ms(&self) -> u64 {
        crate::guard::lock(&*self.inner).clock
    }

    /// Total number of packets that were dropped so far.
    pub fn dropped_packets(&self) -> u64 {
        crate::guard::lock(&*self.inner).dropped
    }

    /// Packets that are on their way to an endpoint of the network.
    ///
    /// A packet waits in the inbox of its receiver until that endpoint is
    /// polled.  A network whose clock keeps running while nobody polls is a
    /// network whose deliveries never happen, and this count is what tells
    /// that apart from a packet that was never sent.
    pub fn waiting_packets(&self) -> usize {
        crate::guard::lock(&*self.inner)
            .inboxes
            .values()
            .map(|inbox| inbox.len())
            .sum()
    }

    /// The recorded packets (used by the QA scenarios).
    ///
    /// Only the most recent packets are kept: the client that runs the
    /// simulator for hours would otherwise collect one record per packet
    /// for the whole lifetime of the process.
    pub fn log(&self) -> Vec<PacketRecord> {
        crate::guard::lock(&*self.inner)
            .log
            .iter()
            .cloned()
            .collect()
    }

    /// The number of packets that were recorded in total.
    pub fn recorded_packets(&self) -> u64 {
        crate::guard::lock(&*self.inner).recorded
    }

    /// Forget the recorded packets.
    pub fn clear_log(&self) {
        let mut state = crate::guard::lock(&*self.inner);
        state.log.clear();
        state.recorded = 0;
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
        let mut state = crate::guard::lock(&*self.network.inner);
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
        state.log.push_back(PacketRecord {
            from: self.addr.clone(),
            to: to.clone(),
            size: data.len(),
            at: now,
        });
        state.recorded += 1;
        // The log only holds the most recent packets: a client that runs
        // the simulator for hours would otherwise collect one record per
        // packet for the whole lifetime of the process.
        while state.log.len() > MAX_RECORDED_PACKETS {
            state.log.pop_front();
        }
        match state.inboxes.get_mut(to) {
            Some(inbox) => inbox.push_back(SimPacket {
                deliver_at,
                from: self.addr.clone(),
                data: data.to_vec(),
            }),
            // An address without an inbox is not an endpoint of this
            // network.  The packet cannot be delivered, and a packet that
            // disappears without a count is a failure nobody can see: it is
            // counted like every other drop of the network.
            None => {
                state.dropped += 1;
            }
        }
    }

    fn poll(&self, _timeout: Duration) -> Option<(NodeAddr, Vec<u8>)> {
        let mut state = crate::guard::lock(&*self.network.inner);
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
                // The inbox of the endpoint always exists, it is created
                // with the endpoint.  A missing inbox is not a reason to
                // end the process of the caller: there is simply nothing
                // to deliver.
                let inbox = state.inboxes.get_mut(&self.addr)?;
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

    fn waiting_packets(&self) -> u64 {
        self.network.waiting_packets() as u64
    }

    fn dropped_packets(&self) -> u64 {
        // The simulator counts the packets that it swallowed: a dead
        // endpoint, a partition or the loss that an endpoint was given.
        // The number belongs to the whole network, because the loss of
        // the simulated world is not the loss of a single node.
        self.network.dropped_packets()
    }
}

/// A direct UDP transport, not an anonymous transport.
///
/// Sent packets expose the connection's source IP to the next hop. Binding
/// with a hostname can also trigger local DNS resolution. [`Self::bind`]
/// refuses by default; the explicit opt-in permits these risks.
///
/// Dropping the final owner signals and joins the workers, then closes the
/// socket. Queued packets are not deliberately flushed, but a send already
/// racing with shutdown may complete. This cannot retract packets already
/// sent or stop other sockets, and is not a network kill switch.
pub struct UdpNet {
    socket: UdpSocket,
    addr: NodeAddr,
    inbound: Mutex<Receiver<(NodeAddr, Vec<u8>)>>,
    outbound: PacketQueue,
    /// The packets that the transport could not hand over.
    dropped: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    reader_thread: Option<std::thread::JoinHandle<()>>,
    writer_thread: Option<std::thread::JoinHandle<()>>,
    start: std::time::Instant,
}

// Both workers periodically check the stop flag even when idle. The socket
// write timeout also avoids an indefinitely blocked send during shutdown.
const UDP_WORKER_WAIT: Duration = Duration::from_millis(200);

fn udp_writer_loop(
    writer: UdpSocket,
    outbound: Receiver<(NodeAddr, Vec<u8>)>,
    dropped: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
) {
    while !stop.load(Ordering::Acquire) {
        let (to, data) = match outbound.recv_timeout(UDP_WORKER_WAIT) {
            Ok(packet) => packet,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        let target = match to.host.parse::<std::net::IpAddr>() {
            Ok(ip) => std::net::SocketAddr::new(ip, to.port),
            Err(_) => {
                dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            }
        };
        // A send already in progress can race with shutdown. The join in
        // Drop waits for it; queued packets are not deliberately flushed.
        if stop.load(Ordering::Acquire) {
            break;
        }
        if writer.send_to(&data, target).is_err() {
            dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

// A failed second spawn must not leave the first worker or its socket alive.
fn finish_udp_start(
    reader: std::thread::JoinHandle<()>,
    writer: std::io::Result<std::thread::JoinHandle<()>>,
    stop: &AtomicBool,
) -> Result<(std::thread::JoinHandle<()>, std::thread::JoinHandle<()>)> {
    match writer {
        Ok(writer) => Ok((reader, writer)),
        Err(error) => {
            stop.store(true, Ordering::Release);
            let _ = reader.join();
            Err(error.into())
        }
    }
}

impl UdpNet {
    /// Refuse direct UDP transport by default, before resolution or binding.
    ///
    /// This method no longer starts a transport. Use
    /// [`Self::bind_allowing_direct_ip_exposure`] only after accepting the
    /// direct network and possible local DNS exposure. Loopback addresses
    /// also require explicit permission.
    pub fn bind(_host: &str, _port: u16) -> Result<Self> {
        Err(Error::Unsupported(
            "direct UDP can expose the source IP and hostname binding can resolve locally; use UdpNet::bind_allowing_direct_ip_exposure only if you accept this risk".into(),
        ))
    }

    /// Bind a direct UDP transport after accepting IP and local DNS exposure.
    ///
    /// The next hop can see the source IP when packets are exchanged. This
    /// is not an anonymity mode or VPN/proxy guarantee. Other network paths
    /// are unaffected, and incoming packets and relaying are not blocked.
    pub fn bind_allowing_direct_ip_exposure(host: &str, port: u16) -> Result<Self> {
        let socket = UdpSocket::bind((host, port))?;
        socket.set_read_timeout(Some(UDP_WORKER_WAIT))?;
        socket.set_write_timeout(Some(UDP_WORKER_WAIT))?;
        let local = socket.local_addr()?;
        let addr = NodeAddr::new(host, local.port());
        let (inbound_queue, inbound) = PacketQueue::new(MAX_QUEUED_PACKETS);
        let (outbound_queue, outbound) = PacketQueue::new(MAX_QUEUED_PACKETS);
        // Prepare both handles before starting a worker, so a clone failure
        // cannot strand an already-running thread.
        let reader = socket.try_clone()?;
        let writer = socket.try_clone()?;
        let dropped = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let reader_dropped = Arc::clone(&dropped);
        let reader_stop = Arc::clone(&stop);
        let reader_thread = std::thread::Builder::new().spawn(move || {
            let mut buffer = vec![0u8; 65_535];
            while !reader_stop.load(Ordering::Acquire) {
                match reader.recv_from(&mut buffer) {
                    Ok((read, from)) => {
                        if reader_stop.load(Ordering::Acquire) {
                            break;
                        }
                        let packet = (
                            NodeAddr::new(from.ip().to_string(), from.port()),
                            buffer[..read].to_vec(),
                        );
                        if !inbound_queue.push(packet) {
                            reader_dropped.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    // A timeout just gives the worker a chance to stop.
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            || error.kind() == std::io::ErrorKind::TimedOut => {}
                    Err(_) => break,
                }
            }
        })?;
        let writer_dropped = Arc::clone(&dropped);
        let writer_stop = Arc::clone(&stop);
        let writer_thread = std::thread::Builder::new().spawn(move || {
            udp_writer_loop(writer, outbound, writer_dropped, writer_stop);
        });
        let (reader_thread, writer_thread) = finish_udp_start(reader_thread, writer_thread, &stop)?;
        Ok(UdpNet {
            socket,
            addr,
            inbound: Mutex::new(inbound),
            outbound: outbound_queue,
            dropped,
            stop,
            reader_thread: Some(reader_thread),
            writer_thread: Some(writer_thread),
            start: std::time::Instant::now(),
        })
    }

    /// Local address of the socket.
    pub fn local_addr(&self) -> Result<NodeAddr> {
        let local = self.socket.local_addr()?;
        Ok(NodeAddr::new(local.ip().to_string(), local.port()))
    }
}

impl Drop for UdpNet {
    fn drop(&mut self) {
        // No packet is intentionally flushed on shutdown. A send already
        // in progress may complete, so wait for both workers and their
        // cloned sockets before the transport's own socket is dropped.
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.reader_thread.take() {
            let _ = thread.join();
        }
        if let Some(thread) = self.writer_thread.take() {
            let _ = thread.join();
        }
    }
}

impl Net for UdpNet {
    fn my_addr(&self) -> NodeAddr {
        self.addr.clone()
    }

    fn send(&self, to: &NodeAddr, data: &[u8]) {
        // A full queue means that the socket cannot keep up: the packet is
        // dropped instead of growing the queue.  The packet is counted,
        // otherwise the sender would believe that it left the machine.
        if !self.outbound.push((to.clone(), data.to_vec())) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn poll(&self, timeout: Duration) -> Option<(NodeAddr, Vec<u8>)> {
        crate::guard::lock(&self.inbound)
            .recv_timeout(timeout)
            .ok()
    }

    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    fn dropped_packets(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

/// Parse an IP literal without making a DNS request.
///
/// Hostnames are rejected by default. Use [`resolve_allowing_local_dns`]
/// only when local name resolution is acceptable.
pub fn resolve(host: &str) -> Result<std::net::IpAddr> {
    host.parse::<std::net::IpAddr>().map_err(|_| Error::Unsupported(
        "hostname resolution can expose DNS queries locally; use resolve_allowing_local_dns only if you accept this risk".into(),
    ))
}

/// Resolve a hostname using the system resolver after accepting DNS exposure.
///
/// This can disclose the queried name locally or to the configured resolver;
/// it does not route DNS through an anonymity network.
pub fn resolve_allowing_local_dns(host: &str) -> Result<std::net::IpAddr> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_queue_drops_the_packet() {
        // A peer that floods the node must not be able to grow its memory
        // without a bound: the packets that do not fit into the queue are
        // dropped.
        let (queue, receiver) = PacketQueue::new(4);
        for index in 0..4u32 {
            let packet = (NodeAddr::new("127.0.0.1", 1), vec![index as u8; 8]);
            assert!(queue.push(packet), "the packet fits into the queue");
        }
        let overflow = (NodeAddr::new("127.0.0.1", 1), vec![9u8; 8]);
        assert!(!queue.push(overflow), "the packet was dropped");
        // The packets that fit are still queued, in order.
        for index in 0..4u32 {
            let packet = receiver.try_recv().expect("the packet is queued");
            assert_eq!(packet.1, vec![index as u8; 8]);
        }
        assert!(receiver.try_recv().is_err(), "the queue is empty");
    }

    #[test]
    fn udp_bind_and_hostname_resolution_are_refused_by_default() {
        // Occupying a loopback port first distinguishes the privacy refusal
        // from the usual OS address-in-use error without requiring DNS.
        let reserved = UdpSocket::bind(("127.0.0.1", 0)).expect("a local port is reserved");
        let port = reserved.local_addr().expect("the port is known").port();
        for host in ["127.0.0.1", "::1", "privacy-test.invalid"] {
            let error = match UdpNet::bind(host, port) {
                Ok(_) => panic!("direct UDP requires explicit permission"),
                Err(error) => error,
            };
            assert!(matches!(&error, Error::Unsupported(_)));
            assert!(error.to_string().contains("bind_allowing_direct_ip_exposure"));
        }
        let error = resolve("privacy-test.invalid").expect_err("hostnames require permission");
        assert!(matches!(&error, Error::Unsupported(_)));
        assert!(error.to_string().contains("resolve_allowing_local_dns"));
        assert_eq!(resolve("127.0.0.1").unwrap(), std::net::IpAddr::from([127, 0, 0, 1]));
        assert_eq!(resolve("::1").unwrap(), std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));
        assert_eq!(resolve_allowing_local_dns("127.0.0.1").unwrap(), std::net::IpAddr::from([127, 0, 0, 1]));
    }

    #[test]
    fn explicitly_allowed_udp_exposes_its_source_to_the_receiver() {
        let observer = UdpSocket::bind(("127.0.0.1", 0)).expect("the local observer binds");
        observer.set_read_timeout(Some(Duration::from_secs(5))).expect("the observer has a deadline");
        let observer_addr = observer.local_addr().expect("the observer address");
        let net = UdpNet::bind_allowing_direct_ip_exposure("127.0.0.1", 0)
            .expect("the explicitly allowed transport binds");
        let source = net.local_addr().expect("the transport address");
        net.send(&NodeAddr::new(observer_addr.ip().to_string(), observer_addr.port()), b"test");
        let mut buf = [0u8; 16];
        let (size, from) = observer.recv_from(&mut buf).expect("the direct UDP packet arrives");
        assert_eq!(&buf[..size], b"test");
        assert_eq!(from.ip().to_string(), source.host);
        assert_eq!(from.port(), source.port);
    }

    #[test]
    fn dropping_last_udp_owner_joins_workers_and_releases_the_port() {
        let net = Arc::new(UdpNet::bind_allowing_direct_ip_exposure("127.0.0.1", 0)
            .expect("the UDP transport binds"));
        let addr = net.socket.local_addr().expect("the bound socket address");
        let other_owner = Arc::clone(&net);
        drop(net);
        let sender = UdpSocket::bind(("127.0.0.1", 0)).expect("a sender binds");
        sender.send_to(b"still open", addr).expect("a packet is sent");
        assert!(other_owner.poll(Duration::from_secs(5)).is_some(), "another owner keeps the transport alive");
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(other_owner);
            let _ = done.send(());
        });
        finished.recv_timeout(Duration::from_secs(5)).expect("the last drop completes");
        // No sleeps or retry: drop must have joined both threads and released
        // their cloned socket handles before this bind is attempted.
        let rebound = UdpSocket::bind(addr).expect("the socket is released after the last drop");
        rebound.set_read_timeout(Some(Duration::from_secs(5))).expect("a receive deadline");
        sender.send_to(b"rebound", addr).expect("the packet is sent");
        let mut buffer = [0u8; 16];
        let (len, _) = rebound.recv_from(&mut buffer).expect("the new socket receives it");
        assert_eq!(&buffer[..len], b"rebound");
    }

    #[test]
    fn failed_writer_start_stops_and_joins_the_reader() {
        let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("the socket binds");
        let addr = socket.local_addr().expect("the bound address");
        let reader_socket = socket.try_clone().expect("the reader gets a handle");
        let stop = Arc::new(AtomicBool::new(false));
        let reader_stop = Arc::clone(&stop);
        let (finished, observed) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            while !reader_stop.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            drop(reader_socket);
            finished.send(()).expect("the reader finishes");
        });
        let failure = Err(std::io::Error::new(std::io::ErrorKind::Other, "simulated spawn failure"));
        assert!(finish_udp_start(reader, failure, &stop).is_err());
        assert!(stop.load(Ordering::Acquire));
        observed.try_recv().expect("the reader was joined before returning");
        drop(socket);
        let _rebound = UdpSocket::bind(addr).expect("no worker retained the socket");
    }

    #[test]
    fn stopped_udp_writer_does_not_drain_queued_packets() {
        let observer = UdpSocket::bind(("127.0.0.1", 0)).expect("the observer binds");
        observer.set_nonblocking(true).expect("nonblocking receive");
        let target = observer.local_addr().expect("the target address");
        let writer = UdpSocket::bind(("127.0.0.1", 0)).expect("the writer binds");
        let (queue, outbound) = PacketQueue::new(4);
        assert!(queue.push((NodeAddr::new(target.ip().to_string(), target.port()), vec![1, 2, 3])));
        let stop = Arc::new(AtomicBool::new(true));
        udp_writer_loop(writer, outbound, Arc::new(AtomicU64::new(0)), stop);
        let mut buffer = [0u8; 16];
        match observer.recv_from(&mut buffer) {
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!("the stopped writer emitted a queued packet: {other:?}"),
        }
    }

    #[test]
    fn udp_reader_can_stop_even_when_packets_are_arriving() {
        let net = UdpNet::bind_allowing_direct_ip_exposure("127.0.0.1", 0)
            .expect("the UDP transport binds");
        let addr = net.socket.local_addr().expect("the bound address");
        let sender = UdpSocket::bind(("127.0.0.1", 0)).expect("the sender binds");
        sender.send_to(b"ready", addr).expect("a first packet is sent");
        assert!(net.poll(Duration::from_secs(5)).is_some(), "the reader is active");
        let sender_stop = Arc::new(AtomicBool::new(false));
        let signal = Arc::clone(&sender_stop);
        let flood = std::thread::spawn(move || {
            while !signal.load(Ordering::Acquire) {
                if sender.send_to(b"packet", addr).is_err() {
                    break;
                }
            }
        });
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(net);
            let _ = done.send(());
        });
        let result = finished.recv_timeout(Duration::from_secs(5));
        sender_stop.store(true, Ordering::Release);
        flood.join().expect("the sender stops");
        result.expect("shutdown completes while traffic is arriving");
        let _rebound = UdpSocket::bind(addr).expect("the reader released the socket under traffic");
    }

    #[test]
    fn the_transport_counts_the_packets_that_it_could_not_hand_over() {
        // A packet that the transport cannot hand over never reaches the
        // node, so the node cannot count it.  The transport counts it
        // itself, otherwise the sender would believe that the packet left
        // the machine.
        let Ok(net) = UdpNet::bind_allowing_direct_ip_exposure("127.0.0.1", 0) else {
            // A sandbox that does not allow a socket cannot run this test.
            return;
        };
        assert_eq!(net.dropped_packets(), 0, "nothing is lost yet");

        // An address that is not a number cannot be sent to.
        net.send(&NodeAddr::new("not an address", 9), &[1u8; 8]);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while net.dropped_packets() == 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            net.dropped_packets(),
            1,
            "the packet that was lost has to be counted"
        );
    }

    #[test]
    fn the_log_of_the_simulator_is_bounded() {
        // A client that runs the simulator for hours would otherwise
        // collect one record per packet for the whole lifetime of the
        // process.
        let network = SimNetwork::new([9u8; 32]);
        let sender = network.create_node("127.0.0.1");
        let receiver = network.create_node("127.0.0.1");
        let target = receiver.my_addr();
        for _ in 0..(MAX_RECORDED_PACKETS + 100) {
            sender.send(&target, &[1u8; 16]);
        }
        assert!(
            network.log().len() <= MAX_RECORDED_PACKETS,
            "the log holds {} records",
            network.log().len()
        );
        // The counter knows the whole traffic, the log is only a sample.
        assert!(network.recorded_packets() > MAX_RECORDED_PACKETS as u64);
        network.clear_log();
        assert!(network.log().is_empty());
        assert_eq!(network.recorded_packets(), 0);
    }

    #[test]
    fn the_udp_transport_keeps_working() {
        // The bounded queue must not break the transport itself.
        let Ok(net) = UdpNet::bind_allowing_direct_ip_exposure("127.0.0.1", 0) else {
            // A sandbox that does not allow a socket cannot run this test.
            return;
        };
        let target = net.local_addr().expect("the socket has an address");
        let sender = match UdpSocket::bind(("127.0.0.1", 0)) {
            Ok(sender) => sender,
            Err(_) => return,
        };
        let payload = vec![7u8; 64];
        // The socket of the reader has a read timeout: the reader has to
        // survive it, otherwise the node stops receiving packets after the
        // first pause.
        std::thread::sleep(Duration::from_millis(400));
        let _ = sender.send_to(&payload, (target.host.as_str(), target.port));
        let mut received = None;
        for _ in 0..50 {
            if let Some(packet) = net.poll(Duration::from_millis(20)) {
                received = Some(packet);
                break;
            }
        }
        let (_, data) = received.expect("the packet arrived");
        assert_eq!(data, payload);
    }
}
