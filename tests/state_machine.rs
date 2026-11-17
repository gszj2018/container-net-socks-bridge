// Pipes model last-reference lifetime; all I/O is limited to local pipes, socketpairs and temporary pathname sockets.
// No test creates a TUN, opens netlink, installs signal handlers, or changes the caller's network/environment.
use std::collections::VecDeque;
use std::future::{Future, pending};
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use container_net_socks_bridge::common::mapdns::Ipv4Cidr;
use container_net_socks_bridge::common::protocol::codec;
use container_net_socks_bridge::common::protocol::message::{
    AttachTun, ErrorMessage, Hello, MapDnsOffer, Message, Offer, SessionKey, SessionMessage,
};
use container_net_socks_bridge::common::unix::listener::Listener;
use container_net_socks_bridge::common::unix::seqpacket::Seqpacket;
use container_net_socks_bridge::source::config::SourceConfig;
use container_net_socks_bridge::source::lifecycle;
use container_net_socks_bridge::source::network::{Generation, Network};
use container_net_socks_bridge::source::recovery::Jitter;
use container_net_socks_bridge::source::session::{Connector, UnixConnector, interface_token};
use rustix::pipe::{PipeFlags, pipe_with};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{Instant, advance, sleep};
use tokio_util::sync::CancellationToken;
use tracing::instrument::WithSubscriber;

const IO: Duration = Duration::from_secs(1);
type Shared = Arc<Mutex<State>>;

struct Interface {
    reader: OwnedFd,
    token: String,
    deleted: bool,
}

impl Interface {
    fn alive(&self) -> bool {
        if self.deleted {
            return false;
        }
        match rustix::io::read(&self.reader, &mut [0_u8; 1]) {
            Ok(0) => false,
            Err(rustix::io::Errno::AGAIN) => true,
            result => panic!("unexpected pipe lifetime result: {result:?}"),
        }
    }
}

#[derive(Default)]
enum Configure {
    #[default]
    Ready,
    Error(io::Error),
    Steps(Vec<Duration>),
    Pending,
}

#[derive(Default)]
enum Query {
    #[default]
    Actual,
    Error,
    Slow(Duration, bool),
    Pending,
}

#[derive(Default)]
struct State {
    connects: Vec<Instant>,
    connect_delays: VecDeque<Duration>,
    creates: Vec<String>,
    configured: Vec<Offer>,
    queries: Vec<(Instant, String)>,
    interfaces: Vec<Interface>,
    configure: VecDeque<Configure>,
    query: VecDeque<Query>,
    diagnostics: VecDeque<Duration>,
    diagnose_calls: usize,
    create_error: Option<io::Error>,
    configured_steps: usize,
    configure_active: usize,
    configure_cancelled: usize,
    query_active: usize,
    query_cancelled: usize,
    jitter_error: bool,
}

struct Active {
    shared: Shared,
    query: bool,
    completed: bool,
}

impl Drop for Active {
    fn drop(&mut self) {
        if let Ok(mut state) = self.shared.lock() {
            if self.query {
                state.query_active -= 1;
                state.query_cancelled += usize::from(!self.completed);
            } else {
                state.configure_active -= 1;
                state.configure_cancelled += usize::from(!self.completed);
            }
        }
    }
}

struct FakeNetwork(Shared);

impl Network for FakeNetwork {
    async fn create(&mut self, config: &SourceConfig, offer: &Offer, token: String) -> io::Result<Generation> {
        let generation = {
            let mut state = self.0.lock().unwrap();
            state.creates.push(config.tun.name.clone());
            if let Some(error) = state.create_error.take() {
                return Err(error);
            }
            let (reader, writer) = pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK)?;
            let index = 100 + state.interfaces.len() as u32;
            state.interfaces.push(Interface {
                reader,
                token: token.clone(),
                deleted: false,
            });
            Generation {
                name: format!("real{index}"),
                index,
                token,
                fd: Some(writer),
            }
        };
        let plan = {
            let mut state = self.0.lock().unwrap();
            assert!(generation.fd.is_some());
            state.configured.push(offer.clone());
            state.configure_active += 1;
            state.configure.pop_front().unwrap_or_default()
        };
        let mut active = Active {
            shared: self.0.clone(),
            query: false,
            completed: false,
        };
        let result = match plan {
            Configure::Ready => Ok(()),
            Configure::Error(error) => Err(error),
            Configure::Pending => pending().await,
            Configure::Steps(steps) => {
                for duration in steps {
                    sleep(duration).await;
                    self.0.lock().unwrap().configured_steps += 1;
                }
                Ok(())
            }
        };
        active.completed = true;
        result?;
        Ok(generation)
    }

    async fn exists(&mut self, token: &str) -> io::Result<bool> {
        let plan = {
            let mut state = self.0.lock().unwrap();
            state.queries.push((Instant::now(), token.into()));
            state.query_active += 1;
            state.query.pop_front().unwrap_or_default()
        };
        let mut active = Active {
            shared: self.0.clone(),
            query: true,
            completed: false,
        };
        let result = match plan {
            Query::Actual => Ok(self
                .0
                .lock()
                .unwrap()
                .interfaces
                .iter()
                .any(|link| link.token == token && link.alive())),
            Query::Error => Err(io::Error::other("injected query failure")),
            Query::Pending => pending().await,
            Query::Slow(duration, present) => {
                sleep(duration).await;
                Ok(present)
            }
        };
        active.completed = true;
        result
    }

    async fn diagnose(&mut self) {
        let delay = {
            let mut state = self.0.lock().unwrap();
            state.diagnose_calls += 1;
            state.diagnostics.pop_front().unwrap_or_default()
        };
        if !delay.is_zero() {
            sleep(delay).await;
        }
    }
}

struct FakeConnector {
    shared: Shared,
    sockets: mpsc::UnboundedReceiver<io::Result<Seqpacket>>,
}

impl Connector for FakeConnector {
    async fn connect(&mut self, _: &Path) -> io::Result<Seqpacket> {
        let delay = {
            let mut state = self.shared.lock().unwrap();
            state.connects.push(Instant::now());
            state.connect_delays.pop_front().unwrap_or_default()
        };
        let result = match self.sockets.recv().await {
            Some(result) => result,
            None => pending().await,
        };
        if !delay.is_zero() {
            sleep(delay).await;
        }
        result
    }
}

struct MaximumJitter(Shared);

impl Jitter for MaximumJitter {
    fn sample(&mut self) -> io::Result<u64> {
        if self.0.lock().unwrap().jitter_error {
            Err(io::Error::other("injected randomness failure"))
        } else {
            Ok(u64::MAX)
        }
    }
}

struct Harness {
    shared: Shared,
    inputs: mpsc::UnboundedSender<io::Result<Seqpacket>>,
    shutdown: CancellationToken,
    task: Option<JoinHandle<io::Result<()>>>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

impl Harness {
    fn new(config: SourceConfig, state: State) -> Self {
        // Register silent dispatchers so concurrent log captures do not use tracing's single-dispatcher cache path.
        Self::with_dispatch(
            config,
            state,
            tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()),
        )
    }

    fn with_dispatch(config: SourceConfig, state: State, dispatch: tracing::Dispatch) -> Self {
        let session_name = config.session.default_name.clone();
        Self::with_name(config, state, session_name, dispatch)
    }

    fn with_name(config: SourceConfig, state: State, session_name: String, dispatch: tracing::Dispatch) -> Self {
        let shared = Arc::new(Mutex::new(state));
        let (inputs, sockets) = mpsc::unbounded_channel();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let mut network = FakeNetwork(shared.clone());
        let mut connector = FakeConnector {
            shared: shared.clone(),
            sockets,
        };
        let mut jitter = MaximumJitter(shared.clone());
        let task = tokio::spawn(
            async move {
                lifecycle::run(
                    &config,
                    &session_name,
                    &mut network,
                    &mut connector,
                    &mut jitter,
                    stop,
                )
                .await
            }
            .with_subscriber(dispatch),
        );
        Self {
            shared,
            inputs,
            shutdown,
            task: Some(task),
        }
    }

    fn connect(&self) -> Seqpacket {
        let (source, sink) = Seqpacket::pair().unwrap();
        self.inputs.send(Ok(source)).unwrap();
        sink
    }

    async fn finish(mut self) -> io::Result<()> {
        self.shutdown.cancel();
        pump().await;
        tick(100).await;
        self.task.as_mut().unwrap().await.unwrap()
    }
}

fn config() -> SourceConfig {
    let mut config = SourceConfig::default();
    config.tun.name = "tun%d".into();
    config.control.connect_timeout_ms = 10;
    config.control.handshake_timeout_ms = 30;
    config.control.pong_timeout_ms = 30;
    config.network.configure_timeout_ms = 20;
    config.recovery.initial_backoff_ms = 5;
    config.recovery.max_backoff_ms = 20;
    config.recovery.rejection_backoff_ms = 40;
    config.recovery.stable_reset_ms = 60;
    config.monitor.poll_interval_ms = 10;
    config.shutdown.stop_timeout_ms = 25;
    config
}

fn fill_send_queue(socket: &impl AsFd) -> usize {
    let mut queued = 0;
    loop {
        match rustix::net::send(socket.as_fd(), &[0_u8; 128], rustix::net::SendFlags::NOSIGNAL) {
            Ok(128) => queued += 1,
            Err(rustix::io::Errno::AGAIN) => break,
            other => panic!("unexpected queue fill result: {other:?}"),
        }
    }
    assert!(queued > 0);
    queued
}

async fn pump() {
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
}

async fn tick(ms: u64) {
    advance(Duration::from_millis(ms)).await;
    pump().await;
}

// Keep the paused clock from auto-advancing while already-queued local I/O readiness is being dispatched.
async fn ready<F: Future>(future: F) -> F::Output {
    let future = tokio::time::timeout(IO, future);
    tokio::pin!(future);
    for _ in 0..2048 {
        tokio::select! {
            biased;
            result = &mut future => return result.expect("local I/O timed out"),
            _ = tokio::task::yield_now() => (),
        }
    }
    panic!("local I/O did not become ready without advancing time");
}

async fn send(peer: &Seqpacket, message: Message) {
    ready(peer.send_message(&message, None)).await.unwrap();
    pump().await;
}

async fn packet(peer: &Seqpacket) -> (Message, Option<OwnedFd>) {
    ready(peer.receive_message()).await.unwrap()
}

async fn hello(peer: &Seqpacket) -> Hello {
    let (Message::Hello(hello), None) = packet(peer).await else {
        panic!("expected HELLO")
    };
    hello
}

fn offer(sequence: u64, session_id: u64) -> Offer {
    let pool: Ipv4Cidr = "100.64.0.0/10".parse().unwrap();
    let selected = pool.select_subnet(14, sequence).unwrap();
    Offer {
        session: SessionKey {
            sink_epoch: [7; 16],
            session_id,
        },
        mapdns: MapDnsOffer {
            address: "198.18.0.2".into(),
            port: 53,
            pool_cidr: pool.to_string(),
            subnet_prefix_len: 14,
            cache_size: 10000,
            slot: selected.slot,
            active_cidr: selected.subnet.to_string(),
        },
        heartbeat_interval_ms: 10,
        lease_timeout_ms: 30,
    }
}

async fn offered(peer: &Seqpacket) -> Offer {
    let hello = hello(peer).await;
    let offer = offer(hello.attach_seq, hello.attach_seq + 1);
    send(peer, Message::Offer(offer.clone())).await;
    offer
}

async fn handoff(peer: &Seqpacket) -> (Offer, OwnedFd) {
    let offer = offered(peer).await;
    let (Message::AttachTun(attach), Some(fd)) = packet(peer).await else {
        panic!("expected ATTACH_TUN and FD")
    };
    assert_eq!(attach.session, offer.session);
    assert_eq!(attach.interface, "real100");
    assert_eq!(attach.ifindex, 100);
    assert_eq!(attach.token, interface_token(&offer.session));
    send(
        peer,
        Message::Attached(SessionMessage {
            session: offer.session.clone(),
        }),
    )
    .await;
    (offer, fd)
}

async fn pong(peer: &Seqpacket, offer: &Offer) {
    let (Message::Ping(ping), None) = packet(peer).await else {
        panic!("expected PING")
    };
    assert_eq!(ping.session, offer.session);
    send(peer, Message::Pong(ping)).await;
}

#[tokio::test(start_paused = true)]
async fn handoff_closes_local_fd_and_healthy_control_does_not_probe_a_deleted_interface() {
    let h = Harness::new(config(), State::default());
    let peer = h.connect();
    let offer = offered(&peer).await;
    let (Message::AttachTun(attach), Some(fd)) = packet(&peer).await else {
        panic!("expected ATTACH_TUN")
    };
    assert_eq!(attach.interface, "real100");
    assert_eq!(attach.token, interface_token(&offer.session));
    drop(fd);
    assert!(
        h.shared.lock().unwrap().interfaces[0].alive(),
        "Source must retain FD before ATTACHED"
    );
    send(
        &peer,
        Message::Attached(SessionMessage {
            session: offer.session.clone(),
        }),
    )
    .await;
    assert!(
        !h.shared.lock().unwrap().interfaces[0].alive(),
        "ATTACHED must close Source's last FD"
    );
    for _ in 0..5 {
        tick(10).await;
        pong(&peer, &offer).await;
    }
    assert!(h.shared.lock().unwrap().queries.is_empty());
    assert_eq!(h.shared.lock().unwrap().creates.len(), 1);
    h.finish().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn ack_loss_waits_for_the_remote_last_reference_before_a_new_connection() {
    let h = Harness::new(config(), State::default());
    let peer = h.connect();
    offered(&peer).await;
    let (_, fd) = packet(&peer).await;
    let fd = fd.unwrap();
    drop(peer);
    pump().await;
    assert_eq!(
        h.shared.lock().unwrap().queries.len(),
        1,
        "query immediately after failure"
    );
    tick(100).await;
    assert_eq!(h.shared.lock().unwrap().connects.len(), 1);
    assert_eq!(h.shared.lock().unwrap().creates.len(), 1);
    drop(fd);
    tick(10).await;
    tick(5).await;
    let peer = h.connect();
    assert_eq!(hello(&peer).await.attach_seq, 1);
    h.finish().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn unread_attach_queue_keeps_the_gate_closed_after_ack_timeout() {
    let h = Harness::new(config(), State::default());
    let peer = h.connect();
    offered(&peer).await;
    pump().await;
    tick(30).await;
    assert_eq!(h.shared.lock().unwrap().queries.len(), 1);
    assert!(
        h.shared.lock().unwrap().interfaces[0].alive(),
        "unread SCM_RIGHTS holds a reference"
    );
    tick(50).await;
    assert_eq!(h.shared.lock().unwrap().connects.len(), 1);
    drop(peer);
    tick(10).await;
    assert!(!h.shared.lock().unwrap().interfaces[0].alive());
    tick(5).await;
    let peer = h.connect();
    assert_eq!(hello(&peer).await.attach_seq, 1);
    h.finish().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn configuration_failure_closes_local_fd_and_queries_before_retrying() {
    for kind in [io::ErrorKind::AlreadyExists, io::ErrorKind::Other] {
        let state = State {
            configure: VecDeque::from([Configure::Error(io::Error::from(kind))]),
            ..State::default()
        };
        let h = Harness::new(config(), state);
        let peer = h.connect();
        let offer = offered(&peer).await;
        pump().await;
        {
            let state = h.shared.lock().unwrap();
            assert!(!state.interfaces[0].alive());
            assert_eq!(state.queries.len(), 1);
            assert_eq!(state.queries[0].1, interface_token(&offer.session));
            assert_eq!(state.connects.len(), 1);
        }
        assert!(ready(peer.receive_message()).await.is_err());
        tick(5).await;
        let peer = h.connect();
        assert_eq!(hello(&peer).await.attach_seq, 1);
        h.finish().await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn queued_control_failure_uses_the_offer_token_gate_before_creation_can_start() {
    let h = Harness::new(config(), State::default());
    let peer = h.connect();
    let request = hello(&peer).await;
    let offer = offer(request.attach_seq, 81);
    // Enqueue both packets synchronously so control failure is ready before the network future is polled.
    for message in [
        Message::Offer(offer.clone()),
        Message::Error(ErrorMessage {
            session: Some(offer.session.clone()),
            code: "FAILED".into(),
            message: "session ended before TUN creation".into(),
        }),
    ] {
        let bytes = codec::encode(&message).unwrap();
        assert_eq!(
            rustix::net::send(&peer, &bytes, rustix::net::SendFlags::NOSIGNAL).unwrap(),
            bytes.len()
        );
    }
    pump().await;
    assert!(ready(peer.receive_message()).await.is_err());
    {
        let state = h.shared.lock().unwrap();
        assert!(state.creates.is_empty());
        assert_eq!(state.queries.len(), 1);
        assert_eq!(state.queries[0].1, interface_token(&offer.session));
        assert_eq!(state.connects.len(), 1);
    }
    tick(45).await;
    let peer = h.connect();
    assert_eq!(hello(&peer).await.attach_seq, 1);
    h.finish().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn network_configuration_uses_one_total_deadline_and_cancels_inflight_work() {
    let state = State {
        configure: VecDeque::from([Configure::Steps(vec![Duration::from_millis(12); 2])]),
        ..State::default()
    };
    let h = Harness::new(config(), state);
    let peer = h.connect();
    offered(&peer).await;
    tick(12).await;
    assert_eq!(h.shared.lock().unwrap().configured_steps, 1);
    tick(8).await;
    {
        let state = h.shared.lock().unwrap();
        assert_eq!(state.configure_cancelled, 1);
        assert_eq!(state.configure_active, 0);
        assert_eq!(state.configured_steps, 1);
        assert_eq!(state.queries.len(), 1);
        assert!(!state.interfaces[0].alive());
    }
    h.finish().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn eof_during_configuration_cancels_work_and_starts_the_gate_immediately() {
    let state = State {
        configure: VecDeque::from([Configure::Pending]),
        ..State::default()
    };
    let h = Harness::new(config(), state);
    let peer = h.connect();
    let offer = offered(&peer).await;
    assert_eq!(h.shared.lock().unwrap().configure_active, 1);
    drop(peer);
    pump().await;
    let state = h.shared.clone();
    {
        let state = state.lock().unwrap();
        assert_eq!(state.configure_cancelled, 1);
        assert_eq!(state.queries.len(), 1);
        assert_eq!(state.queries[0].1, interface_token(&offer.session));
        assert!(!state.interfaces[0].alive());
    }
    h.finish().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn missing_pong_closes_control_before_querying_the_old_token() {
    let h = Harness::new(config(), State::default());
    let peer = h.connect();
    let (_, fd) = handoff(&peer).await;
    let started = Instant::now();
    for _ in 0..2 {
        tick(10).await;
        let (Message::Ping(_), None) = packet(&peer).await else {
            panic!("expected PING")
        };
    }
    tick(9).await;
    assert!(h.shared.lock().unwrap().queries.is_empty());
    tick(1).await;
    {
        let state = h.shared.lock().unwrap();
        assert_eq!(state.queries[0].0 - started, Duration::from_millis(30));
        assert_eq!(state.connects.len(), 1);
        assert!(state.interfaces[0].alive());
    }
    assert!(
        ready(peer.receive_message()).await.is_err(),
        "PONG expiry must close control before polling"
    );
    drop(fd);
    h.finish().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn only_valid_current_session_pong_extends_control_lifetime() {
    let h = Harness::new(config(), State::default());
    let peer = h.connect();
    let (offer, fd) = handoff(&peer).await;
    tick(20).await;
    pong(&peer, &offer).await;
    tick(20).await;
    assert!(
        h.shared.lock().unwrap().queries.is_empty(),
        "PONG extends beyond the original deadline"
    );
    let (Message::Ping(_), None) = packet(&peer).await else {
        panic!("expected PING")
    };
    tick(10).await;
    assert_eq!(h.shared.lock().unwrap().queries.len(), 1);
    assert_eq!(h.shared.lock().unwrap().connects.len(), 1);
    drop(fd);
    h.finish().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn error_stopped_and_mismatched_messages_end_control_but_not_the_token_gate() {
    for case in 0..5 {
        let h = Harness::new(config(), State::default());
        let peer = h.connect();
        let (offer, fd) = handoff(&peer).await;
        let mut other = offer.session.clone();
        other.session_id += 10;
        let terminal = match case {
            0 => Message::Error(ErrorMessage {
                session: Some(offer.session.clone()),
                code: "WORKER_FAILED".into(),
                message: "worker exited".into(),
            }),
            1 => Message::Stopped(SessionMessage {
                session: offer.session.clone(),
            }),
            2 => Message::Pong(SessionMessage { session: other }),
            3 => Message::Error(ErrorMessage {
                session: Some(other),
                code: "BUSY".into(),
                message: "wrong session".into(),
            }),
            _ => Message::Attached(SessionMessage {
                session: offer.session.clone(),
            }),
        };
        send(&peer, terminal).await;
        assert!(ready(peer.receive_message()).await.is_err());
        assert_eq!(h.shared.lock().unwrap().queries.len(), 1);
        tick(50).await;
        assert_eq!(h.shared.lock().unwrap().connects.len(), 1);
        assert_eq!(h.shared.lock().unwrap().creates.len(), 1);
        drop(fd);
        h.finish().await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn heartbeat_write_failure_ends_control_without_waiting_for_pong_timeout() {
    let h = Harness::new(config(), State::default());
    let peer = h.connect();
    let (_, fd) = handoff(&peer).await;
    rustix::net::shutdown(peer.as_fd(), rustix::net::Shutdown::Read).unwrap();
    tick(10).await;
    assert_eq!(h.shared.lock().unwrap().queries.len(), 1);
    assert_eq!(h.shared.lock().unwrap().connects.len(), 1);
    drop(fd);
    h.finish().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn pong_traffic_cannot_reset_a_blocked_heartbeat_send_deadline() {
    let mut cfg = config();
    cfg.recovery.stable_reset_ms = 100;
    let h = Harness::new(cfg, State::default());
    let (source, peer) = Seqpacket::pair().unwrap();
    rustix::net::sockopt::set_socket_send_buffer_size(source.as_fd(), 1024).unwrap();
    h.inputs.send(Ok(source)).unwrap();
    let hello = hello(&peer).await;
    let mut offer = offer(hello.attach_seq, 91);
    offer.heartbeat_interval_ms = 1;
    offer.lease_timeout_ms = 3;
    send(&peer, Message::Offer(offer.clone())).await;
    let (_, fd) = packet(&peer).await;
    send(
        &peer,
        Message::Attached(SessionMessage {
            session: offer.session.clone(),
        }),
    )
    .await;
    let mut last_pong = Instant::now();
    for _ in 0..40 {
        tick(2).await;
        if !h.shared.lock().unwrap().queries.is_empty() {
            break;
        }
        send(
            &peer,
            Message::Pong(SessionMessage {
                session: offer.session.clone(),
            }),
        )
        .await;
        last_pong = Instant::now();
    }
    let first_query = h
        .shared
        .lock()
        .unwrap()
        .queries
        .first()
        .cloned()
        .expect("blocked send must time out");
    assert!(
        first_query.0 - last_pong < Duration::from_millis(30),
        "PONG expiry must not explain this failure"
    );
    assert_eq!(h.shared.lock().unwrap().connects.len(), 1);
    drop(fd);
    h.finish().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn query_errors_and_timeouts_retry_without_connecting_and_wait_after_completion() {
    let state = State {
        query: VecDeque::from([
            Query::Error,
            Query::Pending,
            Query::Slow(Duration::from_millis(15), true),
            Query::Actual,
        ]),
        ..State::default()
    };
    let h = Harness::new(config(), state);
    let peer = h.connect();
    let (_, fd) = handoff(&peer).await;
    drop(peer);
    pump().await;
    let start = h.shared.lock().unwrap().queries[0].0;
    tick(10).await;
    assert_eq!(h.shared.lock().unwrap().query_active, 1);
    tick(20).await;
    assert_eq!(h.shared.lock().unwrap().query_cancelled, 1);
    tick(9).await;
    assert_eq!(h.shared.lock().unwrap().queries.len(), 2);
    tick(1).await;
    assert_eq!(h.shared.lock().unwrap().queries.len(), 3);
    tick(15).await;
    tick(9).await;
    assert_eq!(h.shared.lock().unwrap().queries.len(), 3);
    tick(1).await;
    {
        let state = h.shared.lock().unwrap();
        assert_eq!(state.queries[1].0 - start, Duration::from_millis(10));
        assert_eq!(state.queries[2].0 - start, Duration::from_millis(40));
        assert_eq!(state.queries[3].0 - start, Duration::from_millis(65));
        assert_eq!(state.connects.len(), 1);
    }
    drop(fd);
    tick(10).await;
    tick(5).await;
    let peer = h.connect();
    assert_eq!(hello(&peer).await.attach_seq, 1);
    h.finish().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn deletion_before_attached_is_only_checked_after_control_ends_and_new_offer_rotates_subnet() {
    let h = Harness::new(config(), State::default());
    let peer = h.connect();
    let first = offered(&peer).await;
    let (_, fd) = packet(&peer).await;
    h.shared.lock().unwrap().interfaces[0].deleted = true;
    send(
        &peer,
        Message::Attached(SessionMessage {
            session: first.session.clone(),
        }),
    )
    .await;
    tick(10).await;
    pong(&peer, &first).await;
    assert!(h.shared.lock().unwrap().queries.is_empty());
    drop(peer);
    drop(fd);
    pump().await;
    assert_eq!(
        h.shared.lock().unwrap().queries.len(),
        1,
        "first query may already find no token"
    );
    tick(5).await;
    let peer = h.connect();
    let second = offered(&peer).await;
    let (Message::AttachTun(attach), Some(fd)) = packet(&peer).await else {
        panic!("expected new handoff")
    };
    assert_eq!(attach.ifindex, 101);
    assert_eq!(attach.interface, "real101");
    assert_eq!(attach.session, second.session);
    assert_ne!(attach.token, interface_token(&first.session));
    assert_ne!(second.mapdns.active_cidr, first.mapdns.active_cidr);
    assert_eq!(h.shared.lock().unwrap().configured[1], second);
    send(
        &peer,
        Message::Attached(SessionMessage {
            session: second.session,
        }),
    )
    .await;
    drop(fd);
    h.finish().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn invalid_offer_never_creates_a_tun_and_a_later_connection_consumes_the_next_sequence() {
    let h = Harness::new(config(), State::default());
    let peer = h.connect();
    assert_eq!(hello(&peer).await.attach_seq, 0);
    send(&peer, Message::Offer(offer(1, 99))).await;
    assert!(ready(peer.receive_message()).await.is_err());
    assert!(h.shared.lock().unwrap().creates.is_empty());
    tick(44).await;
    assert_eq!(h.shared.lock().unwrap().connects.len(), 1);
    tick(1).await;
    let peer = h.connect();
    assert_eq!(hello(&peer).await.attach_seq, 1);
    send(&peer, Message::Offer(offer(1, 123))).await;
    let (_, fd) = packet(&peer).await;
    assert_eq!(h.shared.lock().unwrap().creates.len(), 1);
    drop(fd);
    h.finish().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn network_fatal_errors_preserve_the_original_error_and_close_local_resources() {
    for during_configuration in [false, true] {
        for error in [
            io::Error::from_raw_os_error(rustix::io::Errno::ACCESS.raw_os_error()),
            io::Error::from_raw_os_error(rustix::io::Errno::INVAL.raw_os_error()),
            io::Error::from_raw_os_error(rustix::io::Errno::NOENT.raw_os_error()),
            io::Error::new(io::ErrorKind::Unsupported, "injected unsupported network operation"),
            io::Error::from_raw_os_error(rustix::io::Errno::NODEV.raw_os_error()),
            io::Error::from_raw_os_error(rustix::io::Errno::NXIO.raw_os_error()),
        ] {
            let kind = error.kind();
            let errno = error.raw_os_error();
            let message = error.to_string();
            let mut state = State::default();
            if during_configuration {
                state.configure.push_back(Configure::Error(error));
            } else {
                state.create_error = Some(error);
            }
            let h = Harness::new(config(), state);
            let peer = h.connect();
            offered(&peer).await;
            let state = h.shared.clone();
            assert!(ready(peer.receive_message()).await.is_err());
            let error = h.finish().await.unwrap_err();
            assert_eq!(error.kind(), kind);
            assert_eq!(error.raw_os_error(), errno);
            assert_eq!(error.to_string(), message);
            let state = state.lock().unwrap();
            assert_eq!(state.creates.len(), 1);
            assert_eq!(state.configured.len(), usize::from(during_configuration));
            assert_eq!(state.interfaces.len(), usize::from(during_configuration));
            assert!(state.interfaces.iter().all(|interface| !interface.alive()));
            assert!(state.queries.is_empty());
            assert_eq!(state.connects.len(), 1);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn missing_sink_and_connect_timeouts_never_create_tuns_or_consume_sequence() {
    let h = Harness::new(config(), State::default());
    h.inputs.send(Err(io::Error::from(io::ErrorKind::NotFound))).unwrap();
    pump().await;
    tick(5).await;
    tick(10).await;
    tick(10).await;
    assert!(h.shared.lock().unwrap().creates.is_empty());
    let peer = h.connect();
    assert_eq!(hello(&peer).await.attach_seq, 0);
    h.finish().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn permission_unsupported_and_peer_rejections_receive_the_extra_backoff() {
    for case in 0..4 {
        let h = Harness::new(config(), State::default());
        if case < 2 {
            let kind = if case == 0 {
                io::ErrorKind::PermissionDenied
            } else {
                io::ErrorKind::Unsupported
            };
            h.inputs.send(Err(io::Error::from(kind))).unwrap();
            pump().await;
        } else {
            let peer = h.connect();
            hello(&peer).await;
            if case == 2 {
                send(
                    &peer,
                    Message::Error(ErrorMessage {
                        session: None,
                        code: "BUSY".into(),
                        message: "full".into(),
                    }),
                )
                .await;
            } else {
                let mut packet = codec::encode(&Message::Offer(offer(0, 1))).unwrap();
                packet[4..6].copy_from_slice(&2_u16.to_be_bytes());
                ready(peer.send(&packet, None)).await.unwrap();
                pump().await;
            }
            assert!(ready(peer.receive_message()).await.is_err());
        }
        tick(44).await;
        assert_eq!(h.shared.lock().unwrap().connects.len(), 1);
        tick(1).await;
        let peer = h.connect();
        assert_eq!(hello(&peer).await.attach_seq, u64::from(case >= 2));
        assert!(h.shared.lock().unwrap().creates.is_empty());
        h.finish().await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn hello_send_and_offer_wait_share_one_handshake_deadline() {
    let h = Harness::new(config(), State::default());
    let (source, peer) = Seqpacket::pair().unwrap();
    rustix::net::sockopt::set_socket_send_buffer_size(source.as_fd(), 1024).unwrap();
    let queued = fill_send_queue(&source);
    h.inputs.send(Ok(source)).unwrap();
    pump().await;
    tick(15).await;
    for _ in 0..queued {
        ready(peer.receive()).await.unwrap();
    }
    assert_eq!(hello(&peer).await.attach_seq, 0);
    tick(14).await;
    assert_eq!(h.shared.lock().unwrap().connects.len(), 1);
    tick(1).await;
    assert!(ready(peer.receive_message()).await.is_err());
    assert!(h.shared.lock().unwrap().creates.is_empty());
    tick(5).await;
    let peer = h.connect();
    assert_eq!(hello(&peer).await.attach_seq, 1);
    h.finish().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn attach_send_and_confirmation_wait_share_one_handshake_deadline() {
    let h = Harness::new(config(), State::default());
    let (source, peer) = Seqpacket::pair().unwrap();
    rustix::net::sockopt::set_socket_send_buffer_size(source.as_fd(), 1024).unwrap();
    let control = rustix::io::dup(source.as_fd()).unwrap();
    h.inputs.send(Ok(source)).unwrap();
    let request = hello(&peer).await;
    let queued = fill_send_queue(&control);
    drop(control);
    let offer = offer(request.attach_seq, 92);
    send(&peer, Message::Offer(offer.clone())).await;
    assert!(h.shared.lock().unwrap().interfaces[0].alive());
    tick(15).await;
    for _ in 0..queued {
        ready(peer.receive()).await.unwrap();
    }
    let (Message::AttachTun(attach), Some(fd)) = packet(&peer).await else {
        panic!("expected ATTACH_TUN after the send queue drains")
    };
    assert_eq!(attach.session, offer.session);
    tick(14).await;
    assert!(h.shared.lock().unwrap().queries.is_empty());
    tick(1).await;
    assert!(ready(peer.receive_message()).await.is_err());
    assert_eq!(h.shared.lock().unwrap().queries.len(), 1);
    assert_eq!(h.shared.lock().unwrap().connects.len(), 1);
    assert!(h.shared.lock().unwrap().interfaces[0].alive());
    drop(fd);
    tick(10).await;
    tick(5).await;
    let peer = h.connect();
    assert_eq!(hello(&peer).await.attach_seq, 1);
    h.finish().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn mismatched_attached_never_confirms_handoff_and_retains_the_old_token_gate() {
    let h = Harness::new(config(), State::default());
    let peer = h.connect();
    let mut offer = offered(&peer).await;
    let (_, fd) = packet(&peer).await;
    offer.session.session_id += 1;
    send(&peer, Message::Attached(SessionMessage { session: offer.session })).await;
    assert!(ready(peer.receive_message()).await.is_err());
    assert_eq!(h.shared.lock().unwrap().queries.len(), 1);
    tick(50).await;
    assert_eq!(h.shared.lock().unwrap().connects.len(), 1);
    drop(fd);
    h.finish().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn malformed_or_unexpected_inbound_rights_close_all_local_and_received_references() {
    for running in [false, true] {
        let h = Harness::new(config(), State::default());
        let peer = h.connect();
        let held = if running {
            Some(handoff(&peer).await.1)
        } else {
            hello(&peer).await;
            None
        };
        let (reader, writer) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap();
        let attach = Message::AttachTun(AttachTun {
            session: SessionKey {
                sink_epoch: [8; 16],
                session_id: 8,
            },
            interface: "foreign0".into(),
            ifindex: 9,
            token: "foreign".into(),
        });
        let mut bytes = codec::encode(&attach).unwrap();
        if !running {
            bytes[0] = 0;
        }
        ready(peer.send(&bytes, Some(writer.as_fd()))).await.unwrap();
        drop(writer);
        pump().await;
        assert!(ready(peer.receive_message()).await.is_err());
        assert_eq!(rustix::io::read(&reader, &mut [0_u8; 1]).unwrap(), 0);
        if running {
            assert_eq!(h.shared.lock().unwrap().queries.len(), 1);
            assert_eq!(h.shared.lock().unwrap().connects.len(), 1);
        } else {
            assert!(h.shared.lock().unwrap().creates.is_empty());
        }
        drop(held);
        h.finish().await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn backoff_resets_after_stable_control_but_not_after_a_short_handoff() {
    for stable in [false, true] {
        let h = Harness::new(config(), State::default());
        for _ in 0..2 {
            h.inputs
                .send(Err(io::Error::from(io::ErrorKind::ConnectionRefused)))
                .unwrap();
        }
        pump().await;
        tick(5).await;
        tick(10).await;
        let peer = h.connect();
        let (offer, fd) = handoff(&peer).await;
        for _ in 0..if stable { 6 } else { 1 } {
            tick(10).await;
            pong(&peer, &offer).await;
        }
        drop(fd);
        drop(peer);
        pump().await;
        let ended = Instant::now();
        let expected = if stable { 5 } else { 20 };
        tick(expected - 1).await;
        assert_eq!(h.shared.lock().unwrap().connects.len(), 3);
        tick(1).await;
        let peer = h.connect();
        assert_eq!(hello(&peer).await.attach_seq, 1, "stability must not reset attach_seq");
        assert_eq!(
            h.shared.lock().unwrap().connects[3] - ended,
            Duration::from_millis(expected)
        );
        h.finish().await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn reconnected_sessions_use_the_current_offer_for_configuration_handoff_and_heartbeats() {
    let h = Harness::new(config(), State::default());
    for generation in 0..2 {
        let peer = h.connect();
        let hello = hello(&peer).await;
        assert_eq!(hello.attach_seq, generation);
        let mut offer = offer(0, 44 + generation);
        offer.session.sink_epoch = [generation as u8; 16];
        offer.mapdns.subnet_prefix_len = 10;
        if generation == 1 {
            offer.mapdns.address = "198.18.0.3".into();
            offer.mapdns.port = 5353;
            offer.mapdns.pool_cidr = "172.20.0.0/14".into();
            offer.mapdns.subnet_prefix_len = 14;
            offer.mapdns.cache_size = 8192;
        }
        offer.mapdns.active_cidr = offer.mapdns.pool_cidr.clone();
        offer.heartbeat_interval_ms = 10 - generation * 5;
        offer.lease_timeout_ms = offer.heartbeat_interval_ms * 3;
        send(&peer, Message::Offer(offer.clone())).await;
        let (Message::AttachTun(attach), Some(fd)) = packet(&peer).await else {
            panic!("expected handoff")
        };
        assert_eq!(attach.session, offer.session);
        assert_eq!(attach.token, interface_token(&offer.session));
        assert_eq!(h.shared.lock().unwrap().configured[generation as usize], offer);
        send(
            &peer,
            Message::Attached(SessionMessage {
                session: offer.session.clone(),
            }),
        )
        .await;
        tick(offer.heartbeat_interval_ms).await;
        pong(&peer, &offer).await;
        drop(peer);
        drop(fd);
        pump().await;
        if generation == 0 {
            tick(5).await;
        }
    }
    assert_eq!(h.shared.lock().unwrap().creates.len(), 2);
    h.finish().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn shutdown_before_start_during_connect_negotiation_or_backoff_does_not_create_or_retry() {
    for phase in 0..4 {
        let h = Harness::new(config(), State::default());
        let peer = match phase {
            0 => {
                h.shutdown.cancel();
                None
            }
            1 => {
                pump().await;
                None
            }
            2 => {
                let peer = h.connect();
                hello(&peer).await;
                Some(peer)
            }
            _ => {
                h.inputs
                    .send(Err(io::Error::from(io::ErrorKind::ConnectionRefused)))
                    .unwrap();
                pump().await;
                None
            }
        };
        let state = h.shared.clone();
        let before = state.lock().unwrap().connects.len();
        h.finish().await.unwrap();
        assert_eq!(state.lock().unwrap().connects.len(), before);
        assert!(state.lock().unwrap().creates.is_empty());
        if let Some(peer) = peer {
            assert!(ready(peer.receive_message()).await.is_err());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn shutdown_during_configuration_closes_fd_before_stop_and_cancels_configuration() {
    let state = State {
        configure: VecDeque::from([Configure::Pending]),
        ..State::default()
    };
    let h = Harness::new(config(), state);
    let peer = h.connect();
    let offer = offered(&peer).await;
    h.shutdown.cancel();
    let (Message::Stop(stop), None) = packet(&peer).await else {
        panic!("expected STOP")
    };
    assert_eq!(stop.session, offer.session);
    assert!(!h.shared.lock().unwrap().interfaces[0].alive());
    assert_eq!(h.shared.lock().unwrap().configure_cancelled, 1);
    send(&peer, Message::Stopped(stop)).await;
    let state = h.shared.clone();
    h.finish().await.unwrap();
    assert!(state.lock().unwrap().queries.is_empty());
    assert_eq!(state.lock().unwrap().connects.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn shutdown_while_attaching_closes_local_fd_and_accepts_queued_attached_before_stopped() {
    let h = Harness::new(config(), State::default());
    let peer = h.connect();
    let offer = offered(&peer).await;
    let (_, fd) = packet(&peer).await;
    h.shutdown.cancel();
    let (Message::Stop(stop), None) = packet(&peer).await else {
        panic!("expected STOP")
    };
    assert_eq!(stop.session, offer.session);
    drop(fd);
    assert!(!h.shared.lock().unwrap().interfaces[0].alive());
    send(
        &peer,
        Message::Attached(SessionMessage {
            session: offer.session.clone(),
        }),
    )
    .await;
    send(&peer, Message::Stopped(stop)).await;
    let state = h.shared.clone();
    h.finish().await.unwrap();
    assert!(state.lock().unwrap().queries.is_empty());
    assert_eq!(state.lock().unwrap().creates.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn shutdown_has_one_absolute_deadline_despite_pong_traffic() {
    let h = Harness::new(config(), State::default());
    let peer = h.connect();
    let (offer, fd) = handoff(&peer).await;
    h.shutdown.cancel();
    let (Message::Stop(stop), None) = packet(&peer).await else {
        panic!("expected STOP")
    };
    assert_eq!(stop.session, offer.session);
    for _ in 0..4 {
        tick(5).await;
        send(
            &peer,
            Message::Pong(SessionMessage {
                session: offer.session.clone(),
            }),
        )
        .await;
        assert!(!h.task.as_ref().unwrap().is_finished());
    }
    tick(5).await;
    assert!(h.task.as_ref().unwrap().is_finished());
    assert!(ready(peer.receive_message()).await.is_err());
    assert!(
        h.shared.lock().unwrap().interfaces[0].alive(),
        "Source exits without forcing remote references closed"
    );
    let state = h.shared.clone();
    h.finish().await.unwrap();
    assert!(state.lock().unwrap().queries.is_empty());
    assert_eq!(state.lock().unwrap().connects.len(), 1);
    drop(fd);
}

#[tokio::test(start_paused = true)]
async fn shutdown_send_backpressure_and_stopped_wait_share_one_deadline() {
    let h = Harness::new(config(), State::default());
    let (source, peer) = Seqpacket::pair().unwrap();
    rustix::net::sockopt::set_socket_send_buffer_size(source.as_fd(), 1024).unwrap();
    let control = rustix::io::dup(source.as_fd()).unwrap();
    h.inputs.send(Ok(source)).unwrap();
    let (offer, fd) = handoff(&peer).await;
    let queued = fill_send_queue(&control);
    drop(control);
    h.shutdown.cancel();
    pump().await;
    tick(10).await;
    for _ in 0..queued {
        ready(peer.receive()).await.unwrap();
    }
    let (Message::Stop(stop), None) = packet(&peer).await else {
        panic!("expected STOP after the send queue drains")
    };
    assert_eq!(stop.session, offer.session);
    tick(14).await;
    assert!(!h.task.as_ref().unwrap().is_finished());
    tick(1).await;
    assert!(h.task.as_ref().unwrap().is_finished());
    assert!(ready(peer.receive_message()).await.is_err());
    assert!(h.shared.lock().unwrap().interfaces[0].alive());
    let state = h.shared.clone();
    h.finish().await.unwrap();
    assert!(state.lock().unwrap().queries.is_empty());
    assert_eq!(state.lock().unwrap().connects.len(), 1);
    drop(fd);
}

#[tokio::test(start_paused = true)]
async fn shutdown_during_query_or_poll_delay_cancels_work_and_never_recovers() {
    for query in [Query::Actual, Query::Pending] {
        let pending_query = matches!(query, Query::Pending);
        let h = Harness::new(
            config(),
            State {
                query: VecDeque::from([query]),
                ..State::default()
            },
        );
        let peer = h.connect();
        let (_, fd) = handoff(&peer).await;
        drop(peer);
        pump().await;
        assert_eq!(h.shared.lock().unwrap().queries.len(), 1);
        let state = h.shared.clone();
        h.finish().await.unwrap();
        let state = state.lock().unwrap();
        assert_eq!(state.query_active, 0);
        assert_eq!(state.query_cancelled, usize::from(pending_query));
        assert_eq!(state.queries.len(), 1);
        assert_eq!(state.connects.len(), 1);
        drop(fd);
    }
}

#[tokio::test(start_paused = true)]
async fn startup_diagnostic_timeout_is_warning_only() {
    let h = Harness::new(
        config(),
        State {
            diagnostics: VecDeque::from([Duration::from_secs(1)]),
            ..State::default()
        },
    );
    let peer = h.connect();
    pump().await;
    tick(19).await;
    assert!(h.shared.lock().unwrap().connects.is_empty());
    tick(1).await;
    let offer = offered(&peer).await;
    let (Message::AttachTun(_), Some(fd)) = packet(&peer).await else {
        panic!("expected handoff after startup diagnostic timeout")
    };
    send(&peer, Message::Attached(SessionMessage { session: offer.session })).await;
    assert_eq!(h.shared.lock().unwrap().creates.len(), 1);
    assert!(h.shared.lock().unwrap().queries.is_empty());
    drop(fd);
    h.finish().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn invalid_local_config_fails_before_diagnostics_connections_or_network_changes() {
    let mut cfg = config();
    cfg.tun.mtu = 0;
    let h = Harness::new(cfg, State::default());
    pump().await;
    let state = h.shared.clone();
    assert_eq!(h.finish().await.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    let state = state.lock().unwrap();
    assert_eq!(state.diagnose_calls, 0);
    assert!(state.connects.is_empty());
    assert!(state.creates.is_empty());
}

#[tokio::test(start_paused = true)]
async fn invalid_runtime_session_names_fail_before_diagnostics_or_network_changes() {
    for name in [String::new(), "   ".into(), "bad\nname".into(), "x".repeat(129)] {
        let h = Harness::with_name(
            config(),
            State::default(),
            name,
            tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()),
        );
        pump().await;
        let state = h.shared.clone();
        assert_eq!(h.finish().await.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        let state = state.lock().unwrap();
        assert_eq!(state.diagnose_calls, 0);
        assert!(state.connects.is_empty());
        assert!(state.creates.is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn randomness_failure_cannot_bypass_the_existing_token_gate() {
    let h = Harness::new(config(), State::default());
    let peer = h.connect();
    let (_, fd) = handoff(&peer).await;
    h.shared.lock().unwrap().jitter_error = true;
    drop(peer);
    pump().await;
    tick(50).await;
    assert!(!h.task.as_ref().unwrap().is_finished());
    assert_eq!(h.shared.lock().unwrap().connects.len(), 1);
    drop(fd);
    tick(10).await;
    assert!(h.task.as_ref().unwrap().is_finished());
    assert!(h.finish().await.unwrap_err().to_string().contains("randomness failure"));
}

#[tokio::test(start_paused = true)]
async fn pathname_connector_retries_a_missing_sink_without_a_tun_then_completes_handoff() {
    let directory = tempfile::tempdir().unwrap();
    let mut cfg = config();
    cfg.control.socket_path = directory.path().join("control.sock");
    let shared = Arc::new(Mutex::new(State::default()));
    let shutdown = CancellationToken::new();
    let stop = shutdown.clone();
    let mut network = FakeNetwork(shared.clone());
    let mut connector = UnixConnector;
    let mut jitter = MaximumJitter(shared.clone());
    let path = cfg.control.socket_path.clone();
    let task = tokio::spawn(async move {
        let session_name = cfg.session.default_name.clone();
        lifecycle::run(&cfg, &session_name, &mut network, &mut connector, &mut jitter, stop).await
    });
    // Keep the same abort-on-drop guard as the socketpair tests, including panic cleanup.
    let (inputs, _) = mpsc::unbounded_channel();
    let h = Harness {
        shared,
        inputs,
        shutdown,
        task: Some(task),
    };
    pump().await;
    assert!(h.shared.lock().unwrap().creates.is_empty());
    let mut listener = Listener::bind(&path, 4).unwrap();
    tick(5).await;
    let peer = ready(listener.accept()).await.unwrap();
    let (_, fd) = handoff(&peer).await;
    assert_eq!(h.shared.lock().unwrap().creates.len(), 1);
    drop(fd);
    h.finish().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn creation_conflict_waits_for_a_successful_token_query_before_retrying() {
    let h = Harness::new(
        config(),
        State {
            create_error: Some(io::Error::from(io::ErrorKind::AlreadyExists)),
            query: VecDeque::from([Query::Error, Query::Pending, Query::Actual]),
            ..State::default()
        },
    );
    let peer = h.connect();
    let offer = offered(&peer).await;
    assert!(ready(peer.receive_message()).await.is_err());
    {
        let state = h.shared.lock().unwrap();
        assert!(state.interfaces.is_empty());
        assert_eq!(state.queries.len(), 1);
        assert_eq!(state.queries[0].1, interface_token(&offer.session));
    }
    tick(10).await;
    tick(20).await;
    {
        let state = h.shared.lock().unwrap();
        assert_eq!(state.queries.len(), 2);
        assert_eq!(state.query_cancelled, 1);
        assert_eq!(state.connects.len(), 1);
        assert_eq!(state.creates.len(), 1);
    }
    tick(10).await;
    assert_eq!(h.shared.lock().unwrap().queries.len(), 3);
    tick(5).await;
    let peer = h.connect();
    let next = offered(&peer).await;
    let (Message::AttachTun(attach), Some(fd)) = packet(&peer).await else {
        panic!("expected new creation")
    };
    assert_eq!(next.mapdns.slot, 1);
    assert_eq!(attach.session, next.session);
    assert_eq!(h.shared.lock().unwrap().creates.len(), 2);
    drop(fd);
    h.finish().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn dropping_the_lifecycle_future_releases_local_fds_but_not_a_peers_unread_queue() {
    for queued in [false, true] {
        let state = if queued {
            State::default()
        } else {
            State {
                configure: VecDeque::from([Configure::Pending]),
                ..State::default()
            }
        };
        let mut h = Harness::new(config(), state);
        let peer = h.connect();
        offered(&peer).await;
        pump().await;
        let task = h.task.take().unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(h.shared.lock().unwrap().interfaces[0].alive(), queued);
        if queued {
            drop(peer);
        } else {
            assert!(ready(peer.receive_message()).await.is_err());
        }
        assert!(!h.shared.lock().unwrap().interfaces[0].alive());
        tick(100).await;
        assert_eq!(h.shared.lock().unwrap().connects.len(), 1);
        assert!(h.shared.lock().unwrap().queries.is_empty());
    }
}

#[derive(Clone)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl io::Write for LogBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn session_name_is_sent_to_sink_across_reconnection_and_reported_once_at_startup() {
    let output = Arc::new(Mutex::new(Vec::new()));
    let writer = LogBuffer(output.clone());
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_max_level(tracing::Level::INFO)
        .with_writer(move || writer.clone())
        .json()
        .finish();
    let name = " environment 容器 A ";
    let h = Harness::with_name(
        config(),
        State::default(),
        name.into(),
        tracing::Dispatch::new(subscriber),
    );
    for sequence in 0..2 {
        let peer = h.connect();
        let hello = hello(&peer).await;
        assert_eq!(hello.session_name, name);
        assert_eq!(hello.attach_seq, sequence);
        let offer = offer(sequence, sequence + 1);
        send(&peer, Message::Offer(offer.clone())).await;
        let (Message::AttachTun(attach), Some(fd)) = packet(&peer).await else {
            panic!("expected named session handoff")
        };
        assert_eq!(attach.session, offer.session);
        assert_eq!(attach.token, interface_token(&offer.session));
        send(&peer, Message::Attached(SessionMessage { session: offer.session })).await;
        drop(fd);
        drop(peer);
        pump().await;
        if sequence == 0 {
            tick(5).await;
        }
    }
    h.finish().await.unwrap();
    let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
    let events: Vec<serde_json::Value> = output.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    let startup: Vec<_> = events
        .iter()
        .filter(|event| event["fields"]["message"] == "Source session name selected for Sink labeling")
        .collect();
    assert_eq!(startup.len(), 1);
    assert_eq!(startup[0]["fields"]["session_name"], name);
}

#[tokio::test(start_paused = true)]
async fn each_failed_session_warns_before_retrying() {
    let output = Arc::new(Mutex::new(Vec::new()));
    let writer = LogBuffer(output.clone());
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_writer(move || writer.clone())
        .finish();
    let h = Harness::with_dispatch(config(), State::default(), tracing::Dispatch::new(subscriber));
    for (expected, delay) in [(1, 0), (2, 5), (3, 10)] {
        tick(delay).await;
        h.inputs.send(Err(io::Error::from(io::ErrorKind::NotFound))).unwrap();
        pump().await;
        let warnings = String::from_utf8(output.lock().unwrap().clone())
            .unwrap()
            .matches("ending control and closing local TUN before any recovery query")
            .count();
        assert_eq!(warnings, expected);
        assert_eq!(h.shared.lock().unwrap().connects.len(), expected);
    }
    h.finish().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn each_unresolved_recovery_query_warns_before_retrying() {
    let output = Arc::new(Mutex::new(Vec::new()));
    let writer = LogBuffer(output.clone());
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_writer(move || writer.clone())
        .finish();
    let h = Harness::with_dispatch(
        config(),
        State {
            query: VecDeque::from([
                Query::Actual,
                Query::Slow(Duration::from_millis(15), true),
                Query::Error,
                Query::Pending,
                Query::Error,
                Query::Actual,
            ]),
            ..State::default()
        },
        tracing::Dispatch::new(subscriber),
    );
    let peer = h.connect();
    let (_, fd) = handoff(&peer).await;
    drop(peer);
    pump().await;
    let warnings = || {
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        (
            output.matches("old interface still exists; waiting").count(),
            output.matches("interface query failed or timed out").count(),
        )
    };
    assert_eq!(warnings(), (1, 0));
    tick(10).await;
    tick(15).await;
    assert_eq!(warnings(), (2, 0));
    tick(10).await;
    assert_eq!(warnings(), (2, 1));
    tick(10).await;
    assert_eq!(h.shared.lock().unwrap().query_active, 1);
    tick(20).await;
    assert_eq!(warnings(), (2, 2));
    assert_eq!(h.shared.lock().unwrap().query_cancelled, 1);
    tick(10).await;
    assert_eq!(warnings(), (2, 3));
    assert_eq!(h.shared.lock().unwrap().connects.len(), 1);
    drop(fd);
    tick(10).await;
    assert_eq!(h.shared.lock().unwrap().queries.len(), 6);
    tick(5).await;
    let peer = h.connect();
    assert_eq!(hello(&peer).await.attach_seq, 1);
    h.finish().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn failed_connections_advance_sequence_and_rotate_the_custom_subnet() {
    let h = Harness::new(config(), State::default());
    let pool: Ipv4Cidr = "100.64.0.0/29".parse().unwrap();
    for sequence in 0..4 {
        let peer = h.connect();
        assert_eq!(hello(&peer).await.attach_seq, sequence);
        if sequence == 1 || sequence == 2 {
            drop(peer);
            pump().await;
            tick(if sequence == 1 { 10 } else { 20 }).await;
            continue;
        }
        let selected = pool.select_subnet(30, sequence).unwrap();
        let mut offered = offer(sequence, 80 + sequence);
        offered.mapdns = MapDnsOffer {
            address: "198.18.0.2".into(),
            port: 53,
            pool_cidr: pool.to_string(),
            subnet_prefix_len: 30,
            cache_size: 1,
            slot: selected.slot,
            active_cidr: selected.subnet.to_string(),
        };
        send(&peer, Message::Offer(offered.clone())).await;
        let (Message::AttachTun(attach), Some(fd)) = packet(&peer).await else {
            panic!("expected custom-pool handoff")
        };
        assert_eq!(attach.session, offered.session);
        send(
            &peer,
            Message::Attached(SessionMessage {
                session: offered.session,
            }),
        )
        .await;
        drop(fd);
        drop(peer);
        pump().await;
        if sequence == 0 {
            tick(5).await;
        }
    }
    assert_eq!(h.shared.lock().unwrap().configured[1].mapdns.slot, 1);
    h.finish().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn an_overdue_connect_result_cannot_win_over_its_deadline_or_consume_a_sequence() {
    let h = Harness::new(
        config(),
        State {
            connect_delays: VecDeque::from([Duration::from_millis(15)]),
            ..State::default()
        },
    );
    let peer = h.connect();
    pump().await;
    tick(15).await;
    assert!(ready(peer.receive_message()).await.is_err());
    assert!(h.shared.lock().unwrap().creates.is_empty());
    tick(5).await;
    let peer = h.connect();
    assert_eq!(hello(&peer).await.attach_seq, 0);
    h.finish().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn an_overdue_absence_result_is_a_query_failure_not_permission_to_recover() {
    let state = State {
        query: VecDeque::from([Query::Slow(Duration::from_millis(25), false)]),
        ..State::default()
    };
    let h = Harness::new(config(), state);
    let peer = h.connect();
    let (_, fd) = handoff(&peer).await;
    drop(peer);
    pump().await;
    tick(25).await;
    assert_eq!(h.shared.lock().unwrap().query_cancelled, 1);
    assert_eq!(h.shared.lock().unwrap().connects.len(), 1);
    tick(10).await;
    assert_eq!(h.shared.lock().unwrap().queries.len(), 2);
    assert_eq!(h.shared.lock().unwrap().connects.len(), 1);
    drop(fd);
    tick(10).await;
    tick(5).await;
    let peer = h.connect();
    assert_eq!(hello(&peer).await.attach_seq, 1);
    h.finish().await.unwrap();
}
