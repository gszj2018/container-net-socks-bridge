//! Shared subprocess and network helpers for isolated Source, Sink, and worker e2e tests.
//!
//! This module also runs the baseline TUN handoff; the submodules cover signals,
//! fault cleanup, recovery, session isolation, and the SOCKS5 data path.

use std::io;
use std::net::Ipv4Addr;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use futures_util::TryStreamExt;
use rtnetlink::packet_route::route::{RouteAttribute, RouteMessage};
use rustix::process::{Pid, Signal, kill_process};
use serde_json::Value;
use tokio::net::UdpSocket;
use tokio::process::Child;
use tokio::time::{Instant, sleep, timeout};
use tokio_util::task::AbortOnDropHandle;

use super::network::{main_route, only_loopback, route_snapshot};
use super::process::{
    assert_isolated_loopback, isolated_launcher, kill_on_parent_death, namespace, parent_pid, role_command,
};

pub(super) use dataplane::proxy_sink;
pub(super) use faults::hard_sink;
pub(super) use scenarios::run_case;
pub(super) use sessions::peer;

pub mod config;
mod dataplane;
mod faults;
mod recovery;
mod scenarios;
mod sessions;

const TUN_NAME: &str = "sandbox-net0";
const TUN_DEVICE: &str = "/dev/net/tun";
const DNS_ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
const DNS_PORT: u16 = 53;
const POLL: Duration = Duration::from_millis(20);

async fn verify_fresh_namespace() {
    let (connection, handle, _) = rtnetlink::new_connection().unwrap();
    let _driver = AbortOnDropHandle::new(tokio::spawn(connection));
    only_loopback(&handle).await;
}

fn isolated_sink_command(directory: &Path) -> Command {
    role_command(
        &std::env::current_exe().unwrap(),
        "sink",
        directory,
        Some(isolated_launcher()),
    )
}

pub struct Role {
    child: Child,
    log: PathBuf,
}

impl Role {
    fn spawn(directory: &Path) -> Self {
        Self::launch(
            role_command(&std::env::current_exe().unwrap(), "source", directory, None),
            directory.join("source.log"),
        )
    }

    pub fn launch(mut command: Command, log: PathBuf) -> Self {
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(std::fs::File::create_new(&log).unwrap()));
        kill_on_parent_death(&mut command);
        let child = tokio::process::Command::from(command)
            .kill_on_drop(true)
            .spawn()
            .expect("cannot start fixture child");
        Self { child, log }
    }

    pub fn pid(&mut self) -> u32 {
        assert!(
            self.child.try_wait().unwrap().is_none(),
            "child exited unexpectedly: {}",
            self.log.display()
        );
        self.child.id().unwrap()
    }

    pub fn signal(&mut self, signal: Signal) {
        let pid = Pid::from_raw(self.pid().try_into().unwrap()).unwrap();
        // Only signal this unreaped direct child, never a PID obtained from a log or a process group.
        kill_process(pid, signal).unwrap();
    }

    async fn stop(&mut self, signal: Signal) {
        self.signal(signal);
        self.expect_code(0).await;
    }

    async fn kill(&mut self) {
        use std::os::unix::process::ExitStatusExt;

        self.signal(Signal::KILL);
        let status = timeout(Duration::from_secs(8), self.child.wait())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status.signal(), Some(Signal::KILL.as_raw()));
    }

    async fn expect_code(&mut self, code: i32) {
        self.expect_code_within(code, Duration::from_secs(8)).await;
    }

    pub async fn expect_code_within(&mut self, code: i32, limit: Duration) {
        let status = timeout(limit, self.child.wait()).await.unwrap().unwrap();
        assert_eq!(
            status.code(),
            Some(code),
            "unexpected child exit: {status}; {}",
            self.log.display()
        );
    }
}

impl Drop for Role {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.start_kill();
            let deadline = std::time::Instant::now() + Duration::from_secs(1);
            while matches!(self.child.try_wait(), Ok(None)) && std::time::Instant::now() < deadline {
                std::thread::sleep(POLL);
            }
            if matches!(self.child.try_wait(), Ok(None)) {
                eprintln!("child was not reaped within the cleanup budget: {}", self.log.display());
            }
        }
    }
}

pub async fn wait_for_sink(sink: &mut Role, limit: Duration) {
    tokio::select! {
        biased;
        status = sink.child.wait() => panic!("Sink exited before listening: {}; {}", status.unwrap(), sink.log.display()),
        result = timeout(limit, event(&sink.log, "Sink listening", |_| true)) => {
            result.expect("Sink did not start listening");
        }
    }
    // The standard Sink and worker do not configure network interfaces in their own namespace.
    assert_isolated_loopback(sink.pid());
}

async fn event(log: &Path, message: &str, matches: impl Fn(&Value) -> bool) -> Value {
    event_after(log, 0, message, matches).await
}

fn log_offset(log: &Path) -> usize {
    // Ignore a partial record if the child is writing concurrently.
    std::fs::read(log)
        .unwrap()
        .iter()
        .rposition(|&byte| byte == b'\n')
        .map_or(0, |pos| pos + 1)
}

async fn event_after(log: &Path, offset: usize, message: &str, matches: impl Fn(&Value) -> bool) -> Value {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let records = std::fs::read(log).unwrap();
        if let Some(entry) = records[offset..]
            .split_inclusive(|byte| *byte == b'\n')
            .filter(|line| line.ends_with(b"\n"))
            .filter_map(|line| serde_json::from_slice::<Value>(line).ok())
            .find(|entry| entry["fields"]["message"] == message && matches(&entry["fields"]))
        {
            return entry["fields"].clone();
        }
        assert!(
            Instant::now() < deadline,
            "missing event {message:?} in {}",
            log.display()
        );
        sleep(POLL).await;
    }
}

fn tun_fd_count(pid: u32) -> usize {
    std::fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .filter(|entry| match std::fs::read_link(entry.as_ref().unwrap().path()) {
            Ok(path) => path == Path::new(TUN_DEVICE),
            Err(error) if error.kind() == io::ErrorKind::NotFound => false, // FD closed during enumeration.
            Err(error) => panic!("cannot inspect PID {pid} FD: {error}"),
        })
        .count()
}

fn route_uses(route: &RouteMessage, index: u32) -> bool {
    route.attributes.contains(&RouteAttribute::Oif(index))
}

pub(super) async fn exercise_handoff(directory: &Path, parent: u32) {
    let sink: u32 = std::env::var("CNET_SBR_TEST_SINK_PID")
        .expect("missing Sink PID")
        .parse()
        .expect("invalid Sink PID");
    assert_ne!(sink, std::process::id());
    assert_eq!(
        parent_pid(sink),
        parent,
        "Sink must also be a direct child of the test runner"
    );
    let (connection, handle, _) = rtnetlink::new_connection().unwrap();
    let _driver = AbortOnDropHandle::new(tokio::spawn(connection));
    only_loopback(&handle).await;
    verify_tun_device();
    let sink_log = directory.join("sink.log");
    let sink_ns = namespace(sink);
    let source_ns = namespace(std::process::id());
    assert_ne!(sink_ns, namespace(parent), "Sink is not isolated from the test runner");
    assert_ne!(sink_ns, source_ns, "Sink and Source share a netns");

    let mut source = Role::spawn(directory);
    assert_eq!(namespace(source.pid()), source_ns);
    event(&source.log, "confirmed Source handoff count", |fields| {
        fields["attached_total"] == 1
    })
    .await;
    let worker = event(
        &sink_log,
        "worker process spawned; configuration supplied via stdin; temporary daemon descriptors closed",
        |_| true,
    )
    .await;
    let worker: u32 = worker["worker_pid"].as_u64().unwrap().try_into().unwrap();
    let worker_process = scenarios::WorkerProcess::new(worker, sink);
    assert_eq!(namespace(worker), sink_ns);
    assert_eq!(
        tun_fd_count(source.pid()),
        0,
        "Source kept a TUN descriptor after ATTACHED"
    );
    assert_eq!(tun_fd_count(sink), 0, "Sink kept a TUN descriptor after ATTACHED");
    assert_eq!(tun_fd_count(worker), 1, "worker must hold exactly one TUN descriptor");

    let link = handle
        .link()
        .get()
        .match_name(TUN_NAME)
        .execute()
        .try_next()
        .await
        .unwrap()
        .unwrap();
    let index = link.header.index;
    assert_eq!(
        route_snapshot(&handle)
            .await
            .iter()
            .filter(|route| main_route(route) && route_uses(route, index))
            .count(),
        3
    );
    probe_dns().await;

    source.stop(Signal::TERM).await;
    worker_process.expect_exit().await;
    scenarios::gone(&handle, index).await;
}

fn verify_tun_device() {
    assert!(
        std::fs::metadata(TUN_DEVICE)
            .expect("e2e requires /dev/net/tun")
            .file_type()
            .is_char_device()
    );
}

async fn probe_dns() {
    let ip = query_dns("e2e.invalid").await;
    assert!(
        "100.112.0.0/16"
            .parse::<crate::common::mapdns::Ipv4Cidr>()
            .unwrap()
            .contains(ip)
    );
}

async fn query_dns(name: &str) -> Ipv4Addr {
    let mut question = Vec::new();
    for label in name.split('.') {
        assert!(!label.is_empty() && label.len() <= 63);
        question.push(label.len() as u8);
        question.extend_from_slice(label.as_bytes());
    }
    question.extend_from_slice(b"\x00\x00\x01\x00\x01");
    let mut query = b"\x43\x53\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00".to_vec();
    query.extend_from_slice(&question);
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
    socket.connect((DNS_ADDRESS, DNS_PORT)).await.unwrap();
    let mut reply = [0; 512];
    let deadline = Instant::now() + Duration::from_secs(5);
    let length = loop {
        assert!(Instant::now() < deadline, "worker did not answer the mapdns probe");
        assert_eq!(socket.send(&query).await.unwrap(), query.len());
        if let Ok(result) = timeout(Duration::from_millis(250), socket.recv(&mut reply)).await {
            break result.unwrap();
        }
    };
    // One answer to the only question; validate the A/IN RR before reading its IPv4 address.
    assert_eq!(length, query.len() + 16);
    assert_eq!(&reply[..2], &query[..2]);
    assert_eq!(reply[2] & 0x80, 0x80);
    assert_eq!(reply[3] & 0x0f, 0);
    assert_eq!(&reply[4..12], b"\x00\x01\x00\x01\x00\x00\x00\x00");
    assert_eq!(&reply[12..query.len()], question.as_slice());
    let answer = &reply[query.len()..length];
    assert_eq!(&answer[..6], b"\xc0\x0c\x00\x01\x00\x01");
    assert_eq!(&answer[10..12], b"\x00\x04");
    Ipv4Addr::from(<[u8; 4]>::try_from(&answer[12..16]).unwrap())
}
