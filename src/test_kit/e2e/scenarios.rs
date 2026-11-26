use std::fs;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use futures_util::TryStreamExt;
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
use tokio::io::unix::AsyncFd;
use tokio::time::{sleep, timeout};
use tokio_util::task::AbortOnDropHandle;

use super::{
    POLL, Role, TUN_NAME, dataplane, event, event_after, faults, only_loopback, recovery, route_snapshot, route_uses,
    sessions,
};
use crate::common::protocol::message::{Message, Offer};
use crate::common::unix::{listener::Listener, seqpacket::Seqpacket};
use crate::test_kit::network::namespace;

pub(in crate::test_kit) async fn run_case(case: &str, root: &Path) {
    let (connection, handle, _) = rtnetlink::new_connection().unwrap();
    let _netlink = AbortOnDropHandle::new(tokio::spawn(connection));
    only_loopback(&handle).await;
    super::verify_tun_device();
    match case {
        "e2e_signals" => signals(root, &handle).await,
        "e2e_faults" => faults::exercise(root, &handle).await,
        "e2e_dataplane" => dataplane::exercise(root, &handle).await,
        "e2e_recovery" => recovery::exercise(root, &handle).await,
        "e2e_sessions" => sessions::exercise(root, &handle).await,
        _ => unreachable!(),
    }
}

pub(super) fn test_command(case: &str, directory: &Path) -> Command {
    let mut command = Command::new("unshare");
    command
        .args(["--net", "--"])
        .arg(std::env::current_exe().unwrap())
        .arg("__test")
        .env("CNET_SBR_TEST_PARENT_NETNS", namespace(std::process::id()))
        .env("CNET_SBR_TEST_CASE", case)
        .env("CNET_SBR_TEST_PARENT_PID", std::process::id().to_string())
        .env("CNET_SBR_TEST_SANDBOX", directory)
        .env_remove("CNET_SBR_TEST_SINK_PID");
    command
}

pub(super) struct Case {
    pub(super) directory: PathBuf,
    pub(super) control: PathBuf,
    pub(super) relay: PathBuf,
}

impl Case {
    pub(super) fn new(root: &Path, name: &str, use_relay: bool, mapdns: &str) -> Self {
        let directory = root.join(name);
        fs::create_dir(&directory).unwrap();
        let control = directory.join("control.sock");
        let relay = directory.join("relay.sock");
        let toml_path = |path: &Path| toml::Value::String(path.to_str().unwrap().into());
        fs::write(directory.join("resolv.conf"), "").unwrap();
        let mut source: toml::Table = include_str!("../../../configs/source.toml").parse().unwrap();
        source["control"]["socket_path"] = toml_path(if use_relay { &relay } else { &control });
        source["tun"]["mtu"] = toml::Value::Integer(1400);
        source["monitor"]["poll_interval_ms"] = toml::Value::Integer(100);
        source["logging"]["level"] = "debug".into();
        source["logging"]["format"] = "json".into();
        fs::write(directory.join("source.toml"), source.to_string()).unwrap();

        let mut sink: toml::Table = include_str!("../../../configs/sink.toml").parse().unwrap();
        sink["control"]["socket_path"] = toml_path(&control);
        sink["instance"]["lock_path"] = toml_path(&directory.join("instance.lock"));
        let overrides: toml::Table = mapdns.parse().unwrap();
        sink["mapdns"].as_table_mut().unwrap().extend(overrides);
        sink["mapdns"]["auto_resolv_conf_path"] = toml_path(&directory.join("resolv.conf"));
        sink["logging"]["format"] = "json".into();
        fs::write(directory.join("sink.toml"), sink.to_string()).unwrap();
        Self {
            directory,
            control,
            relay,
        }
    }

    pub(super) fn configure(&self, role: &str, update: impl FnOnce(&mut toml::Table)) {
        let path = self.directory.join(format!("{role}.toml"));
        let mut config = fs::read_to_string(&path).unwrap().parse().unwrap();
        update(&mut config);
        fs::write(path, config.to_string()).unwrap();
    }

    pub(super) fn launch_sink(&self, case: &str) -> Role {
        Role::launch(test_command(case, &self.directory), self.directory.join("sink.log"))
    }

    pub(super) fn restart_sink_attempt(&self, suffix: &str) -> Role {
        Role::launch(
            test_command("e2e_sink", &self.directory),
            self.directory.join(format!("sink-{suffix}.log")),
        )
    }

    pub(super) async fn restart_sink(&self, suffix: &str) -> Role {
        let mut sink = self.restart_sink_attempt(suffix);
        event(&sink.log, "Sink listening", |_| true).await;
        assert_ne!(namespace(sink.pid()), namespace(std::process::id()));
        sink
    }

    pub(super) async fn sink(&self) -> Role {
        let mut sink = self.launch_sink("e2e_sink");
        event(&sink.log, "Sink listening", |_| true).await;
        assert_ne!(namespace(sink.pid()), namespace(std::process::id()));
        sink
    }

    pub(super) fn restart_source(&self, suffix: &str) -> Role {
        Role::launch(
            super::cli_command("source", &self.directory),
            self.directory.join(format!("source-{suffix}.log")),
        )
    }

    pub(super) fn source(&self) -> Role {
        let mut source = Role::spawn(&self.directory);
        assert_eq!(namespace(source.pid()), namespace(std::process::id()));
        source
    }
}

pub(super) async fn attached(source: &Role, total: u64) {
    event(&source.log, "confirmed Source handoff count", |fields| {
        fields["attached_total"] == total
    })
    .await;
}

pub(super) async fn worker(sink: &Role) -> u32 {
    worker_after(&sink.log, 0).await
}

pub(super) async fn worker_after(log: &Path, offset: usize) -> u32 {
    event_after(
        log,
        offset,
        "worker exec completed with configuration on stdin; daemon descriptors closed",
        |_| true,
    )
    .await["worker_pid"]
        .as_u64()
        .unwrap()
        .try_into()
        .unwrap()
}

/// Observe exit without depending on the Sink waiting or reporting an exit status.
pub(super) struct WorkerProcess(Option<AsyncFd<OwnedFd>>);

impl WorkerProcess {
    pub(super) fn new(pid: u32, sink: u32) -> Self {
        let owned = pidfd_open(Pid::from_raw(pid.try_into().unwrap()).unwrap(), PidfdFlags::empty()).unwrap();
        assert_eq!(super::parent_pid(pid), sink, "worker must be a child of the test Sink");
        // SAFETY: AsyncFd exclusively owns this OwnedFd and its descriptor number cannot change.
        Self(Some(unsafe { AsyncFd::register(owned) }.unwrap()))
    }

    pub(super) fn kill(&self) {
        pidfd_send_signal(self.0.as_ref().unwrap().get_ref(), Signal::KILL).unwrap();
    }

    pub(super) async fn expect_exit(mut self) {
        let _ = timeout(Duration::from_secs(5), self.0.as_ref().unwrap().readable())
            .await
            .expect("worker did not exit")
            .unwrap();
        self.0.take();
    }
}

impl Drop for WorkerProcess {
    fn drop(&mut self) {
        if let Some(fd) = &self.0 {
            // Test-only failure cleanup. Signal only the process pinned by this pidfd.
            let _ = pidfd_send_signal(fd.get_ref(), Signal::KILL);
        }
    }
}

pub(super) async fn tun_link(handle: &rtnetlink::Handle) -> rtnetlink::packet_route::link::LinkMessage {
    handle
        .link()
        .get()
        .match_name(TUN_NAME)
        .execute()
        .try_next()
        .await
        .unwrap()
        .expect("missing TUN")
}

pub(super) async fn gone(handle: &rtnetlink::Handle, index: u32) {
    timeout(Duration::from_secs(5), async {
        loop {
            let links: Vec<_> = handle.link().get().execute().try_collect().await.unwrap();
            if links.iter().all(|link| link.header.index != index) {
                break;
            }
            sleep(POLL).await;
        }
        only_loopback(handle).await;
        assert!(
            route_snapshot(handle)
                .await
                .iter()
                .all(|route| !route_uses(route, index))
        );
    })
    .await
    .expect("TUN or its routes survived cleanup");
}

pub(super) struct Relay {
    pub(super) source: Seqpacket,
    pub(super) sink: Seqpacket,
    offer: Message,
}

impl Relay {
    pub(super) async fn negotiate(listener: &mut Listener, case: &Case, sequence: u64) -> Self {
        let (source, sink, offer) = Self::exchange(listener, case, sequence).await;
        assert!(matches!(offer, Message::Offer(_)));
        Self { source, sink, offer }
    }

    // During quota-reuse tests a just-closed session may still be releasing its permit.
    pub(super) async fn negotiate_admitted(listener: &mut Listener, case: &Case, mut sequence: u64) -> (Self, u64) {
        timeout(Duration::from_secs(5), async {
            loop {
                let (source, sink, offer) = Self::exchange(listener, case, sequence).await;
                match &offer {
                    Message::Offer(_) => break (Self { source, sink, offer }, sequence),
                    Message::Error(error) if error.code == "BUSY" => {
                        source.send_message(&offer, None).await.unwrap();
                        sequence += 1;
                    }
                    _ => panic!("unexpected admission response: {offer:?}"),
                }
            }
        })
        .await
        .expect("Source was not admitted after session cleanup")
    }

    async fn exchange(listener: &mut Listener, case: &Case, sequence: u64) -> (Seqpacket, Seqpacket, Message) {
        let source = listener.accept().await.unwrap();
        let sink = Seqpacket::connect(&case.control).await.unwrap();
        let (hello, fd) = source.receive_message().await.unwrap();
        assert!(fd.is_none());
        assert!(matches!(&hello, Message::Hello(hello) if hello.attach_seq == sequence && hello.mtu == 1400));
        sink.send_message(&hello, None).await.unwrap();
        let (offer, fd) = sink.receive_message().await.unwrap();
        assert!(fd.is_none());
        (source, sink, offer)
    }

    pub(super) fn offer(&self) -> &Offer {
        let Message::Offer(offer) = &self.offer else {
            unreachable!()
        };
        offer
    }

    pub(super) async fn enqueue_attach(&self) -> OwnedFd {
        self.source.send_message(&self.offer, None).await.unwrap();
        let (attach, fd) = self.source.receive_message().await.unwrap();
        assert!(matches!(attach, Message::AttachTun(_)));
        let fd = fd.unwrap();
        self.sink.send_message(&attach, Some(fd.as_fd())).await.unwrap();
        fd
    }

    pub(super) async fn read_ack(&self) -> Message {
        let (ack, fd) = self.sink.receive_message().await.unwrap();
        assert!(fd.is_none() && matches!(ack, Message::Attached(_)));
        ack
    }

    pub(super) async fn acknowledge(&self) {
        let ack = self.read_ack().await;
        self.source.send_message(&ack, None).await.unwrap();
    }
}

pub(super) fn source_events(source: &Role, state: &str) -> usize {
    fs::read_to_string(&source.log)
        .unwrap()
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|entry| entry["fields"]["state"] == state)
        .count()
}

pub(super) async fn source_stopping(source: &Role) {
    event(&source.log, "Source stopping; recovery disabled", |_| true).await;
}

async fn signals(root: &Path, handle: &rtnetlink::Handle) {
    for (name, signal) in [("term", Signal::TERM), ("int", Signal::INT)] {
        let absent = Case::new(root, &format!("absent-{name}"), false, "");
        let mut source = absent.source();
        event(&source.log, "waiting before a new independent connection", |_| true).await;
        assert!(!absent.control.exists());
        only_loopback(handle).await;
        source.stop(signal).await;
        assert_eq!(source_events(&source, "create_configure"), 0);
        only_loopback(handle).await;

        let active = Case::new(root, &format!("active-{name}"), false, "");
        let mut sink = active.sink().await;
        let mut source = active.source();
        attached(&source, 1).await;
        let pid = worker(&sink).await;
        let worker_process = WorkerProcess::new(pid, sink.pid());
        let index = tun_link(handle).await.header.index;
        // Keep the Source running while the Sink drains. Its next connect cannot reach the removed listener.
        sink.stop(signal).await;
        worker_process.expect_exit().await;
        assert!(!active.control.exists());
        gone(handle, index).await;
        source.stop(signal).await;

        let waiting = Case::new(root, &format!("waiting-{name}"), true, "");
        let mut sink = waiting.sink().await;
        let mut listener = Listener::bind(&waiting.relay, 4).unwrap();
        let mut source = waiting.source();
        let relay = Relay::negotiate(&mut listener, &waiting, 0).await;
        let retained = relay.enqueue_attach().await;
        relay.acknowledge().await;
        attached(&source, 1).await;
        let pid = worker(&sink).await;
        let worker_process = WorkerProcess::new(pid, sink.pid());
        let index = tun_link(handle).await.header.index;
        drop(relay);
        worker_process.expect_exit().await;
        event(
            &source.log,
            "old interface still exists; waiting without reconnecting or deleting it",
            |_| true,
        )
        .await;
        let connects = source_events(&source, "connecting");
        tokio::select! {
            biased;
            _ = listener.accept() => panic!("Source reconnected while the old interface still existed"),
            () = source.stop(signal) => (),
        }
        assert_eq!(source_events(&source, "connecting"), connects);
        assert!(timeout(Duration::ZERO, listener.accept()).await.is_err());
        assert_eq!(tun_link(handle).await.header.index, index);
        drop(retained);
        gone(handle, index).await;
        sink.stop(Signal::TERM).await;

        if signal == Signal::INT {
            let running = Case::new(root, "running-int", false, "");
            let mut sink = running.sink().await;
            let mut source = running.source();
            attached(&source, 1).await;
            let pid = worker(&sink).await;
            let worker_process = WorkerProcess::new(pid, sink.pid());
            let index = tun_link(handle).await.header.index;
            let connects = source_events(&source, "connecting");
            source.stop(Signal::INT).await;
            source_stopping(&source).await;
            assert_eq!(source_events(&source, "connecting"), connects);
            worker_process.expect_exit().await;
            gone(handle, index).await;
            sink.stop(Signal::TERM).await;
        }
    }
}
