#![cfg(feature = "sink")]

use std::fs;
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use container_net_socks_bridge::common::protocol::message::{AttachTun, Hello, Message, Offer, SessionMessage};
use container_net_socks_bridge::common::unix::seqpacket::Seqpacket;
use container_net_socks_bridge::sink::{self, config::SinkConfig};
use rustix::io::Errno;
use rustix::pipe::{PipeFlags, pipe_with};
use tokio_util::sync::CancellationToken;
use tracing::instrument::WithSubscriber;

fn config(directory: &Path) -> SinkConfig {
    let mut config = SinkConfig::default();
    config.instance.lock_path = directory.join("instance.lock");
    config.control.socket_path = directory.join("control.sock");
    config.mapdns.resolv_conf_path = directory.join("resolv.conf");
    fs::write(&config.mapdns.resolv_conf_path, "old resolver\n").unwrap();
    config.limits.max_sessions = 2;
    config.limits.max_pending_handshakes = 4;
    config
}

async fn hello(socket: &Seqpacket, sequence: u64) {
    socket
        .send_message(
            &Message::Hello(Hello {
                session_name: "shared".into(),
                attach_seq: sequence,
                interface: "tun0".into(),
                mtu: 1500,
                ipv4_cidr: "198.18.0.1/32".into(),
            }),
            None,
        )
        .await
        .unwrap();
}

async fn offer(socket: &Seqpacket) -> Offer {
    let (Message::Offer(offer), None) = socket.receive_message().await.unwrap() else {
        panic!("expected OFFER");
    };
    offer
}

async fn closed(socket: &Seqpacket) {
    assert_eq!(
        socket.receive_message().await.unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
}

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl Write for Logs {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn names_sequences_quotas_and_keys_are_connection_local_and_non_tun_is_closed() {
    let directory = tempfile::tempdir().unwrap();
    let config = config(directory.path());
    let path = config.control.socket_path.clone();
    let logs = Logs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .with_writer(move || writer.clone())
        .finish();
    let shutdown = CancellationToken::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        let (result, ()) = tokio::join!(sink::run(config, shutdown.clone()).with_subscriber(subscriber), async {
            let first = Seqpacket::connect(&path).await.unwrap();
            hello(&first, 7).await;
            let one = offer(&first).await;
            let second = Seqpacket::connect(&path).await.unwrap();
            hello(&second, 7).await;
            let two = offer(&second).await;
            assert_eq!((one.session.session_id, two.session.session_id), (1, 2));
            assert_eq!(one.session.sink_epoch, two.session.sink_epoch);
            assert_eq!(one.mapdns, two.mapdns);
            let busy = Seqpacket::connect(&path).await.unwrap();
            hello(&busy, 1).await;
            assert!(
                matches!(busy.receive_message().await.unwrap(), (Message::Error(error), None)
                if error.code == "BUSY" && error.session.is_none())
            );
            closed(&busy).await;
            second
                .send_message(
                    &Message::Stop(SessionMessage {
                        session: one.session.clone(),
                    }),
                    None,
                )
                .await
                .unwrap();
            closed(&second).await;
            let third = Seqpacket::connect(&path).await.unwrap();
            hello(&third, 1).await;
            let three = offer(&third).await;
            assert_eq!(three.session.session_id, 3);
            assert_eq!(three.mapdns.active_cidr, "100.68.0.0/14");
            let (read, write) = pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK).unwrap();
            first
                .send_message(
                    &Message::AttachTun(AttachTun {
                        session: one.session.clone(),
                        interface: "tun0".into(),
                        ifindex: 1,
                        token: one.session.interface_token(),
                    }),
                    Some(read.as_fd()),
                )
                .await
                .unwrap();
            drop(read);
            closed(&first).await;
            assert_eq!(rustix::io::write(&write, b"released"), Err(Errno::PIPE));
            third
                .send_message(&Message::Stop(SessionMessage { session: three.session }), None)
                .await
                .unwrap();
            closed(&third).await;
            shutdown.cancel();
        });
        result.unwrap();
    })
    .await
    .unwrap();
    assert!(!path.exists());
    let output = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert_eq!(output.matches("session admitted").count(), 3);
    assert!(output.matches("session_name=shared").count() >= 3);
    for id in 1..=3 {
        assert!(output.contains(&format!("session_id={id}")));
    }
}

#[tokio::test]
async fn pending_limit_timeout_and_cancellation_release_startup_resources() {
    let directory = tempfile::tempdir().unwrap();
    let mut config = config(directory.path());
    config.limits.max_pending_handshakes = 1;
    config.control.handshake_timeout_ms = 100;
    config.worker.startup_timeout_ms = 50;
    let path = config.control.socket_path.clone();
    let lock = config.instance.lock_path.clone();
    let shutdown = CancellationToken::new();
    let cancel_on_drop = shutdown.clone().drop_guard();
    tokio::time::timeout(Duration::from_secs(5), async {
        let quiet = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let (result, ()) = tokio::join!(sink::run(config, shutdown.clone()).with_subscriber(quiet), async {
            let idle = Seqpacket::connect(&path).await.unwrap();
            let excess = Seqpacket::connect(&path).await.unwrap();
            closed(&excess).await;
            closed(&idle).await;
            let next = Seqpacket::connect(&path).await.unwrap();
            hello(&next, 0).await;
            assert_eq!(offer(&next).await.session.session_id, 1);
            drop(cancel_on_drop);
            closed(&next).await;
        });
        result.unwrap();
    })
    .await
    .unwrap();
    assert!(!path.exists());
    let file = fs::File::options().read(true).write(true).open(lock).unwrap();
    file.try_lock().unwrap();
}

#[tokio::test]
async fn shutdown_before_first_poll_does_not_touch_startup_files() {
    let directory = tempfile::tempdir().unwrap();
    let config = config(directory.path());
    let path = config.control.socket_path.clone();
    let lock = config.instance.lock_path.clone();
    let resolver = config.mapdns.resolv_conf_path.clone();
    fs::write(&path, "unrelated file").unwrap();
    let shutdown = CancellationToken::new();
    shutdown.cancel();
    sink::run(config, shutdown).await.unwrap();
    assert!(!lock.exists());
    assert_eq!(fs::read_to_string(&path).unwrap(), "unrelated file");
    assert_eq!(fs::read_to_string(&resolver).unwrap(), "old resolver\n");
}
