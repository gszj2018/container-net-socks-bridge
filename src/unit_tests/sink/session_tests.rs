use std::future::{pending, ready};
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;
use std::time::Duration;

use super::{End, Ids, complete_handoff, maintain, matches_interface};
use crate::common::error::ErrorKind;
use crate::common::protocol::message::{AttachTun, Attached, Message};
use crate::common::unix::seqpacket::Seqpacket;

#[test]
fn session_ids_never_reuse_and_exhaust_without_wrapping() {
    let mut ids = Ids {
        epoch: [8; 16],
        next: Some(1),
    };
    let first = ids.allocate().unwrap();
    let second = ids.allocate().unwrap();
    assert_eq!((first.session_id, second.session_id), (1, 2));
    assert_eq!(first.sink_epoch, second.sink_epoch);
    assert_ne!(first.interface_token(), second.interface_token());
    ids.next = Some(u64::MAX);
    assert_eq!(ids.allocate().unwrap().session_id, u64::MAX);
    assert!(ids.allocate().is_err());
    assert!(ids.allocate().is_err());
}

#[test]
fn attached_names_match_literal_or_kernel_numbered_templates() {
    for (requested, actual, valid) in [
        ("tun0", "tun0", true),
        ("tun0", "tun1", false),
        ("tun%d", "tun12", true),
        ("tun%d-x", "tun12-x", true),
        ("tun%d", "tun", false),
        ("tun%d", "tunabc", false),
        ("tun%d", "tun1-extra", false),
    ] {
        assert_eq!(matches_interface(requested, actual), valid);
    }
}

#[tokio::test(start_paused = true)]
async fn running_session_survives_idle_control_then_ends_on_peer_close() {
    let (client, socket) = Seqpacket::pair().unwrap();
    let running = maintain(&socket, pending());
    tokio::pin!(running);
    assert!(
        tokio::time::timeout(Duration::from_secs(60), &mut running)
            .await
            .is_err()
    );
    drop(client);
    let end = tokio::time::timeout(Duration::from_secs(1), running).await.unwrap();
    assert!(matches!(end, End::Control(error) if error.kind() == ErrorKind::EndOfStream));
}

#[tokio::test]
async fn running_session_rejects_unexpected_messages_and_releases_received_descriptors() {
    use std::os::fd::AsFd;

    for send_fd in [false, true] {
        let (client, socket) = Seqpacket::pair().unwrap();
        let (read, write) =
            rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC | rustix::pipe::PipeFlags::NONBLOCK).unwrap();
        if send_fd {
            let attach = Message::AttachTun(AttachTun {
                interface: "tun0".into(),
            });
            client.send_message(&attach, Some(write.as_fd())).await.unwrap();
        } else {
            client
                .send_message(&Message::Attached(Attached {}), None)
                .await
                .unwrap();
        }
        drop(write);
        let end = tokio::time::timeout(Duration::from_secs(1), maintain(&socket, pending()))
            .await
            .unwrap();
        assert!(matches!(end, End::Control(error) if error.kind() == ErrorKind::UnexpectedMessage));
        assert_eq!(rustix::io::read(&read, &mut [0_u8; 1]).unwrap(), 0);
    }
}

#[tokio::test]
async fn handoff_acknowledges_exec_before_observing_worker_exit() {
    let (client, socket) = Seqpacket::pair().unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    let exited = ExitStatus::from_raw(1 << 8);
    let end = complete_handoff(&socket, &mut None, deadline, "tun0", ready(Ok(exited)))
        .await
        .ok()
        .unwrap();
    assert!(matches!(end, End::Worker(Ok(status)) if status == exited));
    drop(socket);
    assert!(matches!(
        client.receive_message().await.unwrap(),
        (Message::Attached(_), None)
    ));
}
