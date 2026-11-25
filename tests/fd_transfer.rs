use std::error::Error as _;
use std::future::Future;
use std::io::IoSlice;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::time::Duration;

use container_net_socks_bridge::common::error::ErrorKind;
use container_net_socks_bridge::common::protocol::codec;
use container_net_socks_bridge::common::protocol::message::{AttachTun, Hello, Message};
use container_net_socks_bridge::common::unix::listener::Listener;
use container_net_socks_bridge::common::unix::seqpacket::Seqpacket;
use rustix::event::{EventfdFlags, eventfd};
use rustix::io::{Errno, FdFlags, fcntl_getfd, read};
use rustix::net::{self, SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
use rustix::pipe::{PipeFlags, pipe_with};
use tokio::time::timeout;

const IO_TIMEOUT: Duration = Duration::from_secs(1);

async fn bounded<F: Future>(future: F) -> F::Output {
    timeout(IO_TIMEOUT, future).await.expect("local I/O timed out")
}

fn pipe() -> (OwnedFd, OwnedFd) {
    pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK).unwrap()
}

fn assert_writer_closed(reader: &OwnedFd) {
    assert_eq!(
        read(reader, &mut [0_u8; 1]).unwrap(),
        0,
        "received writer descriptor leaked"
    );
}

fn hello() -> Message {
    Message::Hello(Hello {
        session_name: "unnamed".into(),
        attach_seq: 0,
        interface: "tun0".into(),
        mtu: 1500,
        ipv4_cidr: "198.18.0.1/32".into(),
    })
}

fn attach() -> Message {
    Message::AttachTun(AttachTun {
        interface: "tun0".into(),
    })
}

fn send_descriptors(sender: &Seqpacket, packet: &[u8], descriptors: &[BorrowedFd<'_>]) {
    let mut space = vec![MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(descriptors.len()))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    assert!(control.push(SendAncillaryMessage::ScmRights(descriptors)));
    assert_eq!(
        net::sendmsg(sender, &[IoSlice::new(packet)], &mut control, SendFlags::NOSIGNAL).unwrap(),
        packet.len()
    );
}

#[tokio::test]
async fn transfers_a_descriptor_with_cloexec() {
    let (sender, receiver) = Seqpacket::pair().unwrap();
    let fd = eventfd(0, EventfdFlags::CLOEXEC).unwrap();
    bounded(sender.send(b"fd", Some(fd.as_fd()))).await.unwrap();
    let (packet, received) = bounded(receiver.receive()).await.unwrap();
    assert_eq!(packet, b"fd");
    assert_eq!(received.len(), 1);
    assert!(fcntl_getfd(&received[0]).unwrap().contains(FdFlags::CLOEXEC));
}

#[tokio::test]
async fn messages_transfer_exactly_the_required_descriptors() {
    let (sender, receiver) = Seqpacket::pair().unwrap();
    let fd = eventfd(0, EventfdFlags::CLOEXEC).unwrap();
    let message = attach();
    bounded(sender.send_message(&message, Some(fd.as_fd()))).await.unwrap();
    let (received, descriptor) = bounded(receiver.receive_message()).await.unwrap();
    assert_eq!(received, message);
    assert!(
        fcntl_getfd(descriptor.as_ref().unwrap())
            .unwrap()
            .contains(FdFlags::CLOEXEC)
    );
    let message = hello();
    bounded(sender.send_message(&message, None)).await.unwrap();
    let (received, descriptor) = bounded(receiver.receive_message()).await.unwrap();
    assert_eq!(received, message);
    assert!(descriptor.is_none());
    for (message, descriptor) in [(hello(), Some(fd.as_fd())), (attach(), None)] {
        let error = bounded(sender.send_message(&message, descriptor)).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidOutgoingMessage);
    }
}

#[tokio::test]
async fn unexpected_descriptor_is_closed_on_rejection() {
    let (sender, receiver) = Seqpacket::pair().unwrap();
    let (reader, writer) = pipe();
    bounded(sender.send(&codec::encode(&hello()).unwrap(), Some(writer.as_fd())))
        .await
        .unwrap();
    drop(writer);
    let error = bounded(receiver.receive_message()).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidIncomingMessage);
    assert_writer_closed(&reader);
}

#[tokio::test]
async fn closing_receiver_releases_queued_descriptor() {
    let (sender, receiver) = Seqpacket::pair().unwrap();
    let (reader, writer) = pipe();
    bounded(sender.send(b"queued", Some(writer.as_fd()))).await.unwrap();
    drop(writer);
    drop(receiver);
    assert_writer_closed(&reader);
}

#[tokio::test]
async fn invalid_packets_preserve_error_kinds_and_close_received_descriptors() {
    let mut invalid = attach();
    if let Message::AttachTun(value) = &mut invalid {
        value.interface.clear();
    }
    let mut invalid_name = hello();
    if let Message::Hello(value) = &mut invalid_name {
        value.session_name.clear();
    }
    let mut unsupported = codec::encode(&attach()).unwrap();
    unsupported[4..6].copy_from_slice(&2_u16.to_be_bytes());
    let mut truncated = codec::encode(&attach()).unwrap();
    truncated.pop();
    for (packet, kind) in [
        (b"bad".to_vec(), ErrorKind::InvalidIncomingMessage),
        (codec::encode(&invalid).unwrap(), ErrorKind::InvalidIncomingMessage),
        (codec::encode(&invalid_name).unwrap(), ErrorKind::InvalidIncomingMessage),
        (unsupported, ErrorKind::UnsupportedProtocolVersion),
        (truncated, ErrorKind::InvalidIncomingMessage),
    ] {
        let (sender, receiver) = Seqpacket::pair().unwrap();
        let (reader, writer) = pipe();
        bounded(sender.send(&packet, Some(writer.as_fd()))).await.unwrap();
        drop(writer);
        let error = bounded(receiver.receive_message()).await.unwrap_err();
        assert_eq!(error.kind(), kind);
        if kind == ErrorKind::UnsupportedProtocolVersion {
            assert_eq!(error.to_string(), "unsupported protocol version 2");
            assert_eq!(error.source().unwrap().to_string(), error.to_string());
        }
        assert_writer_closed(&reader);
    }
}

#[tokio::test]
async fn zero_length_packet_closes_received_descriptors() {
    let (sender, receiver) = Seqpacket::pair().unwrap();
    let (reader, writer) = pipe();
    send_descriptors(&sender, b"", &[writer.as_fd()]);
    drop(writer);
    assert_eq!(
        bounded(receiver.receive()).await.unwrap_err().kind(),
        ErrorKind::EndOfStream
    );
    assert_writer_closed(&reader);
}

#[tokio::test]
async fn invalid_outbound_metadata_is_rejected_without_queueing_a_packet() {
    let (sender, receiver) = Seqpacket::pair().unwrap();
    for invalid_name in [false, true] {
        let mut invalid = hello();
        if let Message::Hello(value) = &mut invalid {
            if invalid_name {
                value.session_name.clear();
            } else {
                value.interface = "lo".into();
            }
        }
        assert_eq!(
            bounded(sender.send_message(&invalid, None)).await.unwrap_err().kind(),
            ErrorKind::InvalidOutgoingMessage
        );
    }
    bounded(sender.send_message(&hello(), None)).await.unwrap();
    assert_eq!(bounded(receiver.receive_message()).await.unwrap().0, hello());
}

#[tokio::test]
async fn attach_without_descriptor_is_rejected() {
    let (sender, receiver) = Seqpacket::pair().unwrap();
    bounded(sender.send(&codec::encode(&attach()).unwrap(), None))
        .await
        .unwrap();
    let error = bounded(receiver.receive_message()).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidIncomingMessage);
}

#[tokio::test]
async fn multiple_descriptors_are_closed_when_one_is_expected() {
    let (sender, receiver) = Seqpacket::pair().unwrap();
    let (reader, writer) = pipe();
    send_descriptors(
        &sender,
        &codec::encode(&attach()).unwrap(),
        &[writer.as_fd(), writer.as_fd()],
    );
    drop(writer);
    assert_eq!(
        bounded(receiver.receive_message()).await.unwrap_err().kind(),
        ErrorKind::InvalidIncomingMessage
    );
    assert_writer_closed(&reader);
}

#[tokio::test]
async fn truncated_ancillary_data_closes_all_descriptors() {
    let (sender, receiver) = Seqpacket::pair().unwrap();
    let (reader, writer) = pipe();
    send_descriptors(&sender, b"truncated", &[writer.as_fd(); 32]);
    drop(writer);
    let error = bounded(receiver.receive()).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidIncomingMessage);
    assert_writer_closed(&reader);
}

#[tokio::test]
async fn pathname_listener_accepts_cloexec_connections() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("control.sock");
    let mut listener = Listener::bind(&path, 4).unwrap();
    let client = bounded(Seqpacket::connect(&path)).await.unwrap();
    let server = bounded(listener.accept()).await.unwrap();
    for socket in [&client, &server] {
        assert!(fcntl_getfd(socket).unwrap().contains(FdFlags::CLOEXEC));
    }
    bounded(client.send(b"hello", None)).await.unwrap();
    let (packet, descriptors) = bounded(server.receive()).await.unwrap();
    assert_eq!(packet, b"hello");
    assert!(descriptors.is_empty());
}

#[tokio::test]
async fn unexpected_credentials_are_rejected_and_rights_are_closed() {
    let (sender, receiver) = Seqpacket::pair().unwrap();
    net::sockopt::set_socket_passcred(&receiver, true).unwrap();
    let (reader, writer) = pipe();
    bounded(sender.send(b"message", Some(writer.as_fd()))).await.unwrap();
    drop(writer);
    let error = bounded(receiver.receive()).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidIncomingMessage);
    assert_writer_closed(&reader);
}

#[tokio::test]
async fn oversized_packet_is_rejected_and_its_descriptor_is_closed() {
    let (sender, receiver) = Seqpacket::pair().unwrap();
    let (reader, writer) = pipe();
    let packet = vec![0_u8; codec::MAX_PACKET_SIZE + 1];
    send_descriptors(&sender, &packet, &[writer.as_fd()]);
    drop(writer);
    let error = bounded(receiver.receive()).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidIncomingMessage);
    assert_writer_closed(&reader);
}

#[tokio::test]
async fn closed_peer_and_invalid_sends_report_errors() {
    let (sender, receiver) = Seqpacket::pair().unwrap();
    assert_eq!(
        bounded(sender.send(&[], None)).await.unwrap_err().kind(),
        ErrorKind::InvalidOutgoingMessage
    );
    assert_eq!(
        bounded(sender.send(&vec![0; codec::MAX_PACKET_SIZE + 1], None))
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidOutgoingMessage
    );
    drop(sender);
    assert_eq!(
        bounded(receiver.receive()).await.unwrap_err().kind(),
        ErrorKind::EndOfStream
    );
    // MSG_NOSIGNAL must turn a closed-peer send into an error rather than terminate the test process.
    assert!(bounded(receiver.send(b"closed", None)).await.is_err());
}

#[tokio::test]
async fn caller_can_cancel_a_blocked_send_without_leaking_rights_and_reuse_the_socket() {
    let (sender, receiver) = Seqpacket::pair().unwrap();
    let packet = vec![1_u8; codec::MAX_PACKET_SIZE];
    let mut queued = 0;
    let mut timed_out = false;
    for _ in 0..10000 {
        match timeout(Duration::from_millis(20), sender.send(&packet, None)).await {
            Ok(Ok(())) => queued += 1,
            Err(_) => {
                timed_out = true;
                break;
            }
            Ok(Err(error)) => panic!("unexpected send failure: {error}"),
        }
    }
    assert!(timed_out, "send did not reach the bounded queue limit");
    let (reader, writer) = pipe();
    assert!(
        timeout(Duration::from_millis(20), sender.send(&packet, Some(writer.as_fd())))
            .await
            .is_err()
    );
    drop(writer);
    assert_writer_closed(&reader);
    for _ in 0..queued {
        let (received, descriptors) = bounded(receiver.receive()).await.unwrap();
        assert_eq!(received, packet);
        assert!(descriptors.is_empty());
    }
    bounded(sender.send(b"after cancellation", None)).await.unwrap();
    assert_eq!(bounded(receiver.receive()).await.unwrap().0, b"after cancellation");
}

#[tokio::test]
async fn caller_can_cancel_receive_and_then_receive_a_descriptor() {
    let (sender, receiver) = Seqpacket::pair().unwrap();
    assert!(timeout(Duration::from_millis(20), receiver.receive()).await.is_err());
    let (reader, writer) = pipe();
    let message = attach();
    bounded(sender.send_message(&message, Some(writer.as_fd())))
        .await
        .unwrap();
    drop(writer);
    let (received, descriptor) = bounded(receiver.receive_message()).await.unwrap();
    assert_eq!(received, message);
    assert!(descriptor.is_some());
    drop(descriptor);
    assert_writer_closed(&reader);
}

#[tokio::test]
async fn caller_can_cancel_accept_and_then_accept_a_connection() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("control.sock");
    let mut listener = Listener::bind(&path, 4).unwrap();
    assert!(timeout(Duration::from_millis(20), listener.accept()).await.is_err());
    let client = bounded(Seqpacket::connect(&path)).await.unwrap();
    let server = bounded(listener.accept()).await.unwrap();
    bounded(client.send(b"after cancellation", None)).await.unwrap();
    assert_eq!(bounded(server.receive()).await.unwrap().0, b"after cancellation");
}

fn fill_listen_queue(path: &std::path::Path) -> Vec<OwnedFd> {
    let address = net::SocketAddrUnix::new(path).unwrap();
    let mut clients = Vec::new();
    for _ in 0..16 {
        let fd = net::socket_with(
            net::AddressFamily::UNIX,
            net::SocketType::SEQPACKET,
            net::SocketFlags::NONBLOCK | net::SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        match net::connect(&fd, &address) {
            Ok(()) => clients.push(fd),
            Err(Errno::AGAIN) => return clients,
            Err(error) => panic!("unexpected connect failure: {error}"),
        }
    }
    panic!("listen queue did not fill");
}

#[tokio::test]
async fn full_listen_queue_returns_an_error_and_connect_can_retry_after_accept() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("control.sock");
    let mut listener = Listener::bind(&path, 1).unwrap();
    let queued = fill_listen_queue(&path);
    let error = bounded(Seqpacket::connect(&path))
        .await
        .err()
        .expect("full listen queue");
    assert_eq!(error.kind(), ErrorKind::WouldBlock);
    assert_eq!(error.raw_os_error(), Some(Errno::AGAIN.raw_os_error()));
    for _ in &queued {
        bounded(listener.accept()).await.unwrap();
    }
    let client = bounded(Seqpacket::connect(&path)).await.unwrap();
    let server = bounded(listener.accept()).await.unwrap();
    bounded(client.send(b"connected", None)).await.unwrap();
    assert_eq!(bounded(server.receive()).await.unwrap().0, b"connected");
}

#[tokio::test]
async fn binding_does_not_replace_existing_files_or_sockets() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("regular");
    std::fs::write(&file, b"keep").unwrap();
    assert!(Listener::bind(&file, 1).is_err());
    assert_eq!(std::fs::read(&file).unwrap(), b"keep");
    let path = directory.path().join("control.sock");
    let mut listener = Listener::bind(&path, 1).unwrap();
    assert!(Listener::bind(&path, 1).is_err());
    let _client = bounded(Seqpacket::connect(&path)).await.unwrap();
    bounded(listener.accept()).await.unwrap();
}

#[tokio::test]
async fn invalid_paths_and_missing_listener_are_reported() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("absent.sock");
    let error = bounded(Seqpacket::connect(&path))
        .await
        .err()
        .expect("missing listener");
    assert_eq!(error.kind(), ErrorKind::ResourceNotFound);
    for path in [
        std::path::PathBuf::from("relative.sock"),
        format!("/{}", "a".repeat(107)).into(),
    ] {
        let error = bounded(Seqpacket::connect(&path)).await.err().expect("invalid path");
        assert_eq!(error.kind(), ErrorKind::InvalidArgument);
        assert!(Listener::bind(&path, 1).is_err());
    }
}
