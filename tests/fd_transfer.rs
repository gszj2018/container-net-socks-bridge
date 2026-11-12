use std::io::{self, IoSlice};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::time::Duration;

use container_net_socks_bridge::common::protocol::codec;
use container_net_socks_bridge::common::protocol::message::{AttachTun, Hello, Message, SessionKey};
use container_net_socks_bridge::common::unix::listener::Listener;
use container_net_socks_bridge::common::unix::seqpacket::Seqpacket;
use rustix::event::{EventfdFlags, eventfd};
use rustix::io::{Errno, FdFlags, fcntl_getfd, read};
use rustix::net::{self, SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
use rustix::pipe::{PipeFlags, pipe_with};

const DEADLINE: Duration = Duration::from_secs(1);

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
        attach_seq: 0,
        interface: "tun0".into(),
        mtu: 1500,
        ipv4_cidr: "198.18.0.1/32".into(),
    })
}

fn attach() -> Message {
    Message::AttachTun(AttachTun {
        session: SessionKey {
            sink_epoch: [1; 16],
            session_id: 1,
        },
        interface: "tun0".into(),
        ifindex: 1,
        token: "token".into(),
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
    sender.send(b"fd", Some(fd.as_fd()), DEADLINE).await.unwrap();
    let (packet, received) = receiver.receive(DEADLINE).await.unwrap();
    assert_eq!(packet, b"fd");
    assert_eq!(received.len(), 1);
    assert!(fcntl_getfd(&received[0]).unwrap().contains(FdFlags::CLOEXEC));
}

#[tokio::test]
async fn messages_transfer_exactly_the_required_descriptors() {
    let (sender, receiver) = Seqpacket::pair().unwrap();
    let fd = eventfd(0, EventfdFlags::CLOEXEC).unwrap();
    let message = attach();
    sender.send_message(&message, Some(fd.as_fd()), DEADLINE).await.unwrap();
    let (received, descriptor) = receiver.receive_message(DEADLINE).await.unwrap();
    assert_eq!(received, message);
    assert!(
        fcntl_getfd(descriptor.as_ref().unwrap())
            .unwrap()
            .contains(FdFlags::CLOEXEC)
    );
    let message = hello();
    sender.send_message(&message, None, DEADLINE).await.unwrap();
    let (received, descriptor) = receiver.receive_message(DEADLINE).await.unwrap();
    assert_eq!(received, message);
    assert!(descriptor.is_none());
    for (message, descriptor) in [(hello(), Some(fd.as_fd())), (attach(), None)] {
        let error = sender.send_message(&message, descriptor, DEADLINE).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}

#[tokio::test]
async fn unexpected_descriptor_is_closed_on_rejection() {
    let (sender, receiver) = Seqpacket::pair().unwrap();
    let (reader, writer) = pipe();
    sender
        .send(&codec::encode(&hello()).unwrap(), Some(writer.as_fd()), DEADLINE)
        .await
        .unwrap();
    drop(writer);
    let error = receiver.receive_message(DEADLINE).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_writer_closed(&reader);
}

#[tokio::test]
async fn closing_receiver_releases_queued_descriptor() {
    let (sender, receiver) = Seqpacket::pair().unwrap();
    let (reader, writer) = pipe();
    sender.send(b"queued", Some(writer.as_fd()), DEADLINE).await.unwrap();
    drop(writer);
    drop(receiver);
    assert_writer_closed(&reader);
}

#[tokio::test]
async fn malformed_and_semantically_invalid_packets_close_received_descriptors() {
    let mut invalid = attach();
    if let Message::AttachTun(value) = &mut invalid {
        value.ifindex = 0;
    }
    for packet in [b"bad packet".to_vec(), codec::encode(&invalid).unwrap()] {
        let (sender, receiver) = Seqpacket::pair().unwrap();
        let (reader, writer) = pipe();
        sender.send(&packet, Some(writer.as_fd()), DEADLINE).await.unwrap();
        drop(writer);
        assert_eq!(
            receiver.receive_message(DEADLINE).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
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
        receiver.receive(DEADLINE).await.unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert_writer_closed(&reader);
}

#[tokio::test]
async fn invalid_outbound_metadata_is_rejected_without_queueing_a_packet() {
    let (sender, receiver) = Seqpacket::pair().unwrap();
    let mut invalid = hello();
    if let Message::Hello(value) = &mut invalid {
        value.interface = "lo".into();
    }
    assert_eq!(
        sender.send_message(&invalid, None, DEADLINE).await.unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    sender.send_message(&hello(), None, DEADLINE).await.unwrap();
    assert_eq!(receiver.receive_message(DEADLINE).await.unwrap().0, hello());
}

#[tokio::test]
async fn attach_without_descriptor_is_rejected() {
    let (sender, receiver) = Seqpacket::pair().unwrap();
    sender
        .send(&codec::encode(&attach()).unwrap(), None, DEADLINE)
        .await
        .unwrap();
    let error = receiver.receive_message(DEADLINE).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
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
        receiver.receive_message(DEADLINE).await.unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_writer_closed(&reader);
}

#[tokio::test]
async fn truncated_ancillary_data_closes_all_descriptors() {
    let (sender, receiver) = Seqpacket::pair().unwrap();
    let (reader, writer) = pipe();
    send_descriptors(&sender, b"truncated", &[writer.as_fd(); 32]);
    drop(writer);
    let error = receiver.receive(DEADLINE).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_writer_closed(&reader);
}

#[tokio::test]
async fn pathname_listener_accepts_cloexec_connections() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("control.sock");
    let listener = Listener::bind(&path, 4).unwrap();
    let client = Seqpacket::connect(&path, DEADLINE).await.unwrap();
    let server = listener.accept(DEADLINE).await.unwrap();
    for socket in [&client, &server] {
        assert!(fcntl_getfd(socket).unwrap().contains(FdFlags::CLOEXEC));
    }
    client.send(b"hello", None, DEADLINE).await.unwrap();
    let (packet, descriptors) = server.receive(DEADLINE).await.unwrap();
    assert_eq!(packet, b"hello");
    assert!(descriptors.is_empty());
}

#[tokio::test]
async fn unexpected_credentials_are_rejected_and_rights_are_closed() {
    let (sender, receiver) = Seqpacket::pair().unwrap();
    net::sockopt::set_socket_passcred(&receiver, true).unwrap();
    let (reader, writer) = pipe();
    sender.send(b"message", Some(writer.as_fd()), DEADLINE).await.unwrap();
    drop(writer);
    let error = receiver.receive(DEADLINE).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_writer_closed(&reader);
}

#[tokio::test]
async fn oversized_packet_is_rejected_and_its_descriptor_is_closed() {
    let (sender, receiver) = Seqpacket::pair().unwrap();
    let (reader, writer) = pipe();
    let packet = vec![0_u8; codec::MAX_PACKET_SIZE + 1];
    send_descriptors(&sender, &packet, &[writer.as_fd()]);
    drop(writer);
    let error = receiver.receive(DEADLINE).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_writer_closed(&reader);
}

#[tokio::test]
async fn closed_peer_and_invalid_sends_report_errors() {
    let (sender, receiver) = Seqpacket::pair().unwrap();
    assert_eq!(
        sender.send(&[], None, DEADLINE).await.unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        sender
            .send(&vec![0; codec::MAX_PACKET_SIZE + 1], None, DEADLINE)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    drop(sender);
    assert_eq!(
        receiver.receive(DEADLINE).await.unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    // MSG_NOSIGNAL must turn a closed-peer send into an error rather than terminate the test process.
    assert!(receiver.send(b"closed", None, DEADLINE).await.is_err());
}

#[tokio::test]
async fn send_obeys_deadline_when_peer_does_not_read() {
    let (sender, _receiver) = Seqpacket::pair().unwrap();
    let packet = vec![1_u8; codec::MAX_PACKET_SIZE];
    let mut timed_out = false;
    for _ in 0..10000 {
        match sender.send(&packet, None, Duration::from_millis(20)).await {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                timed_out = true;
                break;
            }
            Err(error) => panic!("unexpected send failure: {error}"),
        }
    }
    assert!(timed_out, "send did not reach the bounded queue limit");
    let (reader, writer) = pipe();
    let error = sender
        .send(&packet, Some(writer.as_fd()), Duration::from_millis(20))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    drop(writer);
    assert_writer_closed(&reader);
}

#[tokio::test]
async fn receive_has_a_bounded_deadline_and_can_be_reused_after_timeout() {
    let (sender, receiver) = Seqpacket::pair().unwrap();
    let error = receiver.receive(Duration::from_millis(20)).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    sender.send(b"after timeout", None, DEADLINE).await.unwrap();
    assert_eq!(receiver.receive(DEADLINE).await.unwrap().0, b"after timeout");
}

#[tokio::test]
async fn accept_has_a_bounded_deadline() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("control.sock");
    let listener = Listener::bind(&path, 4).unwrap();
    let error = listener
        .accept(Duration::from_millis(20))
        .await
        .err()
        .expect("accept unexpectedly succeeded");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    let _client = Seqpacket::connect(&path, DEADLINE).await.unwrap();
    listener.accept(DEADLINE).await.unwrap();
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
async fn connect_retries_a_full_unix_listen_queue_with_an_overall_deadline() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("control.sock");
    let listener = Listener::bind(&path, 1).unwrap();
    let queued = fill_listen_queue(&path);
    let error = Seqpacket::connect(&path, Duration::from_millis(20))
        .await
        .err()
        .expect("queue is full");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    let (client, server) = tokio::join!(Seqpacket::connect(&path, DEADLINE), async {
        tokio::time::sleep(Duration::from_millis(20)).await;
        for _ in &queued {
            listener.accept(DEADLINE).await.unwrap();
        }
        listener.accept(DEADLINE).await.unwrap()
    });
    client.unwrap().send(b"connected", None, DEADLINE).await.unwrap();
    assert_eq!(server.receive(DEADLINE).await.unwrap().0, b"connected");
}

#[tokio::test]
async fn binding_does_not_replace_existing_files_or_sockets() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("regular");
    std::fs::write(&file, b"keep").unwrap();
    assert!(Listener::bind(&file, 1).is_err());
    assert_eq!(std::fs::read(&file).unwrap(), b"keep");
    let path = directory.path().join("control.sock");
    let listener = Listener::bind(&path, 1).unwrap();
    assert!(Listener::bind(&path, 1).is_err());
    let _client = Seqpacket::connect(&path, DEADLINE).await.unwrap();
    listener.accept(DEADLINE).await.unwrap();
}

#[tokio::test]
async fn invalid_paths_and_missing_listener_are_reported() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("absent.sock");
    let error = Seqpacket::connect(&path, DEADLINE)
        .await
        .err()
        .expect("missing listener");
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    for path in [
        std::path::PathBuf::from("relative.sock"),
        format!("/{}", "a".repeat(107)).into(),
    ] {
        let error = Seqpacket::connect(&path, DEADLINE).await.err().expect("invalid path");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(Listener::bind(&path, 1).is_err());
    }
}
