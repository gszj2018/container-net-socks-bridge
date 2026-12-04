use std::time::Duration;

use rustix::io::{FdFlags, fcntl_getfd};
use tokio::time::timeout;

use super::Seqpacket;
use crate::common::unix::listener::Listener;

#[tokio::test]
async fn pathname_connections_have_cloexec() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("control.sock");
    let mut listener = Listener::bind(&path, 4).unwrap();
    let client = timeout(Duration::from_secs(1), Seqpacket::connect(&path))
        .await
        .unwrap()
        .unwrap();
    let server = timeout(Duration::from_secs(1), listener.accept())
        .await
        .unwrap()
        .unwrap();
    for socket in [&client, &server] {
        assert!(fcntl_getfd(socket.0.get_ref()).unwrap().contains(FdFlags::CLOEXEC));
    }
}
