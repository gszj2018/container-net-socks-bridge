#![cfg(feature = "sink")]

use std::fs;
#[cfg(feature = "test-kit")]
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, symlink};
use std::path::Path;
use std::time::Duration;

use container_net_socks_bridge::common::error::ErrorKind;
use container_net_socks_bridge::common::unix::listener::Listener;
use container_net_socks_bridge::common::unix::seqpacket::Seqpacket;
use container_net_socks_bridge::sink::config::SinkConfig;
use container_net_socks_bridge::sink::daemon::Daemon;
use rustix::fs::{CWD, Mode, mkfifoat};
use tokio::time::timeout;

fn config(directory: &Path) -> SinkConfig {
    let mut config: SinkConfig = toml::from_str(include_str!("../configs/sink.toml")).unwrap();
    config.instance.lock_path = directory.join("instance.lock");
    config.control.socket_path = directory.join("control.sock");
    config.mapdns.auto_resolv_conf_path = Some(directory.join("resolv.conf"));
    config
}

fn resolver_path(config: &SinkConfig) -> &Path {
    config.mapdns.auto_resolv_conf_path.as_deref().unwrap()
}

async fn exchange(daemon: &mut Daemon, path: &Path) {
    timeout(Duration::from_secs(2), async {
        let client = Seqpacket::connect(path).await.unwrap();
        let accepted = daemon.accept().await.unwrap();
        client.send(b"startup probe", None).await.unwrap();
        let (packet, descriptors) = accepted.receive().await.unwrap();
        assert_eq!(packet, b"startup probe");
        assert!(descriptors.is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn startup_updates_resolver_binds_with_permissions_and_cleans_up_under_lock() {
    let directory = tempfile::tempdir().unwrap();
    let mut config = config(directory.path());
    let probe = directory.path().join("group-probe.sock");
    let listener = Listener::bind(&probe, 1).unwrap();
    let kernel_gid = fs::symlink_metadata(&probe).unwrap().gid();
    drop(listener);
    fs::remove_file(probe).unwrap();
    let effective_gid = rustix::process::getegid().as_raw();
    for (mode, gid, expected_gid) in [(0o600, None, kernel_gid), (0o660, Some(effective_gid), effective_gid)] {
        config.control.socket_mode = mode;
        config.control.socket_gid = gid;
        let resolver = resolver_path(&config);
        fs::write(resolver, "nameserver 203.0.113.111\nsearch obsolete.test\n").unwrap();
        let mut daemon = Daemon::bind(&config).unwrap();
        assert_eq!(fs::read_to_string(resolver).unwrap(), "nameserver 198.18.0.2\n");
        let metadata = fs::symlink_metadata(&config.control.socket_path).unwrap();
        assert!(metadata.file_type().is_socket());
        assert_eq!(metadata.mode() & 0o777, mode);
        assert_eq!(metadata.gid(), expected_gid);
        exchange(&mut daemon, &config.control.socket_path).await;
        let lock_inode = fs::metadata(&config.instance.lock_path).unwrap().ino();
        drop(daemon);
        assert!(!config.control.socket_path.exists());
        assert_eq!(fs::metadata(&config.instance.lock_path).unwrap().ino(), lock_inode);
    }
}

#[cfg(feature = "test-kit")]
#[tokio::test]
async fn draining_stops_admission_before_cleanup_and_keeps_the_instance_lock() {
    use container_net_socks_bridge::test_kit;
    use tokio::sync::oneshot;
    use tokio::time::Instant;
    use tokio_util::task::{AbortOnDropHandle, TaskTracker};

    let directory = tempfile::tempdir().unwrap();
    let config = config(directory.path());
    fs::write(resolver_path(&config), "pre-provisioned\n").unwrap();
    let mut daemon = Daemon::bind(&config).unwrap();
    let client = timeout(Duration::from_secs(2), Seqpacket::connect(&config.control.socket_path))
        .await
        .unwrap()
        .unwrap();
    let lock = fs::File::options()
        .read(true)
        .write(true)
        .open(&config.instance.lock_path)
        .unwrap();
    let sessions = TaskTracker::new();
    let (release, released) = oneshot::channel();
    let session = AbortOnDropHandle::new(sessions.spawn(async move { released.await.unwrap() }));
    {
        let drain = test_kit::drain_daemon(&mut daemon, Instant::now() + Duration::from_secs(60), &sessions);
        tokio::pin!(drain);
        tokio::select! {
            biased;
            () = &mut drain => panic!("drain returned while a session was still tracked"),
            () = std::future::ready(()) => (),
        }
        assert!(sessions.is_closed());
        assert!(!config.control.socket_path.exists());
        assert!(
            timeout(Duration::from_secs(2), client.receive())
                .await
                .unwrap()
                .is_err()
        );
        assert_eq!(
            io::Error::from(lock.try_lock().unwrap_err()).kind(),
            io::ErrorKind::WouldBlock
        );
        release.send(()).unwrap();
        timeout(Duration::from_secs(2), drain).await.unwrap();
    }
    session.await.unwrap();
    assert_eq!(
        io::Error::from(lock.try_lock().unwrap_err()).kind(),
        io::ErrorKind::WouldBlock
    );
    drop(daemon);
    lock.try_lock().unwrap();
}

#[tokio::test]
async fn lock_competition_does_not_modify_resolver_or_existing_listener() {
    let directory = tempfile::tempdir().unwrap();
    let mut config = config(directory.path());
    fs::write(resolver_path(&config), "pre-provisioned\n").unwrap();
    let mut daemon = Daemon::bind(&config).unwrap();
    let socket_inode = fs::symlink_metadata(&config.control.socket_path).unwrap().ino();
    config.mapdns.address = "192.0.2.2".into();
    assert_eq!(Daemon::bind(&config).err().unwrap().kind(), ErrorKind::InstanceBusy);
    assert_eq!(
        fs::read_to_string(resolver_path(&config)).unwrap(),
        "nameserver 198.18.0.2\n"
    );
    assert_eq!(
        fs::symlink_metadata(&config.control.socket_path).unwrap().ino(),
        socket_inode
    );
    exchange(&mut daemon, &config.control.socket_path).await;
    drop(daemon);
    let _next = Daemon::bind(&config).unwrap();
    assert_eq!(
        fs::read_to_string(resolver_path(&config)).unwrap(),
        "nameserver 192.0.2.2\n"
    );
}

#[tokio::test]
async fn invalid_configuration_and_lock_open_failure_precede_resolver_writes() {
    let directory = tempfile::tempdir().unwrap();
    let mut config = config(directory.path());
    fs::write(resolver_path(&config), "unchanged").unwrap();
    config.limits.max_sessions = 0;
    assert_eq!(
        Daemon::bind(&config).err().unwrap().kind(),
        ErrorKind::InvalidConfiguration
    );
    assert!(!config.instance.lock_path.exists());
    config.limits.max_sessions = 64;
    config.instance.lock_path = directory.path().join("missing/instance.lock");
    assert!(Daemon::bind(&config).is_err());
    assert!(!directory.path().join("missing").exists());
    assert!(!config.control.socket_path.exists());
    assert_eq!(fs::read_to_string(resolver_path(&config)).unwrap(), "unchanged");
}

#[tokio::test]
async fn symlink_and_fifo_lock_paths_are_rejected_before_startup_side_effects() {
    let directory = tempfile::tempdir().unwrap();
    let config = config(directory.path());
    let target = directory.path().join("regular-file");
    fs::write(&target, "untouched target").unwrap();
    let resolver = resolver_path(&config);
    fs::write(resolver, "unchanged").unwrap();

    symlink(&target, &config.instance.lock_path).unwrap();
    let error = Daemon::bind(&config).err().unwrap();
    assert_eq!(error.raw_os_error(), Some(libc::ELOOP));
    assert_eq!(fs::read_to_string(&target).unwrap(), "untouched target");
    assert_eq!(fs::read_to_string(resolver).unwrap(), "unchanged");
    assert!(!config.control.socket_path.exists());

    fs::remove_file(&config.instance.lock_path).unwrap();
    mkfifoat(CWD, &config.instance.lock_path, Mode::RUSR | Mode::WUSR).unwrap();
    let error = Daemon::bind(&config).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::InvalidPathType);
    assert_eq!(fs::read_to_string(resolver).unwrap(), "unchanged");
    assert!(!config.control.socket_path.exists());
}

#[tokio::test]
async fn nonstandard_dns_port_starts_without_a_resolver_file() {
    let directory = tempfile::tempdir().unwrap();
    let mut config = config(directory.path());
    config.mapdns.port = 5353;
    config.mapdns.auto_resolv_conf_path = Some(directory.path().join("missing/resolv.conf"));
    let mut daemon = Daemon::bind(&config).unwrap();
    assert!(!directory.path().join("missing").exists());
    exchange(&mut daemon, &config.control.socket_path).await;
}

#[tokio::test]
async fn omitted_resolver_path_leaves_existing_file_untouched() {
    let directory = tempfile::tempdir().unwrap();
    let mut config = config(directory.path());
    let resolver = config.mapdns.auto_resolv_conf_path.take().unwrap();
    fs::write(&resolver, "unchanged").unwrap();
    for port in [53, 5353] {
        config.mapdns.port = port;
        let mut daemon = Daemon::bind(&config).unwrap();
        assert_eq!(fs::read_to_string(&resolver).unwrap(), "unchanged");
        exchange(&mut daemon, &config.control.socket_path).await;
    }
}

#[tokio::test]
async fn startup_rejects_non_socket_paths() {
    let directory = tempfile::tempdir().unwrap();
    let mut config = config(directory.path());
    config.mapdns.port = 5353;
    let target = directory.path().join("target");
    fs::write(&target, "unchanged").unwrap();
    fs::write(&config.control.socket_path, "not a socket").unwrap();
    assert!(Daemon::bind(&config).is_err());
    assert_eq!(fs::read_to_string(&config.control.socket_path).unwrap(), "not a socket");
    fs::remove_file(&config.control.socket_path).unwrap();
    symlink(&target, &config.control.socket_path).unwrap();
    assert!(Daemon::bind(&config).is_err());
    assert!(
        fs::symlink_metadata(&config.control.socket_path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read_to_string(target).unwrap(), "unchanged");
}
