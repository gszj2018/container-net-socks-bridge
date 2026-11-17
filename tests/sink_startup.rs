#![cfg(feature = "sink")]

use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, symlink};
use std::path::Path;
use std::time::Duration;

use container_net_socks_bridge::common::unix::listener::Listener;
use container_net_socks_bridge::common::unix::seqpacket::Seqpacket;
use container_net_socks_bridge::sink::config::SinkConfig;
use container_net_socks_bridge::sink::daemon::Daemon;
use tokio::time::timeout;

fn config(directory: &Path) -> SinkConfig {
    let mut config = SinkConfig::default();
    config.instance.lock_path = directory.join("instance.lock");
    config.control.socket_path = directory.join("control.sock");
    config.mapdns.resolv_conf_path = directory.join("resolv.conf");
    config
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
    for mode in [0o600, 0o660] {
        config.control.socket_mode = mode;
        fs::write(
            &config.mapdns.resolv_conf_path,
            "nameserver 203.0.113.111\nsearch obsolete.test\n",
        )
        .unwrap();
        let mut daemon = Daemon::bind(&config).unwrap();
        assert_eq!(
            fs::read_to_string(&config.mapdns.resolv_conf_path).unwrap(),
            "nameserver 198.18.0.2\n"
        );
        let metadata = fs::symlink_metadata(&config.control.socket_path).unwrap();
        assert!(metadata.file_type().is_socket());
        assert_eq!(metadata.mode() & 0o777, mode);
        assert_eq!(metadata.gid(), config.control.socket_gid);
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
    use tokio::time::Instant;

    for cleanup_fails in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let config = config(directory.path());
        fs::write(&config.mapdns.resolv_conf_path, "pre-provisioned\n").unwrap();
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
        let result = tokio::select! {
            biased;
            _ = tokio::time::sleep(Duration::from_secs(2)) => panic!("daemon admission cleanup did not finish"),
            result = test_kit::drain_daemon(&mut daemon, Instant::now() + Duration::from_secs(60), async {
                assert!(!config.control.socket_path.exists());
                assert!(client.receive().await.is_err());
                assert_eq!(
                    io::Error::from(lock.try_lock().unwrap_err()).kind(),
                    io::ErrorKind::WouldBlock
                );
                if cleanup_fails {
                    Err(io::Error::other("controlled cleanup failure"))
                } else {
                    Ok(())
                }
            }) => result,
        };
        if cleanup_fails {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Other);
        } else {
            result.unwrap();
        }
        assert_eq!(
            io::Error::from(lock.try_lock().unwrap_err()).kind(),
            io::ErrorKind::WouldBlock
        );
        drop(daemon);
        lock.try_lock().unwrap();
    }
}

#[tokio::test]
async fn lock_competition_does_not_modify_resolver_or_existing_listener() {
    let directory = tempfile::tempdir().unwrap();
    let mut config = config(directory.path());
    fs::write(&config.mapdns.resolv_conf_path, "pre-provisioned\n").unwrap();
    let mut daemon = Daemon::bind(&config).unwrap();
    let socket_inode = fs::symlink_metadata(&config.control.socket_path).unwrap().ino();
    config.mapdns.address = "192.0.2.2".into();
    assert_eq!(Daemon::bind(&config).err().unwrap().kind(), io::ErrorKind::WouldBlock);
    assert_eq!(
        fs::read_to_string(&config.mapdns.resolv_conf_path).unwrap(),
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
        fs::read_to_string(&config.mapdns.resolv_conf_path).unwrap(),
        "nameserver 192.0.2.2\n"
    );
}

#[tokio::test]
async fn invalid_configuration_and_lock_open_failure_precede_resolver_writes() {
    let directory = tempfile::tempdir().unwrap();
    let mut config = config(directory.path());
    fs::write(&config.mapdns.resolv_conf_path, "unchanged").unwrap();
    config.limits.max_sessions = 0;
    assert_eq!(Daemon::bind(&config).err().unwrap().kind(), io::ErrorKind::InvalidInput);
    assert!(!config.instance.lock_path.exists());
    config.limits.max_sessions = 64;
    config.instance.lock_path = directory.path().join("missing/instance.lock");
    assert!(Daemon::bind(&config).is_err());
    assert!(!directory.path().join("missing").exists());
    assert!(!config.control.socket_path.exists());
    assert_eq!(
        fs::read_to_string(&config.mapdns.resolv_conf_path).unwrap(),
        "unchanged"
    );
}

#[tokio::test]
async fn resolver_file_errors_preserve_stale_socket_and_allow_a_later_start() {
    let directory = tempfile::tempdir().unwrap();
    let config = config(directory.path());
    drop(Listener::bind(&config.control.socket_path, 1).unwrap());
    let socket_inode = fs::symlink_metadata(&config.control.socket_path).unwrap().ino();
    let target = directory.path().join("target");
    fs::write(&target, "unchanged").unwrap();
    for kind in ["missing", "symlink", "directory"] {
        match kind {
            "missing" => (),
            "symlink" => symlink(&target, &config.mapdns.resolv_conf_path).unwrap(),
            "directory" => fs::create_dir(&config.mapdns.resolv_conf_path).unwrap(),
            _ => unreachable!(),
        }
        assert!(Daemon::bind(&config).is_err());
        assert_eq!(
            fs::symlink_metadata(&config.control.socket_path).unwrap().ino(),
            socket_inode
        );
        match kind {
            "missing" => (),
            "symlink" => fs::remove_file(&config.mapdns.resolv_conf_path).unwrap(),
            "directory" => fs::remove_dir(&config.mapdns.resolv_conf_path).unwrap(),
            _ => unreachable!(),
        }
    }
    assert_eq!(fs::read_to_string(target).unwrap(), "unchanged");
    fs::write(&config.mapdns.resolv_conf_path, "old resolver\n").unwrap();
    let mut daemon = Daemon::bind(&config).unwrap();
    exchange(&mut daemon, &config.control.socket_path).await;
}

#[tokio::test]
async fn nonstandard_dns_port_starts_without_a_resolver_file() {
    let directory = tempfile::tempdir().unwrap();
    let mut config = config(directory.path());
    config.mapdns.port = 5353;
    config.mapdns.resolv_conf_path = directory.path().join("missing/resolv.conf");
    let mut daemon = Daemon::bind(&config).unwrap();
    assert!(!directory.path().join("missing").exists());
    exchange(&mut daemon, &config.control.socket_path).await;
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
