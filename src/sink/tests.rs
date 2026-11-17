use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::ExitStatus;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use rustix::fs::{CWD, Mode, mkfifoat};
use rustix::io::{FdFlags, fcntl_getfd};

use super::config::SinkConfig;
use super::instance_lock::InstanceLock;
use super::resolv_conf;
use super::{mapdns, session, supervisor};
use crate::common::protocol::message::{Message, Offer, SessionKey, SessionMessage};
use crate::common::unix::seqpacket::Seqpacket;

#[test]
fn sink_timeout_bounds_and_relationships_are_enforced() {
    let baseline = [
        ("control.handshake_timeout_ms", 86_400_000_u64),
        ("session.heartbeat_interval_ms", 1),
        ("session.lease_timeout_ms", 86_400_000),
        ("worker.startup_timeout_ms", 1),
        ("shutdown.drain_timeout_ms", 86_400_000),
    ];
    for (field, minimum, maximum) in [
        ("control.handshake_timeout_ms", 2, 86_400_000),
        ("session.heartbeat_interval_ms", 1, 28_800_000),
        ("session.lease_timeout_ms", 3, 86_400_000),
        ("worker.startup_timeout_ms", 1, 86_399_999),
        ("shutdown.drain_timeout_ms", 1, 86_400_000),
    ] {
        for (value, valid) in [
            (0, false),
            (minimum, true),
            (maximum, true),
            (maximum + 1, false),
            (86_400_001, false),
        ] {
            let input: String = baseline
                .iter()
                .map(|(key, default)| {
                    let value = if *key == field { value } else { *default };
                    format!("{key} = {value}\n")
                })
                .collect();
            let config: SinkConfig = toml::from_str(&input).unwrap();
            assert_eq!(config.validate().is_ok(), valid, "{field} = {value}");
        }
    }
}

#[test]
fn sink_scalar_boundaries_and_unknown_fields_are_enforced() {
    for (field, minimum, maximum) in [
        ("control.listen_backlog", 1_u64, 65535),
        ("socks5.port", 1, 65535),
        ("mapdns.port", 1, 65535),
        ("control.socket_gid", 0, 4294967294),
        ("limits.tun_mtu_min", 576, 9000),
        ("limits.tun_mtu_max", 576, 65535),
    ] {
        for value in [minimum, maximum] {
            let config: SinkConfig = toml::from_str(&format!("{field} = {value}")).unwrap();
            config.validate().unwrap();
        }
        for value in [minimum as i64 - 1, maximum as i64 + 1] {
            if let Ok(config) = toml::from_str::<SinkConfig>(&format!("{field} = {value}")) {
                assert!(config.validate().is_err(), "accepted {field} = {value}");
            }
        }
    }
    for (prefix, cache, valid) in [
        (31, 1_u64, true),
        (31, 2, false),
        (32, 1, false),
        (14, 262143, true),
        (14, 262144, false),
        (1, 2147483647, true),
        (1, 2147483648, false),
    ] {
        let pool = if prefix == 1 { "0.0.0.0/1" } else { "100.64.0.0/10" };
        let dns = if prefix == 1 { "192.0.2.2" } else { "198.18.0.2" };
        let input = format!(
            "[mapdns]\naddress = '{dns}'\npool_cidr = '{pool}'\nsubnet_prefix_len = {prefix}\ncache_size = {cache}"
        );
        let config: SinkConfig = toml::from_str(&input).unwrap();
        assert_eq!(config.validate().is_ok(), valid, "/{prefix} with cache {cache}");
    }
    for table in [
        "control", "instance", "limits", "session", "worker", "socks5", "mapdns", "shutdown", "logging", "unknown",
    ] {
        assert!(
            toml::from_str::<SinkConfig>(&format!("[{table}]\nunknown = 1")).is_err(),
            "accepted {table}"
        );
    }
    for field in ["control.socket_path", "instance.lock_path", "mapdns.resolv_conf_path"] {
        let input = format!("{field} = \"/bad\\u0000value\"");
        let config: SinkConfig = toml::from_str(&input).unwrap();
        assert!(config.validate().is_err(), "accepted NUL in {field}");
    }
    for (user, password) in [("bad\\u0000user", "secret"), ("user", "bad\\u0000secret")] {
        let config: SinkConfig =
            toml::from_str(&format!("[socks5]\nusername = \"{user}\"\npassword = \"{password}\"")).unwrap();
        assert!(config.validate().is_err());
    }
}

#[test]
fn sink_capacity_and_credentials_boundaries_are_enforced() {
    for (prefix, value, valid) in [
        ("[limits]\nmax_sessions = ", 0, false),
        ("[limits]\nmax_sessions = ", 1, true),
        ("[limits]\nmax_sessions = ", 1024, true),
        ("[limits]\nmax_sessions = ", 1025, false),
        ("[limits]\nmax_pending_handshakes = ", 0, false),
        ("[limits]\nmax_pending_handshakes = ", 1, true),
        ("[limits]\nmax_pending_handshakes = ", 4096, true),
        ("[limits]\nmax_pending_handshakes = ", 4097, false),
    ] {
        let config: SinkConfig = toml::from_str(&format!("{prefix}{value}")).unwrap();
        assert_eq!(config.validate().is_ok(), valid, "{prefix}{value}");
    }
    for (length, valid) in [(0, false), (1, true), (255, true), (256, false)] {
        let value = "x".repeat(length);
        let input = format!("[socks5]\nusername = '{value}'\npassword = '{value}'\n");
        let config: SinkConfig = toml::from_str(&input).unwrap();
        assert_eq!(config.validate().is_ok(), valid, "credential length {length}");
    }
}

fn parse(input: &str) -> Result<SinkConfig, toml::de::Error> {
    toml::from_str(input)
}

#[test]
fn defaults_and_explicit_proxy_credentials_validate() {
    let defaults = parse("").unwrap();
    defaults.validate().unwrap();
    assert_eq!(defaults.version, 1);
    assert_eq!(
        defaults.control.socket_path.to_str(),
        Some("/run/cnet-sbr/control.sock")
    );
    assert_eq!(
        (
            defaults.control.socket_mode,
            defaults.control.listen_backlog,
            defaults.control.handshake_timeout_ms
        ),
        (0o660, 64, 10000)
    );
    assert_eq!(
        defaults.instance.lock_path.to_str(),
        Some("/run/cnet-sbr-sink/instance.lock")
    );
    assert_eq!(
        (
            defaults.limits.max_sessions,
            defaults.limits.max_pending_handshakes,
            defaults.limits.tun_mtu_min,
            defaults.limits.tun_mtu_max
        ),
        (64, 32, 576, 9000)
    );
    assert_eq!(
        (
            defaults.session.heartbeat_interval_ms,
            defaults.session.lease_timeout_ms
        ),
        (2000, 6000)
    );
    assert_eq!(defaults.worker.startup_timeout_ms, 5000);
    assert_eq!(
        (
            defaults.socks5.address.as_str(),
            defaults.socks5.port,
            defaults.socks5.udp_mode.as_str()
        ),
        ("127.0.0.1", 1080, "udp")
    );
    assert!(defaults.socks5.username.is_none() && defaults.socks5.password.is_none());
    assert_eq!(
        (
            defaults.mapdns.address.as_str(),
            defaults.mapdns.port,
            defaults.mapdns.pool_cidr.as_str(),
            defaults.mapdns.subnet_prefix_len,
            defaults.mapdns.cache_size
        ),
        ("198.18.0.2", 53, "100.64.0.0/10", 14, 10000)
    );
    assert_eq!(
        defaults.mapdns.resolv_conf_path,
        Path::new("/etc/cnet-sbr/map-resolv.conf")
    );
    assert_eq!(defaults.shutdown.drain_timeout_ms, 15000);
    assert_eq!(
        (defaults.logging.level.as_str(), defaults.logging.format.as_str()),
        ("info", "text")
    );
    let config = parse("[socks5]\nusername = 'user'\npassword = 'secret'\n[mapdns]\nsubnet_prefix_len = 15\n").unwrap();
    config.validate().unwrap();
    assert_eq!(config.socks5.username.as_deref(), Some("user"));
}

#[test]
fn complete_sink_override_is_accepted() {
    let input = r#"
version = 1
[control]
socket_path = "/tmp/override.sock"
socket_mode = 0o600
socket_gid = 1234
listen_backlog = 12
handshake_timeout_ms = 15000
[instance]
lock_path = "/tmp/override.lock"
[limits]
max_sessions = 20
max_pending_handshakes = 10
tun_mtu_min = 600
tun_mtu_max = 8000
[session]
heartbeat_interval_ms = 1000
lease_timeout_ms = 4000
[worker]
startup_timeout_ms = 4000
[socks5]
address = "::1"
port = 1081
udp_mode = "tcp"
username = "user"
password = "secret"
[mapdns]
address = "192.0.2.2"
port = 5353
resolv_conf_path = "/tmp/custom-resolv.conf"
pool_cidr = "10.64.0.0/10"
subnet_prefix_len = 16
cache_size = 2000
[shutdown]
drain_timeout_ms = 6000
[logging]
level = "warn"
format = "json"
"#;
    let config = parse(input).unwrap();
    config.validate().unwrap();
    assert_eq!(config.version, 1);
    assert_eq!(config.control.socket_path.to_str(), Some("/tmp/override.sock"));
    assert_eq!(
        (
            config.control.socket_mode,
            config.control.socket_gid,
            config.control.listen_backlog,
            config.control.handshake_timeout_ms
        ),
        (0o600, 1234, 12, 15000)
    );
    assert_eq!(config.instance.lock_path.to_str(), Some("/tmp/override.lock"));
    assert_eq!(
        (
            config.limits.max_sessions,
            config.limits.max_pending_handshakes,
            config.limits.tun_mtu_min,
            config.limits.tun_mtu_max
        ),
        (20, 10, 600, 8000)
    );
    assert_eq!(
        (config.session.heartbeat_interval_ms, config.session.lease_timeout_ms),
        (1000, 4000)
    );
    assert_eq!(config.worker.startup_timeout_ms, 4000);
    assert_eq!(
        (
            config.socks5.address.as_str(),
            config.socks5.port,
            config.socks5.udp_mode.as_str()
        ),
        ("::1", 1081, "tcp")
    );
    assert_eq!(
        (config.socks5.username.as_deref(), config.socks5.password.as_deref()),
        (Some("user"), Some("secret"))
    );
    assert_eq!(
        (
            config.mapdns.address.as_str(),
            config.mapdns.port,
            config.mapdns.pool_cidr.as_str(),
            config.mapdns.subnet_prefix_len,
            config.mapdns.cache_size
        ),
        ("192.0.2.2", 5353, "10.64.0.0/10", 16, 2000)
    );
    assert_eq!(config.mapdns.resolv_conf_path, Path::new("/tmp/custom-resolv.conf"));
    assert_eq!(config.shutdown.drain_timeout_ms, 6000);
    assert_eq!(
        (config.logging.level.as_str(), config.logging.format.as_str()),
        ("warn", "json")
    );
}

#[test]
fn effective_group_is_used_as_default() {
    let expected = rustix::process::getegid().as_raw();
    assert_eq!(parse("").unwrap().control.socket_gid, expected);
    assert_eq!(parse("[control]\nsocket_gid = 1234").unwrap().control.socket_gid, 1234);
}

#[test]
fn hello_is_checked_against_sink_policy_independently_of_generation() {
    use crate::common::protocol::message::Hello;

    let config = SinkConfig::default();
    let mut hello = Hello {
        session_name: "unnamed".into(),
        attach_seq: 0,
        interface: "tun0".into(),
        mtu: 1500,
        ipv4_cidr: "198.18.0.1/32".into(),
    };
    for sequence in [0, u64::MAX, 1, 0] {
        hello.attach_seq = sequence;
        config.validate_hello(&hello).unwrap();
    }
    for mtu in [576, 9000] {
        hello.mtu = mtu;
        config.validate_hello(&hello).unwrap();
    }
    for mtu in [575, 9001] {
        hello.mtu = mtu;
        assert!(config.validate_hello(&hello).is_err());
    }
    hello.mtu = 1500;
    for address in ["198.18.0.2/32", "100.64.0.1/32", "100.127.255.255/32", "198.18.0.1/24"] {
        hello.ipv4_cidr = address.into();
        assert!(config.validate_hello(&hello).is_err(), "accepted {address}");
    }
}

#[test]
fn unknown_fields_and_invalid_sink_settings_are_rejected() {
    assert!(parse("unknown = 1").is_err());
    assert!(parse("[control]\nunknown = 1").is_err());
    for input in [
        "version = 2",
        "[control]\nsocket_mode = 0o666",
        "[limits]\nmax_sessions = 0",
        "[session]\nlease_timeout_ms = 5999",
        "[worker]\nstartup_timeout_ms = 10000",
        "[socks5]\nusername = 'user'",
        "[socks5]\naddress = 'proxy.example'",
        "[mapdns]\naddress = '100.64.0.1'",
        "[mapdns]\nsubnet_prefix_len = 32",
        "[mapdns]\ncache_size = 0",
        "[control]\nsocket_path = 'relative'",
        "[control]\nsocket_gid = 4294967295",
        "[control]\nlisten_backlog = 0",
        "[control]\nhandshake_timeout_ms = 0",
        "[instance]\nlock_path = 'relative'",
        "[limits]\nmax_pending_handshakes = 4097",
        "[limits]\ntun_mtu_min = 575",
        "[limits]\ntun_mtu_max = 65536",
        "[limits]\ntun_mtu_min = 9001",
        "[session]\nheartbeat_interval_ms = 0",
        "[socks5]\nport = 0",
        "[socks5]\nudp_mode = 'off'",
        "[socks5]\nusername = ''\npassword = 'secret'",
        "[mapdns]\nport = 0",
        "[mapdns]\nresolv_conf_path = ''",
        "[mapdns]\nresolv_conf_path = 'relative'",
        "[mapdns]\npool_cidr = '100.64.0.1/10'",
        "[mapdns]\nsubnet_prefix_len = 9",
        "[logging]\nlevel = 'bad'",
        "[logging]\nformat = 'bad'",
    ] {
        assert!(parse(input).unwrap().validate().is_err(), "accepted {input}");
    }
}

fn startup_config(directory: &Path) -> SinkConfig {
    let mut config = SinkConfig::default();
    config.instance.lock_path = directory.join("instance.lock");
    config.control.socket_path = directory.join("control.sock");
    config.mapdns.resolv_conf_path = directory.join("resolv.conf");
    config
}

#[test]
fn instance_lock_is_nonblocking_cloexec_and_keeps_its_inode() {
    isolated_process_test(
        "sink::tests::instance_lock_is_nonblocking_cloexec_and_keeps_its_inode",
        exercise_instance_lock(),
    );
}

async fn exercise_instance_lock() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("instance.lock");
    fs::write(&path, "stable inode").unwrap();
    let before = fs::metadata(&path).unwrap();
    let lock = InstanceLock::acquire(&path).unwrap();
    assert!(fcntl_getfd(&lock._file).unwrap().contains(FdFlags::CLOEXEC));
    let error = InstanceLock::acquire(&path).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    assert_eq!(fs::read_to_string(&path).unwrap(), "stable inode");
    drop(lock);
    let _next = InstanceLock::acquire(&path).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().ino(), before.ino());
}

#[test]
fn instance_lock_rejects_symlinks_special_files_and_missing_parents() {
    let directory = tempfile::tempdir().unwrap();
    let target = directory.path().join("target");
    fs::write(&target, "unchanged").unwrap();
    let link = directory.path().join("link");
    symlink(&target, &link).unwrap();
    let fifo = directory.path().join("fifo");
    mkfifoat(CWD, &fifo, Mode::RUSR | Mode::WUSR).unwrap();
    for path in [&link, &fifo, &directory.path().join("missing/instance.lock")] {
        assert!(InstanceLock::acquire(path).is_err());
    }
    assert_eq!(fs::read_to_string(target).unwrap(), "unchanged");
}

#[test]
fn resolver_update_preserves_inode_metadata_and_updates_existing_readers() {
    let directory = tempfile::tempdir().unwrap();
    let mut config = startup_config(directory.path());
    let path = &config.mapdns.resolv_conf_path;
    fs::write(
        path,
        "# old resolver with extra options\nnameserver 203.0.113.100\nsearch example.test\n",
    )
    .unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o640)).unwrap();
    let before = fs::metadata(path).unwrap();
    let mut reader = File::open(path).unwrap();
    for address in ["198.18.0.2", "192.0.2.222", "192.0.2.2"] {
        config.mapdns.address = address.into();
        resolv_conf::update(&config.mapdns).unwrap();
        let expected = format!("nameserver {address}\n");
        assert_eq!(fs::read_to_string(path).unwrap(), expected);
        reader.rewind().unwrap();
        let mut observed = String::new();
        reader.read_to_string(&mut observed).unwrap();
        assert_eq!(observed, expected);
        let after = fs::metadata(path).unwrap();
        assert_eq!((after.dev(), after.ino()), (before.dev(), before.ino()));
        assert_eq!(
            (after.uid(), after.gid(), after.mode()),
            (before.uid(), before.gid(), before.mode())
        );
        assert_eq!(after.len(), expected.len() as u64);
    }
}

#[test]
fn resolver_update_rejects_missing_symlink_and_nonregular_targets_without_truncation() {
    let directory = tempfile::tempdir().unwrap();
    let mut config = startup_config(directory.path());
    let target = directory.path().join("target");
    fs::write(&target, "unchanged").unwrap();
    let link = directory.path().join("link");
    symlink(&target, &link).unwrap();
    let fifo = directory.path().join("fifo");
    mkfifoat(CWD, &fifo, Mode::RUSR | Mode::WUSR).unwrap();
    for path in [
        directory.path().join("missing"),
        link,
        directory.path().to_path_buf(),
        fifo,
    ] {
        config.mapdns.resolv_conf_path = path;
        assert!(resolv_conf::update(&config.mapdns).is_err());
    }
    assert_eq!(fs::read_to_string(target).unwrap(), "unchanged");
}

#[derive(Clone, Default)]
struct StartupLog(Arc<Mutex<Vec<u8>>>);

impl Write for StartupLog {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn nonstandard_dns_port_warns_and_does_not_open_the_resolver_file() {
    let directory = tempfile::tempdir().unwrap();
    let mut config = startup_config(directory.path());
    config.mapdns.port = 5353;
    let logs = StartupLog::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        resolv_conf::update(&config.mapdns).unwrap();
        assert!(!config.mapdns.resolv_conf_path.exists());
        fs::write(&config.mapdns.resolv_conf_path, "unchanged").unwrap();
        resolv_conf::update(&config.mapdns).unwrap();
    });
    assert_eq!(
        fs::read_to_string(&config.mapdns.resolv_conf_path).unwrap(),
        "unchanged"
    );
    let output = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert_eq!(output.matches("skipping controlled resolv.conf update").count(), 2);
    assert!(output.contains("5353"));
}

#[test]
fn session_ids_never_reuse_and_exhaust_without_wrapping() {
    let mut ids = session::Ids {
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
        assert_eq!(session::matches_interface(requested, actual), valid);
    }
}

fn running_offer() -> Offer {
    let mut config = SinkConfig::default();
    config.session.heartbeat_interval_ms = 10;
    config.session.lease_timeout_ms = 30;
    mapdns::offer(
        &config,
        SessionKey {
            sink_epoch: [4; 16],
            session_id: 5,
        },
        0,
    )
    .unwrap()
}

#[tokio::test(start_paused = true)]
async fn running_session_refreshes_lease_only_with_current_ping_and_stops() {
    let (client, socket) = Seqpacket::pair().unwrap();
    let (_status, mut exited) = oneshot::channel();
    let offer = running_offer();
    let (result, ()) = tokio::join!(session::maintain(&socket, &mut exited, &offer), async {
        for _ in 0..3 {
            tokio::time::advance(Duration::from_millis(20)).await;
            client
                .send_message(
                    &Message::Ping(SessionMessage {
                        session: offer.session.clone(),
                    }),
                    None,
                )
                .await
                .unwrap();
            assert!(
                matches!(client.receive_message().await.unwrap(), (Message::Pong(value), None) if value.session == offer.session)
            );
        }
        client
            .send_message(
                &Message::Stop(SessionMessage {
                    session: offer.session.clone(),
                }),
                None,
            )
            .await
            .unwrap();
    });
    result.unwrap();
}

#[tokio::test(start_paused = true)]
async fn running_session_rejects_other_connections_key_and_unexpected_descriptors() {
    for send_fd in [false, true] {
        let (client, socket) = Seqpacket::pair().unwrap();
        let (_status, mut exited) = oneshot::channel();
        let offer = running_offer();
        let (read, _write) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
        let mut key = offer.session.clone();
        key.session_id += 1;
        let message = Message::Stop(SessionMessage { session: key });
        let (result, ()) = tokio::join!(session::maintain(&socket, &mut exited, &offer), async {
            if send_fd {
                use std::os::fd::AsFd;
                let packet = crate::common::protocol::codec::encode(&message).unwrap();
                client.send(&packet, Some(read.as_fd())).await.unwrap();
            } else {
                client.send_message(&message, None).await.unwrap();
            }
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }
}

#[tokio::test(start_paused = true)]
async fn running_session_ends_on_lease_worker_exit_or_supervisor_loss() {
    for reason in ["lease", "exit", "supervisor"] {
        let (client, socket) = Seqpacket::pair().unwrap();
        let (status, mut exited) = oneshot::channel();
        let mut status = Some(status);
        let offer = running_offer();
        let started = Instant::now();
        let (result, ()) = tokio::join!(session::maintain(&socket, &mut exited, &offer), async {
            client
                .send_message(
                    &Message::Ping(SessionMessage {
                        session: offer.session.clone(),
                    }),
                    None,
                )
                .await
                .unwrap();
            client.receive_message().await.unwrap();
            match reason {
                "exit" => {
                    status.take().unwrap().send(ExitStatus::from_raw(1 << 8)).unwrap();
                }
                "supervisor" => drop(status.take()),
                _ => (),
            }
        });
        if reason == "lease" {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
            assert_eq!(started.elapsed(), Duration::from_millis(30));
        } else {
            assert!(result.is_err());
            assert_eq!(started.elapsed(), Duration::ZERO);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn blocked_pong_has_a_fixed_budget_even_when_more_pings_arrive() {
    let (client, socket) = Seqpacket::pair().unwrap();
    let payload = [0_u8];
    loop {
        match rustix::net::send(
            &socket,
            &payload,
            rustix::net::SendFlags::DONTWAIT | rustix::net::SendFlags::NOSIGNAL,
        ) {
            Ok(_) => (),
            Err(rustix::io::Errno::AGAIN) => break,
            Err(error) => panic!("cannot fill socket: {error}"),
        }
    }
    let (_status, mut exited) = oneshot::channel();
    let offer = running_offer();
    let started = Instant::now();
    let (result, ()) = tokio::join!(session::maintain(&socket, &mut exited, &offer), async {
        client
            .send_message(
                &Message::Ping(SessionMessage {
                    session: offer.session.clone(),
                }),
                None,
            )
            .await
            .unwrap();
        for _ in 0..100 {
            if rustix::io::ioctl_fionread(&socket).unwrap() == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(rustix::io::ioctl_fionread(&socket).unwrap(), 0);
        tokio::time::advance(Duration::from_millis(20)).await;
        client
            .send_message(
                &Message::Ping(SessionMessage {
                    session: offer.session.clone(),
                }),
                None,
            )
            .await
            .unwrap();
    });
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!(started.elapsed(), Duration::from_millis(30));
}

fn isolated_process_test(name: &str, exercise: impl std::future::Future<Output = ()>) {
    drop(isolated_exit_test(name, exercise, 0));
}

fn isolated_exit_test(
    name: &str,
    exercise: impl std::future::Future<Output = ()>,
    expected_code: i32,
) -> Option<tempfile::TempDir> {
    const CASE: &str = "CNET_SBR_SUPERVISOR_TEST_CASE";
    const PARENT: &str = "CNET_SBR_SUPERVISOR_TEST_PARENT";
    if let Ok(case) = std::env::var(CASE) {
        assert_eq!(case, name);
        assert_eq!(
            std::env::var(PARENT).unwrap(),
            rustix::process::getppid().unwrap().as_raw_nonzero().get().to_string()
        );
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                tokio::time::timeout(Duration::from_secs(15), exercise).await.unwrap();
            });
        return None;
    }
    // Process exit and Tokio SIGCHLD handlers are confined to the exec-created child.
    drop(exercise);
    let sandbox = tempfile::tempdir().unwrap();
    let mut child = TestProcess(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CASE, name)
            .env(PARENT, std::process::id().to_string())
            .env("TMPDIR", sandbox.path())
            .spawn()
            .unwrap(),
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert_eq!(
                status.code(),
                Some(expected_code),
                "isolated process test failed: {status}"
            );
            return Some(sandbox);
        }
        assert!(std::time::Instant::now() < deadline, "isolated process test timed out");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn stop_worker(lease: supervisor::Lease) -> oneshot::Receiver<ExitStatus> {
    lease.exited
}

fn worker_yaml(config: &SinkConfig) -> String {
    let offer = mapdns::offer(
        config,
        SessionKey {
            sink_epoch: [1; 16],
            session_id: 1,
        },
        0,
    )
    .unwrap();
    super::worker::engine::EngineConfig::new(config, &offer, 1500)
        .yaml()
        .unwrap()
}

async fn wait_process_state(pid: u32, expected: &str) {
    loop {
        let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        if status.lines().any(|line| line.starts_with(expected)) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

fn identity(path: impl AsRef<Path>) -> Option<(u64, u64)> {
    fs::metadata(path).ok().map(|metadata| (metadata.dev(), metadata.ino()))
}

#[test]
fn supervisor_inherits_only_selected_fds_signals_reaps_and_reuses_slots() {
    isolated_process_test(
        "sink::tests::supervisor_inherits_only_selected_fds_signals_reaps_and_reuses_slots",
        exercise_supervisor(),
    );
}

async fn exercise_supervisor() {
    use std::os::fd::AsRawFd;
    use tracing::{Instrument, instrument::WithSubscriber};

    let directory = tempfile::tempdir().unwrap();
    let script = directory.path().join("worker");
    let mut config = SinkConfig::default();
    config.socks5.username = Some("credential-canary".into());
    config.socks5.password = Some("secret-canary".into());
    let logs = StartupLog::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || writer.clone())
        .finish();
    tokio::time::timeout(
        Duration::from_secs(10),
        async {
            let mut supervisor = supervisor::Supervisor::start(script.clone(), CancellationToken::new()).unwrap();
            let slots = Arc::new(tokio::sync::Semaphore::new(1));
            let unrelated = tempfile::tempfile().unwrap();
            let unrelated_fd = unrelated.as_raw_fd();
            let unrelated_id = identity(format!("/proc/self/fd/{unrelated_fd}")).unwrap();
            for (id, stopped) in [(1, false), (2, true)] {
                // A blocking pipe stands in for the inherited TUN; the fixture never invokes an engine.
                let capture = directory.path().join(format!("config-{id}"));
                let quoted = capture.to_str().unwrap().replace('\'', "'\\''");
                let consume = format!("#!/bin/bash\nwhile :; do\n  line=\n  IFS= read -r line\n  status=$?\n  if [ $status -ne 0 ]; then printf '%s' \"$line\"; break; fi\n  printf '%s\\n' \"$line\"\ndone > '{quoted}'\n");
                let hold = if stopped { "kill -STOP $$\nexit 0\n" }
                    else { "eval \"read held <&$CNET_SBR_WORKER_TUN_FD\"\n" };
                fs::write(&script, consume + hold).unwrap();
                fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
                let (tun, _writer) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
                let cfg = worker_yaml(&config);
                let expected = cfg.clone();
                let tun_fd = tun.as_raw_fd();
                let tun_id = identity(format!("/proc/self/fd/{tun_fd}")).unwrap();
                let slot = Arc::new(slots.clone().acquire_owned().await.unwrap());
                let span = tracing::info_span!("sink_session", session_id = id, session_name = "shared");
                let mut lease = async {
                    supervisor
                        .client
                        .start(id, slot, tun, cfg, Instant::now() + Duration::from_secs(5))
                        .unwrap()
                }
                .instrument(span)
                .await;
                let pid = (&mut lease.started).await.unwrap().unwrap();
                wait_process_state(pid, if stopped { "State:\tT" } else { "State:\tS" }).await;
                assert_eq!(identity(format!("/proc/{pid}/fd/{tun_fd}")), Some(tun_id));
                while fs::read_to_string(&capture).ok().as_deref() != Some(expected.as_str()) {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                assert_eq!(fs::read_to_string(&capture).unwrap(), expected);
                assert_ne!(identity(format!("/proc/{pid}/fd/{unrelated_fd}")), Some(unrelated_id));
                assert_ne!(identity(format!("/proc/self/fd/{tun_fd}")), Some(tun_id));
                let cmdline = fs::read(format!("/proc/{pid}/cmdline")).unwrap();
                assert!(!String::from_utf8_lossy(&cmdline).contains("canary"));
                assert_eq!(slots.available_permits(), 0);
                assert_eq!(stop_worker(lease).await.unwrap().signal(), Some(libc::SIGKILL));
                drop(slots.clone().acquire_owned().await.unwrap());
            }
            supervisor.begin_shutdown();
            supervisor.finish().await.unwrap();
        }
        .with_subscriber(subscriber),
    )
    .await
    .unwrap();
    let output = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert_eq!(output.matches("worker reaped").count(), 2);
    assert_eq!(output.matches("worker SIGKILL requested").count(), 2);
    assert_eq!(output.matches("signal=Some(9)").count(), 2);
    assert!(output.matches("session_name=\"shared\"").count() >= 2);
}

#[test]
fn stopping_one_worker_keeps_another_worker_and_its_reservation_alive() {
    isolated_process_test(
        "sink::tests::stopping_one_worker_keeps_another_worker_and_its_reservation_alive",
        exercise_independent_workers(),
    );
}

async fn exercise_independent_workers() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("worker");
        fs::write(
            &executable,
            "#!/bin/bash\nwhile IFS= read -r line; do :; done\neval \"read held <&$CNET_SBR_WORKER_TUN_FD\"\n",
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let config = SinkConfig::default();
        let mut supervisor = supervisor::Supervisor::start(executable, CancellationToken::new()).unwrap();
        let slots = Arc::new(tokio::sync::Semaphore::new(2));
        let mut leases = Vec::new();
        let mut writers = Vec::new();
        for id in 1..=2 {
            let slot = Arc::new(slots.clone().acquire_owned().await.unwrap());
            let (tun, writer) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
            let mut lease = supervisor
                .client
                .start(
                    id,
                    slot,
                    tun,
                    worker_yaml(&config),
                    Instant::now() + Duration::from_secs(2),
                )
                .unwrap();
            (&mut lease.started).await.unwrap().unwrap();
            leases.push(lease);
            writers.push(writer);
        }
        stop_worker(leases.remove(0)).await.unwrap();
        let permit = slots.clone().acquire_owned().await.unwrap();
        assert_eq!(slots.available_permits(), 0);
        assert!(matches!(
            leases[0].exited.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert_eq!(
            rustix::io::write(&writers[0], b"released"),
            Err(rustix::io::Errno::PIPE)
        );
        assert_eq!(rustix::io::write(&writers[1], b"still alive"), Ok(11));
        supervisor.begin_shutdown();
        (&mut leases[0].exited).await.unwrap();
        assert_eq!(
            rustix::io::write(&writers[1], b"released"),
            Err(rustix::io::Errno::PIPE)
        );
        drop(permit);
        drop(slots.clone().acquire_many_owned(2).await.unwrap());
        supervisor.finish().await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn startup_result_remains_available_after_worker_exit() {
    isolated_process_test(
        "sink::tests::startup_result_remains_available_after_worker_exit",
        exercise_fast_exit(),
    );
}

async fn exercise_fast_exit() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("worker");
        fs::write(&executable, "#!/bin/sh\nwhile IFS= read -r line; do :; done\nexit 7\n").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let config = SinkConfig::default();
        let mut supervisor = supervisor::Supervisor::start(executable, CancellationToken::new()).unwrap();
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let slot = Arc::new(slots.clone().acquire_owned().await.unwrap());
        let (tun, writer) =
            rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC | rustix::pipe::PipeFlags::NONBLOCK).unwrap();
        let mut lease = supervisor
            .client
            .start(
                1,
                slot,
                tun,
                worker_yaml(&config),
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
        // Observe exit first: it must not overwrite the independent startup result.
        assert_eq!((&mut lease.exited).await.unwrap().code(), Some(7));
        assert!((&mut lease.started).await.unwrap().unwrap() > 0);
        drop(slots.clone().acquire_owned().await.unwrap());
        assert_eq!(rustix::io::write(&writer, b"released"), Err(rustix::io::Errno::PIPE));
        supervisor.begin_shutdown();
        supervisor.finish().await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn failed_worker_start_releases_fds_and_session_reservation() {
    isolated_process_test(
        "sink::tests::failed_worker_start_releases_fds_and_session_reservation",
        exercise_failed_exec(),
    );
}

async fn exercise_failed_exec() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let directory = tempfile::tempdir().unwrap();
        let config = SinkConfig::default();
        let executable = directory.path().join("worker");
        let mut supervisor = supervisor::Supervisor::start(executable.clone(), CancellationToken::new()).unwrap();
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        for (id, deadline, kind) in [
            (1, Instant::now() + Duration::from_secs(2), io::ErrorKind::NotFound),
            (2, Instant::now(), io::ErrorKind::TimedOut),
        ] {
            if id == 2 {
                fs::write(&executable, "#!/bin/sh\nkill -STOP $$\nexit 0\n").unwrap();
                fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
            }
            let (tun, writer) =
                rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC | rustix::pipe::PipeFlags::NONBLOCK).unwrap();
            let slot = Arc::new(slots.clone().acquire_owned().await.unwrap());
            let mut lease = supervisor
                .client
                .start(id, slot, tun, worker_yaml(&config), deadline)
                .unwrap();
            assert_eq!((&mut lease.started).await.unwrap().unwrap_err().kind(), kind);
            if id == 2 {
                // Keep the stop lease alive: startup failure must reap without a session stop or drain.
                assert_eq!((&mut lease.exited).await.unwrap().signal(), Some(libc::SIGKILL));
            }
            drop(slots.clone().acquire_owned().await.unwrap());
            assert_eq!(rustix::io::write(&writer, b"released"), Err(rustix::io::Errno::PIPE));
        }
        supervisor.begin_shutdown();
        supervisor.finish().await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn drain_timeout_removes_socket_and_exits_process() {
    if let Some(directory) = isolated_exit_test(
        "sink::tests::drain_timeout_removes_socket_and_exits_process",
        exercise_drain_timeout(false),
        1,
    ) {
        assert!(!directory.path().join("control.sock").exists());
        let lock = File::options()
            .read(true)
            .write(true)
            .open(directory.path().join("instance.lock"))
            .unwrap();
        lock.try_lock().unwrap();
    }
}

#[test]
fn drain_timeout_exits_even_when_socket_removal_fails() {
    if let Some(directory) = isolated_exit_test(
        "sink::tests::drain_timeout_exits_even_when_socket_removal_fails",
        exercise_drain_timeout(true),
        1,
    ) {
        assert!(directory.path().join("control.sock").is_dir());
        let lock = File::options()
            .read(true)
            .write(true)
            .open(directory.path().join("instance.lock"))
            .unwrap();
        lock.try_lock().unwrap();
    }
}

async fn exercise_drain_timeout(removal_fails: bool) {
    let directory = std::env::var_os("TMPDIR").unwrap();
    let config = startup_config(Path::new(&directory));
    fs::write(&config.mapdns.resolv_conf_path, "old resolver\n").unwrap();
    let mut daemon = super::daemon::Daemon::bind(&config).unwrap();
    if removal_fails {
        fs::remove_file(&config.control.socket_path).unwrap();
        fs::create_dir(&config.control.socket_path).unwrap();
    }
    daemon
        .drain(
            Instant::now() + Duration::from_millis(10),
            std::future::pending::<io::Result<()>>(),
        )
        .await
        .unwrap();
    panic!("drain timeout returned instead of terminating the process");
}

struct TestProcess(std::process::Child);

impl Drop for TestProcess {
    fn drop(&mut self) {
        match self.0.try_wait() {
            Ok(Some(_)) => return,
            Err(error) if error.raw_os_error() == Some(libc::ECHILD) => return,
            _ => (),
        }
        let _ = self.0.kill();
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        while std::time::Instant::now() < deadline {
            if matches!(self.0.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        eprintln!("test child {} was not reaped within cleanup budget", self.0.id());
    }
}

#[test]
fn inherited_worker_is_killed_when_its_creating_thread_exits() {
    isolated_process_test(
        "sink::tests::inherited_worker_is_killed_when_its_creating_thread_exits",
        exercise_parent_thread_exit(),
    );
}

async fn exercise_parent_thread_exit() {
    let directory = tempfile::tempdir().unwrap();
    let executable = directory.path().join("worker");
    fs::write(&executable, "#!/bin/sh\nkill -STOP $$\nexit 0\n").unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    let (tun, _writer) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        let creator = std::thread::spawn(move || {
            let child = TestProcess(supervisor::command(&executable, tun).unwrap().spawn().unwrap());
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            loop {
                let status = fs::read_to_string(format!("/proc/{}/status", child.0.id())).unwrap();
                if status.lines().any(|line| line.starts_with("State:\tT")) {
                    break;
                }
                assert!(std::time::Instant::now() < deadline, "test child did not stop");
                std::thread::sleep(Duration::from_millis(1));
            }
            child
        });
        while !creator.is_finished() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let mut child = creator.join().unwrap();
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                assert_eq!(status.signal(), Some(libc::SIGKILL));
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn configuration_delivery_preserves_yaml_and_eof_when_result_observer_drops() {
    use tokio::io::AsyncReadExt;

    let (writer, mut reader) = tokio::io::duplex(16);
    let expected = worker_yaml(&SinkConfig::default());
    let mut input = Some(writer);
    let (reply, started) = oneshot::channel();
    let stop = CancellationToken::new();
    let ((), received) = tokio::join!(
        async {
            supervisor::deliver(&mut input, &expected, Instant::now() + Duration::from_secs(5), &stop)
                .await
                .unwrap();
            let _ = reply.send(());
        },
        async {
            let mut first = [0; 16];
            reader.read_exact(&mut first).await.unwrap();
            drop(started);
            let mut received = first.to_vec();
            reader.read_to_end(&mut received).await.unwrap();
            received
        }
    );
    assert!(input.is_none());
    assert_eq!(received, expected.as_bytes());
}

#[tokio::test(start_paused = true)]
async fn startup_timeout_reports_error_before_closing_input() {
    use tokio::io::AsyncReadExt;

    let (writer, mut reader) = tokio::io::duplex(16);
    let mut input = Some(writer);
    let before = Instant::now();
    let stop = CancellationToken::new();
    tokio::time::advance(Duration::from_millis(5)).await;
    let result = supervisor::deliver(&mut input, &"x".repeat(32), before + Duration::from_millis(10), &stop).await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!(before.elapsed(), Duration::from_millis(10));
    let mut prefix = [0; 16];
    reader.read_exact(&mut prefix).await.unwrap();
    assert_eq!(prefix, [b'x'; 16]);
    assert!(input.is_some());
    // Retained input closes with its owner after process cleanup.
    drop(input);
    let mut tail = Vec::new();
    reader.read_to_end(&mut tail).await.unwrap();
    assert!(tail.is_empty());
}

#[tokio::test(start_paused = true)]
async fn configuration_delivery_cancellation_retains_partial_input() {
    use tokio::io::AsyncReadExt;

    for cancel_parent in [false, true] {
        let shutdown = CancellationToken::new();
        let stop = shutdown.child_token();
        let cancellation = if cancel_parent { shutdown.clone() } else { stop.clone() }.drop_guard();
        let (writer, mut reader) = tokio::io::duplex(16);
        let mut input = Some(writer);
        let yaml = worker_yaml(&SinkConfig::default());
        let (result, prefix) = tokio::join!(
            supervisor::deliver(&mut input, &yaml, Instant::now() + Duration::from_secs(5), &stop),
            async {
                let mut prefix = [0; 16];
                reader.read_exact(&mut prefix).await.unwrap();
                drop(cancellation);
                prefix
            }
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert_eq!(prefix.as_slice(), &yaml.as_bytes()[..16]);
        assert!(input.is_some());
        drop(input);
        let mut tail = Vec::new();
        reader.read_to_end(&mut tail).await.unwrap();
        assert!(tail.is_empty());
    }
}

#[tokio::test]
async fn cancelled_configuration_delivery_rejects_ready_writer_without_sending_yaml() {
    use tokio::io::AsyncReadExt;

    let stop = CancellationToken::new();
    stop.cancel();
    let (writer, mut reader) = tokio::io::duplex(16);
    let mut input = Some(writer);
    let result = supervisor::deliver(
        &mut input,
        "configuration",
        Instant::now() + Duration::from_secs(1),
        &stop,
    )
    .await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
    drop(input);
    let mut received = Vec::new();
    reader.read_to_end(&mut received).await.unwrap();
    assert!(received.is_empty());
}

#[tokio::test]
async fn configuration_delivery_reports_broken_reader() {
    let (writer, reader) = tokio::io::duplex(16);
    drop(reader);
    let mut input = Some(writer);
    let stop = CancellationToken::new();
    let result = supervisor::deliver(
        &mut input,
        "configuration",
        Instant::now() + Duration::from_secs(1),
        &stop,
    )
    .await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
}

#[test]
fn cancelled_worker_start_releases_tun_and_session_reservation() {
    isolated_process_test(
        "sink::tests::cancelled_worker_start_releases_tun_and_session_reservation",
        exercise_cancelled_start(),
    );
}

async fn exercise_cancelled_start() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("worker");
        fs::write(&executable, "#!/bin/sh\nkill -STOP $$\nexit 0\n").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let config = SinkConfig::default();
        for cancel_parent in [false, true] {
            let mut supervisor = supervisor::Supervisor::start(executable.clone(), CancellationToken::new()).unwrap();
            let slots = Arc::new(tokio::sync::Semaphore::new(1));
            let (tun, writer) =
                rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC | rustix::pipe::PipeFlags::NONBLOCK).unwrap();
            let slot = Arc::new(slots.clone().acquire_owned().await.unwrap());
            let mut lease = supervisor
                .client
                .start(
                    1,
                    slot,
                    tun,
                    worker_yaml(&config),
                    Instant::now() + Duration::from_secs(2),
                )
                .unwrap();
            if cancel_parent {
                supervisor.begin_shutdown();
                assert_eq!((&mut lease.exited).await.unwrap().signal(), Some(libc::SIGKILL));
            } else {
                drop(lease);
            }
            drop(slots.clone().acquire_owned().await.unwrap());
            assert_eq!(rustix::io::write(&writer, b"released"), Err(rustix::io::Errno::PIPE));
            supervisor.begin_shutdown();
            supervisor.finish().await.unwrap();
        }
    })
    .await
    .unwrap();
}
