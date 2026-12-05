use std::collections::HashSet;
use std::fs;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::Path;
use std::time::Duration;

use futures_util::TryStreamExt;
use rtnetlink::LinkUnspec;
use rtnetlink::packet_route::address::AddressAttribute;
use rtnetlink::packet_route::link::LinkAttribute;
use rustix::process::Signal;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{Instant, sleep, timeout, timeout_at};
use tokio_util::task::AbortOnDropHandle;

use super::faults::wait_file;
use super::scenarios::{
    Case, Relay, WorkerProcess, attached, gone, isolated_test_command, tun_link, worker, worker_after,
};
use super::{only_loopback, query_dns, tun_fd_count};
use crate::common::mapdns::Ipv4Cidr;
use crate::common::protocol::message::Offer;
use crate::common::unix::listener::Listener;
use crate::sink::instance_lock::InstanceLock;
use crate::test_kit::support::logs::{event, log_offset};
use crate::test_kit::support::process::sink::Role;
use crate::test_kit::support::process::{namespace, parent_pid, role_command};
use crate::test_kit::support::time::POLL_INTERVAL;

const ALPHA: &str = "alpha.invalid";
const BETA: &str = "beta.invalid";
const PORT: u16 = 9876;
const ECHO: &[u8] = b"source payload";
const REPLY: &[u8] = b"local echo: source payload";
const LIMIT: Duration = Duration::from_secs(6);
const USER: &str = "fixture-user";
const PASSWORD: &str = "fixture-password";

#[derive(Debug, PartialEq, Eq)]
enum Target {
    Domain(String),
    Numeric(Ipv4Addr),
}

impl Target {
    fn split(bytes: &[u8]) -> (Self, u16, &[u8]) {
        let (address, end) = match bytes[0] {
            1 => (
                Self::Numeric(Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[1..5]).unwrap())),
                5,
            ),
            3 => {
                let end = 2 + usize::from(bytes[1]);
                (Self::Domain(std::str::from_utf8(&bytes[2..end]).unwrap().into()), end)
            }
            other => panic!("unexpected target type {other}"),
        };
        (
            address,
            u16::from_be_bytes(bytes[end..end + 2].try_into().unwrap()),
            &bytes[end + 2..],
        )
    }

    fn label(&self) -> String {
        match self {
            Self::Domain(name) => format!("domain-{name}"),
            Self::Numeric(ip) => format!("numeric-{ip}"),
        }
    }

    fn allowed(&self) -> bool {
        matches!(self, Self::Domain(name) if [ALPHA, BETA, "gamma.invalid", "delta.invalid"].contains(&name.as_str()))
    }
}

async fn read(stream: &TcpStream, len: usize) -> Vec<u8> {
    let mut output = vec![0; len];
    let mut offset = 0;
    while offset < len {
        stream.readable().await.unwrap();
        match stream.try_read(&mut output[offset..]) {
            Ok(0) => panic!("unexpected TCP EOF"),
            Ok(count) => offset += count,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => (),
            Err(error) => panic!("TCP read: {error}"),
        }
    }
    output
}

async fn write(stream: &TcpStream, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        stream.writable().await.unwrap();
        match stream.try_write(bytes) {
            Ok(0) => panic!("TCP write returned zero"),
            Ok(count) => bytes = &bytes[count..],
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => (),
            Err(error) => panic!("TCP write: {error}"),
        }
    }
}

fn record(directory: &Path, transport: &str, target: &Target, decision: &str) {
    fs::write(directory.join(format!("{transport}-{}-{decision}", target.label())), "").unwrap();
}

async fn session(stream: TcpStream, tcp: SocketAddrV4, udp: SocketAddrV4, directory: &Path) {
    let greeting = read(&stream, 2).await;
    assert_eq!(greeting[0], 5);
    assert!(read(&stream, usize::from(greeting[1])).await.contains(&2));
    write(&stream, &[5, 2]).await;
    assert_eq!(read(&stream, 2).await, [1, USER.len() as u8]);
    assert_eq!(read(&stream, USER.len()).await, USER.as_bytes());
    assert_eq!(read(&stream, 1).await, [PASSWORD.len() as u8]);
    assert_eq!(read(&stream, PASSWORD.len()).await, PASSWORD.as_bytes());
    write(&stream, &[1, 0]).await;
    let fields = read(&stream, 4).await;
    assert_eq!([fields[0], fields[2]], [5, 0]);
    let mut address = vec![fields[3]];
    match fields[3] {
        1 => address.extend(read(&stream, 6).await),
        3 => {
            let length = read(&stream, 1).await[0];
            address.push(length);
            address.extend(read(&stream, usize::from(length) + 2).await);
        }
        // UDP ASSOCIATE can use an IPv6 unspecified bind address even with IPv4 payloads.
        4 if fields[1] == 3 => {
            read(&stream, 18).await;
        }
        other => panic!("unexpected request address type {other}"),
    }
    match fields[1] {
        1 => {
            let (target, port, _) = Target::split(&address);
            assert_eq!(port, PORT);
            if !target.allowed() {
                write(&stream, &[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                record(directory, "tcp", &target, "deny");
                return;
            }
            let echo = TcpStream::connect(tcp).await.unwrap();
            write(&stream, &[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await;
            write(&echo, &read(&stream, ECHO.len()).await).await;
            write(&stream, &read(&echo, REPLY.len()).await).await;
            record(directory, "tcp", &target, "echo");
        }
        3 => {
            let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let [high, low] = relay.local_addr().unwrap().port().to_be_bytes();
            write(&stream, &[5, 0, 0, 1, 127, 0, 0, 1, high, low]).await;
            let mut packet = [0; 512];
            let (count, client) = relay.recv_from(&mut packet).await.unwrap();
            assert_eq!(&packet[..3], &[0, 0, 0]);
            let (target, port, payload) = Target::split(&packet[3..count]);
            assert_eq!(port, PORT);
            assert_eq!(payload, ECHO);
            if !target.allowed() {
                record(directory, "udp", &target, "deny");
                return;
            }
            let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            echo.connect(udp).await.unwrap();
            echo.send(payload).await.unwrap();
            let mut reply = [0; 64];
            let n = echo.recv(&mut reply).await.unwrap();
            let mut response = packet[..count - payload.len()].to_vec();
            response.extend_from_slice(&reply[..n]);
            relay.send_to(&response, client).await.unwrap();
            // Keep the UDP association open until the Source has consumed the response.
            record(directory, "udp", &target, "echo");
            let stop = directory.join("stop-proxy");
            while !stop.is_file() {
                stream.readable().await.unwrap();
                match stream.try_read(&mut [0; 1]) {
                    Ok(0) => break,
                    Ok(_) => panic!("unexpected TCP bytes during UDP relay"),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => (),
                    Err(error) => panic!("UDP control socket: {error}"),
                }
            }
        }
        other => panic!("unexpected SOCKS5 command {other}"),
    }
}

pub(in crate::test_kit) async fn proxy_sink(directory: &Path) {
    let (connection, handle, _) = rtnetlink::new_connection().unwrap();
    let _netlink = AbortOnDropHandle::new(tokio::spawn(connection));
    let index = only_loopback(&handle).await;
    handle
        .link()
        .change(LinkUnspec::new_with_index(index).up().build())
        .execute()
        .await
        .unwrap();
    let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let tcp_target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, tcp.local_addr().unwrap().port());
    let udp_target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, udp.local_addr().unwrap().port());
    let path = directory.join("sink.toml");
    let mut config: toml::Table = fs::read_to_string(&path).unwrap().parse().unwrap();
    let socks5 = config["socks5"].as_table_mut().unwrap();
    socks5.insert(
        "port".into(),
        toml::Value::Integer(proxy.local_addr().unwrap().port().into()),
    );
    socks5.insert("username".into(), USER.into());
    socks5.insert("password".into(), PASSWORD.into());
    fs::write(path, config.to_string()).unwrap();
    let mut sink = Role::launch(
        role_command(&std::env::current_exe().unwrap(), "sink", directory, None),
        directory.join("sink.log"),
    );
    event(sink.log(), "Sink listening", |_| true).await;
    let ready = directory.join("proxy-ready.tmp");
    fs::write(&ready, sink.pid().to_string()).unwrap();
    fs::rename(ready, directory.join("proxy-ready")).unwrap();
    let stop = directory.join("stop-proxy");
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            biased;
            Some(result) = tasks.join_next(), if !tasks.is_empty() => result.unwrap(),
            () = async { while !stop.is_file() { sleep(POLL_INTERVAL).await; } } => break,
            accepted = proxy.accept() => {
                let (stream, _) = accepted.unwrap();
                let directory = directory.to_path_buf();
                tasks.spawn(async move { session(stream, tcp_target, udp_target, &directory).await });
            }
            accepted = tcp.accept() => {
                let (stream, _) = accepted.unwrap();
                tasks.spawn(async move {
                    assert_eq!(read(&stream, ECHO.len()).await, ECHO);
                    write(&stream, REPLY).await;
                });
            }
            received = async { let mut b = [0; 64]; (udp.recv_from(&mut b).await, b) } => {
                let (result, b) = received;
                let (n, peer) = result.unwrap();
                assert_eq!(&b[..n], ECHO);
                udp.send_to(REPLY, peer).await.unwrap();
            }
        }
    }
    sink.stop(Signal::TERM).await;
    timeout(LIMIT, async {
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
    })
    .await
    .unwrap();
    assert!(!directory.join("control.sock").exists());
}

async fn tcp_echo(ip: Ipv4Addr) {
    timeout(LIMIT, async {
        let socket = TcpStream::connect((ip, PORT)).await.unwrap();
        write(&socket, ECHO).await;
        assert_eq!(read(&socket, REPLY.len()).await, REPLY);
    })
    .await
    .unwrap();
}

async fn udp_request(ip: Ipv4Addr) -> UdpSocket {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
    socket.connect((ip, PORT)).await.unwrap();
    socket.send(ECHO).await.unwrap();
    socket
}

async fn udp_echo(ip: Ipv4Addr) {
    let socket = udp_request(ip).await;
    let mut data = [0; 64];
    let len = timeout(LIMIT, socket.recv(&mut data)).await.unwrap().unwrap();
    assert_eq!(&data[..len], REPLY);
}

async fn denied(directory: &Path, ip: Ipv4Addr) {
    for transport in ["tcp", "udp"] {
        let proof = directory.join(format!("{transport}-numeric-{ip}-deny"));
        if proof.exists() {
            fs::remove_file(proof).unwrap();
        }
    }
    // TCP's local handshake can complete before the server rejects CONNECT; assert no echo.
    let tcp = async {
        if let Ok(socket) = TcpStream::connect((ip, PORT)).await {
            loop {
                socket.writable().await.unwrap();
                match socket.try_write(ECHO) {
                    Ok(_) => break,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => (),
                    Err(_) => return,
                }
            }
            let mut b = [0; 1];
            loop {
                socket.readable().await.unwrap();
                match socket.try_read(&mut b) {
                    Ok(0) => break,
                    Ok(_) => panic!("proxy returned payload for rejected IP"),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => (),
                    Err(_) => break,
                }
            }
        }
    };
    timeout(LIMIT, tcp).await.expect("proxy rejection did not end TCP");
    wait_file(&directory.join(format!("tcp-numeric-{ip}-deny"))).await;
    let socket = udp_request(ip).await;
    wait_file(&directory.join(format!("udp-numeric-{ip}-deny"))).await;
    let mut b = [0; 64];
    assert!(!matches!(
        timeout(Duration::from_millis(250), socket.recv(&mut b)).await,
        Ok(Ok(_))
    ));
}

fn fd_targets(pid: u32) -> HashSet<std::path::PathBuf> {
    fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter_map(|path| match fs::read_link(path) {
            Ok(target) => Some(target),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => panic!("cannot inspect process FD: {error}"),
        })
        .collect()
}

async fn inspect_worker(source: &mut Role, sink: u32, worker: u32, handle: &rtnetlink::Handle, offer: &Offer) {
    assert_eq!(parent_pid(worker), sink);
    assert_eq!(namespace(worker), namespace(sink));
    assert_eq!(tun_fd_count(worker), 1);
    assert_eq!(tun_fd_count(sink), 0);
    let source = source.pid();
    assert_eq!(tun_fd_count(source), 0);
    let process = format!("/proc/{worker}");
    let config = fs::File::open(format!("{process}/fd/0")).unwrap();
    use rustix::fs::SealFlags;
    let expected = SealFlags::WRITE | SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL;
    assert!(rustix::fs::fcntl_get_seals(&config).unwrap().contains(expected));
    let data: serde_json::Value = yaml_serde::from_reader(config).unwrap();
    assert_eq!(data["tunnel"]["mtu"], 1400);
    let cidr: Ipv4Cidr = offer.mapdns.active_cidr.parse().unwrap();
    assert_eq!(data["mapdns"]["network"], cidr.network().to_string());
    assert_eq!(data["mapdns"]["netmask"], cidr.netmask().to_string());
    assert_eq!(data["mapdns"]["cache-size"], offer.mapdns.cache_size);
    assert_eq!(data["socks5"]["username"], USER);
    assert_eq!(data["socks5"]["password"], PASSWORD);
    for name in ["cmdline", "environ"] {
        let bytes = fs::read(format!("{process}/{name}")).unwrap();
        for secret in [USER, PASSWORD] {
            assert!(!bytes.windows(secret.len()).any(|w| w == secret.as_bytes()));
        }
    }
    let environment = fs::read(format!("{process}/environ")).unwrap();
    let tun_fd = environment
        .split(|byte| *byte == 0)
        .find_map(|entry| entry.strip_prefix(b"CNET_SBR_WORKER_TUN_FD="))
        .map(|number| std::str::from_utf8(number).unwrap().parse::<u32>().unwrap())
        .expect("missing inherited TUN descriptor metadata");
    assert!(tun_fd >= 3);
    assert_eq!(
        fs::read_link(format!("{process}/fd/{tun_fd}")).unwrap(),
        Path::new(super::TUN_DEVICE)
    );
    let targets = fd_targets(worker);
    for owner in [source, sink] {
        assert!(
            !fd_targets(owner)
                .intersection(&targets)
                .any(|path| path.to_string_lossy().starts_with("socket:["))
        );
    }
    assert!(
        !fd_targets(sink)
            .iter()
            .any(|path| path.to_string_lossy().contains("memfd:cnet-sbr-config"))
    );
    assert!(!targets.iter().any(|path| path.ends_with("instance.lock")));
    let link = tun_link(handle).await;
    assert!(link.attributes.contains(&LinkAttribute::Mtu(1400)));
    assert!(
        link.attributes
            .contains(&LinkAttribute::IfAlias(offer.interface_token.clone()))
    );
    let addresses: Vec<_> = handle
        .address()
        .get()
        .set_link_index_filter(link.header.index)
        .execute()
        .try_collect()
        .await
        .unwrap();
    assert!(addresses.iter().any(|address| {
        address.header.prefix_len == 32
            && address
                .attributes
                .contains(&AddressAttribute::Local("198.18.0.1".parse().unwrap()))
    }));
}

async fn mapped(name: &str, network: &str) -> Ipv4Addr {
    let ip = query_dns(name).await;
    assert!(
        network.parse::<Ipv4Cidr>().unwrap().contains(ip),
        "{name} maps to {ip}, outside {network}"
    );
    ip
}

async fn data_case(root: &Path, handle: &rtnetlink::Handle, name: &str, config: &str, segments: &[&str]) {
    let case = Case::new(root, name, true, config);
    let mut proxy = Role::launch(
        isolated_test_command("e2e_proxy_sink", &case.directory),
        case.directory.join("proxy.log"),
    );
    wait_file(&case.directory.join("proxy-ready")).await;
    let sink_pid = fs::read_to_string(case.directory.join("proxy-ready"))
        .unwrap()
        .parse::<u32>()
        .unwrap();
    assert_eq!(parent_pid(sink_pid), proxy.pid());
    assert_ne!(namespace(sink_pid), namespace(std::process::id()));
    let sink_log = case.directory.join("sink.log");
    let mut listener = Listener::bind(&case.relay, 4).unwrap();
    let mut source = case.source();
    let mut previous = None;
    let mut first_ip = None;
    let mut cursor = 0;
    for (sequence, &segment) in segments.iter().enumerate() {
        let relay = Relay::negotiate(&mut listener, &case, sequence as u64).await;
        assert_eq!(relay.offer().mapdns.active_cidr, segment);
        drop(relay.enqueue_attach().await);
        relay.acknowledge().await;
        attached(&source, sequence as u64 + 1).await;
        let pid = worker_after(&sink_log, cursor).await;
        cursor = log_offset(&sink_log);
        let worker_process = WorkerProcess::new(pid, sink_pid);
        let index = tun_link(handle).await.header.index;
        if let Some(old_ip) = previous {
            // The first application request on the fresh worker uses the retained address.
            denied(&case.directory, old_ip).await;
        }
        if name == "wrap" && sequence == 2 {
            // Slot zero is reused, but before a fresh lookup the first generation's mapping is absent.
            denied(&case.directory, first_ip.unwrap()).await;
        }
        let (alpha, beta) = if sequence == 0 {
            (mapped(ALPHA, segment).await, mapped(BETA, segment).await)
        } else {
            let beta = mapped(BETA, segment).await;
            (mapped(ALPHA, segment).await, beta)
        };
        assert_ne!(alpha, beta);
        if sequence == 0 {
            first_ip = Some(alpha);
        } else if name == "capacity" || name == "wrap" && sequence == 2 {
            // A reused slot does not promise isolation of stale application DNS caches.
            eprintln!(
                "{name}: retained first address {:?}; current alpha={alpha}, beta={beta}",
                first_ip
            );
        }
        inspect_worker(&mut source, sink_pid, pid, handle, relay.offer()).await;
        // Remove previous proof files: a new generation must record its own successful requests.
        for entry in ["tcp-domain-alpha.invalid-echo", "udp-domain-beta.invalid-echo"] {
            let file = case.directory.join(entry);
            if file.exists() {
                fs::remove_file(file).unwrap();
            }
        }
        tcp_echo(alpha).await;
        udp_echo(beta).await;
        wait_file(&case.directory.join("tcp-domain-alpha.invalid-echo")).await;
        wait_file(&case.directory.join("udp-domain-beta.invalid-echo")).await;
        if name == "capacity" && sequence == 1 {
            // /30 allows cache-size 3. Touch alpha after gamma, then the fourth insert must reuse beta's slot.
            let gamma = mapped("gamma.invalid", segment).await;
            assert_ne!(gamma, alpha);
            assert_ne!(gamma, beta);
            assert_eq!(mapped(ALPHA, segment).await, alpha);
            let delta = mapped("delta.invalid", segment).await;
            assert_eq!(delta, beta);
            tcp_echo(delta).await;
            wait_file(&case.directory.join("tcp-domain-delta.invalid-echo")).await;
        }
        previous = Some(alpha);
        if sequence + 1 == segments.len() {
            source.stop(Signal::TERM).await;
            assert!(relay.source.receive_message().await.is_err());
        }
        drop(relay);
        worker_process.expect_exit().await;
        gone(handle, index).await;
    }
    fs::write(case.directory.join("stop-proxy"), "").unwrap();
    proxy.expect_code(0).await;
}

fn fd_count(pid: u32) -> usize {
    fs::read_dir(format!("/proc/{pid}/fd")).unwrap().count()
}

async fn fd_baseline(pid: u32, expected: usize) {
    timeout(Duration::from_secs(5), async {
        while fd_count(pid) != expected {
            sleep(POLL_INTERVAL).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("PID {pid} FD count did not return to {expected}: {}", fd_count(pid)));
}

async fn worker_reaped(pid: u32, sink: u32) {
    timeout(Duration::from_secs(5), async {
        loop {
            match fs::read_to_string(format!("/proc/{pid}/stat")) {
                Ok(stat) => {
                    let parent: u32 = stat
                        .rsplit_once(')')
                        .unwrap()
                        .1
                        .split_whitespace()
                        .nth(1)
                        .unwrap()
                        .parse()
                        .unwrap();
                    if parent != sink {
                        break;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
                Err(error) => panic!("cannot inspect old worker: {error}"),
            }
            sleep(POLL_INTERVAL).await;
        }
    })
    .await
    .expect("old worker remains in the live Sink's process tree");
}

/// Keep the same Source, daemon and local SOCKS5 fixture for ten complete recovery transitions.
pub(super) async fn recovery_cycle(root: &Path, handle: &rtnetlink::Handle) {
    let case = Case::new(root, "cycles", true, "");
    case.configure("source", |config| {
        config["recovery"]["initial_backoff_ms"] = 20.into();
        config["recovery"]["max_backoff_ms"] = 100.into();
    });
    let mut proxy = Role::launch(
        isolated_test_command("e2e_recovery_proxy", &case.directory),
        case.directory.join("proxy.log"),
    );
    wait_file(&case.directory.join("proxy-ready")).await;
    let sink = fs::read_to_string(case.directory.join("proxy-ready"))
        .unwrap()
        .parse::<u32>()
        .unwrap();
    assert_eq!(parent_pid(sink), proxy.pid());
    assert_ne!(namespace(sink), namespace(std::process::id()));
    let sink_log = case.directory.join("sink.log");
    let mut listener = Listener::bind(&case.relay, 4).unwrap();
    let mut source = case.source();
    let source_pid = source.pid();
    let mut cursor = 0;
    let mut baseline = None;
    let mut idle_baseline = None;
    let mut recovery_deadline = Instant::now() + Duration::from_secs(20);
    for sequence in 0..=10 {
        // Time from confirmed old-interface removal, with a healthy proxy and listener.
        let (relay, pid, process, index) = timeout_at(recovery_deadline, async {
            let relay = Relay::negotiate(&mut listener, &case, sequence).await;
            let expected = format!("100.{}.0.0/16", 112 + sequence);
            assert_eq!(relay.offer().mapdns.active_cidr, expected);
            drop(relay.enqueue_attach().await);
            relay.acknowledge().await;
            attached(&source, sequence + 1).await;
            let pid = worker_after(&sink_log, cursor).await;
            let process = WorkerProcess::new(pid, sink);
            let index = tun_link(handle).await.header.index;
            let proof = case.directory.join("tcp-domain-alpha.invalid-echo");
            if proof.exists() {
                fs::remove_file(&proof).unwrap();
            }
            tcp_echo(mapped(ALPHA, &expected).await).await;
            wait_file(&proof).await;
            (relay, pid, process, index)
        })
        .await
        .expect("DNS and a fresh TCP connection did not recover within 20 seconds");
        assert_eq!(source.pid(), source_pid);
        assert_eq!(tun_fd_count(source_pid), 0);
        assert_eq!(tun_fd_count(sink), 0);
        assert_eq!(tun_fd_count(pid), 1);
        assert_eq!(parent_pid(pid), sink);
        assert_eq!(
            InstanceLock::acquire(&case.directory.join("instance.lock"))
                .err()
                .unwrap()
                .kind(),
            crate::common::error::ErrorKind::InstanceBusy
        );
        if let Some((source_fds, sink_fds)) = baseline {
            fd_baseline(source_pid, source_fds).await;
            fd_baseline(sink, sink_fds).await;
        } else {
            baseline = Some((fd_count(source_pid), fd_count(sink)));
        }
        cursor = log_offset(&sink_log);
        if sequence == 10 {
            source.stop(Signal::TERM).await;
        } else {
            process.kill();
            assert!(relay.sink.receive_message().await.is_err());
        }
        drop(relay);
        process.expect_exit().await;
        gone(handle, index).await;
        recovery_deadline = Instant::now() + Duration::from_secs(20);
        // The recovery rounds end through Child::wait(); the final Source shutdown
        // drops the Child and relies on Tokio's best-effort reaping instead.
        if sequence != 10 {
            worker_reaped(pid, sink).await;
        }
        // No next OFFER has been forwarded yet. Compare the quiescent daemon after each cleanup.
        if let Some(expected) = idle_baseline {
            fd_baseline(sink, expected).await;
        } else {
            idle_baseline = Some(fd_count(sink));
        }
    }
    fs::write(case.directory.join("stop-proxy"), "").unwrap();
    proxy.expect_code(0).await;
    assert!(!case.control.exists());
    assert!(InstanceLock::acquire(&case.directory.join("instance.lock")).is_ok());
}

pub(super) async fn exercise(root: &Path, handle: &rtnetlink::Handle) {
    data_case(root, handle, "rotate", "", &["100.112.0.0/16", "100.113.0.0/16"]).await;
    data_case(
        root,
        handle,
        "wrap",
        "pool_cidr = '100.100.0.0/29'\nsubnet_prefix_len = 30\ncache_size = 2",
        &["100.100.0.0/30", "100.100.0.4/30", "100.100.0.0/30"],
    )
    .await;
    data_case(
        root,
        handle,
        "custom",
        "pool_cidr = '100.100.0.0/29'\nsubnet_prefix_len = 30\ncache_size = 2",
        &["100.100.0.0/30", "100.100.0.4/30"],
    )
    .await;
    data_case(
        root,
        handle,
        "capacity",
        "pool_cidr = '100.101.0.0/30'\nsubnet_prefix_len = 30\ncache_size = 3",
        &["100.101.0.0/30", "100.101.0.0/30"],
    )
    .await;
    // A non-proxied DNS probe and invalid capacity rejection do not require the Rust proxy.
    let no_proxy = Case::new(root, "no-proxy", false, "");
    let mut sink = no_proxy.sink().await;
    let mut source = no_proxy.source();
    attached(&source, 1).await;
    mapped(ALPHA, "100.112.0.0/16").await;
    let index = tun_link(handle).await.header.index;
    let pid = worker(&sink).await;
    let worker_process = WorkerProcess::new(pid, sink.pid());
    source.stop(Signal::TERM).await;
    worker_process.expect_exit().await;
    gone(handle, index).await;
    sink.stop(Signal::TERM).await;
    let invalid = Case::new(
        root,
        "invalid-capacity",
        false,
        "pool_cidr = '100.101.0.0/30'\nsubnet_prefix_len = 30\ncache_size = 4",
    );
    let mut sink = invalid.launch_sink();
    sink.expect_code(1).await;
    assert!(
        fs::read_to_string(sink.log())
            .unwrap()
            .contains("invalid mapdns cache size")
    );
    assert!(!invalid.control.exists());
    assert!(!invalid.directory.join("instance.lock").exists());
}
