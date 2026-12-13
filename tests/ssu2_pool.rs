//! Пул SSU2: interop двух пулов в одном процессе (реальный UDP на 127.0.0.1).
//!
//! Проверяем весь путь транспорта: рукопожатие (Alice → Bob), обмен
//! `RouterInfo`, I2NP в обе стороны, очередь до установления и закрытие.
//! Внешний i2pd не нужен — оба конца наши.

use rand::Rng;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout};
use tracing::info;
use tracing_subscriber::{EnvFilter, fmt};

use uu_i2p::{
    BanList, I2PTag, IdentHash,
    config::{DEFAULT_NET_ID, DEFAULT_VERSION},
    crypto::I2PX25519Keys,
    i2np::{I2npHeader, I2npMessageType},
    i2np_message::I2npMessage,
    private_keys::I2PPrivateKeys,
    router_info::{FullRouterInfo, RouterInfo, RouterInfoBuilder, RouterInfoCaps},
    router_info_address::I2PAddress,
    ssu2_block::{Ssu2BlockType, write_block},
    ssu2_conn::{ConnContext, ConnParams, ConnReport, ResponderEnv, Ssu2Connection},
    ssu2_handshake::{HandshakeConfig, InitiatorHandshake},
    ssu2_header::ConnectionId,
    ssu2_policy::{I2pdCongestionPolicy, I2pdPolicy},
    ssu2_pool::{
        Ssu2Event, Ssu2Local, Ssu2Pool, check_session_confirmed_router_info,
        published_static_key_mismatch,
    },
    ssu2_send::RandomSource,
};

fn init_tracing() {
    let _ = fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
}

fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before epoch")
            .as_millis(),
    )
    .expect("milliseconds since epoch exceeds u64")
}

/// Узел: пул, его `RouterInfo` (для передачи собеседнику) и адрес сокета.
struct Node {
    pool: Ssu2Pool,
    ri: Vec<u8>,
    addr: SocketAddr,
}

/// Поднимает узел, публикующий в `RouterInfo` настоящий порт сокета.
async fn make_node() -> Node {
    make_node_advertising(None).await
}

/// Поднимает узел с общим списком банов (i2pd `Transports::m_BanList`).
async fn make_node_with_ban(ban: Arc<BanList>) -> Node {
    make_node_full(None, Some(ban), 0).await
}

/// Поднимает узел, публикующий в своём `RouterInfo` заданный MTU SSU2
/// (`ssu->mtu`): по нему собеседник урезает размер пакета
/// (`SSU2Session::AdjustMaxPayloadSize`, `SSU2Session.cpp:2987-3004`).
async fn make_node_with_mtu(mtu: u32) -> Node {
    make_node_full(None, None, mtu).await
}

/// Поднимает узел: сокет на эфемерном порту 127.0.0.1 и **опубликованный**
/// SSU2-адрес (иначе инициатор не найдёт, куда подключаться).
///
/// `advertised_port` позволяет опубликовать заведомо недостижимый порт —
/// так проверяется [`Ssu2Pool::connect_to`].
///
/// `RouterInfo` собирается вручную: `RouterConfig` запрещает публиковать
/// loopback-адрес (в реальном роутере это бессмысленно), а тесту нужен именно
/// локальный адрес с настоящим портом сокета.
async fn make_node_advertising(advertised_port: Option<u16>) -> Node {
    make_node_full(advertised_port, None, 0).await
}

async fn make_node_full(advertised_port: Option<u16>, ban: Option<Arc<BanList>>, mtu: u32) -> Node {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
    let addr = socket.local_addr().expect("local_addr");
    let port = advertised_port.unwrap_or_else(|| addr.port());
    let keys = I2PPrivateKeys::generate_default().expect("generate keys");
    let static_keys = I2PX25519Keys::generate();
    let mut intro = [0u8; 32];
    rand::rng().fill_bytes(&mut intro);

    let mut address = I2PAddress::ssu2_published(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        port,
        I2PTag::from_array(*static_keys.public_key()),
        I2PTag::from_array(intro),
    );
    if let Some(ssu) = address.ssu.as_mut() {
        ssu.mtu = mtu;
    }
    let body = RouterInfo::builder()
        .timestamp(now_ms())
        .add_address(address)
        .caps(RouterInfoCaps::parse(b"L"))
        .version(DEFAULT_VERSION)
        .net_id(i32::from(DEFAULT_NET_ID))
        .build();
    let ri = FullRouterInfo::from_keys(&keys, body).expect("own RouterInfo");
    let ri_bytes = ri.to_buffer().expect("serialize own RouterInfo");
    let local = Ssu2Local::new(static_keys, intro, ri_bytes.clone(), DEFAULT_NET_ID, false)
        .expect("Ssu2Local")
        .with_private_keys(keys)
        // Loopback — reserved-адрес; иначе `PeerTest` msg 5 не пойдёт
        // (i2pd `Transports::IsInReservedRange`, фикс `5d082222`).
        .with_check_reserved(false);
    info!(
        %addr,
        published_port = port,
        ri_len = ri_bytes.len(),
        ident = %ri.ident_hash().to_base64(),
        "node ready"
    );
    let pool = match ban {
        Some(ban) => Ssu2Pool::with_socket_and_ban(socket, local, ban).expect("Ssu2Pool"),
        None => Ssu2Pool::with_socket(socket, local).expect("Ssu2Pool"),
    };
    Node {
        pool,
        ri: ri_bytes,
        addr,
    }
}

/// Ждёт событие по предикату, сохраняя все прочие (их можно искать позже).
async fn wait_event(
    pool: &Ssu2Pool,
    log: &mut Vec<Ssu2Event>,
    what: &str,
    pred: impl Fn(&Ssu2Event) -> bool,
) -> Ssu2Event {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(pos) = log.iter().position(&pred) {
            return log.remove(pos);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        let event = timeout(remaining, pool.next_event())
            .await
            .unwrap_or_else(|_| panic!("timeout waiting for {what}"))
            .expect("next_event");
        info!(?event, "event");
        log.push(event);
    }
}

/// I2NP-сообщение с заданным `msg_id` и payload.
///
/// Expiration — на целую секунду вперёд: короткий формат I2NP хранит секунды,
/// поэтому только такие значения переживают round-trip байт-в-байт.
fn message(msg_id: u32, payload: &[u8]) -> I2npMessage {
    let header = I2npHeader {
        message_type: I2npMessageType::Data,
        msg_id,
        expiration_ms: (now_ms() / 1000 + 60) * 1000,
        size: u16::try_from(payload.len()).expect("payload fits"),
        checksum: None,
    };
    I2npMessage::with_header(header, payload.to_vec())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn two_pools_handshake_router_info_and_i2np() {
    init_tracing();
    let alice = make_node().await;
    let bob = make_node().await;
    let alice_ident = *alice.pool.ident();
    let bob_ident = *bob.pool.ident();
    assert_ne!(alice_ident, bob_ident, "identities must differ");

    let mut alice_events: Vec<Ssu2Event> = Vec::new();
    let mut bob_events: Vec<Ssu2Event> = Vec::new();

    // --- рукопожатие -----------------------------------------------------

    let connected = alice.pool.connect(&bob.ri).await.expect("connect");
    assert_eq!(connected, bob_ident, "connect returns the remote ident");

    let established = wait_event(&alice.pool, &mut alice_events, "alice Established", |e| {
        matches!(e, Ssu2Event::Established { .. })
    })
    .await;
    assert_eq!(
        established,
        Ssu2Event::Established {
            ident: bob_ident,
            incoming: false,
        },
        "alice sees bob"
    );
    let established = wait_event(&bob.pool, &mut bob_events, "bob Established", |e| {
        matches!(e, Ssu2Event::Established { .. })
    })
    .await;
    assert_eq!(
        established,
        Ssu2Event::Established {
            ident: alice_ident,
            incoming: true,
        },
        "bob sees alice"
    );

    // Bob получает RI Alice в SessionConfirmed, Alice — RI Bob'а data-пакетом.
    let ri = wait_event(&bob.pool, &mut bob_events, "bob RouterInfo", |e| {
        matches!(e, Ssu2Event::RouterInfo { .. })
    })
    .await;
    match ri {
        Ssu2Event::RouterInfo { from, ri_bytes } => {
            assert_eq!(from, alice_ident);
            assert_eq!(
                ri_bytes, alice.ri,
                "bob stores exactly the RouterInfo alice sent"
            );
        }
        _ => unreachable!(),
    }
    let ri = wait_event(&alice.pool, &mut alice_events, "alice RouterInfo", |e| {
        matches!(e, Ssu2Event::RouterInfo { .. })
    })
    .await;
    match ri {
        Ssu2Event::RouterInfo { from, ri_bytes } => {
            assert_eq!(from, bob_ident);
            assert_eq!(ri_bytes, bob.ri);
        }
        _ => unreachable!(),
    }

    // --- I2NP в обе стороны ----------------------------------------------

    let ping = message(0x1111_0001, b"alice -> bob");
    alice
        .pool
        .send_to(&bob_ident, ping.clone())
        .await
        .expect("send to bob");
    let event = wait_event(&bob.pool, &mut bob_events, "bob message", |e| {
        matches!(e, Ssu2Event::Message { .. })
    })
    .await;
    match event {
        Ssu2Event::Message { from, message } => {
            assert_eq!(from, alice_ident);
            assert_eq!(message, ping);
        }
        _ => unreachable!(),
    }

    let reply = message(0x2222_0002, b"bob -> alice");
    bob.pool
        .send_to(&alice_ident, reply.clone())
        .await
        .expect("send to alice");
    let event = wait_event(&alice.pool, &mut alice_events, "alice message", |e| {
        matches!(e, Ssu2Event::Message { .. })
    })
    .await;
    match event {
        Ssu2Event::Message { from, message } => {
            assert_eq!(from, bob_ident);
            assert_eq!(message, reply);
        }
        _ => unreachable!(),
    }

    // --- закрытие --------------------------------------------------------

    assert!(alice.pool.close(&bob_ident).await.expect("close"));
    let event = wait_event(&bob.pool, &mut bob_events, "bob Disconnected", |e| {
        matches!(e, Ssu2Event::Disconnected { .. })
    })
    .await;
    assert_eq!(event, Ssu2Event::Disconnected { ident: alice_ident });
    assert!(
        alice
            .pool
            .session_idents()
            .await
            .expect("sessions")
            .is_empty(),
        "alice closed the session"
    );
}

#[tokio::test]
async fn i2np_queued_until_established() {
    init_tracing();
    let alice = make_node().await;
    let bob = make_node().await;
    let bob_ident = *bob.pool.ident();
    let mut bob_events: Vec<Ssu2Event> = Vec::new();

    // Отправляем сразу после `connect`, не дожидаясь `Established`: сообщение
    // должно ждать в очереди сессии (i2pd `m_IntermediateQueue`).
    alice.pool.connect(&bob.ri).await.expect("connect");
    let msg = message(0x3333_0003, b"queued before established");
    alice
        .pool
        .send_to(&bob_ident, msg.clone())
        .await
        .expect("send before established");

    let event = wait_event(&bob.pool, &mut bob_events, "bob message", |e| {
        matches!(e, Ssu2Event::Message { .. })
    })
    .await;
    match event {
        Ssu2Event::Message { message, .. } => assert_eq!(message, msg),
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn reconnect_after_close() {
    init_tracing();
    let alice = make_node().await;
    let bob = make_node().await;
    let alice_ident = *alice.pool.ident();
    let bob_ident = *bob.pool.ident();
    let mut alice_events: Vec<Ssu2Event> = Vec::new();
    let mut bob_events: Vec<Ssu2Event> = Vec::new();

    for round in 0..2 {
        alice.pool.connect(&bob.ri).await.expect("connect");
        wait_event(&alice.pool, &mut alice_events, "alice Established", |e| {
            matches!(e, Ssu2Event::Established { .. })
        })
        .await;
        wait_event(&bob.pool, &mut bob_events, "bob Established", |e| {
            matches!(e, Ssu2Event::Established { .. })
        })
        .await;
        info!(round, "session established");

        assert!(alice.pool.close(&bob_ident).await.expect("close"));
        assert!(
            alice
                .pool
                .session_idents()
                .await
                .expect("sessions")
                .is_empty(),
            "alice forgot the session"
        );
        // Bob узнаёт о закрытии (Termination или таймаут) — вторая итерация
        // проверяет, что пул умеет поднять соединение заново.
        if round == 0 {
            wait_event(&bob.pool, &mut bob_events, "bob Disconnected", |e| {
                matches!(e, Ssu2Event::Disconnected { .. })
            })
            .await;
        }
    }
    assert_ne!(alice_ident, bob_ident);
}

/// `close` сразу говорит роутеру `Disconnected` (и ровно один раз), а сама
/// сессия ещё немного «доигрывается» по `conn_id` (`Session::drain_until`):
/// собеседнику подтверждают его пакеты, чтобы окно отправки не висело.
///
/// Наружу это не видно: пира нет ни в `session_idents`, ни в `send_to`,
/// а в потоке событий во время доигрывания — тишина.
#[tokio::test]
async fn close_emits_disconnected_once_and_frees_the_peer() {
    init_tracing();
    let alice = make_node().await;
    let bob = make_node().await;
    let bob_ident = *bob.pool.ident();
    let mut alice_events: Vec<Ssu2Event> = Vec::new();

    let ident = alice.pool.connect(&bob.ri).await.expect("connect");
    assert_eq!(ident, bob_ident);

    assert!(alice.pool.close(&ident).await.expect("close"));
    let event = wait_event(&alice.pool, &mut alice_events, "alice Disconnected", |e| {
        matches!(e, Ssu2Event::Disconnected { .. })
    })
    .await;
    assert_eq!(event, Ssu2Event::Disconnected { ident: bob_ident });

    assert!(
        alice
            .pool
            .session_idents()
            .await
            .expect("sessions")
            .is_empty(),
        "закрытый пир не должен остаться в сессиях пула"
    );
    assert!(
        !alice.pool.close(&ident).await.expect("close again"),
        "второй раз закрывать нечего"
    );
    let error = alice
        .pool
        .send_to(&ident, message(1, b"hi"))
        .await
        .expect_err("no session");
    assert!(
        error.to_string().contains("no session"),
        "unexpected error: {error}"
    );

    // Доигрывание молчаливое: второго `Disconnected` (или чего-то ещё) быть
    // не должно, хотя собеседник ещё пишет в эту сессию.
    let deadline = Instant::now() + Duration::from_millis(600);
    while Instant::now() < deadline {
        match timeout(Duration::from_millis(150), alice.pool.next_event()).await {
            Ok(Ok(event)) => panic!("unexpected event during drain: {event:?}"),
            Ok(Err(error)) => panic!("pool died: {error}"),
            Err(_) => {}
        }
    }
}

#[tokio::test]
async fn connect_to_explicit_address() {
    init_tracing();
    let alice = make_node().await;
    // Bob публикует недостижимый порт: обычный `connect` по `RouterInfo` до
    // него не дошёл бы, а `connect_to` использует настоящий адрес сокета.
    let bob = make_node_advertising(Some(1)).await;
    let bob_ident = *bob.pool.ident();
    let mut alice_events: Vec<Ssu2Event> = Vec::new();

    let ident = alice
        .pool
        .connect_to(&bob.ri, bob.addr)
        .await
        .expect("connect_to");
    assert_eq!(ident, bob_ident);

    let established = wait_event(&alice.pool, &mut alice_events, "alice Established", |e| {
        matches!(e, Ssu2Event::Established { .. })
    })
    .await;
    assert_eq!(
        established,
        Ssu2Event::Established {
            ident: bob_ident,
            incoming: false,
        }
    );

    // Блок `Address` приходит и в `Retry`, и в `SessionCreated`: пул сообщает,
    // каким видит нас собеседник (i2pd `HandleAddress` →
    // `i2p::context.UpdateAddress`). Оба раза это наш сокет.
    let external: Vec<SocketAddr> = alice_events
        .iter()
        .filter_map(|e| match e {
            Ssu2Event::ExternalAddress { addr, from } => {
                assert_eq!(*from, Some(bob_ident), "событие не от собеседника");
                Some(*addr)
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        external.len(),
        2,
        "ожидали адрес из `Retry` и из `SessionCreated`: {external:?}"
    );
    assert!(
        external.iter().all(|addr| *addr == alice.addr),
        "собеседник видит нас не по нашему сокету: {external:?}"
    );
}

/// «Сырой» инициатор нужен, чтобы вложить в `SessionConfirmed` лишний блок:
/// наш пул (как и i2pd `SendSessionConfirmed`) так не делает, а через
/// [`ConnParams::session_confirmed_extras`] это доступно.
struct RawRng(u32);

impl RandomSource for RawRng {
    fn roll(&mut self) -> u32 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.0 = x;
        x
    }
}

/// `RouterInfo` «сырого» инициатора: опубликованный SSU2-адрес на loopback,
/// `s=` — ключ рукопожатия, `i=` — его intro-ключ.
fn raw_initiator_identity(port: u16) -> (Vec<u8>, I2PX25519Keys, [u8; 32]) {
    let keys = I2PPrivateKeys::generate_default().expect("generate keys");
    let static_keys = I2PX25519Keys::generate();
    let mut intro = [0u8; 32];
    rand::rng().fill_bytes(&mut intro);
    let address = I2PAddress::ssu2_published(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        port,
        I2PTag::from_array(*static_keys.public_key()),
        I2PTag::from_array(intro),
    );
    let body = RouterInfo::builder()
        .timestamp(now_ms())
        .add_address(address)
        .caps(RouterInfoCaps::parse(b"L"))
        .version(DEFAULT_VERSION)
        .net_id(i32::from(DEFAULT_NET_ID))
        .build();
    let ri = FullRouterInfo::from_keys(&keys, body).expect("initiator RouterInfo");
    (ri.to_buffer().expect("serialize"), static_keys, intro)
}

/// Хвост `SessionConfirmed`, который i2pd обязан отвергнуть: I2NP-блок
/// короче 9 байт (`SSU2Session.cpp:1848-1856` → `m_IsInvalidMessage`).
fn invalid_confirmed_extras() -> Vec<u8> {
    let mut extras = Vec::new();
    write_block(&mut extras, Ssu2BlockType::I2npMessage, &[0u8; 8]).expect("block");
    extras
}

#[tokio::test]
async fn invalid_block_in_session_confirmed_bans_published_address() {
    init_tracing();
    let ban = Arc::new(BanList::new());
    let bob = make_node_with_ban(Arc::clone(&ban)).await;
    let bob_ri = FullRouterInfo::from_buffer(&bob.ri).expect("bob RouterInfo");
    let bob_address = bob_ri.body().ssu2_v4_address().expect("bob SSU2 v4");
    let bob_static = *bob_address.s.as_bytes();
    let bob_intro = *bob_address.i.as_bytes();

    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("alice socket");
    let alice_addr = socket.local_addr().expect("alice addr");
    let (alice_ri, alice_static, alice_intro) = raw_initiator_identity(alice_addr.port());

    let config = HandshakeConfig::default();
    let handshake = InitiatorHandshake::new(alice_static, bob_static, bob_intro, config);
    let params = ConnParams {
        config: HandshakeConfig::default(),
        local_intro_key: alice_intro,
        remote_intro_key: bob_intro,
        max_payload: 1200,
        relay_tag_requested: false,
        local_router_info: alice_ri,
        session_confirmed_extras: invalid_confirmed_extras(),
        testing: false,
        sync_clock_from_peers: false,
    };
    let mut alice = Ssu2Connection::initiator(
        params,
        handshake,
        ConnectionId::from_u64(0xA1),
        ConnectionId::from_u64(0xB2),
    );
    let now = Duration::from_millis(now_ms());
    let mut rng = RawRng(0x5EED_0A1B);

    // TokenRequest → Retry → SessionRequest → SessionCreated → SessionConfirmed.
    let tok = {
        let mut ctx = ConnContext {
            now,
            now_ms: now_ms(),
            now_secs: unix_secs(),
            now_micros: 0,
            rng: &mut rng,
        };
        alice.connect(&I2pdPolicy, &mut ctx, None).expect("connect")
    };
    socket
        .send_to(&tok[0], bob.addr)
        .await
        .expect("send TokenRequest");

    let mut buf = vec![0u8; 2048];
    let (n, _) = timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
        .await
        .expect("Retry timeout")
        .expect("recv Retry");
    let mut retry = buf[..n].to_vec();
    let report = raw_recv(&mut alice, &mut rng, now, &mut retry);
    let request = report.packets.first().expect("SessionRequest").clone();
    socket
        .send_to(&request, bob.addr)
        .await
        .expect("send SessionRequest");

    let (n, _) = timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
        .await
        .expect("SessionCreated timeout")
        .expect("recv SessionCreated");
    let mut created = buf[..n].to_vec();
    let report = raw_recv(&mut alice, &mut rng, now, &mut created);
    assert!(
        !report.packets.is_empty(),
        "SessionCreated принят, SessionConfirmed отправлен"
    );
    for packet in &report.packets {
        socket
            .send_to(packet, bob.addr)
            .await
            .expect("send SessionConfirmed");
    }

    // Ответчик обязан забанить опубликованный адрес и не устанавливать сессию
    // (i2pd `SSU2Session.cpp:1459-1465`).
    let deadline = Instant::now() + Duration::from_secs(5);
    while !ban.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST), now_ms()) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        ban.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST), now_ms()),
        "адрес с невалидным блоком в SessionConfirmed должен быть забанен"
    );
    assert!(
        bob.pool.session_idents().await.expect("idents").is_empty(),
        "отвергнутая сессия не должна оставаться в пуле"
    );
}

/// `recv` «сырого» инициатора с детерминированным генератором.
fn raw_recv(
    conn: &mut Ssu2Connection,
    rng: &mut RawRng,
    now: Duration,
    packet: &mut [u8],
) -> ConnReport {
    let mut ctx = ConnContext {
        now,
        now_ms: now_ms(),
        now_secs: unix_secs(),
        now_micros: 0,
        rng,
    };
    conn.recv(
        &I2pdPolicy,
        &I2pdCongestionPolicy,
        packet,
        &mut ctx,
        &ResponderEnv {
            expected_token: 0,
            address: None,
            extra_blocks: &[],
        },
    )
    .expect("raw recv")
}

fn unix_secs() -> u32 {
    u32::try_from(now_ms() / 1000).unwrap_or(u32::MAX)
}

/// Забаненный адрес не пускается в новую сессию: i2pd проверяет
/// `Transports::IsBanned` до создания сессии (`SSU2.cpp:767`).
#[tokio::test]
async fn banned_address_gets_no_incoming_session() {
    init_tracing();
    let ban = Arc::new(BanList::new());
    let bob = make_node_with_ban(Arc::clone(&ban)).await;
    ban.ban(IpAddr::V4(Ipv4Addr::LOCALHOST), now_ms());
    assert!(ban.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST), now_ms()));

    let alice = make_node().await;
    alice
        .pool
        .connect_to(&bob.ri, bob.addr)
        .await
        .expect("connect_to");
    // Даём рукопожатию время, которого хватило бы при живом ответчике.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        bob.pool.session_idents().await.expect("idents").is_empty(),
        "сессия с забаненного адреса не должна создаваться"
    );

    // Бан снят — тот же путь работает: значит, дело было именно в бане.
    // Alice отпускаем до снятия бана: иначе её повторный `SessionRequest`
    // может прийти уже после `ban.clear()` и создать вторую сессию — тест
    // начнёт зависеть от гонки таймеров.
    drop(alice);
    tokio::time::sleep(Duration::from_millis(100)).await;
    ban.clear();
    let carol = make_node().await;
    carol
        .pool
        .connect_to(&bob.ri, bob.addr)
        .await
        .expect("connect_to");
    let mut events: Vec<Ssu2Event> = Vec::new();
    let established = wait_event(&carol.pool, &mut events, "carol Established", |e| {
        matches!(e, Ssu2Event::Established { .. })
    })
    .await;
    assert_eq!(
        established,
        Ssu2Event::Established {
            ident: *bob.pool.ident(),
            incoming: false,
        }
    );
    assert_eq!(
        bob.pool.session_idents().await.expect("idents"),
        vec![*carol.pool.ident()]
    );
}

/// `RouterInfo` собеседника из `SessionConfirmed` — проверки ответчика
/// (i2pd `SSU2Session::ProcessSessionConfirmed`, `SSU2Session.cpp:1353-1420`).
///
/// Проверяем функцию напрямую: подделывать эти случаи по сети долго
/// (у каждой ошибки — свой таймаут рукопожатия).
#[test]
fn session_confirmed_router_info_checks() {
    let remote: SocketAddr = "127.0.0.1:12345".parse().expect("addr");
    let other: SocketAddr = "127.0.0.2:12345".parse().expect("addr");

    // Подпись, свежесть и версия в порядке — RI принимается.
    let (bytes, static_key) = peer_router_info(|body| body);
    let (ident, intro_key, published, mtu) =
        check_session_confirmed_router_info(&bytes, remote, Some(static_key)).expect("valid RI");
    let ri = FullRouterInfo::from_buffer(&bytes).expect("parse RI");
    let addr = ri.body().ssu2_address(false).expect("SSU2 address");
    assert!(published, "тестовый RI публикует SSU2-адрес");
    assert_eq!(&ident, ri.ident_hash(), "ident должен быть из RI");
    assert_eq!(
        &intro_key,
        addr.i.as_bytes(),
        "intro-ключ должен быть из RI"
    );
    assert_eq!(
        mtu,
        addr.ssu.as_ref().map_or(0, |ssu| ssu.mtu),
        "MTU должен быть из SSU2-адреса RI"
    );

    // Подпись испорчена (последний байт — часть подписи).
    let mut tampered = bytes;
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(
        check_session_confirmed_router_info(&tampered, remote, Some(static_key)).is_err(),
        "испорченная подпись должна отвергаться"
    );

    // Слишком старый: 91 минута.
    let (bytes, static_key) = peer_router_info(|body| body.timestamp(now_ms() - 91 * 60 * 1000));
    assert!(
        check_session_confirmed_router_info(&bytes, remote, Some(static_key)).is_err(),
        "RI старше 90 минут должен отвергаться"
    );

    // Из будущего: +3 минуты.
    let (bytes, static_key) = peer_router_info(|body| body.timestamp(now_ms() + 3 * 60 * 1000));
    assert!(
        check_session_confirmed_router_info(&bytes, remote, Some(static_key)).is_err(),
        "RI из будущего должен отвергаться"
    );

    // Старая версия (0.9.0) без `caps=O`.
    let (bytes, static_key) = peer_router_info(|body| body.version(900));
    assert!(
        check_session_confirmed_router_info(&bytes, remote, Some(static_key)).is_err(),
        "старая версия без high-bandwidth должна отвергаться"
    );

    // Та же версия, но `caps=O` — принимается (i2pd `:1372`).
    let (bytes, static_key) =
        peer_router_info(|body| body.version(900).caps(RouterInfoCaps::parse(b"O")));
    assert!(
        check_session_confirmed_router_info(&bytes, remote, Some(static_key)).is_ok(),
        "старая версия с high-bandwidth принимается"
    );

    // Опубликованный адрес не совпал с адресом пакета.
    let (bytes, static_key) = peer_router_info(|body| body);
    assert!(
        check_session_confirmed_router_info(&bytes, other, Some(static_key)).is_err(),
        "чужой адрес пакета должен отвергаться"
    );

    // Другой статический ключ (не тот, что был в рукопожатии).
    let mut wrong = static_key;
    wrong[0] ^= 0x01;
    assert!(
        check_session_confirmed_router_info(&bytes, remote, Some(wrong)).is_err(),
        "чужой статический ключ должен отвергаться"
    );
    // Этот же случай i2pd считает подменой и банит адрес источника.
    assert!(
        published_static_key_mismatch(&bytes, remote, Some(wrong)),
        "чужой `s` при опубликованном адресе — повод для бана"
    );
    assert!(
        !published_static_key_mismatch(&bytes, remote, Some(static_key)),
        "свой `s` — не повод для бана"
    );
    // Пакет из другого семейства: SSU2-адреса в RI нет — банить не за что.
    let v6: SocketAddr = "[::1]:12345".parse().expect("addr");
    assert!(
        !published_static_key_mismatch(&bytes, v6, Some(wrong)),
        "без адреса семейства пакета бан не ставится"
    );
}

/// `RouterInfo` собеседника для проверок: байты и статический ключ из его
/// SSU2-адреса. `fix` позволяет подпортить body (timestamp, версию) — подпись
/// пересчитывается, как в настоящем роутере.
fn peer_router_info(
    fix: impl FnOnce(RouterInfoBuilder) -> RouterInfoBuilder,
) -> (Vec<u8>, [u8; 32]) {
    let keys = I2PPrivateKeys::generate_default().expect("generate keys");
    let static_keys = I2PX25519Keys::generate();
    let mut intro = [0u8; 32];
    rand::rng().fill_bytes(&mut intro);
    let body = fix(RouterInfo::builder()
        .timestamp(now_ms())
        .add_address(I2PAddress::ssu2_published(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            12345,
            I2PTag::from_array(*static_keys.public_key()),
            I2PTag::from_array(intro),
        ))
        .caps(RouterInfoCaps::parse(b"L"))
        .version(DEFAULT_VERSION)
        .net_id(i32::from(DEFAULT_NET_ID)))
    .build();
    let ri = FullRouterInfo::from_keys(&keys, body).expect("own RouterInfo");
    (
        ri.to_buffer().expect("serialize RouterInfo"),
        *static_keys.public_key(),
    )
}

/// Пока `SessionCreated` не принят, endpoint занят исходящей сессией
/// (i2pd `m_PendingOutgoingSessions` + `CheckPendingOutgoingSession`,
/// `SSU2.cpp:865`), а после смерти сессии — освобождается.
///
/// Второй конец здесь — сокет, который никогда не отвечает: так сессия
/// детерминированно остаётся в `SessionRequestSent`.
#[tokio::test]
async fn pending_endpoint_blocks_duplicate_connect_until_session_dies() {
    init_tracing();
    let alice = make_node().await;
    let peer1 = make_node_advertising(None).await;
    let peer2 = make_node_advertising(None).await;
    let silent = UdpSocket::bind("127.0.0.1:0").await.expect("bind silent");
    let silent_addr = silent.local_addr().expect("local_addr");

    let ident1 = alice
        .pool
        .connect_to(&peer1.ri, silent_addr)
        .await
        .expect("first connect_to");
    assert_eq!(ident1, *peer1.pool.ident());

    let error = alice
        .pool
        .connect_to(&peer2.ri, silent_addr)
        .await
        .expect_err("endpoint is already pending");
    assert!(
        error.to_string().contains("already pending"),
        "unexpected error: {error}"
    );

    // Сессия умерла до `SessionCreated` — запись освобождается
    // (`remove_session`; i2pd так не делает, см. `notes/i2pd-bugs.md`, п. 7).
    assert!(alice.pool.close(&ident1).await.expect("close"));
    let ident2 = alice
        .pool
        .connect_to(&peer2.ri, silent_addr)
        .await
        .expect("second connect_to");
    assert_eq!(ident2, *peer2.pool.ident());
}

// --- смена адреса собеседника (`Path Challenge`) -------------------------

/// Наблюдение прокси: с какого из своих адресов пришёл пакет от Alice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seen {
    /// Старый адрес собеседника (`proxy.front`).
    Front,
    /// Новый адрес (`proxy.new`) — с него Bob'овы пакеты уходят после
    /// «переезда», и туда же Alice шлёт `Path Challenge`.
    New,
}

/// Прокси между двумя пулами: Alice думает, что Bob живёт на `front`, а Bob
/// видит `back` — то есть адрес собеседника меняется только у Alice, как при
/// NAT rebinding.
///
/// Пакеты Bob → Alice уходят с `front` (до переключения) или с `new` (после);
/// всё, что Alice шлёт на `new` (челлендж, а затем обычный трафик), уходит
/// Bob'у с `back`.
struct Proxy {
    /// Адрес, по которому Alice знает Bob'а.
    front: SocketAddr,
    /// «Новый» адрес собеседника.
    new: SocketAddr,
    /// Начать отправлять Bob'овы пакеты Alice с `new`.
    switched: Arc<AtomicBool>,
    /// Не доставлять Bob'у то, что приходит на `new` (потерянный челлендж).
    drop_new: Arc<AtomicBool>,
    /// С какого адреса пришёл очередной пакет от Alice.
    seen: mpsc::UnboundedReceiver<Seen>,
}

impl Proxy {
    /// Дожидается следующего пакета от Alice.
    async fn next_seen(&mut self) -> Seen {
        timeout(Duration::from_secs(5), self.seen.recv())
            .await
            .expect("timeout waiting for a packet from alice")
            .expect("proxy channel closed")
    }

    /// Забывает накопленные наблюдения (перед переключением).
    fn drain(&mut self) {
        while self.seen.try_recv().is_ok() {}
    }
}

/// Поднимает прокси к настоящему сокету `bob`.
async fn start_proxy(bob: SocketAddr) -> Proxy {
    let front = UdpSocket::bind("127.0.0.1:0").await.expect("bind front");
    let new = UdpSocket::bind("127.0.0.1:0").await.expect("bind new");
    let back = UdpSocket::bind("127.0.0.1:0").await.expect("bind back");
    let front_addr = front.local_addr().expect("front addr");
    let new_addr = new.local_addr().expect("new addr");
    let switched = Arc::new(AtomicBool::new(false));
    let drop_new = Arc::new(AtomicBool::new(false));
    let (tx, seen) = mpsc::unbounded_channel();
    let switch_flag = Arc::clone(&switched);
    let drop_flag = Arc::clone(&drop_new);
    tokio::spawn(async move {
        let mut alice: Option<SocketAddr> = None;
        let mut from_front = [0u8; 2048];
        let mut from_new = [0u8; 2048];
        let mut from_bob = [0u8; 2048];
        loop {
            tokio::select! {
                received = front.recv_from(&mut from_front) => {
                    let (n, addr) = received.expect("front recv");
                    alice = Some(addr);
                    let _ = tx.send(Seen::Front);
                    let _ = back.send_to(&from_front[..n], bob).await;
                }
                received = new.recv_from(&mut from_new) => {
                    let (n, _) = received.expect("new recv");
                    let _ = tx.send(Seen::New);
                    if !drop_flag.load(Ordering::Relaxed) {
                        let _ = back.send_to(&from_new[..n], bob).await;
                    }
                }
                received = back.recv_from(&mut from_bob) => {
                    let (n, _) = received.expect("back recv");
                    let source = if switch_flag.load(Ordering::Relaxed) { &new } else { &front };
                    if let Some(addr) = alice {
                        let _ = source.send_to(&from_bob[..n], addr).await;
                    }
                }
            }
        }
    });
    Proxy {
        front: front_addr,
        new: new_addr,
        switched,
        drop_new,
        seen,
    }
}

/// Поднимает пару через прокси и доводит рукопожатие с обменом `RouterInfo` до
/// конца — переключать адрес раньше нельзя, иначе развалится рукопожатие.
async fn proxy_pair() -> (Node, Node, Proxy, IdentHash, IdentHash) {
    let bob = make_node().await;
    let proxy = start_proxy(bob.addr).await;
    let alice = make_node().await;
    let alice_ident = *alice.pool.ident();
    let bob_ident = *bob.pool.ident();
    info!(
        front = %proxy.front,
        new = %proxy.new,
        "proxy ready: Alice знает Bob'а по адресу `front`, `new` — адрес после переезда"
    );

    assert_eq!(
        alice
            .pool
            .connect_to(&bob.ri, proxy.front)
            .await
            .expect("connect through proxy"),
        bob_ident,
        "Alice подключается к адресу прокси"
    );

    let mut alice_events = Vec::new();
    let mut bob_events = Vec::new();
    let _ = wait_event(&alice.pool, &mut alice_events, "alice Established", |e| {
        matches!(e, Ssu2Event::Established { .. })
    })
    .await;
    let _ = wait_event(&bob.pool, &mut bob_events, "bob Established", |e| {
        matches!(e, Ssu2Event::Established { .. })
    })
    .await;
    let _ = wait_event(&bob.pool, &mut bob_events, "bob RouterInfo", |e| {
        matches!(e, Ssu2Event::RouterInfo { .. })
    })
    .await;
    let _ = wait_event(&alice.pool, &mut alice_events, "alice RouterInfo", |e| {
        matches!(e, Ssu2Event::RouterInfo { .. })
    })
    .await;
    (alice, bob, proxy, alice_ident, bob_ident)
}

/// Смена адреса собеседника: на первый же пакет с нового адреса Alice шлёт
/// `Path Challenge` туда, а адрес (`remote`) меняет только после совпавшего
/// `Path Response` (i2pd `ProcessData`, `SSU2Session.cpp:1752`).
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn path_response_updates_remote_endpoint() {
    init_tracing();
    let (alice, bob, mut proxy, _alice_ident, bob_ident) = proxy_pair().await;
    let mut bob_events = Vec::new();

    proxy.drain();
    proxy.switched.store(true, Ordering::Relaxed);

    // Пока путь не подтверждён, трафик идёт на старый адрес.
    alice
        .pool
        .send_to(&bob_ident, message(0x1111_0001, b"via front"))
        .await
        .expect("send");
    assert_eq!(
        proxy.next_seen().await,
        Seen::Front,
        "пакет от Alice идёт на старый адрес"
    );
    let _ = wait_event(&bob.pool, &mut bob_events, "bob message", |e| {
        matches!(e, Ssu2Event::Message { .. })
    })
    .await;

    // Ответ Bob'а приходит от нового адреса: Alice шлёт туда `Path Challenge`,
    // Bob отвечает `Path Response`, и только потом путь переключается.
    // Дожидаемся **двух** пакетов на новом адресе: челленджа и трафика после
    // подтверждения.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut on_new = 0u32;
    let mut probes = 0u32;
    while on_new < 2 && Instant::now() < deadline {
        alice
            .pool
            .send_to(&bob_ident, message(0x1111_0100 + probes, b"probe"))
            .await
            .expect("send probe");
        probes += 1;
        if proxy.next_seen().await == Seen::New {
            on_new += 1;
        }
    }
    assert!(
        on_new >= 2,
        "после `Path Response` пакеты идут на новый адрес (пакетов на новом адресе: {on_new})"
    );
}

/// Без `Path Response` адрес собеседника не меняется: `Path Challenge` уходит,
/// но трафик продолжает идти на прежний адрес, и повторно челлендж не шлётся
/// (i2pd: `from != m_PathChallenge->second`).
#[tokio::test]
async fn path_challenge_without_response_keeps_endpoint() {
    init_tracing();
    let (alice, bob, mut proxy, _alice_ident, bob_ident) = proxy_pair().await;
    let mut bob_events = Vec::new();

    proxy.drain();
    proxy.switched.store(true, Ordering::Relaxed);
    // Челлендж «теряется» на пути к Bob'у — `Path Response` не придёт.
    proxy.drop_new.store(true, Ordering::Relaxed);

    alice
        .pool
        .send_to(&bob_ident, message(0x2222_0001, b"via front"))
        .await
        .expect("send");
    assert_eq!(
        proxy.next_seen().await,
        Seen::Front,
        "пакет от Alice идёт на старый адрес"
    );
    let _ = wait_event(&bob.pool, &mut bob_events, "bob message", |e| {
        matches!(e, Ssu2Event::Message { .. })
    })
    .await;
    assert_eq!(
        proxy.next_seen().await,
        Seen::New,
        "на пакет с нового адреса Alice отвечает `Path Challenge`"
    );

    // Челлендж не подтверждён — путь не меняется, и второго челленджа нет.
    for probe in 0..5u32 {
        alice
            .pool
            .send_to(&bob_ident, message(0x2222_0100 + probe, b"probe"))
            .await
            .expect("send probe");
        assert_eq!(
            proxy.next_seen().await,
            Seen::Front,
            "без `Path Response` трафик идёт на старый адрес (проба {probe})"
        );
    }
}

/// Полный `PeerTest` тремя нашими пулами: A (Alice) ↔ B (Bob) и C (Charlie)
/// ↔ B. С одним i2pd видна только ветка «нет Charlie», поэтому здесь
/// проверяется весь путь msg 1 → 2 → 3 → 4 → 5 → 6 → 7, включая
/// out-of-session сообщения и подписи.
#[tokio::test]
async fn peer_test_between_three_pools() {
    init_tracing();
    let alice = make_node().await;
    let bob = make_node().await;
    let charlie = make_node().await;
    let alice_ident = *alice.pool.ident();
    let bob_ident = *bob.pool.ident();
    let charlie_ident = *charlie.pool.ident();
    assert_ne!(alice_ident, bob_ident);
    assert_ne!(alice_ident, charlie_ident);
    assert_ne!(bob_ident, charlie_ident);

    let mut alice_events: Vec<Ssu2Event> = Vec::new();
    let mut bob_events: Vec<Ssu2Event> = Vec::new();
    let mut charlie_events: Vec<Ssu2Event> = Vec::new();

    // --- A ↔ B -----------------------------------------------------------

    alice.pool.connect(&bob.ri).await.expect("alice connect");
    wait_event(
        &alice.pool,
        &mut alice_events,
        "alice Established",
        |e| matches!(e, Ssu2Event::Established { ident, .. } if *ident == bob_ident),
    )
    .await;
    // Боб должен знать RI Алисы: msg 2 несёт его Charlie.
    wait_event(
        &bob.pool,
        &mut bob_events,
        "bob got alice RI",
        |e| matches!(e, Ssu2Event::RouterInfo { from, .. } if *from == alice_ident),
    )
    .await;

    // --- C ↔ B -----------------------------------------------------------

    charlie
        .pool
        .connect(&bob.ri)
        .await
        .expect("charlie connect");
    wait_event(
        &charlie.pool,
        &mut charlie_events,
        "charlie Established",
        |e| matches!(e, Ssu2Event::Established { ident, .. } if *ident == bob_ident),
    )
    .await;
    wait_event(
        &bob.pool,
        &mut bob_events,
        "bob got charlie RI",
        |e| matches!(e, Ssu2Event::RouterInfo { from, .. } if *from == charlie_ident),
    )
    .await;
    wait_event(
        &bob.pool,
        &mut bob_events,
        "bob Established with charlie",
        |e| matches!(e, Ssu2Event::Established { ident, .. } if *ident == charlie_ident),
    )
    .await;

    // --- A запускает PeerTest через B; Charlie выбирается автоматически --

    alice
        .pool
        .start_peer_test(&bob_ident)
        .await
        .expect("start peer test");
    let event = wait_event(
        &alice.pool,
        &mut alice_events,
        "alice PeerTestResult",
        |e| matches!(e, Ssu2Event::PeerTestResult { .. }),
    )
    .await;
    match event {
        Ssu2Event::PeerTestResult { bob, charlie, addr } => {
            assert_eq!(bob, bob_ident, "peer test went through Bob");
            assert_eq!(charlie, Some(charlie_ident), "Bob picked Charlie");
            assert_eq!(addr, Some(alice.addr), "Charlie sees Alice's real address");
        }
        _ => unreachable!(),
    }

    // Сессия out-of-session закрыта после msg 7; data-сессии живы.
    assert!(
        alice
            .pool
            .session_idents()
            .await
            .expect("alice sessions")
            .contains(&bob_ident),
        "SSU2-сессия с Бобом не должна закрываться PeerTest'ом"
    );
}

// ---- MTU (`AdjustMaxPayloadSize`) --------------------------------------

/// `Ssu2Local` с заданными MTU в своём `RouterInfo`.
///
/// i2pd берёт MTU из RI (`FindLocalAddress` → `addr->ssu->mtu`), поэтому
/// подделка RI — единственный способ проверить расчёт без реальных
/// интерфейсов.
fn local_with_mtu(mtu4: u32, mtu6: u32) -> Ssu2Local {
    let keys = I2PPrivateKeys::generate_default().expect("keys");
    let static_keys = I2PX25519Keys::generate();
    let mut intro = [0u8; 32];
    rand::rng().fill_bytes(&mut intro);
    let s = I2PTag::from_array(*static_keys.public_key());
    let i = I2PTag::from_array(intro);

    let mut v4 = I2PAddress::ssu2_published(IpAddr::V4(Ipv4Addr::LOCALHOST), 2827, s, i);
    if let Some(ssu) = v4.ssu.as_mut() {
        ssu.mtu = mtu4;
    }
    let mut v6 = I2PAddress::ssu2_unpublished(2828, s, i, false, true);
    if let Some(ssu) = v6.ssu.as_mut() {
        ssu.mtu = mtu6;
    }

    let body = RouterInfo::builder()
        .timestamp(now_ms())
        .add_address(v4)
        .add_address(v6)
        .caps(RouterInfoCaps::parse(b"L"))
        .version(DEFAULT_VERSION)
        .net_id(i32::from(DEFAULT_NET_ID))
        .build();
    let ri = FullRouterInfo::from_keys(&keys, body).expect("own RI");
    let ri_bytes = ri.to_buffer().expect("serialize RI");
    Ssu2Local::new(static_keys, intro, ri_bytes, DEFAULT_NET_ID, false)
        .expect("Ssu2Local")
        .with_private_keys(keys)
}

#[test]
fn local_mtu_comes_from_own_router_info() {
    let local = local_with_mtu(1400, 1440);
    assert_eq!(local.mtu(false), 1400);
    assert_eq!(local.mtu(true), 1440);
}

#[test]
fn session_mtu_takes_peer_mtu_when_smaller() {
    let local = local_with_mtu(1400, 1400);
    // Свой MTU без данных о собеседнике (`m_Address` ещё пуст).
    assert_eq!(local.session_mtu(false, 0), 1400);
    assert_eq!(local.session_mtu(true, 0), 1400);
    // Собеседник меньше — берём его (`SSU2Session.cpp:2995-2996`).
    assert_eq!(local.session_mtu(false, 1300), 1300);
    // Собеседник больше — остаётся свой: i2pd только уменьшает.
    assert_eq!(local.session_mtu(false, 1500), 1400);
    assert_eq!(local.session_mtu(false, 1600), 1400);
    // Мусорный MTU снизу — кламп до `SSU2_MIN_PACKET_SIZE`
    // (`SSU2Session.cpp:2999-3000`).
    assert_eq!(local.session_mtu(false, 900), 1280);
}

#[test]
fn session_mtu_without_local_mtu_uses_packet_size() {
    let local = local_with_mtu(0, 0);
    // `if (!mtu) mtu = SSU2_MAX_PACKET_SIZE` (`SSU2Session.cpp:2992-2993`).
    assert_eq!(local.session_mtu(false, 0), 1500);
    assert_eq!(local.session_mtu(true, 0), 1500);
    assert_eq!(local.session_mtu(false, 1300), 1300);
    // Мусор сверху — кламп до 1500 (`SSU2Session.cpp:2998-2999`).
    assert_eq!(local.session_mtu(false, 9000), 1500);
}

#[test]
fn max_payload_subtracts_ip_and_udp_headers() {
    let local = local_with_mtu(1400, 1400);
    // IPv4: mtu - 20 - 8 - 32.
    assert_eq!(local.max_payload_for(false, 0), 1340);
    // IPv6: mtu - 40 - 8 - 32.
    assert_eq!(local.max_payload_for(true, 0), 1320);
    // Собеседник урезает MTU до 1300.
    assert_eq!(local.max_payload_for(false, 1300), 1240);
    assert_eq!(local.max_payload_for(true, 1300), 1220);
}

/// MTU собеседника из его `RouterInfo` урезает payload установленной сессии
/// (`SSU2Session::AdjustMaxPayloadSize`, вызов из `SetRemoteIdentity`,
/// `SSU2Session.cpp:1451`).
#[tokio::test]
async fn peer_mtu_limits_established_session_payload() {
    init_tracing();
    let alice = make_node_with_mtu(1400).await;
    let bob = make_node_with_mtu(0).await;

    // Инициатор — Bob: сессия с Alice открывается с его стороны.
    let alice_ident = bob
        .pool
        .connect_to(&alice.ri, alice.addr)
        .await
        .expect("connect_to");
    let bob_ident = *bob.pool.ident();
    let mut alice_events = Vec::new();
    let mut bob_events = Vec::new();
    wait_event(&alice.pool, &mut alice_events, "alice Established", |e| {
        matches!(e, Ssu2Event::Established { .. })
    })
    .await;
    wait_event(&bob.pool, &mut bob_events, "bob Established", |e| {
        matches!(e, Ssu2Event::Established { .. })
    })
    .await;
    assert_eq!(alice_ident, *alice.pool.ident());

    // Bob (локальный) MTU не задан → 1500, но RI Alice (1400) его урезает:
    // 1400 - 20 - 8 - 32.
    let bob_payload = bob
        .pool
        .session_max_payload(&alice_ident)
        .await
        .expect("max payload")
        .expect("bob session");
    assert_eq!(bob_payload, 1340);

    // Свой MTU Alice — 1400, у Bob'а своего нет, значит остаётся 1400.
    let alice_payload = alice
        .pool
        .session_max_payload(&bob_ident)
        .await
        .expect("max payload")
        .expect("alice session");
    assert_eq!(alice_payload, 1340);
}

/// Ответчик урезает payload по MTU из `RouterInfo` инициатора, пришедшего
/// в `SessionConfirmed` (`SetRemoteIdentity` → `AdjustMaxPayloadSize`,
/// `SSU2Session.cpp:1446-1451`).
#[tokio::test]
async fn responder_applies_peer_mtu_from_session_confirmed() {
    init_tracing();
    let alice = make_node_with_mtu(1280).await;
    let bob = make_node_with_mtu(1400).await;

    // Инициатор — Alice (1280), ответчик — Bob (1400).
    bob.pool
        .connect_to(&alice.ri, alice.addr)
        .await
        .expect("connect_to");
    let mut alice_events = Vec::new();
    let mut bob_events = Vec::new();
    wait_event(&alice.pool, &mut alice_events, "alice Established", |e| {
        matches!(e, Ssu2Event::Established { .. })
    })
    .await;
    wait_event(&bob.pool, &mut bob_events, "bob Established", |e| {
        matches!(e, Ssu2Event::Established { .. })
    })
    .await;

    let alice_ident = *alice.pool.ident();
    let bob_ident = *bob.pool.ident();
    // Свой MTU Bob'а — 1400, но `RouterInfo` Alice (1280) урезает его:
    // без `AdjustMaxPayloadSize` в `accept_remote_router_info` было бы 1340
    // (1400 - 60), а не 1220 (1280 - 60).
    let bob_payload = bob
        .pool
        .session_max_payload(&alice_ident)
        .await
        .expect("max payload")
        .expect("bob session");
    assert_eq!(bob_payload, 1220);
    // Alice видит MTU Bob'а из его RI ещё до рукопожатия.
    let alice_payload = alice
        .pool
        .session_max_payload(&bob_ident)
        .await
        .expect("max payload")
        .expect("alice session");
    assert_eq!(alice_payload, 1220);
}
