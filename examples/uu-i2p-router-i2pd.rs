//! Демонстрация: объединённый [`uu_i2p::Router`] работает против
//! настоящего i2pd по SSU2.
//!
//! Это первый прогон собранного роутера (`src/router.rs`): состояние
//! (`RouterContext`) + транспорт ([`Ssu2Pool`]) + цикл событий, ничего
//! руками не диспетчеризуется. Что делает пример:
//!
//! 1. поднимает свой SSU2-сокет на `127.0.0.1:0` и собирает
//!    [`RouterContext`] так, что в своём `RouterInfo` мы публикуем
//!    loopback и caps `f` (флудфилл) — иначе i2pd не станет спрашивать
//!    у нас `LeaseSet`/RI, а без loopback-адреса порвёт сессию
//!    (`SSU2: Host mismatch`, `SSU2Session.cpp:1400`);
//! 2. `Router::dial` — исходящая SSU2-сессия к i2pd (её события
//!    разбирает `Router`, включая `Established`);
//! 3. `Router::send` — публикуем свой `RouterInfo` (`DatabaseStore`) и
//!    спрашиваем RI собеседника (`DatabaseLookup`); ответ i2pd кладёт в
//!    netDb уже сам роутер;
//! 4. дёргаем HTTP-прокси i2pd (`127.0.0.1:4445`) случайным b32-адресом:
//!    i2pd идёт за `LeaseSet` к ближайшему флудфиллу — к нам, — и наш
//!    `Router` отвечает `DatabaseSearchReply` (LS у нас нет);
//! 5. крутит `Router::run_until` (тик = запросы netDb + публикация RI +
//!    обслуживание транспорта) заданное время и печатает счётчики.
//!
//! ## `--accept`: входящая сессия
//!
//! С флагом `--accept` пример дополнительно проверяет **входящий** путь:
//! после размена он закрывает свою сессию (`Router::close`) и ждёт, чтобы
//! i2pd позвонил сам. i2pd так и делает, когда ему есть что отправить
//! (`Transports::PostMessages` → `ConnectToPeer`), а адрес берёт из нашего
//! RI в своём netDb (туда он попал из `SessionConfirmed`). Дальше всё
//! делает тот же `Router`: пул принимает `SessionRequest`, поднимает
//! сессию в роли ответчика, а события `Established`/`Message` идут в общий
//! цикл.
//!
//! Признак успеха: в логе наблюдателя второй `Established` (`nth=2`) —
//! значит сессию начал он, а не мы; следом на эту сессию приходят его
//! сообщения (`ShortTunnelBuild`, `PeerTest`), хотя мы ничего не слали.
//!
//! ## `--ntcp2`: исходящая сессия по NTCP2
//!
//! Тот же роутер, но соединение идёт по TCP: `Ntcp2Transport` собирается
//! с [`Ntcp2Local`] из `RouterContext`, звонит i2pd на его NTCP2-порт
//! (`127.0.0.1:12346`) **и принимает входящие** на своём listener'е
//! (accept-loop, i2pd `NTCP2Server::HandleAccept`). В RI при этом
//! публикуется NTCP2-адрес: i2pd сверяет `s` из нашего RI в
//! `SessionConfirmed` со статическим ключом handshake и рвёт сессию,
//! если адреса нет (`NTCP2.cpp`,
//! `EstablishSessionAfterSessionConfirmed`: «Address not found in
//! `SessionConfirmed`»).
//!
//! Признак успеха: `demo: соединение установлено` с
//! `transport=NTCP2`, в логе i2pd — `SessionConfirmed from 127.0.0.1:<порт>`
//! и `NTCP2: Session ... created`; дальнейшие I2NP (наш RI, `DatabaseLookup`
//! и его ответ) идут по этому соединению.
//!
//! ## Запуск
//!
//! Нужен запущенный тестовый i2pd (`~/.local/opt/i2pd-uu/run-ssu2.sh`:
//! SSU2 на `127.0.0.1:12345`, NTCP2 на `127.0.0.1:12346`,
//! `reservedrange = false`, httpproxy на `127.0.0.1:4445`, `netDb` очищен).
//!
//! ```text
//! RUST_LOG=uu_i2p=debug cargo run --example uu-i2p-router-i2pd -- \
//!     ~/.local/opt/i2pd-uu/datadir/router.info 127.0.0.1:12345 --ntcp2
//! ```
//!
//! (или `UU_I2P_LIVE_RI` / `UU_I2P_LIVE_SSU2` / `UU_I2P_LIVE_NTCP2` /
//! `UU_I2P_SECS` / `UU_I2P_LIVE_PROXY`).
//!
//! ## netns-лаборатория
//!
//! В сети из нескольких i2pd (`run_netns_lab.sh`, `notes/netns-lab.md`)
//! loopback не годится: соседи живут в других namespace'ах. Переменная
//! `UU_I2P_LAB_IP=10.66.0.x` заставляет биндить оба сокета на этот
//! адрес и публиковать его же в RI:
//!
//! ```text
//! nsenter -t <holder-pid> -n -- env UU_I2P_LAB_IP=10.66.0.14 \
//!     UU_I2P_FLOODFILL=0 RUST_LOG=uu_i2p=info \
//!     ./target/debug/examples/uu-i2p-router-i2pd \
//!     /tmp/uu-i2p-netns-lab/n1/router.info 10.66.0.11:12345 --secs 60
//! ```
//!
//! ## `--lease-set`: клиентский поиск `LeaseSet2`
//!
//! С флагом `--lease-set <b32>` (`UU_I2P_LEASE_SET`) пример включает свой
//! destination и пул туннелей, публикует свой `LeaseSet2` и ищет чужой
//! через destination-слой ([`Router::request_lease_set`],
//! `src/lease_set_requests.rs`). Сначала ждём `IsReady` (свой LS и
//! исходящий туннель), причём кусками [`Router::run_until`]: туннельные
//! ответы разбирает только цикл роутера.
//!
//! Признак успеха: `LeaseSet2 получен: N байт ... в клиентском кэше 1`.
//! Цель удобно брать у серверного туннеля i2pd в лаборатории:
//!
//! ```text
//! ./run_netns_lab.sh up --keep --nodes 3 --floodfills 1,2 \
//!     --server-tunnel 3 --uu --uu-lease-set 3
//! ```
//!
//! ## Что смотреть
//!
//! Прогон и разбор логов — в `notes/router-live-i2pd.md`.
//!
//! В нашем выводе — `SSU2: сессия установлена`, счётчики принятых I2NP и
//! «в netDb добавлен RI». В логе i2pd (`/tmp/opencode/i2pd-ssu2.log`):
//!
//! ```text
//! SSU2: SessionCreated --> SessionConfirmed --> Established
//! NetDb: DatabaseLookup for ... received
//! NetDb: Database search reply ...
//! ```
//!
//! ## Ограничения
//!
//! - post-quantum NTCP2 (v3/4/5) не поддерживаем: отвечаем `Unsupported`
//!   на ML-KEM, как i2pd с `ntcp2.version = 2`;
//! - туннелей нет (шаг 3b): `TunnelData`/`TunnelGateway` только
//!   логируются, доставка I2NP — напрямую по сессии;
//! - loopback в RI и caps `f` — обманка для локального теста: настоящим
//!   флудфиллом мы не являемся, нам нужен ровно один путь
//!   `GetClosestFloodfill` из i2pd.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;
use tracing::{info, warn};
use tracing_subscriber::{EnvFilter, fmt};

use uu_i2p::{
    BanList, DatabaseLookup, I2PTag, I2PX25519Keys, I2npBody, I2npMessage, I2npMessageType,
    IdentHash, Ntcp2Local, Ntcp2Transport, Router, RouterConfig, RouterContext, RouterObserver,
    Ssu2Local, Ssu2Pool, TransportEvent, TransportPool, TunnelPoolConfig,
    config::{DEFAULT_NET_ID, Transport},
    lease_set_requests::RequestOutcome,
    private_keys::I2PPrivateKeys,
    router_info::FullRouterInfo,
};

/// Сколько секунд работаем после установки сессии, если не задано иное.
const DEFAULT_SECS: u64 = 60;

/// Адрес HTTP-прокси тестового i2pd.
const DEFAULT_PROXY: &str = "127.0.0.1:4445";

/// Сколько ждём установки сессии, прежде чем считать прогон неудачным.
const ESTABLISH_TIMEOUT_SECS: u64 = 20;

/// Сколько ждём после оправки RI/lookup, прежде чем закрыть свою сессию и
/// ждать входящую (`--accept`).
///
/// Пул разбирает пакеты своей задачей, так что рукопожатие завершается
/// независимо от того, читает ли роутер свои события; пауза нужна лишь
/// чтобы i2pd успел положить наш RI в свой netDb.
const INBOUND_SETTLE_SECS: u64 = 5;

/// Сколько ещё раз дёрнуть прокси (и с каким периодом), когда мы ждём
/// входящую сессию.
const POKE_ATTEMPTS: usize = 3;
const POKE_PERIOD: Duration = Duration::from_secs(15);

/// Сколько ждём готовности своего destination'а (`IsReady` в i2pd):
/// опубликованного `LeaseSet2` и установленного исходящего туннеля.
const LEASE_SET_READY_TIMEOUT: Duration = Duration::from_secs(120);

/// Сколько ждём ответ на `DatabaseLookup` за чужим `LeaseSet2`.
const LEASE_SET_SEARCH_TIMEOUT: Duration = Duration::from_secs(60);

/// Период опроса состояния между кусками [`Router::run_until`].
const LEASE_SET_POLL: Duration = Duration::from_secs(2);

fn init_tracing() {
    let _ = fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .try_init();
}

// --- наблюдатель -----------------------------------------------------------

/// Счётчики того, что роутер увидел.
#[derive(Debug, Default)]
struct Counters {
    /// Сколько раз сессия доходила до `Established`.
    established: AtomicUsize,
    /// Принятых `DatabaseLookup` (на них роутер отвечает сам).
    lookups: AtomicUsize,
    /// Принятых `DatabaseStore`.
    stores: AtomicUsize,
    /// RI, попавших в netDb (событием транспорта или `DatabaseStore`).
    inserted: AtomicUsize,
    /// `LeaseSet`'ов сохранено в lsdb (мы флудфилл).
    lease_sets: AtomicUsize,
    /// Прочих I2NP-сообщений.
    other: AtomicUsize,
    /// Сообщений, которые роутер не обработал (нет слоя туннелей).
    unhandled: AtomicUsize,
}

impl Counters {
    fn print(&self) {
        println!(
            "Сессий установлено: {}",
            self.established.load(Ordering::Relaxed)
        );
        println!(
            "I2NP принято: DatabaseLookup={} DatabaseStore={} прочих={} | RI в netDb={}",
            self.lookups.load(Ordering::Relaxed),
            self.stores.load(Ordering::Relaxed),
            self.other.load(Ordering::Relaxed),
            self.inserted.load(Ordering::Relaxed),
        );
        println!(
            "Флудфилл: LeaseSet в lsdb={} | необработано={}",
            self.lease_sets.load(Ordering::Relaxed),
            self.unhandled.load(Ordering::Relaxed),
        );
    }
}

/// Наблюдатель: сигналит об `Established` и считает сообщения.
///
/// Это тот самый шов [`RouterObserver`]: роутер не печатает счётчики сам
/// и не знает про `main`.
#[derive(Clone)]
struct DemoObserver {
    established: Arc<Mutex<Option<oneshot::Sender<IdentHash>>>>,
    counters: Arc<Counters>,
}

impl RouterObserver for DemoObserver {
    fn on_transport_event(&mut self, kind: Transport, event: &TransportEvent) {
        match event {
            TransportEvent::Established { ident, .. } => {
                let nth = self.counters.established.fetch_add(1, Ordering::Relaxed) + 1;
                info!(transport = %kind, peer = %ident.to_base64(), nth, "demo: соединение установлено");
                let sender = {
                    let mut slot = self.established.lock().expect("demo: established");
                    slot.take()
                };
                if let Some(tx) = sender {
                    let _ = tx.send(*ident);
                }
            }
            TransportEvent::Message { from, message } => {
                let counter = match message.message_type() {
                    I2npMessageType::DatabaseLookup => &self.counters.lookups,
                    I2npMessageType::DatabaseStore => &self.counters.stores,
                    _ => &self.counters.other,
                };
                counter.fetch_add(1, Ordering::Relaxed);
                info!(
                    transport = %kind,
                    peer = %from.to_base64(),
                    msg_type = message.message_type().name(),
                    len = message.payload().len(),
                    "demo: принято I2NP"
                );
            }
            _ => {}
        }
    }

    fn on_store(&mut self, handling: &uu_i2p::StoreHandling) {
        match handling {
            uu_i2p::StoreHandling::Inserted(ident) => {
                self.counters.inserted.fetch_add(1, Ordering::Relaxed);
                info!(peer = %ident.to_base64(), "demo: RouterInfo добавлен в netDb");
            }
            uu_i2p::StoreHandling::LeaseSetInserted(key) => {
                self.counters.lease_sets.fetch_add(1, Ordering::Relaxed);
                info!(key = %key.to_base32(), "demo: LeaseSet сохранён (флудфилл)");
            }
            uu_i2p::StoreHandling::LeaseSetUpdated(key) => {
                info!(key = %key.to_base32(), "demo: LeaseSet обновлён");
            }
            _ => {}
        }
    }

    fn on_unhandled_message(&mut self, from: &IdentHash, message: &I2npMessage) {
        self.counters.unhandled.fetch_add(1, Ordering::Relaxed);
        warn!(
            peer = %from.to_base64(),
            msg_type = message.message_type().name(),
            "demo: сообщение без обработчика (туннелей пока нет)"
        );
    }
}

// --- аргументы -------------------------------------------------------------

struct Args {
    ri_path: String,
    addr: SocketAddr,
    /// Адрес NTCP2 тестового i2pd (для `--ntcp2`).
    ntcp2_addr: SocketAddr,
    proxy: SocketAddr,
    secs: u64,
    /// Идти по NTCP2 (иначе — SSU2).
    ntcp2: bool,
    /// После размена закрыть свою сессию и ждать, чтобы i2pd позвонил сам
    /// (проверка входящего пути — мы в роли ответчика).
    accept: bool,
    /// Чужой destination, чей `LeaseSet2` ищем через destination-слой.
    lease_set: Option<IdentHash>,
}

fn parse_args() -> Args {
    let mut positional = Vec::new();
    let mut secs = None;
    let mut proxy = None;
    let mut ntcp2_addr = None;
    let mut accept = None;
    let mut ntcp2 = None;
    let mut lease_set = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--secs" => secs = args.next().and_then(|s| s.parse().ok()),
            "--proxy" => proxy = args.next().and_then(|s| s.parse().ok()),
            "--ntcp2-addr" => ntcp2_addr = args.next().and_then(|s| s.parse().ok()),
            "--ntcp2" => ntcp2 = Some(true),
            "--accept" => accept = Some(true),
            "--lease-set" => lease_set = args.next().and_then(|s| parse_b32(&s)),
            _ => positional.push(arg),
        }
    }

    let ri_path = positional
        .first()
        .cloned()
        .or_else(|| std::env::var("UU_I2P_LIVE_RI").ok());
    let Some(ri_path) = ri_path else {
        eprintln!(
            "usage: uu-i2p-router-i2pd <router.info> [host:port] [--secs N] [--proxy host:port] \
             [--ntcp2] [--ntcp2-addr host:port] [--accept] [--lease-set b32]\n\
             \n\
             env: UU_I2P_LIVE_RI, UU_I2P_LIVE_SSU2, UU_I2P_LIVE_NTCP2, UU_I2P_LIVE_PROXY, \
             UU_I2P_SECS, UU_I2P_NTCP2, UU_I2P_ACCEPT, UU_I2P_LEASE_SET"
        );
        std::process::exit(1);
    };
    let addr = positional
        .get(1)
        .cloned()
        .or_else(|| std::env::var("UU_I2P_LIVE_SSU2").ok())
        .unwrap_or_else(|| "127.0.0.1:12345".to_owned())
        .parse()
        .expect("host:port");
    let ntcp2_addr = ntcp2_addr
        .or_else(|| {
            std::env::var("UU_I2P_LIVE_NTCP2")
                .ok()
                .and_then(|s| s.parse().ok())
        })
        .unwrap_or_else(|| "127.0.0.1:12346".parse().expect("default NTCP2 addr"));
    let proxy = proxy
        .or_else(|| std::env::var("UU_I2P_LIVE_PROXY").ok())
        .unwrap_or_else(|| DEFAULT_PROXY.to_owned())
        .parse()
        .expect("host:port");
    let secs = secs
        .or_else(|| {
            std::env::var("UU_I2P_SECS")
                .ok()
                .and_then(|s| s.parse().ok())
        })
        .unwrap_or(DEFAULT_SECS);

    Args {
        ri_path,
        addr,
        ntcp2_addr,
        proxy,
        secs,
        ntcp2: ntcp2
            .or_else(|| std::env::var("UU_I2P_NTCP2").ok().map(|v| v != "0"))
            .unwrap_or(false),
        accept: accept
            .or_else(|| std::env::var("UU_I2P_ACCEPT").ok().map(|v| v != "0"))
            .unwrap_or(false),
        lease_set: lease_set.or_else(|| {
            std::env::var("UU_I2P_LEASE_SET")
                .ok()
                .and_then(|s| parse_b32(&s))
        }),
    }
}

/// `b32.i2p`-адрес (или голый base32) → `IdentHash` destination'а.
fn parse_b32(address: &str) -> Option<IdentHash> {
    let trimmed = address.trim();
    let address = trimmed
        .strip_suffix(".b32.i2p")
        .or_else(|| trimmed.strip_suffix(".i2p"))
        .unwrap_or(trimmed);
    let hash = uu_i2p::base32::decode_to::<32>(address).ok()?;
    Some(IdentHash::from_array(hash))
}

// --- триггер через прокси --------------------------------------------------

/// Просит HTTP-прокси i2pd сходить на `host` — этого достаточно, чтобы
/// i2pd пошёл за `LeaseSet` к ближайшему флудфиллу (к нам).
///
/// Возвращает строку статуса ответа (или `None`, если прокси не ответил).
async fn poke_proxy(proxy: SocketAddr, host: &str) -> Option<String> {
    let mut stream = TcpStream::connect(proxy).await.ok()?;
    let request =
        format!("GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.ok()?;

    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(30), stream.read_to_end(&mut buf)).await;
    Some(String::from_utf8_lossy(&buf).lines().next()?.to_owned())
}

/// Один заход через прокси случайным b32-адресом.
async fn poke_once(proxy: SocketAddr) {
    let b32 = I2PTag::from_array(rand::random::<[u8; 32]>()).to_base32();
    let host = format!("{b32}.b32.i2p");
    println!("Триггер: GET http://{host}/ через прокси i2pd {proxy}");
    match poke_proxy(proxy, &host).await {
        Some(status) => println!("Прокси ответил: {status}"),
        None => println!("Прокси не ответил (для этой демонстрации это не смертельно)"),
    }
}

/// Дёргает прокси ещё `attempts` раз с периодом `period`.
///
/// Нужно, когда мы уже закрыли свою сессию: i2pd может не сразу собраться
/// пойти за `LeaseSet` к флудфиллу, а нам важно, чтобы это случилось, пока
/// сессии нет — тогда он обязан позвонить сам.
fn spawn_pokes(proxy: SocketAddr, attempts: usize, period: Duration) {
    tokio::spawn(async move {
        for _ in 0..attempts {
            tokio::time::sleep(period).await;
            poke_once(proxy).await;
        }
    });
}

// --- сборка локального роутера ---------------------------------------------

/// Локальный роутер во всём, что нужно `main` до и после прогона.
struct LocalRouter {
    router: Router,
    /// Пулы, которые надо подключить (`Ssu2Pool` всегда, NTCP2 — по
    /// `--ntcp2`).
    pools: Vec<Arc<dyn TransportPool>>,
    counters: Arc<Counters>,
    /// Приходит `Established` из цикла роутера.
    established: oneshot::Receiver<IdentHash>,
    own: IdentHash,
    /// Наш SSU2-адрес.
    addr: SocketAddr,
    /// Наш опубликованный NTCP2-адрес (если `--ntcp2`).
    ntcp2_addr: Option<SocketAddr>,
}

impl LocalRouter {
    /// Собирает сокеты, конфиг, контекст, пулы и роутер.
    ///
    /// RI публикует loopback, потому что i2pd проверяет `Host mismatch`
    /// в `SessionConfirmed` (`SSU2Session.cpp:1400`); caps `f` — чтобы
    /// i2pd выбрал нас ближайшим флудфиллом и спросил `LeaseSet`.
    /// В `--ntcp2` добавляется NTCP2-адрес: i2pd сверяет его `s` со
    /// статическим ключом handshake (`NTCP2.cpp`).
    ///
    /// В netns-лаборатории (`run_netns_lab.sh`) loopback бесполезен:
    /// i2pd-соседи живут в другом namespace. `UU_I2P_LAB_IP` задаёт
    /// адрес, на который биндятся оба сокета и который публикуется в
    /// RI; без переменной поведение прежнее.
    async fn build(ntcp2: bool) -> Self {
        let lab_ip = std::env::var("UU_I2P_LAB_IP").ok();
        let bind_ip = lab_ip.clone().unwrap_or_else(|| "127.0.0.1".to_owned());
        let published_ip: IpAddr = lab_ip
            .as_deref()
            .and_then(|ip| ip.parse().ok())
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

        // Свой UDP-сокет: порт нужен до сборки RI (его публикуем).
        let socket = UdpSocket::bind((bind_ip.as_str(), 0))
            .await
            .expect("bind udp");
        let addr = socket.local_addr().expect("local_addr");

        // Ключи: identity роутера и статик транспортов (в i2pd у NTCP2 и
        // SSU2 одна пара — `s` в RI берётся из неё же).
        let router_keys = I2PPrivateKeys::generate_default().expect("router keys");
        let static_keys = I2PX25519Keys::generate();
        let ntcp2_static =
            I2PX25519Keys::from_private(&static_keys.private_key(), Some(static_keys.public_key()));
        let intro: [u8; 32] = rand::random();

        let ntcp2_listener = if ntcp2 {
            Some(
                TcpListener::bind((bind_ip.as_str(), 0))
                    .await
                    .expect("bind tcp"),
            )
        } else {
            None
        };
        let ntcp2_listen_addr = ntcp2_listener
            .as_ref()
            .map(|listener| listener.local_addr().expect("ntcp2 local_addr"));

        let mut builder = RouterConfig::builder()
            .keys(router_keys.clone())
            .ntcp2_keys(ntcp2_static, [0x42; 16])
            .listen_ssu2_published(addr, published_ip)
            .ssu2_intro_key(intro)
            // `UU_I2P_FLOODFILL=0` — сосед для POC-стенда: набивает netDb
            // i2pd, но не перебивает наш флудфилл в `m_Floodfills`,
            // иначе `GetClosestFloodfill` уводит LeaseSet-lookup к соседу.
            .floodfill(std::env::var("UU_I2P_FLOODFILL").map_or(true, |v| v != "0"))
            .allow_reserved_advertise(true);
        if let Some(ntcp2_addr) = ntcp2_listen_addr {
            builder = builder.listen_published(ntcp2_addr, published_ip);
        }
        let config = builder.build().expect("RouterConfig");

        let ctx = RouterContext::new(config).expect("RouterContext");
        let own = *ctx.own_ident_hash();
        let own_ri = ctx.own_ri().to_buffer().expect("own RouterInfo");
        let local = Ssu2Local::new(static_keys, intro, own_ri.clone(), DEFAULT_NET_ID, false)
            .expect("Ssu2Local")
            // Подпись `PeerTest` (роли Alice/Charlie): без неё i2pd
            // получает unsigned msg 3 и отвечает `error code 68`.
            .with_private_keys(router_keys);
        // Один список банов на SSU2 и NTCP2 (i2pd `Transports::m_BanList`).
        let ban = Arc::new(BanList::new());
        let mut pools: Vec<Arc<dyn TransportPool>> = vec![Arc::new(
            Ssu2Pool::with_socket_and_ban(socket, local, Arc::clone(&ban)).expect("Ssu2Pool"),
        )];
        if ntcp2_listen_addr.is_some() {
            let ntcp2_local = Ntcp2Local::from_config(ctx.config(), own_ri).expect("Ntcp2Local");
            // Список банов один на оба транспорта, как `m_BanList` в i2pd.
            let transport = Arc::new(Ntcp2Transport::with_local_and_ban(ntcp2_local, ban));
            // Пул сам принимает входящие (i2pd `NTCP2Server::HandleAccept`);
            // published-адрес в RI и есть адрес listener'а.
            if let Some(listener) = ntcp2_listener {
                transport.listen(listener).expect("NTCP2 listen");
            }
            pools.push(transport);
        }

        let counters = Arc::new(Counters::default());
        let (established_tx, established) = oneshot::channel();
        let observer = DemoObserver {
            established: Arc::new(Mutex::new(Some(established_tx))),
            counters: Arc::clone(&counters),
        };

        Self {
            router: Router::new(ctx).with_observer(Box::new(observer)),
            pools,
            counters,
            established,
            own,
            addr,
            ntcp2_addr: ntcp2_listen_addr,
        }
    }
}

/// Параметры прогона из аргументов командной строки.
#[derive(Clone, Copy, Debug)]
struct RunOptions {
    addr: SocketAddr,
    proxy: SocketAddr,
    secs: u64,
    /// Каким транспортом звонить i2pd.
    kind: Transport,
    accept: bool,
    /// Чужой destination, чей `LeaseSet2` ищем.
    lease_set: Option<IdentHash>,
}

impl RunOptions {
    const fn from_args(args: &Args) -> Self {
        Self {
            addr: if args.ntcp2 {
                args.ntcp2_addr
            } else {
                args.addr
            },
            proxy: args.proxy,
            secs: args.secs,
            kind: if args.ntcp2 {
                Transport::Ntcp2
            } else {
                Transport::Ssu2
            },
            accept: args.accept,
            lease_set: args.lease_set,
        }
    }
}

/// Готов ли destination к клиентскому поиску `LeaseSet2`.
///
/// i2pd `LeaseSetDestination::IsReady` (`Destination.h:157`):
/// свой `LeaseSet2` собран, есть установленный исходящий туннель.
fn destination_ready(router: &Router) -> bool {
    router
        .context()
        .local_destination()
        .is_some_and(|local| local.lease_set().is_some())
        && router
            .context()
            .tunnel_pool()
            .is_some_and(|pool| pool.established_outbound_count() > 0)
}

/// Ищет чужой `LeaseSet2` через destination-слой и печатает результат.
///
/// Ждать приходится кусками по [`LEASE_SET_POLL`]: ответ на
/// `DatabaseLookup` приходит по сети событиями транспорта, а их
/// разбирает только цикл роутера ([`Router::run_until`]).
async fn search_lease_set(router: &mut Router, target: IdentHash) -> uu_i2p::Result<()> {
    println!("Ищем LeaseSet2: {}", target.to_base32());
    let started = tokio::time::Instant::now();
    while !destination_ready(router) {
        if started.elapsed() >= LEASE_SET_READY_TIMEOUT {
            println!(
                "Destination не готов за {LEASE_SET_READY_TIMEOUT:?}: туннели/свой LeaseSet2 не встали"
            );
            return Ok(());
        }
        router.run_until(tokio::time::sleep(LEASE_SET_POLL)).await?;
    }
    println!("Destination готов: свой LeaseSet2 и исходящий туннель есть");

    match router.request_lease_set(target) {
        RequestOutcome::Added => println!("Запрос LeaseSet2 зарегистрирован"),
        other => {
            println!("Запрос LeaseSet2 не начат: {other:?}");
            return Ok(());
        }
    }

    let started = tokio::time::Instant::now();
    loop {
        let now_ms = uu_i2p::timestamp::now_ms();
        if let Some(entry) = router.context().remote_lease_sets().get(&target, now_ms) {
            println!(
                "LeaseSet2 получен: {} байт, истекает через {} с; в клиентском кэше {}",
                entry.bytes().len(),
                entry.expires_ms().saturating_sub(now_ms) / 1000,
                router.context().remote_lease_sets_len(),
            );
            return Ok(());
        }
        if started.elapsed() >= LEASE_SET_SEARCH_TIMEOUT {
            println!(
                "LeaseSet2 не получен за {LEASE_SET_SEARCH_TIMEOUT:?}; в клиентском кэше {}",
                router.context().remote_lease_sets_len()
            );
            return Ok(());
        }
        router.run_until(tokio::time::sleep(LEASE_SET_POLL)).await?;
    }
}

/// Тело задачи с роутером: подключить пулы, позвонить i2pd, отправить
/// пару I2NP и крутить цикл.
///
/// Возвращает роутер обратно — `main` печатает по нему итог, а `run_until`
/// владеет им монопольно.
async fn run_router(
    mut router: Router,
    pools: Vec<Arc<dyn TransportPool>>,
    ri_bytes: &[u8],
    own: IdentHash,
    options: RunOptions,
    script: impl Future<Output = ()> + Send,
) -> uu_i2p::Result<Router> {
    if options.lease_set.is_some() {
        // Клиентский поиск `LeaseSet2` идёт от своего destination'а
        // (`Destination.h:157` `IsReady`): нужен свой `LeaseSet2` и
        // установленный исходящий туннель.
        router
            .context_mut()
            .enable_local_destination(I2PPrivateKeys::generate_default()?)?;
        // Один хоп: в лаборатории крутятся единицы i2pd, и в netDb
        // сначала только сосед-флудфилл.
        router
            .context_mut()
            .enable_tunnel_pool(TunnelPoolConfig::new(1, 1, 1, 1, 0, 0));
        // Туннели строятся по хопам из netDb, а `dial` RI туда не
        // кладёт — добавляем собеседника руками.
        router
            .context_mut()
            .netdb_mut()
            .insert(FullRouterInfo::from_buffer(ri_bytes)?);
        println!("Свой destination включён: ищем чужой LeaseSet2");
    }

    for pool in pools {
        router.attach(pool)?;
    }
    let i2pd = router
        .dial(ri_bytes, Some(options.addr), Some(options.kind))
        .await?;
    info!(peer = %i2pd.to_base64(), transport = %options.kind, "demo: dial");

    // Публикуем себя — путь `Router::send` (сессия уже в карте).
    let store = router.context().build_own_database_store()?;
    router
        .send(
            &i2pd,
            I2npMessage::from_body(I2npBody::DatabaseStore(store))?,
        )
        .await?;
    println!("Свой RouterInfo отправлен i2pd (DatabaseStore)");

    // Просим RI собеседника: i2pd отвечает на RI-lookup'ы, даже если сам
    // не флудфилл. (Тик роутера отправил бы это ближайшему флудфиллу из
    // netDb, а там сейчас никого нет.)
    let lookup = DatabaseLookup::new_router_info(i2pd, own, None, Vec::new());
    router
        .send(
            &i2pd,
            I2npMessage::from_body(I2npBody::DatabaseLookup(lookup))?,
        )
        .await?;
    println!("Запрошен RouterInfo i2pd (DatabaseLookup)");

    if let Some(target) = options.lease_set {
        search_lease_set(&mut router, target).await?;
    }

    if options.accept {
        // Проверка входящего пути: рвём свою сессию и ждём, чтобы i2pd
        // позвонил сам. Он это делает по необходимости
        // (`Transports::PostMessages` → `ConnectToPeer`), а адрес берёт из
        // нашего RI в своём netDb — туда он попал из `SessionConfirmed`.
        //
        // События (`Established`/`Disconnected`) пока копятся в канале
        // роутера: их разберёт `run_until` ниже — потому и `nth=1`
        // (наша сессия) с `nth=2` (входящая) видны уже в цикле.
        tokio::time::sleep(Duration::from_secs(INBOUND_SETTLE_SECS)).await;
        println!();
        println!("--- Рвём свою сессию (её события разберёт цикл ниже) ---");
        let closed = router.close(&i2pd).await?;
        println!("Свою сессию закрыли ({closed}); дальше ждём входящую: i2pd должен позвонить сам");
    }

    // Сценарий прогона — отдельная футура: она живёт, пока роутер крутит
    // цикл (`run_until`), и делает то, что не является обработкой событий:
    // дёргает прокси и ждёт отведённое время.
    router.run_until(script).await?;
    Ok(router)
}

/// Что делает демонстрация, пока роутер крутит цикл.
///
/// Прокси дёргаем уже внутри цикла: i2pd должен пойти за `LeaseSet` к
/// ближайшему флудфиллу (к нам) — так он либо пишет нам в готовую сессию,
/// либо, если мы её закрыли, звонит сам.
async fn run_script(counters: Arc<Counters>, options: RunOptions) {
    poke_once(options.proxy).await;
    if options.accept {
        spawn_pokes(options.proxy, POKE_ATTEMPTS, POKE_PERIOD);
    }
    tokio::select! {
        () = tokio::time::sleep(Duration::from_secs(options.secs)) => {
            println!();
            println!("--- Итог по счётчикам (на момент остановки) ---");
            counters.print();
        }
        _ = tokio::signal::ctrl_c() => {}
    }
}

/// Итог прогона: что осталось в состоянии роутера.
fn print_summary(
    router: &Router,
    i2pd: &IdentHash,
    counters: &Counters,
    local_addr: SocketAddr,
    local_ntcp2: Option<SocketAddr>,
) {
    println!("=== Итог ===");
    println!("Наш SSU2:           {local_addr}");
    println!(
        "Наш NTCP2:          {}",
        local_ntcp2.map_or_else(|| "не публикуем".to_owned(), |a| a.to_string())
    );
    println!("Пир в карте сессий: {:?}", router.session_transport(i2pd));
    println!("Записей в netDb:    {}", router.context().netdb().len());
    println!("LeaseSet в lsdb:    {}", router.context().lsdb_len());
    counters.print();
    println!();
    println!(
        "Лог i2pd: grep -a \"SessionConfirmed\\|DatabaseLookup\\|search reply\\|RouterInfo\" \
         /tmp/opencode/i2pd-ssu2.log | tail -30"
    );
    println!(
        "Подсказка: пустой 'RI в netDb' при живом DatabaseLookup — смотрим, что i2pd ответил \
         (RUST_LOG=uu_i2p=trace)."
    );
    println!("Горячие клавиши прогона: RUST_LOG=uu_i2p=debug UU_I2P_SECS=120.");
}

// --- main ------------------------------------------------------------------

#[tokio::main]
async fn main() {
    init_tracing();
    let args = parse_args();

    println!(
        "=== Демонстрация: объединённый Router против i2pd ({}) ===",
        if args.ntcp2 { "NTCP2" } else { "SSU2" }
    );
    println!("RouterInfo i2pd: {}", args.ri_path);
    println!("i2pd SSU2:       {}", args.addr);
    println!("i2pd NTCP2:      {}", args.ntcp2_addr);
    println!("i2pd httpproxy:  {}", args.proxy);
    println!();

    let ri_bytes = std::fs::read(&args.ri_path).expect("read i2pd RouterInfo");
    let remote_ri = FullRouterInfo::from_buffer(&ri_bytes).expect("parse i2pd RouterInfo");
    let i2pd = *remote_ri.ident_hash();

    let local = LocalRouter::build(args.ntcp2).await;
    println!("Наш роутер:      {}", local.own.to_base64());
    println!("Наш SSU2:        {}", local.addr);
    if let Some(ntcp2_addr) = local.ntcp2_addr {
        println!("Наш NTCP2:       {ntcp2_addr} (принимаем входящие)");
    }
    println!();

    let LocalRouter {
        router,
        pools,
        counters,
        established,
        own,
        addr: local_addr,
        ntcp2_addr: local_ntcp2,
    } = local;
    let options = RunOptions::from_args(&args);
    let script = run_script(Arc::clone(&counters), options);
    let loop_task =
        tokio::spawn(
            async move { Box::pin(run_router(router, pools, &ri_bytes, own, options, script)).await },
        );

    // Ждём `Established`: его приносит наблюдатель из цикла роутера.
    match tokio::time::timeout(Duration::from_secs(ESTABLISH_TIMEOUT_SECS), established).await {
        Ok(Ok(ident)) => println!(
            "{}: сессия с i2pd установлена ({})",
            options.kind,
            ident.to_base64()
        ),
        _ => eprintln!(
            "{}: сессия не установилась за {ESTABLISH_TIMEOUT_SECS} с — смотрим логи",
            options.kind
        ),
    }
    println!();

    match loop_task.await {
        Ok(Ok(router)) => print_summary(&router, &i2pd, &counters, local_addr, local_ntcp2),
        Ok(Err(error)) => eprintln!("Цикл роутера завершился с ошибкой: {error}"),
        Err(join) => eprintln!("Задача роутера упала: {join}"),
    }
}
