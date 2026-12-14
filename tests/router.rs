//! Тесты объединённого роутера ([`uu_i2p::Router`]).
//!
//! Роутер проверяется без сети. Всё, что может подменяться, подменено:
//!
//! | Что | Чем |
//! |-----|-----|
//! | сеть | [`FakeTransport`] — записывает, что роутер отправляет |
//! | время | [`FakeClock`] — двигаем руками |
//! | политика | [`TestPolicy`] — интервалы и ответы на `DatabaseLookup` |
//! | наблюдения | [`RecordingObserver`] |
//!
//! Результат работы роутера виден в двух местах: в его
//! [`RouterContext`] (netDb, активные запросы) и в том, что ушло в
//! транспорт.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use rand::SeedableRng;
use rand::rngs::StdRng;
use tokio::sync::{mpsc, oneshot};
use uu_i2p::{
    AeadChaCha20Poly1305, Clock, DatabaseLookup, DatabaseSearchReply, DatabaseStore,
    DeliveryStatus, EciesDelivery, EciesGarlicClove, EncryptedReply, GarlicBlock, GarlicBody,
    I2PError, I2PTag, I2PX25519Keys, I2npBody, I2npMessage, I2npMessageType, IdentHash, LookupType,
    OutboundTunnel, PROFILE_OBSOLETE_INTERVAL_SECS, PROFILE_OBSOLETE_VARIANCE_SECS,
    RI_PUBLISH_MAX_EXCLUDED, ReplyInstruction, Result, Router, RouterConfig, RouterContext,
    RouterObserver, RouterPolicy, StoreHandling, TransportEvent, TransportPool,
    config::Transport,
    netdb::NETDB_MIN_ROUTERS,
    parse_blocks,
    private_keys::I2PPrivateKeys,
    profiling::PEER_PROFILE_EXPIRATION_TIMEOUT,
    router_info::{FullRouterInfo, RouterInfo, RouterInfoCaps},
    router_info_address::I2PAddress,
    short_tunnel_build::ShortTunnelBuildBody,
    tunnel_build_crypto::{GarlicReplyKeys, RecordKeys, encrypt_short_request, request_for_hop},
    tunnel_config::{TunnelConfig, TunnelHopConfig},
    tunnel_fragments::{Delivery, TunnelMessageBlock, build_plain_tunnel_message},
    tunnel_layer::TunnelDecryption,
    tunnel_messages::{TunnelDataBody, TunnelGatewayBody, TunnelTestBody},
    tunnel_participating::build_request_message,
    tunnel_pool::TunnelPoolConfig,
};

/// Начальное время тестов: не ноль, чтобы «время не задано» (`0` в
/// таймерах запросов) не путалось с «сейчас».
const NOW_MS: u64 = 1_700_000_000_000;

/// Текущее системное время в миллисекундах.
///
/// Проверка свежести `RouterInfo` (`NetDb::AddRouterInfo`,
/// `NetDb.cpp:315`) смотрит на **настоящие** часы, а не на [`FakeClock`]:
/// в i2pd это `GetMillisecondsSinceEpoch()`, а не таймер роутера. Поэтому
/// RI для тестов, проходящих через `handle_database_store`/событие
/// транспорта, датируются этим временем, а не [`NOW_MS`].
fn real_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// «Не публиковать» в тестах, которым публикация только мешает.
const NEVER_PUBLISH: Duration = Duration::from_hours(24);

/// «Не опрашивать» в тестах, которым exploratory-запросы только мешают.
const NEVER_EXPLORATORY: Duration = Duration::from_hours(24);

// --- поддельные часы -------------------------------------------------------

/// Часы, которые двигает тест.
#[derive(Debug, Clone)]
struct FakeClock {
    now_ms: Arc<AtomicU64>,
}

impl FakeClock {
    fn new(now_ms: u64) -> Self {
        Self {
            now_ms: Arc::new(AtomicU64::new(now_ms)),
        }
    }

    /// Сдвигает время вперёд.
    fn advance(&self, ms: u64) {
        self.now_ms.fetch_add(ms, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }

    /// Троттлинг i2pd меряет по монотонным часам; `FakeClock` двигается
    /// только вперёд, поэтому он же и монотонный.
    fn now_monotonic_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

// --- поддельный транспорт --------------------------------------------------

/// Транспорт-подделка.
///
/// `send_to`/`connect` ничего не делают по сети, а записывают вызов;
/// события роутер получает через [`FakeTransport::enqueue`].
struct FakeTransport {
    kind: Transport,
    /// Что роутер отправил: `(кому, сообщение)`.
    sent: Mutex<Vec<(IdentHash, I2npMessage)>>,
    /// Кого роутер пытался набрать: `(ident, адрес вместо RI)`.
    connects: Mutex<Vec<(IdentHash, Option<SocketAddr>)>>,
    /// Кого роутер просил закрыть.
    closes: Mutex<Vec<IdentHash>>,
    /// Очередь событий для роутера; её читает pump-таска.
    incoming: tokio::sync::Mutex<mpsc::UnboundedReceiver<Result<TransportEvent>>>,
    incoming_tx: mpsc::UnboundedSender<Result<TransportEvent>>,
    /// Если поднят — `next_event` отвечает ошибкой (транспорт «умер»).
    stopped: AtomicBool,
}

impl FakeTransport {
    fn new(kind: Transport) -> Self {
        let (incoming_tx, incoming) = mpsc::unbounded_channel();
        Self {
            kind,
            sent: Mutex::new(Vec::new()),
            connects: Mutex::new(Vec::new()),
            closes: Mutex::new(Vec::new()),
            incoming: tokio::sync::Mutex::new(incoming),
            incoming_tx,
            stopped: AtomicBool::new(false),
        }
    }

    /// Кладёт событие так, как если бы его отдал настоящий транспорт.
    fn enqueue(&self, event: TransportEvent) {
        self.incoming_tx.send(Ok(event)).expect("fake: очередь");
    }

    /// Что роутер отправил.
    fn sent(&self) -> Vec<(IdentHash, I2npMessage)> {
        self.sent.lock().expect("fake: sent").clone()
    }

    /// Забирает всё отправленное и очищает журнал.
    fn take_sent(&self) -> Vec<(IdentHash, I2npMessage)> {
        std::mem::take(&mut *self.sent.lock().expect("fake: sent"))
    }

    /// Кого роутер пытался набрать.
    fn connects(&self) -> Vec<(IdentHash, Option<SocketAddr>)> {
        self.connects.lock().expect("fake: connects").clone()
    }

    /// Кого роутер просил закрыть.
    fn closes(&self) -> Vec<IdentHash> {
        self.closes.lock().expect("fake: closes").clone()
    }

    /// Сообщает роутеру, что транспорт больше не работает.
    fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
    }
}

impl TransportPool for FakeTransport {
    fn kind(&self) -> Transport {
        self.kind
    }

    fn connect<'a>(
        &'a self,
        remote_ri_bytes: &'a [u8],
        addr: Option<SocketAddr>,
    ) -> uu_i2p::BoxFuture<'a, Result<IdentHash>> {
        Box::pin(async move {
            let ident = *FullRouterInfo::from_buffer(remote_ri_bytes)?.ident_hash();
            self.connects
                .lock()
                .expect("fake: connects")
                .push((ident, addr));
            Ok(ident)
        })
    }

    fn send_to<'a>(
        &'a self,
        ident: &'a IdentHash,
        message: I2npMessage,
    ) -> uu_i2p::BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.sent
                .lock()
                .expect("fake: sent")
                .push((*ident, message));
            Ok(())
        })
    }

    fn close<'a>(&'a self, ident: &'a IdentHash) -> uu_i2p::BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            self.closes.lock().expect("fake: closes").push(*ident);
            Ok(true)
        })
    }

    fn next_event(&self) -> uu_i2p::BoxFuture<'_, Result<TransportEvent>> {
        Box::pin(async move {
            if self.stopped.load(Ordering::SeqCst) {
                return Err(I2PError::Malformed("fake: транспорт остановлен"));
            }
            let mut incoming = self.incoming.lock().await;
            incoming
                .recv()
                .await
                .unwrap_or(Err(I2PError::Malformed("fake: канал событий закрыт")))
        })
    }

    fn session_idents(&self) -> uu_i2p::BoxFuture<'_, Vec<IdentHash>> {
        Box::pin(async move {
            self.sent
                .lock()
                .expect("fake: sent")
                .iter()
                .map(|(ident, _)| *ident)
                .collect()
        })
    }
}

/// Подключает [`FakeTransport`] к роутеру и возвращает его для проверок.
fn attach_fake(router: &mut Router, kind: Transport) -> Arc<FakeTransport> {
    let transport = Arc::new(FakeTransport::new(kind));
    let handle: Arc<dyn TransportPool> = transport.clone();
    router.attach(handle).expect("attach");
    transport
}

/// Регистрирует «уже установленную» сессию с пиром.
///
/// Ответы i2pd шлёт через `Transports::SendMessage`, а тот дозванивается
/// по RI, если сессии нет. В тестах нет ни RI, ни реального дозвона,
/// поэтому отмечаем сессию так же, как это сделал бы транспорт.
async fn establish(router: &mut Router, kind: Transport, ident: IdentHash) {
    router
        .handle_event(
            kind,
            TransportEvent::Established {
                ident,
                incoming: false,
            },
        )
        .await
        .expect("established");
}

// --- тестовая политика -----------------------------------------------------

/// Политика теста: интервалы публикации и ответ на `DatabaseLookup`.
#[derive(Debug, Clone, Copy)]
struct TestPolicy {
    /// Отвечать ли на `DatabaseLookup` (в i2pd — только флудфилл).
    answer_lookup: bool,
    /// Интервал публикации своего `RouterInfo` (и первый, и обычный).
    publish_interval: Duration,
    /// Детерминированный «разброс»: сколько добавлять к обычному
    /// интервалу. По умолчанию ноль — публикация предсказуема.
    publish_jitter: Duration,
    /// Разброс периода тика; по умолчанию ноль.
    tick_jitter: Duration,
    /// Интервал exploratory-запросов; по умолчанию «никогда», чтобы не
    /// мешать тестам, которые двигают часы на минуты вперёд.
    exploratory_interval: Duration,
    /// Разброс интервала exploratory-запросов.
    exploratory_variance: Duration,
    /// Точное значение, которое вернёт [`RouterPolicy::jitter`].
    /// `None` — возвращается сама граница диапазона (как раньше).
    jitter_value: Option<Duration>,
}

impl TestPolicy {
    /// Отвечаем на lookup, публиковаться не спешим.
    fn answering() -> Self {
        Self {
            answer_lookup: true,
            publish_interval: NEVER_PUBLISH,
            publish_jitter: Duration::ZERO,
            tick_jitter: Duration::ZERO,
            exploratory_interval: NEVER_EXPLORATORY,
            exploratory_variance: Duration::ZERO,
            jitter_value: None,
        }
    }

    /// Не отвечаем, публикуемся через `publish_interval`.
    fn publishing(publish_interval: Duration) -> Self {
        Self {
            answer_lookup: false,
            publish_interval,
            publish_jitter: Duration::ZERO,
            tick_jitter: Duration::ZERO,
            exploratory_interval: NEVER_EXPLORATORY,
            exploratory_variance: Duration::ZERO,
            jitter_value: None,
        }
    }

    /// Задаёт детерминированную добавку к обычному интервалу.
    fn with_publish_jitter(mut self, jitter: Duration) -> Self {
        self.publish_jitter = jitter;
        self
    }

    /// Задаёт детерминированную добавку к периоду тика.
    fn with_tick_jitter(mut self, jitter: Duration) -> Self {
        self.tick_jitter = jitter;
        self
    }

    /// Включает exploratory-запросы с заданным интервалом.
    fn with_exploratory_interval(mut self, interval: Duration) -> Self {
        self.exploratory_interval = interval;
        self
    }

    /// Фиксирует значение [`RouterPolicy::jitter`] вместо «границы
    /// диапазона».
    fn with_jitter(mut self, jitter: Duration) -> Self {
        self.jitter_value = Some(jitter);
        self
    }
}

impl RouterPolicy for TestPolicy {
    fn initial_ri_publish_interval(&self) -> Duration {
        self.publish_interval
    }

    fn ri_publish_interval(&self) -> Duration {
        self.publish_interval
    }

    fn ri_publish_interval_variance(&self) -> Duration {
        self.publish_jitter
    }

    fn tick_interval_variance(&self) -> Duration {
        self.tick_jitter
    }

    fn jitter(&self, variance: Duration) -> Duration {
        // По умолчанию верхняя граница диапазона — ровно заданный
        // тестом сдвиг.
        self.jitter_value.unwrap_or(variance)
    }

    fn ri_publish_reply_token(&self) -> u32 {
        // Фиксированный токен: тесты подтверждения не зависят от RNG.
        0xA1B2_C3D4
    }

    fn exploratory_interval(&self) -> Duration {
        self.exploratory_interval
    }

    fn exploratory_interval_variance(&self) -> Duration {
        self.exploratory_variance
    }

    fn exploratory_targets(&self, count: usize) -> Vec<IdentHash> {
        // Детерминированные, но разные ключи: настоящий ГСЧ сделал бы
        // «ушло ровно count запросов» непроверяемым.
        (0..count)
            .map(|n| IdentHash::from_array([u8::try_from(n).unwrap_or(0); 32]))
            .collect()
    }

    fn answer_database_lookup(&self, _ctx: &RouterContext) -> bool {
        self.answer_lookup
    }
}

// --- наблюдатель -----------------------------------------------------------

/// Наблюдатель, который всё записывает.
#[derive(Debug, Clone, Default)]
struct RecordingObserver {
    /// `IdentHash`'и, о попадании которых в netDb нам сообщили.
    stored: Arc<Mutex<Vec<IdentHash>>>,
    /// Необработанные сообщения: `(от кого, тип)`.
    unhandled: Arc<Mutex<Vec<(IdentHash, I2npMessageType)>>>,
}

impl RouterObserver for RecordingObserver {
    fn on_transport_event(&mut self, _kind: Transport, _event: &TransportEvent) {}

    fn on_store(&mut self, handling: &StoreHandling) {
        if let StoreHandling::Inserted(ident) = handling {
            self.stored.lock().expect("observer: stored").push(*ident);
        }
    }

    fn on_unhandled_message(&mut self, from: &IdentHash, message: &I2npMessage) {
        self.unhandled
            .lock()
            .expect("observer: unhandled")
            .push((*from, message.message_type()));
    }
}

// --- данные ----------------------------------------------------------------

fn test_config(floodfill: bool) -> RouterConfig {
    let keys = I2PPrivateKeys::generate_default().expect("keys");
    let ntcp2 = I2PX25519Keys::generate();
    RouterConfig::builder()
        .keys(keys)
        .ntcp2_keys(ntcp2, [0x42; 16])
        .listen_unpublished("127.0.0.1:0".parse().unwrap())
        .floodfill(floodfill)
        .build()
        .expect("config")
}

fn context(floodfill: bool) -> RouterContext {
    RouterContext::new(test_config(floodfill)).expect("ctx")
}

/// Собирает RI чужого роутера с SSU2-адресом.
///
/// Возвращает `(ident, байты RI)`. В netDb **не** кладёт: тесты сами
/// решают, попадает ли он туда через сообщение или через событие
/// транспорта.
fn foreign_ri(floodfill: bool) -> (IdentHash, Vec<u8>) {
    let keys = I2PPrivateKeys::generate_default().expect("keys");
    let addr = I2PAddress::ssu2_published(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        1234,
        I2PTag::from_array([0x11; 32]),
        I2PTag::from_array([0x22; 32]),
    );
    let caps: &[u8] = if floodfill { b"fR" } else { b"R" };
    let body = RouterInfo::builder()
        // Реальное время, а не `NOW_MS`: RI проходит проверку свежести
        // по системным часам (см. [`real_now_ms`]).
        .timestamp(real_now_ms())
        .caps(RouterInfoCaps::parse(caps))
        // Без `netId` и `router.version` i2pd-правила достижимости
        // (`RouterInfo.cpp:508`) пометили бы RI недостижимым, и он не
        // участвовал бы ни в выборе флудфиллов, ни в ответах на
        // `DatabaseLookup`.
        .version(970)
        .net_id(2)
        .add_address(addr)
        .build();
    let ri = FullRouterInfo::from_keys(&keys, body).expect("ri");
    (*ri.ident_hash(), ri.to_buffer().expect("buffer"))
}

/// То же, но сразу в netDb; возвращает `IdentHash`.
fn add_foreign_ri(ctx: &RouterContext, floodfill: bool) -> IdentHash {
    let (ident, ri_bytes) = foreign_ri(floodfill);
    let ri = FullRouterInfo::from_buffer(&ri_bytes).expect("ri");
    ctx.netdb().insert(ri);
    ident
}

/// Чужой RI с заданной версией — для проверок `send_to_peer`.
///
/// `with_address == false` даёт RI без адресов: по правилам i2pd
/// (`RouterInfo::is_unreachable`, `RouterInfo.cpp:508`) он недостижим и
/// дозваниваться до него нельзя.
fn peer_ri(version: u32, with_address: bool) -> FullRouterInfo {
    let keys = I2PPrivateKeys::generate_default().expect("keys");
    let mut builder = RouterInfo::builder()
        .timestamp(real_now_ms())
        .caps(RouterInfoCaps::parse(b"R"))
        .version(version)
        .net_id(2);
    if with_address {
        builder = builder.add_address(I2PAddress::ssu2_published(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            1234,
            I2PTag::from_array([0x11; 32]),
            I2PTag::from_array([0x22; 32]),
        ));
    }
    FullRouterInfo::from_keys(&keys, builder.build()).expect("ri")
}

/// Роутер с `FakeClock`, тестовой политикой и записывающим наблюдателем.
fn new_router(
    ctx: RouterContext,
    clock: &FakeClock,
    policy: TestPolicy,
) -> (Router, RecordingObserver) {
    let observer = RecordingObserver::default();
    let router = Router::new(ctx)
        .with_clock(Box::new(clock.clone()))
        .with_policy(Box::new(policy))
        .with_observer(Box::new(observer.clone()));
    (router, observer)
}

fn store_message(ident: IdentHash, ri_bytes: &[u8]) -> I2npMessage {
    let store = DatabaseStore::new_router_info(ident, ri_bytes, 0, None).expect("store");
    I2npMessage::from_body(I2npBody::DatabaseStore(store)).expect("message")
}

fn lookup_message(target: IdentHash, from: IdentHash) -> I2npMessage {
    let lookup = DatabaseLookup::new_router_info(target, from, None, Vec::new());
    I2npMessage::from_body(I2npBody::DatabaseLookup(lookup)).expect("message")
}

fn search_reply_message(key: IdentHash, peers: Vec<IdentHash>, from: IdentHash) -> I2npMessage {
    let reply = DatabaseSearchReply::with_from(key, peers, from);
    I2npMessage::from_body(I2npBody::DatabaseSearchReply(reply)).expect("message")
}

fn array32(bytes: &[u8]) -> [u8; 32] {
    bytes.try_into().expect("expected 32 bytes")
}

/// Оборачивает I2NP-сообщение в роутерный garlic (`Noise_N`), как i2pd
/// `WrapECIESX25519MessageForRouter`.
fn wrap_router_garlic(router_static_public: &[u8; 32], message: &I2npMessage) -> I2npMessage {
    use uu_i2p::{
        crypto::{NoiseSymmetricState, init_noise_n_state},
        garlic_block::{EciesGarlicClove, GarlicBlock, serialize_blocks},
    };

    let blocks = serialize_blocks(&[GarlicBlock::EciesGarlicClove(
        EciesGarlicClove::wrap_local(message).expect("clove"),
    )])
    .expect("serialize blocks");

    let ephemeral = I2PX25519Keys::generate();
    let mut noise = NoiseSymmetricState::new(&[0u8; 32], &[0u8; 32], router_static_public);
    init_noise_n_state(&mut noise, router_static_public);
    noise.mix_hash(ephemeral.public_key());
    let shared = ephemeral.agree(router_static_public).expect("x25519 agree");
    noise.mix_key(&shared);

    let mut ciphertext = vec![0u8; blocks.len() + 16];
    noise
        .encrypt(&blocks, &mut ciphertext)
        .expect("noise encrypt");

    let mut wire = ephemeral.public_key().to_vec();
    wire.extend_from_slice(&ciphertext);
    I2npMessage::from_body(I2npBody::Garlic(uu_i2p::garlic_body::GarlicBody::new(wire)))
        .expect("garlic message")
}

// --- RouterInfo попадает в netDb -------------------------------------------

#[tokio::test]
async fn router_info_event_fills_netdb() {
    let clock = FakeClock::new(NOW_MS);
    let (mut router, observer) = new_router(context(false), &clock, TestPolicy::answering());
    attach_fake(&mut router, Transport::Ssu2);
    let (ident, ri_bytes) = foreign_ri(false);

    router
        .handle_event(
            Transport::Ssu2,
            TransportEvent::RouterInfo {
                from: ident,
                ri_bytes,
            },
        )
        .await
        .expect("event");

    assert!(router.context().netdb().contains(&ident));
    assert_eq!(*observer.stored.lock().unwrap(), vec![ident]);
}

#[tokio::test]
async fn router_info_from_other_peer_is_rejected() {
    let clock = FakeClock::new(NOW_MS);
    let (mut router, _observer) = new_router(context(false), &clock, TestPolicy::answering());
    attach_fake(&mut router, Transport::Ssu2);
    let (ident, ri_bytes) = foreign_ri(false);
    let (other, _) = foreign_ri(false);

    // RI подписан одним роутером, а пришёл «от» другого: ключ
    // сообщения не совпадёт с identity — это отбой.
    let error = router
        .handle_event(
            Transport::Ssu2,
            TransportEvent::RouterInfo {
                from: other,
                ri_bytes,
            },
        )
        .await
        .expect_err("должно быть отвергнуто");

    assert!(matches!(error, I2PError::Malformed(_)), "{error:?}");
    assert!(!router.context().netdb().contains(&ident));
}

#[tokio::test]
async fn database_store_message_fills_netdb() {
    let clock = FakeClock::new(NOW_MS);
    let (mut router, observer) = new_router(context(false), &clock, TestPolicy::answering());
    attach_fake(&mut router, Transport::Ssu2);
    let (ident, ri_bytes) = foreign_ri(false);

    router
        .handle_message(Transport::Ssu2, &ident, store_message(ident, &ri_bytes))
        .await
        .expect("message");

    assert!(router.context().netdb().contains(&ident));
    assert_eq!(*observer.stored.lock().unwrap(), vec![ident]);
}

#[tokio::test]
async fn database_store_ack_goes_through_reply_tunnel() {
    // i2pd `HandleDatabaseStoreMsg`: `replyToken != 0` + `reply.tunnelID != 0`
    // — `DeliveryStatus` шлётся `TunnelGateway` на `reply.gateway`
    // (`libi2pd/NetDb.cpp`, рядом `CreateTunnelGatewayMsg`). Так i2pd
    // публикует `LeaseSet` флудфиллу (`Destination.cpp:Publish`).
    const TOKEN: u32 = 0x0DF0_1234;
    const TUNNEL_ID: u32 = 0x1729_ABCD;

    let clock = FakeClock::new(NOW_MS);
    let (mut router, _observer) = new_router(context(false), &clock, TestPolicy::answering());
    let fake = attach_fake(&mut router, Transport::Ssu2);
    let (from, ri_bytes) = foreign_ri(false);
    let (gateway, _) = foreign_ri(false);
    establish(&mut router, Transport::Ssu2, gateway).await;

    let store = DatabaseStore::new_router_info(
        from,
        &ri_bytes,
        TOKEN,
        Some(ReplyInstruction {
            tunnel_id: TUNNEL_ID,
            gateway,
        }),
    )
    .expect("store");
    router
        .handle_message(
            Transport::Ssu2,
            &from,
            I2npMessage::from_body(I2npBody::DatabaseStore(store)).expect("message"),
        )
        .await
        .expect("store");

    let sent = fake.sent();
    assert_eq!(sent.len(), 1, "один DeliveryStatus");
    assert_eq!(sent[0].0, gateway, "ответ идёт gateway'ю ответного туннеля");
    assert_eq!(sent[0].1.message_type(), I2npMessageType::TunnelGateway);

    let gateway_body = TunnelGatewayBody::from_buffer(sent[0].1.payload()).expect("TunnelGateway");
    assert_eq!(gateway_body.tunnel_id, TUNNEL_ID);
    let inner = I2npMessage::from_buffer(&gateway_body.data).expect("вложенный I2NP");
    assert_eq!(inner.message_type(), I2npMessageType::DeliveryStatus);
    // Токен лежит в теле `DeliveryStatus`, а не в `msg_id` заголовка
    // (i2pd `CreateDeliveryStatusMsg` тоже ставит его в тело).
    let I2npBody::DeliveryStatus(status) = inner.parse_body().expect("тело DeliveryStatus")
    else {
        panic!("ожидался DeliveryStatus");
    };
    assert_eq!(
        status.msg_id, TOKEN,
        "тело `DeliveryStatus` = `reply_token`"
    );
}

// --- DatabaseLookup --------------------------------------------------------

#[tokio::test]
async fn database_lookup_is_answered_when_policy_allows() {
    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    let target = add_foreign_ri(&ctx, false);
    let (mut router, _observer) = new_router(ctx, &clock, TestPolicy::answering());
    let fake = attach_fake(&mut router, Transport::Ssu2);
    let (asker, _) = foreign_ri(false);
    establish(&mut router, Transport::Ssu2, asker).await;

    router
        .handle_message(Transport::Ssu2, &asker, lookup_message(target, asker))
        .await
        .expect("lookup");

    let sent = fake.sent();
    assert_eq!(sent.len(), 1, "ожидался один ответ");
    assert_eq!(sent[0].0, asker, "ответ тому, кто спросил");
    assert_eq!(sent[0].1.message_type(), I2npMessageType::DatabaseStore);
    let store = DatabaseStore::from_buffer(sent[0].1.payload()).expect("DatabaseStore");
    assert_eq!(store.key, target, "отдаём именно запрошенный RI");
}

#[tokio::test]
async fn database_lookup_is_ignored_off_floodfill() {
    // Политика i2pd по умолчанию: отвечает только флудфилл.
    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    let target = add_foreign_ri(&ctx, false);
    let router = Router::new(ctx).with_clock(Box::new(clock.clone()));
    let mut router = router;
    let fake = attach_fake(&mut router, Transport::Ssu2);
    let (asker, _) = foreign_ri(false);
    establish(&mut router, Transport::Ssu2, asker).await;

    router
        .handle_message(Transport::Ssu2, &asker, lookup_message(target, asker))
        .await
        .expect("lookup");

    assert!(fake.sent().is_empty(), "не флудфилл молчит");
}

#[tokio::test]
async fn database_lookup_is_answered_by_floodfill() {
    // Тот же путь, но с политикой по умолчанию и caps `f`.
    let clock = FakeClock::new(NOW_MS);
    let ctx = context(true);
    let target = add_foreign_ri(&ctx, false);
    let mut router = Router::new(ctx).with_clock(Box::new(clock.clone()));
    let fake = attach_fake(&mut router, Transport::Ssu2);
    let (asker, _) = foreign_ri(false);
    establish(&mut router, Transport::Ssu2, asker).await;

    router
        .handle_message(Transport::Ssu2, &asker, lookup_message(target, asker))
        .await
        .expect("lookup");

    let sent = fake.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].1.message_type(), I2npMessageType::DatabaseStore);
}

#[tokio::test]
async fn database_lookup_answer_goes_through_reply_tunnel() {
    // i2pd `HandleDatabaseLookupMsg`: `replyTunnelID != 0` — ответ
    // оборачивается в `TunnelGateway`; адресат — `from` **из payload'а**
    // (роутер, который просил), а не тот, кто физически доставил запрос.
    const REPLY_TUNNEL_ID: u32 = 0x00AA_BBCC;

    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    let target = add_foreign_ri(&ctx, false);
    let (mut router, _observer) = new_router(ctx, &clock, TestPolicy::answering());
    let fake = attach_fake(&mut router, Transport::Ssu2);
    let (asker, _) = foreign_ri(false);
    let (carrier, _) = foreign_ri(false);
    establish(&mut router, Transport::Ssu2, asker).await;

    let lookup = DatabaseLookup::new_router_info(target, asker, Some(REPLY_TUNNEL_ID), Vec::new());
    router
        .handle_message(
            Transport::Ssu2,
            &carrier,
            I2npMessage::from_body(I2npBody::DatabaseLookup(lookup)).expect("message"),
        )
        .await
        .expect("lookup");

    let sent = fake.sent();
    assert_eq!(sent.len(), 1, "ожидался один ответ");
    assert_eq!(
        sent[0].0, asker,
        "адресат — `from` из payload'а, а не физический отправитель"
    );
    assert_eq!(sent[0].1.message_type(), I2npMessageType::TunnelGateway);
    let gateway_body = TunnelGatewayBody::from_buffer(sent[0].1.payload()).expect("TunnelGateway");
    assert_eq!(gateway_body.tunnel_id, REPLY_TUNNEL_ID);
    let inner = I2npMessage::from_buffer(&gateway_body.data).expect("вложенный I2NP");
    assert_eq!(inner.message_type(), I2npMessageType::DatabaseStore);
    let store = DatabaseStore::from_buffer(inner.payload()).expect("DatabaseStore");
    assert_eq!(store.key, target, "отдаём именно запрошенный RI");
}

/// Зашифрованный ответ на `DatabaseLookup`: запрашивающий прикладывает
/// `reply key` и тег — i2pd (`NetDb.cpp:1077`) заворачивает ответ в
/// `WrapECIESX25519Message` и только потом в `TunnelGateway`.
#[tokio::test]
async fn encrypted_database_lookup_reply_is_wrapped_in_garlic() {
    const REPLY_TUNNEL_ID: u32 = 0x00CC_DDEE;
    const SESSION_KEY: [u8; 32] = [0x5A; 32];
    const TAG: u64 = 0x1122_3344_5566_7788;

    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    let target = add_foreign_ri(&ctx, false);
    let (mut router, _observer) = new_router(ctx, &clock, TestPolicy::answering());
    let fake = attach_fake(&mut router, Transport::Ssu2);
    let (asker, _) = foreign_ri(false);
    establish(&mut router, Transport::Ssu2, asker).await;

    let lookup = DatabaseLookup {
        key: target,
        from: asker,
        lookup_type: LookupType::RouterInfo,
        reply_tunnel_id: Some(REPLY_TUNNEL_ID),
        excluded: Vec::new(),
        encrypted_reply: Some(EncryptedReply {
            session_key: SESSION_KEY,
            tags: vec![TAG.to_le_bytes().to_vec()],
        }),
    };
    router
        .handle_message(
            Transport::Ssu2,
            &asker,
            I2npMessage::from_body(I2npBody::DatabaseLookup(lookup)).expect("message"),
        )
        .await
        .expect("lookup");

    let sent = fake.sent();
    assert_eq!(sent.len(), 1, "ожидался один зашифрованный ответ");
    assert_eq!(sent[0].0, asker);
    assert_eq!(sent[0].1.message_type(), I2npMessageType::TunnelGateway);
    let gateway = TunnelGatewayBody::from_buffer(sent[0].1.payload()).expect("TunnelGateway");
    assert_eq!(gateway.tunnel_id, REPLY_TUNNEL_ID);
    let inner = I2npMessage::from_buffer(&gateway.data).expect("вложенный I2NP");
    assert_eq!(inner.message_type(), I2npMessageType::Garlic);
    let body = GarlicBody::from_buffer(inner.payload()).expect("Garlic");

    // Расшифровываем так же, как это сделал бы запрашивающий:
    // `tag(8) || AEAD(key, nonce = 0, AD = tag)`.
    let (wire_tag, ciphertext) = body.payload.split_at(8);
    assert_eq!(wire_tag, TAG.to_le_bytes(), "тег идёт в host-порядке");
    let mut plaintext = vec![0u8; ciphertext.len()];
    let len = AeadChaCha20Poly1305::new()
        .decrypt(
            &SESSION_KEY,
            &[0u8; 12],
            wire_tag,
            ciphertext,
            &mut plaintext,
        )
        .expect("decrypt");
    plaintext.truncate(len);

    let blocks = parse_blocks(&plaintext).expect("garlic blocks");
    let clove = blocks
        .iter()
        .find_map(|block| match block {
            GarlicBlock::EciesGarlicClove(clove) => Some(clove),
            _ => None,
        })
        .expect("clove");
    assert_eq!(clove.delivery, EciesDelivery::Local);
    assert_eq!(clove.message_type, I2npMessageType::DatabaseStore);
    let store = DatabaseStore::from_buffer(&clove.payload).expect("DatabaseStore");
    assert_eq!(store.key, target, "внутри — ответ на запрошенный ключ");
}

/// Без тега шифрованный ответ собрать нечем: i2pd в таком случае пишет
/// warning и не отвечает; открытым текстом отвечать нельзя.
#[tokio::test]
async fn encrypted_database_lookup_without_tags_is_not_answered() {
    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    let target = add_foreign_ri(&ctx, false);
    let (mut router, _observer) = new_router(ctx, &clock, TestPolicy::answering());
    let fake = attach_fake(&mut router, Transport::Ssu2);
    let (asker, _) = foreign_ri(false);

    let lookup = DatabaseLookup {
        key: target,
        from: asker,
        lookup_type: LookupType::RouterInfo,
        reply_tunnel_id: Some(0x00CC_DDEE),
        excluded: Vec::new(),
        encrypted_reply: Some(EncryptedReply {
            session_key: [0x11; 32],
            tags: Vec::new(),
        }),
    };
    router
        .handle_message(
            Transport::Ssu2,
            &asker,
            I2npMessage::from_body(I2npBody::DatabaseLookup(lookup)).expect("message"),
        )
        .await
        .expect("lookup");

    assert!(
        fake.sent().is_empty(),
        "без тега ответа быть не должно — запрашивающий ждёт шифр"
    );
}

// --- DatabaseSearchReply ---------------------------------------------------

#[tokio::test]
async fn search_reply_makes_router_ask_for_new_routers() {
    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    let floodfill = add_foreign_ri(&ctx, true);
    let (mut router, _observer) = new_router(ctx, &clock, TestPolicy::answering());
    let fake = attach_fake(&mut router, Transport::Ssu2);
    let (from, _) = foreign_ri(false);
    let (wanted, _) = foreign_ri(false);
    let (also_wanted, _) = foreign_ri(false);

    router
        .handle_message(
            Transport::Ssu2,
            &from,
            search_reply_message(wanted, vec![wanted, also_wanted], from),
        )
        .await
        .expect("search reply");

    // Само сообщение ничего не отправляет: запросы уходят на тике.
    assert!(fake.sent().is_empty(), "до тика ничего не уходит");
    assert!(!router.context().netdb().contains(&wanted));

    router.tick().await.expect("tick");

    let sent = fake.sent();
    assert!(!sent.is_empty(), "после тика ждём DatabaseLookup");
    for (to, message) in &sent {
        assert_eq!(*to, floodfill, "спрашиваем ближайший флудфилл");
        assert_eq!(message.message_type(), I2npMessageType::DatabaseLookup);
    }
}

// --- публикация своего RouterInfo -----------------------------------------

/// `DeliveryStatus` с заданным `msg_id`.
fn delivery_status_message(msg_id: u32) -> I2npMessage {
    I2npMessage::from_body(I2npBody::DeliveryStatus(DeliveryStatus::new(
        msg_id, NOW_MS,
    )))
    .expect("delivery status")
}

/// Разбирает `DatabaseStore` из отправленного сообщения.
fn sent_store(message: &I2npMessage) -> DatabaseStore {
    assert_eq!(message.message_type(), I2npMessageType::DatabaseStore);
    DatabaseStore::from_buffer(message.payload()).expect("DatabaseStore")
}

#[tokio::test]
async fn own_router_info_is_published_after_initial_interval() {
    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    let floodfill = add_foreign_ri(&ctx, true);
    let own = *ctx.own_ident_hash();
    let (mut router, _observer) =
        new_router(ctx, &clock, TestPolicy::publishing(Duration::from_secs(10)));
    let fake = attach_fake(&mut router, Transport::Ssu2);

    clock.advance(9_000);
    router.tick().await.expect("tick");
    assert!(fake.sent().is_empty(), "9 секунд — ещё рано");

    clock.advance(1_000);
    router.tick().await.expect("tick");

    let sent = fake.sent();
    assert_eq!(sent.len(), 1, "публикуем одному флудфиллу");
    assert_eq!(sent[0].0, floodfill);
    let store = sent_store(&sent[0].1);
    assert_eq!(store.key, own, "публикуем свой RI");
    assert_ne!(store.reply_token, 0, "публикация просит DeliveryStatus");
    assert_eq!(
        store.reply_instruction,
        Some(ReplyInstruction {
            tunnel_id: 0,
            gateway: own,
        }),
        "прямой ответ: tunnel_id=0, gateway — мы (I2NPProtocol.cpp:247)"
    );
}

#[tokio::test]
async fn own_router_info_is_not_republished_too_soon() {
    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    let floodfill = add_foreign_ri(&ctx, true);
    let (mut router, _observer) = new_router(
        ctx,
        &clock,
        TestPolicy::publishing(Duration::from_secs(600)),
    );
    let fake = attach_fake(&mut router, Transport::Ssu2);

    clock.advance(600_000);
    router.tick().await.expect("tick");
    assert_eq!(fake.sent().len(), 1, "первая публикация");
    let token = sent_store(&fake.sent()[0].1).reply_token;

    // Подтверждение снимает ожидание и запускает обычный интервал.
    router
        .handle_message(Transport::Ssu2, &floodfill, delivery_status_message(token))
        .await
        .expect("delivery status");

    clock.advance(599_000);
    router.tick().await.expect("tick");
    assert_eq!(fake.sent().len(), 1, "через 599 с повторять рано");

    clock.advance(1_000);
    router.tick().await.expect("tick");
    assert_eq!(fake.sent().len(), 2, "через 600 с публикуем снова");
}

#[tokio::test]
async fn own_router_info_republish_is_delayed_by_jitter() {
    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    let floodfill = add_foreign_ri(&ctx, true);
    let (mut router, _observer) = new_router(
        ctx,
        &clock,
        TestPolicy::publishing(Duration::from_secs(600))
            .with_publish_jitter(Duration::from_secs(30)),
    );
    let fake = attach_fake(&mut router, Transport::Ssu2);

    clock.advance(600_000);
    router.tick().await.expect("tick");
    assert_eq!(fake.sent().len(), 1, "первая публикация — без разброса");
    let token = sent_store(&fake.sent()[0].1).reply_token;
    router
        .handle_message(Transport::Ssu2, &floodfill, delivery_status_message(token))
        .await
        .expect("delivery status");

    clock.advance(629_000);
    router.tick().await.expect("tick");
    assert_eq!(
        fake.sent().len(),
        1,
        "i2pd SchedulePublish: интервал + разброс, 629 с мало"
    );

    clock.advance(1_000);
    router.tick().await.expect("tick");
    assert_eq!(fake.sent().len(), 2, "630 с = 600 с + 30 с разброса");
}

/// `DeliveryStatus`, отправленный самому себе, идёт в loopback.
///
/// i2pd `Transports::PostMessages` (`Transports.cpp:499-507`): если
/// адресат — собственный `IdentHash`, сообщение не попадает ни в одну
/// сессию, а уходит в `m_LoopbackHandler`, откуда его обрабатывает
/// `HandleI2NPMessage` с `from == nullptr`. Проверяем на подтверждении
/// публикации: ack с `gateway = мы` снимает ожидание.
#[tokio::test]
async fn delivery_status_to_self_goes_through_loopback() {
    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    add_foreign_ri(&ctx, true);
    // Запасной флудфилл: без подтверждения повтор ушёл бы ему.
    add_foreign_ri(&ctx, true);
    let own = *ctx.own_ident_hash();
    let (mut router, _observer) = new_router(
        ctx,
        &clock,
        TestPolicy::publishing(Duration::from_secs(600)),
    );
    let fake = attach_fake(&mut router, Transport::Ssu2);

    clock.advance(600_000);
    router.tick().await.expect("tick");
    let token = sent_store(&fake.sent()[0].1).reply_token;
    assert_ne!(token, 0);

    // Чужой RI с `replyInstruction`, указывающей на нас: `ack_database_store`
    // шлёт `DeliveryStatus` на `gateway`, то есть себе.
    let (carrier, ri_bytes) = foreign_ri(false);
    let store = DatabaseStore::new_router_info(
        carrier,
        &ri_bytes,
        token,
        Some(ReplyInstruction {
            tunnel_id: 0,
            gateway: own,
        }),
    )
    .expect("store");
    router
        .handle_message(
            Transport::Ssu2,
            &carrier,
            I2npMessage::from_body(I2npBody::DatabaseStore(store)).expect("message"),
        )
        .await
        .expect("store");

    assert_eq!(
        fake.sent().len(),
        1,
        "ack самому себе не должен уходить в транспорт"
    );

    // Подтверждение дошло через loopback: по таймауту подтверждения
    // переотправки нет (без него здесь было бы 2).
    clock.advance(uu_i2p::router::RI_PUBLISH_CONFIRMATION_TIMEOUT_MS + 1_000);
    router.tick().await.expect("tick");
    assert_eq!(
        fake.sent().len(),
        1,
        "loopback-подтверждение сняло ожидание публикации"
    );
}

#[tokio::test]
async fn initial_publish_has_no_jitter() {
    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    let _floodfill = add_foreign_ri(&ctx, true);
    let (mut router, _observer) = new_router(
        ctx,
        &clock,
        TestPolicy::publishing(Duration::from_secs(10))
            .with_publish_jitter(Duration::from_secs(50)),
    );
    let fake = attach_fake(&mut router, Transport::Ssu2);

    clock.advance(10_000);
    router.tick().await.expect("tick");
    assert_eq!(
        fake.sent().len(),
        1,
        "первая публикация — i2pd ScheduleInitialPublish, без разброса"
    );
}

/// Свой RI в опубликованном `DatabaseStore` (сжатый payload).
fn own_ri_in_store(store: &DatabaseStore) -> FullRouterInfo {
    let bytes = store.payload_decoded().expect("RouterInfo payload");
    FullRouterInfo::from_buffer(&bytes).expect("RouterInfo")
}

#[tokio::test]
async fn publish_refreshes_stale_own_router_info_timestamp() {
    // i2pd `HandlePublishTimer` → `UpdateTimestamp`
    // (`RouterContext.cpp:1127-1132`, `:1470`): timestamp RI
    // обновляется, только если старше 30 минут. Иначе через 90 минут
    // собеседники сочтут RI устаревшим (`NETDB_MIN_EXPIRATION_TIMEOUT`).
    let clock = FakeClock::new(NOW_MS);
    let mut ctx = context(false);
    // own RI собирается с системным временем; выравниваем по FakeClock,
    // чтобы проверять окно обновления детерминированно.
    ctx.rebuild_own_ri_at(NOW_MS).expect("own ri");
    // По флудфиллу на каждую публикацию: после отправки адресат попадает
    // в `publish_excluded` до подтверждения `DeliveryStatus`.
    for _ in 0..4 {
        add_foreign_ri(&ctx, true);
    }
    let (mut router, _observer) =
        new_router(ctx, &clock, TestPolicy::publishing(Duration::from_secs(10)));
    let fake = attach_fake(&mut router, Transport::Ssu2);

    router.publish_own_ri().await.expect("отправка");
    let sent = fake.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        own_ri_in_store(&sent_store(&sent[0].1)).body().timestamp,
        NOW_MS,
        "RI младше 30 минут — не пересобираем"
    );

    // Ровно 30 минут: сравнение в i2pd строгое (`ts > last + interval`).
    clock.advance(30 * 60 * 1000);
    router.publish_own_ri().await.expect("отправка");
    let sent = fake.sent();
    assert_eq!(
        own_ri_in_store(&sent_store(&sent[1].1)).body().timestamp,
        NOW_MS,
        "на границе окна timestamp не обновляется"
    );

    // На миллисекунду больше — RI пересобирается с текущим временем.
    clock.advance(1);
    let refreshed_at = NOW_MS + 30 * 60 * 1000 + 1;
    router.publish_own_ri().await.expect("отправка");
    let sent = fake.sent();
    assert_eq!(
        own_ri_in_store(&sent_store(&sent[2].1)).body().timestamp,
        refreshed_at,
        "старше 30 минут — timestamp обновлён перед публикацией"
    );
}

#[tokio::test]
async fn unconfirmed_publish_is_resent_to_another_floodfill() {
    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    let first = add_foreign_ri(&ctx, true);
    let second = add_foreign_ri(&ctx, true);
    let (mut router, _observer) = new_router(
        ctx,
        &clock,
        TestPolicy::publishing(Duration::from_secs(600)),
    );
    let fake = attach_fake(&mut router, Transport::Ssu2);

    clock.advance(600_000);
    router.tick().await.expect("tick");
    let sent = fake.sent();
    assert_eq!(sent.len(), 1);
    let target = sent[0].0;
    assert!(target == first || target == second);

    clock.advance(1_599);
    router.tick().await.expect("tick");
    assert_eq!(
        fake.sent().len(),
        1,
        "до ROUTER_INFO_CONFIRMATION_TIMEOUT (1600 мс) не повторяем"
    );

    clock.advance(1);
    router.tick().await.expect("tick");
    let sent = fake.sent();
    assert_eq!(sent.len(), 2, "по таймауту публикуем снова");
    assert_ne!(
        sent[1].0, target,
        "повтор уходит следующему флудфиллу (m_PublishExcluded)"
    );
}

#[tokio::test]
async fn delivery_status_with_foreign_token_does_not_confirm_publish() {
    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    let floodfill = add_foreign_ri(&ctx, true);
    // Нужен второй флудфилл: после таймаута повтор уходит ему, а не
    // «некому» (первый уже в m_PublishExcluded).
    add_foreign_ri(&ctx, true);
    let (mut router, _observer) = new_router(
        ctx,
        &clock,
        TestPolicy::publishing(Duration::from_secs(600)),
    );
    let fake = attach_fake(&mut router, Transport::Ssu2);

    clock.advance(600_000);
    router.tick().await.expect("tick");
    let token = sent_store(&fake.sent()[0].1).reply_token;
    router
        .handle_message(
            Transport::Ssu2,
            &floodfill,
            delivery_status_message(token.wrapping_add(1)),
        )
        .await
        .expect("delivery status");

    clock.advance(1_600);
    router.tick().await.expect("tick");
    assert_eq!(
        fake.sent().len(),
        2,
        "чужой токен не подтверждает публикацию — ждём переотправку"
    );
}

#[tokio::test]
async fn publish_excluded_list_is_cleared_after_max_attempts() {
    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    for _ in 0..=RI_PUBLISH_MAX_EXCLUDED + 1 {
        add_foreign_ri(&ctx, true);
    }
    let (mut router, _observer) = new_router(ctx, &clock, TestPolicy::publishing(Duration::ZERO));
    let fake = attach_fake(&mut router, Transport::Ssu2);

    router.tick().await.expect("tick");
    let first_target = fake.sent()[0].0;

    // Каждый следующий тик после таймаута — новому флудфиллу.
    for _ in 0..=RI_PUBLISH_MAX_EXCLUDED {
        clock.advance(1_600);
        router.tick().await.expect("tick");
    }
    let sent = fake.sent();
    assert_eq!(sent.len(), RI_PUBLISH_MAX_EXCLUDED + 2);

    let tried: std::collections::HashSet<_> = sent[..sent.len() - 1]
        .iter()
        .map(|(ident, _)| *ident)
        .collect();
    assert_eq!(
        tried.len(),
        RI_PUBLISH_MAX_EXCLUDED + 1,
        "до сброса списка адресаты не повторяются"
    );
    assert_eq!(
        sent.last().expect("last").0,
        first_target,
        "после переполнения m_PublishExcluded начинаем с ближайшего"
    );
}

#[tokio::test]
async fn own_router_info_is_not_published_without_floodfills() {
    let clock = FakeClock::new(NOW_MS);
    let (mut router, _observer) = new_router(
        context(false),
        &clock,
        TestPolicy::publishing(Duration::from_secs(1)),
    );
    let fake = attach_fake(&mut router, Transport::Ssu2);

    clock.advance(60_000);
    router.tick().await.expect("tick");

    assert!(
        fake.sent().is_empty(),
        "флудфиллов нет — публиковать некому"
    );
}

// --- соединения ------------------------------------------------------------

#[tokio::test]
async fn established_and_disconnected_update_session_map() {
    let clock = FakeClock::new(NOW_MS);
    let (mut router, _observer) = new_router(context(false), &clock, TestPolicy::answering());
    attach_fake(&mut router, Transport::Ntcp2);
    let (ident, _) = foreign_ri(false);

    assert_eq!(router.session_transport(&ident), None);

    router
        .handle_event(
            Transport::Ntcp2,
            TransportEvent::Established {
                ident,
                incoming: false,
            },
        )
        .await
        .expect("established");
    assert_eq!(router.session_transport(&ident), Some(Transport::Ntcp2));

    router
        .handle_event(Transport::Ntcp2, TransportEvent::Disconnected { ident })
        .await
        .expect("disconnected");
    assert_eq!(router.session_transport(&ident), None);
}

/// `Transports.cpp:965-1010`: `RouterProfile::Connected` зовётся для
/// входящей сессии любого транспорта и для исходящей только NTCP2.
/// Успешное исходящее SSU2-соединение может идти через introducer'ы и
/// прямой достижимости не доказывает.
#[tokio::test]
async fn establishment_marks_profile_connected_by_direction() {
    let clock = FakeClock::new(NOW_MS);
    let (mut router, _observer) = new_router(context(false), &clock, TestPolicy::answering());
    attach_fake(&mut router, Transport::Ntcp2);

    let (ntcp2_peer, _) = foreign_ri(false);
    router
        .handle_event(
            Transport::Ntcp2,
            TransportEvent::Established {
                ident: ntcp2_peer,
                incoming: false,
            },
        )
        .await
        .expect("established");

    let now_s = real_now_ms() / 1000;
    let netdb = router.context().netdb();
    assert!(netdb.has_profile(&ntcp2_peer));
    assert!(netdb.profile_is_real(&ntcp2_peer, now_s));

    // Исходящее SSU2 — профиль не трогаем.
    let (ssu2_out, _) = foreign_ri(false);
    router
        .handle_event(
            Transport::Ssu2,
            TransportEvent::Established {
                ident: ssu2_out,
                incoming: false,
            },
        )
        .await
        .expect("established");
    assert!(
        !router.context().netdb().has_profile(&ssu2_out),
        "исходящее SSU2 не делает профиль реальным"
    );

    // Входящее SSU2 — наоборот, делает: до нас дошли напрямую.
    let (ssu2_in, _) = foreign_ri(false);
    router
        .handle_event(
            Transport::Ssu2,
            TransportEvent::Established {
                ident: ssu2_in,
                incoming: true,
            },
        )
        .await
        .expect("established");
    let netdb = router.context().netdb();
    assert!(netdb.has_profile(&ssu2_in));
    assert!(netdb.profile_is_real(&ssu2_in, now_s));
}

/// `DeleteObsoleteProfiles` (`Profiling.cpp:407-422`) вызывается из
/// тика вместе с `SaveUpdated`.
#[tokio::test]
async fn obsolete_peer_profiles_are_deleted_on_tick() {
    let clock = FakeClock::new(NOW_MS);
    let (mut router, _observer) = new_router(context(false), &clock, TestPolicy::answering());
    // Профили живут на часах роутера (`FakeClock`), а не на системных.
    let now_s = NOW_MS / 1000;
    let stale = IdentHash::from_array([0x5A; 32]);
    let fresh = IdentHash::from_array([0x5B; 32]);
    router.context().netdb().update_profile(
        &stale,
        now_s.saturating_sub(PEER_PROFILE_EXPIRATION_TIMEOUT + 1),
        |_| (),
    );
    router
        .context()
        .netdb()
        .update_profile(&fresh, now_s, |_| ());

    // `NetDb::Manage` ставит следующий срок как
    // `5400 + rng() % 2400` с; тестовый `jitter` берёт верхнюю границу,
    // поэтому ждём полный диапазон и ещё секунду.
    clock.advance((PROFILE_OBSOLETE_INTERVAL_SECS + PROFILE_OBSOLETE_VARIANCE_SECS + 1) * 1000);
    router.tick().await.expect("tick");

    let netdb = router.context().netdb();
    assert!(
        !netdb.has_profile(&stale),
        "профиль старше 1.5 суток удалён"
    );
    assert!(netdb.has_profile(&fresh));
}

#[tokio::test]
async fn dial_uses_policy_transport_and_remembers_session() {
    let clock = FakeClock::new(NOW_MS);
    let (mut router, _observer) = new_router(context(false), &clock, TestPolicy::answering());
    let fake = attach_fake(&mut router, Transport::Ssu2);
    let (ident, ri_bytes) = foreign_ri(false);

    // У RI есть SSU2-адрес — политика по умолчанию выберет SSU2.
    let dialed = router.dial(&ri_bytes, None, None).await.expect("dial");

    assert_eq!(dialed, ident);
    assert_eq!(router.session_transport(&ident), Some(Transport::Ssu2));
    assert_eq!(fake.connects(), vec![(ident, None)]);
}

#[tokio::test]
async fn dial_without_transport_fails() {
    let clock = FakeClock::new(NOW_MS);
    let (mut router, _observer) = new_router(context(false), &clock, TestPolicy::answering());
    let (_ident, ri_bytes) = foreign_ri(false);

    let error = router
        .dial(&ri_bytes, None, None)
        .await
        .expect_err("нет транспорта — нет соединения");
    assert!(matches!(error, I2PError::Malformed(_)), "{error:?}");
}

#[tokio::test]
async fn attach_rejects_second_transport_of_same_kind() {
    let clock = FakeClock::new(NOW_MS);
    let (mut router, _observer) = new_router(context(false), &clock, TestPolicy::answering());
    attach_fake(&mut router, Transport::Ssu2);

    let extra: Arc<dyn TransportPool> = Arc::new(FakeTransport::new(Transport::Ssu2));
    let error = router.attach(extra).expect_err("дубликат типа");
    assert!(matches!(error, I2PError::Malformed(_)), "{error:?}");
}

#[tokio::test]
async fn send_uses_session_transport() {
    let clock = FakeClock::new(NOW_MS);
    let (mut router, _observer) = new_router(context(false), &clock, TestPolicy::answering());
    let fake = attach_fake(&mut router, Transport::Ssu2);
    let (ident, _) = foreign_ri(false);
    let (other, ri_bytes) = foreign_ri(false);

    router
        .handle_event(
            Transport::Ssu2,
            TransportEvent::Established {
                ident,
                incoming: false,
            },
        )
        .await
        .expect("established");
    router
        .send(&ident, store_message(other, &ri_bytes))
        .await
        .expect("send");

    assert_eq!(fake.sent().len(), 1);
    assert_eq!(fake.sent()[0].0, ident);
}

#[tokio::test]
async fn close_routes_to_the_session_transport() {
    let clock = FakeClock::new(NOW_MS);
    let (mut router, _observer) = new_router(context(false), &clock, TestPolicy::answering());
    let fake = attach_fake(&mut router, Transport::Ssu2);
    let (ident, _) = foreign_ri(false);
    let (unknown, _) = foreign_ri(false);

    router
        .handle_event(
            Transport::Ssu2,
            TransportEvent::Established {
                ident,
                incoming: false,
            },
        )
        .await
        .expect("established");

    assert!(router.close(&ident).await.expect("close"));
    assert_eq!(fake.closes(), vec![ident], "закрытие ушло в транспорт");

    // Пира в карте нет — закрывать нечего, и транспорт не дёргаем.
    assert!(!router.close(&unknown).await.expect("close"));
    assert_eq!(fake.closes(), vec![ident]);
}

#[tokio::test]
async fn disconnected_event_removes_session() {
    let clock = FakeClock::new(NOW_MS);
    let (mut router, _observer) = new_router(context(false), &clock, TestPolicy::answering());
    attach_fake(&mut router, Transport::Ssu2);
    let (ident, _) = foreign_ri(false);

    router
        .handle_event(
            Transport::Ssu2,
            TransportEvent::Established {
                ident,
                incoming: false,
            },
        )
        .await
        .expect("established");
    assert_eq!(router.session_transport(&ident), Some(Transport::Ssu2));

    router
        .handle_event(Transport::Ssu2, TransportEvent::Disconnected { ident })
        .await
        .expect("disconnected");

    assert_eq!(
        router.session_transport(&ident),
        None,
        "карта сессий не должна держать отключённого пира"
    );
}

// --- роутерный garlic ------------------------------------------------------

#[tokio::test]
async fn router_garlic_dispatches_inner_message() {
    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    let router_pub = array32(
        ctx.config()
            .keys()
            .public()
            .encryption_public_key()
            .expect("router encryption key"),
    );
    let (mut router, observer) = new_router(ctx, &clock, TestPolicy::answering());
    attach_fake(&mut router, Transport::Ssu2);
    let (from, _) = foreign_ri(false);
    let (ident, ri_bytes) = foreign_ri(false);

    // i2pd так публикует свой RI флудфиллу и так шлёт ему
    // `DatabaseLookup`. Внутреннее сообщение должно попасть в тот же
    // диспетчер, что и обычное: для `DatabaseStore` это netDb.
    let garlic = wrap_router_garlic(&router_pub, &store_message(ident, &ri_bytes));
    router
        .handle_message(Transport::Ssu2, &from, garlic)
        .await
        .expect("garlic");

    assert!(router.context().netdb().contains(&ident));
    assert_eq!(*observer.stored.lock().unwrap(), vec![ident]);
}

#[tokio::test]
async fn garlic_clove_delivery_status_confirms_publish() {
    // i2pd `HandleCloveI2NPMessage` (`RouterContext.cpp:1275`) гонит
    // локальный clove через `HandleI2NPMessage`, поэтому
    // `DeliveryStatus` из destination-garlic'а подтверждает публикацию
    // RI так же, как прямой I2NP.
    use uu_i2p::ecies_destination::EciesGarlicDestination;

    let clock = FakeClock::new(NOW_MS);
    let mut ctx = context(false);
    let floodfill = add_foreign_ri(&ctx, true);
    let router_static = *ctx.ecies().local_static_public();
    let alice_static = I2PX25519Keys::generate();
    let mut alice = EciesGarlicDestination::new(alice_static);

    // Alice → Bob: NS, Bob отвечает NSR (сессия Alice становится
    // Established — без этого `send_blocks` не зашифрует clove).
    let ns = alice.send_blocks(router_static, 0, &[]).expect("NS");
    let ns_envelope = GarlicBody::new(ns).to_buffer().expect("NS envelope");
    let nsr = ctx
        .handle_garlic(&ns_envelope)
        .expect("Bob handles NS")
        .expect("Bob returns NSR");
    let nsr_body = GarlicBody::from_buffer(nsr.message.payload()).expect("NSR envelope");
    alice
        .handle_message(&nsr_body.payload)
        .expect("Alice handles NSR");

    let (mut router, _observer) =
        new_router(ctx, &clock, TestPolicy::publishing(Duration::from_secs(10)));
    let fake = attach_fake(&mut router, Transport::Ssu2);

    clock.advance(10_000);
    router.tick().await.expect("tick");
    assert_eq!(fake.sent().len(), 1, "публикация ушла флудфиллу");
    let token = sent_store(&fake.sent()[0].1).reply_token;

    let status = DeliveryStatus::new(token, NOW_MS);
    let clove = EciesGarlicClove {
        delivery: EciesDelivery::Local,
        message_type: I2npMessageType::DeliveryStatus,
        message_id: 7,
        expiration_secs: u32::try_from((NOW_MS + 60_000) / 1000).unwrap_or(u32::MAX),
        payload: status.to_buffer().to_vec(),
    };
    let garlic_wire = alice
        .send_blocks(router_static, 0, &[clove])
        .expect("Alice builds garlic");
    let garlic = I2npMessage::from_body(I2npBody::Garlic(GarlicBody::new(garlic_wire)))
        .expect("garlic message");

    router
        .handle_message(Transport::Ssu2, &floodfill, garlic)
        .await
        .expect("garlic with DeliveryStatus clove");

    // Подтверждение сняло ожидание: по таймауту переотправки нет.
    clock.advance(uu_i2p::router::RI_PUBLISH_CONFIRMATION_TIMEOUT_MS + 1_000);
    router.tick().await.expect("tick");
    assert_eq!(
        fake.sent().len(),
        1,
        "DeliveryStatus из garlic-clove'а должен подтвердить публикацию"
    );
}

#[tokio::test]
async fn router_garlic_answers_inner_database_lookup() {
    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    let target = add_foreign_ri(&ctx, false);
    let router_pub = array32(
        ctx.config()
            .keys()
            .public()
            .encryption_public_key()
            .expect("router encryption key"),
    );
    let (mut router, _observer) = new_router(ctx, &clock, TestPolicy::answering());
    let fake = attach_fake(&mut router, Transport::Ssu2);
    let (asker, _) = foreign_ri(false);
    establish(&mut router, Transport::Ssu2, asker).await;

    let garlic = wrap_router_garlic(&router_pub, &lookup_message(target, asker));
    router
        .handle_message(Transport::Ssu2, &asker, garlic)
        .await
        .expect("garlic");

    let sent = fake.sent();
    assert_eq!(sent.len(), 1, "ответ на вложенный DatabaseLookup");
    assert_eq!(sent[0].0, asker);
    assert_eq!(sent[0].1.message_type(), I2npMessageType::DatabaseStore);
}

#[tokio::test]
async fn garbage_garlic_does_not_stop_the_loop() {
    let clock = FakeClock::new(NOW_MS);
    let (mut router, _observer) = new_router(context(false), &clock, TestPolicy::answering());
    let fake = attach_fake(&mut router, Transport::Ssu2);
    let (from, _) = foreign_ri(false);

    // Никому не адресованный garlic: раньше ошибка расшифровки
    // вылетала из цикла и убивала роутер.
    let garbage = I2npMessage::from_body(I2npBody::Garlic(uu_i2p::garlic_body::GarlicBody::new(
        vec![0xab; 200],
    )))
    .expect("garlic");
    fake.enqueue(TransportEvent::Message {
        from,
        message: garbage,
    });

    // Цикл должен дождаться остановки, а не выйти сам с ошибкой.
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        router.run_until(async {
            // Ждём, пока мусорный garlic не будет обработан, затем
            // останавливаемся: событие уже в очереди.
            tokio::time::sleep(Duration::from_millis(100)).await;
        }),
    )
    .await
    .expect("цикл не должен висеть");
    assert!(
        result.is_ok(),
        "мусорный garlic — не ошибка роутера: {result:?}"
    );
}

// --- необрабатываемые сообщения -------------------------------------------

#[tokio::test]
async fn unknown_tunnel_test_is_ignored() {
    let clock = FakeClock::new(NOW_MS);
    let (mut router, observer) = new_router(context(false), &clock, TestPolicy::answering());
    let fake = attach_fake(&mut router, Transport::Ssu2);
    let (from, _) = foreign_ri(false);
    // `TunnelTest` разбирается штатно (`ProcessTunnelTest`,
    // `TunnelPool.cpp:512-572`), но такого `msg_id` пул не ждёт:
    // сообщение тихо отбрасывается, а не уходит в observer.
    let body = TunnelTestBody {
        msg_id: 0xDEAD_BEEF,
        timestamp: 1,
    };
    let message = I2npMessage::new(I2npMessageType::TunnelTest, body.to_buffer().to_vec());

    router
        .handle_message(Transport::Ssu2, &from, message)
        .await
        .expect("tunnel test");

    assert!(observer.unhandled.lock().unwrap().is_empty());
    assert_eq!(fake.sent().len(), 0, "туннелей у нас пока нет");
}

// --- цикл событий ----------------------------------------------------------

#[test]
fn exploratory_target_count_matches_i2pd() {
    // i2pd `NetDbRequests.cpp:541-543`: 800 / numRouters, зажатое в
    // [1, 9]; при пустом netDb считаем единицу (вызывающий всё равно
    // пропустит пачку).
    assert_eq!(uu_i2p::router::exploratory_target_count(0), 1);
    assert_eq!(uu_i2p::router::exploratory_target_count(1), 9);
    assert_eq!(uu_i2p::router::exploratory_target_count(200), 4);
    assert_eq!(uu_i2p::router::exploratory_target_count(400), 2);
    assert_eq!(uu_i2p::router::exploratory_target_count(1600), 1);
}

#[test]
fn next_exploratory_interval_halves_for_small_netdb() {
    let clock = FakeClock::new(NOW_MS);
    let (router, _observer) = new_router(
        context(false),
        &clock,
        TestPolicy::answering()
            .with_exploratory_interval(Duration::from_secs(40))
            .with_jitter(Duration::from_secs(10)),
    );
    // Маленький netDb: (40 + 10) / 2.
    assert_eq!(
        router.next_exploratory_interval(10),
        Duration::from_secs(25)
    );
    // Большой netDb: 40 + разброс (здесь 10 с), без деления.
    assert_eq!(
        router.next_exploratory_interval(uu_i2p::router::EXPLORATORY_SMALL_NETDB_ROUTERS),
        Duration::from_secs(50)
    );
}

#[tokio::test]
async fn exploratory_requests_are_sent_after_interval() {
    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    let floodfill = add_foreign_ri(&ctx, true);
    let (mut router, _observer) = new_router(
        ctx,
        &clock,
        TestPolicy::answering().with_exploratory_interval(Duration::from_secs(55)),
    );
    let fake = attach_fake(&mut router, Transport::Ssu2);

    clock.advance(54_999);
    router.tick().await.expect("tick");
    assert!(
        fake.sent().is_empty(),
        "до интервала exploratory-запросов быть не должно"
    );

    clock.advance(1);
    router.tick().await.expect("tick");
    let sent = fake.sent();
    assert_eq!(
        sent.len(),
        9,
        "i2pd: 800/|netDb|, зажатое в [1, 9] — при одном роутере это 9"
    );
    for (to, message) in &sent {
        assert_eq!(*to, floodfill, "exploratory идёт ближайшему флудфиллу");
        assert_eq!(message.message_type(), I2npMessageType::DatabaseLookup);
        let lookup = DatabaseLookup::from_buffer(message.payload()).expect("lookup");
        assert_eq!(lookup.lookup_type, LookupType::Exploratory);
    }

    // Следующий тик — новых запросов нет: срок перепланирован.
    router.tick().await.expect("tick");
    assert_eq!(fake.sent().len(), 9);
}

#[tokio::test]
async fn exploratory_is_skipped_when_netdb_is_empty() {
    let clock = FakeClock::new(NOW_MS);
    let (mut router, _observer) = new_router(
        context(false),
        &clock,
        TestPolicy::answering().with_exploratory_interval(Duration::from_secs(55)),
    );
    let fake = attach_fake(&mut router, Transport::Ssu2);

    clock.advance(55_000);
    router.tick().await.expect("tick");
    assert!(
        fake.sent().is_empty(),
        "спросить некого — i2pd только пишет в лог"
    );
}

#[test]
fn tick_period_includes_jitter() {
    let clock = FakeClock::new(NOW_MS);
    let (router, _observer) = new_router(
        context(false),
        &clock,
        TestPolicy::answering().with_tick_jitter(Duration::from_millis(250)),
    );
    // Политика теста подставляет ровно `tick_jitter`: 400 мс + 250 мс.
    assert_eq!(
        router.next_tick_period(),
        Duration::from_millis(650),
        "i2pd ScheduleManageRequests: интервал + разброс"
    );
}

#[test]
fn tick_period_without_variance_is_plain_interval() {
    let clock = FakeClock::new(NOW_MS);
    let (router, _observer) = new_router(context(false), &clock, TestPolicy::answering());
    assert_eq!(
        router.next_tick_period(),
        Duration::from_millis(uu_i2p::router::TICK_INTERVAL_MS)
    );
}

#[tokio::test]
async fn pump_delivers_transport_events_until_shutdown() {
    let clock = FakeClock::new(NOW_MS);
    let (mut router, observer) = new_router(context(false), &clock, TestPolicy::answering());
    let fake = attach_fake(&mut router, Transport::Ssu2);
    let (ident, ri_bytes) = foreign_ri(false);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let loop_task = tokio::spawn(async move {
        router
            .run_until(async move {
                let _ = shutdown_rx.await;
            })
            .await
            .expect("run_until");
        router
    });

    // Событие из транспорта должно доехать до netDb через pump-таску
    // и `run_until`.
    fake.enqueue(TransportEvent::RouterInfo {
        from: ident,
        ri_bytes,
    });
    wait_until(|| !observer.stored.lock().unwrap().is_empty()).await;

    shutdown_tx.send(()).expect("shutdown");
    let router = loop_task.await.expect("join");

    assert!(router.context().netdb().contains(&ident));
}

#[tokio::test]
async fn broken_transport_stops_the_loop() {
    let clock = FakeClock::new(NOW_MS);
    let (mut router, _observer) = new_router(context(false), &clock, TestPolicy::answering());
    let fake = attach_fake(&mut router, Transport::Ssu2);
    let (ident, _) = foreign_ri(false);

    router
        .handle_event(
            Transport::Ssu2,
            TransportEvent::Established {
                ident,
                incoming: false,
            },
        )
        .await
        .expect("established");

    // Транспорт «умер»: pump сообщит роутеру, и цикл сам завершится.
    fake.stop();
    let never = std::future::pending::<()>();
    tokio::time::timeout(Duration::from_secs(5), router.run_until(never))
        .await
        .expect("цикл должен завершиться сам")
        .expect("run_until");

    assert!(router.all_transports_closed());
    assert_eq!(router.session_transport(&ident), None, "сессии забыты");
}

/// Ждёт выполнения условия, но не дольше пяти секунд.
async fn wait_until(mut ready: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !ready() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "условие не наступило"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

// --- участие в чужих туннелях ----------------------------------------------

/// Публичный router encryption key контекста — на него шифруются записи
/// `ShortTunnelBuild` (`TunnelParticipation` использует его же).
fn tunnel_public_key(ctx: &RouterContext) -> [u8; 32] {
    let key = ctx
        .config()
        .keys()
        .public()
        .encryption_public_key()
        .expect("crypto public key");
    let mut out = [0u8; 32];
    out.copy_from_slice(&key[..32]);
    out
}

/// Хоп, чей `ident` — мы сами.
fn our_hop(
    ctx: &RouterContext,
    next_ident: IdentHash,
    tunnel_id: u32,
    next_tunnel_id: u32,
    is_endpoint: bool,
) -> TunnelHopConfig {
    TunnelHopConfig {
        ident: *ctx.own_ident_hash(),
        next_ident,
        tunnel_id,
        next_tunnel_id,
        layer_key: [0x11; 32],
        iv_key: [0x22; 32],
        reply_key: [0x33; 32],
        is_gateway: true,
        is_endpoint,
        record_index: 0,
    }
}

/// Собирает валидное `ShortTunnelBuild` с одной записью для нас.
///
/// Возвращает сообщение и **производные** ключи слоя: создатель не
/// передаёт `layer_key`/`iv_key` в записи, хоп выводит их из Noise-DH.
fn build_request_for_us(
    ctx: &RouterContext,
    hop: &TunnelHopConfig,
    send_msg_id: u32,
) -> (I2npMessage, RecordKeys) {
    let minutes = u32::try_from(NOW_MS / 60_000).expect("minutes");
    let request = request_for_hop(hop, minutes, send_msg_id);
    let ephemeral = I2PX25519Keys::generate();
    let (record, keys) =
        encrypt_short_request(&request, &hop.ident, &tunnel_public_key(ctx), &ephemeral)
            .expect("record");
    let body = ShortTunnelBuildBody::new(vec![record]).expect("body");
    let message = build_request_message(send_msg_id, &body).expect("message");
    (message, keys)
}

/// Проверяет ответ endpoint'а: `TunnelGateway` в reply-туннель создателя,
/// внутри — одноразовый ECIES-garlic с ожидаемым I2NP-сообщением
/// (`TransitTunnel.cpp:463-489`).
fn assert_garlic_reply(
    message: &I2npMessage,
    tunnel_id: u32,
    garlic: &GarlicReplyKeys,
    expected: (I2npMessageType, u32),
) {
    assert_eq!(message.message_type(), I2npMessageType::TunnelGateway);
    let gateway = TunnelGatewayBody::from_buffer(message.payload()).expect("gateway");
    assert_eq!(gateway.tunnel_id, tunnel_id);
    let inner = I2npMessage::from_buffer(&gateway.data).expect("inner i2np");
    assert_eq!(inner.message_type(), I2npMessageType::Garlic);
    let body = GarlicBody::from_buffer(inner.payload()).expect("garlic body");
    let blocks = uu_i2p::unwrap_symmetric_message(&garlic.key, &body.payload).expect("garlic");
    let Some(GarlicBlock::EciesGarlicClove(clove)) = blocks.first() else {
        panic!("ожидался ECIES-clove, получено {blocks:?}");
    };
    assert_eq!((clove.message_type, clove.message_id), expected);
}

#[tokio::test]
async fn short_tunnel_build_is_accepted_and_forwarded() {
    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    // Следующему хопу нужен RI в netDb: `send_to_peer` дозванивается,
    // как i2pd `Transports::SendMessage`.
    let next = add_foreign_ri(&ctx, false);
    let mut hop = our_hop(&ctx, next, 0x1234, 0x5678, false);
    hop.is_gateway = false; // транзитный хоп: пересылает, не разбирает
    let (request, _keys) = build_request_for_us(&ctx, &hop, 0xABCD);
    let (mut router, _observer) = new_router(ctx, &clock, TestPolicy::answering());
    let fake = attach_fake(&mut router, Transport::Ssu2);

    router
        .handle_message(Transport::Ssu2, &IdentHash::from_array([0x01; 32]), request)
        .await
        .expect("build");

    assert_eq!(router.context().tunnels().len(), 1);
    assert!(router.context().tunnels().tunnel(0x1234).is_some());
    let sent = fake.sent();
    assert_eq!(sent.len(), 1, "тело уходит следующему хопу");
    assert_eq!(sent[0].0, next);
    assert_eq!(sent[0].1.message_type(), I2npMessageType::ShortTunnelBuild);
    assert_eq!(sent[0].1.msg_id(), 0xABCD, "msg_id из нашей записи");
}

#[tokio::test]
async fn short_tunnel_build_endpoint_replies_to_creator() {
    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    // Создателю нужен RI в netDb — иначе ответ дропнется (i2pd тоже
    // сначала ищет RI, а без него сообщение теряет).
    let creator = add_foreign_ri(&ctx, false);
    let hop = our_hop(&ctx, creator, 0x1234, 0x5678, true);
    let (request, keys) = build_request_for_us(&ctx, &hop, 0xBEEF);
    let garlic = keys.garlic.clone().expect("endpoint получает garlic-ключ");
    let (mut router, _observer) = new_router(ctx, &clock, TestPolicy::answering());
    let fake = attach_fake(&mut router, Transport::Ssu2);

    router
        .handle_message(Transport::Ssu2, &IdentHash::from_array([0x01; 32]), request)
        .await
        .expect("build");

    // i2pd (`TransitTunnel.cpp:463-489`): ответ заворачивается в
    // одноразовый ECIES-garlic и уходит `TunnelGateway` в reply-туннель
    // создателя, а не `ShortTunnelBuildReply` напрямую.
    let sent = fake.sent();
    assert_eq!(sent.len(), 1, "endpoint отвечает создателю");
    assert_eq!(sent[0].0, creator);
    assert_garlic_reply(
        &sent[0].1,
        0x5678,
        &garlic,
        (I2npMessageType::ShortTunnelBuildReply, 0xBEEF),
    );
}

/// Входящие `*TunnelBuild` троттлятся по сессии
/// (`I2NPMessagesHandler::PutNextMessage`, `I2NPProtocol.cpp:536-567`):
/// окно 500 мс пропускает первое сообщение и ещё пять.
#[tokio::test]
async fn incoming_tunnel_builds_are_throttled_per_session() {
    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    let next = add_foreign_ri(&ctx, false);
    let peer = IdentHash::from_array([0x01; 32]);
    // 15 сообщений: шесть проходят в первом окне, седьмое
    // отбрасывается, после `Established` окно новое (ещё шесть), а
    // после 501 мс — снова открыто.
    let mut requests = Vec::new();
    for i in 0..15_u32 {
        let mut hop = our_hop(&ctx, next, 0x1000 + i, 0x2000 + i, false);
        hop.is_gateway = false; // транзитный хоп: пересылает
        let (request, _keys) = build_request_for_us(&ctx, &hop, 0x9000 + i);
        requests.push(request);
    }
    let (mut router, _observer) = new_router(ctx, &clock, TestPolicy::answering());
    let fake = attach_fake(&mut router, Transport::Ssu2);

    for request in &requests[..7] {
        router
            .handle_message(Transport::Ssu2, &peer, request.clone())
            .await
            .expect("build");
    }
    assert_eq!(
        router.context().tunnels().len(),
        6,
        "седьмое build-сообщение отброшено троттлингом"
    );
    assert_eq!(fake.sent().len(), 6);

    // Новая сессия с тем же пиром — новый счётчик (в i2pd
    // `I2NPMessagesHandler` создаётся вместе с сессией).
    router
        .handle_event(
            Transport::Ssu2,
            TransportEvent::Established {
                ident: peer,
                incoming: true,
            },
        )
        .await
        .expect("established");
    router
        .handle_message(Transport::Ssu2, &peer, requests[7].clone())
        .await
        .expect("build");
    assert_eq!(
        router.context().tunnels().len(),
        7,
        "после Established окно открыто заново"
    );

    // Отброшенное сообщение: окно снова исчерпано после ещё пяти
    // пропусков (всего шесть за окно).
    for request in &requests[8..13] {
        router
            .handle_message(Transport::Ssu2, &peer, request.clone())
            .await
            .expect("build");
    }
    assert_eq!(
        router.context().tunnels().len(),
        12,
        "ещё пять сообщений прошли в новом окне"
    );
    router
        .handle_message(Transport::Ssu2, &peer, requests[13].clone())
        .await
        .expect("build");
    assert_eq!(
        router.context().tunnels().len(),
        12,
        "седьмое сообщение окна отброшено"
    );

    // `ts > last + 500`, а не `>=`: через 501 мс сообщение проходит.
    clock.advance(501);
    router
        .handle_message(Transport::Ssu2, &peer, requests[14].clone())
        .await
        .expect("build");
    assert_eq!(
        router.context().tunnels().len(),
        13,
        "через 500 мс окно открывается заново"
    );
}

#[tokio::test]
async fn tick_expires_participating_tunnels() {
    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    let next = IdentHash::from_array([0x77; 32]);
    let hop = our_hop(&ctx, next, 0x1234, 0x5678, false);
    let (request, _keys) = build_request_for_us(&ctx, &hop, 0xABCD);
    let (mut router, _observer) = new_router(ctx, &clock, TestPolicy::answering());
    attach_fake(&mut router, Transport::Ssu2);

    router
        .handle_message(Transport::Ssu2, &IdentHash::from_array([0x01; 32]), request)
        .await
        .expect("build");
    assert_eq!(router.context().tunnels().len(), 1);

    // Срок записи — 10 минут от времени запроса.
    clock.advance(601_000);
    router.tick().await.expect("tick");
    assert!(router.context().tunnels().is_empty());
}

#[tokio::test]
async fn tunnel_data_is_forwarded_through_participating_tunnel() {
    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    let next = add_foreign_ri(&ctx, false);
    let mut hop = our_hop(&ctx, next, 0x1234, 0x5678, false);
    hop.is_gateway = false; // транзитный хоп: пересылает, не разбирает
    let (request, keys) = build_request_for_us(&ctx, &hop, 0xABCD);
    let (mut router, _observer) = new_router(ctx, &clock, TestPolicy::answering());
    let fake = attach_fake(&mut router, Transport::Ssu2);
    router
        .handle_message(Transport::Ssu2, &IdentHash::from_array([0x01; 32]), request)
        .await
        .expect("build");
    fake.take_sent();

    // Создатель наложил слой нашего хопа: применяем обратную операцию.
    let mut rng = rand::rngs::StdRng::seed_from_u64(1);
    let i2np = I2npMessage::new(I2npMessageType::Data, vec![1, 2, 3])
        .to_buffer()
        .unwrap();
    let mut fragment = vec![0x00];
    fragment.extend_from_slice(&u16::try_from(i2np.len()).unwrap().to_be_bytes());
    fragment.extend_from_slice(&i2np);
    let plain = build_plain_tunnel_message(&fragment, &mut rng).unwrap();
    let mut wire = TunnelDecryption::new(&keys.layer_key, &keys.iv_key)
        .decrypt_tunnel_data(&plain)
        .unwrap();
    wire.tunnel_id = hop.tunnel_id;
    let message = I2npMessage::new(I2npMessageType::TunnelData, wire.to_buffer());

    router
        .handle_message(Transport::Ssu2, &IdentHash::from_array([0x01; 32]), message)
        .await
        .expect("tunnel data");

    let sent = fake.sent();
    assert_eq!(sent.len(), 1, "транзитный хоп пересылает дальше");
    assert_eq!(sent[0].0, next);
    assert!(
        fake.connects().contains(&(next, None)),
        "send_to_peer дозванивается до следующего хопа по RI"
    );
    assert_eq!(sent[0].1.message_type(), I2npMessageType::TunnelData);
    let forwarded = TunnelDataBody::from_buffer(sent[0].1.payload()).unwrap();
    assert_eq!(forwarded.tunnel_id, hop.next_tunnel_id);
}

/// Следующего хопа нет в netDb: `send_to_peer` заводит поиск RI и
/// сообщение не отправляет (i2pd `Transports::PostMessages`).
#[tokio::test]
async fn transit_forward_with_unknown_next_hop_requests_router_info() {
    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    let next = IdentHash::from_array([0x77; 32]);
    let mut hop = our_hop(&ctx, next, 0x1234, 0x5678, false);
    hop.is_gateway = false;
    let (request, _keys) = build_request_for_us(&ctx, &hop, 0xABCD);
    let (mut router, _observer) = new_router(ctx, &clock, TestPolicy::answering());
    let fake = attach_fake(&mut router, Transport::Ssu2);

    router
        .handle_message(Transport::Ssu2, &IdentHash::from_array([0x01; 32]), request)
        .await
        .expect("build");

    assert!(fake.sent().is_empty(), "без RI сообщение не уходит");
    assert!(fake.connects().is_empty(), "без RI не звоним");
    let request = router
        .context()
        .netdb_requests()
        .get(&next)
        .expect("поиск RI заведён");
    assert!(request.is_active);
}

/// Недостижимому следующему хопу не звоним и RI для него не ищем:
/// запись в netDb уже есть (i2pd `PostMessages`: `IsUnreachable`).
#[tokio::test]
async fn transit_forward_skips_unreachable_next_hop() {
    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    let ri = peer_ri(970, false);
    let next = *ri.ident_hash();
    ctx.netdb().insert(ri);
    let mut hop = our_hop(&ctx, next, 0x1234, 0x5678, false);
    hop.is_gateway = false;
    let (request, _keys) = build_request_for_us(&ctx, &hop, 0xABCD);
    let (mut router, _observer) = new_router(ctx, &clock, TestPolicy::answering());
    let fake = attach_fake(&mut router, Transport::Ssu2);

    router
        .handle_message(Transport::Ssu2, &IdentHash::from_array([0x01; 32]), request)
        .await
        .expect("build");

    assert!(fake.sent().is_empty(), "недостижимому не шлём");
    assert!(fake.connects().is_empty(), "недостижимый — не звоним");
    assert!(
        router.context().netdb_requests().get(&next).is_none(),
        "RI уже есть — поиск не нужен"
    );
}

/// Слишком старый и не high-bandwidth роутер: i2pd не звонит и ему
/// (`Transports.cpp:526-532`).
#[tokio::test]
async fn transit_forward_skips_too_old_next_hop() {
    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    let ri = peer_ri(950, true);
    let next = *ri.ident_hash();
    ctx.netdb().insert(ri);
    let mut hop = our_hop(&ctx, next, 0x1234, 0x5678, false);
    hop.is_gateway = false;
    let (request, _keys) = build_request_for_us(&ctx, &hop, 0xABCD);
    let (mut router, _observer) = new_router(ctx, &clock, TestPolicy::answering());
    let fake = attach_fake(&mut router, Transport::Ssu2);

    router
        .handle_message(Transport::Ssu2, &IdentHash::from_array([0x01; 32]), request)
        .await
        .expect("build");

    assert!(fake.sent().is_empty(), "старому роутеру не шлём");
    assert!(fake.connects().is_empty(), "старая версия — не звоним");
}

/// Себе не звоним и свой RI не ищем: i2pd отдаёт такое сообщение в
/// `m_LoopbackHandler` (`Transports.cpp:502-507`). Сам loopback пока не
/// реализован, но дозвон/поиск обязан быть отсечён.
#[tokio::test]
async fn transit_forward_to_self_does_not_dial() {
    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    let our = *ctx.own_ident_hash();
    let mut hop = our_hop(&ctx, our, 0x1234, 0x5678, false);
    hop.is_gateway = false;
    let (request, _keys) = build_request_for_us(&ctx, &hop, 0xABCD);
    let (mut router, _observer) = new_router(ctx, &clock, TestPolicy::answering());
    let fake = attach_fake(&mut router, Transport::Ssu2);

    router
        .handle_message(Transport::Ssu2, &IdentHash::from_array([0x01; 32]), request)
        .await
        .expect("build");

    assert!(fake.sent().is_empty(), "себе не шлём");
    assert!(fake.connects().is_empty(), "себе не звоним");
    assert!(
        router.context().netdb_requests().get(&our).is_none(),
        "свой RI не ищем"
    );
}

#[tokio::test]
async fn tunnel_data_for_unknown_tunnel_is_dropped() {
    let clock = FakeClock::new(NOW_MS);
    let (mut router, _observer) = new_router(context(false), &clock, TestPolicy::answering());
    let fake = attach_fake(&mut router, Transport::Ssu2);
    let body = TunnelDataBody {
        tunnel_id: 0xAAAA,
        iv: [0; 16],
        encrypted: Box::new([0; 1008]),
    };
    let message = I2npMessage::new(I2npMessageType::TunnelData, body.to_buffer());

    router
        .handle_message(Transport::Ssu2, &IdentHash::from_array([0x01; 32]), message)
        .await
        .expect("tunnel data");

    assert_eq!(fake.sent().len(), 0);
}

// --- собственные туннели ---------------------------------------------------

/// Контекст с опубликованным SSU2-адресом: только так селектор пула
/// считает нас совместимым с чужими SSU2-хопами.
fn published_ssu2_context() -> RouterContext {
    let keys = I2PPrivateKeys::generate_default().expect("keys");
    let ntcp2 = I2PX25519Keys::generate();
    let cfg = RouterConfig::builder()
        .keys(keys)
        .ntcp2_keys(ntcp2, [0x42; 16])
        .ssu2_intro_key([0x33; 32])
        .listen_ssu2_published(
            "127.0.0.1:9999".parse().unwrap(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        )
        .allow_reserved_advertise(true)
        .build()
        .expect("config");
    RouterContext::new(cfg).expect("ctx")
}

/// `Router::tick` отправляет build-запрос своего пула первому хопу и
/// поднимает с ним сессию, если её ещё нет.
///
/// На первом тике создаётся только входящий туннель: исходящему нужен
/// reply-туннель, то есть уже построенный входящий
/// (`TunnelPool::CreateOutboundTunnel`).
#[tokio::test]
async fn router_tick_sends_tunnel_builds() {
    let clock = FakeClock::new(NOW_MS);
    let mut ctx = published_ssu2_context();
    for _ in 0..4 {
        let (ident, bytes) = foreign_ri(false);
        let ri = FullRouterInfo::from_buffer(&bytes).expect("ri");
        assert_eq!(*ri.ident_hash(), ident);
        ctx.netdb().insert(ri);
    }
    ctx.enable_tunnel_pool(TunnelPoolConfig::new(2, 2, 1, 1, 0, 0));

    let (mut router, _observer) = new_router(ctx, &clock, TestPolicy::answering());
    let fake = attach_fake(&mut router, Transport::Ssu2);

    router.tick().await.expect("tick");

    let sent = fake.sent();
    assert_eq!(sent.len(), 1, "первый тик строит только inbound");
    for (_, message) in &sent {
        assert_eq!(message.message_type(), I2npMessageType::ShortTunnelBuild);
    }
    let connects = fake.connects();
    assert_eq!(connects.len(), 1);
    for (ident, addr) in connects {
        assert!(addr.is_none());
        assert!(
            router
                .context()
                .netdb()
                .get(&ident)
                .is_some_and(|ri| ri.body().is_v4())
        );
    }
}

/// `ShortTunnelBuildReply` с неизвестным `msg_id` до пула доходит, но
/// ничего не меняет.
#[tokio::test]
async fn router_short_tunnel_build_reply_unknown_is_ignored() {
    let clock = FakeClock::new(NOW_MS);
    let (mut router, _observer) = new_router(context(false), &clock, TestPolicy::answering());
    let body = ShortTunnelBuildBody::new(vec![]).expect("empty body");
    let message =
        I2npMessage::from_body(I2npBody::ShortTunnelBuildReply(body)).expect("reply message");

    router
        .handle_message(Transport::Ssu2, &IdentHash::from_array([0x01; 32]), message)
        .await
        .expect("reply handled");
}

/// Контекст роутера вместе с его статическим X25519-ключом.
///
/// Тесты, которые сами собирают build-запись, должны зашифровать её на
/// тот же router encryption key, что у `RouterContext`
/// (`ecies_static`, `RouterContext.cpp`).
fn router_static_context() -> (RouterContext, IdentHash, I2PX25519Keys) {
    let keys = I2PPrivateKeys::generate_default().expect("keys");
    let private: [u8; 32] = keys
        .crypto_private()
        .try_into()
        .expect("x25519 private is 32 bytes");
    let static_keys = I2PX25519Keys::from_private(&private, None);
    let cfg = RouterConfig::builder()
        .keys(keys)
        .ntcp2_keys(I2PX25519Keys::generate(), [0x42; 16])
        .ssu2_intro_key([0x33; 32])
        .listen_ssu2_published(
            "127.0.0.1:9999".parse().unwrap(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        )
        .allow_reserved_advertise(true)
        .build()
        .expect("config");
    let ctx = RouterContext::new(cfg).expect("ctx");
    let ident = *ctx.own_ident_hash();
    (ctx, ident, static_keys)
}

/// `OBEP` чужого исходящего туннеля: `Delivery::Router` уходит роутеру
/// напрямую, `Delivery::Tunnel` — через его gateway, `Local` — себе.
///
/// Как `TunnelEndpoint::FlushI2NPMsgs` (`TunnelEndpoint.cpp:334-353`).
#[tokio::test]
async fn outbound_endpoint_delivers_router_and_tunnel() {
    const REPLY_MSG_ID: u32 = 0xDEAD_BEEF;
    const GATEWAY_TUNNEL_ID: u32 = 0x1234;
    // Запись build живёт 10 минут: время запроса — текущее время роутера.
    let request_minutes = u32::try_from(NOW_MS / 60_000).expect("minutes");

    let clock = FakeClock::new(NOW_MS);
    let (ctx, our_ident, static_keys) = router_static_context();
    // Получатель `Router`/`Tunnel`-доставки: его RI нужен, чтобы
    // `send_to_peer` дозвонился (i2pd `Transports::SendMessage`).
    let (peer, peer_bytes) = foreign_ri(false);
    ctx.netdb()
        .insert(FullRouterInfo::from_buffer(&peer_bytes).expect("peer ri"));
    // Этот RI придёт `Local`-доставкой.
    let (stored_ident, stored_bytes) = foreign_ri(false);
    // Создателю туннеля отвечаем garlic-ом: его RI нужен для дозвона.
    let creator = add_foreign_ri(&ctx, false);

    let (mut router, observer) = new_router(ctx, &clock, TestPolicy::answering());
    let fake = attach_fake(&mut router, Transport::Ssu2);

    // Чужой создатель строит 1-хоповый исходящий туннель, endpoint — мы.
    let mut rng = StdRng::seed_from_u64(31);
    let config =
        TunnelConfig::outbound(&[our_ident], GATEWAY_TUNNEL_ID, creator, &mut rng).expect("config");
    let mut tunnel =
        OutboundTunnel::new(config, vec![*static_keys.public_key()], creator).expect("tunnel");
    let built = tunnel
        .build(REPLY_MSG_ID, request_minutes, &mut rng)
        .expect("build");
    let garlic = built
        .hops
        .last()
        .expect("hop")
        .keys
        .garlic
        .clone()
        .expect("garlic key");
    let request = build_request_message(0x1234_5678, &built.body).expect("request");
    router
        .handle_message(Transport::Ssu2, &creator, request)
        .await
        .expect("build request");

    // Ответ endpoint'а — одноразовый ECIES-garlic в `TunnelGateway` к
    // IBGW reply-туннеля создателя (`TransitTunnel.cpp:463-489`).
    let sent = fake.take_sent();
    assert_eq!(sent.len(), 1, "endpoint отвечает создателю");
    assert_eq!(sent[0].0, creator);
    assert_garlic_reply(
        &sent[0].1,
        GATEWAY_TUNNEL_ID,
        &garlic,
        (I2npMessageType::ShortTunnelBuildReply, REPLY_MSG_ID),
    );
    assert!(
        router
            .context()
            .tunnels()
            .tunnel(tunnel.first_hop().unwrap().tunnel_id)
            .is_some(),
        "участие должно быть принято"
    );

    // Три блока в одной посылке: local store, Router, Tunnel.
    let local = store_message(stored_ident, &stored_bytes);
    let to_router = I2npMessage::new(I2npMessageType::Data, vec![1, 2, 3])
        .to_buffer()
        .expect("i2np");
    let to_tunnel = I2npMessage::new(I2npMessageType::Data, vec![4, 5, 6])
        .to_buffer()
        .expect("i2np");
    let blocks = [
        TunnelMessageBlock {
            delivery: Delivery::Local,
            message: local.to_buffer().expect("store"),
        },
        TunnelMessageBlock {
            delivery: Delivery::Router { hash: peer },
            message: to_router,
        },
        TunnelMessageBlock {
            delivery: Delivery::Tunnel {
                tunnel_id: GATEWAY_TUNNEL_ID,
                hash: peer,
            },
            message: to_tunnel.clone(),
        },
    ];
    let bodies = tunnel.wrap_blocks(&blocks, &mut rng).expect("wrap");
    assert_eq!(bodies.len(), 1, "блоки влезают в одно TunnelData");
    let message = I2npMessage::new(I2npMessageType::TunnelData, bodies[0].to_buffer());
    router
        .handle_message(Transport::Ssu2, &creator, message)
        .await
        .expect("tunnel data");

    // `Router` — дозвон и сообщение как есть; `Tunnel` — `TunnelGateway`.
    assert!(
        fake.connects().contains(&(peer, None)),
        "send_to_peer дозванивается по RI"
    );
    let sent = fake.take_sent();
    assert_eq!(sent.len(), 2);
    // `Local` обработан нами.
    assert!(router.context().netdb().contains(&stored_ident));
    assert_eq!(*observer.stored.lock().unwrap(), vec![stored_ident]);
    assert_eq!(sent[0].0, peer);
    assert_eq!(sent[0].1.message_type(), I2npMessageType::Data);
    assert_eq!(sent[0].1.payload(), [1, 2, 3]);
    assert_eq!(sent[1].0, peer);
    assert_eq!(sent[1].1.message_type(), I2npMessageType::TunnelGateway);
    let gateway = TunnelGatewayBody::from_buffer(sent[1].1.payload()).expect("gateway");
    assert_eq!(gateway.tunnel_id, GATEWAY_TUNNEL_ID);
    assert_eq!(gateway.data, to_tunnel);
}

#[tokio::test]
async fn tick_marks_expired_router_infos_unreachable() {
    // `NetDb::SaveUpdated` (`NetDb.cpp:639-741`): после 10 минут uptime
    // и при >90 роутерах старые RI помечаются недостижимыми.
    let clock = FakeClock::new(NOW_MS);
    let ctx = context(false);
    let stale_ts = NOW_MS - 27 * 60 * 60 * 1000;
    for _ in 0..NETDB_MIN_ROUTERS {
        let keys = I2PPrivateKeys::generate_default().expect("keys");
        let body = RouterInfo::builder()
            .timestamp(stale_ts)
            .caps(RouterInfoCaps::parse(b"R"))
            .version(970)
            .net_id(2)
            .add_address(I2PAddress::ssu2_published(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                1234,
                I2PTag::from_array([0x11; 32]),
                I2PTag::from_array([0x22; 32]),
            ))
            .build();
        ctx.netdb()
            .insert(FullRouterInfo::from_keys(&keys, body).expect("ri"));
    }

    let mut router = Router::new(ctx).with_clock(Box::new(clock.clone()));
    clock.advance(2 * 60 * 60 * 1000);
    router.tick().await.expect("tick");

    let netdb = router.context().netdb();
    assert_eq!(
        netdb
            .iter()
            .filter(|(_, ri)| !netdb.is_reachable(ri))
            .count(),
        2,
        "при 91 роутере i2pd истекает два и останавливается на 90"
    );
}

/// `limits.zombies`: пока точная доля успешных сборок туннелей ниже
/// порога, уже помеченные недостижимыми RI «оживают»
/// (`NetDb.cpp:658-660`, `isLowRate`).
#[tokio::test]
async fn zombies_threshold_revives_unreachable_router_infos() {
    async fn unreachable_after_tick(zombies: f64) -> (Option<bool>, Option<bool>) {
        let clock = FakeClock::new(NOW_MS);
        let keys = I2PPrivateKeys::generate_default().expect("keys");
        let ntcp2 = I2PX25519Keys::generate();
        let config = RouterConfig::builder()
            .keys(keys)
            .ntcp2_keys(ntcp2, [0x42; 16])
            .listen_unpublished("127.0.0.1:0".parse().unwrap())
            .zombies(zombies)
            .build()
            .expect("config");
        let ctx = RouterContext::new(config).expect("ctx");
        // Свежие RI: истекать должны только два помеченных вручную,
        // иначе `total - deleted < 90` само снимало бы флаг
        // (`NetDb.cpp:687`) и тест зависел бы от порядка обхода.
        let mut idents = Vec::new();
        for _ in 0..NETDB_MIN_ROUTERS {
            let keys = I2PPrivateKeys::generate_default().expect("keys");
            let body = RouterInfo::builder()
                .timestamp(real_now_ms())
                .caps(RouterInfoCaps::parse(b"R"))
                .version(970)
                .net_id(2)
                .add_address(I2PAddress::ssu2_published(
                    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                    1234,
                    I2PTag::from_array([0x11; 32]),
                    I2PTag::from_array([0x22; 32]),
                ))
                .build();
            let ri = FullRouterInfo::from_keys(&keys, body).expect("ri");
            idents.push(*ri.ident_hash());
            ctx.netdb().insert(ri);
        }
        let marked = [idents[0], idents[1]];
        for ident in &marked {
            assert!(
                ctx.netdb()
                    .set_unreachable(ident, true, real_now_ms() / 1000)
            );
        }

        let mut router = Router::new(ctx).with_clock(Box::new(clock.clone()));
        // Десять соединений: иначе `isOffline` сам «оживил» бы всех
        // (`NetDb.cpp:662`), и вклад `limits.zombies` был бы не виден.
        for k in 0..10u8 {
            router
                .handle_event(
                    Transport::Ssu2,
                    TransportEvent::Established {
                        ident: IdentHash::from_array([0xF0u8.wrapping_add(k); 32]),
                        incoming: false,
                    },
                )
                .await
                .expect("established");
        }

        clock.advance(2 * 60 * 60 * 1000);
        router.tick().await.expect("tick");
        (
            router.context().netdb().unreachable(&marked[0]),
            router.context().netdb().unreachable(&marked[1]),
        )
    }

    // Без пула доля — начальные 10% (`TCSR_START_VALUE`), поэтому
    // порог 50% делает сеть «зомби».
    assert_eq!(
        unreachable_after_tick(50.0).await,
        (Some(false), Some(false))
    );
    // Порог 0 — условие выключено, флаг остаётся.
    assert_eq!(unreachable_after_tick(0.0).await, (Some(true), Some(true)));
}
