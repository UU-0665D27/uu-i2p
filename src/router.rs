//! `Router` — объединённый роутер: состояние, транспорты и цикл событий.
//!
//! До этого модуля библиотека состояла из независимых частей:
//! [`RouterContext`] (синхронное состояние), пулы транспортов
//! ([`Ssu2Pool`], [`Ntcp2Pool`]) и примитивы туннелей. Здесь они
//! собираются в одно работающее целое — то, что в i2pd разделено между
//! `i2p::context` (`RouterContext` со своим `Run`) и `Transports`.
//!
//! ## Что делает `Router`
//!
//! - держит [`RouterContext`] — ключи, свой `RouterInfo`, netDb,
//!   ECIES-сессии, активные запросы;
//! - держит транспорты за трейтом [`TransportPool`] и раздаёт им исходящие
//!   I2NP-сообщения ([`Router::send`], [`Router::dial`]);
//! - собирает события всех транспортов в один канал (по pump-таске на
//!   транспорт) — вместо `m_Service` в i2pd;
//! - по таймеру прокручивает [`RouterContext::tick_netdb_requests`],
//!   публикует свой `RouterInfo` флудфиллам и обслуживает транспорты;
//! - разбирает входящие I2NP-сообщения — таблицей, как i2pd
//!   `HandleI2NPMessage` (`I2NPProtocol.cpp:452`).
//!
//! ## Швы (traits)
//!
//! Всё, что нужно подменять в тестах или доопределять под конкретную
//! политику, вынесено в трейты:
//!
//! | Трейт | Зачем |
//! |-------|-------|
//! | [`TransportPool`] | сеть: SSU2/NTCP2/что угодно; в тестах — подделка |
//! | [`Clock`] | время; в тестах — управляемые часы |
//! | [`RouterPolicy`] | решения: интервалы, кому публиковать, отвечать ли на lookup |
//! | [`RouterObserver`] | наблюдения наружу (UI/логи/тесты) |
//!
//! Дефолтные реализации повторяют i2pd: [`SystemClock`],
//! [`I2pdRouterPolicy`], [`NoopObserver`].
//!
//! ## Поток событий
//!
//! ```text
//!   транспорт ──next_event()──► pump-таска ──RouterEvent──► mpsc ──┐
//!                                                                 ▼
//!   run_until ──select!──► handle_event ──► handle_message ──► RouterContext
//!       ▲                                                          │
//!       └───────── tick (таймер) ─────────────────────────────────┤
//!                          dial()/send() ────────────────────────► транспорт
//! ```
//!
//! `run_until` — тонкая оболочка: вся логика живёт в
//! [`Router::handle_event`], [`Router::handle_message`] и
//! [`Router::tick`]. Их можно звать напрямую из тестов, без запуска
//! цикла и без сети.
//!
//! ## Кому отвечаем на `DatabaseLookup`
//!
//! Как в i2pd: если мы флудфилл (`caps` содержит `f`) — отвечаем из
//! своего netDb ([`RouterContext::process_database_lookup`]). Если нет —
//! запрос молча дропаем: i2pd `HandleI2NPMessage` (`I2NPProtocol.cpp:452`)
//! зовёт `NetDb::HandleDatabaseLookupMsg` только у флудфилла.
//!
//! ## Расширение netDb
//!
//! Раз в [`EXPLORATORY_REQUEST_INTERVAL_SECS`] + разброс роутер заводит
//! пачку exploratory-поисков случайных ключей
//! ([`Router::run_exploratory`], порт `NetDbRequests::Explore`): флудфилл
//! отвечает `DatabaseSearchReply` со списком известных ему не-флудфиллов,
//! и каждого из них мы потом просим отдельно
//! ([`Router::handle_database_search_reply`]).
//!
//! ## Что TODO
//!
//! - старые форматы: `Data` (тип 20, streaming до 0.9.20) и
//!   классические `TunnelBuild`/`VariableTunnelBuild` (21-24). Свои
//!   туннели строятся через `ShortTunnelBuild` и уже работают
//!   ([`RouterContext::manage_tunnels`]), `TunnelData`/
//!   `TunnelGateway`/`TunnelTest` обрабатываются, включая доставку
//!   `Delivery::Local`/`Router`/`Tunnel`;
//! - `ExternalAddress`: обновление своего адреса и `UpdateRouterInfo`
//!   (i2pd `RouterContext::UpdateAddress`).

use std::{
    collections::{HashMap, HashSet},
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use tokio::{net::TcpListener, sync::mpsc, task::JoinHandle};
use tracing::{debug, info, trace, warn};

use crate::{
    IdentHash,
    app::{AppState, Command, Control},
    config::Transport as TransportKind,
    database_lookup::DatabaseLookup,
    database_store::DatabaseStore,
    delivery_status::DeliveryStatus,
    error::{I2PError, Result},
    garlic_block::{EciesDelivery, EciesGarlicClove},
    garlic_body::GarlicBody,
    i2np::I2npMessageType,
    i2np_message::{I2npBody, I2npMessage},
    i2np_throttle::{TunnelBuildDecision, TunnelBuildThrottle, is_throttled_build},
    lease_set_requests::RequestOutcome,
    netdb::{ExpirationFacts, NETDB_MIN_ALLOWED_VERSION, NETDB_MIN_PERSIST_INTERVAL, NetDb},
    netdb_store::Store as NetDbStore,
    ntcp2::Ntcp2Local,
    ntcp2_pool::{Ntcp2Pool, PoolEvent},
    router_context::{
        DestinationData, GarlicReply, RouterContext, StoreHandling, TunnelDataHandling,
    },
    router_info::FullRouterInfo,
    router_info_address::I2PAddress,
    short_tunnel_build::ShortTunnelBuildBody,
    ssu2_pool::{Ssu2Event, Ssu2Pool},
    transport_ban::BanList,
    tunnel_fragments::Delivery,
    tunnel_messages::{TunnelDataBody, TunnelGatewayBody, TunnelTestBody},
    tunnel_participating::{BuildHandling, BuildNext, TunnelGatewayAction, build_request_message},
    tunnel_pool::{TunnelBuildRequest, TunnelReplyOutcome},
};

/// Источник входящего I2NP-сообщения.
///
/// i2pd различает `msg->from` (сессия транспорта) и `nullptr`
/// (loopback через `I2NPMessagesHandler`): от этого зависят троттлинг
/// `*TunnelBuild` (своё состояние у каждой сессии) и ответ на garlic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum MessageSource {
    /// Сообщение пришло по транспорту от пира `from`.
    Transport(TransportKind),
    /// Сообщение отправлено самому себе: i2pd
    /// `Transports::PostMessages` → `m_LoopbackHandler`
    /// (`Transports.cpp:499-507`).
    Loopback,
}

impl std::fmt::Display for MessageSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(kind) => std::fmt::Display::fmt(kind, f),
            Self::Loopback => f.write_str("loopback"),
        }
    }
}

// --- константы (значения — из i2pd) --------------------------------------

/// Период тика: как часто прокручивать таймеры роутера.
///
/// i2pd: `MANAGE_REQUESTS_INTERVAL` (`NetDbRequests.h:27`) — 400 мс,
/// плюс случайная добавка из [`TICK_INTERVAL_VARIANCE_MS`]
/// (`NetDbRequests.h:28`, 300 мс).
pub const TICK_INTERVAL_MS: u64 = 400;

/// Разброс периода тика.
///
/// i2pd: `MANAGE_REQUESTS_INTERVAL_VARIANCE` (`NetDbRequests.h:28`) —
/// `ScheduleManageRequests` спит `400 + rng() % 300` мс
/// (`NetDbRequests.cpp:335`), чтобы тики разных роутеров не совпадали.
pub const TICK_INTERVAL_VARIANCE_MS: u64 = 300;

/// Первая публикация своего `RouterInfo` после старта.
///
/// i2pd: `ROUTER_INFO_INITIAL_PUBLISH_INTERVAL` (`RouterContext.h:36`).
pub const INITIAL_RI_PUBLISH_INTERVAL_SECS: u64 = 10;

/// Периодичность публикации своего `RouterInfo`.
///
/// i2pd: `ROUTER_INFO_PUBLISH_INTERVAL` (`RouterContext.h:35`) — 39 мин.
pub const RI_PUBLISH_INTERVAL_SECS: u64 = 39 * 60;

/// Разброс периодичности публикации своего `RouterInfo`.
///
/// i2pd: `ROUTER_INFO_PUBLISH_INTERVAL_VARIANCE` (`RouterContext.h:37`) —
/// к интервалу добавляется случайная добавка из `[0, 105)` секунд
/// (`RouterContext::SchedulePublish`, `RouterContext.cpp:1462`). Так все
/// роутеры не публикуются синхронно.
pub const RI_PUBLISH_INTERVAL_VARIANCE_SECS: u64 = 105;

/// Как часто обновляется timestamp собственного `RouterInfo`.
///
/// i2pd: `ROUTER_INFO_UPDATE_INTERVAL` (`RouterContext.h:34`) — 30 минут.
/// `RouterContext::UpdateTimestamp` (`RouterContext.cpp:1127-1132`)
/// пересобирает RI перед публикацией, только если он старше; иначе
/// собеседники через `NETDB_MIN_EXPIRATION_TIMEOUT` (90 минут) сочтут RI
/// устаревшим и разорвут `SessionConfirmed` (`NTCP2.cpp:1047-1052`,
/// `SSU2Session.cpp:1355-1360`).
pub const RI_UPDATE_INTERVAL_SECS: u64 = 30 * 60;

/// Скольким флудфиллам публикуем свой `RouterInfo`.
///
/// i2pd публикует ближайшему (`GetClosestFloodfill`) и на неудаче
/// перебирает следующих; у нас тот же смысл с одним адресатом за тик.
pub const RI_PUBLISH_TARGETS: usize = 1;

/// Сколько ждём `DeliveryStatus` на публикацию своего `RouterInfo`.
///
/// i2pd: `ROUTER_INFO_CONFIRMATION_TIMEOUT` (`RouterContext.h:38`).
pub const RI_PUBLISH_CONFIRMATION_TIMEOUT_MS: u64 = 1_600;

/// Сколько флудфиллов помним как «пробовали, не подтвердили».
///
/// i2pd: `ROUTER_INFO_MAX_PUBLISH_EXCLUDED_FLOODFILLS`
/// (`RouterContext.h:39`); при переполнении список очищается и
/// публикация начинается заново с ближайшего.
pub const RI_PUBLISH_MAX_EXCLUDED: usize = 15;

/// Интервал исходящих exploratory-запросов.
///
/// i2pd: `EXPLORATORY_REQUEST_INTERVAL` (`NetDbRequests.h:32`) — 55 с;
/// первый запрос ставится на этот интервал от старта
/// (`NetDbRequests::Start`, `NetDbRequests.cpp:126`).
pub const EXPLORATORY_REQUEST_INTERVAL_SECS: u64 = 55;

/// Как часто обновлённые профили пиров пишутся на диск.
///
/// i2pd: `PEER_PROFILE_AUTOCLEAN_TIMEOUT` (`Profiling.h:43`) — 1500 с.
/// `NetDb::Manage` (`NetDb.cpp:175-192`) ждёт
/// `1500 + rng() % 900` секунд.
pub const PROFILE_PERSIST_INTERVAL_SECS: u64 = 1500;

/// Разброс интервала записи профилей.
///
/// i2pd: `PEER_PROFILE_AUTOCLEAN_VARIANCE` (`Profiling.h:44`) — 900 с.
pub const PROFILE_PERSIST_VARIANCE_SECS: u64 = 900;

/// Как часто удаляются устаревшие профили (`DeleteObsoleteProfiles`).
///
/// i2pd: `PEER_PROFILE_OBSOLETE_PROFILES_CLEAN_TIMEOUT`
/// (`Profiling.h:45`) — 5400 с.
pub const PROFILE_OBSOLETE_INTERVAL_SECS: u64 = 5400;

/// Разброс интервала удаления профилей.
///
/// i2pd: `PEER_PROFILE_OBSOLETE_PROFILES_CLEAN_VARIANCE`
/// (`Profiling.h:46`) — 2400 с.
pub const PROFILE_OBSOLETE_VARIANCE_SECS: u64 = 2400;

/// Разброс интервала exploratory-запросов.
///
/// i2pd: `EXPLORATORY_REQUEST_INTERVAL_VARIANCE` (`NetDbRequests.h:33`) —
/// 170 с, используется только при netDb больше
/// [`EXPLORATORY_SMALL_NETDB_ROUTERS`] (`HandleExploratoryTimer`,
/// `NetDbRequests.cpp:534`).
pub const EXPLORATORY_REQUEST_INTERVAL_VARIANCE_SECS: u64 = 170;

/// Порог «маленького» netDb для exploratory-таймера.
///
/// i2pd `NetDbRequests.cpp:534`: пока роутеров меньше 2500, интервал
/// до следующего опроса — `(55 + rng() % 55) / 2`, то есть netDb
/// наполняется вдвое быстрее.
pub const EXPLORATORY_SMALL_NETDB_ROUTERS: usize = 2500;

/// Сколько роутеров просим за один exploratory-тик: `800 / |netDb|`,
/// но не меньше [`EXPLORATORY_MIN_TARGETS`] и не больше
/// [`EXPLORATORY_MAX_TARGETS`].
///
/// i2pd `HandleExploratoryTimer` (`NetDbRequests.cpp:541-543`).
pub const EXPLORATORY_TARGET_BASE: usize = 800;

/// Нижняя граница числа exploratory-целей за тик.
pub const EXPLORATORY_MIN_TARGETS: usize = 1;

/// Верхняя граница числа exploratory-целей за тик.
pub const EXPLORATORY_MAX_TARGETS: usize = 9;

/// Сколько целей просить за один exploratory-тик при таком размере
/// netDb.
///
/// i2pd `NetDbRequests.cpp:541-543`: `800 / numRouters`, зажатое в
/// `[1, 9]`. Отдельная функция — чтобы формулу можно было проверить
/// тестом без запуска роутера.
#[must_use]
pub fn exploratory_target_count(num_routers: usize) -> usize {
    if num_routers == 0 {
        return EXPLORATORY_MIN_TARGETS;
    }
    (EXPLORATORY_TARGET_BASE / num_routers).clamp(EXPLORATORY_MIN_TARGETS, EXPLORATORY_MAX_TARGETS)
}

/// Размер очереди событий «транспорты → роутер».
const EVENT_QUEUE: usize = 256;

// --- будущее трейт-объектов ----------------------------------------------

/// Боксованное будущее.
///
/// Трейт-объект [`TransportPool`] не может иметь `async fn` (нужна
/// dyn-совместимость), поэтому методы возвращают это явно.
/// `Send` — чтобы [`Router`] оставался `Send`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

// --- вид транспорта ------------------------------------------------------

// Тип транспорта — [`crate::config::Transport`] из конфигурации
// (`Ntcp2`/`Ssu2`), а не свой enum: у него уже есть `name()` и
// `Display`, и роутер обязан говорить о транспортах теми же словами,
// что и конфиг. Локальный алиас — чтобы `Transport` (трейт) и тип
// транспорта читались по-разному.

// --- унифицированное событие транспорта ---------------------------------

/// Событие транспорта — то, что роутер получает от сети.
///
/// Объединение [`Ssu2Event`] и [`PoolEvent`]: NTCP2 пока умеет меньше
/// (см. адаптер [`Ntcp2Transport`]), но наружу вид один — роутеру не
/// важно, каким транспортом пришло сообщение.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportEvent {
    /// Соединение установлено.
    Established {
        /// Собеседник.
        ident: IdentHash,
        /// Сессию приняли мы (`true`), а не набирали сами.
        ///
        /// Используется профилем пира: `RouterProfile::Connected`
        /// зовётся для входящей сессии любого транспорта и для
        /// исходящей только NTCP2 (`Transports.cpp:965-1010`).
        incoming: bool,
    },
    /// Принято I2NP-сообщение.
    Message {
        /// От кого.
        from: IdentHash,
        /// Само сообщение.
        message: I2npMessage,
    },
    /// Собеседник прислал свой `RouterInfo`.
    RouterInfo {
        /// От кого.
        from: IdentHash,
        /// Сырые байты `RouterInfo`.
        ri_bytes: Vec<u8>,
    },
    /// Соединение завершено.
    Disconnected {
        /// С кем.
        ident: IdentHash,
    },
    /// Собеседник сообщил, каким видит наш внешний адрес
    /// (i2pd `Transports::HandleAddress` → `RouterContext::UpdateAddress`).
    ///
    /// Что с этим делать (публиковать ли адрес) решает [`RouterPolicy`]:
    /// пул только сообщает наблюдение.
    ExternalAddress {
        /// Наш адрес, каким его видит собеседник.
        addr: SocketAddr,
        /// Через какую сессию узнали.
        from: Option<IdentHash>,
    },
    /// `PeerTest` завершён: Charlie прислал msg 7 и сообщил наш endpoint.
    PeerTestResult {
        /// Боб, через которого шёл тест.
        bob: IdentHash,
        /// Charlie (если известен).
        charlie: Option<IdentHash>,
        /// Наш endpoint по мнению Charlie.
        addr: Option<SocketAddr>,
    },
}

// --- трейт транспорта ----------------------------------------------------

/// Транспорт, через который роутер говорит с другими роутерами.
///
/// Реализации: [`Ssu2Pool`] и [`Ntcp2Transport`] (NTCP2). Роутер держит
/// транспорты за `Arc<dyn TransportPool>`, `next_event` у каждого
/// вызывается ровно одной pump-таской.
///
/// # Errors
///
/// Ошибки транспорта не фатальны для роутера: `send_to`/`dial`
/// возвращают их вызывающему, а ошибка `next_event` означает, что
/// транспорт больше не работает (пул остановлен) — pump-таска сообщит
/// об этом роутеру.
// Тела по умолчанию `self` не используют — это нормально для
// политик-заглушек.
#[allow(clippy::unused_self)]
pub trait TransportPool: Send + Sync {
    /// Тип транспорта.
    fn kind(&self) -> TransportKind;

    /// Начинает соединение с роутером по его `RouterInfo`.
    ///
    /// `addr` — замена транспортного адреса (`None` — идти по
    /// опубликованному в `RouterInfo`); нужен для тестов на localhost.
    /// Возвращается сразу после отправки первого пакета: о готовности
    /// сообщит [`TransportEvent::Established`].
    fn connect<'a>(
        &'a self,
        remote_ri_bytes: &'a [u8],
        addr: Option<SocketAddr>,
    ) -> BoxFuture<'a, Result<IdentHash>>;

    /// Отправляет I2NP-сообщение собеседнику.
    fn send_to<'a>(
        &'a self,
        ident: &'a IdentHash,
        message: I2npMessage,
    ) -> BoxFuture<'a, Result<()>>;

    /// Завершает соединение. `false` — сессии не было.
    fn close<'a>(&'a self, ident: &'a IdentHash) -> BoxFuture<'a, Result<bool>>;

    /// Ждёт следующего события. Ровно один потребитель на транспорт.
    fn next_event(&self) -> BoxFuture<'_, Result<TransportEvent>>;

    /// Идентификаторы известных сессий (в том числе устанавливающихся).
    fn session_idents(&self) -> BoxFuture<'_, Vec<IdentHash>>;

    /// Периодическое обслуживание (уборка мёртвых сессий и т.п.).
    ///
    /// Роутер зовёт это на каждом тике; по умолчанию — ничего.
    fn maintenance(&self) -> BoxFuture<'_, ()> {
        Box::pin(std::future::ready(()))
    }

    /// Передаёт пулу общий netDb.
    ///
    /// Транспортам он нужен, чтобы класть чужой `RouterInfo` из
    /// `SessionConfirmed` синхронно с решением о сессии — как
    /// `netdb.AddRouterInfo` в i2pd (`NTCP2.cpp:1078`, `SSU2Session.cpp:1393`).
    /// По умолчанию — ничего: транспорт может не иметь доступа к netDb.
    fn attach_netdb(&self, _netdb: Arc<NetDb>) {}
}

// Явное `Ssu2Pool::…` — чтобы вызывались собственные методы пула, а не
// методы трейта с теми же именами (`connect`, `close`, `next_event`,
// `send_to`, `session_idents`): иначе `Self::connect` внутри
// `impl TransportPool for Ssu2Pool` рискует стать рекурсией.
#[allow(clippy::use_self)]
impl TransportPool for Ssu2Pool {
    fn kind(&self) -> TransportKind {
        TransportKind::Ssu2
    }

    fn connect<'a>(
        &'a self,
        remote_ri_bytes: &'a [u8],
        addr: Option<SocketAddr>,
    ) -> BoxFuture<'a, Result<IdentHash>> {
        Box::pin(async move {
            match addr {
                Some(addr) => Ssu2Pool::connect_to(self, remote_ri_bytes, addr).await,
                None => Ssu2Pool::connect(self, remote_ri_bytes).await,
            }
        })
    }

    fn send_to<'a>(
        &'a self,
        ident: &'a IdentHash,
        message: I2npMessage,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move { Ssu2Pool::send_to(self, ident, message).await })
    }

    fn close<'a>(&'a self, ident: &'a IdentHash) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move { Ssu2Pool::close(self, ident).await })
    }

    fn next_event(&self) -> BoxFuture<'_, Result<TransportEvent>> {
        Box::pin(async move {
            let event = Ssu2Pool::next_event(self).await?;
            Ok(match event {
                Ssu2Event::Established { ident, incoming } => {
                    TransportEvent::Established { ident, incoming }
                }
                Ssu2Event::Message { from, message } => TransportEvent::Message { from, message },
                Ssu2Event::RouterInfo { from, ri_bytes } => {
                    TransportEvent::RouterInfo { from, ri_bytes }
                }
                Ssu2Event::Disconnected { ident } => TransportEvent::Disconnected { ident },
                Ssu2Event::ExternalAddress { addr, from } => {
                    TransportEvent::ExternalAddress { addr, from }
                }
                Ssu2Event::PeerTestResult { bob, charlie, addr } => {
                    TransportEvent::PeerTestResult { bob, charlie, addr }
                }
            })
        })
    }

    fn session_idents(&self) -> BoxFuture<'_, Vec<IdentHash>> {
        Box::pin(async move { Ssu2Pool::session_idents(self).await.unwrap_or_default() })
    }

    fn attach_netdb(&self, netdb: Arc<NetDb>) {
        Ssu2Pool::attach_netdb(self, netdb);
    }
}

/// Адаптер [`Ntcp2Pool`] под трейт [`TransportPool`].
///
/// # Почему обёртка, а не `impl TransportPool for Ntcp2Pool`
///
/// Пул NTCP2 владеет и локальной идентичностью ([`Ntcp2Local`]), и
/// приёмом ([`Ntcp2Pool::listen`]) — это данные уровня роутера
/// (`RouterContext` в i2pd: `m_NTCP2Keys` и слушающий сокет). Адаптер
/// держит только пул и переводит [`PoolEvent`] в [`TransportEvent`],
/// добавляя то, чего у пула нет.
///
/// Свой `RouterInfo` в пуле надо обновлять после
/// [`RouterContext::rebuild_own_ri`] — для этого [`Self::set_router_info`];
/// i2pd шлёт свежий RI в `SessionConfirmed` и повторяет его раз в 25 минут
/// (`NTCP2Session::SendLocalRouterInfo`).
pub struct Ntcp2Transport {
    pool: Ntcp2Pool,
}

impl Ntcp2Transport {
    /// Создаёт адаптер с пустым пулом и **без** локального конфига.
    ///
    /// `connect` будет возвращать [`I2PError::Unsupported`]; приём и
    /// отправка по уже существующим сессиям работают.
    #[must_use]
    pub fn new() -> Self {
        Self {
            pool: Ntcp2Pool::new(),
        }
    }

    /// Создаёт адаптер с локальным конфигом — исходящие соединения
    /// разрешены.
    #[must_use]
    pub fn with_local(local: Ntcp2Local) -> Self {
        let transport = Self::new();
        transport.pool.set_local(Arc::new(local));
        transport
    }

    /// То же, что [`Self::with_local`], но с общим списком банов: i2pd
    /// держит один `m_BanList` на все транспорты
    /// (`libi2pd/Transports.h`), так что адрес, забаненный в SSU2, не
    /// принимается и по NTCP2.
    #[must_use]
    pub fn with_local_and_ban(local: Ntcp2Local, ban: Arc<BanList>) -> Self {
        let transport = Self {
            pool: Ntcp2Pool::with_ban(ban),
        };
        transport.set_local(local);
        transport
    }

    /// Задаёт (или заменяет) локальный конфиг.
    pub fn set_local(&self, local: Ntcp2Local) {
        self.pool.set_local(Arc::new(local));
    }

    /// Обновляет свой `RouterInfo` в пуле.
    ///
    /// `false` — локального конфига нет (адаптер создан через
    /// [`Self::new`]); обновлять нечего.
    pub fn set_router_info(&self, ri_bytes: Vec<u8>) -> bool {
        let known = self.pool.local().is_some();
        if known {
            self.pool.set_router_info(ri_bytes);
        }
        known
    }

    /// Поднимает приём входящих NTCP2-соединений на `listener`.
    ///
    /// # Errors
    ///
    /// См. [`Ntcp2Pool::listen`]: нет локального конфига или приём уже
    /// поднят.
    pub fn listen(&self, listener: TcpListener) -> Result<()> {
        self.pool.listen(listener)
    }

    /// Доступ к пулу (например, для `connect_to` с явным адресом).
    #[must_use]
    pub const fn pool(&self) -> &Ntcp2Pool {
        &self.pool
    }
}

impl Default for Ntcp2Transport {
    fn default() -> Self {
        Self::new()
    }
}

impl TransportPool for Ntcp2Transport {
    fn kind(&self) -> TransportKind {
        TransportKind::Ntcp2
    }

    /// Исходящее соединение: `Ntcp2Pool::connect_to`, если адрес задан
    /// явно, иначе — адрес из `RouterInfo`.
    fn connect<'a>(
        &'a self,
        remote_ri_bytes: &'a [u8],
        addr: Option<SocketAddr>,
    ) -> BoxFuture<'a, Result<IdentHash>> {
        Box::pin(async move {
            match addr {
                Some(addr) => Ntcp2Pool::connect_to(&self.pool, remote_ri_bytes, addr).await,
                None => Ntcp2Pool::connect(&self.pool, remote_ri_bytes).await,
            }
        })
    }

    fn send_to<'a>(
        &'a self,
        ident: &'a IdentHash,
        message: I2npMessage,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move { Ntcp2Pool::send_to(&self.pool, ident, message).await })
    }

    fn close<'a>(&'a self, ident: &'a IdentHash) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move { Ok(Ntcp2Pool::remove_session(&self.pool, ident).await) })
    }

    fn attach_netdb(&self, netdb: Arc<NetDb>) {
        self.pool.attach_netdb(netdb);
    }

    fn next_event(&self) -> BoxFuture<'_, Result<TransportEvent>> {
        Box::pin(async move {
            let event = Ntcp2Pool::next_event(&self.pool).await?;
            Ok(match event {
                PoolEvent::Established { ident, incoming } => {
                    TransportEvent::Established { ident, incoming }
                }
                PoolEvent::Message { from, message } => TransportEvent::Message { from, message },
                PoolEvent::RouterInfo { from, ri_bytes } => {
                    TransportEvent::RouterInfo { from, ri_bytes }
                }
                PoolEvent::Disconnected { ident } => TransportEvent::Disconnected { ident },
            })
        })
    }

    fn session_idents(&self) -> BoxFuture<'_, Vec<IdentHash>> {
        Box::pin(async move { Ntcp2Pool::session_idents(&self.pool).await })
    }

    fn maintenance(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move { Ntcp2Pool::cleanup_dead(&self.pool).await })
    }
}

// --- часы ----------------------------------------------------------------

/// Источник времени.
///
/// Отдельный трейт, потому что тесты должны управлять временем
/// (публикация `RouterInfo`, таймауты запросов).
pub trait Clock: Send + Sync {
    /// Миллисекунды с epoch.
    fn now_ms(&self) -> u64;

    /// Секунды с epoch.
    #[must_use]
    fn now_secs(&self) -> u64 {
        self.now_ms() / 1000
    }

    /// Монотонные миллисекунды (i2pd `GetMonotonicMilliseconds`).
    ///
    /// Нужны там, где i2pd меряет интервалы по `steady_clock`:
    /// троттлинг build-сообщений (`I2NPProtocol.cpp:542`) не должен
    /// ломаться при переводе системных часов.
    #[must_use]
    fn now_monotonic_ms(&self) -> u64 {
        crate::timestamp::monotonic_ms()
    }
}

/// Системные часы.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }
}

// --- политика ------------------------------------------------------------

/// Решения роутера, которые зависят от конфигурации и от сети.
///
/// Всё, что «по-разному» — интервалы, кому публиковать свой `RouterInfo`,
/// отвечать ли на `DatabaseLookup` — собрано здесь, чтобы [`Router`]
/// оставался механикой. Значения по умолчанию повторяют i2pd
/// (реализация [`I2pdRouterPolicy`] их не меняет).
#[allow(clippy::unused_self)]
pub trait RouterPolicy: Send + Sync {
    /// Период тика роутера (запросы netDb, публикация RI, обслуживание).
    fn tick_interval(&self) -> Duration {
        Duration::from_millis(TICK_INTERVAL_MS)
    }

    /// Разброс периода тика.
    ///
    /// i2pd: `MANAGE_REQUESTS_INTERVAL_VARIANCE` (`NetDbRequests.h:28`).
    /// Ноль — тик строго по [`Self::tick_interval`]; так делают тесты.
    fn tick_interval_variance(&self) -> Duration {
        Duration::from_millis(TICK_INTERVAL_VARIANCE_MS)
    }

    /// Первая публикация своего `RouterInfo` после старта.
    fn initial_ri_publish_interval(&self) -> Duration {
        Duration::from_secs(INITIAL_RI_PUBLISH_INTERVAL_SECS)
    }

    /// Периодичность публикации своего `RouterInfo`.
    fn ri_publish_interval(&self) -> Duration {
        Duration::from_secs(RI_PUBLISH_INTERVAL_SECS)
    }

    /// Разброс периодичности публикации своего `RouterInfo`.
    ///
    /// i2pd: `ROUTER_INFO_PUBLISH_INTERVAL_VARIANCE` (`RouterContext.h:37`).
    /// Ноль — публикация строго по [`Self::ri_publish_interval`]; так
    /// делают тесты, иначе плановая публикация непредсказуема.
    fn ri_publish_interval_variance(&self) -> Duration {
        Duration::from_secs(RI_PUBLISH_INTERVAL_VARIANCE_SECS)
    }

    /// Случайная добавка из `[0, variance)` к периодической задержке.
    ///
    /// Общий шов для тика и публикации RI: i2pd и там, и там делает
    /// `INTERVAL + rng() % VARIANCE` (`NetDbRequests.cpp:337`,
    /// `RouterContext.cpp:1467`). Нужен тестам — с настоящим ГСЧ
    /// «событие через N мс» не проверить.
    fn jitter(&self, variance: Duration) -> Duration {
        let secs = variance.as_secs();
        let nanos = variance.subsec_nanos();
        if secs == 0 && nanos == 0 {
            return Duration::ZERO;
        }
        let max = u64::from(nanos) + secs.saturating_mul(1_000_000_000);
        Duration::from_nanos(rand::random::<u64>() % max.max(1))
    }

    /// Сколько ждать `DeliveryStatus` на публикацию своего `RouterInfo`.
    ///
    /// i2pd возвращает это значение из `RouterContext::Publish` и
    /// ставит на него таймер переотправки.
    fn ri_publish_confirmation_timeout(&self) -> Duration {
        Duration::from_millis(RI_PUBLISH_CONFIRMATION_TIMEOUT_MS)
    }

    /// `reply_token` для публикации своего `RouterInfo`.
    ///
    /// i2pd берёт случайные 4 байта (`RAND_bytes` в
    /// `RouterContext::Publish`); шов нужен, чтобы тесты
    /// воспроизводили подтверждение без гонки за случайность.
    fn ri_publish_reply_token(&self) -> u32 {
        rand::random()
    }

    /// Каким транспортом идти к роутеру с таким `RouterInfo`.
    ///
    /// По умолчанию: SSU2, если он есть в `RouterInfo`, иначе NTCP2
    /// (как i2pd в `Transports::SendMessage`, где SSU2 в приоритете).
    fn dial_transport(&self, remote_ri: &FullRouterInfo) -> TransportKind {
        let addresses = &remote_ri.body().addresses;
        if addresses.iter().any(I2PAddress::is_ssu2) {
            TransportKind::Ssu2
        } else {
            TransportKind::Ntcp2
        }
    }

    /// Отвечаем ли на входящий `DatabaseLookup`.
    ///
    /// i2pd: на запрос отвечает флудфилл (`i2p::context.IsFloodfill ()`).
    /// Флаг живёт в конфигурации ([`RouterConfig::is_floodfill`]), а не
    /// в caps своего RI: в caps `f` попадает только при сборке RI.
    fn answer_database_lookup(&self, ctx: &RouterContext) -> bool {
        ctx.config().is_floodfill()
    }

    /// Кому публиковать свой `RouterInfo`.
    ///
    /// По умолчанию — ближайшие к нам флудфиллы, кроме уже
    /// опрошенных (`excluded`): i2pd `RouterContext::Publish` вызывает
    /// `NetDb::GetClosestFloodfill (ident, m_PublishExcluded)`, чтобы
    /// неподтверждённая публикация уходила следующему. Пустой
    /// результат означает «публиковать некому» (роутер попробует на
    /// следующем тике).
    fn ri_publish_targets(
        &self,
        ctx: &RouterContext,
        limit: usize,
        excluded: &HashSet<IdentHash>,
    ) -> Vec<IdentHash> {
        ctx.netdb()
            .closest_floodfills_excluding(ctx.own_ident_hash(), limit, excluded)
            .into_iter()
            .map(|ri| *ri.ident_hash())
            .collect()
    }

    /// Просить ли `RouterInfo` у роутеров из `DatabaseSearchReply`.
    fn request_from_search_reply(&self) -> bool {
        true
    }

    /// Интервал исходящих exploratory-запросов.
    ///
    /// i2pd: `EXPLORATORY_REQUEST_INTERVAL` (`NetDbRequests.h:32`).
    fn exploratory_interval(&self) -> Duration {
        Duration::from_secs(EXPLORATORY_REQUEST_INTERVAL_SECS)
    }

    /// Разброс интервала exploratory-запросов.
    ///
    /// i2pd: `EXPLORATORY_REQUEST_INTERVAL_VARIANCE` (`NetDbRequests.h:33`).
    fn exploratory_interval_variance(&self) -> Duration {
        Duration::from_secs(EXPLORATORY_REQUEST_INTERVAL_VARIANCE_SECS)
    }

    /// Как часто обновлённые профили пиров пишутся на диск.
    ///
    /// i2pd: `PEER_PROFILE_AUTOCLEAN_TIMEOUT` (`Profiling.h:43`).
    fn profile_persist_interval(&self) -> Duration {
        Duration::from_secs(PROFILE_PERSIST_INTERVAL_SECS)
    }

    /// Разброс интервала записи профилей.
    ///
    /// i2pd: `PEER_PROFILE_AUTOCLEAN_VARIANCE` (`Profiling.h:44`).
    fn profile_persist_interval_variance(&self) -> Duration {
        Duration::from_secs(PROFILE_PERSIST_VARIANCE_SECS)
    }

    /// Как часто удаляются устаревшие профили
    /// (`DeleteObsoleteProfiles`).
    ///
    /// i2pd: `PEER_PROFILE_OBSOLETE_PROFILES_CLEAN_TIMEOUT`
    /// (`Profiling.h:45`).
    fn profile_obsolete_interval(&self) -> Duration {
        Duration::from_secs(PROFILE_OBSOLETE_INTERVAL_SECS)
    }

    /// Разброс интервала удаления профилей.
    ///
    /// i2pd: `PEER_PROFILE_OBSOLETE_PROFILES_CLEAN_VARIANCE`
    /// (`Profiling.h:46`).
    fn profile_obsolete_interval_variance(&self) -> Duration {
        Duration::from_secs(PROFILE_OBSOLETE_VARIANCE_SECS)
    }

    /// `target`'ы для одной пачки exploratory-запросов.
    ///
    /// i2pd берёт `RAND_bytes` (`NetDbRequests::Explore`,
    /// `NetDbRequests.cpp:487`). Шов нужен тестам: с настоящим ГСЧ
    /// нельзя проверить, что ушло ровно `count` запросов с разными
    /// ключами.
    fn exploratory_targets(&self, count: usize) -> Vec<IdentHash> {
        (0..count)
            .map(|_| IdentHash::from_array(rand::random()))
            .collect()
    }
}

/// Политика по умолчанию — значения i2pd.
#[derive(Debug, Clone, Copy, Default)]
pub struct I2pdRouterPolicy;

impl RouterPolicy for I2pdRouterPolicy {}

// --- наблюдатель ---------------------------------------------------------

/// Наблюдения наружу: логи в своём формате, UI, тесты.
///
/// Методы вызываются после обработки события; состояние роутера в этот
/// момент уже обновлено. Все методы по умолчанию ничего не делают: то,
/// что нужно для отладки, уже пишется через `tracing`.
///
/// `Sync` — потому что [`Router`] держит наблюдателя и обязан сам быть
/// `Sync` (иначе futures роутера не `Send`, и его нельзя запускать в
/// `tokio::spawn`).
#[allow(clippy::unused_self)]
pub trait RouterObserver: Send + Sync {
    /// Любое событие транспорта.
    fn on_transport_event(&mut self, kind: TransportKind, event: &TransportEvent);

    /// Результат входящего `RouterInfo` (`DatabaseStore` или событие
    /// транспорта).
    fn on_store(&mut self, handling: &StoreHandling);

    /// Сообщение, которое роутер не обработал (нет слоя туннелей и т.п.).
    fn on_unhandled_message(&mut self, from: &IdentHash, message: &I2npMessage);
}

/// Наблюдатель-заглушка.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopObserver;

impl RouterObserver for NoopObserver {
    fn on_transport_event(&mut self, _kind: TransportKind, _event: &TransportEvent) {}

    fn on_store(&mut self, _handling: &StoreHandling) {}

    fn on_unhandled_message(&mut self, _from: &IdentHash, _message: &I2npMessage) {}
}

// --- внутренний канал ----------------------------------------------------

/// Событие в общий канал «транспорты → роутер».
#[derive(Debug)]
enum RouterEvent {
    /// Событие транспорта.
    Transport {
        /// От какого транспорта.
        kind: TransportKind,
        /// Что случилось.
        event: TransportEvent,
    },
    /// Транспорт больше не отдаёт события.
    Closed {
        /// Какой транспорт.
        kind: TransportKind,
        /// Причина (текст ошибки).
        reason: String,
    },
}

/// Ждёт команду приложения; без канала — вечно.
///
/// `select!` не умеет «выключенную» ветку иначе, чем через future,
/// который никогда не завершается.
async fn next_command(commands: Option<&mut mpsc::UnboundedReceiver<Command>>) -> Option<Command> {
    match commands {
        Some(receiver) => receiver.recv().await,
        None => std::future::pending().await,
    }
}

/// Перекачивает события транспорта в общий канал роутера.
///
/// Пока задача жива, у транспорта ровно один потребитель `next_event` —
/// так же, как в i2pd события сессий попадают в общий `m_Service`.
async fn pump(transport: Arc<dyn TransportPool>, tx: mpsc::Sender<RouterEvent>) {
    let kind = transport.kind();
    loop {
        match transport.next_event().await {
            Ok(event) => {
                if tx
                    .send(RouterEvent::Transport { kind, event })
                    .await
                    .is_err()
                {
                    return; // роутер закрылся
                }
            }
            Err(error) => {
                warn!(transport = %kind, %error, "router: транспорт перестал отдавать события");
                let _ = tx
                    .send(RouterEvent::Closed {
                        kind,
                        reason: error.to_string(),
                    })
                    .await;
                return;
            }
        }
    }
}

// --- роутер --------------------------------------------------------------

/// Объединённый роутер.
///
/// Собирается из [`RouterContext`] и транспортов:
///
/// ```no_run
/// # use std::sync::Arc;
/// # use uu_i2p::{Router, RouterContext, Ssu2Local, Ssu2Pool};
/// # async fn demo(local: Ssu2Local, context: RouterContext) -> uu_i2p::Result<()> {
/// let pool = Arc::new(Ssu2Pool::bind("0.0.0.0:0".parse().unwrap(), local).await?);
/// let mut router = Router::new(context);
/// router.attach(pool)?;
/// router.run_until(async {
///     let _ = tokio::signal::ctrl_c().await;
/// }).await
/// # }
/// ```
pub struct Router {
    context: RouterContext,
    clock: Box<dyn Clock>,
    policy: Box<dyn RouterPolicy>,
    observer: Box<dyn RouterObserver>,
    /// Подключённые транспорты, в порядке [`Router::attach`].
    transports: Vec<Arc<dyn TransportPool>>,
    /// Через какой транспорт говорить с пиром: сессия установленная или
    /// устанавливающаяся. Заполняется на `dial`/`Established`,
    /// очищается на `Disconnected`/обрыве транспорта.
    sessions: HashMap<IdentHash, TransportKind>,
    /// Канал событий от pump-тасок (берётся на время `run_until`).
    events_tx: mpsc::Sender<RouterEvent>,
    events_rx: Option<mpsc::Receiver<RouterEvent>>,
    /// Задачи-насосы; прерываются при drop роутера.
    pumps: Vec<JoinHandle<()>>,
    /// Завершившихся транспортов (для выхода из `run_until`).
    closed: usize,
    /// Время последней публикации своего `RouterInfo`.
    last_ri_publish_ms: u64,
    /// Случайная добавка к обычному интервалу публикации.
    ///
    /// Пересчитывается из [`RouterPolicy::ri_publish_jitter`] при каждой
    /// успешной публикации и при подтверждении `DeliveryStatus` — как в
    /// i2pd, где `SchedulePublish` каждый раз тянет новый `GetRng()`.
    ri_publish_jitter_ms: u64,
    /// Публиковали ли уже хоть раз (выбор интервала).
    published_ri: bool,
    /// `reply_token` последней неподтверждённой публикации; `0` —
    /// ожидания нет.
    publish_reply_token: u32,
    /// Когда переотправлять публикацию, если `DeliveryStatus` не пришёл.
    publish_deadline_ms: Option<u64>,
    /// Флудфиллы, которым уже отправляли RI и подтверждение не пришло.
    publish_excluded: HashSet<IdentHash>,
    /// Счётчики троттлинга входящих `*TunnelBuild` по сессиям.
    ///
    /// i2pd держит `I2NPMessagesHandler` полем сессии
    /// (`NTCP2.h:248`, `SSU2Session.h:405`); у нас сессии живут в пулах,
    /// а обработка I2NP — здесь, поэтому счётчик привязан к паре
    /// «транспорт + ident» собеседника (NTCP2 и SSU2 — разные сессии) и
    /// сбрасывается при новом `Established`.
    tunnel_build_throttle: HashMap<(MessageSource, IdentHash), TunnelBuildThrottle>,
    /// Когда пора слать следующую пачку exploratory-запросов.
    ///
    /// i2pd держит для этого отдельный `m_ExploratoryTimer`
    /// (`NetDbRequests::ScheduleExploratory`, `NetDbRequests.cpp:522`).
    /// Срок пересчитывается после каждой пачки (свежий разброс).
    next_exploratory_ms: u64,
    /// Хранилище netDb на диске (`persist.netdbinterval` в i2pd).
    ///
    /// `None` — не сохраняем (тесты и роутер без `datadir`).
    netdb_store: Option<Box<NetDbStore>>,
    /// Как часто [`NetDbStore::sync`] (`persist.netdbinterval`).
    netdb_persist_interval: Duration,
    /// Когда следующий [`NetDbStore::sync`].
    next_netdb_persist_ms: u64,
    /// Когда писать обновившиеся профили пиров (`PersistProfiles`).
    ///
    /// Отдельный таймер: i2pd зовёт `PersistProfiles` раз в
    /// [`PROFILE_PERSIST_INTERVAL_SECS`] плюс разброс, а не на каждом
    /// `persist.netdbinterval` (`NetDb.cpp:175-192`).
    next_profile_persist_ms: u64,
    /// Когда удалять устаревшие профили (`DeleteObsoleteProfiles`).
    next_profile_obsolete_ms: u64,
    /// Момент создания роутера для `RouterContext::GetUptime`.
    ///
    /// i2pd считает uptime от `m_StartupTime` до истечения RI
    /// (`NetDb.cpp:655`).
    started_ms: u64,
}

impl Router {
    /// Создаёт роутер: системные часы, политика i2pd, без наблюдателя.
    #[must_use]
    pub fn new(context: RouterContext) -> Self {
        let (events_tx, events_rx) = mpsc::channel(EVENT_QUEUE);
        let clock: Box<dyn Clock> = Box::new(SystemClock);
        let last_ri_publish_ms = clock.now_ms();
        let next_exploratory_ms = last_ri_publish_ms.saturating_add(duration_ms(
            Duration::from_secs(EXPLORATORY_REQUEST_INTERVAL_SECS),
        ));
        let policy = I2pdRouterPolicy;
        let next_profile_persist_ms = last_ri_publish_ms.saturating_add(duration_ms(
            policy
                .profile_persist_interval()
                .saturating_add(policy.jitter(policy.profile_persist_interval_variance())),
        ));
        let next_profile_obsolete_ms = last_ri_publish_ms.saturating_add(duration_ms(
            policy
                .profile_obsolete_interval()
                .saturating_add(policy.jitter(policy.profile_obsolete_interval_variance())),
        ));
        Self {
            context,
            clock,
            policy: Box::new(policy),
            observer: Box::new(NoopObserver),
            transports: Vec::new(),
            sessions: HashMap::new(),
            events_tx,
            events_rx: Some(events_rx),
            pumps: Vec::new(),
            closed: 0,
            last_ri_publish_ms,
            ri_publish_jitter_ms: 0,
            published_ri: false,
            publish_reply_token: 0,
            publish_deadline_ms: None,
            publish_excluded: HashSet::new(),
            tunnel_build_throttle: HashMap::new(),
            next_exploratory_ms,
            netdb_store: None,
            netdb_persist_interval: NETDB_MIN_PERSIST_INTERVAL,
            next_netdb_persist_ms: 0,
            next_profile_persist_ms,
            next_profile_obsolete_ms,
            started_ms: last_ri_publish_ms,
        }
    }

    /// Включает сохранение netDb на диск.
    ///
    /// Загрузка — до [`Self::new`] ([`NetDbStore::load_into`] в
    /// [`crate::RouterContext::netdb_mut`]); здесь только запись по
    /// тику раз в `interval` (`persist.netdbinterval`, 15..1800 с —
    /// clamp в конфиге, как `NetDb::Start`) и финальная
    /// синхронизация при остановке.
    #[must_use]
    pub fn with_netdb_store(mut self, store: NetDbStore, interval: Duration) -> Self {
        self.netdb_store = Some(Box::new(store));
        self.netdb_persist_interval = interval;
        self.next_netdb_persist_ms = self.clock.now_ms();
        self
    }

    /// Заменяет часы (для тестов).
    #[must_use]
    pub fn with_clock(mut self, clock: Box<dyn Clock>) -> Self {
        self.last_ri_publish_ms = clock.now_ms();
        // Первый exploratory-запрос — через интервал от «сейчас»
        // (i2pd `NetDbRequests::Start`, `NetDbRequests.cpp:126`).
        self.next_exploratory_ms = clock
            .now_ms()
            .saturating_add(duration_ms(self.policy.exploratory_interval()));
        self.clock = clock;
        self.started_ms = self.clock.now_ms();
        // `RouterContext::GetUptime` должен считать от тех же часов:
        // от него зависит `checkIsReal` при выборе хопов.
        self.context.set_started_ms(self.started_ms);
        self.schedule_profile_timers();
        self
    }

    /// Заменяет политику.
    #[must_use]
    pub fn with_policy(mut self, policy: Box<dyn RouterPolicy>) -> Self {
        self.policy = policy;
        self.next_exploratory_ms = self
            .clock
            .now_ms()
            .saturating_add(duration_ms(self.policy.exploratory_interval()));
        self.schedule_profile_timers();
        self
    }

    /// Ставит таймеры профилей на `интервал + jitter` от текущих
    /// часов (`NetDb.cpp:175-212`).
    ///
    /// i2pd заводит `lastProfilesCleanup`/`lastObsoleteProfilesCleanup`
    /// от монотонного времени старта и добавляет
    /// `rng() % VARIANCE`, чтобы роутеры не чистили профили синхронно.
    fn schedule_profile_timers(&mut self) {
        let now_ms = self.clock.now_ms();
        let persist = self.policy.profile_persist_interval().saturating_add(
            self.policy
                .jitter(self.policy.profile_persist_interval_variance()),
        );
        self.next_profile_persist_ms = now_ms.saturating_add(duration_ms(persist));
        let obsolete = self.policy.profile_obsolete_interval().saturating_add(
            self.policy
                .jitter(self.policy.profile_obsolete_interval_variance()),
        );
        self.next_profile_obsolete_ms = now_ms.saturating_add(duration_ms(obsolete));
    }

    /// Заменяет наблюдателя.
    #[must_use]
    pub fn with_observer(mut self, observer: Box<dyn RouterObserver>) -> Self {
        self.observer = observer;
        self
    }

    /// Состояние роутера.
    #[must_use]
    pub const fn context(&self) -> &RouterContext {
        &self.context
    }

    /// Состояние роутера (изменяемое).
    pub const fn context_mut(&mut self) -> &mut RouterContext {
        &mut self.context
    }

    /// Подключает транспорт и запускает pump-таску.
    ///
    /// Требует tokio-runtime (внутри `tokio::spawn`).
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`] — транспорт такого типа уже подключён
    /// (в i2pd на каждый транспорт ровно один пул).
    pub fn attach(&mut self, transport: Arc<dyn TransportPool>) -> Result<()> {
        let kind = transport.kind();
        if self.transport(kind).is_some() {
            return Err(I2PError::Malformed(
                "router: транспорт такого типа уже подключён",
            ));
        }
        transport.attach_netdb(self.context.netdb_handle());
        let events_tx = self.events_tx.clone();
        self.pumps
            .push(tokio::spawn(pump(transport.clone(), events_tx)));
        self.transports.push(transport);
        info!(transport = %kind, "router: транспорт подключён");
        Ok(())
    }

    /// Транспорт такого типа, если подключён.
    #[must_use]
    pub fn transport(&self, kind: TransportKind) -> Option<&Arc<dyn TransportPool>> {
        self.transports.iter().find(|t| t.kind() == kind)
    }

    /// Через какой транспорт роутер говорит с `ident`.
    #[must_use]
    pub fn session_transport(&self, ident: &IdentHash) -> Option<TransportKind> {
        self.sessions.get(ident).copied()
    }

    /// Начинает соединение с роутером.
    ///
    /// Транспорт выбирает [`RouterPolicy::dial_transport`], если `kind`
    /// не задан явно. Установленная (или устанавливающаяся) сессия
    /// запоминается, чтобы [`Router::send`] знал, куда идти.
    ///
    /// # Errors
    ///
    /// - ошибки разбора `RouterInfo`;
    /// - [`I2PError::Malformed`] — нужный транспорт не подключён;
    /// - ошибки транспорта.
    pub async fn dial(
        &mut self,
        remote_ri_bytes: &[u8],
        addr: Option<SocketAddr>,
        kind: Option<TransportKind>,
    ) -> Result<IdentHash> {
        let remote_ri = FullRouterInfo::from_buffer(remote_ri_bytes)?;
        let kind = kind.unwrap_or_else(|| self.policy.dial_transport(&remote_ri));
        let transport = Arc::clone(
            self.transport(kind)
                .ok_or(I2PError::Malformed("router: транспорт не подключён"))?,
        );
        let ident = transport.connect(remote_ri_bytes, addr).await?;
        debug!(transport = %kind, peer = %ident.to_base64(), "router: соединение начато");
        self.sessions.insert(ident, kind);
        Ok(ident)
    }

    /// Отправляет I2NP-сообщение, выбирая транспорт по известной сессии.
    ///
    /// Если сессия неизвестна (например, пир сам к нам подключился, а
    /// события `Established` ещё не было) — пробует транспорты по
    /// очереди подключения.
    ///
    /// # Errors
    ///
    /// Ошибка последнего транспорта, если ни один не смог отправить.
    pub async fn send(&self, to: &IdentHash, message: I2npMessage) -> Result<()> {
        if let Some(kind) = self.session_transport(to) {
            return self.send_via(kind, to, message).await;
        }
        if self.transports.is_empty() {
            return Err(I2PError::Malformed("router: нет подключённых транспортов"));
        }
        let mut last_error = None;
        for transport in &self.transports {
            match transport.send_to(to, message.clone()).await {
                Ok(()) => return Ok(()),
                Err(error) => {
                    debug!(transport = %transport.kind(), peer = %to.to_base64(), %error, "router: отправка не удалась");
                    last_error = Some(error);
                }
            }
        }
        Err(last_error.unwrap_or(I2PError::Malformed("router: нет транспортов")))
    }

    /// Отправляет I2NP-сообщение конкретным транспортом.
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`] — транспорт не подключён; иначе ошибки
    /// транспорта.
    pub async fn send_via(
        &self,
        kind: TransportKind,
        to: &IdentHash,
        message: I2npMessage,
    ) -> Result<()> {
        // Только для случая «сессия уже есть» — так этот метод и
        // вызывается. Ответы, которым нужен дозвон по RI
        // (`DeliveryStatus`, `DatabaseLookup`, garlic NSR), идут через
        // [`Self::send_to_peer`] — аналог i2pd
        // `Transports::PostMessages`.
        let transport = Arc::clone(
            self.transport(kind)
                .ok_or(I2PError::Malformed("router: транспорт не подключён"))?,
        );
        transport.send_to(to, message).await
    }

    /// Завершает сессию с собеседником (i2pd `Transports::CloseSession`).
    ///
    /// Закрытие — не «удалить из карты»: транспорт сам скажет
    /// [`TransportEvent::Disconnected`], и только по нему роутер убирает
    /// собеседника (i2pd `Transports::PeerDisconnected`). Так карта
    /// всегда отражает то, что видит транспорт.
    ///
    /// # Errors
    ///
    /// Ошибки транспорта.
    pub async fn close(&self, ident: &IdentHash) -> Result<bool> {
        let Some(kind) = self.session_transport(ident) else {
            return Ok(false);
        };
        let Some(transport) = self.transport(kind) else {
            return Ok(false);
        };
        let closed = transport.close(ident).await?;
        if closed {
            debug!(transport = %kind, peer = %ident.to_base64(), "router: сессия закрыта");
        }
        Ok(closed)
    }

    /// Крутит цикл событий до `shutdown`.
    ///
    /// Тик задаёт [`RouterPolicy::tick_interval`]; он же ведёт
    /// [`Router::tick`]. Цикл завершается, когда попросили `shutdown`
    /// или когда все транспорты перестали отдавать события.
    ///
    /// # Errors
    ///
    /// Только инфраструктурные: цикл уже запущен, канал событий закрыт.
    /// Ошибки обработки **отдельных** сообщений роняют не роутер, а
    /// само сообщение: логируем и живём дальше (в i2pd исключение в
    /// `HandleI2NPMessage` тоже не валит процесс). Иначе одно кривое
    /// garlic-сообщение убивает сессию со всем netDb.
    pub async fn run_until<F>(&mut self, shutdown: F) -> Result<()>
    where
        F: Future<Output = ()> + Send,
    {
        self.run_loop(shutdown, None, None).await
    }

    /// Цикл роутера для [`crate::app::RouterApp`]: тот же `run_until`,
    /// плюс команды приложения (соединения, чтение, запись, закрытие).
    ///
    /// После каждого тика, события транспорта и команды вызывается
    /// [`Self::pump_app`]: отложенные `Connect`/`Read`, приём входящих
    /// потоков и отправка накопленных streaming-пакетов.
    pub(crate) async fn run_with_app<F>(
        &mut self,
        app: AppState,
        commands: mpsc::UnboundedReceiver<Command>,
        shutdown: F,
    ) -> Result<()>
    where
        F: Future<Output = ()> + Send,
    {
        self.run_loop(shutdown, Some(app), Some(commands)).await
    }

    async fn run_loop<F>(
        &mut self,
        shutdown: F,
        mut app: Option<AppState>,
        mut commands: Option<mpsc::UnboundedReceiver<Command>>,
    ) -> Result<()>
    where
        F: Future<Output = ()> + Send,
    {
        let mut events = self
            .events_rx
            .take()
            .ok_or(I2PError::Malformed("router: цикл уже запущен"))?;
        // Период у i2pd — не фиксированный интервал, а `sleep` с новым
        // разбросом на каждый тик (`NetDbRequests::ScheduleManageRequests`),
        // поэтому вместо `tokio::time::interval` — переустанавливаемый
        // `Sleep`. Первый тик — сразу.
        let mut tick_sleep = Box::pin(tokio::time::sleep(Duration::ZERO));

        tokio::pin!(shutdown);
        let result = loop {
            let tick_period = self.next_tick_period();
            tokio::select! {
                () = &mut shutdown => {
                    info!("router: остановка по запросу");
                    break Ok(());
                }
                () = &mut tick_sleep => {
                    if let Err(error) = self.tick().await {
                        warn!(%error, "router: ошибка тика");
                    }
                    tick_sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + tick_period);
                    if let Some(state) = app.as_mut() {
                        self.pump_app(state).await;
                    }
                }
                event = events.recv() => {
                    let Some(event) = event else {
                        info!("router: канал событий закрыт");
                        break Ok(());
                    };
                    if let Err(error) = self.handle_router_event(event).await {
                        warn!(%error, "router: ошибка обработки события");
                    }
                    if let Some(state) = app.as_mut() {
                        self.pump_app(state).await;
                    }
                    if self.all_transports_closed() {
                        info!("router: все транспорты остановлены");
                        break Ok(());
                    }
                }
                command = next_command(commands.as_mut()) => {
                    let Some(command) = command else {
                        // Фасад [`RouterApp`] выброшен: команды больше не
                        // придут, но роутер продолжает работать.
                        commands = None;
                        continue;
                    };
                    let Some(state) = app.as_mut() else {
                        continue;
                    };
                    let control = state.handle_command(
                        command,
                        &mut self.context,
                        self.clock.now_ms(),
                    );
                    self.pump_app(state).await;
                    if control == Control::Stop {
                        info!("router: приложение остановило цикл");
                        break Ok(());
                    }
                }
            }
        };
        self.events_rx = Some(events);
        // Финальная запись: цикл мог остановиться раньше тика.
        self.flush_netdb();
        result
    }

    /// Прокручивает прикладной слой: отложенные `Connect`/`Read`,
    /// входящие потоки и отправку накопленных streaming-пакетов.
    async fn pump_app(&mut self, app: &mut AppState) {
        let now_ms = self.clock.now_ms();
        app.poll_connects(&mut self.context, now_ms);
        let clients = app.take_clients(&mut self.context);
        app.dispatch(clients, &mut self.context);
        app.poll_reads(&mut self.context);
        self.send_stream_packets(now_ms).await;
    }

    /// Все подключённые транспорты завершились?
    #[must_use]
    pub fn all_transports_closed(&self) -> bool {
        !self.transports.is_empty() && self.closed >= self.transports.len()
    }

    /// Начинает клиентский поиск `LeaseSet2` чужого destination'а.
    ///
    /// Тонкая обёртка над [`RouterContext::request_lease_set`]: время
    /// берётся из [`Router::clock`], отправку `DatabaseLookup` делает
    /// ближайший [`Router::tick`] (`send_lease_set_lookups`). Сюда будет
    /// смотреть `tcp_stream(b32)`: перед первым пакетом потокового
    /// соединения нужен `LeaseSet2` получателя.
    pub fn request_lease_set(&mut self, dest: IdentHash) -> RequestOutcome {
        let now_ms = self.clock.now_ms();
        self.context.request_lease_set(dest, now_ms)
    }

    /// Обрабатывает один тик таймеров.
    ///
    /// Ошибки отдельных действий логируются, но не роняют роутер:
    /// недоставленный `DatabaseLookup` — не повод останавливаться
    /// (в i2pd то же самое).
    ///
    /// # Errors
    ///
    /// Сейчас не возвращает ошибок; сигнатура на будущее (появятся
    /// действия, которые должны подниматься наверх).
    pub async fn tick(&mut self) -> Result<()> {
        let now_ms = self.clock.now_ms();

        // i2pd `NetDb::ManageLeaseSets` — по тому же тику, что и
        // публикация RI.
        let expired = self.context.expire_lease_sets(now_ms);
        if expired != 0 {
            debug!(expired, "router: просроченные LeaseSet удалены");
        }

        // `NetDb::SaveUpdated` по `persist.netdbinterval`
        // (`NetDb.cpp:630`): не чаще `NETDB_MIN_PERSIST_INTERVAL`.
        if now_ms >= self.next_netdb_persist_ms {
            self.expire_netdb();
            self.sync_netdb(now_ms);
        }

        // `NetDb::Manage` (`NetDb.cpp:175-212`): профили сохраняются и
        // чистятся по собственным таймерам
        // (`PEER_PROFILE_AUTOCLEAN_TIMEOUT`/`OBSOLETE...`), не по
        // `persist.netdbinterval`.
        if now_ms >= self.next_profile_persist_ms {
            self.persist_profiles(now_ms);
        }
        if now_ms >= self.next_profile_obsolete_ms {
            self.clean_obsolete_profiles(now_ms);
        }

        // i2pd `TransitTunnels::ManageTunnels` (`TransitTunnel.cpp:531`).
        let expired_tunnels = self.context.expire_tunnels(now_ms);
        if !expired_tunnels.is_empty() {
            debug!(
                count = expired_tunnels.len(),
                "router: просроченные туннели удалены"
            );
        }

        // i2pd `Tunnels::ManageTunnels`: истечение/пересоздание своих
        // туннелей и не больше `TUNNEL_POOL_MAX_NUM_BUILD_REQUESTS`
        // запросов на направление за тик (`Tunnel.cpp:216-256`).
        let mut managed = self.context.manage_tunnels(now_ms / 1000, now_ms);
        if !managed.expired.is_empty() {
            debug!(
                count = managed.expired.len(),
                "router: собственные туннели истекли"
            );
        }
        if !managed.failed.is_empty() {
            debug!(
                count = managed.failed.len(),
                "router: туннели провалили TunnelTest и удалены"
            );
        }
        for request in std::mem::take(&mut managed.builds) {
            let first_hop = request.first_hop;
            if let Err(error) = self.send_tunnel_build(request).await {
                warn!(
                    peer = %first_hop.to_base64(),
                    %error,
                    "router: build-запрос не отправлен"
                );
            }
        }
        for transmit in std::mem::take(&mut managed.transmits) {
            let to = transmit.to;
            match self.send_to_peer(&to, transmit.message).await {
                Ok(()) => trace!(tunnel = ?transmit.tunnel, "router: TunnelTest отправлен"),
                Err(error) => warn!(
                    peer = %to.to_base64(),
                    tunnel = ?transmit.tunnel,
                    %error,
                    "router: TunnelTest не отправлен"
                ),
            }
        }

        // `LeaseSetDestination::Publish`: свой `LeaseSet2` через свой
        // исходящий туннель ближайшему флудфиллу. Без включённого
        // destination'а — пусто (роутер сам LS не публикует, как i2pd).
        for transmit in self.context.manage_lease_sets(now_ms) {
            let to = transmit.to;
            match self.send_to_peer(&to, transmit.message).await {
                Ok(()) => trace!(
                    tunnel = ?transmit.tunnel,
                    "router: TunnelData с LeaseSet2 отправлен"
                ),
                Err(error) => warn!(
                    peer = %to.to_base64(),
                    tunnel = ?transmit.tunnel,
                    %error,
                    "router: LeaseSet2 не отправлен"
                ),
            }
        }

        // i2pd `StreamingDestination`: таймеры потоков (ACK, повторы),
        // затем `Stream::SendPackets` — каждый пакет в garlic на
        // получателя и в свой исходящий туннель
        // (`Streaming.cpp:1564-1680`).
        self.send_stream_packets(now_ms).await;

        // `LeaseSetDestination::RequestLeaseSet`: клиентские запросы
        // `LeaseSet2`. Идут после streaming'а, чтобы поиск, начатый в
        // этом же тике, ушёл сразу.
        self.send_lease_set_lookups(now_ms).await;

        // i2pd `NetDbRequests::HandleExploratoryTimer`
        // (`NetDbRequests.cpp:529`): раз в 27-225 с заводим несколько
        // поисков случайных ключей, чтобы флудфиллы рассказали нам о
        // роутерах, которых у нас нет. Запросы заводятся до разноски
        // действий, поэтому уходят в этом же тике.
        if now_ms >= self.next_exploratory_ms {
            self.run_exploratory(now_ms);
        }

        for action in self.context.tick_netdb_requests(now_ms) {
            let to = action.to;
            if let Err(error) = self.send_to_peer(&action.to, action.message).await {
                warn!(peer = %to.to_base64(), %error, "router: DatabaseLookup не отправлен");
            }
        }

        if let Err(error) = self.publish_own_ri_if_due(now_ms).await {
            warn!(%error, "router: публикация своего RouterInfo не удалась");
        }

        for transport in &self.transports {
            transport.maintenance().await;
        }
        Ok(())
    }

    /// Собирает и отправляет накопленные streaming-пакеты.
    ///
    /// `RouterContext::manage_streams` уже завернул их в garlic на
    /// получателя; здесь каждый [`DestinationTransmit`] кладётся в свой
    /// исходящий туннель и уходит первому хопу.
    async fn send_stream_packets(&mut self, now_ms: u64) {
        let transmits = match self.context.manage_streams(now_ms) {
            Ok(transmits) => transmits,
            Err(error) => {
                warn!(%error, "router: streaming-пакеты не собраны");
                return;
            }
        };
        for transmit in transmits {
            let wrapped = match self.context.wrap_destination_transmit(&transmit) {
                Ok(wrapped) => wrapped,
                Err(error) => {
                    warn!(%error, "router: streaming-пакет не обёрнут в туннель");
                    continue;
                }
            };
            for tunnel_transmit in wrapped {
                let to = tunnel_transmit.to;
                match self.send_to_peer(&to, tunnel_transmit.message).await {
                    Ok(()) => trace!(
                        tunnel = ?tunnel_transmit.tunnel,
                        "router: streaming-пакет отправлен"
                    ),
                    Err(error) => warn!(
                        peer = %to.to_base64(),
                        tunnel = ?tunnel_transmit.tunnel,
                        %error,
                        "router: streaming-пакет не отправлен"
                    ),
                }
            }
        }
    }

    /// Отправляет `DatabaseLookup` клиентских запросов `LeaseSet2`.
    ///
    /// [`RouterContext::tick_lease_set_requests`] собирает туннельные
    /// сообщения (i2pd `LeaseSetDestination::SendLeaseSetRequest`), а
    /// транспорт — здесь, как и у streaming-пакетов.
    async fn send_lease_set_lookups(&mut self, now_ms: u64) {
        let transmits = match self.context.tick_lease_set_requests(now_ms) {
            Ok(transmits) => transmits,
            Err(error) => {
                warn!(%error, "router: клиентские запросы LeaseSet не обработаны");
                return;
            }
        };
        for tunnel_transmit in transmits {
            let to = tunnel_transmit.to;
            match self.send_to_peer(&to, tunnel_transmit.message).await {
                Ok(()) => trace!(
                    tunnel = ?tunnel_transmit.tunnel,
                    "router: DatabaseLookup за LeaseSet отправлен"
                ),
                Err(error) => warn!(
                    peer = %to.to_base64(),
                    tunnel = ?tunnel_transmit.tunnel,
                    %error,
                    "router: DatabaseLookup за LeaseSet не отправлен"
                ),
            }
        }
    }

    /// Публикует свой `RouterInfo`, если пришло время.
    ///
    /// Первый интервал — [`RouterPolicy::initial_ri_publish_interval`]
    /// (i2pd `ScheduleInitialPublish`, без разброса), дальше —
    /// [`RouterPolicy::ri_publish_interval`] плюс случайная добавка
    /// [`RouterPolicy::ri_publish_jitter`] из
    /// [`RouterPolicy::ri_publish_interval_variance`] (i2pd
    /// `SchedulePublish`). Добавка пересчитывается при каждой
    /// публикации и при подтверждении `DeliveryStatus`.
    ///
    /// Если предыдущая публикация не подтверждена `DeliveryStatus`,
    /// ждём [`RouterPolicy::ri_publish_confirmation_timeout`] и
    /// переотправляем RI следующему флудфиллу (i2pd
    /// `HandlePublishResendTimer` → `Publish`). Подтверждение
    /// обрабатывает [`Router::handle_delivery_status`]: оно снимает
    /// ожидание и возвращает обычный интервал.
    ///
    /// # Errors
    ///
    /// Ошибки сборки `DatabaseStore`.
    pub async fn publish_own_ri_if_due(&mut self, now_ms: u64) -> Result<usize> {
        if self.publish_reply_token != 0 {
            let deadline = self.publish_deadline_ms.unwrap_or(now_ms);
            if now_ms < deadline {
                return Ok(0);
            }
            debug!(
                token = self.publish_reply_token,
                "router: публикация RouterInfo не подтверждена — пробуем следующий флудфилл"
            );
            self.publish_reply_token = 0;
            self.publish_deadline_ms = None;
            return self.publish_own_ri_at(now_ms).await;
        }
        let interval = if self.published_ri {
            // i2pd `SchedulePublish`: интервал + случайная добавка.
            self.policy
                .ri_publish_interval()
                .saturating_add(Duration::from_millis(self.ri_publish_jitter_ms))
        } else {
            // i2pd `ScheduleInitialPublish`: первая публикация без разброса.
            self.policy.initial_ri_publish_interval()
        };
        let interval_ms = u64::try_from(interval.as_millis()).unwrap_or(u64::MAX);
        if now_ms < self.last_ri_publish_ms.saturating_add(interval_ms) {
            return Ok(0);
        }
        self.publish_own_ri_at(now_ms).await
    }

    /// Публикует свой `RouterInfo` флудфиллам из политики.
    ///
    /// Возвращает число флудфиллов, которым отправка удалась.
    ///
    /// # Errors
    ///
    /// Ошибки сборки `DatabaseStore` (RI не сериализуется).
    pub async fn publish_own_ri(&mut self) -> Result<usize> {
        let now_ms = self.clock.now_ms();
        self.publish_own_ri_at(now_ms).await
    }

    /// Одна попытка публикации: выбор адресатов, `reply_token`, учёт
    /// ожидания подтверждения.
    async fn publish_own_ri_at(&mut self, now_ms: u64) -> Result<usize> {
        // i2pd `HandlePublishTimer` (`RouterContext.cpp:1470`) сначала
        // зовёт `UpdateTimestamp` (`:1127-1132`), и лишь затем
        // публикует. Без этого через `NETDB_MIN_EXPIRATION_TIMEOUT`
        // (90 минут) timestamp нашего RI становится старым для
        // собеседников, и входящие `SessionConfirmed` с нашим RI
        // отвергаются (`NTCP2.cpp:1047-1052`, `SSU2Session.cpp:1355-1360`).
        //
        // У i2pd путь переотправки (`HandlePublishResendTimer` → `Publish`)
        // обновление пропускает, но он всегда идёт через
        // `ROUTER_INFO_CONFIRMATION_TIMEOUT` (1.6 с) после публикации,
        // которая timestamp уже обновила, — результат тот же. Держим
        // обновление здесь, чтобы все пути публикации вели себя
        // одинаково.
        //
        // Проверку `IsReachableBy (eAllTransports)` из
        // `HandleInitialPublishTimer` (`RouterContext.cpp:1443-1457`)
        // отдельно не делаем: у i2pd локально собранный RI считается
        // достижимым по любому добавленному адресу, даже
        // неопубликованному (`RouterInfo::AddNTCP2Address`/
        // `AddSSU2Address`, `RouterInfo.cpp:724-740`, `:823-836`), а
        // `RouterConfigBuilder::build` требует хотя бы один
        // listen-endpoint — значит, адрес в RI есть всегда.
        self.refresh_own_ri_if_due(now_ms)?;
        // i2pd `RouterContext::Publish`: после 15 неподтверждённых
        // попыток список исключённых сбрасывается.
        if self.publish_excluded.len() > RI_PUBLISH_MAX_EXCLUDED {
            warn!(
                excluded = self.publish_excluded.len(),
                "router: публикация RouterInfo не удалась 15 флудфиллам — начинаем заново"
            );
            self.publish_excluded.clear();
        }
        let targets = self.policy.ri_publish_targets(
            &self.context,
            RI_PUBLISH_TARGETS,
            &self.publish_excluded,
        );
        if targets.is_empty() {
            debug!("router: флудфиллов нет — свой RouterInfo не публикуем");
            return Ok(0);
        }
        let token = self.policy.ri_publish_reply_token();
        let store = self
            .context
            .build_own_database_store_with_reply(token, None)?;
        let message = I2npMessage::from_body(I2npBody::DatabaseStore(store))?;
        let mut sent = 0;
        for target in &targets {
            match self.send_to_peer(target, message.clone()).await {
                Ok(()) => {
                    sent += 1;
                    debug!(
                        peer = %target.to_base64(),
                        token,
                        "router: свой RouterInfo опубликован, ждём DeliveryStatus"
                    );
                }
                Err(error) => {
                    warn!(peer = %target.to_base64(), %error, "router: свой RouterInfo не опубликован");
                }
            }
        }
        if sent > 0 {
            let timeout = self.policy.ri_publish_confirmation_timeout();
            let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
            self.publish_excluded.extend(targets);
            self.publish_reply_token = token;
            self.publish_deadline_ms = Some(now_ms.saturating_add(timeout_ms));
            self.last_ri_publish_ms = now_ms;
            self.ri_publish_jitter_ms = self.sample_ri_publish_jitter_ms();
            self.published_ri = true;
        }
        Ok(sent)
    }

    /// Пересобирает собственный `RouterInfo`, если его timestamp старше
    /// [`RI_UPDATE_INTERVAL_SECS`].
    ///
    /// Зеркалит `RouterContext::UpdateTimestamp`
    /// (`RouterContext.cpp:1127-1132`): сравнение строгое
    /// (`ts > last_update + interval`), поэтому на границе окна RI не
    /// пересобирается. У нас `last_update` — timestamp самого RI: обе
    /// величины выставляются из одних часов в
    /// [`RouterContext::rebuild_own_ri_at`].
    fn refresh_own_ri_if_due(&mut self, now_ms: u64) -> Result<()> {
        let interval_ms = RI_UPDATE_INTERVAL_SECS.saturating_mul(1000);
        let timestamp = self.context.own_ri().body().timestamp;
        // `ts > m_LastUpdateTime + ROUTER_INFO_UPDATE_INTERVAL`
        // (`RouterContext.cpp:1129`): сравнение строгое, сложение —
        // по модулю 2^64, как у `uint64_t` в C++.
        if now_ms <= timestamp.wrapping_add(interval_ms) {
            return Ok(());
        }
        let age_s = now_ms.saturating_sub(timestamp) / 1000;
        self.context.rebuild_own_ri_at(now_ms)?;
        debug!(
            age_s,
            timestamp = now_ms,
            "router: timestamp своего RouterInfo обновлён"
        );
        Ok(())
    }

    /// Тянет свежую случайную добавку к интервалу публикации.
    ///
    /// i2pd `SchedulePublish` заново считает `GetRng()() % VARIANCE` при
    /// каждой перепланировке.
    fn sample_ri_publish_jitter_ms(&self) -> u64 {
        let variance = self.policy.ri_publish_interval_variance();
        let jitter = self.policy.jitter(variance);
        u64::try_from(jitter.as_millis()).unwrap_or(u64::MAX)
    }

    /// Период до следующего тика: интервал + свежий разброс.
    ///
    /// i2pd `NetDbRequests::ScheduleManageRequests`
    /// (`NetDbRequests.cpp:335`) считает разброс заново на каждый тик.
    #[must_use]
    pub fn next_tick_period(&self) -> Duration {
        let variance = self.policy.tick_interval_variance();
        self.policy
            .tick_interval()
            .saturating_add(self.policy.jitter(variance))
    }

    /// Интервал до следующей пачки exploratory-запросов при таком
    /// размере netDb.
    ///
    /// i2pd `NetDbRequests::HandleExploratoryTimer`
    /// (`NetDbRequests.cpp:534`):
    ///
    /// - netDb меньше [`EXPLORATORY_SMALL_NETDB_ROUTERS`] —
    ///   `(55 + rng() % 55) / 2` секунд (наполняемся вдвое быстрее);
    /// - иначе — `55 + rng() % 170`.
    #[must_use]
    pub fn next_exploratory_interval(&self, num_routers: usize) -> Duration {
        let base = self.policy.exploratory_interval();
        if num_routers < EXPLORATORY_SMALL_NETDB_ROUTERS {
            base.saturating_add(self.policy.jitter(base)) / 2
        } else {
            base.saturating_add(
                self.policy
                    .jitter(self.policy.exploratory_interval_variance()),
            )
        }
    }

    /// Заводит пачку exploratory-запросов и планирует следующую.
    ///
    /// Порт `NetDbRequests::HandleExploratoryTimer` +
    /// `NetDbRequests::Explore` (`NetDbRequests.cpp:478-551`) без
    /// туннельной ветки: у нас всё идёт напрямую, поэтому запрос уходит
    /// ближайшему флудфиллу тем же `tick_netdb_requests`, что и обычные
    /// поиски.
    fn run_exploratory(&mut self, now_ms: u64) {
        let num_routers = self.context.netdb().len();
        if num_routers == 0 {
            // i2pd `NetDbRequests.cpp:548`: без единого роутера спросить
            // некого — это признак того, что reseed не сработал.
            warn!("router: exploratory-запрос пропущен — netDb пуст (reseed не дал роутеров?)");
        } else {
            let count = exploratory_target_count(num_routers);
            info!(
                count,
                num_routers, "router: exploratory-запросы новых роутеров"
            );
            for target in self.policy.exploratory_targets(count) {
                if !self.context.request_exploratory(target, now_ms) {
                    // i2pd `NetDbRequests.cpp:491-495`: такой поиск уже
                    // активен — новые в этой пачке не заводим.
                    debug!(
                        target = %target.to_base32(),
                        "router: exploratory-цель уже запрошена, пачка прервана"
                    );
                    break;
                }
            }
        }
        self.next_exploratory_ms =
            now_ms.saturating_add(duration_ms(self.next_exploratory_interval(num_routers)));
    }

    /// `DeliveryStatus`: подтверждение публикации своего `RouterInfo`.
    ///
    /// i2pd `RouterContext::PostDeliveryStatusMessage` (`RouterContext.cpp:1327`):
    /// совпал `m_PublishReplyToken` — публикация подтверждена, список
    /// исключённых очищается, следующая плановая публикация — через
    /// [`RouterPolicy::ri_publish_interval`]. Остальные `DeliveryStatus`
    /// (подтверждения destination'ов) нам сейчас не адресованы.
    ///
    /// # Errors
    ///
    /// [`I2PError::InvalidLength`], если body короче 12 байт.
    pub fn handle_delivery_status(&mut self, from: &IdentHash, payload: &[u8]) -> Result<()> {
        let status = DeliveryStatus::from_buffer(payload)?;
        self.confirm_delivery_status(from, status.msg_id);
        Ok(())
    }

    /// Сверяет `msg_id` `DeliveryStatus` с токеном публикации RI.
    ///
    /// Отдельно от [`Self::handle_delivery_status`], потому что тот же
    /// `msg_id` приходит и локальным clove'ом garlic'а — i2pd гонит
    /// clove через `HandleI2NPMessage` и `ProcessDeliveryStatusMessage`
    /// (`RouterContext.cpp:1275`).
    fn confirm_delivery_status(&mut self, from: &IdentHash, msg_id: u32) {
        if self.context.confirm_lease_set_publish(msg_id) {
            info!(
                peer = %from.to_base64(),
                token = msg_id,
                "router: публикация LeaseSet подтверждена"
            );
            return;
        }
        if self.publish_reply_token != 0 && msg_id == self.publish_reply_token {
            info!(
                peer = %from.to_base64(),
                token = self.publish_reply_token,
                "router: публикация своего RouterInfo подтверждена"
            );
            self.publish_excluded.clear();
            self.publish_reply_token = 0;
            self.publish_deadline_ms = None;
            self.last_ri_publish_ms = self.clock.now_ms();
            // i2pd после подтверждения перепланирует публикацию
            // (`SchedulePublish`) — с новым разбросом.
            self.ri_publish_jitter_ms = self.sample_ri_publish_jitter_ms();
            return;
        }
        debug!(
            peer = %from.to_base64(),
            msg_id,
            "router: DeliveryStatus без нашего ожидания (destination-подтверждение?)"
        );
    }

    /// Помечает истёкшие/недостижимые RI по `NetDb::SaveUpdated`
    /// (`NetDb.cpp:639-741`).
    ///
    /// Записи остаются в памяти (как `m_RouterInfos` в i2pd), но
    /// перестают выбираться; [`Self::flush_netdb`] в том же тике
    /// удалит их файлы.
    ///
    /// `is_low_rate` — точная доля успешных сборок туннелей ниже
    /// `limits.zombies` (без пула — начальные 10%, как у i2pd до первой
    /// сборки). Доверенных роутеров нет (`TODO(transports)`), поэтому
    /// множество пустое.
    fn expire_netdb(&self) {
        // Timestamp RI сравнивается с системными часами
        // (`GetMillisecondsSinceEpoch` в `SaveUpdated`), а uptime — с
        // таймером роутера (`RouterContext::GetUptime`, монотонные
        // секунды). В тестах [`Clock`] подменяет монотонный таймер,
        // поэтому `now_ms` берём отдельно.
        let now_ms = crate::timestamp::now_ms();
        let uptime_ms = self.clock.now_ms().saturating_sub(self.started_ms);
        let own = *self.context.own_ident_hash();
        let connected: HashSet<IdentHash> = self.sessions.keys().copied().collect();
        let trusted = HashSet::new();
        let is_floodfill = self.context.own_ri().body().is_floodfill();
        let num_peers = connected.len();
        // `NetDb::SaveUpdated` (`NetDb.cpp:658-660`): `isLowRate` —
        // точная доля успешных сборок ниже `limits.zombies`. Без пула
        // доля равна начальной `TCSR_START_VALUE` (10%), как у i2pd до
        // первой сборки.
        let success_rate = self.context.tunnel_creation_success_rate();
        let is_low_rate = success_rate < self.context.config().zombies();
        let facts = ExpirationFacts {
            now_ms,
            uptime: Duration::from_millis(uptime_ms),
            own: &own,
            is_floodfill,
            num_peers,
            is_low_rate,
            connected: &connected,
            trusted: &trusted,
        };
        let report = self.context.netdb().expire_router_infos(&facts);
        if report.expired != 0 || report.revived != 0 {
            debug!(
                expired = report.expired,
                revived = report.revived,
                unreachable = report.unreachable,
                checked = report.checked,
                "router: netDb: недостижимые RI обновлены"
            );
        }
    }

    /// Пишет обновившиеся профили пиров (`PersistProfiles`,
    /// `Profiling.cpp:349-372`) и планирует следующий раз.
    ///
    /// Без файлового хранилища профилей или при `persist.profiles =
    /// false` [`crate::NetDb::persist_profiles`] ничего не делает, но
    /// таймер всё равно сдвигается — i2pd тоже переставляет
    /// `lastProfilesCleanup`.
    fn persist_profiles(&mut self, now_ms: u64) {
        let report = self.context.netdb().persist_profiles(now_ms / 1000);
        if !report.is_empty() {
            debug!(
                saved = report.saved,
                failed = report.failed,
                removed = report.removed,
                "router: профили пиров сохранены"
            );
        }
        let interval = self.policy.profile_persist_interval().saturating_add(
            self.policy
                .jitter(self.policy.profile_persist_interval_variance()),
        );
        self.next_profile_persist_ms = now_ms.saturating_add(duration_ms(interval));
    }

    /// Удаляет устаревшие профили и их файлы (`DeleteObsoleteProfiles`,
    /// `Profiling.cpp:407-422`) и планирует следующий раз.
    fn clean_obsolete_profiles(&mut self, now_ms: u64) {
        let removed = self.context.netdb().delete_obsolete_profiles(now_ms / 1000);
        if removed != 0 {
            debug!(removed, "router: устаревшие профили пиров удалены");
        }
        let interval = self.policy.profile_obsolete_interval().saturating_add(
            self.policy
                .jitter(self.policy.profile_obsolete_interval_variance()),
        );
        self.next_profile_obsolete_ms = now_ms.saturating_add(duration_ms(interval));
    }

    /// Синхронизирует netDb с диском, если хранилище включено.
    ///
    /// `now_ms` = [`u64::MAX`] — принудительная синхронизация, следующий
    /// срок не сдвигается.
    fn sync_netdb(&mut self, now_ms: u64) {
        let interval_ms =
            u64::try_from(self.netdb_persist_interval.as_millis()).unwrap_or(u64::MAX);
        self.next_netdb_persist_ms = now_ms.saturating_add(interval_ms);
        self.flush_netdb();
    }

    /// Пишет netDb на диск, если хранилище включено.
    fn flush_netdb(&mut self) {
        let Some(store) = self.netdb_store.as_mut() else {
            return;
        };
        let own = *self.context.own_ident_hash();
        let report = store.sync(self.context.netdb(), &own);
        if report.saved != 0 || report.removed != 0 {
            debug!(
                saved = report.saved,
                removed = report.removed,
                "router: netDb сохранён"
            );
        }
    }

    /// Обрабатывает событие одного транспорта.
    ///
    /// # Errors
    ///
    /// Ошибки обработки вложенного сообщения (см.
    /// [`Router::handle_message`]).
    pub async fn handle_event(&mut self, kind: TransportKind, event: TransportEvent) -> Result<()> {
        trace!(transport = %kind, ?event, "router: событие транспорта");
        self.observer.on_transport_event(kind, &event);
        match event {
            TransportEvent::Established { ident, incoming } => {
                self.sessions.insert(ident, kind);
                // Новая сессия — новое окно троттлинга build-сообщений
                // (i2pd создаёт `I2NPMessagesHandler` вместе с сессией).
                self.tunnel_build_throttle
                    .remove(&(MessageSource::Transport(kind), ident));
                // `transports.IsConnected` снимает `m_IsUnreachable`
                // (`NetDb.cpp:724`); ждать `SaveUpdated` незачем.
                // `NetDb::SetUnreachable` заодно обнуляет пометку в
                // профиле (`NetDb.cpp:468-471`).
                let now_s = crate::timestamp::now_s();
                self.context.netdb().set_unreachable(&ident, false, now_s);
                // `Transports.cpp:965-1010`: `RouterProfile::Connected`
                // зовётся для входящей сессии любого транспорта и для
                // исходящей только NTCP2. Успешное исходящее SSU2-соединение
                // может идти через introducer'ы и прямой достижимости не
                // доказывает.
                if incoming || kind == TransportKind::Ntcp2 {
                    self.context
                        .netdb()
                        .update_profile(&ident, now_s, |profile| {
                            profile.connected(now_s);
                        });
                }
                info!(transport = %kind, peer = %ident.to_base64(), "router: соединение установлено");
            }
            TransportEvent::Disconnected { ident } => {
                self.sessions.remove(&ident);
                self.tunnel_build_throttle
                    .remove(&(MessageSource::Transport(kind), ident));
                info!(transport = %kind, peer = %ident.to_base64(), "router: соединение закрыто");
            }
            TransportEvent::RouterInfo { from, ri_bytes } => {
                self.store_router_info(kind, &from, &ri_bytes)?;
            }
            TransportEvent::Message { from, message } => {
                self.handle_message(kind, &from, message).await?;
            }
            TransportEvent::ExternalAddress { addr, from } => {
                let peer = from.map_or_else(|| "-".to_owned(), |i| i.to_base64());
                debug!(transport = %kind, %addr, peer = %peer, "router: наш внешний адрес по мнению собеседника");
            }
            TransportEvent::PeerTestResult { bob, charlie, addr } => {
                let bob = bob.to_base64();
                let charlie = charlie.map_or_else(|| "-".to_owned(), |i| i.to_base64());
                debug!(transport = %kind, %bob, %charlie, ?addr, "router: PeerTest завершён");
            }
        }
        Ok(())
    }

    /// Кладёт `RouterInfo` из события транспорта в netDb.
    ///
    /// Заворачивает байты в `DatabaseStore` и отдаёт
    /// [`RouterContext::handle_database_store`] — так у обоих путей
    /// (блок `RouterInfo` и сообщение `DatabaseStore`) одна проверка:
    /// ключ сообщения обязан совпадать с identity разобранного RI,
    /// поэтому «чужой» RI от имени `from` не пройдёт.
    ///
    /// # Errors
    ///
    /// См. [`RouterContext::handle_database_store`].
    fn store_router_info(
        &mut self,
        kind: TransportKind,
        from: &IdentHash,
        ri_bytes: &[u8],
    ) -> Result<()> {
        let store = DatabaseStore::new_router_info(*from, ri_bytes, 0, None)?;
        let handling = self.context.handle_database_store(&store.to_buffer()?)?;
        self.report_store(MessageSource::Transport(kind), &handling);
        Ok(())
    }

    /// Логирует и отдаёт наблюдателю результат `DatabaseStore`.
    ///
    /// Общий хвост обоих путей попадания RI в netDb (событие транспорта
    /// и сообщение `DatabaseStore`), чтобы логи не разъезжались.
    fn report_store(&mut self, source: MessageSource, handling: &StoreHandling) {
        match handling {
            StoreHandling::Inserted(ident) => {
                info!(transport = %source, peer = %ident.to_base64(), "router: RouterInfo добавлен в netDb");
            }
            StoreHandling::Updated(ident) => {
                debug!(transport = %source, peer = %ident.to_base64(), "router: RouterInfo обновлён");
            }
            StoreHandling::Stale(ident) => {
                trace!(transport = %source, peer = %ident.to_base64(), "router: RouterInfo устарел");
            }
            StoreHandling::Rejected(ident) => {
                warn!(transport = %source, peer = %ident.to_base64(), "router: RouterInfo отвергнут (timestamp из будущего/слишком старый)");
            }
            StoreHandling::LeaseSetInserted(ident) => {
                info!(transport = %source, key = %ident.to_base32(), "router: LeaseSet сохранён (флудфилл)");
            }
            StoreHandling::LeaseSetUpdated(ident) => {
                debug!(transport = %source, key = %ident.to_base32(), "router: LeaseSet обновлён");
            }
            StoreHandling::LeaseSetStale(ident) => {
                trace!(transport = %source, key = %ident.to_base32(), "router: LeaseSet устарел");
            }
            StoreHandling::LeaseSetRejected(ident) => {
                warn!(transport = %source, key = %ident.to_base32(), "router: LeaseSet отвергнут (unpublished/истёк)");
            }
            StoreHandling::LeaseSetIgnored(ident) => {
                debug!(transport = %source, key = %ident.to_base32(), "router: LeaseSet, но мы не флудфилл");
            }
            StoreHandling::LeaseSetDropped(ident) => {
                debug!(transport = %source, key = %ident.to_base32(), "router: LeaseSet destination'а отброшен (свой/чужой ident/тип)");
            }
            StoreHandling::NotStorable(store_type) => {
                debug!(transport = %source, ?store_type, "router: DatabaseStore такого типа не храним");
            }
        }
        self.observer.on_store(handling);
    }

    /// Разбирает входящее I2NP-сообщение.
    ///
    /// Таблица — как i2pd `HandleI2NPMessage` (`I2NPProtocol.cpp:452`)
    /// плюс `RouterContext::PostGarlicMessage`:
    ///
    /// | Тип | Что делаем |
    /// |-----|------------|
    /// | `DatabaseStore` | RI → netDb, `LeaseSet` → [`crate::lsdb::Lsdb`]; `DeliveryStatus` на `reply_token`; пересылка дальше (флудфилл) |
    /// | `DatabaseLookup` | флудфилл → отвечаем из netDb/lsdb, иначе молчим |
    /// | `DatabaseSearchReply` | записываем `excluded`, спрашиваем RI у новых |
    /// | `Garlic` | [`RouterContext::handle_garlic`] + ответ (NSR) тому же пиру |
    /// | `DeliveryStatus` | сверка с токеном своей публикации `RouterInfo` |
    /// | `ShortTunnelBuild` | [`RouterContext::tunnels_mut`]: принять/отказать, переслать тело дальше или ответить создателю |
    /// | `ShortTunnelBuildReply` | ответ нашему пулу по `msg_id` |
    /// | `TunnelData` | свой входящий — локально, транзит — дальше, `OBEP` — `Local`/`Router`/`Tunnel` |
    /// | `TunnelGateway` | `IBGW`: вложенный I2NP в туннель, `TunnelData` следующему |
    /// | `Data`/`TunnelBuild*` | не реализовано: старый streaming и классические build-сообщения |
    ///
    /// # Errors
    ///
    /// Ошибки разбора и обработки; необрабатываемые типы — не ошибка.
    pub async fn handle_message(
        &mut self,
        kind: TransportKind,
        from: &IdentHash,
        message: I2npMessage,
    ) -> Result<()> {
        self.handle_message_from(MessageSource::Transport(kind), from, message)
            .await
    }

    /// Общий разбор входящего I2NP с явным источником.
    ///
    /// [`MessageSource::Loopback`] — путь i2pd `msg->from == nullptr`:
    /// сообщение отправлено самому себе и не имеет транспортной сессии.
    async fn handle_message_from(
        &mut self,
        source: MessageSource,
        from: &IdentHash,
        message: I2npMessage,
    ) -> Result<()> {
        let msg_type = message.message_type();
        debug!(transport = %source, peer = %from.to_base64(), msg_type = msg_type.name(), len = message.payload().len(), "router: принято I2NP");
        // i2pd `I2NPMessagesHandler::PutNextMessage` (`I2NPProtocol.cpp:536-567`):
        // три вида build-сообщений проходят через счётчик сессии. Ответы
        // (`*TunnelBuildReply`) не троттлятся — их ждёт наш пул.
        if is_throttled_build(msg_type) {
            // i2pd берёт `GetMonotonicMilliseconds` (`I2NPProtocol.cpp:542`).
            let now_ms = self.clock.now_monotonic_ms();
            let outcome = self
                .tunnel_build_throttle
                .entry((source, *from))
                .or_default()
                .put(now_ms);
            if outcome.dropped_since_last_report > 0 {
                warn!(
                    peer = %from.to_base64(),
                    dropped = outcome.dropped_since_last_report,
                    "router: build-сообщения туннелей отброшены троттлингом"
                );
            }
            if outcome.decision == TunnelBuildDecision::Drop {
                debug!(
                    transport = %source,
                    peer = %from.to_base64(),
                    msg_type = msg_type.name(),
                    "router: build-сообщение туннеля отброшено троттлингом"
                );
                return Ok(());
            }
        }
        match msg_type {
            I2npMessageType::DatabaseStore => {
                self.handle_database_store(source, from, &message).await?;
            }
            I2npMessageType::DatabaseLookup => {
                self.handle_database_lookup(source, from, &message).await?;
            }
            I2npMessageType::DatabaseSearchReply => {
                self.handle_database_search_reply(from, &message)?;
            }
            I2npMessageType::Garlic => self.handle_garlic(source, from, &message).await?,
            I2npMessageType::DeliveryStatus => {
                self.handle_delivery_status(from, message.payload())?;
            }
            I2npMessageType::ShortTunnelBuild => {
                self.handle_short_tunnel_build(from, &message).await?;
            }
            I2npMessageType::ShortTunnelBuildReply => {
                self.handle_short_tunnel_build_reply(from, &message)?;
            }
            I2npMessageType::TunnelData => {
                self.handle_tunnel_data(source, from, &message).await?;
            }
            I2npMessageType::TunnelGateway => {
                self.handle_tunnel_gateway(from, &message).await?;
            }
            I2npMessageType::TunnelTest => {
                self.handle_tunnel_test(from, &message)?;
            }
            // Старые форматы: `Data` (тип 20) — streaming до 0.9.20,
            // `TunnelBuild*` (21-24) — классические build-сообщения.
            // i2pd их ещё принимает (`HandleI2NPMessage`), у нас пока
            // нет: строим туннели только через `ShortTunnelBuild`.
            I2npMessageType::Data
            | I2npMessageType::TunnelBuild
            | I2npMessageType::TunnelBuildReply
            | I2npMessageType::VariableTunnelBuild
            | I2npMessageType::VariableTunnelBuildReply => {
                debug!(peer = %from.to_base64(), msg_type = msg_type.name(), "router: туннельный тип (не реализовано)");
                self.observer.on_unhandled_message(from, &message);
            }
        }
        Ok(())
    }

    /// Обрабатывает `TunnelTest` (type 231), вернувшийся через наши
    /// туннели.
    ///
    /// i2pd `TunnelPool::ProcessTunnelTest` (`TunnelPool.cpp:512-572`):
    /// по `msg_id` из тела находим пару, восстанавливаем туннели из
    /// `TestFailed` и обновляем оценку задержки. Неизвестный id —
    /// сообщение не наше, тихо игнорируем.
    fn handle_tunnel_test(&mut self, from: &IdentHash, message: &I2npMessage) -> Result<()> {
        let body = TunnelTestBody::from_buffer(message.payload())?;
        let now_ms = self.clock.now_ms();
        if let Some(dlt_us) = self.context.process_tunnel_test(&body, now_ms) {
            debug!(
                peer = %from.to_base64(),
                msg_id = body.msg_id,
                dlt_us,
                "router: TunnelTest подтверждён"
            );
        } else {
            debug!(
                peer = %from.to_base64(),
                msg_id = body.msg_id,
                "router: TunnelTest для неизвестного теста"
            );
        }
        Ok(())
    }

    /// Обрабатывает входящее `ShortTunnelBuild`.
    ///
    /// Тело идёт **вперёд** по цепочке хопов: наш хоп вписывает ответ в
    /// свою запись, после чего [`BuildNext`] говорит, переслать тело
    /// следующему (`ShortTunnelBuild` с нашим `send_msg_id`) или
    /// отправить `ShortTunnelBuildReply` создателю через reply-туннель
    /// (`TransitTunnel.cpp:455-497`).
    async fn handle_short_tunnel_build(
        &mut self,
        from: &IdentHash,
        message: &I2npMessage,
    ) -> Result<()> {
        let mut body = ShortTunnelBuildBody::from_buffer(message.payload())?;
        // `Tunnels::HandleShortTunnelBuildMsg` (`Tunnel.cpp:744-763`):
        // ответ на build-запрос **входящего** туннеля приходит этим же
        // типом — последний хоп не endpoint построения и пересылает тело
        // создателю. Ищем свой ожидающий туннель по `msg_id` раньше, чем
        // искать нашу запись.
        let reply_msg_id = message.msg_id();
        let reply = self
            .context
            .handle_inbound_tunnel_build(reply_msg_id, &mut body)?;
        if reply != TunnelReplyOutcome::Unknown {
            Self::log_tunnel_reply(from, reply_msg_id, reply);
            return Ok(());
        }
        let now_ms = self.clock.now_ms();
        let handling = self
            .context
            .tunnels_mut()
            .handle_build_request(from, &mut body, now_ms)?;
        let (send_msg_id, next) = match handling {
            BuildHandling::NotOurs => {
                debug!(
                    peer = %from.to_base64(),
                    "router: ShortTunnelBuild без нашей записи; пересылка не реализована"
                );
                self.observer.on_unhandled_message(from, message);
                return Ok(());
            }
            BuildHandling::Accepted {
                send_msg_id,
                receive_tunnel,
                role,
                next,
            } => {
                info!(
                    peer = %from.to_base64(),
                    receive_tunnel,
                    ?role,
                    "router: участвуем в чужом туннеле"
                );
                (send_msg_id, next)
            }
            BuildHandling::Rejected {
                send_msg_id,
                code,
                next,
            } => {
                debug!(
                    peer = %from.to_base64(),
                    ?code,
                    "router: чужой туннель отклонён"
                );
                (send_msg_id, next)
            }
        };
        self.send_build_next(send_msg_id, next).await
    }

    /// Обрабатывает `ShortTunnelBuildReply` — ответ на наш build-запрос.
    ///
    /// `msg_id` ответа совпадает с `msg_id` отправленного
    /// `ShortTunnelBuild` и служит ключом в пуле
    /// (`Tunnels::HandleTunnelBuildResponse` в i2pd).
    fn handle_short_tunnel_build_reply(
        &mut self,
        from: &IdentHash,
        message: &I2npMessage,
    ) -> Result<()> {
        let mut body = ShortTunnelBuildBody::from_buffer(message.payload())?;
        let reply_msg_id = message.msg_id();
        let outcome = self
            .context
            .handle_tunnel_build_reply(reply_msg_id, &mut body)?;
        Self::log_tunnel_reply(from, reply_msg_id, outcome);
        Ok(())
    }

    /// Пишет в лог итог ответа на наш build-запрос.
    fn log_tunnel_reply(from: &IdentHash, reply_msg_id: u32, outcome: TunnelReplyOutcome) {
        match outcome {
            TunnelReplyOutcome::Established(key) => {
                info!(
                    peer = %from.to_base64(),
                    reply_msg_id,
                    ?key,
                    "router: собственный туннель построен"
                );
            }
            TunnelReplyOutcome::Failed(key) => {
                warn!(
                    peer = %from.to_base64(),
                    reply_msg_id,
                    ?key,
                    "router: собственный туннель не построен"
                );
            }
            TunnelReplyOutcome::Unknown => {
                debug!(
                    peer = %from.to_base64(),
                    reply_msg_id,
                    "router: ответ на build-запрос для неизвестного туннеля"
                );
            }
        }
    }

    /// Отправляет сообщение роутеру, при необходимости сначала
    /// дозвонившись.
    ///
    /// Это аналог i2pd `Transports::PostMessages`
    /// (`Transports.cpp:499-600`), через который i2pd проводит все
    /// логические отправки (`SendMessage`): транзит туннелей, build-запросы,
    /// публикацию RI/`LeaseSet2`, `DatabaseLookup`.
    ///
    /// Порядок как в i2pd:
    ///
    /// 1. себе не звоним: сообщение уходит в loopback-обработчик
    ///    (i2pd `m_LoopbackHandler`, `Transports.cpp:502-507`);
    /// 2. если сессии нет — ищем RI в netDb; нет RI — заводим поиск и
    ///    сообщение дропаем (i2pd кладёт его в `delayedMessages`, но
    ///    очередь мы пока не держим);
    /// 3. недостижимым и слишком старым роутерам не звоним;
    /// 4. дозваниваемся и отправляем — SSU2 сам держит сообщение в
    ///    очереди до установления сессии (`m_IntermediateQueue`).
    ///
    /// # Errors
    ///
    /// Ошибки `dial` и отправки. «Нет RI» и «недостижим» ошибкой не
    /// считаются: i2pd в этих случаях сообщение просто теряет.
    pub(crate) async fn send_to_peer(
        &mut self,
        ident: &IdentHash,
        message: I2npMessage,
    ) -> Result<()> {
        if ident == self.context.own_ident_hash() {
            // i2pd `Transports::PostMessages` (`Transports.cpp:499-507`):
            // сообщение самому себе не идёт в транспорт, а попадает в
            // `m_LoopbackHandler.PutNextMessage` + `Flush`, откуда его
            // забирает `HandleI2NPMessage` с `msg->from == nullptr`.
            let own = *ident;
            debug!(peer = %ident.to_base64(), "router: сообщение себе — loopback");
            return Box::pin(self.handle_message_from(MessageSource::Loopback, &own, message))
                .await;
        }
        if !self.sessions.contains_key(ident) {
            let now_ms = self.clock.now_ms();
            // Борроучекер: `ri` заимствует `self.context`, поэтому всё,
            // что нужно после, копируем в этом же выражении.
            let (ri_bytes, reachable, allowed) = match self.context.netdb().get(ident) {
                None => (None, false, false),
                Some(ri) => (
                    Some(ri.to_buffer()?),
                    self.context.netdb().is_reachable(ri.as_ref()),
                    // i2pd `PostMessages`: слишком старый и не
                    // high-bandwidth роутер — не звоним.
                    ri.body().version.unwrap_or(0) >= NETDB_MIN_ALLOWED_VERSION
                        || ri.body().caps.is_high_bandwidth(),
                ),
            };
            let Some(ri_bytes) = ri_bytes else {
                if self.context.request_router(*ident, now_ms) {
                    debug!(
                        peer = %ident.to_base64(),
                        "router: RI нет — запросили у флудфиллов"
                    );
                } else {
                    debug!(peer = %ident.to_base64(), "router: RI нет, поиск уже идёт");
                }
                return Ok(());
            };
            if !reachable {
                debug!(peer = %ident.to_base64(), "router: недостижимый роутер — не звоним");
                return Ok(());
            }
            if !allowed {
                debug!(peer = %ident.to_base64(), "router: версия роутера слишком старая — не звоним");
                return Ok(());
            }
            self.dial(&ri_bytes, None, None).await?;
        }
        self.send(ident, message).await
    }

    /// Отправляет I2NP `Data` чужому destination'у.
    ///
    /// Поверх [`RouterContext::send_to_destination`]: garlic собирается
    /// на encryption-ключ получателя, заворачивается в свой исходящий
    /// туннель, а полученные `TunnelData` уходят через
    /// [`Self::send_to_peer`] — как любой транзит.
    ///
    /// `protocol` — байт протокола I2CP: [`crate::streaming::PROTOCOL_TYPE_STREAMING`]
    /// или datagram/raw-константы. Возвращает число отправленных
    /// `TunnelData` (`0` — некуда: нет LS, лизы или туннеля).
    ///
    /// # Errors
    ///
    /// См. [`RouterContext::send_to_destination`] и отправку.
    pub async fn send_data_message(
        &mut self,
        dest: &IdentHash,
        from_port: u16,
        to_port: u16,
        protocol: u8,
        payload: &[u8],
    ) -> Result<usize> {
        let now_ms = self.clock.now_ms();
        let transmits = self
            .context
            .send_to_destination(dest, from_port, to_port, protocol, payload, now_ms)?;
        let mut sent = 0usize;
        for transmit in transmits {
            self.send_to_peer(&transmit.to, transmit.message).await?;
            sent += 1;
        }
        Ok(sent)
    }

    /// Забирает принятые `Data` для нашего destination'а.
    ///
    /// Очередь копится в [`RouterContext`] при разборе garlic-clove'ов;
    /// приложение разбирает протокол само (streaming-движок — следующий
    /// шаг, см. `WANTS.txt`).
    pub fn take_destination_data(&mut self) -> Vec<DestinationData> {
        self.context.take_destination_data()
    }

    /// Отправляет build-запрос первому хопу.
    ///
    /// Перед отправкой регистрирует одноразовый garlic-ключ endpoint'а:
    /// ответ на исходящий туннель придёт в нём через reply-туннель
    /// (`Tunnel::Build`, `Tunnel.cpp:133-146`).
    async fn send_tunnel_build(&mut self, request: TunnelBuildRequest) -> Result<()> {
        let TunnelBuildRequest {
            first_hop,
            message,
            garlic,
            ..
        } = request;
        if let Some(garlic) = garlic {
            self.context.submit_garlic_reply_keys(&garlic);
        }
        self.send_to_peer(&first_hop, message).await
    }

    /// Отправляет `ShortTunnelBuild` следующему хопу или
    /// `ShortTunnelBuildReply` создателю.
    ///
    /// Ответ endpoint'а идёт через reply-туннель создателя
    /// (`TransitTunnel.cpp:463-489`): `ShortTunnelBuildReply`
    /// заворачивается в одноразовый ECIES-garlic на ключ из записи
    /// (`RGarlicKeyAndTag`) и уходит `TunnelGateway` на IBGW
    /// reply-туннеля. Если IBGW — мы сами, сообщение кладётся в свой
    /// gateway-туннель напрямую.
    async fn send_build_next(&mut self, send_msg_id: u32, next: BuildNext) -> Result<()> {
        match next {
            BuildNext::Forward { ident, body } => {
                let message = build_request_message(send_msg_id, &body)?;
                self.send_to_peer(&ident, message).await
            }
            BuildNext::Reply {
                ident,
                tunnel_id,
                message,
                garlic,
            } => {
                debug!(
                    peer = %ident.to_base64(),
                    tunnel_id,
                    garlic = garlic.is_some(),
                    "router: ShortTunnelBuildReply создателю"
                );
                if ident == *self.context.own_ident_hash() {
                    return self.deliver_own_build_reply(tunnel_id, &message).await;
                }
                let Some(garlic) = garlic else {
                    // У записи не было endpoint-флага: прямого garlic'а
                    // нет, отвечаем как есть.
                    return self.send_to_peer(&ident, message).await;
                };
                let wire = self.context.wrap_symmetric_garlic(
                    &garlic.key,
                    garlic.tag_u64(),
                    &[EciesGarlicClove::wrap_local(&message)?],
                )?;
                let payload = GarlicBody::new(wire).to_buffer()?;
                let inner = I2npMessage::new(I2npMessageType::Garlic, payload);
                let gateway = TunnelGatewayBody {
                    tunnel_id,
                    data: inner.to_buffer()?,
                };
                let out = I2npMessage::new(I2npMessageType::TunnelGateway, gateway.to_buffer()?);
                self.send_to_peer(&ident, out).await
            }
        }
    }

    /// Кладёт build-ответ в свой gateway-туннель.
    ///
    /// i2pd (`TransitTunnel.cpp:483-492`): когда IBGW reply-туннеля —
    /// мы сами, `GetTunnel(tunnelID)->SendTunnelDataMsg(replyMsg)` +
    /// `FlushTunnelDataMsgs`; garlic не нужен, сообщение входит в
    /// туннель локально.
    async fn deliver_own_build_reply(
        &mut self,
        tunnel_id: u32,
        message: &I2npMessage,
    ) -> Result<()> {
        let data = message.to_buffer()?;
        match self.context.handle_tunnel_gateway(tunnel_id, data)? {
            Some(TunnelGatewayAction::Forward { ident, messages }) => {
                debug!(
                    tunnel_id,
                    next = %ident.to_base64(),
                    count = messages.len(),
                    "router: build-reply через свой gateway-туннель"
                );
                for message in messages {
                    self.send_to_peer(&ident, message).await?;
                }
            }
            Some(TunnelGatewayAction::NotGateway) => {
                warn!(
                    tunnel_id,
                    "router: build-reply для туннеля, где мы не gateway"
                );
            }
            None => {
                warn!(tunnel_id, "router: build-reply для неизвестного туннеля");
            }
        }
        Ok(())
    }

    /// Обрабатывает входящее `TunnelData`.
    ///
    /// Куда сообщение попадёт, решает [`RouterContext::handle_tunnel_data`]:
    ///
    /// - транзитный хоп — пересылаем следующему;
    /// - наш входящий туннель — только `Delivery::Local` (рекурсивно
    ///   через [`Self::handle_message`]); `Tunnel`/`Router` из него
    ///   отбрасываем: i2pd считает это утечкой (`TunnelEndpoint.cpp:339-349`);
    /// - `OBEP` чужого исходящего — `Local`, `Router` (напрямую) и
    ///   `Tunnel` (в `TunnelGateway` gateway'я).
    async fn handle_tunnel_data(
        &mut self,
        source: MessageSource,
        from: &IdentHash,
        message: &I2npMessage,
    ) -> Result<()> {
        let body = TunnelDataBody::from_buffer(message.payload())?;
        let now_ms = self.clock.now_ms();
        let handling = self.context.handle_tunnel_data(&body, now_ms)?;
        match handling {
            TunnelDataHandling::Unknown => {
                debug!(
                    peer = %from.to_base64(),
                    tunnel_id = body.tunnel_id,
                    "router: TunnelData для неизвестного туннеля"
                );
            }
            TunnelDataHandling::Pending => {}
            TunnelDataHandling::Forward { ident, message } => {
                if let Err(error) = self.send_to_peer(&ident, message).await {
                    warn!(
                        peer = %ident.to_base64(),
                        %error,
                        "router: транзитное TunnelData не отправлено"
                    );
                }
            }
            TunnelDataHandling::Inbound(blocks) => {
                for block in blocks {
                    match block.delivery {
                        Delivery::Local => {
                            let inner = I2npMessage::from_buffer(&block.message)?;
                            // Рекурсия ограничена: доставленный I2NP — не
                            // `TunnelData` нашего туннеля (он уже собран).
                            Box::pin(self.handle_message_from(source, from, inner)).await?;
                        }
                        delivery => {
                            warn!(
                                peer = %from.to_base64(),
                                ?delivery,
                                "router: доставка не из входящего туннеля отброшена"
                            );
                        }
                    }
                }
            }
            TunnelDataHandling::OutboundEndpoint(blocks) => {
                for block in blocks {
                    match block.delivery {
                        Delivery::Local => {
                            let inner = I2npMessage::from_buffer(&block.message)?;
                            Box::pin(self.handle_message_from(source, from, inner)).await?;
                        }
                        Delivery::Router { hash } => {
                            let inner = I2npMessage::from_buffer(&block.message)?;
                            debug!(peer = %hash.to_base64(), "router: доставка роутеру из туннеля");
                            if let Err(error) = self.send_to_peer(&hash, inner).await {
                                warn!(
                                    peer = %hash.to_base64(),
                                    %error,
                                    "router: доставка роутеру из туннеля не удалась"
                                );
                            }
                        }
                        Delivery::Tunnel { tunnel_id, hash } => {
                            let inner = I2npMessage::from_buffer(&block.message)?;
                            debug!(
                                tunnel_id,
                                peer = %hash.to_base64(),
                                "router: доставка в туннель через gateway"
                            );
                            let message = Self::wrap_tunnel_gateway(tunnel_id, &inner)?;
                            if let Err(error) = self.send_to_peer(&hash, message).await {
                                warn!(
                                    peer = %hash.to_base64(),
                                    %error,
                                    "router: доставка в туннель через gateway не удалась"
                                );
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Обрабатывает входящее `TunnelGateway`.
    ///
    /// i2pd `Tunnels::HandleTunnelGatewayMsg` (`Tunnel.cpp:721-742`):
    /// по `tunnel_id` из заголовка находим туннель, в котором мы `IBGW`,
    /// и отдаём вложенный I2NP его gateway-буферу. Свой исходящий
    /// туннель тут не участвует: создатель кладёт сообщения в него
    /// сразу через [`crate::OutboundTunnel`].
    async fn handle_tunnel_gateway(
        &mut self,
        from: &IdentHash,
        message: &I2npMessage,
    ) -> Result<()> {
        let body = TunnelGatewayBody::from_buffer(message.payload())?;
        let handling = self
            .context
            .handle_tunnel_gateway(body.tunnel_id, body.data)?;
        match handling {
            None => {
                debug!(
                    peer = %from.to_base64(),
                    tunnel_id = body.tunnel_id,
                    "router: TunnelGateway для неизвестного туннеля"
                );
            }
            Some(TunnelGatewayAction::NotGateway) => {
                debug!(
                    peer = %from.to_base64(),
                    tunnel_id = body.tunnel_id,
                    "router: TunnelGateway не на наш gateway"
                );
            }
            Some(TunnelGatewayAction::Forward { ident, messages }) => {
                debug!(
                    peer = %from.to_base64(),
                    tunnel_id = body.tunnel_id,
                    count = messages.len(),
                    "router: TunnelGateway принят"
                );
                for message in messages {
                    if let Err(error) = self.send_to_peer(&ident, message).await {
                        warn!(
                            peer = %ident.to_base64(),
                            tunnel_id = body.tunnel_id,
                            %error,
                            "router: TunnelGateway не переслан"
                        );
                    }
                }
            }
        }
        Ok(())
    }

    /// `DatabaseStore`: RI → netDb, `LeaseSet` → [`crate::lsdb::Lsdb`],
    /// плюс `DeliveryStatus` и пересылка дальше.
    ///
    /// Порядок — как i2pd `NetDb::HandleDatabaseStoreMsg`:
    ///
    /// 1. ответ на `reply_token` уходит **до** проверки содержимого;
    /// 2. объект сохраняется;
    /// 3. если мы флудфилл, объект новый/обновлённый и был
    ///    `reply_token` — пересылаем его (с обнулённым токеном)
    ///    ближайшим флудфиллам.
    ///
    /// # Errors
    ///
    /// См. [`RouterContext::handle_database_store`]. Неудачная отправка
    /// `DeliveryStatus` или пересылка обработку не роняют — только
    /// `warn!`.
    async fn handle_database_store(
        &mut self,
        source: MessageSource,
        from: &IdentHash,
        message: &I2npMessage,
    ) -> Result<()> {
        let store = DatabaseStore::from_buffer(message.payload())?;

        if let Err(error) = self.ack_database_store(from, &store).await {
            warn!(peer = %from.to_base64(), %error, "router: DeliveryStatus на DatabaseStore не отправлен");
        }

        let handling = self.context.handle_database_store(message.payload())?;
        let stored = matches!(
            handling,
            StoreHandling::Inserted(_)
                | StoreHandling::Updated(_)
                | StoreHandling::LeaseSetInserted(_)
                | StoreHandling::LeaseSetUpdated(_)
        );
        if stored
            && store.reply_token != 0
            && self.context.config().is_floodfill()
            && let Err(error) = self.flood_database_store(&store).await
        {
            warn!(key = %store.key.to_base32(), %error, "router: пересылка DatabaseStore не удалась");
        }
        self.report_store(source, &handling);
        Ok(())
    }

    /// Отвечает `DeliveryStatus` на `reply_token` (i2pd
    /// `NetDb::HandleDatabaseStoreMsg`).
    ///
    /// Шлём gateway'ю ответного туннеля (`reply_instruction`), а если
    /// `tunnel_id != 0` — оборачиваем в `TunnelGateway`, как i2pd
    /// (`CreateTunnelGatewayMsg`). Так публикация LS флудфиллу получает
    /// подтверждение.
    async fn ack_database_store(&mut self, from: &IdentHash, store: &DatabaseStore) -> Result<()> {
        // `0xFFFFFFFF` — токен «пойман на границе туннеля»: на него
        // i2pd не отвечает.
        if store.reply_token == 0 || store.reply_token == u32::MAX {
            return Ok(());
        }
        // i2pd `HandleDatabaseStoreMsg`: `replyInstruction` есть всегда,
        // когда есть токен; `tunnelID == 0` — ответ прямо gateway'ю.
        let (target, tunnel_id) = store
            .reply_instruction
            .map_or((*from, 0), |reply| (reply.gateway, reply.tunnel_id));
        let status = I2npMessage::from_body(I2npBody::DeliveryStatus(DeliveryStatus::now(
            store.reply_token,
        )))?;
        let message = Self::wrap_tunnel_reply(tunnel_id, status)?;
        debug!(
            peer = %target.to_base64(),
            token = store.reply_token,
            tunnel_id,
            "router: DeliveryStatus на DatabaseStore"
        );
        // i2pd `NetDb::HandleDatabaseStoreMsg` →
        // `transports.SendMessage` → `PostMessages`: при отсутствии
        // сессии роутер дозванивается по RI.
        self.send_to_peer(&target, message).await
    }

    /// Оборачивает сообщение в `TunnelGateway`, если ответ просят
    /// прислать через туннель (i2pd `CreateTunnelGatewayMsg`).
    ///
    /// `tunnel_id == 0` — туннеля нет, отдаём сообщение как есть.
    /// Gateway'ю шлём **напрямую**: сессия с ним у нас есть, и i2pd в
    /// этом случае тоже выбирает прямой путь
    /// (`transports.SendMessage (reply.gateway, msg)`).
    ///
    /// # Errors
    ///
    /// Ошибки сериализации вложенного сообщения и сборки
    /// [`I2npMessage`].
    fn wrap_tunnel_reply(tunnel_id: u32, message: I2npMessage) -> Result<I2npMessage> {
        if tunnel_id == 0 {
            return Ok(message);
        }
        Self::wrap_tunnel_gateway(tunnel_id, &message)
    }

    /// Оборачивает I2NP в `TunnelGateway` безусловно.
    ///
    /// `CreateTunnelGatewayMsg` (`I2NPProtocol.cpp:395-415`) не смотрит на
    /// `tunnelID`: даже нулевой id уходит в заголовке. Так же поступает
    /// `Delivery::Tunnel` (`TunnelEndpoint.cpp:337-341`); наша
    /// [`Self::wrap_tunnel_reply`] отличается только для «прямой»
    /// доставки статусов и lookup-ответов.
    ///
    /// # Errors
    ///
    /// Ошибки сериализации вложенного сообщения.
    fn wrap_tunnel_gateway(tunnel_id: u32, message: &I2npMessage) -> Result<I2npMessage> {
        I2npMessage::from_body(I2npBody::TunnelGateway(TunnelGatewayBody {
            tunnel_id,
            data: message.to_buffer()?,
        }))
    }

    /// Пересылает `DatabaseStore` ближайшим флудфиллам (i2pd
    /// `NetDb::Flood`): токен обнуляется, payload — как есть.
    ///
    /// # Errors
    ///
    /// Ошибки сборки [`I2npMessage`]; ошибки отправки отдельным
    /// адресатам — только `warn!`.
    async fn flood_database_store(&mut self, store: &DatabaseStore) -> Result<()> {
        let targets = self
            .context
            .database_store_flood_targets(&store.key, store.store_type);
        if targets.is_empty() {
            debug!(key = %store.key.to_base32(), "router: пересылать DatabaseStore некому");
            return Ok(());
        }
        let flood =
            DatabaseStore::from_parts(store.key, store.store_type, store.payload_raw().to_vec());
        let message = I2npMessage::from_body(I2npBody::DatabaseStore(flood))?;
        for target in targets {
            debug!(
                peer = %target.to_base64(),
                key = %store.key.to_base32(),
                "router: пересылка DatabaseStore"
            );
            if let Err(error) = self.send_to_peer(&target, message.clone()).await {
                warn!(peer = %target.to_base64(), %error, "router: пересылка DatabaseStore не удалась");
            }
        }
        Ok(())
    }

    /// `DatabaseLookup`: отвечаем из netDb/lsdb, если мы флудфилл.
    async fn handle_database_lookup(
        &mut self,
        _source: MessageSource,
        from: &IdentHash,
        message: &I2npMessage,
    ) -> Result<()> {
        if !self.policy.answer_database_lookup(&self.context) {
            // i2pd `HandleI2NPMessage` (`I2NPProtocol.cpp:452`) зовёт
            // `NetDb::HandleDatabaseLookupMsg` только у флудфилла:
            // не-флудфилл lookup молча дропает и никуда его не
            // пересылает (пересылка была бы нужна только через
            // туннели, а их в этой ветке нет по определению).
            debug!(peer = %from.to_base64(), "router: DatabaseLookup нам, но мы не флудфилл — дропаем");
            return Ok(());
        }
        let lookup = self.context.handle_database_lookup(message.payload())?;
        debug!(
            peer = %from.to_base64(),
            key = %lookup.key.to_base32(),
            lookup_type = ?lookup.lookup_type,
            "router: DatabaseLookup"
        );
        let Some(reply) = self.context.build_lookup_reply(&lookup)? else {
            debug!(peer = %from.to_base64(), "router: DatabaseLookup — отвечать не нужно");
            return Ok(());
        };
        // i2pd `HandleDatabaseLookupMsg` (`NetDb.cpp:1116-1142`):
        // адресат — `replyIdent` из payload'а (роутер, который просил),
        // а не тот, кто физически доставил сообщение. Нулевой `from`
        // i2pd тоже пытается отправить (`transports.SendMessage`), но
        // RI для нулевого хеша нет — сообщение теряется; у нас
        // `send_to_peer` на этом начал бы поиск несуществующего RI,
        // поэтому дропаем сразу.
        let target = lookup.from;
        if target.is_zero() {
            debug!(
                peer = %from.to_base64(),
                key = %lookup.key.to_base32(),
                "router: DatabaseLookup с нулевым reply ident — отвечать некуда"
            );
            return Ok(());
        }
        let tunnel_id = lookup.reply_tunnel_id.unwrap_or(0);
        // Зашифрованный ответ — если запрашивающий прислал ключ с тегом
        // (i2pd: только для ответов, идущих в туннель).
        let Some(reply) = self.wrap_encrypted_lookup_reply(&lookup, tunnel_id, reply)? else {
            debug!(
                peer = %target.to_base64(),
                key = %lookup.key.to_base32(),
                "router: зашифрованный ответ на DatabaseLookup собрать нельзя — молчим"
            );
            return Ok(());
        };
        let message = Self::wrap_tunnel_reply(tunnel_id, reply)?;
        debug!(
            peer = %target.to_base64(),
            key = %lookup.key.to_base32(),
            tunnel_id,
            "router: ответ на DatabaseLookup"
        );
        self.send_to_peer(&target, message).await?;
        Ok(())
    }

    /// Заворачивает ответ на `DatabaseLookup` в ECIES-garlic по
    /// одноразовому `reply key`/тегу из запроса.
    ///
    /// Зеркало `NetDb::HandleDatabaseLookupMsg`
    /// (`libi2pd/NetDb.cpp:1077-1092`): i2pd шифрует ответ **только**
    /// когда он идёт в туннель (`replyTunnelID != 0`) и только если
    /// запрашивающий прислал ключ и хотя бы один тег; сам ответ —
    /// `garlic::WrapECIESX25519Message` (у нас
    /// [`RouterContext::wrap_symmetric_garlic`]).
    ///
    /// `Ok(None)` — шифрованный ответ собрать нечем (тегов нет либо
    /// тег 32-байтовый, то есть `ElGamal/AES`, которого у нас нет):
    /// отвечать открытым текстом нельзя — запрашивающий ждёт шифр.
    fn wrap_encrypted_lookup_reply(
        &mut self,
        lookup: &DatabaseLookup,
        tunnel_id: u32,
        reply: I2npMessage,
    ) -> Result<Option<I2npMessage>> {
        let Some(encrypted) = &lookup.encrypted_reply else {
            return Ok(Some(reply));
        };
        if tunnel_id == 0 {
            // «encryption might be used though tunnel only» — без туннеля
            // i2pd шифрование игнорирует.
            return Ok(Some(reply));
        }
        let Some(tag) = encrypted.tags.first() else {
            warn!("wrap_encrypted_lookup_reply: просили шифрованный ответ без тега");
            return Ok(None);
        };
        let Ok(tag) = <[u8; 8]>::try_from(tag.as_slice()) else {
            warn!(
                tag_len = tag.len(),
                "wrap_encrypted_lookup_reply: ElGamal/AES-тег не поддерживается, ответ не шлём"
            );
            return Ok(None);
        };
        let clove = EciesGarlicClove {
            delivery: EciesDelivery::Local,
            message_type: reply.message_type(),
            message_id: reply.msg_id(),
            expiration_secs: crate::numeric::narrow::<u32, _>(
                crate::numeric::tags::BUILD_REPLY_CLOVE_EXPIRATION_SECONDS,
                reply.expiration_ms() / 1000,
            )?,
            payload: reply.payload().to_vec(),
        };
        let wire = self.context.wrap_symmetric_garlic(
            &encrypted.session_key,
            u64::from_le_bytes(tag),
            &[clove],
        )?;
        let payload = GarlicBody::new(wire).to_buffer()?;
        Ok(Some(I2npMessage::new(I2npMessageType::Garlic, payload)))
    }

    /// `DatabaseSearchReply`: исключаем названных и спрашиваем новых.
    fn handle_database_search_reply(
        &mut self,
        from: &IdentHash,
        message: &I2npMessage,
    ) -> Result<()> {
        let reply = self
            .context
            .handle_database_search_reply(message.payload())?;
        debug!(
            peer = %from.to_base64(),
            key = %reply.key.to_base32(),
            peers = reply.peer_hashes.len(),
            "router: DatabaseSearchReply"
        );
        // Помечаем названных как «уже спрошенных»: иначе следующий
        // запрос по этому ключу пойдёт тем же пирам (i2pd
        // `NetDbRequests::HandleSearchReply`). Второй разбор того же
        // payload — цена простого API.
        self.context
            .process_database_search_reply(message.payload())?;
        if !self.policy.request_from_search_reply() {
            return Ok(());
        }
        // Спрашиваем RI у тех, кто нам назван и кого у нас ещё нет
        // (i2pd `NetDbRequests::RequestRouter`).
        let now_ms = self.clock.now_ms();
        let our_hash = *self.context.own_ident_hash();
        let mut asked = 0;
        for hash in &reply.peer_hashes {
            let hash = *hash;
            if hash == our_hash || !self.needs_router_info(&hash, now_ms) {
                continue;
            }
            if self.context.request_router(hash, now_ms) {
                asked += 1;
            }
        }
        debug!(
            peer = %from.to_base64(),
            peers = reply.peer_hashes.len(),
            asked,
            "router: DatabaseSearchReply обработан"
        );
        Ok(())
    }

    /// Нужен ли нам `RouterInfo` этого роутера.
    ///
    /// Как i2pd `NetDbRequests::RequestRouter`: RI нет, или он старше
    /// часа. Забаненных у нас пока нет.
    fn needs_router_info(&self, ident: &IdentHash, now_ms: u64) -> bool {
        /// RI старше этого возраста считаем устаревшим (i2pd: 1 час).
        const MAX_RI_AGE_MS: u64 = 3600 * 1000;
        self.context
            .find_router(ident)
            .is_none_or(|ri| ri.body().timestamp.saturating_add(MAX_RI_AGE_MS) < now_ms)
    }

    /// `Garlic`: garlic самой разной природы — разбираем оба случая.
    ///
    /// У i2pd роутеру garlic приходит двумя путями (см.
    /// [`RouterContext::handle_router_garlic`]):
    ///
    /// 1. **destination-сессия** — тег/NS. Обрабатывается в
    ///    [`RouterContext::handle_garlic`], cloves разбираются там же;
    ///    если сессия требует ответа (NSR на NS) — отправляем его.
    /// 2. **роутерный `Noise_N`** — одноразовый, без состояния. Даёт
    ///    внутренние I2NP-сообщения, которые прогоняются через **этот
    ///    же** диспетчер (`Self::handle_message`), как в i2pd
    ///    `HandleCloveI2NPMessage` → `HandleI2NPMessage`: только так
    ///    ответ на `DatabaseLookup` (флудфилл) уходит по транспорту.
    async fn handle_garlic(
        &mut self,
        source: MessageSource,
        from: &IdentHash,
        message: &I2npMessage,
    ) -> Result<()> {
        match self.context.handle_garlic(message.payload()) {
            Ok(Some(GarlicReply { message: reply })) => {
                debug!(transport = %source, peer = %from.to_base64(), len = reply.total_len(), "router: ответ garlic");
                // i2pd отправляет NSR через `Transports::SendMessage`
                // (то есть `PostMessages`): при `from == own` это
                // loopback, а не транспорт.
                self.send_to_peer(from, reply).await?;
            }
            Ok(None) => {}
            // Не наша destination-сессия — это не ошибка, а повод
            // попробовать роутерный garlic ниже (i2pd
            // `PostGarlicMessage`: теги, затем `Noise_N`).
            Err(error) => {
                trace!(error = %error, peer = %from.to_base64(), "router: garlic не для destination-сессии");
            }
        }

        // i2pd `RouterContext::HandleCloveI2NPMessage` (`RouterContext.cpp:1275`)
        // прогоняет локальный clove через общий `HandleI2NPMessage`,
        // поэтому `DeliveryStatus` из destination-garlic'а попадает в ту
        // же сверку с токеном публикации, что и прямой I2NP.
        for msg_id in self.context.take_pending_delivery_status() {
            debug!(
                peer = %from.to_base64(),
                msg_id,
                "router: DeliveryStatus из garlic-clove"
            );
            self.confirm_delivery_status(from, msg_id);
        }

        let inner = self.context.handle_router_garlic(message.payload())?;
        for nested in inner {
            // Рекурсия обязана быть косвенной (`Box::pin`): вложенный
            // garlic — легальный случай, а `async fn` сам себя по
            // значению не соберёт.
            Box::pin(self.handle_message_from(source, from, nested)).await?;
        }
        Ok(())
    }

    /// Обрабатывает внутреннее событие канала.
    async fn handle_router_event(&mut self, event: RouterEvent) -> Result<()> {
        match event {
            RouterEvent::Transport { kind, event } => self.handle_event(kind, event).await,
            RouterEvent::Closed { kind, reason } => {
                warn!(transport = %kind, reason = %reason, "router: транспорт остановлен");
                self.sessions.retain(|_, k| *k != kind);
                self.closed += 1;
                Ok(())
            }
        }
    }
}

impl Drop for Router {
    fn drop(&mut self) {
        // `NetDb::Stop` (`NetDb.cpp:100-110`): перед выходом полезные
        // профили пишутся на диск.
        let saved = self
            .context
            .netdb()
            .save_profiles(self.clock.now_ms() / 1000);
        if saved != 0 {
            debug!(saved, "router: профили пиров сохранены при остановке");
        }
        for pump in &self.pumps {
            pump.abort();
        }
    }
}

impl std::fmt::Debug for Router {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Router")
            .field("own_ident_hash", self.context.own_ident_hash())
            .field("netdb_size", &self.context.netdb().len())
            .field("transports", &self.transports.len())
            .field("sessions", &self.sessions.len())
            .finish_non_exhaustive()
    }
}

/// `Duration` в миллисекундах без паники на переполнении.
fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}
