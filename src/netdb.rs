//! `NetDb` — локальное хранилище `RouterInfo` других роутеров.
//!
//! Соответствует `NetDb` из i2pd: мапа `IdentHash → RouterInfo` плюс
//! Kademlia-выборка ближайших по XOR-метрике (для поиска floodfill'ов).
//!
//! ## Где хранятся пиры
//!
//! [`crate::netdb_storage::NetDbStorage`] — шов WANTS.txt п.2: место
//! хранения RI и профилей выбирает пользователь библиотеки (память,
//! файл на пира, sqlite, внешнее API). По умолчанию —
//! [`crate::netdb_storage::MemoryStorage`]. `NetDb` не знает, как
//! устроено хранилище, и работает через трейт.
//!
//! ## Что хранится
//!
//! [`FullRouterInfo`] — identity + body + signature. Мы храним **полный**
//! RI, а не только `body`, потому что:
//!
//! - RI нужен целиком, чтобы отдать его peer'у в `DatabaseStore`;
//! - подпись проверяет вызывающий при приёме из сети
//!   (`RouterContext::handle_database_store`, `add_reseeded_router_info`,
//!   `session_confirmed`): как `RouterInfo`-конструктор в i2pd. Сырая
//!   вставка/загрузка с диска подпись не проверяет — как
//!   `ReadFromBuffer (false)` в `RouterInfo::ReadFromFile`;
//! - адреса и `IdentHash` вычисляются один раз при вставке.
//!
//! Свой собственный RI в `NetDb` **не** кладём — в i2pd он живёт
//! отдельно (`RouterContext::GetRouterInfo`), потому что у него нет
//! смысла обновляться по timestamp'у и участвовать в XOR-выборке.
//!
//! ## Что НЕ реализовано
//!
//! - **Лимит размера**: у i2pd есть `MAX_NUM_ROUTERS` и отдельная
//!   очистка `ExpireRouterInfos`. У нас — без лимита, но есть
//!   [`NetDb::retain`] и [`NetDb::expire_router_infos`] (истечение по
//!   `NetDb::SaveUpdated`).
//! - **Floodfill-подмножество** ведётся как `NetDb::m_Floodfills`:
//!   [`NetDb::floodfills`] отдаёт только RI, прошедшие правила
//!   `AddRouterInfo`/`LoadRouterInfo`, а сброшенный флаг
//!   `RouterInfo::IsFloodfill` хранится отдельно
//!   ([`NetDb::reset_floodfills`]).
//! - **Запросы** (`DatabaseLookup` / `DatabaseSearchReply`): netDb — это
//!   только хранилище; логика поиска — в `RouterContext` (шаг 3a-3).
//!
//! ## Профили пиров
//!
//! Хранилище профилей — [`NetDb::update_profile`] и соседние методы,
//! шов на [`crate::profiling::RouterProfile`]. i2pd держит профиль
//! внутри `RouterInfo` (`m_Profile`, `RouterInfo::GetProfile`), но у нас
//! RI неизменяем, поэтому профили лежат в отдельной мапе за `Mutex`:
//! их создаёт и меняет чтение (`&self`), как `GetProfile()` в i2pd.
//!
//! Профили влияют на поведение ровно там же, где в i2pd:
//!
//! - [`NetDb::expire_router_infos`] — профиль с неистёкшей пометкой
//!   unreachable помечает RI (`NetDb.cpp:703-704`);
//! - [`NetDb::set_unreachable`] — `NetDb::SetUnreachable` обновляет и
//!   профиль (`NetDb.cpp:465-477`);
//! - выбор хопов — `checkIsReal`/`IsBad`
//!   ([`crate::tunnel_peer_selector::NetDbPeerSelector`]);
//! - exploratory-ответ — `checkIsReal`
//!   ([`NetDb::exploratory_non_floodfills_at_with_rate`]).
//!
//! ## Персистентность профилей
//!
//! [`NetDb::set_profile_store`] подключает `datadir/peerProfiles`
//! ([`ProfileStore`]) — раскладку `fs::HashedStorage("peerProfiles")`
//! из i2pd. Профиль читается лениво в [`NetDb::update_profile`], как
//! `GetRouterProfile` → `RouterProfile::Load` (`Profiling.cpp:281-301`),
//! и пишется по таймеру:
//!
//! - [`NetDb::persist_profiles`] — `PersistProfiles`
//!   (`Profiling.cpp:349-372`): обновившиеся профили с истёкшим
//!   [`PEER_PROFILE_PERSIST_INTERVAL`](crate::profiling::PEER_PROFILE_PERSIST_INTERVAL)
//!   сохраняются, неактивные выбрасываются из памяти;
//! - [`NetDb::delete_obsolete_profiles`] — `DeleteObsoleteProfiles`
//!   (`Profiling.cpp:407-422`): память и файлы старше
//!   [`PEER_PROFILE_EXPIRATION_TIMEOUT`](crate::profiling::PEER_PROFILE_EXPIRATION_TIMEOUT);
//! - [`NetDb::save_profiles`] — `SaveProfiles` при остановке
//!   (`Profiling.cpp:374-385`).
//!
//! `persist.profiles = false` выключает только запись: загрузка и
//! удаление файлов работают, как в i2pd (`NetDb.cpp:107,455`).
//!
//! Выключение и повторное включение флудфилла повторяют i2pd: объявленный
//! `f`, но не прошедший `IsEligibleFloodfill` (или не «реальный» при
//! переполненном наборе), не выбирается, а `SetUnreachable(false)`
//! возвращает его в набор (`NetDb.cpp:464-478,290-345`).

use crate::IdentHash;
use crate::config::DEFAULT_NET_ID;
use crate::ident_metrics::create_routing_key;
use crate::netdb_storage::{MemoryStorage, NetDbStorage};
use crate::profiling::{
    PEER_PROFILE_EXPIRATION_TIMEOUT, PEER_PROFILE_PERSIST_INTERVAL, ProfileStore, RouterProfile,
};
use crate::router_info::FullRouterInfo;
use crate::router_info_address::CompatibleTransports;
use crate::signature::SigningKeyType;
use crate::timestamp::{date_string, now_ms};
use rand::Rng;
use rand::seq::SliceRandom;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::Duration;
use tracing::debug;

/// Политика «этот RI недостижим» для выбора из netDb.
///
/// Шов для решения, которое i2pd принимает флагом
/// `RouterInfo::m_IsUnreachable`. У i2pd флаг выставляется в трёх
/// местах: при разборе RI (`RouterInfo.cpp:508`), по профилю пира
/// (`NetDb.cpp:704`) и снимается на обновлении (`RouterInfo.cpp:100`).
/// У нас RI неизменяем, поэтому политика — отдельный объект, а не флаг
/// в записи.
///
/// Дефолт — [`I2pdReachability`]: правила из `RouterInfo::ReadFromBuffer`.
/// [`AcceptAllReachability`] нужен там, где RI синтетический (тесты,
/// подделки) и адресов заведомо нет.
pub trait Reachability: std::fmt::Debug + Send + Sync {
    /// Считать ли `ri` недостижимым (не отдавать в `DatabaseLookup`,
    /// не выбирать флудфиллом, не слать ему запросы).
    fn is_unreachable(&self, ri: &FullRouterInfo) -> bool;
}

/// Правила i2pd: нет валидных адресов, чужой/отсутствующий `netId`
/// или нет `router.version` → RI недостижим.
///
/// См. [`crate::router_info::RouterInfo::is_unreachable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct I2pdReachability {
    net_id: i32,
}

impl I2pdReachability {
    /// Политика для сети `net_id`.
    #[must_use]
    pub const fn new(net_id: i32) -> Self {
        Self { net_id }
    }

    /// Политика для сети по умолчанию ([`DEFAULT_NET_ID`]).
    #[must_use]
    pub const fn for_default_network() -> Self {
        Self::new(DEFAULT_NET_ID as i32)
    }

    /// `netId`, по которому проверяются RI.
    #[must_use]
    pub const fn net_id(self) -> i32 {
        self.net_id
    }
}

impl Default for I2pdReachability {
    fn default() -> Self {
        Self::for_default_network()
    }
}

impl Reachability for I2pdReachability {
    fn is_unreachable(&self, ri: &FullRouterInfo) -> bool {
        ri.is_unreachable(self.net_id)
    }
}

/// Политика «все достижимы»: фильтра нет.
///
/// Нужна для тестов и для хранилищ, собранных из поддельных RI без
/// адресов — иначе такие записи не участвуют ни в выборе флудфиллов,
/// ни в ответах на `DatabaseLookup`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AcceptAllReachability;

impl Reachability for AcceptAllReachability {
    fn is_unreachable(&self, _ri: &FullRouterInfo) -> bool {
        false
    }
}

/// Минимальное число роутеров в netDb (`NETDB_MIN_ROUTERS`).
///
/// Ниже этого порога i2pd не проверяет истечение и «оживляет» ранее
/// помеченные недостижимыми RI (`NetDb.cpp:660-707`).
pub const NETDB_MIN_ROUTERS: usize = 90;

/// Порог доли успешных сборок для `checkIsReal`
/// (`NETDB_TUNNEL_CREATION_RATE_THRESHOLD`, `NetDb.hpp:47`), в процентах.
///
/// Пока точная доля ниже порога, i2pd при выборе хопов клиентских
/// туннелей оставляет только роутеров с «реальной» историей
/// (`GetRandomRouter`/`GetHighBandwidthRandomRouter`,
/// `NetDb.cpp:1182-1183,1227-1228`).
pub const NETDB_TUNNEL_CREATION_RATE_THRESHOLD: f64 = 10.0;

/// Минимальное число флудфиллов (`NETDB_MIN_FLOODFILLS`, `NetDb.hpp:50`).
///
/// Ниже этого порога i2pd делает reseed (`NetDb::Start`) и «оживляет»
/// недостижимые флудфиллы в `SaveUpdated`.
pub const NETDB_MIN_FLOODFILLS: usize = 5;

/// Минимальное число подключений, чтобы считать сеть живой
/// (`NETDB_MIN_TRANSPORTS`).
///
/// Если после [`NETDB_CHECK_FOR_EXPIRATION_UPTIME`] подключений меньше,
/// `SaveUpdated` не удаляет RI по возрасту (`isOffline`,
/// `NetDb.cpp:663`).
pub const NETDB_MIN_TRANSPORTS: usize = 10;

/// Порог числа роутеров для «полу-истечения» (`NETDB_NUM_ROUTERS_THRESHOLD`).
///
/// i2pd: `4 * NETDB_NUM_FLOODFILLS_THRESHOLD` (`NetDb.cpp:46`).
pub const NETDB_NUM_ROUTERS_THRESHOLD: usize = 4 * NETDB_NUM_FLOODFILLS_THRESHOLD;

/// Порог числа флудфиллов (`NETDB_NUM_FLOODFILLS_THRESHOLD`).
pub const NETDB_NUM_FLOODFILLS_THRESHOLD: usize = 2000;

/// Минимальная версия роутера, чтобы быть флудфиллом
/// (`NETDB_MIN_FLOODFILL_VERSION`, 0.9.62, `NetDb.hpp:55`).
pub const NETDB_MIN_FLOODFILL_VERSION: u32 = 962;

/// Сколько секунд после старта не проверять истечение
/// (`NETDB_CHECK_FOR_EXPIRATION_UPTIME`).
pub const NETDB_CHECK_FOR_EXPIRATION_UPTIME: Duration = Duration::from_mins(10);

/// С какого uptime включается сокращённый срок для не-флудфиллов
/// (`SSU2_TO_INTRODUCER_SESSION_DURATION`, 1 час).
pub const NETDB_EXPIRATION_UPTIME: Duration = Duration::from_hours(1);

/// Срок годности RI-флудфилла при истечении
/// (`NETDB_FLOODFILL_EXPIRATION_TIMEOUT`, 1 час).
pub const NETDB_FLOODFILL_EXPIRATION_TIMEOUT: Duration = Duration::from_hours(1);

/// Минимальный срок годности `RouterInfo` (`NETDB_MIN_EXPIRATION_TIMEOUT`):
/// RI старше этого с момента `timestamp` не принимается.
pub const NETDB_MIN_EXPIRATION_TIMEOUT: Duration = Duration::from_mins(90);

/// Допустимый запас «в будущее» для `timestamp` `RouterInfo`
/// (`NETDB_EXPIRATION_TIMEOUT_THRESHOLD`): RI из более далёкого будущего
/// не принимается.
pub const NETDB_EXPIRATION_TIMEOUT_THRESHOLD: Duration = Duration::from_mins(2);

/// Максимальный срок годности `RouterInfo` (`NETDB_MAX_EXPIRATION_TIMEOUT`).
///
/// i2pd: `NetDb.hpp:51` — 27 часов. Новый RI с `timestamp` старше этого
/// не принимается вообще: он уже никому не нужен, а его `ident_hash`
/// может принадлежать давно ушедшему роутеру.
pub const NETDB_MAX_EXPIRATION_TIMEOUT: Duration = Duration::from_hours(27);

/// Максимальный возраст RI на диске
/// (`NETDB_MAX_OFFLINE_EXPIRATION_TIMEOUT`, 180 суток, `NetDb.hpp:52`).
///
/// `NetDb::LoadRouterInfo` (`NetDb.cpp:535`) не загружает RI старше
/// этого срока и удаляет файл.
pub const NETDB_MAX_OFFLINE_EXPIRATION_TIMEOUT: Duration = Duration::from_hours(180 * 24);

/// Минимальный интервал сохранения netDb
/// (`NETDB_MIN_PERSIST_INTERVAL`, 15 с, `NetDb.hpp:64`).
pub const NETDB_MIN_PERSIST_INTERVAL: Duration = Duration::from_secs(15);

/// Максимальный интервал сохранения netDb
/// (`NETDB_MAX_PERSIST_INTERVAL`, 30 минут, `NetDb.hpp:65`).
pub const NETDB_MAX_PERSIST_INTERVAL: Duration = Duration::from_mins(30);

/// Минимальная версия роутера (`NETDB_MIN_ALLOWED_VERSION`, 0.9.57).
///
/// Как и в i2pd, версия — это склейка цифр из property `router.version`
/// (`MAKE_VERSION_NUMBER` там используется только для констант): роутер
/// старее этой версии принимается, лишь если он high-bandwidth.
/// В i2pd 3.0 порог опущен с 0.9.58 до 0.9.57 ради Debian 12
/// (`NetDb.hpp:58`).
pub const NETDB_MIN_ALLOWED_VERSION: u32 = 957;

/// Минимальная версия для high-bandwidth пула
/// (`NETDB_MIN_HIGHBANDWIDTH_VERSION`, 0.9.62).
///
/// `NetDb.hpp:54`: exploratory-туннели строятся только через
/// high-bandwidth роутеров не старше этого порога
/// (`NetDb.cpp:1242`).
pub const NETDB_MIN_HIGH_BANDWIDTH_VERSION: u32 = 962;

/// Максимальный размер суточной exploratory-выборки.
///
/// i2pd: `NETDB_MAX_EXPLORATORY_SELECTION_SIZE` (`NetDb.hpp:60`) —
/// 500 не-флудфиллов, из которых потом выбираются ближайшие к
/// `CreateRoutingKey` адресата.
pub const NETDB_MAX_EXPLORATORY_SELECTION_SIZE: usize = 500;

/// Как часто пересобирать exploratory-выборку.
///
/// i2pd: `NETDB_EXPLORATORY_SELECTION_UPDATE_INTERVAL` (`NetDb.hpp:61`) —
/// 82 секунды. Внутри интервала выборка не меняется, даже если netDb
/// пополнился.
pub const NETDB_EXPLORATORY_SELECTION_UPDATE_INTERVAL: Duration = Duration::from_secs(82);

/// Кэш exploratory-выборки.
///
/// i2pd держит `std::vector<std::shared_ptr<RouterInfo>>
/// m_ExploratorySelection` прямо в `NetDb`. Нам достаточно
/// `IdentHash`: выборка всё равно живёт до следующего обновления
/// (как и в i2pd), поэтому искать RI в хранилище на каждом запросе
/// не нужно.
#[derive(Debug, Default)]
struct ExploratorySelection {
    /// Отобранные не-флудфиллы (до 500).
    idents: Vec<IdentHash>,
    /// Когда выборка собрана; `None` — ещё не собиралась.
    updated_ms: Option<u64>,
}

/// Результат [`NetDb::add_router_info`].
///
/// В i2pd `NetDb::AddRouterInfo` возвращает флаг `updated`, а «не
/// положили» выражается `nullptr`/отсутствием записи. Явный enum нужен
/// вызывающему, чтобы отличить «просто старая версия» от «отвергнут
/// недостижимый»: это разные записи в логе и разные
/// [`crate::router_context::StoreHandling`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertOutcome {
    /// Записи не было, RI добавлен.
    Inserted,
    /// Запись заменена более свежим RI.
    Updated,
    /// RI не новее имеющегося — хранилище не изменилось.
    Stale,
    /// RI недостижим ([`Reachability`]): новый не принят, а обновление
    /// удалило существующую запись.
    Rejected,
}

impl InsertOutcome {
    /// Изменилось ли хранилище.
    #[must_use]
    pub const fn is_changed(self) -> bool {
        matches!(self, Self::Inserted | Self::Updated)
    }
}

/// Вход [`NetDb::expire_router_infos`] — состояние роутера, которого в
/// самом netDb нет.
///
/// Поля повторяют то, что `NetDb::SaveUpdated` (`NetDb.cpp:639-741`)
/// берёт из `i2p::context` и `transports`.
#[derive(Debug, Clone, Copy)]
pub struct ExpirationFacts<'a> {
    /// Текущее время, мс с epoch.
    pub now_ms: u64,
    /// Uptime роутера (`RouterContext::GetUptime`).
    pub uptime: Duration,
    /// Наш `IdentHash`.
    pub own: &'a IdentHash,
    /// Мы объявлены флудфиллом (`RouterContext::IsFloodfill`).
    pub is_floodfill: bool,
    /// Число установленных соединений (`transports.GetNumPeers`).
    pub num_peers: usize,
    /// Точная доля успешных сборок туннелей ниже `limits.zombies`
    /// (`GetPreciseTunnelCreationSuccessRate`).
    pub is_low_rate: bool,
    /// Пиры, с которыми есть соединение (`transports.IsConnected`).
    pub connected: &'a HashSet<IdentHash>,
    /// Доверенные пиры (`transports.IsTrustedRouter`).
    pub trusted: &'a HashSet<IdentHash>,
}

/// Итог [`NetDb::expire_router_infos`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ExpirationReport {
    /// Проверялось ли истечение: `total > NETDB_MIN_ROUTERS` и uptime
    /// больше [`NETDB_CHECK_FOR_EXPIRATION_UPTIME`].
    pub checked: bool,
    /// Сколько RI помечено недостижимыми на этом проходе.
    pub expired: usize,
    /// Сколько ранее недостижимых RI «оживлено» (соединение, доверие
    /// или слишком мало роутеров).
    pub revived: usize,
    /// Сколько RI осталось недостижимыми после прохода.
    pub unreachable: usize,
}

/// Хранилище `RouterInfo` других роутеров.
///
/// ## Инварианты
///
/// - Все записи — валидные `FullRouterInfo` (подпись проверена при
///   парсинге в [`FullRouterInfo::from_buffer`]);
/// - В мапе для каждого `IdentHash` лежит ровно один RI — при
///   добавлении более новой версии старая заменяется;
/// - Порядок итерации не гарантирован (это `HashMap`).
#[derive(Debug)]
pub struct NetDb {
    /// RI и профили пиров. Шов WANTS.txt п.2: пользователь может
    /// подставить своё хранилище (диск, sqlite, внешнее API).
    storage: Arc<dyn NetDbStorage>,
    reachability: Box<dyn Reachability>,
    /// Кэш exploratory-выборки (`m_ExploratorySelection` в i2pd).
    ///
    /// `Mutex`, потому что выборка обновляется лениво из `&self`
    /// (как в i2pd, где `GetExploratoryNonFloodfill` — `const`-метод
    /// с `mutable`-полем), а `NetDb` живёт в `RouterContext` без
    /// `&mut` на пути ответа на `DatabaseLookup`.
    exploratory: Mutex<ExploratorySelection>,
    /// Динамический флаг `RouterInfo::m_IsUnreachable` по `IdentHash`.
    ///
    /// В i2pd это поле самого `RouterInfo`, но в wire-формат оно не
    /// входит и в хранилище пиров (WANTS п.2) ему не место: внешний
    /// store не обязан уметь runtime-флаги. Поэтому держим отдельно.
    unreachable: Mutex<HashSet<IdentHash>>,
    /// Набор флудфиллов (`NetDb::m_Floodfills`).
    ///
    /// В i2pd это отдельная коллекция: RI попадает сюда только по
    /// правилам `NetDb::AddRouterInfo`/`LoadRouterInfo` — объявлен `f`,
    /// прошёл `IsEligibleFloodfill`, а при переполненном наборе ещё и
    /// «реальный» профиль. Именно этот набор участвует в DHT
    /// (`GetClosestFloodfill`).
    floodfills: Mutex<HashSet<IdentHash>>,
    /// Флудфиллы, у которых `RouterInfo::m_IsFloodfill` сброшен
    /// `ResetFloodfill` при переполненном наборе, хотя caps `f`
    /// остался (`NetDb::AddRouterInfo`, `NetDb.cpp:330-345`).
    ///
    /// Флаг нужен отдельно от набора: i2pd использует `IsFloodfill ()`
    /// (а не членство в `m_Floodfills`) в истечении RI и в ветке
    /// смены статуса при обновлении.
    reset_floodfills: Mutex<HashSet<IdentHash>>,
    /// Файловое хранилище профилей (`datadir/peerProfiles`,
    /// `g_ProfilesStorage` в i2pd).
    ///
    /// `None` — профили живут только в памяти (тесты, библиотечное
    /// использование без диска). `RwLock`, потому что netDb доступен
    /// через `&self` уже после сборки в `RouterContext`.
    profile_store: RwLock<Option<ProfileStore>>,
    /// `persist.profiles`: писать ли профили на диск
    /// (`NetDb::m_PersistProfiles`).
    ///
    /// Загрузка и удаление старых файлов от флага не зависят — i2pd
    /// проверяет `m_PersistProfiles` только в `PersistProfiles` и
    /// `SaveProfiles` (`NetDb.cpp:107,182,455`).
    persist_profiles: AtomicBool,
}

impl Default for NetDb {
    fn default() -> Self {
        Self::new()
    }
}

/// Итог [`NetDb::persist_profiles`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProfilePersistReport {
    /// Сколько профилей записано на диск.
    pub saved: usize,
    /// Сколько записей не удалось (ошибка ввода-вывода).
    pub failed: usize,
    /// Сколько профилей выброшено из памяти как неактивные.
    pub removed: usize,
}

impl ProfilePersistReport {
    /// Были ли изменения (для логов).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.saved == 0 && self.failed == 0 && self.removed == 0
    }
}

impl NetDb {
    /// Создаёт пустое хранилище с правилами достижимости i2pd
    /// ([`I2pdReachability`] для [`DEFAULT_NET_ID`]).
    #[must_use]
    pub fn new() -> Self {
        Self::with_reachability(I2pdReachability::for_default_network())
    }

    /// Пустое хранилище с явной политикой достижимости.
    #[must_use]
    pub fn with_reachability(reachability: impl Reachability + 'static) -> Self {
        Self::with_storage(reachability, Arc::new(MemoryStorage::new()))
    }

    /// Пустое хранилище с явной политикой достижимости и хранилищем
    /// пиров (WANTS.txt п.2).
    #[must_use]
    pub fn with_storage(
        reachability: impl Reachability + 'static,
        storage: Arc<dyn NetDbStorage>,
    ) -> Self {
        Self {
            storage,
            reachability: Box::new(reachability),
            exploratory: Mutex::new(ExploratorySelection::default()),
            unreachable: Mutex::new(HashSet::new()),
            floodfills: Mutex::new(HashSet::new()),
            reset_floodfills: Mutex::new(HashSet::new()),
            profile_store: RwLock::new(None),
            // i2pd `persist.profiles` по умолчанию `true`
            // (`Config.cpp:385`).
            persist_profiles: AtomicBool::new(true),
        }
    }

    /// Пустое хранилище для сети `net_id`.
    #[must_use]
    pub fn with_net_id(net_id: i32) -> Self {
        Self::with_reachability(I2pdReachability::new(net_id))
    }

    /// Хранилище пиров (тот же `Arc`, что отдан транспортам).
    #[must_use]
    pub fn storage(&self) -> Arc<dyn NetDbStorage> {
        Arc::clone(&self.storage)
    }

    /// Подключает файловое хранилище профилей
    /// (`datadir/peerProfiles`, `InitProfilesStorage`,
    /// `Profiling.cpp:317-321`).
    ///
    /// Профили читаются лениво при первом [`Self::update_profile`]
    /// пира, как `GetRouterProfile` → `RouterProfile::Load`.
    pub fn set_profile_store(&self, store: ProfileStore) {
        *self
            .profile_store
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(store);
    }

    /// Файловое хранилище профилей, если подключено.
    #[must_use]
    pub fn profile_store(&self) -> Option<ProfileStore> {
        self.profile_store
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// `persist.profiles`: писать ли профили на диск.
    pub fn set_persist_profiles(&self, persist: bool) {
        self.persist_profiles.store(persist, Ordering::Relaxed);
    }

    /// Включена ли запись профилей на диск.
    #[must_use]
    pub fn persist_profiles_enabled(&self) -> bool {
        self.persist_profiles.load(Ordering::Relaxed)
    }

    /// Динамический флаг недостижимости RI.
    fn is_unreachable_flag(&self, ident: &IdentHash) -> bool {
        self.lock_unreachable().contains(ident)
    }

    fn lock_unreachable(&self) -> MutexGuard<'_, HashSet<IdentHash>> {
        self.unreachable
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_floodfills(&self) -> MutexGuard<'_, HashSet<IdentHash>> {
        self.floodfills
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_reset_floodfills(&self) -> MutexGuard<'_, HashSet<IdentHash>> {
        self.reset_floodfills
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// `RouterInfo::IsFloodfill ()` для пира: объявлен `f` и флаг не
    /// сброшен `ResetFloodfill`.
    ///
    /// Отличается от членства в [`Self::floodfills`]: объявленный, но
    /// не прошедший `IsEligibleFloodfill` RI сохраняет
    /// `m_IsFloodfill = true` и в набор не попадает
    /// (`NetDb.cpp:348-355`).
    #[must_use]
    fn peer_is_floodfill(&self, ident: &IdentHash, ri: &FullRouterInfo) -> bool {
        ri.body().caps.is_floodfill() && !self.lock_reset_floodfills().contains(ident)
    }

    /// `RouterInfo::IsEligibleFloodfill` (`RouterInfo.cpp:1079-1086`):
    /// версия не ниже 0.9.62, опубликован IPv4 либо достижим по IPv4 и
    /// опубликован IPv6, и это не DSA.
    #[must_use]
    pub fn is_eligible_floodfill(&self, ri: &FullRouterInfo) -> bool {
        let body = ri.body();
        body.version.unwrap_or(0) >= NETDB_MIN_FLOODFILL_VERSION
            && (body.is_published(true)
                || (body
                    .reachable_transports()
                    .intersects(CompatibleTransports::NTCP2_V4 | CompatibleTransports::SSU2_V4)
                    && body.is_published(false)))
            && !ri
                .identity()
                .signing_key_type()
                .is_ok_and(|key_type| key_type == SigningKeyType::DsaSha1)
    }

    /// Добавляет объявленный RI в `m_Floodfills` или сбрасывает флаг
    /// флудфилла — общая часть веток вставки и смены статуса
    /// (`NetDb.cpp:310-345`).
    ///
    /// Пока в наборе меньше [`NETDB_NUM_FLOODFILLS_THRESHOLD`], подходит
    /// любой `IsEligibleFloodfill`; после — только с «реальным»
    /// профилем (`RouterProfile::IsReal`), иначе `ResetFloodfill`.
    fn enable_floodfill_or_reset(&self, ident: &IdentHash, ri: &FullRouterInfo, now_s: u64) {
        if !self.is_eligible_floodfill(ri) {
            return;
        }
        if self.floodfills().count() < NETDB_NUM_FLOODFILLS_THRESHOLD
            || self.profile_is_real(ident, now_s)
        {
            self.lock_floodfills().insert(*ident);
        } else {
            self.lock_reset_floodfills().insert(*ident);
        }
    }

    /// Достижим ли RI: нет динамического флага и
    /// `!reachability.is_unreachable (ri)`.
    ///
    /// Динамический флаг — это `RouterInfo::m_IsUnreachable` в i2pd:
    /// его выставляет [`Self::expire_router_infos`], снимает
    /// подключение к пиру и обновление RI (новый RI приходит с
    /// `unreachable = false`).
    #[must_use]
    pub fn is_reachable(&self, ri: &FullRouterInfo) -> bool {
        !self.is_unreachable_flag(ri.ident_hash()) && !self.reachability.is_unreachable(ri)
    }

    /// Ставит/снимает динамический флаг недостижимости и синхронизирует
    /// профиль пира.
    ///
    /// Соответствует `NetDb::SetUnreachable` (`NetDb.cpp:464-478`):
    /// `RouterInfo::SetUnreachable` + `RouterProfile::Unreachable`.
    /// Возвращает `true`, если запись есть и флаг RI изменился.
    ///
    /// Профиль обновляется только для известного RI — как в i2pd, где
    /// `FindRouter` возвращает `nullptr` для неизвестного ident'а.
    ///
    /// Снятие флага возвращает в набор ранее выключенный флудфилл
    /// (`NetDb::SetUnreachable`, `NetDb.cpp:464-478`): объявленный `f`,
    /// прошедший `IsEligibleFloodfill` и с «реальным» профилем.
    pub fn set_unreachable(&self, ident: &IdentHash, unreachable: bool, now_s: u64) -> bool {
        let Some(ri) = self.storage.get(ident) else {
            return false;
        };
        let changed = self.set_unreachable_flag(ident, unreachable);
        self.update_profile(ident, now_s, |profile| {
            profile.set_unreachable(unreachable, now_s);
        });
        if !unreachable
            && ri.body().caps.is_floodfill()
            && self.lock_reset_floodfills().contains(ident)
            && self.is_eligible_floodfill(ri.as_ref())
            && self.profile_is_real(ident, now_s)
        {
            // `SetFloodfill ()` + `m_Floodfills.Insert (r)`.
            self.lock_reset_floodfills().remove(ident);
            self.lock_floodfills().insert(*ident);
            debug!(peer = %ident.to_base64(), "netdb: флудфилл снова включён");
        }
        changed
    }

    /// Только флаг `RouterInfo::m_IsUnreachable`, без профиля.
    ///
    /// i2pd `RouterInfo::SetUnreachable`: так [`Self::expire_router_infos`]
    /// помечает RI (`NetDb.cpp:704`), не трогая профиль.
    fn set_unreachable_flag(&self, ident: &IdentHash, unreachable: bool) -> bool {
        if unreachable {
            self.lock_unreachable().insert(*ident)
        } else {
            self.lock_unreachable().remove(ident)
        }
    }

    /// Есть ли в хранилище RI с таким `IdentHash`, и если есть —
    /// недостижим ли он.
    ///
    /// `None` — записи нет.
    #[must_use]
    pub fn unreachable(&self, ident: &IdentHash) -> Option<bool> {
        self.storage
            .get(ident)
            .map(|ri| !self.is_reachable(ri.as_ref()))
    }

    /// Есть ли профиль для этого пира (`RouterInfo::HasProfile`).
    #[must_use]
    pub fn has_profile(&self, ident: &IdentHash) -> bool {
        self.storage.has_profile(ident)
    }

    /// Помечен ли пир `Duplicated` (`RouterProfile::IsDuplicated`).
    #[must_use]
    pub fn profile_is_duplicated(&self, ident: &IdentHash) -> bool {
        self.storage.profile_is_duplicated(ident)
    }

    /// Помечает пира `Duplicated` (`RouterProfile::Duplicated`).
    ///
    /// i2pd зовёт это из проверки `SessionConfirmed`, когда присланный
    /// RI старее сохранённого и не совпал по адресу
    /// (`NTCP2.cpp:1107`, `SSU2Session.cpp:1418`).
    pub fn mark_duplicated(&self, ident: &IdentHash, now_s: u64) {
        self.storage.mark_duplicated(ident, now_s);
    }

    /// Запоминает SSU2-endpoint пира с неопубликованным адресом
    /// (`RouterProfile::SetLastEndpoint`, `SSU2Session.cpp:1431-1435`).
    ///
    /// Соответствует ветке `UpdateRouterProfile (... profile->
    /// SetLastEndpoint (ep))`: профиль создаётся при необходимости.
    pub fn set_last_endpoint(&self, ident: &IdentHash, endpoint: SocketAddr, now_s: u64) {
        self.update_profile(ident, now_s, |profile| {
            profile.set_last_endpoint(endpoint);
        });
    }

    /// Применяет обновление к профилю пира, создавая его при
    /// необходимости.
    ///
    /// Соответствует `UpdateRouterProfile` (`Profiling.cpp:424-452`) с
    /// немедленным применением: `GetRouterProfile` создаёт профиль и
    /// выставляет `last_access_time`, затем вызывается `update`.
    /// Возвращает результат `update`.
    ///
    /// # Panics
    ///
    /// Если реализация [`NetDbStorage`] нарушила контракт и не вызвала
    /// замыкание `update` ровно один раз.
    pub fn update_profile<R>(
        &self,
        ident: &IdentHash,
        now_s: u64,
        update: impl FnOnce(&mut RouterProfile) -> R,
    ) -> R {
        // `GetRouterProfile` (`Profiling.cpp:281-301`): первый доступ —
        // единственное место, где профиль читается с диска. Если файла
        // нет, останется пустой профиль, как `RouterProfile::Load` в
        // i2pd.
        self.ensure_profile_loaded(ident, now_s);
        // Трейт хранилища объект-безопасен, поэтому замыкание приходит
        // как `&mut dyn FnMut`, а результат забираем из захваченной
        // переменной. Контракт трейта: вызов ровно один.
        let mut update = Some(update);
        let mut result = None;
        self.storage.update_profile(ident, now_s, &mut |profile| {
            if let Some(update) = update.take() {
                result = Some(update(profile));
            }
        });
        result.expect("netdb storage must call update_profile closure")
    }

    /// Читает профиль с диска, если его ещё нет в памяти
    /// (`GetRouterProfile` → `RouterProfile::Load`,
    /// `Profiling.cpp:296-299`).
    ///
    /// Профиль кладётся через `put_profile_if_absent`: как
    /// `g_Profiles.emplace`, он не затирает запись, обновлённую
    /// параллельно.
    fn ensure_profile_loaded(&self, ident: &IdentHash, now_s: u64) {
        if self.storage.has_profile(ident) {
            return;
        }
        let Some(store) = self
            .profile_store
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        else {
            return;
        };
        let profile = store.load(ident, now_s);
        self.storage.put_profile_if_absent(ident, profile);
    }

    /// «Реальная» ли история пира (`RouterProfile::IsReal`).
    ///
    /// Профиль создаётся при необходимости, как `GetProfile()` в i2pd:
    /// у нового пира история пуста и `is_real` вернёт `false`.
    #[must_use]
    pub fn profile_is_real(&self, ident: &IdentHash, now_s: u64) -> bool {
        self.update_profile(ident, now_s, |profile| profile.is_real())
    }

    /// Неистёкшая пометка unreachable в профиле?
    ///
    /// Только для существующего профиля — i2pd проверяет
    /// `HasProfile () && GetProfile ()->IsUnreachable ()`
    /// (`NetDb.cpp:703`). Побочно сбрасывает устаревшую пометку.
    #[must_use]
    pub fn profile_is_unreachable(&self, ident: &IdentHash, now_s: u64) -> bool {
        let mut result = false;
        self.storage.update_existing_profile(ident, &mut |profile| {
            result = profile.is_unreachable(now_s);
        });
        result
    }

    /// Стоит ли пропустить пира по профилю (`RouterProfile::IsBad`).
    ///
    /// Нет профиля — не плохой (`!HasProfile () || !GetProfile ()->IsBad ()`
    /// в `TunnelPool::SelectNextHop`, `TunnelPool.cpp:590`). Профиль **не
    /// создаётся**: `IsBad` меняет счётчики и потребляет `rng`, и делать
    /// это для пира без истории незачем.
    pub fn profile_is_bad(
        &self,
        ident: &IdentHash,
        now_s: u64,
        tunnel_creation_success_rate: f64,
        rng: &mut dyn Rng,
    ) -> bool {
        let mut result = false;
        self.storage.update_existing_profile(ident, &mut |profile| {
            result = profile.is_bad(now_s, tunnel_creation_success_rate, rng);
        });
        result
    }

    /// Удаляет профили, не обновлявшиеся
    /// [`PEER_PROFILE_EXPIRATION_TIMEOUT`] (`DeleteObsoleteProfiles`,
    /// `Profiling.cpp:407-422`).
    ///
    /// Возвращает число удалённых профилей. `now_s` — секунды с epoch,
    /// как у `last_update_time` профиля.
    pub fn delete_obsolete_profiles(&self, now_s: u64) -> usize {
        let before = self.storage.profile_count();
        self.storage.retain_profiles(&mut |_, profile| {
            now_s.saturating_sub(profile.last_update_time()) < PEER_PROFILE_EXPIRATION_TIMEOUT
        });
        // `DeleteObsoleteProfiles` (`Profiling.cpp:407-422`) заодно
        // запускает `DeleteFilesFromDisk`: файлы, не тронутые
        // `PEER_PROFILE_EXPIRATION_TIMEOUT`, больше не нужны.
        if let Some(store) = self.profile_store() {
            let files = store.delete_expired_files(now_s);
            if files != 0 {
                debug!(removed = files, "netDb: старые файлы профилей удалены");
            }
        }
        before - self.storage.profile_count()
    }

    /// Сохраняет обновившиеся профили и выбрасывает неактивные из
    /// памяти (`PersistProfiles`, `Profiling.cpp:349-372`).
    ///
    /// Вызывается по таймеру (`PEER_PROFILE_AUTOCLEAN_TIMEOUT +
    /// variance`), а не на каждом тике netDb. Без файлового
    /// хранилища или при `persist.profiles = false` не делает ничего:
    /// i2pd проверяет флаг в самой `PersistProfiles`-ветке.
    pub fn persist_profiles(&self, now_s: u64) -> ProfilePersistReport {
        let mut report = ProfilePersistReport::default();
        let Some(store) = self.profile_store() else {
            return report;
        };
        if !self.persist_profiles_enabled() {
            return report;
        }
        let mut to_save = Vec::new();
        self.storage.update_all_profiles(&mut |ident, profile| {
            // `ts > lastPersistTime + PEER_PROFILE_PERSIST_INTERVAL`.
            if profile.is_updated()
                && now_s
                    > profile
                        .last_persist_time()
                        .saturating_add(PEER_PROFILE_PERSIST_INTERVAL)
            {
                profile.set_last_persist_time(now_s);
                profile.set_updated(false);
                to_save.push((*ident, profile.clone()));
            }
        });
        for (ident, profile) in to_save {
            match store.save(&ident, &profile) {
                Ok(()) => report.saved += 1,
                Err(error) => {
                    report.failed += 1;
                    tracing::warn!(
                        ident = %ident.to_base64(),
                        %error,
                        "netDb: профиль не сохранён"
                    );
                }
            }
        }
        // `PersistProfiles`: профиль, не обновлявшийся и не
        // запрошенный дольше интервала, уходит из памяти. Только что
        // сохранённые остаются — у них свежий `last_update_time`.
        let before = self.storage.profile_count();
        self.storage.retain_profiles(&mut |_, profile| {
            profile.is_updated()
                || now_s
                    <= profile
                        .last_update_time()
                        .max(profile.last_access_time())
                        .saturating_add(PEER_PROFILE_PERSIST_INTERVAL)
        });
        report.removed = before - self.storage.profile_count();
        report
    }

    /// `SaveProfiles` (`Profiling.cpp:374-385`): при остановке пишет
    /// полезные профили независимо от `PEER_PROFILE_PERSIST_INTERVAL`.
    ///
    /// Профиль полезен (`RouterProfile::IsUseful`), если с ним уже
    /// работали, и не устарел. Возвращает число сохранённых.
    pub fn save_profiles(&self, now_s: u64) -> usize {
        let Some(store) = self.profile_store() else {
            return 0;
        };
        if !self.persist_profiles_enabled() {
            return 0;
        }
        let mut to_save = Vec::new();
        self.storage.update_all_profiles(&mut |ident, profile| {
            if profile.is_useful()
                && (profile.is_updated()
                    || now_s.wrapping_sub(profile.last_update_time())
                        < PEER_PROFILE_EXPIRATION_TIMEOUT)
            {
                to_save.push((*ident, profile.clone()));
            }
        });
        let mut saved = 0;
        for (ident, profile) in to_save {
            match store.save(&ident, &profile) {
                Ok(()) => saved += 1,
                Err(error) => {
                    tracing::warn!(
                        ident = %ident.to_base64(),
                        %error,
                        "netDb: профиль не сохранён при остановке"
                    );
                }
            }
        }
        saved
    }

    /// Количество роутеров в хранилище.
    #[must_use]
    pub fn len(&self) -> usize {
        self.storage.len()
    }

    /// Хранилище пусто?
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.storage.is_empty()
    }

    /// Есть ли RI с указанным `IdentHash`.
    #[must_use]
    pub fn contains(&self, ident: &IdentHash) -> bool {
        self.storage.contains(ident)
    }

    /// Добавляет `RouterInfo` в хранилище.
    ///
    /// Если RI с таким `IdentHash` уже есть:
    ///
    /// - **timestamp нового больше** → старая запись заменяется, возврат `true`;
    /// - **timestamp нового ≤** → запись не меняется, возврат `false`.
    ///
    /// Если RI не было — добавляется, возврат `true`.
    ///
    /// Сравнение по timestamp, а не по байтам: в I2P timestamp
    /// монотонно растёт при каждой публикации, а байты могут отличаться
    /// от порядка полей в `RouterInfo` (см. i2pd `RouterInfo::IsNewer`).
    ///
    /// Недостижимые RI принимаются: это «сырая» вставка в мапу, как
    /// `m_RouterInfos.insert` в i2pd. Проверку достижимости делает
    /// [`Self::add_router_info`] — путь, которым RI приходят из сети.
    /// Сырая вставка нужна и тестам, и прямой загрузке netDb с диска,
    /// где запись уже прошла проверку раньше.
    ///
    /// Подпись `ri` тоже не проверяется: это обязанность вызывающего
    /// (`handle_database_store`, `add_reseeded_router_info`,
    /// `session_confirmed`), как конструктор `RouterInfo` в i2pd
    /// (`RouterInfo.cpp:58-70`).
    ///
    /// Свежесть `timestamp`'а здесь **не** проверяется: `insert` — это
    /// низкоуровневое хранилище (им пользуются тесты и прямая загрузка
    /// netDb). Правило «из будущего / старше
    /// [`NETDB_MAX_EXPIRATION_TIMEOUT`]» из i2pd живёт в
    /// [`crate::router_context::RouterContext::handle_database_store`].
    pub fn insert(&self, ri: FullRouterInfo) -> bool {
        let ident = *ri.ident_hash();
        // Решения по флудфиллу принимаются до передачи RI в хранилище:
        // `Arc` забирает владение, а `ri.clone()` был бы лишним.
        let eligible_floodfill = ri.body().is_floodfill() && self.is_eligible_floodfill(&ri);
        let changed = self.storage.insert(Arc::new(ri));
        if changed {
            // Новый RI приходит с `m_IsUnreachable = false`, а
            // `m_IsFloodfill` равен объявленному caps `f`.
            self.lock_unreachable().remove(&ident);
            self.lock_reset_floodfills().remove(&ident);
            // `NetDb::LoadRouterInfo` (`NetDb.cpp:550-555`) проверяет
            // только `IsEligibleFloodfill`, без порога и профиля.
            if eligible_floodfill {
                self.lock_floodfills().insert(ident);
            } else {
                self.lock_floodfills().remove(&ident);
            }
        }
        changed
    }

    /// Принимает `RouterInfo`, пришедший из сети.
    ///
    /// Порт ветки достижимости из `NetDb::AddRouterInfo`
    /// (`NetDb.cpp:255-372`); проверку `timestamp`'а i2pd делает там же,
    /// но у нас она живёт в
    /// [`crate::router_context::RouterContext::handle_database_store`]
    /// (там же, где правило про uptime, — см. `notes/todo`).
    ///
    /// - новый RI без валидных адресов/с чужим `netId` не кладём вовсе
    ///   (`NetDb.cpp:315`: `!r->IsUnreachable () && r->HasValidAddresses ()`);
    /// - объявленный флудфилл с неистёкшей пометкой unreachable в
    ///   профиле тоже не кладём (`!r->IsFloodfill () ||
    ///   !r->GetProfile ()->IsUnreachable ()`, там же);
    /// - обновление, которое принесло недостижимый RI, **удаляет**
    ///   запись целиком (`NetDb.cpp:272-284`) — как и обновление RI из
    ///   будущего;
    /// - недостижимый RI, который не новее имеющегося, ничего не
    ///   трогает: i2pd сначала проверяет `IsNewer`, потом достижимость.
    ///
    /// Правило «флудфилл без профиля не считается настоящим»
    /// (`NetDb.cpp:297`) живёт в [`Self::enable_floodfill_or_reset`]:
    /// пока в наборе меньше порога, профиль не требуется. Смена
    /// статуса флудфилла при обновлении повторяет
    /// `wasFloodfill != r->IsFloodfill ()` (`NetDb.cpp:288-300`).
    ///
    /// Подпись `ri` не проверяется — это делает вызывающий при приёме
    /// из сети (`handle_database_store`, `add_reseeded_router_info`,
    /// `session_confirmed`), как конструктор `RouterInfo` в i2pd.
    pub fn add_router_info(&self, ri: FullRouterInfo) -> InsertOutcome {
        let ident = *ri.ident_hash();
        let reachable = self.is_reachable(&ri);
        let now_s = now_ms() / 1000;

        if let Some(existing) = self.storage.get(&ident) {
            if ri.body().timestamp <= existing.body().timestamp {
                return InsertOutcome::Stale;
            }
            // `bool wasFloodfill = r->IsFloodfill ()` до `Update`.
            let was_floodfill = self.peer_is_floodfill(&ident, existing.as_ref());
            if !reachable {
                // `m_RouterInfos.erase` + `m_Floodfills.Remove` для
                // бывшего флудфилла (`NetDb.cpp:272-284`).
                self.storage.remove(&ident);
                self.lock_unreachable().remove(&ident);
                self.lock_floodfills().remove(&ident);
                self.lock_reset_floodfills().remove(&ident);
                return InsertOutcome::Rejected;
            }
            // `RouterInfo::Update` перечитывает caps и ставит
            // `m_IsFloodfill = IsDeclaredFloodfill ()`
            // (`RouterInfo.cpp:450`).
            self.lock_reset_floodfills().remove(&ident);
            if was_floodfill != ri.body().is_floodfill() {
                if was_floodfill {
                    self.lock_floodfills().remove(&ident);
                } else {
                    self.enable_floodfill_or_reset(&ident, &ri, now_s);
                }
            }
            self.storage.put(Arc::new(ri));
            self.lock_unreachable().remove(&ident);
            return InsertOutcome::Updated;
        }

        if !reachable {
            return InsertOutcome::Rejected;
        }
        // `!r->IsFloodfill () || !r->GetProfile ()->IsUnreachable ()`
        // (`NetDb.cpp:315`).
        if ri.body().is_floodfill() && self.profile_is_unreachable(&ident, now_s) {
            return InsertOutcome::Rejected;
        }
        self.storage.put(Arc::new(ri.clone()));
        if ri.body().is_floodfill() && self.is_eligible_floodfill(&ri) {
            self.enable_floodfill_or_reset(&ident, &ri, now_s);
        }
        InsertOutcome::Inserted
    }

    /// Возвращает RI по `IdentHash`.
    #[must_use]
    pub fn get(&self, ident: &IdentHash) -> Option<Arc<FullRouterInfo>> {
        self.storage.get(ident)
    }

    /// Удаляет RI, возвращает его, если был.
    pub fn remove(&self, ident: &IdentHash) -> Option<Arc<FullRouterInfo>> {
        self.lock_unreachable().remove(ident);
        self.lock_floodfills().remove(ident);
        self.lock_reset_floodfills().remove(ident);
        self.storage.remove(ident)
    }

    /// Удаляет всё.
    pub fn clear(&self) {
        self.storage.clear();
        self.lock_unreachable().clear();
        self.lock_floodfills().clear();
        self.lock_reset_floodfills().clear();
    }

    /// Снимок всех записей. Порядок не гарантирован.
    pub fn iter(&self) -> impl Iterator<Item = (IdentHash, Arc<FullRouterInfo>)> {
        self.storage.snapshot().into_iter()
    }

    /// Итератор по набору флудфиллов (`NetDb::m_Floodfills`).
    ///
    /// Не всякий RI с caps `f` здесь: объявленный, но не прошедший
    /// `IsEligibleFloodfill` или сброшенный при переполненном наборе
    /// (`ResetFloodfill`) в DHT не участвует.
    pub fn floodfills(&self) -> impl Iterator<Item = (IdentHash, Arc<FullRouterInfo>)> {
        let members = self.lock_floodfills().clone();
        self.storage
            .snapshot()
            .into_iter()
            .filter(move |(ident, _)| members.contains(ident))
    }

    /// `RouterInfo::IsFloodfill ()` записи: объявлен `f` в caps и флаг
    /// не сброшен `ResetFloodfill`.
    ///
    /// Не то же, что членство в [`Self::floodfills`]: объявленный, но
    /// не прошедший `IsEligibleFloodfill` RI в набор не попадает, а
    /// флаг остаётся.
    #[must_use]
    pub fn is_floodfill(&self, ident: &IdentHash) -> bool {
        self.storage
            .get(ident)
            .is_some_and(|ri| self.peer_is_floodfill(ident, ri.as_ref()))
    }

    /// Проставляет динамический флаг недостижимости по правилам
    /// `NetDb::SaveUpdated` (`NetDb.cpp:639-741`).
    ///
    /// Записи **не** удаляются: как и в i2pd, RI помечается
    /// недостижимым и перестаёт выбираться, а файл на диске удаляет
    /// [`crate::netdb_store::Store::sync`]. Новый RI с тем же
    /// `IdentHash` снимает флаг при вставке (у нового RI он `false`).
    ///
    /// Отличия от i2pd, помеченные `TODO`:
    ///
    /// - `transports.IsTrustedRouter` не реализован — множество
    ///   [`ExpirationFacts::trusted`] пустое (`TODO(transports)`).
    ///
    /// Пометка unreachable из профиля ([`Self::profile_is_unreachable`],
    /// `NetDb.cpp:703-704`) учитывается наравне с уже стоящим флагом RI:
    /// если профиль говорит «недостижим» и пометка ещё не истекла
    /// (`PEER_PROFILE_UNREACHABLE_INTERVAL`), RI помечается здесь же.
    ///
    /// `limits.zombies` считается на стороне вызывающего
    /// ([`crate::Router`]) из [`crate::tunnel_pool::TunnelCreationStats`]
    /// и приходит в [`ExpirationFacts::is_low_rate`].
    ///
    /// `total`/`total_floodfills` считаются как в i2pd, где в
    /// `m_RouterInfos` всегда лежит свой RI (`NetDb::Start`,
    /// `NetDb.cpp:77-88`): к длине хранилища прибавляется единица.
    pub fn expire_router_infos(&self, facts: &ExpirationFacts<'_>) -> ExpirationReport {
        let total = self.storage.len() + 1; // + свой RI, как в i2pd
        let total_floodfills = self.floodfills().count() + usize::from(facts.is_floodfill);
        let mut check_for_expiration =
            total > NETDB_MIN_ROUTERS && facts.uptime > NETDB_CHECK_FOR_EXPIRATION_UPTIME;
        let max_ms = duration_ms(NETDB_MAX_EXPIRATION_TIMEOUT);
        let timeout_ms = if check_for_expiration && facts.uptime > NETDB_EXPIRATION_UPTIME {
            if facts.is_floodfill {
                duration_ms(NETDB_FLOODFILL_EXPIRATION_TIMEOUT)
            } else {
                let min = duration_ms(NETDB_MIN_EXPIRATION_TIMEOUT);
                let extra = (max_ms - min) * NETDB_MIN_ROUTERS as u64 / total as u64;
                min + extra
            }
        } else {
            max_ms
        };
        let is_offline = check_for_expiration && facts.num_peers < NETDB_MIN_TRANSPORTS;
        let date = date_string(facts.now_ms / 1000);
        let now_s = facts.now_ms / 1000;
        let threshold_ms = duration_ms(NETDB_EXPIRATION_TIMEOUT_THRESHOLD);

        let mut report = ExpirationReport {
            checked: check_for_expiration,
            ..ExpirationReport::default()
        };
        let mut deleted = 0usize;
        let mut deleted_floodfills = 0usize;
        let mut plans = Vec::with_capacity(self.storage.len());

        for (ident, ri) in self.storage.snapshot() {
            let body = ri.body();
            // i2pd здесь смотрит `r->IsFloodfill ()`, а не caps
            // (`NetDb.cpp:707`).
            let is_floodfill = self.peer_is_floodfill(&ident, ri.as_ref());
            let was_unreachable = self.is_unreachable_flag(&ident);
            // `NetDb.cpp:703-704`: неистёкшая пометка профиля помечает RI.
            let mut unreachable = was_unreachable || self.profile_is_unreachable(&ident, now_s);

            // Снимаем флаг, если роутеров/флудфиллов мало или сеть офлайн.
            if unreachable
                && (total - deleted < NETDB_MIN_ROUTERS
                    || facts.is_low_rate
                    || is_offline
                    || (is_floodfill
                        && total_floodfills - deleted_floodfills < NETDB_MIN_FLOODFILLS))
            {
                unreachable = false;
            }

            if !unreachable
                && (body.reachable_transports().is_empty()
                    || (body.version.unwrap_or(0) < NETDB_MIN_ALLOWED_VERSION
                        && !body.is_high_bandwidth())
                    || facts.now_ms.saturating_add(threshold_ms) < body.timestamp
                    || (check_for_expiration
                        && facts.now_ms > body.timestamp.saturating_add(timeout_ms))
                    || (check_for_expiration
                        && facts.now_ms > body.timestamp.saturating_add(timeout_ms / 2)
                        && total > NETDB_NUM_ROUTERS_THRESHOLD
                        && !body.is_high_bandwidth()
                        && !is_floodfill
                        && (!facts.is_floodfill
                            || xor_distance(&create_routing_key(&ident, &date), facts.own)[0]
                                >= 0x02)))
            {
                unreachable = true;
            }

            // Подключённый или доверенный роутер всегда достижим.
            if unreachable && (facts.connected.contains(&ident) || facts.trusted.contains(&ident)) {
                unreachable = false;
            }

            if unreachable {
                if is_floodfill && deleted_floodfills < total_floodfills {
                    deleted_floodfills += 1;
                }
                if deleted < total {
                    deleted += 1;
                }
                if total - deleted < NETDB_MIN_ROUTERS {
                    check_for_expiration = false;
                }
            }
            if was_unreachable && !unreachable {
                report.revived += 1;
            }
            if !was_unreachable && unreachable {
                report.expired += 1;
            }
            if unreachable {
                report.unreachable += 1;
            }
            plans.push((ident, unreachable));
        }

        for (ident, unreachable) in plans {
            self.set_unreachable_flag(&ident, unreachable);
        }
        report
    }

    /// Удаляет записи, для которых `keep` вернул `false`.
    ///
    /// Используется для очистки устаревших RI (по timestamp), для
    /// удаления недостижимых, для лимита размера — критерий целиком
    /// на caller'е.
    pub fn retain<F>(&self, mut keep: F)
    where
        F: FnMut(&IdentHash, &FullRouterInfo) -> bool,
    {
        self.storage.retain(&mut |k, v| keep(k, v));
    }

    /// Возвращает `n` роутеров, ближайших к `target` по XOR-метрике.
    ///
    /// Используется для DHT-поиска: «кто ближайший к хешу, который
    /// я ищу». XOR-расстояние между двумя 256-битными хешами —
    /// побайтовый XOR, лексикографическое сравнение результата
    /// совпадает с числовым (big-endian).
    ///
    /// Параметр `filter` — опциональный предикат: например,
    /// «только floodfill'ы» или «только достижимые».
    ///
    /// Возвращает меньше `n`, если подходящих меньше.
    ///
    /// ## Сложность
    ///
    /// `O(N log N)` — сортируем всех подходящих. Для netDb на
    /// несколько тысяч роутеров это дешевле, чем поддерживать
    /// Kademlia-дерево (см. `KadDHT.cpp` в i2pd). Когда netDb
    /// перевалит за 10 000 — можно заменить на bucket-структуру.
    #[must_use]
    pub fn closest_to<F>(&self, target: &IdentHash, n: usize, filter: F) -> Vec<Arc<FullRouterInfo>>
    where
        F: Fn(&FullRouterInfo) -> bool,
    {
        if n == 0 {
            return Vec::new();
        }
        let mut candidates: Vec<(Arc<FullRouterInfo>, [u8; 32])> = self
            .storage
            .snapshot()
            .into_iter()
            .filter(|(_, ri)| filter(ri.as_ref()))
            .map(|(_, ri)| {
                let distance = xor_distance(ri.ident_hash(), target);
                (ri, distance)
            })
            .collect();
        // `[u8; 32]` лексикографически упорядочен по значению BE-числа,
        // так что `sort_unstable_by_key` даёт правильный порядок.
        candidates.sort_unstable_by_key(|(_, d)| *d);
        candidates.truncate(n);
        candidates.into_iter().map(|(ri, _)| ri).collect()
    }

    /// Удобная обёртка: `n` ближайших floodfill'ов к `target`.
    ///
    /// Частный случай [`Self::closest_to`] с фильтром «floodfill».
    #[must_use]
    pub fn closest_floodfills(&self, target: &IdentHash, n: usize) -> Vec<Arc<FullRouterInfo>> {
        self.closest_floodfills_excluding(target, n, &HashSet::new())
    }

    /// `n` ближайших floodfill'ов к `target`, кроме `excluded`.
    ///
    /// Соответствует `NetDb::GetClosestFloodfill` в i2pd: кандидаты,
    /// попавшие в `excluded`, не участвуют в выборе, поэтому в
    /// результат попадают именно `n` следующих по расстоянию (если
    /// они есть), а не «n минус исключённые».
    ///
    /// Недостижимые RI (по политике [`Self::is_reachable`]) и RI без
    /// валидных адресов **пропускаются**: i2pd в
    /// `GetClosestFloodfill` проверяет `!IsUnreachable () &&
    /// HasValidAddresses ()` (`NetDb.cpp:537`), иначе выбрал бы
    /// флудфиллом того, до кого нельзя достучаться.
    #[must_use]
    pub fn closest_floodfills_excluding(
        &self,
        target: &IdentHash,
        n: usize,
        excluded: &HashSet<IdentHash>,
    ) -> Vec<Arc<FullRouterInfo>> {
        let members = self.lock_floodfills().clone();
        self.closest_to(target, n, |ri| {
            members.contains(ri.ident_hash())
                && !excluded.contains(ri.ident_hash())
                && self.is_reachable(ri)
        })
    }

    /// `n` ближайших роутеров к `target` без фильтра по caps.
    ///
    /// Недостижимые RI пропускаются — как `NetDb::FindRandomRouter` /
    /// обход `m_RouterInfos` в i2pd (`NetDb.cpp:704`), которые
    /// отбрасывают `IsUnreachable` и неполные RI.
    #[must_use]
    pub fn closest_routers(&self, target: &IdentHash, n: usize) -> Vec<Arc<FullRouterInfo>> {
        self.closest_to(target, n, |ri| self.is_reachable(ri))
    }

    /// `n` ближайших **не**-флудфиллов для exploratory-ответа.
    ///
    /// Порт `NetDb::GetExploratoryNonFloodfill` (`NetDb.cpp:1362`):
    ///
    /// 1. выборка не-флудфиллов кэшируется на
    ///    [`NETDB_EXPLORATORY_SELECTION_UPDATE_INTERVAL`] (82 с) и
    ///    ограничена [`NETDB_MAX_EXPLORATORY_SELECTION_SIZE`] (500);
    /// 2. расстояние считается не до `target`, а до
    ///    [`create_routing_key`] — `SHA256(target || YYYYMMDD)`, чтобы
    ///    адресаты, как и в netDb, «переезжали» раз в сутки;
    /// 3. `excluded` отбрасывается уже на этапе сортировки.
    ///
    /// Время — текущее системное; в тестах используйте
    /// [`Self::exploratory_non_floodfills_at`].
    #[must_use]
    pub fn exploratory_non_floodfills(
        &self,
        target: &IdentHash,
        n: usize,
        excluded: &HashSet<IdentHash>,
    ) -> Vec<IdentHash> {
        self.exploratory_non_floodfills_at(target, n, excluded, now_ms())
    }

    /// [`Self::exploratory_non_floodfills`] с явным временем.
    ///
    /// Отдельный метод — шов для тестов кэша и суточной сортировки.
    #[must_use]
    pub fn exploratory_non_floodfills_at(
        &self,
        target: &IdentHash,
        n: usize,
        excluded: &HashSet<IdentHash>,
        now_ms: u64,
    ) -> Vec<IdentHash> {
        self.exploratory_non_floodfills_at_with_rate(target, n, excluded, now_ms, false)
    }

    /// То же, но с `checkIsReal` (`NetDb.cpp:1383-1387`).
    ///
    /// `check_is_real` — решение вызывающего: «точная доля успешных
    /// сборок ниже [`NETDB_TUNNEL_CREATION_RATE_THRESHOLD`]». i2pd
    /// читает глобальную долю прямо в `GetExploratoryNonFloodfill`; у
    /// нас её знает [`crate::RouterContext`], поэтому она приходит
    /// флагом, а не глобальным состоянием.
    ///
    /// При включённом флаге в выборку попадают только роутеры с
    /// «реальной» историей (`HasProfile && IsReal`), чтобы при плохой
    /// сети не раздавать пирам хеши случайных роутеров.
    #[must_use]
    pub fn exploratory_non_floodfills_at_with_rate(
        &self,
        target: &IdentHash,
        n: usize,
        excluded: &HashSet<IdentHash>,
        now_ms: u64,
        check_is_real: bool,
    ) -> Vec<IdentHash> {
        if n == 0 || self.storage.is_empty() {
            return Vec::new();
        }
        let interval_ms = u64::try_from(NETDB_EXPLORATORY_SELECTION_UPDATE_INTERVAL.as_millis())
            .unwrap_or(u64::MAX);
        let mut selection = self
            .exploratory
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let stale = selection
            .updated_ms
            .is_none_or(|updated| now_ms > updated.saturating_add(interval_ms));
        if stale {
            let now_secs = now_ms / 1000;
            let mut eligible: Vec<IdentHash> = self
                .storage
                .snapshot()
                .into_iter()
                .filter(|(_, ri)| {
                    !ri.body().caps.is_floodfill()
                        && self.is_reachable(ri.as_ref())
                        && (!check_is_real || self.profile_is_real(ri.ident_hash(), now_secs))
                })
                .map(|(ident, _)| ident)
                .collect();
            if eligible.len() > NETDB_MAX_EXPLORATORY_SELECTION_SIZE {
                // i2pd: `std::sample` из eligible в случайные 500.
                eligible.shuffle(&mut rand::rng());
                eligible.truncate(NETDB_MAX_EXPLORATORY_SELECTION_SIZE);
            }
            selection.idents = eligible;
            selection.updated_ms = Some(now_ms);
        }
        let key = create_routing_key(target, &date_string(now_ms / 1000));
        let mut sorted: Vec<(IdentHash, [u8; 32])> = selection
            .idents
            .iter()
            .filter(|ident| !excluded.contains(ident))
            .map(|ident| (*ident, xor_distance(&key, ident)))
            .collect();
        sorted.sort_by_key(|(_, distance)| *distance);
        sorted.truncate(n);
        let result = sorted.into_iter().map(|(ident, _)| ident).collect();
        drop(selection);
        result
    }
}

/// XOR-расстояние между двумя `IdentHash`.
///
/// Результат — `[u8; 32]`. Лексикографический порядок массива
/// совпадает с числовым порядком при интерпретации как BE-числа.
///
/// Публичный, потому что полезен и вне netDb — например, для
/// `CreateRoutingKey` и сравнения маршрутов.
#[must_use]
/// `Duration` в миллисекундах, насыщенно.
fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[must_use]
pub fn xor_distance(a: &IdentHash, b: &IdentHash) -> [u8; 32] {
    let mut d = [0u8; 32];
    let a = a.as_bytes();
    let b = b.as_bytes();
    for i in 0..32 {
        d[i] = a[i] ^ b[i];
    }
    d
}
