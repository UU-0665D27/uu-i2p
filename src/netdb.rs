//! `NetDb` — локальное хранилище `RouterInfo` других роутеров.
//!
//! Соответствует `NetDb` из i2pd: мапа `IdentHash → RouterInfo` плюс
//! Kademlia-выборка ближайших по XOR-метрике (для поиска floodfill'ов).
//!
//! ## Что хранится
//!
//! [`FullRouterInfo`] — identity + body + signature. Мы храним **полный**
//! RI, а не только `body`, потому что:
//!
//! - RI нужен целиком, чтобы отдать его peer'у в `DatabaseStore`;
//! - подпись уже проверена при парсинге, повторно проверять не надо;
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
//! - **Файловая персистентность профилей**: [`crate::profiling::RouterProfile`]
//!   живут в памяти (`peerProfiles/`, `Save`/`Load` в i2pd) и
//!   теряются при перезапуске.
//! - **Floodfill-подмножество**: отдельного индекса нет, `floodfills()`
//!   фильтрует по `is_floodfill()`. Когда floodfill'ов станет много,
//!   можно добавить отдельный `HashSet` — сейчас преждевременно.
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
//! Ре-включение ранее выключенного флудфилла (`NetDb::SetUnreachable`
//! там же) — `// TODO(floodfill)`: у нас нет отдельного признака
//! «объявлен флудфиллом, но выключен».

use crate::IdentHash;
use crate::config::DEFAULT_NET_ID;
use crate::ident_metrics::create_routing_key;
use crate::profiling::{PEER_PROFILE_EXPIRATION_TIMEOUT, RouterProfile};
use crate::router_info::FullRouterInfo;
use crate::timestamp::{date_string, now_ms};
use rand::Rng;
use rand::seq::SliceRandom;
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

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
/// (как и в i2pd), поэтому искать RI в `entries` на каждом запросе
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
    entries: HashMap<IdentHash, FullRouterInfo>,
    reachability: Box<dyn Reachability>,
    /// Кэш exploratory-выборки (`m_ExploratorySelection` в i2pd).
    ///
    /// `Mutex`, потому что выборка обновляется лениво из `&self`
    /// (как в i2pd, где `GetExploratoryNonFloodfill` — `const`-метод
    /// с `mutable`-полем), а `NetDb` живёт в `RouterContext` без
    /// `&mut` на пути ответа на `DatabaseLookup`.
    exploratory: Mutex<ExploratorySelection>,
    /// Профили пиров (`g_Profiles` / `RouterInfo::m_Profile` в i2pd).
    ///
    /// Отдельная мапа, а не поле `RouterInfo`: наш RI неизменяем.
    /// `Mutex` — по той же причине, что и у `exploratory`: профиль
    /// создаётся и меняется на пути выбора пира, где у нас только
    /// `&self` (в i2pd это `GetProfile()` с `mutable`-полем).
    profiles: Mutex<HashMap<IdentHash, RouterProfile>>,
}

impl Default for NetDb {
    fn default() -> Self {
        Self::new()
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
        Self {
            entries: HashMap::new(),
            reachability: Box::new(reachability),
            exploratory: Mutex::new(ExploratorySelection::default()),
            profiles: Mutex::new(HashMap::new()),
        }
    }

    /// Пустое хранилище для сети `net_id`.
    #[must_use]
    pub fn with_net_id(net_id: i32) -> Self {
        Self::with_reachability(I2pdReachability::new(net_id))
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
        !ri.is_unreachable_flag() && !self.reachability.is_unreachable(ri)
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
    /// Ре-включение ранее выключенного флудфилла
    /// (`r->SetFloodfill ()`) не реализовано: `// TODO(floodfill)`,
    /// у нас нет отдельного признака «объявлен, но выключен».
    pub fn set_unreachable(&mut self, ident: &IdentHash, unreachable: bool, now_s: u64) -> bool {
        if !self.entries.contains_key(ident) {
            return false;
        }
        let changed = self.set_unreachable_flag(ident, unreachable);
        self.update_profile(ident, now_s, |profile| {
            profile.set_unreachable(unreachable, now_s);
        });
        changed
    }

    /// Только флаг `RouterInfo::m_IsUnreachable`, без профиля.
    ///
    /// i2pd `RouterInfo::SetUnreachable`: так [`Self::expire_router_infos`]
    /// помечает RI (`NetDb.cpp:704`), не трогая профиль.
    fn set_unreachable_flag(&mut self, ident: &IdentHash, unreachable: bool) -> bool {
        self.entries
            .get_mut(ident)
            .is_some_and(|ri| ri.set_unreachable(unreachable))
    }

    /// Есть ли в хранилище RI с таким `IdentHash`, и если есть —
    /// недостижим ли он.
    ///
    /// `None` — записи нет.
    #[must_use]
    pub fn unreachable(&self, ident: &IdentHash) -> Option<bool> {
        self.entries.get(ident).map(|ri| !self.is_reachable(ri))
    }

    /// Захватывает мапу профилей, переживая отравление мьютекса.
    ///
    /// Профиль — статистика: после паники в другом потоке худшее, что
    /// может случиться, — неточные счётчики. Ронять из-за этого роутер
    /// (или фаззер) не нужно, поэтому `PoisonError` игнорируется, как и
    /// у [`Self::exploratory`].
    fn lock_profiles(&self) -> MutexGuard<'_, HashMap<IdentHash, RouterProfile>> {
        self.profiles.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Есть ли профиль для этого пира (`RouterInfo::HasProfile`).
    #[must_use]
    pub fn has_profile(&self, ident: &IdentHash) -> bool {
        self.lock_profiles().contains_key(ident)
    }

    /// Применяет обновление к профилю пира, создавая его при
    /// необходимости.
    ///
    /// Соответствует `UpdateRouterProfile` (`Profiling.cpp:424-452`) с
    /// немедленным применением: `GetRouterProfile` создаёт профиль и
    /// выставляет `last_access_time`, затем вызывается `update`.
    /// Возвращает результат `update`.
    pub fn update_profile<R>(
        &self,
        ident: &IdentHash,
        now_s: u64,
        update: impl FnOnce(&mut RouterProfile) -> R,
    ) -> R {
        let mut profiles = self.lock_profiles();
        let profile = profiles
            .entry(*ident)
            .or_insert_with(|| RouterProfile::new(now_s));
        profile.set_last_access_time(now_s);
        let result = update(profile);
        // Явно отпускаем мьютекс до возврата: вызывающий под ним ничего
        // не ждёт, а класть результат `drop` мьютекса на конец scope
        // (`clippy::significant_drop_tightening`) незачем.
        drop(profiles);
        result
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
        self.lock_profiles()
            .get_mut(ident)
            .is_some_and(|profile| profile.is_unreachable(now_s))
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
        self.lock_profiles()
            .get_mut(ident)
            .is_some_and(|profile| profile.is_bad(now_s, tunnel_creation_success_rate, rng))
    }

    /// Удаляет профили, не обновлявшиеся
    /// [`PEER_PROFILE_EXPIRATION_TIMEOUT`] (`DeleteObsoleteProfiles`,
    /// `Profiling.cpp:407-422`).
    ///
    /// Возвращает число удалённых профилей. `now_s` — секунды с epoch,
    /// как у `last_update_time` профиля.
    pub fn delete_obsolete_profiles(&mut self, now_s: u64) -> usize {
        let mut profiles = self.lock_profiles();
        let before = profiles.len();
        profiles.retain(|_, profile| {
            now_s.saturating_sub(profile.last_update_time()) < PEER_PROFILE_EXPIRATION_TIMEOUT
        });
        before - profiles.len()
    }

    /// Количество роутеров в хранилище.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Хранилище пусто?
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Есть ли RI с указанным `IdentHash`.
    #[must_use]
    pub fn contains(&self, ident: &IdentHash) -> bool {
        self.entries.contains_key(ident)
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
    /// Свежесть `timestamp`'а здесь **не** проверяется: `insert` — это
    /// низкоуровневое хранилище (им пользуются тесты и прямая загрузка
    /// netDb). Правило «из будущего / старше
    /// [`NETDB_MAX_EXPIRATION_TIMEOUT`]» из i2pd живёт в
    /// [`crate::router_context::RouterContext::handle_database_store`].
    pub fn insert(&mut self, ri: FullRouterInfo) -> bool {
        let ident = *ri.ident_hash();
        if let Some(existing) = self.entries.get_mut(&ident) {
            if ri.body().timestamp > existing.body().timestamp {
                *existing = ri;
                true
            } else {
                false
            }
        } else {
            self.entries.insert(ident, ri);
            true
        }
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
    /// - обновление, которое принесло недостижимый RI, **удаляет**
    ///   запись целиком (`NetDb.cpp:272-284`) — как и обновление RI из
    ///   будущего;
    /// - недостижимый RI, который не новее имеющегося, ничего не
    ///   трогает: i2pd сначала проверяет `IsNewer`, потом достижимость.
    ///
    /// Правило «флудфилл без профиля не считается настоящим»
    /// (`NetDb.cpp:297`) не переносим: профилей пиров у нас нет.
    pub fn add_router_info(&mut self, ri: FullRouterInfo) -> InsertOutcome {
        let ident = *ri.ident_hash();
        let reachable = self.is_reachable(&ri);

        if let Some(existing) = self.entries.get(&ident) {
            if ri.body().timestamp <= existing.body().timestamp {
                return InsertOutcome::Stale;
            }
            if !reachable {
                self.entries.remove(&ident);
                return InsertOutcome::Rejected;
            }
            self.entries.insert(ident, ri);
            return InsertOutcome::Updated;
        }

        if !reachable {
            return InsertOutcome::Rejected;
        }
        self.entries.insert(ident, ri);
        InsertOutcome::Inserted
    }

    /// Возвращает RI по `IdentHash`.
    #[must_use]
    pub fn get(&self, ident: &IdentHash) -> Option<&FullRouterInfo> {
        self.entries.get(ident)
    }

    /// Возвращает изменяемый RI по `IdentHash`.
    ///
    /// Изменение `body` без переподписи ломает инвариант «подпись
    /// валидна» — caller должен понимать, что делает.
    pub fn get_mut(&mut self, ident: &IdentHash) -> Option<&mut FullRouterInfo> {
        self.entries.get_mut(ident)
    }

    /// Удаляет RI, возвращает его, если был.
    pub fn remove(&mut self, ident: &IdentHash) -> Option<FullRouterInfo> {
        self.entries.remove(ident)
    }

    /// Удаляет всё.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Итератор по всем записям. Порядок не гарантирован.
    pub fn iter(&self) -> impl Iterator<Item = (&IdentHash, &FullRouterInfo)> {
        self.entries.iter()
    }

    /// Итератор по floodfill-роутерам.
    ///
    /// Floodfill — роутер с флагом `f` в caps. Эти роутеры участвуют
    /// в DHT: к ним идут `DatabaseLookup`, они хранят чужие RI и LS.
    pub fn floodfills(&self) -> impl Iterator<Item = (&IdentHash, &FullRouterInfo)> {
        self.entries
            .iter()
            .filter(|(_, ri)| ri.body().caps.is_floodfill())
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
    pub fn expire_router_infos(&mut self, facts: &ExpirationFacts<'_>) -> ExpirationReport {
        let total = self.entries.len() + 1; // + свой RI, как в i2pd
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
        let mut plans = Vec::with_capacity(self.entries.len());

        for (ident, ri) in &self.entries {
            let body = ri.body();
            let is_floodfill = body.is_floodfill();
            let was_unreachable = ri.is_unreachable_flag();
            // `NetDb.cpp:703-704`: неистёкшая пометка профиля помечает RI.
            let mut unreachable = was_unreachable || self.profile_is_unreachable(ident, now_s);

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
                            || xor_distance(&create_routing_key(ident, &date), facts.own)[0]
                                >= 0x02)))
            {
                unreachable = true;
            }

            // Подключённый или доверенный роутер всегда достижим.
            if unreachable && (facts.connected.contains(ident) || facts.trusted.contains(ident)) {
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
            plans.push((*ident, unreachable));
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
    pub fn retain<F>(&mut self, mut keep: F)
    where
        F: FnMut(&IdentHash, &FullRouterInfo) -> bool,
    {
        self.entries.retain(|k, v| keep(k, v));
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
    pub fn closest_to<F>(&self, target: &IdentHash, n: usize, filter: F) -> Vec<&FullRouterInfo>
    where
        F: Fn(&FullRouterInfo) -> bool,
    {
        if n == 0 {
            return Vec::new();
        }
        let mut candidates: Vec<(&FullRouterInfo, [u8; 32])> = self
            .entries
            .values()
            .filter(|ri| filter(ri))
            .map(|ri| (ri, xor_distance(ri.ident_hash(), target)))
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
    pub fn closest_floodfills(&self, target: &IdentHash, n: usize) -> Vec<&FullRouterInfo> {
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
    ) -> Vec<&FullRouterInfo> {
        self.closest_to(target, n, |ri| {
            ri.body().caps.is_floodfill()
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
    pub fn closest_routers(&self, target: &IdentHash, n: usize) -> Vec<&FullRouterInfo> {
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
        if n == 0 || self.entries.is_empty() {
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
                .entries
                .values()
                .filter(|ri| {
                    !ri.body().caps.is_floodfill()
                        && self.is_reachable(ri)
                        && (!check_is_real || self.profile_is_real(ri.ident_hash(), now_secs))
                })
                .map(|ri| *ri.ident_hash())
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
