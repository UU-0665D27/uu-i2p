//! Пул SSU2-соединений поверх одного UDP-сокета.
//!
//! Один `UdpSocket` — сколько угодно соединений: входящий пакет ищется в
//! таблице по `destConnID` (первые 8 байт, XOR-маска из последних 12 —
//! [`peek_dest_conn_id`]), дальше [`Ssu2Connection`] сам решает по роли и
//! состоянию, что с ним делать. Это зеркалит `SSU2Server::ProcessNextPacket`
//! (`SSU2.cpp:690`) и `m_Sessions` (ключ — **свой** `sourceConnID`,
//! `SSU2Session::GetConnID`, `SSU2Session.h:287`).
//!
//! ## Разделение обязанностей
//!
//! - [`Ssu2Pool`] — сокет, таблицы соединений, токены, таймеры (повторы,
//!   connect-таймаут, idle). **Не** знает про I2NP-диспетчеризацию:
//!   принятый `RouterInfo` отдаёт событием [`Ssu2Event::RouterInfo`].
//!   netDb нужен только для решения по `SessionConfirmed`
//!   ([`confirm_ssu2`]): RI кладётся туда **до** проверки адреса и `s=`,
//!   как `netdb.AddRouterInfo` в i2pd (`SSU2Session.cpp:1393-1407`).
//! - [`crate::ssu2_conn`] / [`crate::ssu2_engine`] — байты, состояния, решения.
//! - Вызывающий (в i2pd — `Transports`/`RouterContext`) проверяет `RouterInfo`
//!   и кладёт его в netDb.
//!
//! ## Модель
//!
//! Задача-владелец сокета синхронна внутри ([`PoolState`]), вся
//! асинхронность — в [`run`]: `select!` по сокету, каналу команд и тику
//! (40 мс, `SSU2_RESEND_INTERVAL`). Каждый обработчик складывает готовые
//! пакеты в `OutQueue`, и они уходят в сокет после обработки события — так
//! решения и I/O не смешиваются.
//!
//! Событийный канал — `try_send`: переполнение не блокирует пул, а теряет
//! событие с `warn` (в i2pd ту же роль играет
//! `SSU2_STOP_ACCEPTING_NEW_SESSIONS_QUEUE_SIZE`).
//!
//! ## Что НЕ реализовано
//!
//! - **Relay / Hole Punch** (`Introduce`, `WaitForIntroduction`): блоки
//!   отдаются наружу через [`crate::ssu2_engine::PendingBlock`], сессии этих
//!   типов не создаются. `PeerTest` (msg 1–4 в data-сессии и out-of-session
//!   msg 5–7) реализован здесь: пул — владелец сессий, ключей и кеша
//!   `RouterInfo`.
//! - **Размер очереди приёма** (`m_ReceivedPacketsQueue` /
//!   `SSU2_STOP_ACCEPTING_NEW_SESSIONS_QUEUE_SIZE`): поток приёма у нас
//!   один и не буферизует «на потом», ограничивать нечего.
//! - **Фильтр reserved-адресов на приёме** (`transports.IsInReservedRange`,
//!   `SSU2.cpp:766`) — опция `reservedrange`; см. замечание у
//!   [`PoolState::maybe_send_path_challenge`].
//!
//! Бан-лист адресов — [`crate::transport_ban::BanList`]: проверяется до
//! создания сессии (`SSU2.cpp:767`), а адрес попадает в него, когда
//! собеседник подсунул чужой `s` при опубликованном адресе
//! (`SSU2Session.cpp:1428`). Список задаётся
//! [`Ssu2Pool::with_socket_and_ban`] — им же пользуется NTCP2.
//! - **Полный обмен `Closing`/`ClosingConfirmed`**: [`Ssu2Pool::close`] шлёт
//!   `Termination` и сразу сообщает наружу `Disconnected` (сессия исчезает из
//!   карт и из `session_idents`), но сам `conn_id` ещё
//!   `SSU2_TERMINATION_CHECK_TIMEOUT` подтверждает чужие пакеты и молча
//!   игнорирует их содержимое (`Session::drain_until`): у i2pd сессия живёт
//!   столько же, но он ещё и держит пира в `m_SessionsByRouterHash`.
//!
//! Смена пути собеседника (`Path Challenge`/`Path Response`, i2pd
//! `ProcessData`, `SSU2Session.cpp:1752`) — реализована; из уборки i2pd
//! (`SSU2Session::CleanUp`) взят только пункт про неподтверждённый челлендж.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::RngExt;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::task::JoinHandle;
use tracing::{debug, trace, warn};

use crate::IdentHash;
use crate::config::{RouterConfig, Transport};
use crate::crypto::I2PX25519Keys;
use crate::error::{I2PError, Result};
use crate::i2np_message::I2npMessage;
use crate::net_mtu;
use crate::net_util::is_reserved_range;
use crate::netdb::NetDb;
use crate::private_keys::I2PPrivateKeys;
use crate::router_info::{FullRouterInfo, ROUTER_INFO_PROPERTY_VERSION};
use crate::router_info_address::I2PAddress;
use crate::session_confirmed::{SessionConfirmedNetDb, confirm_ssu2};
use crate::ssu2_block::{
    AddressBlock, NewTokenBlock, PeerTestBlock, RouterInfoBlock, Ssu2Block, Ssu2PeerTestCode,
    Ssu2TerminationReason,
};
use crate::ssu2_conn::{
    ConnContext, ConnParams, ConnReport, HandshakeRole, ResponderEnv, Ssu2Connection,
    peek_dest_conn_id, peek_long_header_ids, peek_message_type_with,
};
use crate::ssu2_engine::{PendingBlock, RecvReport, SendContext, TerminationAction};
use crate::ssu2_handshake::{HandshakeConfig, InitiatorHandshake, ResponderHandshake};
use crate::ssu2_header::{ConnectionId, SSU2_MIN_PACKET_SIZE, SSU2_VERSION, Ssu2MessageType};
use crate::ssu2_lifecycle::Ssu2SessionState;
use crate::ssu2_peer_test::{
    PEER_TEST_EXPIRATION, PEER_TEST_MIN_VERSION, PEER_TEST_RESEND_INTERVAL,
    PEER_TEST_RESEND_VARIANCE_MS, PeerTestMessage, PeerTestPacket, PeerTestRole, PeerTestSession,
    PeerTestSignedData, build_packet, open_packet, parse_payload, sign,
};
use crate::ssu2_policy::{
    DateTimeAction, I2pdCongestionPolicy, I2pdPolicy, SSU2_CLEANUP_INTERVAL,
    SSU2_TERMINATION_CHECK_TIMEOUT, SSU2_TERMINATION_TIMEOUT, SSU2_TOKEN_EXPIRATION_THRESHOLD,
    SSU2_TOKEN_EXPIRATION_TIMEOUT, Ssu2Policy,
};
use crate::ssu2_send::{RandomSource, append_address};
use crate::ssu2_token::{Token, TokenSource, TokenStore};
use crate::transport_ban::BanList;

/// Период тика обслуживания (i2pd `ScheduleResend`, `SSU2.cpp:1228`).
const SSU2_POOL_TICK: Duration = Duration::from_millis(40);

/// Ёмкость канала команд в задачу пула.
const COMMAND_QUEUE: usize = 64;

/// Ёмкость канала событий из задачи пула.
///
/// Переполнение возможно, только если вызывающий не читает
/// [`Ssu2Pool::next_event`]; тогда событие теряется с `warn` — так же, как
/// i2pd перестаёт принимать новые сессии при переполнении очереди.
const EVENT_QUEUE: usize = 256;

/// Пакеты, готовые к отправке: адрес и байты.
type OutQueue = Vec<(SocketAddr, Vec<u8>)>;

// --- локальные параметры -------------------------------------------------

/// Проверять ли reserved-диапазоны в `PeerTest`.
///
/// Отдельный enum вместо `bool`, чтобы не превращать [`Ssu2Local`] в
/// «мешок флагов» (и не глушить `clippy::struct_excessive_bools`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReservedCheck {
    /// Проверять: на non-routable адрес Алисы msg 5 не отправляется.
    /// Значение по умолчанию, как `reservedrange = true` в i2pd.
    #[default]
    Enabled,
    /// Не проверять (`reservedrange = false`) — нужно netns-стендам
    /// на приватных адресах.
    Disabled,
}

/// Локальные параметры SSU2-транспорта: свои ключи и `RouterInfo`.
///
/// Владение ключами (`I2PX25519Keys` не `Clone`) — на стороне вызывающего:
/// пул живёт в отдельной задаче, а `RouterConfig` держит static-ключ
/// NTCP2/SSU2. [`Ssu2Local::from_router_config`] восстанавливает пару из
/// приватного и публичного ключей конфига, поэтому конфиг остаётся целым.
pub struct Ssu2Local {
    /// Static X25519-ключ (`s=`); тот же, что у NTCP2.
    static_keys: I2PX25519Keys,
    /// Intro-ключ (`i=`).
    intro_key: [u8; 32],
    /// Свой подписанный `RouterInfo`.
    ri_bytes: Vec<u8>,
    /// Приватные ключи для подписи `PeerTest`. `None` — `PeerTest` как Charlie/Alice
    /// недоступен (пул поднимают из готовых частей без ключей).
    keys: Option<I2PPrivateKeys>,
    /// `IdentHash` из `ri_bytes`.
    ident: IdentHash,
    /// `netId` для заголовков.
    net_id: u8,
    /// Наш SSU2-интерфейс — IPv6 (влияет на размер payload'а).
    ipv6: bool,
    /// MTU своего SSU2-адреса IPv4 (`ssu->mtu` в RI, `0` — не задан).
    mtu4: u32,
    /// MTU своего SSU2-адреса IPv6.
    mtu6: u32,
    /// Роутер в тестовом режиме (`HandleDateTime`).
    testing: bool,
    /// `m_Server.IsSyncClockFromPeers()`.
    sync_clock_from_peers: bool,
    /// Проверять reserved-диапазоны (i2pd `Transports::IsCheckReserved`,
    /// ключ `reservedrange`). Влияет на `PeerTest`: на non-routable
    /// адрес Алисы msg 5 не отправляется (`5d082222`).
    reserved: ReservedCheck,
}

impl Ssu2Local {
    /// Собирает параметры из конфигурации роутера.
    ///
    /// `now_ms` — метка времени своего `RouterInfo` (параметром, чтобы тесты
    /// были детерминированными — как [`RouterConfig::build_router_info`]).
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`], если в конфиге нет SSU2 intro-ключа (то есть
    /// нет SSU2-endpoint'ов), ошибки сборки `RouterInfo`.
    pub fn from_router_config(cfg: &RouterConfig, now_ms: u64) -> Result<Self> {
        let intro_key = *cfg.ssu2_intro_key().ok_or(I2PError::Malformed(
            "ssu2 pool: config has no SSU2 intro key (no SSU2 endpoints)",
        ))?;
        let ri = cfg.build_router_info(now_ms)?;
        let (mtu4, mtu6) = own_ssu2_mtu(&ri);
        let ri_bytes = ri.to_buffer()?;
        let ipv6 = cfg
            .listen()
            .iter()
            .any(|ep| ep.transport == Transport::Ssu2 && ep.bind.is_ipv6());
        debug!(
            ident = %ri.ident_hash().to_base64(),
            ipv6,
            ri_len = ri_bytes.len(),
            "Ssu2Local::from_router_config: local parameters ready"
        );
        Ok(Self {
            static_keys: I2PX25519Keys::from_private(
                &cfg.ssu2_static().private_key(),
                Some(cfg.ssu2_static().public_key()),
            ),
            intro_key,
            ri_bytes,
            ident: *ri.ident_hash(),
            net_id: cfg.net_id(),
            ipv6,
            mtu4,
            mtu6,
            testing: false,
            sync_clock_from_peers: false,
            reserved: if cfg.allow_reserved_advertise() {
                ReservedCheck::Disabled
            } else {
                ReservedCheck::Enabled
            },
            keys: Some(cfg.keys().clone()),
        })
    }

    /// Собирает параметры из готовых частей (для тестов и встраивания).
    ///
    /// # Errors
    ///
    /// [`I2PError`], если `ri_bytes` не разбирается как `RouterInfo`.
    pub fn new(
        static_keys: I2PX25519Keys,
        intro_key: [u8; 32],
        ri_bytes: Vec<u8>,
        net_id: u8,
        ipv6: bool,
    ) -> Result<Self> {
        let ri = FullRouterInfo::from_buffer(&ri_bytes)?;
        let (mtu4, mtu6) = own_ssu2_mtu(&ri);
        Ok(Self {
            static_keys,
            intro_key,
            ri_bytes,
            ident: *ri.ident_hash(),
            net_id,
            ipv6,
            mtu4,
            mtu6,
            testing: false,
            sync_clock_from_peers: false,
            reserved: ReservedCheck::Enabled,
            keys: None,
        })
    }

    /// Добавляет приватные ключи для подписи `PeerTest` (роли Alice и Charlie).
    #[must_use]
    pub fn with_private_keys(mut self, keys: I2PPrivateKeys) -> Self {
        self.keys = Some(keys);
        self
    }

    /// Роутер в тестовом режиме (i2pd `SetTesting`).
    #[must_use]
    pub const fn with_testing(mut self, testing: bool) -> Self {
        self.testing = testing;
        self
    }

    /// Синхронизировать часы с собеседником (i2pd `IsSyncClockFromPeers`).
    #[must_use]
    pub const fn with_sync_clock_from_peers(mut self, sync: bool) -> Self {
        self.sync_clock_from_peers = sync;
        self
    }

    /// Проверять reserved-диапазоны (i2pd `Transports::SetCheckReserved`,
    /// ключ `reservedrange`). По умолчанию проверка включена, как в i2pd.
    #[must_use]
    pub const fn with_check_reserved(mut self, check: bool) -> Self {
        self.reserved = if check {
            ReservedCheck::Enabled
        } else {
            ReservedCheck::Disabled
        };
        self
    }

    /// Включена ли проверка reserved-диапазонов.
    #[must_use]
    pub const fn check_reserved(&self) -> bool {
        matches!(self.reserved, ReservedCheck::Enabled)
    }

    /// Intro-ключ (`i=`).
    #[must_use]
    pub const fn intro_key(&self) -> &[u8; 32] {
        &self.intro_key
    }

    /// Свой `RouterInfo`.
    #[must_use]
    pub fn ri_bytes(&self) -> &[u8] {
        &self.ri_bytes
    }

    /// Свой `IdentHash`.
    #[must_use]
    pub const fn ident(&self) -> &IdentHash {
        &self.ident
    }

    /// Наш SSU2-интерфейс — IPv6.
    #[must_use]
    pub const fn ipv6(&self) -> bool {
        self.ipv6
    }

    /// MTU своего SSU2-адреса семейства — `FindLocalAddress ()` →
    /// `addr->ssu->mtu` (`SSU2Session.cpp:2981-2984`).
    #[must_use]
    pub const fn mtu(&self, ipv6: bool) -> u32 {
        if ipv6 { self.mtu6 } else { self.mtu4 }
    }

    /// Эффективный MTU сессии (`AdjustMaxPayloadSize`,
    /// `SSU2Session.cpp:2987-3001`): MTU локального адреса (если задан,
    /// иначе [`SSU2_MAX_PACKET_SIZE`]), урезанный MTU собеседника, затем
    /// кламп в `[1280, 1500]` (`SSU2_MIN_PACKET_SIZE`/`SSU2_MAX_PACKET_SIZE`
    /// из [`crate::ssu2_policy`], не путать с минимальным размером пакета
    /// заголовка).
    #[must_use]
    pub fn session_mtu(&self, ipv6: bool, remote_mtu: u32) -> usize {
        net_mtu::session_mtu(self.mtu(ipv6), remote_mtu)
    }

    /// Максимальный размер payload'а data-пакета семейства `ipv6` с
    /// учётом MTU собеседника (`m_Address->ssu->mtu`).
    #[must_use]
    pub fn max_payload_for(&self, ipv6: bool, remote_mtu: u32) -> usize {
        I2pdPolicy.max_payload_size(ipv6, self.session_mtu(ipv6, remote_mtu))
    }

    /// Конфигурация заголовков handshake-пакетов для семейства `ipv6`
    /// при MTU `mtu`.
    ///
    /// i2pd собирает handshake-пакеты с тем же `m_MaxPayloadSize`, что и
    /// data-пакеты (`SendSessionRequest`, `SSU2Session.cpp:798-807`), так
    /// что `SessionConfirmed` фрагментируется по реальному MTU.
    #[must_use]
    const fn handshake_config(&self, ipv6: bool, mtu: usize) -> HandshakeConfig {
        HandshakeConfig {
            version: SSU2_VERSION,
            net_id: self.net_id,
            ipv6,
            mtu,
        }
    }

    /// Копия static-пары: `InitiatorHandshake`/`ResponderHandshake` забирают
    /// ключ по значению, а сессий много.
    fn static_keys_copy(&self) -> I2PX25519Keys {
        I2PX25519Keys::from_private(
            &self.static_keys.private_key(),
            Some(self.static_keys.public_key()),
        )
    }
}

impl std::fmt::Debug for Ssu2Local {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ssu2Local")
            .field("ident", &self.ident.to_base64())
            .field("intro_key", &"<secret>")
            .field("ri_len", &self.ri_bytes.len())
            .field("net_id", &self.net_id)
            .field("ipv6", &self.ipv6)
            .field("check_reserved", &self.check_reserved())
            .finish_non_exhaustive()
    }
}

// --- события и команды ---------------------------------------------------

/// Событие из пула (наружу — вызывающему).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ssu2Event {
    /// Соединение установлено (i2pd `Transports::PeerConnected`).
    Established {
        /// Собеседник.
        ident: IdentHash,
        /// Сессию приняли мы (`true`), а не набирали сами.
        ///
        /// Нужно профилю пира: i2pd зовёт `RouterProfile::Connected`
        /// для входящей сессии любого транспорта и для исходящей
        /// только NTCP2 (`Transports.cpp:965-1010`). Успешное
        /// исходящее SSU2-соединение может идти через introducer'ы и
        /// прямой достижимости не доказывает.
        incoming: bool,
    },
    /// Принято I2NP-сообщение.
    Message {
        /// От кого.
        from: IdentHash,
        /// Само сообщение.
        message: I2npMessage,
    },
    /// Собеседник прислал `RouterInfo` (в `SessionConfirmed` или блоком в
    /// data-пакете). Caller может положить его в netDb.
    RouterInfo {
        /// От кого.
        from: IdentHash,
        /// Сырые байты `RouterInfo`.
        ri_bytes: Vec<u8>,
    },
    /// Соединение завершено (по своей инициативе, по `Termination`, по
    /// таймауту или из-за ошибки).
    Disconnected {
        /// С кем.
        ident: IdentHash,
    },
    /// Собеседник сообщил, каким видит наш внешний адрес (блок `Address` в
    /// payload'е `Retry`/`SessionCreated`; i2pd `HandleAddress` →
    /// `i2p::context.UpdateAddress`, `SSU2Session.cpp:2104`).
    ///
    /// Что с этим делать (публиковать ли адрес в своём `RouterInfo`) решает
    /// роутер: пул только сообщает наблюдение.
    ExternalAddress {
        /// Наш адрес, каким его видит собеседник.
        addr: SocketAddr,
        /// Через какую сессию узнали (если `RouterInfo` собеседника уже
        /// известен).
        from: Option<IdentHash>,
    },
    /// `PeerTest` дошёл до конца: Charlie (msg 7) сообщил, каким видит нас.
    /// i2pd по этим данным выставляет статус роутера
    /// (`SSU2OutOfSession.cpp:138-166`); решение — за вызывающим.
    PeerTestResult {
        /// Боб, через которого шёл тест.
        bob: IdentHash,
        /// Charlie (если известен).
        charlie: Option<IdentHash>,
        /// Наш endpoint по мнению Charlie (блок `Address` в msg 7).
        addr: Option<SocketAddr>,
    },
}

/// Команда в задачу пула.
enum Command {
    /// Установить соединение с роутером по его `RouterInfo`.
    Connect {
        /// `RouterInfo` собеседника.
        ri_bytes: Vec<u8>,
        /// Адрес вместо опубликованного в `RouterInfo` (для [`Ssu2Pool::connect_to`]).
        addr: Option<SocketAddr>,
        /// Ответ: `IdentHash` (сразу после отправки первого пакета).
        reply: oneshot::Sender<Result<IdentHash>>,
    },
    /// Отправить I2NP-сообщение собеседнику.
    Send {
        /// Кому.
        ident: IdentHash,
        /// Что.
        message: I2npMessage,
        /// Ответ об успешной постановке в очередь.
        reply: oneshot::Sender<Result<()>>,
    },
    /// Завершить соединение.
    Close {
        /// С кем.
        ident: IdentHash,
        /// `true`, если сессия была.
        reply: oneshot::Sender<bool>,
    },
    /// Список `IdentHash` известных сессий.
    Sessions {
        /// Ответ.
        reply: oneshot::Sender<Vec<IdentHash>>,
    },
    /// `m_MaxPayloadSize` установленной сессии.
    MaxPayload {
        /// С кем.
        ident: IdentHash,
        /// Ответ: размер payload'а, если сессия есть.
        reply: oneshot::Sender<Option<usize>>,
    },
    /// Начать `PeerTest` через установленную сессию (роль Alice).
    StartPeerTest {
        /// Боб — установленная сессия с ним.
        ident: IdentHash,
        /// Ответ: ошибка постановки/отправки msg 1.
        reply: oneshot::Sender<Result<()>>,
    },
}

// --- пул -----------------------------------------------------------------

/// Пул SSU2-соединений на одном UDP-сокете.
pub struct Ssu2Pool {
    /// Канал команд в задачу пула.
    cmds: mpsc::Sender<Command>,
    /// Канал событий из задачи пула.
    events: Mutex<mpsc::Receiver<Ssu2Event>>,
    /// Адрес сокета.
    local_addr: SocketAddr,
    /// Свой `IdentHash`.
    ident: IdentHash,
    /// Общий netDb (передаёт роутер). `std`-блокировка: её держат только
    /// на время клонирования `Arc`.
    netdb: Arc<StdMutex<Option<Arc<NetDb>>>>,
    /// Задача пула (abort при drop).
    task: JoinHandle<()>,
}

impl Ssu2Pool {
    /// Привязывает новый UDP-сокет и запускает пул.
    ///
    /// # Errors
    ///
    /// [`I2PError::Io`] при ошибке `bind`.
    pub async fn bind(bind: SocketAddr, local: Ssu2Local) -> Result<Self> {
        let socket = UdpSocket::bind(bind)
            .await
            .map_err(|e| I2PError::Io(format!("ssu2 pool: bind {bind}: {e}")))?;
        Self::with_socket(socket, local)
    }

    /// Запускает пул на уже привязанном сокете.
    ///
    /// Нужен, когда адрес сокета должен быть известен до сборки своего
    /// `RouterInfo` (публикуемый SSU2-адрес с реальным портом).
    ///
    /// Список банов — свой; чтобы делить его с NTCP2, см.
    /// [`Self::with_socket_and_ban`].
    ///
    /// # Errors
    ///
    /// [`I2PError::Io`] при ошибке `local_addr`.
    pub fn with_socket(socket: UdpSocket, local: Ssu2Local) -> Result<Self> {
        Self::with_socket_and_ban(socket, local, Arc::new(BanList::new()))
    }

    /// То же, но со своим (общим с NTCP2) списком банов.
    ///
    /// i2pd держит один `m_BanList` на все транспорты
    /// (`libi2pd/Transports.h`).
    ///
    /// # Errors
    ///
    /// [`I2PError::Io`] при ошибке `local_addr`.
    pub fn with_socket_and_ban(
        socket: UdpSocket,
        local: Ssu2Local,
        ban: Arc<BanList>,
    ) -> Result<Self> {
        let local_addr = socket
            .local_addr()
            .map_err(|e| I2PError::Io(format!("ssu2 pool: local_addr: {e}")))?;
        let ident = *local.ident();
        let (cmds, cmds_rx) = mpsc::channel(COMMAND_QUEUE);
        let (events_tx, events_rx) = mpsc::channel(EVENT_QUEUE);
        let netdb = Arc::new(StdMutex::new(None));
        let task = tokio::spawn(run(
            socket,
            local,
            cmds_rx,
            events_tx,
            ban,
            Arc::clone(&netdb),
        ));
        debug!(%local_addr, "Ssu2Pool::with_socket: pool started");
        Ok(Self {
            cmds,
            events: Mutex::new(events_rx),
            local_addr,
            ident,
            netdb,
            task,
        })
    }

    /// Адрес сокета.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Свой `IdentHash`.
    #[must_use]
    pub const fn ident(&self) -> &IdentHash {
        &self.ident
    }

    /// Передаёт пулу общий netDb.
    ///
    /// RI из `SessionConfirmed` кладётся туда до проверки адреса и `s=`,
    /// как `netdb.AddRouterInfo` в i2pd (`SSU2Session.cpp:1393-1407`).
    pub fn attach_netdb(&self, netdb: Arc<NetDb>) {
        *self
            .netdb
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(netdb);
    }

    /// Начинает соединение с роутером, чей `RouterInfo` передан.
    ///
    /// Возвращается сразу после отправки `SessionRequest`/`TokenRequest`
    /// (как i2pd `SSU2Server::CreateSession`): о готовности сообщит
    /// [`Ssu2Event::Established`].
    ///
    /// # Errors
    ///
    /// - [`I2PError::Malformed`] — нет опубликованного SSU2-адреса в `RI`
    ///   или соединение с этим endpoint'ом уже устанавливается;
    /// - [`I2PError::Io`] — пул остановлен.
    pub async fn connect(&self, remote_ri_bytes: &[u8]) -> Result<IdentHash> {
        self.send_connect(remote_ri_bytes, None).await
    }

    /// Начинает соединение с роутером, но адрес берёт из `addr`, а не из
    /// опубликованного SSU2-адреса в `RouterInfo`.
    ///
    /// Ключи (`s=`, `i=`) всё равно берутся из `RouterInfo` — подменяется
    /// только транспортный адрес. Нужно, когда опубликованный адрес
    /// недостижим с нашей стороны (NAT, тест на localhost); i2pd в
    /// `SSU2Server::CreateSession` такого выбора не даёт и всегда идёт на
    /// опубликованный адрес.
    ///
    /// # Errors
    ///
    /// Как у [`Self::connect`].
    pub async fn connect_to(&self, remote_ri_bytes: &[u8], addr: SocketAddr) -> Result<IdentHash> {
        self.send_connect(remote_ri_bytes, Some(addr)).await
    }

    async fn send_connect(
        &self,
        remote_ri_bytes: &[u8],
        addr: Option<SocketAddr>,
    ) -> Result<IdentHash> {
        let (reply, wait) = oneshot::channel();
        self.cmds
            .send(Command::Connect {
                ri_bytes: remote_ri_bytes.to_vec(),
                addr,
                reply,
            })
            .await
            .map_err(|_| I2PError::Io("ssu2 pool: command channel closed".into()))?;
        wait.await
            .map_err(|_| I2PError::Io("ssu2 pool: connect task dropped".into()))?
    }

    /// Ставит I2NP-сообщение в очередь собеседнику.
    ///
    /// До установления соединения сообщение ждёт в очереди сессии (i2pd
    /// `m_IntermediateQueue`), после — уходит в `SendQueue`.
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`], если сессии с таким `IdentHash` нет.
    pub async fn send_to(&self, ident: &IdentHash, message: I2npMessage) -> Result<()> {
        let (reply, wait) = oneshot::channel();
        self.cmds
            .send(Command::Send {
                ident: *ident,
                message,
                reply,
            })
            .await
            .map_err(|_| I2PError::Io("ssu2 pool: command channel closed".into()))?;
        wait.await
            .map_err(|_| I2PError::Io("ssu2 pool: send task dropped".into()))?
    }

    /// Запускает проверку своего внешнего адреса (`PeerTest`, роль Alice).
    ///
    /// Отправляет msg 1 Бобу `ident`; результат придёт событием
    /// [`Ssu2Event::PeerTestResult`] (или не придёт — i2pd в этом случае
    /// просто ждёт таймаут).
    ///
    /// # Errors
    ///
    /// - [`I2PError::Malformed`] — с `ident` нет установленной сессии, у
    ///   `Ssu2Local` нет приватных ключей (см.
    ///   [`Ssu2Local::with_private_keys`]);
    /// - [`I2PError::Io`] — пул остановлен.
    pub async fn start_peer_test(&self, ident: &IdentHash) -> Result<()> {
        let (reply, wait) = oneshot::channel();
        self.cmds
            .send(Command::StartPeerTest {
                ident: *ident,
                reply,
            })
            .await
            .map_err(|_| I2PError::Io("ssu2 pool: command channel closed".into()))?;
        wait.await
            .map_err(|_| I2PError::Io("ssu2 pool: peer test task dropped".into()))?
    }

    /// Ждёт следующего события от любой сессии.
    ///
    /// # Errors
    ///
    /// [`I2PError::Io`], если пул остановлен.
    pub async fn next_event(&self) -> Result<Ssu2Event> {
        let mut events = self.events.lock().await;
        events
            .recv()
            .await
            .ok_or_else(|| I2PError::Io("ssu2 pool: event channel closed".into()))
    }

    /// Завершает соединение с `ident`.
    ///
    /// Отправляет `Termination` и сразу забывает сессию (i2pd ждёт
    /// подтверждения в состоянии `Closing`).
    ///
    /// # Errors
    ///
    /// [`I2PError::Io`], если пул остановлен.
    pub async fn close(&self, ident: &IdentHash) -> Result<bool> {
        let (reply, wait) = oneshot::channel();
        self.cmds
            .send(Command::Close {
                ident: *ident,
                reply,
            })
            .await
            .map_err(|_| I2PError::Io("ssu2 pool: command channel closed".into()))?;
        wait.await
            .map_err(|_| I2PError::Io("ssu2 pool: close task dropped".into()))
    }

    /// `IdentHash` всех известных сессий (и устанавливающихся тоже).
    ///
    /// # Errors
    ///
    /// [`I2PError::Io`], если пул остановлен.
    pub async fn session_idents(&self) -> Result<Vec<IdentHash>> {
        let (reply, wait) = oneshot::channel();
        self.cmds
            .send(Command::Sessions { reply })
            .await
            .map_err(|_| I2PError::Io("ssu2 pool: command channel closed".into()))?;
        wait.await
            .map_err(|_| I2PError::Io("ssu2 pool: sessions task dropped".into()))
    }

    /// `m_MaxPayloadSize` сессии с `ident` — i2pd
    /// `SSU2Session::GetMaxPayloadSize` (`SSU2Session.h:307`).
    ///
    /// `None` — сессии нет. Значение учитывает MTU своего адреса и MTU,
    /// опубликованный собеседником (`AdjustMaxPayloadSize`,
    /// `SSU2Session.cpp:2987-3004`).
    ///
    /// # Errors
    ///
    /// [`I2PError::Io`], если пул остановлен.
    pub async fn session_max_payload(&self, ident: &IdentHash) -> Result<Option<usize>> {
        let (reply, wait) = oneshot::channel();
        self.cmds
            .send(Command::MaxPayload {
                ident: *ident,
                reply,
            })
            .await
            .map_err(|_| I2PError::Io("ssu2 pool: command channel closed".into()))?;
        wait.await
            .map_err(|_| I2PError::Io("ssu2 pool: max payload task dropped".into()))
    }
}

impl Drop for Ssu2Pool {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl std::fmt::Debug for Ssu2Pool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ssu2Pool")
            .field("local_addr", &self.local_addr)
            .field("ident", &self.ident.to_base64())
            .finish_non_exhaustive()
    }
}

// --- задача пула ---------------------------------------------------------

/// Одно соединение в пуле.
struct Session {
    /// Драйвер рукопожатия + data phase.
    conn: Ssu2Connection,
    /// Адрес собеседника.
    remote: SocketAddr,
    /// `IdentHash` собеседника (у инициатора известен сразу, у ответчика —
    /// после `RouterInfo` в `SessionConfirmed`).
    ident: Option<IdentHash>,
    /// Соединение установлено.
    established: bool,
    /// `RouterInfo` собеседника (если известен). Нужен для пересылки в
    /// `PeerTest` msg 2/4: i2pd берёт `m_RemoteRouterInfo`.
    remote_ri: Vec<u8>,
    /// Мы инициатор (`IsOutgoing`).
    outgoing: bool,
    /// Отправленный `Path Challenge` и адрес, на который он ушёл, — ждём
    /// `Path Response` (i2pd `m_PathChallenge` = `(challenge, endpoint)`).
    ///
    /// Само значение челленджа живёт в движке
    /// ([`Ssu2DataSession::path_challenge_sent`]); пул помнит адрес и время
    /// отправки, чтобы обновить `remote` и закрыть сессию, если ответа нет.
    path_challenge: Option<(SocketAddr, Duration)>,
    /// I2NP-сообщения, ждущие установления (i2pd `m_IntermediateQueue`).
    queue: VecDeque<I2npMessage>,
    /// До какого момента «доигрываем» закрытую сессию.
    ///
    /// [`PoolState::close_session`] убирает сессию из `by_ident` (и сообщает
    /// наружу `Disconnected`) сразу, но сам `conn_id` ещё живёт: так мы
    /// успеваем подтвердить (Ack) пакеты, которые собеседник отправил
    /// раньше, чем получил `Termination`. i2pd держит такую сессию в
    /// `Closing` до тика терминации
    /// ([`SSU2_TERMINATION_CHECK_TIMEOUT`]); без этого его окно
    /// переполняется (`Outgoing messages queue ... is semi-full`) и
    /// `Termination` переотправляется до лимита (`Resend`).
    drain_until: Option<Duration>,
    /// `Disconnected` по этой сессии уже отправлен.
    ///
    /// Один `conn_id` — не более одного события: при закрытии мы сообщаем
    /// сразу, а когда доигранная сессия наконец исчезает — молчим (иначе
    /// роутер узнал бы о разрыве дважды, а при быстром переподключении ещё
    /// и «убил» бы уже новую сессию).
    disconnected: bool,
}

/// Состояние пересланного Бобом `PeerTest` (msg 1 → msg 2).
#[derive(Debug, Clone, Copy)]
struct ForwardedPeerTest {
    /// Сессия Алисы (куда Боб вернёт msg 4).
    alice: ConnectionId,
    /// Когда запись создана (для уборки).
    created: Duration,
}

/// Состояние `PeerTest`, запрошенного Алисой.
#[derive(Debug, Clone, Copy)]
struct RequestedPeerTest {
    /// Out-of-session сессия Алисы (msg 5–7).
    session: ConnectionId,
    /// Боб, через которого идёт тест.
    bob: IdentHash,
    /// Когда запись создана (для уборки).
    created: Duration,
}

/// Состояние задачи пула (всё синхронно).
struct PoolState {
    /// Свои параметры.
    local: Ssu2Local,
    /// Политика SSU2 (i2pd).
    policy: I2pdPolicy,
    /// Политика перегрузки (i2pd).
    congestion: I2pdCongestionPolicy,
    /// Токены входящие/исходящие (`SSU2Server::m_IncomingTokens`).
    tokens: TokenStore,
    /// Соединения по нашему `sourceConnID`.
    sessions: HashMap<ConnectionId, Session>,
    /// Устанавливающиеся исходящие соединения по адресу
    /// (`m_PendingOutgoingSessions`).
    by_endpoint: HashMap<SocketAddr, ConnectionId>,
    /// Соединения по `IdentHash` (`m_SessionsByRouterHash`).
    by_ident: HashMap<IdentHash, ConnectionId>,
    /// Кеш `RouterInfo` собеседников по `IdentHash`: нужен, чтобы найти
    /// Charlie по хешу из msg 3/4 (i2pd держит RI в netDb).
    ri_cache: HashMap<IdentHash, Vec<u8>>,
    /// Пересланные Бобом `PeerTest`: `nonce` → сессия Алисы. Пока запись
    /// жива, Боб принимает msg 3 и возвращает Алисе msg 4.
    forwarded_peer_tests: HashMap<u32, ForwardedPeerTest>,
    /// `PeerTest` Алисы: `nonce` → out-of-session сессия (ключ — наш
    /// `sourceConnID`). Нужен, чтобы msg 4 в data-сессии нашёл сессию.
    requested_peer_tests: HashMap<u32, RequestedPeerTest>,
    /// Out-of-session сессии msg 5–7 по нашему `sourceConnID`
    /// (i2pd `m_PeerTestSessions` в `SSU2Server`).
    peer_test_sessions: HashMap<ConnectionId, PeerTestSession>,
    /// Забаненные адреса (i2pd `Transports::m_BanList`).
    ban: Arc<BanList>,
    /// Общий netDb (передаёт роутер).
    netdb: Arc<StdMutex<Option<Arc<NetDb>>>>,
    /// Канал событий наружу.
    events: mpsc::Sender<Ssu2Event>,
}

impl PoolState {
    /// Новое состояние.
    fn new(
        local: Ssu2Local,
        events: mpsc::Sender<Ssu2Event>,
        ban: Arc<BanList>,
        netdb: Arc<StdMutex<Option<Arc<NetDb>>>>,
    ) -> Self {
        Self {
            local,
            policy: I2pdPolicy,
            congestion: I2pdCongestionPolicy,
            tokens: TokenStore::new(),
            sessions: HashMap::new(),
            by_endpoint: HashMap::new(),
            by_ident: HashMap::new(),
            ri_cache: HashMap::new(),
            forwarded_peer_tests: HashMap::new(),
            requested_peer_tests: HashMap::new(),
            peer_test_sessions: HashMap::new(),
            ban,
            netdb,
            events,
        }
    }

    /// Общий netDb, если роутер его уже передал.
    fn netdb(&self) -> Option<Arc<NetDb>> {
        self.netdb
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Отправляет событие наружу, не блокируя задачу.
    fn emit(&self, event: Ssu2Event) {
        trace!(?event, "emit: event");
        if self.events.try_send(event).is_err() {
            warn!("emit: event queue is full or closed; event dropped");
        }
    }

    // --- обработка входных событий ---------------------------------------

    /// Один входящий датаграм (i2pd `ProcessNextPacket`, `SSU2.cpp:690`).
    fn on_datagram(&mut self, buf: &mut [u8], len: usize, from: SocketAddr, out: &mut OutQueue) {
        if len < SSU2_MIN_PACKET_SIZE {
            trace!(len, %from, "on_datagram: packet too short");
            return;
        }
        let Some(dest) = peek_dest_conn_id(&buf[..len], self.local.intro_key()) else {
            return;
        };
        // Out-of-session PeerTest (msg 5–7): ключ — наш `sourceConnID`.
        if self.peer_test_sessions.contains_key(&dest) {
            self.handle_peer_test_packet(&mut buf[..len], dest, from, out);
            return;
        }
        // Как в i2pd: сперва поиск по `destConnID` (`m_Sessions`), и только
        // если не нашли — по адресу (`m_PendingOutgoingSessions`).
        let key = if self.sessions.contains_key(&dest) {
            Some(dest)
        } else {
            self.by_endpoint.get(&from).copied()
        };
        if let Some(key) = key {
            self.deliver(key, &mut buf[..len], from, out);
        } else {
            // i2pd (`SSU2.cpp:767`) до создания сессии проверяет
            // banned-адрес: остальные датаграммы от него молча
            // отбрасываются.
            if self.ban.is_banned(from.ip(), unix_now().0) {
                warn!(%from, "on_datagram: пакет от забаненного адреса; игнорируем");
                return;
            }
            self.start_incoming(&mut buf[..len], from, out);
        }
    }

    /// Команда от вызывающего.
    fn on_command(&mut self, command: Command, out: &mut OutQueue) {
        match command {
            Command::Connect {
                ri_bytes,
                addr,
                reply,
            } => {
                let result = self.start_connect(&ri_bytes, addr, out);
                let _ = reply.send(result);
            }
            Command::Send {
                ident,
                message,
                reply,
            } => {
                let result = self.send_i2np(&ident, message, out);
                let _ = reply.send(result);
            }
            Command::Close { ident, reply } => {
                let _ = reply.send(self.close_session(&ident, out));
            }
            Command::Sessions { reply } => {
                let _ = reply.send(self.by_ident.keys().copied().collect());
            }
            Command::MaxPayload { ident, reply } => {
                let max_payload = self
                    .by_ident
                    .get(&ident)
                    .and_then(|key| self.sessions.get(key))
                    .map(|session| session.conn.params().max_payload);
                let _ = reply.send(max_payload);
            }
            Command::StartPeerTest { ident, reply } => {
                let result = self.start_peer_test(&ident, out);
                let _ = reply.send(result);
            }
        }
    }

    /// Тик обслуживания: таймеры, повторы, очистка токенов.
    fn on_tick(&mut self, out: &mut OutQueue) {
        let now = now();
        self.tokens.cleanup(unix_now().1);
        self.tick_peer_tests(now, out);
        let keys: Vec<ConnectionId> = self.sessions.keys().copied().collect();
        for key in keys {
            if self.sessions.contains_key(&key) {
                self.tick_session(key, now, out);
            }
        }
    }

    /// Тик «доигрывания» закрытой сессии (см.
    /// [`PoolState::close_session`]).
    ///
    /// Сессия уже убрана из `by_ident`, но по `conn_id` ещё живёт: так мы
    /// успеваем подтвердить пакеты, которые собеседник отправил, не зная о
    /// нашем `Termination`. i2pd держит `Closing` до тика терминации
    /// ([`SSU2_TERMINATION_CHECK_TIMEOUT`]).
    ///
    /// Возвращает `true`, если сессия доигрывается (или только что убрана):
    /// остальная часть тика ей не нужна.
    fn tick_drain(&mut self, key: ConnectionId, now: Duration) -> bool {
        let Some(until) = self.sessions.get(&key).and_then(|s| s.drain_until) else {
            return false;
        };
        if now >= until {
            debug!(conn_id = ?key, "tick_drain: close drain expired");
            self.remove_session(key);
        }
        true
    }

    /// Тик одного соединения.
    fn tick_session(&mut self, key: ConnectionId, now: Duration, out: &mut OutQueue) {
        // Connect-таймаут (i2pd `HandleConnectTimer`).
        let expired = self
            .sessions
            .get(&key)
            .is_some_and(|s| !s.established && s.conn.connect_expired(now));
        if expired {
            warn!(conn_id = ?key, "tick_session: connection timed out");
            self.remove_session(key);
            return;
        }

        // Сессию, которую мы закрыли (`close_session`), держим до срока
        // «доигрывания»: она уже не в `by_ident`, но по `conn_id` ещё
        // принимает и подтверждает чужие пакеты.
        if self.tick_drain(key, now) {
            return;
        }

        let policy = self.policy;
        let congestion = self.congestion;
        let (now_ms, _) = unix_now();
        let now_micros = micros(now);
        let mut rng = rand::rng();

        // Повтор handshake-пакетов (i2pd `ResendHandshakePacket`).
        let jitter = u64::from(rng.roll() & 0x0F);
        let Some(session) = self.sessions.get_mut(&key) else {
            return;
        };
        let remote = session.remote;
        let plan = session.conn.poll_resend(&policy, now, jitter);
        for packet in plan.handshake_packets {
            out.push((remote, packet));
        }

        // Data phase: повторы по RTO (i2pd `Resend`) и idle-таймаут
        // (`HandleTerminationTimer`).
        let Some(session) = self.sessions.get_mut(&key) else {
            return;
        };
        if !session.established {
            return;
        }

        // i2pd `CleanUp` (`SSU2Session.cpp:3506`, зовётся раз в
        // `SSU2_CLEANUP_INTERVAL` = 72 с): `Path Challenge` так и не
        // подтвердили — закрываем сессию. У i2pd это не проверка срока, а
        // «попали в тик уборки с висящим челленджем», из-за чего свежий
        // челлендж может убить сессию почти сразу (см. `notes/i2pd-bugs.md`,
        // п. 9); у нас челлендж закрывает сессию ровно через 72 с.
        let stale_challenge = session
            .path_challenge
            .is_some_and(|(_, sent_at)| now.saturating_sub(sent_at) >= SSU2_CLEANUP_INTERVAL);
        if stale_challenge {
            warn!(conn_id = ?key, "tick_session: path challenge not answered; terminating");
            self.request_termination(key, Ssu2TerminationReason::NormalClose);
            self.send_termination(key, out);
            self.remove_session(key);
            return;
        }

        let mut terminate = false;
        let mut close = false;
        {
            let Some(data) = session.conn.data_mut() else {
                return;
            };
            // Приёмная сторона `CleanUp`: недособранные фрагменты и список
            // принятых `msgID` (i2pd зовёт раз в 72 с, мы — каждый тик).
            data.cleanup(now, &policy);
            let mut ctx = SendContext {
                now,
                now_ms,
                now_micros,
                rng: &mut rng,
            };
            // Плановая переотправка своего `RouterInfo` (i2pd `Resend`:
            // `ts > m_NextRouterInfoResendTime` → `SendLocalRouterInfo`).
            if plan.resend_router_info {
                match data.send_router_info(&policy, &mut ctx, &self.local.ri_bytes) {
                    Ok(packet) => {
                        debug!(conn_id = ?key, "tick_session: RouterInfo resent");
                        out.push((remote, packet));
                    }
                    Err(error) => {
                        warn!(%error, conn_id = ?key, "tick_session: RouterInfo resend failed");
                    }
                }
            }
            match data.resend(&policy, &congestion, &mut ctx) {
                Ok(report) => {
                    terminate = report.terminate;
                    if !report.packets.is_empty() {
                        debug!(
                            conn_id = ?key,
                            packets = report.packets.len(),
                            "tick_session: data packets resent"
                        );
                    }
                    for packet in report.packets {
                        out.push((remote, packet));
                    }
                }
                Err(error) => warn!(%error, conn_id = ?key, "tick_session: resend failed"),
            }
            if !terminate {
                let idle = now.saturating_sub(data.last_activity()) >= SSU2_TERMINATION_TIMEOUT;
                let closing = matches!(
                    data.state(),
                    Ssu2SessionState::Closing | Ssu2SessionState::ClosingConfirmed
                );
                close = idle || closing;
            }
        }
        if terminate {
            warn!(conn_id = ?key, "tick_session: resend limit; session terminated");
            self.remove_session(key);
        } else if close {
            debug!(conn_id = ?key, "tick_session: idle or closing; terminating");
            self.request_termination(key, Ssu2TerminationReason::IdleTimeout);
            self.send_termination(key, out);
            self.remove_session(key);
        }
    }

    /// i2pd `ProcessData` (`SSU2Session.cpp:1752`): data-пакет пришёл с
    /// адреса, отличного от текущего, и `Path Challenge` на этот адрес ещё не
    /// отправляли — значит, собеседник «переехал» (NAT rebinding) либо адрес
    /// подменён. Челлендж уходит **на новый** адрес, а `remote` до совпавшего
    /// `Path Response` не меняется (это делает
    /// [`PoolState::apply_data_report`]).
    ///
    /// Как и i2pd, повторно на тот же адрес челлендж не отправляется
    /// (`!m_PathChallenge || from != m_PathChallenge->second`).
    ///
    /// i2pd здесь ещё проверяет `transports.IsInReservedRange` — это часть
    /// опции `reservedrange`; наш пул reserved-адреса не фильтрует (ни здесь,
    /// ни при приёме новых сессий).
    fn maybe_send_path_challenge(
        &mut self,
        key: ConnectionId,
        packet: &[u8],
        from: SocketAddr,
        out: &mut OutQueue,
    ) {
        let Some(session) = self.sessions.get(&key) else {
            return;
        };
        if from == session.remote {
            return;
        }
        // Только настоящий data-пакет: i2pd зовёт `ProcessData` лишь для
        // состояний `Established`/`SessionConfirmedSent` (то есть когда
        // data-слой уже есть), а повторный handshake-пакет обрабатывает там же
        // (`ResendHandshakePacket`/`SendQuickAck`).
        let Some(data) = session.conn.data() else {
            return;
        };
        if data.peek_message_type(packet) != Some(Ssu2MessageType::Data) {
            return;
        }
        // Челлендж на этот адрес уже висит — второго не шлём.
        if session
            .path_challenge
            .is_some_and(|(endpoint, _)| endpoint == from)
        {
            return;
        }
        debug!(
            %from,
            remote = %session.remote,
            conn_id = ?key,
            "path: remote endpoint changed; sending Path Challenge"
        );
        self.send_path_challenge(key, from, out);
    }

    /// `SendPathChallenge` на новый адрес собеседника
    /// (`SSU2Session.cpp:3405`): `DateTime` + Address + `Path Challenge` + Ack +
    /// Padding.
    ///
    /// i2pd здесь же навсегда урезает себе `m_MaxPayloadSize` до
    /// `SSU2_MIN_PACKET_SIZE` и окно до `SSU2_MIN_WINDOW_SIZE`; мы этого не
    /// делаем — челлендж уходит обычным пакетом (см. `notes/i2pd-bugs.md`,
    /// п. 9).
    fn send_path_challenge(&mut self, key: ConnectionId, to: SocketAddr, out: &mut OutQueue) {
        let now = now();
        let (now_ms, _) = unix_now();
        let now_micros = micros(now);
        let policy = self.policy;
        let mut rng = rand::rng();
        // i2pd: `RAND_bytes(&challenge, 8)` — у нас два броска по 32 бита.
        let challenge = (u64::from(rng.roll()) << 32) | u64::from(rng.roll());
        let address = address_block(to);
        let result = {
            let Some(session) = self.sessions.get_mut(&key) else {
                return;
            };
            let Some(data) = session.conn.data_mut() else {
                return;
            };
            let mut ctx = SendContext {
                now,
                now_ms,
                now_micros,
                rng: &mut rng,
            };
            data.send_path_challenge(&policy, &mut ctx, &address, challenge)
        };
        match result {
            Ok(packet) => {
                if let Some(session) = self.sessions.get_mut(&key) {
                    session.path_challenge = Some((to, now));
                }
                out.push((to, packet));
            }
            Err(error) => warn!(%error, conn_id = ?key, "send_path_challenge: failed"),
        }
    }

    /// `SendPathResponse` на принятый `Path Challenge` (`:3375`): `DateTime` +
    /// Address + `Path Response` + Ack + Padding.
    ///
    /// Адресный блок и адрес отправки — текущий `remote`, как и в i2pd
    /// (`SendData` внутри `SendPathResponse` шлёт на `m_RemoteEndpoint`).
    fn send_path_response(&mut self, key: ConnectionId, data: &[u8], out: &mut OutQueue) {
        let now = now();
        let (now_ms, _) = unix_now();
        let now_micros = micros(now);
        let policy = self.policy;
        let mut rng = rand::rng();
        let Some(session) = self.sessions.get_mut(&key) else {
            return;
        };
        let remote = session.remote;
        let address = address_block(remote);
        let Some(data_session) = session.conn.data_mut() else {
            return;
        };
        let mut ctx = SendContext {
            now,
            now_ms,
            now_micros,
            rng: &mut rng,
        };
        match data_session.send_path_response(&policy, &mut ctx, &address, data) {
            Ok(packet) => out.push((remote, packet)),
            Err(error) => warn!(%error, conn_id = ?key, "send_path_response: failed"),
        }
    }

    /// Обрабатывает пакет для известного соединения.
    fn deliver(
        &mut self,
        key: ConnectionId,
        packet: &mut [u8],
        from: SocketAddr,
        out: &mut OutQueue,
    ) {
        // i2pd `ProcessSessionConfirmed` (`SSU2Session.cpp:1223`): ответчик в
        // `SessionCreatedSent`, получивший не `SessionConfirmed` (например,
        // повторный `SessionRequest`), сессию **не** завершает.
        if let Some(session) = self.sessions.get(&key)
            && session.conn.role() == HandshakeRole::Responder
            && session.conn.state() == Ssu2SessionState::SessionCreatedSent
        {
            let confirmed = session
                .conn
                .session_confirmed_header_key()
                .is_some_and(|kh2| {
                    peek_message_type_with(packet, &kh2) == Some(Ssu2MessageType::SessionConfirmed)
                });
            if !confirmed {
                trace!(%from, conn_id = ?key, "deliver: not SessionConfirmed; ignored");
                return;
            }
        }

        // i2pd `ProcessData` (`SSU2Session.cpp:1752`): data-пакет пришёл с
        // адреса, отличного от текущего, — значит собеседник «переехал»
        // (NAT rebinding) либо адрес подменён. Адрес собеседника при этом
        // сразу **не** меняется: сначала туда уходит `Path Challenge`, и
        // только совпавший `Path Response` разрешает переезд
        // (`apply_data_report`).
        self.maybe_send_path_challenge(key, packet, from, out);

        let now = now();
        let now_micros = micros(now);
        let (now_ms, now_secs) = unix_now();
        let policy = self.policy;
        let congestion = self.congestion;
        let mut rng = rand::rng();
        // `GetIncomingToken` i2pd зовёт только там, где токен нужен:
        // `SendRetry` (для `TokenRequest`) и `ProcessSessionRequest`; для
        // data-пакетов входящий токен не читается.
        let msg_type = peek_message_type_with(packet, self.local.intro_key());
        let is_session_request = msg_type == Some(Ssu2MessageType::SessionRequest);
        let needs_token = is_session_request || msg_type == Some(Ssu2MessageType::TokenRequest);
        let expected_token = if needs_token {
            self.tokens.incoming_token(from, now_secs, &mut rng)
        } else {
            0
        };
        let address = address_block(from);
        // `New Token` в `SessionCreated` i2pd добавляет только в
        // `SendSessionCreated` (`SSU2Session.cpp:1020`), то есть лишь когда
        // `SessionRequest` принят с верным токеном. Если выдавать новый токен
        // на каждом пакете, предъявленный собеседником токен «сгорает»
        // раньше, чем он им воспользуется, — получается бесконечный
        // `Retry`/`SessionRequest`. Поэтому блоки готовим заранее только под
        // подходящий `SessionRequest` с ожидаемым токеном.
        let will_send_session_created = is_session_request
            && peek_long_header_ids(packet, self.local.intro_key())
                .is_some_and(|(_, token)| token == expected_token);
        let extra = if will_send_session_created {
            self.session_created_extra(from, now_secs, &mut rng)
        } else {
            Vec::new()
        };

        let Some(mut session) = self.sessions.remove(&key) else {
            return;
        };
        // i2pd `SSU2Server::ProcessNextPacket` (`SSU2.cpp:758-763`) держит
        // исходящую сессию в `m_PendingOutgoingSessions` по адресу ровно до
        // успешного `ProcessSessionCreated`: тот добавляет сессию в
        // `m_Sessions` (по `destConnID`, `SSU2Session.cpp:1125`), а запись по
        // адресу сразу стирается («we are done with that endpoint»).
        // У нас `sessions` ключуется нашим `sourceConnID` с самого начала, так
        // что `by_endpoint` — только тот же «адрес до `SessionCreated`».
        let awaiting_session_created = session.conn.role() == HandshakeRole::Initiator
            && session.conn.state() == Ssu2SessionState::SessionRequestSent;
        let env = ResponderEnv {
            expected_token,
            address: Some(address),
            extra_blocks: &extra,
        };
        let mut ctx = ConnContext {
            now,
            now_ms,
            now_secs,
            now_micros,
            rng: &mut rng,
        };
        match session
            .conn
            .recv(&policy, &congestion, packet, &mut ctx, &env)
        {
            Ok(report) => {
                // Переход из `SessionRequestSent` в следующее состояние — это и
                // есть принятый `SessionCreated` (`Retry` возвращает сессию в
                // `SessionRequestSent` после `send_session_request`).
                let session_created = awaiting_session_created
                    && session.conn.state() != Ssu2SessionState::SessionRequestSent;
                self.sessions.insert(key, session);
                if session_created && self.by_endpoint.get(&from) == Some(&key) {
                    self.by_endpoint.remove(&from);
                    debug!(
                        %from,
                        conn_id = ?key,
                        "deliver: SessionCreated accepted; endpoint entry dropped"
                    );
                }
                self.apply_report(key, report, out);
            }
            Err(error) => {
                // i2pd `ProcessNextPacket`: `ProcessSessionConfirmed` вернул
                // `false` -> `Done()`. Для остальных состояний — только лог
                // (инициатора добьёт connect-таймаут).
                let terminate = session.conn.state() == Ssu2SessionState::SessionCreatedSent;
                warn!(
                    %error,
                    %from,
                    conn_id = ?key,
                    state = session.conn.state().name(),
                    "deliver: packet rejected"
                );
                self.sessions.insert(key, session);
                if terminate {
                    self.remove_session(key);
                }
            }
        }
    }

    /// Новое входящее соединение (i2pd `ProcessFirstIncomingMessage`).
    fn start_incoming(&mut self, packet: &mut [u8], from: SocketAddr, out: &mut OutQueue) {
        // i2pd `SSU2Server::ProcessFirstIncomingMessage` (`SSU2.cpp:475`)
        // разбирает только `SessionRequest` и `TokenRequest` — остальные типы
        // (в том числе короткие пакеты) игнорирует.
        let msg_type = peek_message_type_with(packet, self.local.intro_key());
        if !matches!(
            msg_type,
            Some(Ssu2MessageType::SessionRequest | Ssu2MessageType::TokenRequest)
        ) {
            trace!(?msg_type, %from, "start_incoming: unexpected packet; ignored");
            return;
        }
        let Some((peer_source, _token)) = peek_long_header_ids(packet, self.local.intro_key())
        else {
            trace!(%from, "start_incoming: short packet; ignored");
            return;
        };
        let Some(source_conn_id) = peek_dest_conn_id(packet, self.local.intro_key()) else {
            return;
        };
        let ipv6 = from.is_ipv6();
        // Собеседник ещё неизвестен (`m_Address` пуст) — только свой MTU
        // (`SSU2.cpp:777-780`).
        let mtu = self.local.session_mtu(ipv6, 0);
        let handshake = ResponderHandshake::new(
            self.local.static_keys_copy(),
            *self.local.intro_key(),
            self.local.handshake_config(ipv6, mtu),
        );
        let params = ConnParams {
            config: self.local.handshake_config(ipv6, mtu),
            local_intro_key: *self.local.intro_key(),
            // Intro-ключ инициатора узнаем из `RouterInfo` в
            // `SessionConfirmed` (i2pd `m_Address->i`, `:1394`).
            remote_intro_key: [0u8; 32],
            max_payload: self.local.max_payload_for(ipv6, 0),
            relay_tag_requested: false,
            local_router_info: Vec::new(),
            session_confirmed_extras: Vec::new(),
            testing: self.local.testing,
            sync_clock_from_peers: self.local.sync_clock_from_peers,
        };
        // i2pd: `m_SourceConnID` — `destConnID` пакета, `m_DestConnID` — его
        // `sourceConnID` (оба выбраны стороной-инициатором).
        let conn = Ssu2Connection::responder(params, handshake, source_conn_id, peer_source);
        debug!(
            %from,
            conn_id = ?source_conn_id,
            peer_conn_id = ?peer_source,
            "start_incoming: new incoming session"
        );
        self.sessions.insert(
            source_conn_id,
            Session {
                conn,
                remote: from,
                ident: None,
                established: false,
                remote_ri: Vec::new(),
                outgoing: false,
                queue: VecDeque::new(),
                path_challenge: None,
                drain_until: None,
                disconnected: false,
            },
        );
        self.deliver(source_conn_id, packet, from, out);
        // i2pd держит сессию только после `SendSessionCreated`
        // (`AddSession` внутри `ProcessSessionRequest`); после `Retry`
        // (`TokenRequest`, неверный токен, неподдерживаемая версия) сессия
        // не нужна.
        let keep = self
            .sessions
            .get(&source_conn_id)
            .is_some_and(|s| s.conn.state() == Ssu2SessionState::SessionCreatedSent);
        if !keep {
            trace!(%from, "start_incoming: no SessionCreated; session dropped");
            self.remove_session(source_conn_id);
        }
    }

    /// Начинает исходящее соединение (i2pd `SSU2Session::Connect`).
    ///
    /// `addr_override` — адрес вместо опубликованного в `RouterInfo` (см.
    /// [`Ssu2Pool::connect_to`]); ключи всегда берутся из `RouterInfo`.
    fn start_connect(
        &mut self,
        ri_bytes: &[u8],
        addr_override: Option<SocketAddr>,
        out: &mut OutQueue,
    ) -> Result<IdentHash> {
        let remote_ri = FullRouterInfo::from_buffer(ri_bytes)?;
        let ident = *remote_ri.ident_hash();
        if let Some(key) = self.by_ident.get(&ident) {
            debug!(ident = %ident.to_base64(), conn_id = ?key, "start_connect: session already exists");
            return Ok(ident);
        }
        let published = find_ssu2_address(&remote_ri, self.local.ipv6())?;
        let remote = match addr_override {
            Some(addr) => addr,
            None if is_reachable_address(published) => {
                SocketAddr::new(published.host, published.port)
            }
            None => {
                return Err(I2PError::Malformed(
                    "ssu2 pool: no published SSU2 address in remote RouterInfo",
                ));
            }
        };
        let addr = published;
        if self.by_endpoint.contains_key(&remote) {
            return Err(I2PError::Malformed(
                "ssu2 pool: connect to that endpoint is already pending",
            ));
        }
        let ipv6 = remote.is_ipv6();
        // MTU собеседника из его SSU2-адреса (`m_Address->ssu->mtu`,
        // `SSU2Session.cpp:2995-2996`).
        let remote_mtu = addr.ssu.as_ref().map_or(0, |ssu| ssu.mtu);
        let mtu = self.local.session_mtu(ipv6, remote_mtu);
        let handshake = InitiatorHandshake::new(
            self.local.static_keys_copy(),
            *addr.s.as_bytes(),
            *addr.i.as_bytes(),
            self.local.handshake_config(ipv6, mtu),
        );
        let params = ConnParams {
            config: self.local.handshake_config(ipv6, mtu),
            local_intro_key: *self.local.intro_key(),
            remote_intro_key: *addr.i.as_bytes(),
            max_payload: self.local.max_payload_for(ipv6, remote_mtu),
            relay_tag_requested: false,
            local_router_info: self.local.ri_bytes.clone(),
            session_confirmed_extras: Vec::new(),
            testing: self.local.testing,
            sync_clock_from_peers: self.local.sync_clock_from_peers,
        };
        let mut rng = rand::rng();
        let source_conn_id = ConnectionId::random(&mut rng);
        let dest_conn_id = ConnectionId::random(&mut rng);
        let mut conn = Ssu2Connection::initiator(params, handshake, source_conn_id, dest_conn_id);

        let now = now();
        let (now_ms, now_secs) = unix_now();
        let token = self.tokens.find_outgoing_token(remote, now_secs);
        let mut ctx = ConnContext {
            now,
            now_ms,
            now_secs,
            now_micros: micros(now),
            rng: &mut rng,
        };
        let packets = conn.connect(&self.policy, &mut ctx, token)?;
        debug!(
            ident = %ident.to_base64(),
            %remote,
            conn_id = ?source_conn_id,
            token = token.unwrap_or_default(),
            packets = packets.len(),
            "start_connect: handshake started"
        );
        self.sessions.insert(
            source_conn_id,
            Session {
                conn,
                remote,
                ident: Some(ident),
                established: false,
                remote_ri: ri_bytes.to_vec(),
                outgoing: true,
                queue: VecDeque::new(),
                path_challenge: None,
                drain_until: None,
                disconnected: false,
            },
        );
        self.by_endpoint.insert(remote, source_conn_id);
        self.by_ident.insert(ident, source_conn_id);
        self.ri_cache.insert(ident, ri_bytes.to_vec());
        for packet in packets {
            out.push((remote, packet));
        }
        Ok(ident)
    }

    /// Отправка I2NP-сообщения (i2pd `SendI2NPMessages`).
    fn send_i2np(
        &mut self,
        ident: &IdentHash,
        message: I2npMessage,
        out: &mut OutQueue,
    ) -> Result<()> {
        let key = *self
            .by_ident
            .get(ident)
            .ok_or(I2PError::Malformed("ssu2 pool: no session for peer"))?;
        let now = now();
        let (now_ms, _) = unix_now();
        let now_micros = micros(now);
        let policy = self.policy;
        let mut rng = rand::rng();
        let Some(session) = self.sessions.get_mut(&key) else {
            return Err(I2PError::Malformed("ssu2 pool: no session for peer"));
        };
        if !session.established {
            debug!(ident = %ident.to_base64(), "send_i2np: queued until established");
            session.queue.push_back(message);
            return Ok(());
        }
        let remote = session.remote;
        let Some(data) = session.conn.data_mut() else {
            return Err(I2PError::Malformed("ssu2 pool: session has no data phase"));
        };
        data.enqueue_i2np(message, now_micros);
        let mut ctx = SendContext {
            now,
            now_ms,
            now_micros,
            rng: &mut rng,
        };
        let report = data.flush(&policy, &mut ctx)?;
        for message in report.dropped {
            debug!(
                msg_id = message.msg_id(),
                "send_i2np: dropped expired message"
            );
        }
        for packet in report.packets {
            out.push((remote, packet));
        }
        Ok(())
    }

    /// Завершает соединение по команде.
    fn close_session(&mut self, ident: &IdentHash, out: &mut OutQueue) -> bool {
        let Some(key) = self.by_ident.get(ident).copied() else {
            return false;
        };
        debug!(ident = %ident.to_base64(), conn_id = ?key, "close_session: closing");
        self.request_termination(key, Ssu2TerminationReason::NormalClose);
        self.send_termination(key, out);
        // Сессия больше не «сессия этого собеседника»: по ней нельзя
        // отправлять, новый `connect` её не увидит, а роутер узнаёт о
        // разрыве сразу. Сам `conn_id` ещё немного живёт
        // (`drain_until`), чтобы подтвердить чужие пакеты, — как i2pd,
        // который убирает `Closing`-сессию лишь на тике терминации.
        let now = now();
        let remote = self.sessions.get(&key).map(|s| s.remote);
        if let Some(session) = self.sessions.get_mut(&key) {
            session.drain_until = Some(now + SSU2_TERMINATION_CHECK_TIMEOUT);
            session.queue.clear();
        }
        self.by_ident.remove(ident);
        // Незавершённое рукопожатие больше не «занимает» адрес: новый
        // `connect` на тот же endpoint должен пройти (i2pd освобождает
        // `m_PendingOutgoingSessions` по таймауту, см. `notes/i2pd-bugs.md`,
        // п. 7).
        if let Some(remote) = remote
            && self.by_endpoint.get(&remote) == Some(&key)
        {
            self.by_endpoint.remove(&remote);
        }
        self.emit_disconnected(key);
        true
    }

    // --- применение отчётов ----------------------------------------------

    /// Применяет [`ConnReport`] драйвера.
    fn apply_report(&mut self, key: ConnectionId, report: ConnReport, out: &mut OutQueue) {
        let Some(remote) = self.sessions.get(&key).map(|s| s.remote) else {
            return;
        };

        // НОВЫЙ токен из `SessionCreated` (i2pd `HandlePayload` ->
        // `UpdateOutgoingToken`).
        if let Some((expires, token)) = report.new_token {
            debug!(token, %remote, "apply_report: NewToken from SessionCreated");
            self.tokens.update_outgoing_token(
                remote,
                Token {
                    value: token,
                    expires,
                },
            );
        }

        // Токен из `Retry` (i2pd `ProcessRetry`: `UpdateOutgoingToken`).
        if let Some(token) = report.token {
            let expires = unix_now()
                .1
                .saturating_add(secs_u32(SSU2_TOKEN_EXPIRATION_TIMEOUT));
            self.tokens.update_outgoing_token(
                remote,
                Token {
                    value: token,
                    expires,
                },
            );
            debug!(token, %remote, "apply_report: outgoing token stored");
        }

        // Наш внешний адрес из payload'а `Retry`/`SessionCreated` (i2pd
        // `HandleAddress` → `i2p::context.UpdateAddress`): пул только сообщает
        // наблюдение, публиковать адрес — решение роутера.
        if let Some(address) = report.external_address {
            let from = self.sessions.get(&key).and_then(|s| s.ident);
            debug!(
                port = address.port,
                ip = %address.ip,
                %remote,
                "apply_report: our external address as seen by the peer"
            );
            self.emit(Ssu2Event::ExternalAddress {
                addr: SocketAddr::new(address.ip, address.port),
                from,
            });
        }

        // Решение по блоку `DateTime` (i2pd `HandleDateTime`): сам блок сессию
        // не рвёт — в i2pd он лишь записывает причину завершения и правит
        // смещение часов (см. `notes/i2pd-bugs.md`, п. 8).
        if let Some(action) = report.datetime
            && action != DateTimeAction::Ignore
        {
            debug!(?action, %remote, "apply_report: datetime decision");
        }

        // `RouterInfo` инициатора из `SessionConfirmed` (ответчик).
        let mut published = false;
        if let Some(ri_bytes) = report.remote_router_info {
            match self.accept_remote_router_info(key, &ri_bytes, report.remote_static_key) {
                Ok((ident, is_published)) => {
                    published = is_published;
                    debug!(ident = %ident.to_base64(), "apply_report: remote RouterInfo accepted");
                    self.emit(Ssu2Event::RouterInfo {
                        from: ident,
                        ri_bytes,
                    });
                }
                Err(error) => {
                    warn!(%error, %remote, "apply_report: remote RouterInfo rejected");
                    self.remove_session(key);
                    return;
                }
            }
        }

        // Хвост `SessionConfirmed` после `RouterInfo` (i2pd `HandlePayload`,
        // `SSU2Session.cpp:1455`). Обрабатывается **до** `Established ()`:
        // `FlushData`/`QuickAck` здесь не нужны — `QuickAck` отправит
        // `quick_ack_pending` ниже.
        if let Some(extras) = report.confirmed_extras {
            let invalid = extras.invalid_message;
            self.apply_data_report(key, extras, out, false);
            if invalid {
                // `SSU2Session.cpp:1459-1465`: невалидный блок в
                // `SessionConfirmed` — бан, если адрес собеседника
                // опубликован (`AddBan`), и отказ в сессии.
                let (now_ms, _) = unix_now();
                warn!(
                    %remote,
                    published,
                    "apply_report: invalid block in SessionConfirmed; handshake rejected"
                );
                if published {
                    // `BanList` считает время в миллисекундах.
                    self.ban.ban(remote.ip(), now_ms);
                }
                self.remove_session(key);
                return;
            }
            if !self.sessions.contains_key(&key) {
                return;
            }
        }

        // Ответчик: `QuickAck` (i2pd `SendQuickAck` в конце
        // `ProcessSessionConfirmed`) — сразу после установки intro-ключа.
        if report.quick_ack_pending {
            self.send_quick_ack(key, out);
        }

        if report.established {
            self.on_established(key, out);
        }

        if let Some(data) = report.data {
            self.apply_data_report(key, data, out, true);
        }

        for packet in report.packets {
            out.push((remote, packet));
        }
    }

    /// Проверяет `RouterInfo` из `SessionConfirmed` и запоминает собеседника.
    ///
    /// Возвращает хеш собеседника и признак «адрес опубликован» — второй нужен
    /// вызывающему для бана при невалидном блоке в хвосте `SessionConfirmed`
    /// (i2pd `SSU2Session.cpp:1461-1463`).
    ///
    /// Сами проверки — в [`confirm_ssu2`]; здесь книговедение сессии:
    /// intro-ключ для исходящих заголовков и «на роутер одна сессия».
    ///
    /// # Errors
    ///
    /// Пробрасывает ошибки [`confirm_ssu2`], а также
    /// [`I2PError::Malformed`], если сессия успела исчезнуть.
    fn accept_remote_router_info(
        &mut self,
        key: ConnectionId,
        ri_bytes: &[u8],
        static_key: Option<[u8; 32]>,
    ) -> Result<(IdentHash, bool)> {
        let Some(remote) = self.sessions.get(&key).map(|s| s.remote) else {
            return Err(I2PError::Malformed("ssu2 pool: session vanished"));
        };
        let (now_ms, _) = unix_now();
        let netdb = self.netdb();
        let confirmed = match confirm_ssu2(
            ri_bytes,
            remote,
            static_key,
            now_ms,
            netdb.as_deref().map(|db| db as &dyn SessionConfirmedNetDb),
        ) {
            Ok(info) => info,
            Err(error) => {
                // i2pd `SSU2Session.cpp:1425-1429`: если у собеседника
                // *опубликованный* адрес, а `s` в его RI не совпал с
                // ключом рукопожатия — это подмена, баним адрес.
                if error.ban_address() {
                    warn!(
                        ip = %remote.ip(),
                        "accept_remote_router_info: `s` не совпал с рукопожатием — баню адрес"
                    );
                    // `BanList` считает время в миллисекундах.
                    self.ban.ban(remote.ip(), now_ms);
                }
                return Err(error.into());
            }
        };
        let (ident, intro_key, published, remote_mtu) = (
            confirmed.ident,
            confirmed.intro_key,
            confirmed.published,
            confirmed.mtu,
        );
        let Some(session) = self.sessions.get_mut(&key) else {
            return Err(I2PError::Malformed("ssu2 pool: session vanished"));
        };
        session.ident = Some(ident);
        session.conn.set_remote_intro_key(intro_key);
        // i2pd `SetRemoteIdentity` → `AdjustMaxPayloadSize ()`
        // (`SSU2Session.cpp:1446-1451`): теперь известен адрес
        // собеседника (`m_Address`), значит и его MTU.
        let ipv6 = remote.is_ipv6();
        let max_payload = self.local.max_payload_for(ipv6, remote_mtu);
        session.conn.adjust_max_payload(max_payload);
        session.remote_ri = ri_bytes.to_vec();
        // i2pd `AddSessionByRouterHash`: на роутер — одна сессия, старая
        // завершается `ReplacedByNewSession`.
        if let Some(old) = self.by_ident.insert(ident, key)
            && old != key
        {
            warn!(
                ident = %ident.to_base64(),
                "accept_remote_router_info: replacing an existing session"
            );
            self.remove_session_reason(old, Ssu2TerminationReason::ReplacedByNewSession);
        }
        debug!(
            ident = %ident.to_base64(),
            published, "accept_remote_router_info: address and intro key accepted"
        );
        self.ri_cache.insert(ident, ri_bytes.to_vec());
        Ok((ident, published))
    }

    /// `Established` (i2pd `SSU2Session::Established` + `Transports::PeerConnected`).
    fn on_established(&mut self, key: ConnectionId, out: &mut OutQueue) {
        let now = now();
        let (now_ms, _) = unix_now();
        let now_micros = micros(now);
        let policy = self.policy;
        let mut rng = rand::rng();
        let (remote, ident, outgoing, queued) = {
            let Some(session) = self.sessions.get_mut(&key) else {
                return;
            };
            if session.established {
                return;
            }
            session.established = true;
            (
                session.remote,
                session.ident,
                session.outgoing,
                session.queue.drain(..).collect::<Vec<I2npMessage>>(),
            )
        };
        // `by_endpoint` уже очищен при приёме `SessionCreated` (см. `deliver`),
        // как в i2pd; `remove_session` вычистит запись, если сессия умерла
        // раньше.
        if let Some(ident) = ident {
            debug!(ident = %ident.to_base64(), conn_id = ?key, "on_established: established");
            self.emit(Ssu2Event::Established {
                ident,
                incoming: !outgoing,
            });
        }
        let Some(session) = self.sessions.get_mut(&key) else {
            return;
        };
        let Some(data) = session.conn.data_mut() else {
            return;
        };
        let mut ctx = SendContext {
            now,
            now_ms,
            now_micros,
            rng: &mut rng,
        };
        for message in queued {
            data.enqueue_i2np(message, now_micros);
        }
        match data.flush(&policy, &mut ctx) {
            Ok(report) => {
                for packet in report.packets {
                    out.push((remote, packet));
                }
            }
            Err(error) => warn!(%error, "on_established: flush failed"),
        }
        // i2pd `Transports::PeerConnected`: ответчик шлёт свой `RouterInfo`
        // (`SendLocalRouterInfo`); инициатор — нет, его RI уже ушёл в
        // `SessionConfirmed`.
        if !outgoing {
            match data.send_router_info(&policy, &mut ctx, self.local.ri_bytes()) {
                Ok(packet) => out.push((remote, packet)),
                Err(error) => warn!(%error, "on_established: sending our RouterInfo failed"),
            }
        }
    }

    /// Применяет отчёт data-слоя (i2pd `HandlePayload` + `FlushData`).
    ///
    /// `flush` — делать ли хвост `FlushData` (подтверждение/`QuickAck`).
    /// Для хвоста `SessionConfirmed` он выключен: i2pd там `FlushData` не
    /// зовёт, `QuickAck` отправится отдельно (`quick_ack_pending`), а блоки
    /// обрабатываются до `Established ()`.
    fn apply_data_report(
        &mut self,
        key: ConnectionId,
        report: RecvReport,
        out: &mut OutQueue,
        flush: bool,
    ) {
        let Some(session) = self.sessions.get(&key) else {
            return;
        };
        let remote = session.remote;
        let Some(ident) = session.ident else {
            return;
        };
        // i2pd 3.0: `Path Challenge`, `Relay*` и `PeerTest` из
        // не-установленной сессии не обрабатываются (`SSU2Session.cpp`
        // `HandlePayload`). У нас до этой точки доходит и data-пакет,
        // принятый в `SessionConfirmedSent`.
        let established = session.conn.is_established();
        // Сессия, которую мы уже закрыли: содержимое — не наше дело (роутеру
        // про неё сказано), но мы продолжаем подтверждать чужие пакеты, чтобы
        // окно отправки у собеседника не висло.
        let draining = session.drain_until.is_some();
        if report.invalid_message {
            warn!(ident = %ident.to_base64(), "apply_data_report: invalid block in payload");
        }
        if draining {
            if !report.i2np.is_empty() || !report.pending.is_empty() {
                trace!(
                    ident = %ident.to_base64(),
                    i2np = report.i2np.len(),
                    blocks = report.pending.len(),
                    "apply_data_report: session is closing; payload content ignored"
                );
            }
        } else {
            self.handle_payload_content(ident, report.i2np, report.pending, out);
        }
        if let Some((expires, token)) = report.new_token {
            debug!(token, %remote, "apply_data_report: new outgoing token");
            self.tokens.update_outgoing_token(
                remote,
                Token {
                    value: token,
                    expires,
                },
            );
        }
        if let Some(address) = report.external_address {
            debug!(?address, "apply_data_report: our external address");
        }

        // `Path Challenge` от собеседника — отвечаем `Path Response` (i2pd
        // `HandlePayload` → `SendPathResponse`); ответ уходит на текущий
        // `remote`. Только из установленной сессии (i2pd 3.0).
        if let Some(challenge) = report.path_challenge {
            if established {
                debug!(ident = %ident.to_base64(), "apply_data_report: Path Challenge received");
                self.send_path_response(key, &challenge, out);
            } else {
                warn!(
                    ident = %ident.to_base64(),
                    "apply_data_report: Path Challenge from non-established session; dropped"
                );
            }
        }

        // Наш `Path Challenge` подтверждён — только теперь меняем адрес
        // собеседника (i2pd: `m_RemoteEndpoint = m_PathChallenge->second`).
        if report.path_response_accepted
            && let Some(session) = self.sessions.get_mut(&key)
            && let Some((endpoint, sent_at)) = session.path_challenge.take()
        {
            debug!(
                from = %session.remote,
                to = %endpoint,
                elapsed_ms = now().saturating_sub(sent_at).as_millis(),
                conn_id = ?key,
                "apply_data_report: remote endpoint updated"
            );
            session.remote = endpoint;
        }

        match report.termination {
            Some(TerminationAction::ReplyAndClose) => {
                debug!(ident = %ident.to_base64(), "apply_data_report: answering with termination");
                self.send_termination(key, out);
            }
            Some(TerminationAction::CloseNow) => {
                debug!(ident = %ident.to_base64(), "apply_data_report: peer closed the session");
                // i2pd здесь просто `Done ()` — без Ack, из-за чего его
                // собственный `Termination` остаётся неподтверждённым и
                // переотправляется до лимита (`Resend`: «Packet was not
                // Acked after 6 attempts»). Отвечаем Ack'ом: собеседник
                // закрывает сессию спокойно. (`data_received` для блока
                // `Termination` не выставляется — подтверждаем всегда.)
                self.send_quick_ack(key, out);
                // Свою сессию (мы её закрыли первыми) не убираем сразу:
                // собеседник ещё в `Closing` и продолжает писать в неё —
                // пусть его пакеты будут подтверждены. Сессию доберёт
                // `tick_drain`.
                if !draining {
                    self.remove_session(key);
                }
                return;
            }
            Some(TerminationAction::RecordReason(reason)) => {
                debug!(ident = %ident.to_base64(), ?reason, "apply_data_report: termination recorded");
            }
            None => {}
        }

        // i2pd `FlushData`: если ничего не отправили, а данные пришли —
        // отдельный `QuickAck`; иначе ACK уехал бы «прицепом» в `flush`.
        if flush {
            let sent = self.flush_session(key, out);
            if report.data_received && !sent {
                self.send_quick_ack(key, out);
            }
        }
    }

    /// Содержимое payload'а, которое обрабатывает вызывающий (в i2pd —
    /// уровень роутера): I2NP-сообщения и блоки вроде `RouterInfo`.
    fn handle_payload_content(
        &mut self,
        ident: IdentHash,
        i2np: Vec<I2npMessage>,
        pending: Vec<PendingBlock>,
        out: &mut OutQueue,
    ) {
        for message in i2np {
            self.emit(Ssu2Event::Message {
                from: ident,
                message,
            });
        }
        for block in pending {
            match block {
                PendingBlock::RouterInfo(body) => {
                    // i2pd `HandleRouterInfo` (`SSU2Session.cpp:2001`): тело
                    // блока = `flags` + `frag` + `RouterInfo` (возможно,
                    // gzip-сжатый) — снимаем их перед разбором; подпись
                    // проверяется, как при добавлении в netDb
                    // (`netdb.AddRouterInfo`).
                    match RouterInfoBlock::parse(&body).and_then(|block| block.body()) {
                        Ok(ri_bytes) => match FullRouterInfo::from_buffer(&ri_bytes) {
                            Ok(ri) => match ri.verify(&ri_bytes) {
                                Ok(()) => {
                                    // `from` — identity **самого** RI, а не
                                    // сессии: в data-фазе блок несёт RI
                                    // третьей стороны (например, RI
                                    // Charlie в `PeerTest` msg 2/3), и
                                    // i2pd кладёт его в netDb под его
                                    // собственным хешем (`SSU2Session.cpp:2009-2039`).
                                    let ri_ident = *ri.ident_hash();
                                    // Кешируем до обработки PeerTest: msg 2/3
                                    // несут RI в том же payload'е.
                                    self.ri_cache.insert(ri_ident, ri_bytes.to_vec());
                                    self.emit(Ssu2Event::RouterInfo {
                                        from: ri_ident,
                                        ri_bytes: ri_bytes.into_owned(),
                                    });
                                }
                                Err(error) => {
                                    warn!(ident = %ident.to_base64(), %error, "handle_payload_content: RouterInfo signature rejected");
                                }
                            },
                            Err(error) => {
                                warn!(ident = %ident.to_base64(), %error, "handle_payload_content: malformed RouterInfo");
                            }
                        },
                        Err(error) => {
                            warn!(ident = %ident.to_base64(), %error, "handle_payload_content: malformed RouterInfo block");
                        }
                    }
                }
                PendingBlock::PeerTest(body) => self.handle_peer_test(ident, &body, out),
                other => {
                    // TODO(suu2-pool-relay): `RelayRequest`/`RelayResponse`/
                    // `RelayIntro` (i2pd `HandlePayload`).
                    debug!(ident = %ident.to_base64(), block = ?other, "handle_payload_content: block not handled");
                }
            }
        }
    }

    /// `HandlePeerTest` (i2pd `SSU2Session.cpp:2548`): сообщения 1–4
    /// приходят внутри установленной data-сессии.
    fn handle_peer_test(&mut self, ident: IdentHash, body: &[u8], out: &mut OutQueue) {
        let block = match PeerTestBlock::parse(body) {
            Ok(block) => block,
            Err(error) => {
                warn!(ident = %ident.to_base64(), %error, "handle_peer_test: malformed PeerTest block");
                return;
            }
        };
        let Some(key) = self.by_ident.get(&ident).copied() else {
            return;
        };
        if !self
            .sessions
            .get(&key)
            .is_some_and(|session| session.established)
        {
            warn!(
                ident = %ident.to_base64(),
                msg = block.msg,
                "handle_peer_test: PeerTest from non-established session; dropped"
            );
            return;
        }
        match block.msg {
            1 => self.handle_peer_test_msg1(ident, key, &block, out),
            2 => self.handle_peer_test_msg2(ident, key, &block, out),
            3 => self.handle_peer_test_msg3(ident, key, &block, out),
            4 => self.handle_peer_test_msg4(ident, key, &block, out),
            msg => debug!(
                ident = %ident.to_base64(),
                msg,
                code = block.code,
                "handle_peer_test: unexpected message"
            ),
        }
    }

    /// Роль Alice: отправляет msg 1 Бобу и заводит out-of-session сессию
    /// для msg 5–7 (i2pd `SSU2Session::SendPeerTest`, `:247`).
    fn start_peer_test(&mut self, ident: &IdentHash, out: &mut OutQueue) -> Result<()> {
        let key = *self
            .by_ident
            .get(ident)
            .ok_or(I2PError::Malformed("ssu2 pool: no session for peer test"))?;
        let remote = {
            let session = self
                .sessions
                .get(&key)
                .ok_or(I2PError::Malformed("ssu2 pool: session vanished"))?;
            if !session.established {
                return Err(I2PError::Malformed(
                    "ssu2 pool: peer test needs an established session",
                ));
            }
            session.remote
        };
        let keys = self.local.keys.clone().ok_or(I2PError::Malformed(
            "ssu2 pool: no private keys for peer test",
        ))?;
        let our_endpoint = self.own_peer_test_endpoint(remote.is_ipv6())?;
        let (_, now_secs) = unix_now();
        let mut rng = rand::rng();
        let nonce: u32 = rng.random();
        let signed = sign(&keys, ident.as_bytes(), None, nonce, now_secs, our_endpoint)?;
        let data = signed.to_bytes();

        let now = now();
        let session = PeerTestSession::new(PeerTestRole::Alice, nonce, now);
        let session_id = session.source;
        self.peer_test_sessions.insert(session_id, session);
        self.requested_peer_tests.insert(
            nonce,
            RequestedPeerTest {
                session: session_id,
                bob: *ident,
                created: now,
            },
        );

        let block = PeerTestBlock {
            msg: 1,
            code: Ssu2PeerTestCode::Accept.as_u8(),
            flag: 0,
            router_hash: None,
            data: &data,
        };
        debug!(
            ident = %ident.to_base64(),
            nonce,
            %our_endpoint,
            "start_peer_test: msg 1 sent"
        );
        self.send_peer_test(key, &block, out);
        Ok(())
    }

    /// `PeerTest` msg 1: Alice просит Боба проверить её адрес.
    ///
    /// Боб выбирает Charlie среди установленных сессий с поддержкой peer
    /// test (`GetRandomPeerTestSession`, `SSU2.cpp:601`), шлёт ему msg 2 с
    /// RI Алисы и запоминает `nonce → сессия Алисы` для msg 3. Если Charlie
    /// нет — msg 4 с кодом [`Ssu2PeerTestCode::BobNoCharlieAvailable`].
    fn handle_peer_test_msg1(
        &mut self,
        ident: IdentHash,
        key: ConnectionId,
        block: &PeerTestBlock<'_>,
        out: &mut OutQueue,
    ) {
        let signed = match PeerTestSignedData::parse(block.data) {
            Ok(signed) => signed,
            Err(error) => {
                warn!(ident = %ident.to_base64(), %error, "handle_peer_test_msg1: malformed signed data");
                return;
            }
        };
        let nonce = signed.nonce;
        let Some(charlie) = self.select_charlie(&ident, signed.endpoint.is_ipv6()) else {
            let reply = PeerTestBlock {
                msg: 4,
                code: Ssu2PeerTestCode::BobNoCharlieAvailable.as_u8(),
                flag: 0,
                router_hash: Some([0u8; 32]),
                data: block.data,
            };
            debug!(
                ident = %ident.to_base64(),
                nonce,
                "handle_peer_test_msg1: no Charlie; sending msg 4 error"
            );
            self.send_peer_test(key, &reply, out);
            return;
        };
        if self.forwarded_peer_tests.contains_key(&nonce) {
            debug!(
                ident = %ident.to_base64(),
                nonce, "handle_peer_test_msg1: nonce is already being tested"
            );
            return;
        }
        let alice_ri = self
            .sessions
            .get(&key)
            .map_or_default(|session| session.remote_ri.clone());
        self.forwarded_peer_tests.insert(
            nonce,
            ForwardedPeerTest {
                alice: key,
                created: now(),
            },
        );
        let block2 = PeerTestBlock {
            msg: 2,
            code: Ssu2PeerTestCode::Accept.as_u8(),
            flag: 0,
            router_hash: Some(*ident.as_bytes()),
            data: block.data,
        };
        let ri = (!alice_ri.is_empty()).then_some(alice_ri.as_slice());
        debug!(
            alice = %ident.to_base64(),
            nonce,
            charlie = ?charlie,
            with_ri = ri.is_some(),
            "handle_peer_test_msg1: forwarding msg 2 to Charlie"
        );
        self.send_peer_test_with_ri(charlie, &block2, ri, out);
    }

    /// `PeerTest` msg 2 (Charlie от Боба): проверяет подпись Алисы,
    /// подписывает данные своим ключом, отвечает msg 3 Бобу и, если адрес
    /// поддерживается, шлёт Алисе msg 5 (`SSU2Session.cpp:2633-2692`).
    fn handle_peer_test_msg2(
        &mut self,
        bob: IdentHash,
        key: ConnectionId,
        block: &PeerTestBlock<'_>,
        out: &mut OutQueue,
    ) {
        let Some(ahash) = block.router_hash else {
            warn!(bob = %bob.to_base64(), "handle_peer_test_msg2: router hash is missing");
            return;
        };
        let alice = IdentHash::from_array(ahash);
        let signed = match PeerTestSignedData::parse(block.data) {
            Ok(signed) => signed,
            Err(error) => {
                warn!(alice = %alice.to_base64(), %error, "handle_peer_test_msg2: malformed signed data");
                return;
            }
        };
        let Some(keys) = self.local.keys.clone() else {
            warn!("handle_peer_test_msg2: no private keys; msg 3 is not signed");
            return;
        };
        // Charlie сохраняет заголовок Алисы и подписывает его своим ключом
        // (`bhash` = Боб, `ahash` = Алиса).
        let data = match sign(
            &keys,
            bob.as_bytes(),
            Some(&ahash),
            signed.nonce,
            signed.timestamp,
            signed.endpoint,
        ) {
            Ok(signed) => signed.to_bytes(),
            Err(error) => {
                warn!(alice = %alice.to_base64(), %error, "handle_peer_test_msg2: signing failed");
                return;
            }
        };
        let mut code = Ssu2PeerTestCode::Accept;
        let mut alice_intro_key = None;
        match self.cached_ri(&alice) {
            None => code = Ssu2PeerTestCode::CharlieAliceIsUnknown,
            Some(alice_ri) => match signed.verify(alice_ri.identity(), bob.as_bytes(), None) {
                Err(error) => {
                    warn!(alice = %alice.to_base64(), %error, "handle_peer_test_msg2: Alice signature rejected");
                    code = Ssu2PeerTestCode::CharlieSignatureFailure;
                }
                Ok(()) if self.by_ident.contains_key(&alice) => {
                    code = Ssu2PeerTestCode::CharlieAliceIsAlreadyConnected;
                }
                Ok(()) => {
                    let address = find_ssu2_address(&alice_ri, signed.endpoint.is_ipv6()).ok();
                    if signed.endpoint.ip().is_unspecified()
                        || signed.endpoint.port() == 0
                        // Не шлём msg 5 на non-routable адрес (`5d082222`).
                        || (self.local.check_reserved()
                            && is_reserved_range(signed.endpoint.ip()))
                        || address.is_none_or(|a| !a.is_peer_testing())
                    {
                        code = Ssu2PeerTestCode::CharlieUnsupportedAddress;
                    } else if let Some(address) = address {
                        alice_intro_key = Some(*address.i.as_bytes());
                    }
                }
            },
        }
        if code == Ssu2PeerTestCode::Accept
            && let Some(intro_key) = alice_intro_key
        {
            let now = now();
            let mut session = PeerTestSession::new(PeerTestRole::Charlie, signed.nonce, now);
            // i2pd шлёт msg 5 на endpoint, который Алиса указала в подписи.
            session.remote = Some(signed.endpoint);
            session.remote_ident = Some(alice);
            session.remote_intro_key = Some(intro_key);
            session.signed_data.clone_from(&data);
            session.address_known = true;
            let session_id = session.source;
            self.peer_test_sessions.insert(session_id, session);
            debug!(
                alice = %alice.to_base64(),
                nonce = signed.nonce,
                endpoint = %signed.endpoint,
                "handle_peer_test_msg2: sending msg 5 to Alice"
            );
            self.send_peer_test_session(session_id, 5, out);
        }
        let block3 = PeerTestBlock {
            msg: 3,
            code: code.as_u8(),
            flag: 0,
            router_hash: None,
            data: &data,
        };
        self.send_peer_test(key, &block3, out);
    }

    /// `PeerTest` msg 3 (Боб от Charlie): пересылает Алисе msg 4 с RI
    /// Charlie (`SSU2Session.cpp:2695-2718`).
    fn handle_peer_test_msg3(
        &mut self,
        charlie: IdentHash,
        key: ConnectionId,
        block: &PeerTestBlock<'_>,
        out: &mut OutQueue,
    ) {
        let signed = match PeerTestSignedData::parse(block.data) {
            Ok(signed) => signed,
            Err(error) => {
                warn!(charlie = %charlie.to_base64(), %error, "handle_peer_test_msg3: malformed signed data");
                return;
            }
        };
        let Some(forwarded) = self.forwarded_peer_tests.remove(&signed.nonce) else {
            debug!(
                charlie = %charlie.to_base64(),
                nonce = signed.nonce, "handle_peer_test_msg3: unknown nonce"
            );
            return;
        };
        let charlie_ri = self
            .sessions
            .get(&key)
            .map_or_default(|session| session.remote_ri.clone());
        let block4 = PeerTestBlock {
            msg: 4,
            code: block.code,
            flag: 0,
            router_hash: Some(*charlie.as_bytes()),
            data: block.data,
        };
        let ri = (!charlie_ri.is_empty()).then_some(charlie_ri.as_slice());
        debug!(
            nonce = signed.nonce,
            alice = ?forwarded.alice,
            with_ri = ri.is_some(),
            "handle_peer_test_msg3: forwarding msg 4 to Alice"
        );
        self.send_peer_test_with_ri(forwarded.alice, &block4, ri, out);
    }

    /// `PeerTest` msg 4 (Alice от Боба): проверяет подпись Charlie, берёт
    /// его адрес/intro-ключ из RI и либо шлёт msg 6 сразу (msg 5 уже был),
    /// либо планирует его с задержкой (`SSU2Session.cpp:2719-2800`).
    fn handle_peer_test_msg4(
        &mut self,
        bob: IdentHash,
        _key: ConnectionId,
        block: &PeerTestBlock<'_>,
        out: &mut OutQueue,
    ) {
        let signed = match PeerTestSignedData::parse(block.data) {
            Ok(signed) => signed,
            Err(error) => {
                warn!(bob = %bob.to_base64(), %error, "handle_peer_test_msg4: malformed signed data");
                return;
            }
        };
        let Some(request) = self.requested_peer_tests.get(&signed.nonce).copied() else {
            debug!(
                bob = %bob.to_base64(),
                nonce = signed.nonce, "handle_peer_test_msg4: unknown nonce"
            );
            return;
        };
        if block.code != Ssu2PeerTestCode::Accept.as_u8() {
            warn!(
                bob = %bob.to_base64(),
                code = block.code, "handle_peer_test_msg4: Bob rejected peer test"
            );
            self.remove_peer_test_session(request.session);
            return;
        }
        let Some(charlie_hash) = block.router_hash else {
            warn!("handle_peer_test_msg4: router hash is missing");
            self.remove_peer_test_session(request.session);
            return;
        };
        let charlie = IdentHash::from_array(charlie_hash);
        let Some(charlie_ri) = self.cached_ri(&charlie) else {
            warn!(charlie = %charlie.to_base64(), "handle_peer_test_msg4: Charlie RI is unknown");
            self.remove_peer_test_session(request.session);
            return;
        };
        if let Err(error) = signed.verify(
            charlie_ri.identity(),
            bob.as_bytes(),
            Some(self.local.ident.as_bytes()),
        ) {
            warn!(charlie = %charlie.to_base64(), %error, "handle_peer_test_msg4: Charlie signature rejected");
            self.remove_peer_test_session(request.session);
            return;
        }
        let address = find_ssu2_address(&charlie_ri, signed.endpoint.is_ipv6())
            .ok()
            .filter(|address| address.is_peer_testing() && is_reachable_address(address));
        let Some(address) = address else {
            warn!(charlie = %charlie.to_base64(), "handle_peer_test_msg4: Charlie has no usable SSU2 address");
            self.remove_peer_test_session(request.session);
            return;
        };
        let remote = SocketAddr::new(address.host, address.port);
        let intro_key = *address.i.as_bytes();
        let now = now();
        let send_now = {
            let Some(session) = self.peer_test_sessions.get_mut(&request.session) else {
                return;
            };
            session.remote = Some(remote);
            session.remote_intro_key = Some(intro_key);
            session.remote_ident = Some(charlie);
            session.signed_data = block.data.to_vec();
            session.address_known = true;
            if session.msg_received >= 5 {
                session.msg_received == 5
            } else {
                let jitter = rand::rng().random::<u64>() % PEER_TEST_RESEND_VARIANCE_MS;
                session.pending_msg = 6;
                session.resend_at =
                    Some(now + PEER_TEST_RESEND_INTERVAL + Duration::from_millis(jitter));
                session.resends = 0;
                false
            }
        };
        debug!(
            charlie = %charlie.to_base64(),
            nonce = signed.nonce,
            %remote,
            send_now,
            "handle_peer_test_msg4: Charlie accepted peer test"
        );
        if send_now {
            self.send_peer_test_session(request.session, 6, out);
        }
    }

    /// Out-of-session пакет `PeerTest` (msg 5–7). Ключ — наш `sourceConnID`,
    /// расшифровка — своим intro-ключом (i2pd `SSU2PeerTestSession::
    /// ProcessPeerTest`, `SSU2OutOfSession.cpp:36`).
    fn handle_peer_test_packet(
        &mut self,
        packet: &mut [u8],
        dest: ConnectionId,
        from: SocketAddr,
        out: &mut OutQueue,
    ) {
        let intro_key = *self.local.intro_key();
        let opened = match open_packet(&intro_key, packet) {
            Ok(opened) => opened,
            Err(error) => {
                warn!(%from, %error, "handle_peer_test_packet: cannot open packet");
                return;
            }
        };
        if opened.dest != dest {
            warn!(%from, "handle_peer_test_packet: destConnID mismatch");
            return;
        }
        let Some(session) = self.peer_test_sessions.get(&dest) else {
            return;
        };
        let expected_source = session.dest;
        let expected_nonce = session.nonce;
        if opened.source != expected_source {
            warn!(%from, "handle_peer_test_packet: sourceConnID mismatch");
            return;
        }
        let payload = parse_payload(&opened.payload);
        let Some(peer_test) = payload.peer_test else {
            warn!(%from, "handle_peer_test_packet: PeerTest block is missing");
            return;
        };
        let signed = match PeerTestSignedData::parse(&peer_test.data) {
            Ok(signed) => signed,
            Err(error) => {
                warn!(%from, %error, "handle_peer_test_packet: malformed signed data");
                return;
            }
        };
        if signed.nonce != expected_nonce {
            warn!(
                %from,
                nonce = signed.nonce,
                expected_nonce, "handle_peer_test_packet: nonce mismatch"
            );
            return;
        }
        // i2pd `SSU2.cpp:733`: перед обработкой endpoint сессии заменяется
        // на отправителя пакета.
        if let Some(session) = self.peer_test_sessions.get_mut(&dest) {
            session.remote = Some(from);
        }
        match peer_test.msg {
            5 => self.handle_peer_test_msg5(dest, &peer_test, out),
            6 => self.handle_peer_test_msg6(dest, payload.address, &peer_test, out),
            7 => self.handle_peer_test_msg7(dest, payload.address),
            msg => warn!(%from, msg, "handle_peer_test_packet: unexpected message"),
        }
    }

    /// `PeerTest` msg 5 (Alice от Charlie): запоминает подпись Charlie и,
    /// если адрес уже известен из msg 4, сразу отправляет msg 6.
    fn handle_peer_test_msg5(
        &mut self,
        key: ConnectionId,
        peer_test: &PeerTestMessage,
        out: &mut OutQueue,
    ) {
        let send6 = {
            let Some(session) = self.peer_test_sessions.get_mut(&key) else {
                return;
            };
            if session.accept_msg(5) {
                session.signed_data.clone_from(&peer_test.data);
                session.address_known
            } else {
                false
            }
        };
        if send6 {
            self.send_peer_test_session(key, 6, out);
        }
    }

    /// `PeerTest` msg 6 (Charlie от Alice): отвечает msg 7 с endpoint'ом
    /// Алисы и закрывает out-of-session сессию.
    fn handle_peer_test_msg6(
        &mut self,
        key: ConnectionId,
        our_endpoint: Option<SocketAddr>,
        peer_test: &PeerTestMessage,
        out: &mut OutQueue,
    ) {
        let send7 = {
            let Some(session) = self.peer_test_sessions.get_mut(&key) else {
                return;
            };
            if session.accept_msg(6) {
                session.our_endpoint = our_endpoint;
                session.signed_data.clone_from(&peer_test.data);
                true
            } else {
                false
            }
        };
        if send7 {
            self.send_peer_test_session(key, 7, out);
            self.remove_peer_test_session(key);
        }
    }

    /// `PeerTest` msg 7 (Alice от Charlie): тест завершён, сообщаем
    /// наружу наш внешний endpoint.
    fn handle_peer_test_msg7(&mut self, key: ConnectionId, our_endpoint: Option<SocketAddr>) {
        let accepted = self
            .peer_test_sessions
            .get_mut(&key)
            .is_some_and(|session| session.accept_msg(7));
        if !accepted {
            return;
        }
        if let Some(session) = self.peer_test_sessions.get_mut(&key) {
            session.our_endpoint = our_endpoint;
        }
        let nonce = self
            .peer_test_sessions
            .get(&key)
            .map(|session| session.nonce);
        let bob = nonce.and_then(|nonce| self.requested_peer_tests.get(&nonce).map(|r| r.bob));
        let charlie = self
            .peer_test_sessions
            .get(&key)
            .and_then(|session| session.remote_ident);
        if let Some(bob) = bob {
            debug!(
                bob = %bob.to_base64(),
                ?charlie,
                ?our_endpoint,
                "handle_peer_test_msg7: peer test finished"
            );
            self.emit(Ssu2Event::PeerTestResult {
                bob,
                charlie,
                addr: our_endpoint,
            });
        }
        self.remove_peer_test_session(key);
    }

    /// Отправляет/повторяет msg 5–7 out-of-session сессии.
    fn send_peer_test_session(&mut self, key: ConnectionId, msg: u8, out: &mut OutQueue) {
        let now = now();
        let (_, now_secs) = unix_now();
        let mut rng = rand::rng();
        let jitter = rng.random::<u64>() % PEER_TEST_RESEND_VARIANCE_MS;
        let Some(session) = self.peer_test_sessions.get(&key) else {
            return;
        };
        let Some(remote) = session.remote else {
            warn!(conn_id = ?key, msg, "send_peer_test_session: no remote endpoint");
            return;
        };
        let Some(intro_key) = session.remote_intro_key else {
            warn!(conn_id = ?key, msg, "send_peer_test_session: no intro key");
            return;
        };
        // Блок `Address` есть только в msg 6/7 (i2pd `SendPeerTest`).
        let address = (msg == 6 || msg == 7).then_some(remote);
        let packet = PeerTestPacket {
            intro_key: &intro_key,
            dest: session.dest,
            source: session.source,
            msg,
            signed_data: &session.signed_data,
            address,
            packet_num: rng.random(),
            net_id: self.local.net_id,
            timestamp_secs: now_secs,
            max_payload: self.local.max_payload_for(remote.is_ipv6(), 0),
        };
        match build_packet(&packet) {
            Ok(bytes) => {
                out.push((remote, bytes));
                if let Some(session) = self.peer_test_sessions.get_mut(&key) {
                    session.pending_msg = msg;
                    session.sent(now, jitter);
                }
            }
            Err(error) => {
                warn!(%error, conn_id = ?key, msg, "send_peer_test_session: failed");
            }
        }
    }

    /// Тик `PeerTest`: повторы msg 5/6, истечение сессий и записей Боба/Алисы.
    fn tick_peer_tests(&mut self, now: Duration, out: &mut OutQueue) {
        let due: Vec<(ConnectionId, u8)> = self
            .peer_test_sessions
            .iter()
            .filter(|(_, session)| session.pending_msg != 0 && session.resend_due(now))
            .map(|(key, session)| (*key, session.pending_msg))
            .collect();
        for (key, msg) in due {
            self.send_peer_test_session(key, msg, out);
        }
        let expired: Vec<ConnectionId> = self
            .peer_test_sessions
            .iter()
            .filter(|(_, session)| session.is_expired(now))
            .map(|(key, _)| *key)
            .collect();
        for key in expired {
            debug!(conn_id = ?key, "tick_peer_tests: session expired");
            self.remove_peer_test_session(key);
        }
        self.forwarded_peer_tests
            .retain(|_, entry| now.saturating_sub(entry.created) < PEER_TEST_EXPIRATION);
        self.requested_peer_tests
            .retain(|_, entry| now.saturating_sub(entry.created) < PEER_TEST_EXPIRATION);
    }

    /// Убирает out-of-session сессию и связанную запись Алисы.
    fn remove_peer_test_session(&mut self, key: ConnectionId) {
        self.peer_test_sessions.remove(&key);
        self.requested_peer_tests
            .retain(|_, entry| entry.session != key);
    }

    /// Наш опубликованный SSU2-endpoint нужного семейства (для подписи
    /// msg 1, i2pd `FindLocalAddress`).
    fn own_peer_test_endpoint(&self, ipv6: bool) -> Result<SocketAddr> {
        let ri = FullRouterInfo::from_buffer(&self.local.ri_bytes)?;
        let address = find_ssu2_address(&ri, ipv6)?;
        if !is_reachable_address(address) {
            return Err(I2PError::Malformed(
                "ssu2 pool: local SSU2 address is not published",
            ));
        }
        Ok(SocketAddr::new(address.host, address.port))
    }

    /// `RouterInfo` из кеша по хешу.
    fn cached_ri(&self, ident: &IdentHash) -> Option<FullRouterInfo> {
        let bytes = self.ri_cache.get(ident)?;
        FullRouterInfo::from_buffer(bytes).ok()
    }

    /// Выбирает Charlie для Алисы: установленная сессия, поддержка peer
    /// test, версия ≥ 0.9.62, не сама Алиса (`SSU2.cpp:601`).
    fn select_charlie(&self, alice: &IdentHash, ipv6: bool) -> Option<ConnectionId> {
        self.sessions.iter().find_map(|(key, session)| {
            let ident = session.ident?;
            if !session.established || ident == *alice {
                return None;
            }
            let ri = FullRouterInfo::from_buffer(&session.remote_ri).ok()?;
            peer_test_route(&ri, ipv6).map(|()| *key)
        })
    }

    /// Отправляет `Peer Test`-блок в указанную сессию (i2pd `SendData`).
    fn send_peer_test(&mut self, key: ConnectionId, block: &PeerTestBlock<'_>, out: &mut OutQueue) {
        self.send_peer_test_with_ri(key, block, None, out);
    }

    /// То же, но с блоком `RouterInfo` перед `PeerTest` (msg 2/4 в i2pd
    /// пересылают RI Алисы/Charlie).
    fn send_peer_test_with_ri(
        &mut self,
        key: ConnectionId,
        block: &PeerTestBlock<'_>,
        router_info: Option<&[u8]>,
        out: &mut OutQueue,
    ) {
        let now = now();
        let (now_ms, _) = unix_now();
        let now_micros = micros(now);
        let policy = self.policy;
        let mut rng = rand::rng();
        let Some(session) = self.sessions.get_mut(&key) else {
            return;
        };
        let remote = session.remote;
        let Some(data) = session.conn.data_mut() else {
            return;
        };
        let mut ctx = SendContext {
            now,
            now_ms,
            now_micros,
            rng: &mut rng,
        };
        match data.send_peer_test_with_router_info(&policy, &mut ctx, block, router_info) {
            Ok(packet) => out.push((remote, packet)),
            Err(error) => warn!(%error, "send_peer_test_with_ri: failed"),
        }
    }

    /// `SendQueue` для сессии. Возвращает `true`, если что-то отправлено.
    fn flush_session(&mut self, key: ConnectionId, out: &mut OutQueue) -> bool {
        let now = now();
        let (now_ms, _) = unix_now();
        let now_micros = micros(now);
        let policy = self.policy;
        let mut rng = rand::rng();
        let Some(session) = self.sessions.get_mut(&key) else {
            return false;
        };
        let remote = session.remote;
        let Some(data) = session.conn.data_mut() else {
            return false;
        };
        let mut ctx = SendContext {
            now,
            now_ms,
            now_micros,
            rng: &mut rng,
        };
        match data.flush(&policy, &mut ctx) {
            Ok(report) => {
                let sent = !report.packets.is_empty();
                for message in report.dropped {
                    debug!(
                        msg_id = message.msg_id(),
                        "flush_session: dropped expired message"
                    );
                }
                for packet in report.packets {
                    out.push((remote, packet));
                }
                sent
            }
            Err(error) => {
                warn!(%error, "flush_session: failed");
                false
            }
        }
    }

    /// `SendQuickAck` (i2pd `SSU2Session.cpp:3470`).
    fn send_quick_ack(&mut self, key: ConnectionId, out: &mut OutQueue) {
        let now = now();
        let (now_ms, now_secs) = unix_now();
        let now_micros = micros(now);
        let policy = self.policy;
        let mut rng = rand::rng();
        let Some(session) = self.sessions.get_mut(&key) else {
            return;
        };
        // `QuickAck` — data-пакет: до появления data-сессии его не собрать.
        if session.conn.data().is_none() {
            return;
        }
        let remote = session.remote;
        let mut ctx = ConnContext {
            now,
            now_ms,
            now_secs,
            now_micros,
            rng: &mut rng,
        };
        match session.conn.send_quick_ack(&policy, &mut ctx) {
            Ok(packet) => out.push((remote, packet)),
            Err(error) => warn!(%error, "send_quick_ack: failed"),
        }
    }

    /// `SendTermination` по текущей причине сессии.
    fn send_termination(&mut self, key: ConnectionId, out: &mut OutQueue) {
        let now = now();
        let (now_ms, _) = unix_now();
        let now_micros = micros(now);
        let policy = self.policy;
        let mut rng = rand::rng();
        let Some(session) = self.sessions.get_mut(&key) else {
            return;
        };
        let remote = session.remote;
        let Some(data) = session.conn.data_mut() else {
            return;
        };
        let mut ctx = SendContext {
            now,
            now_ms,
            now_micros,
            rng: &mut rng,
        };
        match data.send_termination(&policy, &mut ctx) {
            Ok(packet) => out.push((remote, packet)),
            Err(error) => warn!(%error, "send_termination: failed"),
        }
    }

    /// `RequestTermination` без отправки пакета (причина для `Termination`).
    fn request_termination(&mut self, key: ConnectionId, reason: Ssu2TerminationReason) {
        let Some(session) = self.sessions.get_mut(&key) else {
            return;
        };
        if let Some(data) = session.conn.data_mut() {
            let _ = data.request_termination(reason);
        }
    }

    /// `New Token` и `Address` для `SessionCreated` (i2pd `SendSessionCreated`,
    /// `SSU2Session.cpp:1015-1028`).
    ///
    /// Блоки собираются заранее: `ResponderHandshake::build_session_created`
    /// пишет `DateTime`, а затем переданные `extra_blocks`.
    fn session_created_extra(
        &mut self,
        remote: SocketAddr,
        now_secs: u32,
        rng: &mut impl TokenSource,
    ) -> Vec<u8> {
        let mut extra = Vec::new();
        let max = self.local.max_payload_for(remote.is_ipv6(), 0);
        if let Err(error) = append_address(&mut extra, &address_block(remote), max) {
            warn!(%error, "session_created_extra: address block not written");
        }
        let token = self.tokens.new_incoming_token(remote, now_secs, rng);
        if now_secs.saturating_add(secs_u32(SSU2_TOKEN_EXPIRATION_THRESHOLD)) <= token.expires {
            let block = NewTokenBlock {
                expires: token
                    .expires
                    .saturating_sub(secs_u32(SSU2_TOKEN_EXPIRATION_THRESHOLD)),
                token: token.value,
            };
            if let Err(error) = block.write(&mut extra) {
                warn!(%error, "session_created_extra: NewToken block not written");
            }
        }
        trace!(
            %remote,
            extra_len = extra.len(),
            "session_created_extra: SessionCreated blocks"
        );
        extra
    }

    /// Убирает соединение и сообщает наружу (причина — для логов).
    fn remove_session(&mut self, key: ConnectionId) {
        self.remove_session_reason(key, Ssu2TerminationReason::NormalClose);
    }

    /// Убирает соединение с причиной и сообщает наружу.
    fn remove_session_reason(&mut self, key: ConnectionId, reason: Ssu2TerminationReason) {
        let Some(session) = self.sessions.get(&key) else {
            return;
        };
        let remote = session.remote;
        let ident = session.ident;
        let state = session.conn.state();
        let queued = session.queue.len();
        if queued > 0 {
            debug!(
                conn_id = ?key,
                queued, "remove_session: dropping queued messages"
            );
        }
        debug!(
            conn_id = ?key,
            ?reason,
            state = state.name(),
            "remove_session: session removed"
        );
        // Событие — до удаления: сессия нужна, чтобы знать `ident`.
        self.emit_disconnected(key);
        self.sessions.remove(&key);
        if self.by_endpoint.get(&remote) == Some(&key) {
            self.by_endpoint.remove(&remote);
        }
        if let Some(ident) = ident
            && self.by_ident.get(&ident) == Some(&key)
        {
            self.by_ident.remove(&ident);
        }
    }

    /// Сообщает наружу, что сессии больше нет (по одной сессии — один раз).
    fn emit_disconnected(&mut self, key: ConnectionId) {
        let Some(session) = self.sessions.get_mut(&key) else {
            return;
        };
        if session.disconnected {
            return;
        }
        session.disconnected = true;
        if let Some(ident) = session.ident {
            self.emit(Ssu2Event::Disconnected { ident });
        }
    }
}

// --- задача и вспомогательное -------------------------------------------

/// Признак «у собеседника опубликованный SSU2-адрес, а `s` в его RI не
/// совпал с ключом рукопожатия» — за это i2pd банит адрес источника
/// (`SSU2Session.cpp:1428`).
///
/// Разбирает RI повторно: нужен тестам, поэтому публичен, а не как
/// рабочий API пула (пул банит по [`crate::session_confirmed::ConfirmedError::ban_address`] из
/// [`confirm_ssu2`]).
#[must_use]
pub fn published_static_key_mismatch(
    ri_bytes: &[u8],
    remote: SocketAddr,
    static_key: Option<[u8; 32]>,
) -> bool {
    let Some(expected) = static_key else {
        return false;
    };
    let Ok(ri) = FullRouterInfo::from_buffer(ri_bytes) else {
        return false;
    };
    let Some(addr) = ri.body().ssu2_address(remote.is_ipv6()) else {
        return false;
    };
    addr.published && *addr.s.as_bytes() != expected
}

/// Проверяет `RouterInfo`, полученный в `SessionConfirmed` (ответчик),
/// без netDb.
///
/// Зеркалит `SSU2Session::ProcessSessionConfirmed`
/// (`SSU2Session.cpp:1353-1428`): подпись, свежесть (`timestamp`), версия,
/// SSU2-адрес семейства адреса пакета, совпадение опубликованного `host` с
/// адресом, откуда пришёл пакет, и `s=` со статическим ключом рукопожатия.
///
/// Обёртка над [`confirm_ssu2`] с `netdb = None`: адрес и `s=` сверяются с
/// присланным RI. Пул зовёт [`confirm_ssu2`] напрямую — с netDb, чтобы
/// поймать подмену старым RI и `Duplicated`.
///
/// Возвращает `ident`, intro-ключ собеседника, признак «адрес опубликован»
/// (неопубликованный адрес — нормальный случай для NAT) и MTU адреса.
///
/// # Errors
///
/// [`I2PError::Malformed`] — любая причина из
/// [`crate::session_confirmed::ConfirmedError`].
pub fn check_session_confirmed_router_info(
    ri_bytes: &[u8],
    remote: SocketAddr,
    static_key: Option<[u8; 32]>,
) -> Result<(IdentHash, [u8; 32], bool, u32)> {
    let confirmed = confirm_ssu2(ri_bytes, remote, static_key, unix_now().0, None)?;
    Ok((
        confirmed.ident,
        confirmed.intro_key,
        confirmed.published,
        confirmed.mtu,
    ))
}

/// MTU своих SSU2-адресов из собственного `RouterInfo` (`(v4, v6)`).
///
/// i2pd берёт его из `RouterInfo` (`FindLocalAddress` →
/// `addr->ssu->mtu`, `SSU2Session.cpp:2981-2984`), а не из конфига: в RI
/// значение уже прошло `RouterContext::SetMTU`.
fn own_ssu2_mtu(ri: &FullRouterInfo) -> (u32, u32) {
    let of = |ipv6: bool| {
        ri.body()
            .ssu2_address(ipv6)
            .and_then(|addr| addr.ssu.as_ref())
            .map_or(0, |ssu| ssu.mtu)
    };
    (of(false), of(true))
}

/// Задача пула: сокет, команды, тик.
async fn run(
    socket: UdpSocket,
    local: Ssu2Local,
    mut cmds: mpsc::Receiver<Command>,
    events: mpsc::Sender<Ssu2Event>,
    ban: Arc<BanList>,
    netdb: Arc<StdMutex<Option<Arc<NetDb>>>>,
) {
    let mut state = PoolState::new(local, events, ban, netdb);
    let mut buf = vec![0u8; 65536];
    let mut out: OutQueue = Vec::new();
    let mut tick = tokio::time::interval(SSU2_POOL_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            received = socket.recv_from(&mut buf) => {
                match received {
                    Ok((len, from)) => state.on_datagram(&mut buf, len, from, &mut out),
                    Err(error) => warn!(%error, "ssu2 pool: recv_from failed"),
                }
            }
            command = cmds.recv() => {
                let Some(command) = command else { break };
                state.on_command(command, &mut out);
            }
            _ = tick.tick() => state.on_tick(&mut out),
        }
        for (to, bytes) in std::mem::take(&mut out) {
            trace!(%to, len = bytes.len(), "ssu2 pool: sending packet");
            if let Err(error) = socket.send_to(&bytes, to).await {
                warn!(%error, %to, "ssu2 pool: send_to failed");
            }
        }
    }
    debug!("ssu2 pool: task stopped");
}

/// `AddressBlock` из адреса, каким его видит сервер (i2pd `CreateAddressBlock`).
const fn address_block(from: SocketAddr) -> AddressBlock {
    AddressBlock {
        port: from.port(),
        ip: from.ip(),
    }
}

/// Ищет SSU2-адрес в `RouterInfo` (сначала семейства `prefer_v6`, затем
/// другого).
///
/// Возвращает в том числе неопубликованный адрес — он всё равно несёт `s=`/`i=`
/// (нужны для рукопожатия), — поэтому проверку «есть куда подключаться» делает
/// вызывающий (см. [`is_reachable_address`]).
///
/// # Errors
///
/// [`I2PError::Malformed`], если SSU2-адреса нет вовсе.
fn find_ssu2_address(ri: &FullRouterInfo, prefer_v6: bool) -> Result<&I2PAddress> {
    let usable = |addr: &&I2PAddress| addr.is_ssu2();
    ri.body()
        .ssu2_address(prefer_v6)
        .filter(usable)
        .or_else(|| ri.body().ssu2_address(!prefer_v6).filter(usable))
        .ok_or(I2PError::Malformed(
            "ssu2 pool: no SSU2 address in remote RouterInfo",
        ))
}

/// Можно ли подключаться по этому адресу: опубликован, с хостом и портом.
const fn is_reachable_address(addr: &I2PAddress) -> bool {
    addr.published && !addr.host.is_unspecified() && addr.port != 0
}

/// Подходит ли `RouterInfo` для роли Charlie: есть SSU2-адрес семейства
/// `ipv6` с флагом `SSU_TESTING` и версия ≥ 0.9.62
/// (i2pd `GetRandomPeerTestSession`, `SSU2.cpp:601`).
fn peer_test_route(ri: &FullRouterInfo, ipv6: bool) -> Option<()> {
    let address = find_ssu2_address(ri, ipv6).ok()?;
    if !address.is_peer_testing() {
        return None;
    }
    let version = ri.body().get_property(ROUTER_INFO_PROPERTY_VERSION)?;
    (parse_version_property(version)? >= PEER_TEST_MIN_VERSION).then_some(())
}

/// Версия из свойства `router.version` так же, как её читает i2pd
/// (`RouterInfo.cpp:457`): все цифры подряд, нецифры пропускаются
/// («0.9.62» → 962).
fn parse_version_property(value: &[u8]) -> Option<u32> {
    let mut version = 0u32;
    let mut seen = false;
    for byte in value.iter().copied() {
        if byte.is_ascii_digit() {
            version = version
                .checked_mul(10)?
                .checked_add(u32::from(byte - b'0'))?;
            seen = true;
        }
    }
    seen.then_some(version)
}

/// Текущее время — миллисекунды since epoch (как i2pd
/// `GetMillisecondsSinceEpoch`).
///
/// Масштаб именно epoch, а не монотонное время с запуска: по нему сессия ведёт
/// `m_LastActivityTimestamp`, а [`crate::ssu2_engine`] сравнивает его с
/// expiration I2NP-сообщений (`SSU2Session::HandleI2NPMsg`).
fn now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

/// Секунды и миллисекунды since epoch (i2pd `GetSecondsSinceEpoch` /
/// `GetMillisecondsSinceEpoch`).
fn unix_now() -> (u64, u32) {
    let elapsed = now();
    (
        u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        u32::try_from(elapsed.as_secs()).unwrap_or(u32::MAX),
    )
}

/// Микросекунды (лаг очереди отправки).
fn micros(now: Duration) -> u64 {
    u64::try_from(now.as_micros()).unwrap_or(u64::MAX)
}

/// Секунды из `Duration` (для токенов).
fn secs_u32(duration: Duration) -> u32 {
    u32::try_from(duration.as_secs()).unwrap_or(u32::MAX)
}
