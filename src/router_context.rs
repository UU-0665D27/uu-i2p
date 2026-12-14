//! `RouterContext` — состояние одного роутера в сети I2P.
//!
//! Соответствует `i2p::RouterContext` в i2pd, но содержит только то,
//! что уже реализовано в библиотеке:
//!
//! - [`RouterConfig`] — статическая конфигурация (ключи, адреса, caps);
//! - `own_ri` — собственный `RouterInfo`, подписанный Ed25519;
//! - [`NetDb`] — хранилище чужих `RouterInfo`;
//! - [`EciesGarlicDestination`] — сессии ECIES-X25519-AEAD-Ratchet
//!   (garlic);
//! - диспетчер I2NP-сообщений `DatabaseStore` / `DatabaseLookup` /
//!   `DatabaseSearchReply` (см. [`Self::handle_database_store`] и др.).
//!
//! ## Что НЕ реализовано (отдельные шаги)
//!
//! - **Туннели** — участие в чужих (`ShortTunnelBuild`/`TunnelData`,
//!   [`crate::tunnel_participating::TunnelParticipation`]) есть;
//!   собственные туннели строит [`TunnelPool`] из netDb
//!   ([`Self::enable_tunnel_pool`]), но `TunnelGateway` и доставка в
//!   `Tunnel`/`Router` — ещё шаг 3b;
//! - **`EncryptedLeaseSet2`** — флудфилл принимает внешний слой без
//!   расшифровки Layer 2 (как i2pd с `key == nullptr`), см.
//!   [`crate::encrypted_lease_set2::EncryptedLeaseSet2`];
//! - **`MetaLeaseSet2`** — тела не разбираем, [`StoreHandling::NotStorable`]
//!   (i2pd тип 7 тоже отвергает);
//! - **туннельная доставка** ответов и приём `DatabaseLookup` с
//!   `reply_tunnel_id` — шаг 3b; сейчас всё уходит напрямую
//!   отправителю.
//!
//! `LeaseSet`'ы типов 1/3/5 живут в [`crate::lsdb::Lsdb`] — вторая
//! половина netDb флудфилла; RI — в [`crate::netdb::NetDb`].
//!
//! Пул NTCP2-сессий вместе с accept-loop живёт в
//! [`crate::ntcp2_pool::Ntcp2Pool`], SSU2 — в
//! [`crate::ssu2_pool::Ssu2Pool`].
//!
//! ## Синхронность
//!
//! `RouterContext` **не** async и не привязан к tokio runtime. Это
//! позволяет тестировать его в обычных `#[test]`. Асинхронные операции
//! (сетевой ввод-вывод, accept-loop) живут в отдельном слое (3a-4/3a-5)
//! и работают с `RouterContext` как с общим состоянием.

use crate::{
    EciesDelivery, EciesGarlicClove, IdentHash,
    config::RouterConfig,
    crypto::{I2PX25519Keys, NoiseSymmetricState, init_noise_n_state},
    database_lookup::{DatabaseLookup, EncryptedReply, LookupType},
    database_search_reply::DatabaseSearchReply,
    database_store::{DatabaseStore, ReplyInstruction, StoreType},
    delivery_status::DeliveryStatus,
    ecies_destination::EciesGarlicDestination,
    ecies_ratchet::{symmetric_tag, unwrap_symmetric_message, wrap_symmetric_blocks},
    error::{I2PError, Result},
    garlic_block::{GarlicBlock, parse_blocks, serialize_blocks},
    garlic_body::GarlicBody,
    i2np::{I2npHeader, I2npMessageType},
    i2np_message::{I2npBody, I2npMessage},
    ident_metrics::create_routing_key,
    lease_set_requests::{LeaseSetRequests, NextStep, RequestOutcome},
    lease_set2::LeaseSet2,
    local_destination::{LocalDestination, lease_set_lease_count, lease_set_routing_key},
    lsdb::{Lsdb, LsdbOutcome},
    netdb::{
        InsertOutcome, NETDB_EXPIRATION_TIMEOUT_THRESHOLD, NETDB_MAX_EXPIRATION_TIMEOUT,
        NETDB_TUNNEL_CREATION_RATE_THRESHOLD, NetDb,
    },
    netdb_requests::{NetDbRequests, SendAction},
    private_keys::I2PPrivateKeys,
    router_info::FullRouterInfo,
    short_tunnel_build::ShortTunnelBuildBody,
    signature::CryptoKeyType,
    stream::{Stream, StreamConfig, StreamManager, StreamStatus},
    streaming,
    timestamp::{date_string, now_s},
    tunnel_build_crypto::GarlicReplyKeys,
    tunnel_fragments::{Delivery, TunnelMessageBlock},
    tunnel_messages::{TunnelDataBody, TunnelTestBody},
    tunnel_participating::{TunnelDataAction, TunnelGatewayAction, TunnelParticipation},
    tunnel_peer_selector::NetDbPeerSelector,
    tunnel_pool::{
        PeerProfileEvent, TCSR_START_VALUE, TunnelManageResult, TunnelPool, TunnelPoolConfig,
        TunnelReplyOutcome, TunnelTest, TunnelTransmit,
    },
};
use rand::{RngExt, SeedableRng, rngs::StdRng};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tracing::{debug, info, trace, warn};

/// Результат [`RouterContext::handle_database_store`].
///
/// Позволяет caller'у различать «RI был новым / обновлён» и «RI уже
/// есть более свежий», а также «это `LeaseSet`» (типы 1/3) — они
/// живут в [`crate::lsdb::Lsdb`] и только у флудфилла.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreHandling {
    /// RI был добавлен в netDb (не было раньше).
    Inserted(IdentHash),
    /// RI был обновлён (timestamp новее, чем в netDb).
    Updated(IdentHash),
    /// RI уже был, и сохранённый timestamp не меньше нового.
    Stale(IdentHash),
    /// RI отброшен как негодный: недостижим по правилам [`crate::netdb::Reachability`]
    /// (нет валидных адресов, чужой `netId`, нет `router.version`) или
    /// негоден по времени — `timestamp` из будущего (дальше
    /// [`crate::netdb::NETDB_EXPIRATION_TIMEOUT_THRESHOLD`]) либо старше
    /// [`crate::netdb::NETDB_MAX_EXPIRATION_TIMEOUT`].
    ///
    /// i2pd `NetDb::AddRouterInfo` (`NetDb.cpp:315-319`, `270-284`): во
    /// всех случаях пишет `warn` и не держит запись; если запись уже
    /// была, недостижимое/«из будущего» обновление её удаляет.
    Rejected(IdentHash),
    /// `LeaseSet` впервые сохранён в [`crate::lsdb::Lsdb`].
    LeaseSetInserted(IdentHash),
    /// `LeaseSet` заменён более свежей версией.
    LeaseSetUpdated(IdentHash),
    /// `LeaseSet` не новее имеющегося — ничего не делали.
    LeaseSetStale(IdentHash),
    /// `LeaseSet` валиден, но не хранится: `unpublished` или истёк.
    LeaseSetRejected(IdentHash),
    /// `LeaseSet` пришёл, но мы не флудфилл (i2pd: «Not Floodfill,
    /// `LeaseSet` store request ignored»).
    LeaseSetIgnored(IdentHash),
    /// `LeaseSet` пришёл в destination-слой, но не сохранён: это наш
    /// собственный LS (i2pd «Own remote `LeaseSet` dropped»,
    /// `Destination.cpp:507-510`) или неизвестный тип.
    LeaseSetDropped(IdentHash),
    /// Такой `store_type` мы не храним (`MetaLeaseSet2`, `RouterInfo`
    /// в destination-слое, неизвестный).
    NotStorable(StoreType),
}

/// Что делать с принятым `TunnelData`.
///
/// Диспетчер — как `Tunnels::Run` (`Tunnel.cpp:652-662`): i2pd ищет
/// туннель по `tunnel_id` среди **всех** своих (`m_Tunnels`), поэтому
/// сначала проверяется свой входящий пул, затем участие в чужих.
///
/// Тип доставки зависит от того, чей это туннель: создатель входящего
/// принимает только `Local`, endpoint чужого исходящего — любой
/// (`TunnelEndpoint.cpp:334-353`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelDataHandling {
    /// Такого туннеля у нас нет.
    Unknown,
    /// Фрагменты ждут продолжения.
    Pending,
    /// Транзитный хоп: отправить следующему.
    Forward {
        /// Следующий хоп.
        ident: IdentHash,
        /// Готовое `TunnelData`.
        message: I2npMessage,
    },
    /// Наш входящий туннель: сообщения адресованы нам (только `Local`).
    Inbound(Vec<TunnelMessageBlock>),
    /// Мы `OBEP` чужого исходящего: допустимы все типы доставки.
    OutboundEndpoint(Vec<TunnelMessageBlock>),
}

/// Что caller должен сделать после успешного [`RouterContext::handle_garlic`].
///
/// Сейчас это только ответ на garlic-NS (Bob → Alice): мы получили
/// `New Session`, `EciesGarlicDestination` уже собрал NSR, надо
/// отправить его обратно по тому же каналу, откуда пришёл
/// исходный garlic.
///
/// `GarlicReply::message` — полностью собранный I2NP-`Garlic`,
/// включая `GarlicBody`-обёртку. Caller просто делает
/// `session.send_i2np(&reply.message).await?`; выбирать транспорт
/// и оборачивать байты — не его забота.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GarlicReply {
    /// Готовое I2NP-сообщение типа `Garlic`, уже с `GarlicBody`-обёрткой.
    ///
    /// Обычно это NSR (Bob отвечает на NS от Alice). Может быть и
    /// пустой ответ, если [`EciesGarlicDestination`] решил
    /// что-то послать инициативно.
    pub message: I2npMessage,
}

/// Какое ECIES-окружение разбирает входящий garlic.
///
/// У i2pd получателей два: сам роутер (router identity) и
/// destination'ы приложения. I2NP-тип у обоих — `Garlic`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GarlicEngine {
    /// Ключ router identity (`EciesGarlicDestination` контекста).
    Router,
    /// Ключ своего destination'а, отдельный от router identity.
    Destination,
}

/// Одно принятое I2NP `Data` для нашего destination'а.
///
/// Появляется, когда garlic-clove с delivery `Destination(наш)` или
/// `Local` несёт I2NP `Data`. Полезная нагрузка — уже разжатый
/// пакет протокола (`streaming`/datagram): порты и байт протокола
/// лежали в gzip-заголовке (`ClientDestination::HandleDataMessage`,
/// `Destination.cpp:1279-1313`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationData {
    /// X25519-статический ключ отправителя — `remote_static` его
    /// ECIES-сессии. Из него i2pd берёт `IdentityEx` garlic-сессии;
    /// для b32 нужен ещё signing-ключ, которого у нас пока нет.
    pub from_static: [u8; 32],
    /// `msgID` внутреннего I2NP `Data`.
    pub message_id: u32,
    /// Порт отправителя (из gzip-заголовка).
    pub from_port: u16,
    /// Порт получателя.
    pub to_port: u16,
    /// Байт протокола: [`streaming::PROTOCOL_TYPE_STREAMING`] и т.п.
    pub protocol: u8,
    /// Разжатая полезная нагрузка.
    pub payload: Vec<u8>,
}

/// Готовый к отправке garlic на destination.
///
/// Собирается [`RouterContext::build_destination_garlic`]. Внешний
/// `TunnelData` (через свой исходящий туннель) делает
/// [`RouterContext::send_to_destination`]; `build_*` нужен отдельно,
/// чтобы тесты и будущий streaming-движок могли проверить garlic без
/// пула туннелей.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationTransmit {
    /// Lease gateway из `LeaseSet2` получателя.
    pub gateway: IdentHash,
    /// `TunnelID` на gateway.
    pub tunnel_id: u32,
    /// I2NP `Garlic` (с `GarlicBody`-обёрткой) — вложить в туннель.
    pub message: I2npMessage,
}
/// Состояние роутера.
///
/// Инварианты:
///
/// - `own_ri.ident_hash() == config.keys().public().ident_hash()`;
/// - `ecies.local_static_public() == config.keys().public().encryption_public_key()`;
/// - `own_ri` в `netdb` **не** кладётся — он живёт отдельно.
pub struct RouterContext {
    config: RouterConfig,
    own_ri: FullRouterInfo,
    netdb: Arc<NetDb>,
    lsdb: Lsdb,
    /// Чужие `LeaseSet2` клиентского слоя (i2pd
    /// `LeaseSetDestination::m_RemoteLeaseSets`, `Destination.h:214`).
    ///
    /// Хранилище отдельное от [`Self::lsdb`]: последнее — netDb
    /// флудфилла, куда LS кладёт `DatabaseStore` только при
    /// `caps::FLOODFILL`. Сюда попадают LS, доставленные destination'у
    /// (garlic-clove или локальная доставка входящего туннеля), — без
    /// них нельзя отправить `Data` чужому destination'у.
    remote_lease_sets: Lsdb,
    /// Идущие клиентские запросы `LeaseSet2`
    /// (i2pd `m_LeaseSetRequests`, `Destination.h:213`).
    lease_set_requests: LeaseSetRequests,
    /// Туннели, в построении которых мы участвуем (`TransitTunnels`
    /// в i2pd).
    tunnels: TunnelParticipation,
    /// Собственные туннели (`Tunnels::m_Pools`): пока один пул.
    ///
    /// Создаётся [`Self::enable_tunnel_pool`]; без него роутер никого не
    /// строит, но по-прежнему участвует в чужих туннелях.
    tunnel_pool: Option<TunnelPool>,
    /// Свой destination и его опубликованный `LeaseSet2`
    /// (`LeaseSetDestination` в i2pd). Включается
    /// [`Self::enable_local_destination`]; без него роутер, как и i2pd,
    /// `LeaseSet` не публикует.
    local_destination: Option<LocalDestination>,
    /// ГСЧ для швов, которым он нужен вне пула (gateway чужого
    /// входящего туннеля: фрагментация, IV, padding).
    rng: StdRng,
    ecies: EciesGarlicDestination,
    /// ECIES-сессии **своего destination'а** — отдельно от
    /// router identity.
    ///
    /// В i2pd каждый `ClientDestination` наследует `GarlicDestination`
    /// со своим набором сессий; garlic на destination шифруется его
    /// собственным encryption-ключом, а не router identity. Поэтому
    /// здесь второе окружение, создаётся
    /// [`Self::enable_local_destination`].
    destination_ecies: Option<EciesGarlicDestination>,
    /// Принятые `Data` для нашего destination'а, ещё не забранные
    /// приложением ([`Self::take_destination_data`]).
    ///
    /// Сюда попадает всё, кроме streaming-трафика, когда включён
    /// [`Self::enable_streaming`]: streaming-пакеты уходят в
    /// `stream_manager`, как в `ClientDestination::HandleDataMessage`
    /// (`Destination.cpp:1279-1313`).
    destination_data: VecDeque<DestinationData>,
    /// I2P streaming поверх `Data` (`StreamingDestination` в i2pd).
    ///
    /// Включается [`Self::enable_streaming`] поверх
    /// [`Self::enable_local_destination`]. Пока `None`, `Data` с
    /// протоколом streaming остаётся в [`Self::destination_data`].
    stream_manager: Option<StreamManager>,
    /// Одноразовые ECIES-ключи ответов на наш build-запрос
    /// (i2pd `m_ECIESx25519Tags` / `SubmitECIESx25519Key`).
    ///
    /// Создатель туннеля регистрирует ключ endpoint'а перед отправкой
    /// запроса, а endpoint заворачивает в него `ShortTunnelBuildReply`.
    /// Ключ одноразовый: при приёме тег удаляется
    /// (`GarlicDestination::HandleECIESx25519TagMessage`).
    tag_keys: HashMap<u64, [u8; 32]>,
    netdb_requests: NetDbRequests,
    /// `msg_id` из `DeliveryStatus`, пришедших локальными clove'ами
    /// destination-garlic'а.
    ///
    /// i2pd прогоняет clove через общий `HandleI2NPMessage`
    /// (`RouterContext::HandleCloveI2NPMessage`, `RouterContext.cpp:1275`),
    /// поэтому `DeliveryStatus` оттуда попадает в ту же сверку с токеном
    /// публикации, что и прямой I2NP. У нас сверка живёт в [`Router`],
    /// а destination-ветка garlic — здесь, поэтому статусы копятся до
    /// конца обработки и забираются
    /// [`Self::take_pending_delivery_status`].
    ///
    /// [`Router`]: crate::router::Router
    pending_delivery_status: Vec<u32>,
    /// Момент старта для `GetUptime` (`RouterContext::m_StartupTime`).
    ///
    /// Используется `checkIsReal` при выборе хопов: правило включается
    /// только после 10 минут uptime. [`Router::with_clock`] выставляет
    /// его из подменяемых часов; без этого — системное время на момент
    /// [`Self::new`].
    ///
    /// [`Router::with_clock`]: crate::router::Router::with_clock
    started_ms: u64,
}

impl RouterContext {
    // --- Garlic ----------------------------------------------------------

    /// Регистрирует одноразовый ключ ответа на build-запрос.
    ///
    /// i2pd `RouterContext::SubmitECIESx25519Key`
    /// (`RouterContext.cpp:1340-1358`) → `GarlicDestination::
    /// AddECIESx25519Key` (`Garlic.cpp:474-478`). Создатель туннеля
    /// вызывает это перед отправкой `ShortTunnelBuild`, endpoint
    /// заворачивает в ключ `ShortTunnelBuildReply`.
    pub fn submit_garlic_reply_keys(&mut self, keys: &GarlicReplyKeys) {
        self.tag_keys.insert(keys.tag_u64(), keys.key);
    }

    /// Сколько одноразовых garlic-ключей ждёт ответа (для тестов).
    #[must_use]
    pub fn pending_garlic_keys(&self) -> usize {
        self.tag_keys.len()
    }

    /// Оборачивает cloves в «симметричный» ECIES-garlic с padding'ом.
    ///
    /// i2pd `WrapECIESX25519Message`
    /// (`ECIESX25519AEADRatchetSession.cpp:1490-1517`) зовёт
    /// `CreateGarlicPayload(..., 956)`: тот после clove'а почти всегда
    /// дописывает блок `Padding` из 0..15 нулей, чтобы размер ответа не
    /// выдавал его содержимое. Получатель читает только первый блок
    /// (`SymmetricKeyTagSet::HandleNextMessage`), поэтому padding
    /// безвреден.
    ///
    /// # Errors
    ///
    /// Ошибки [`serialize_blocks`] и AEAD.
    pub fn wrap_symmetric_garlic(
        &mut self,
        key: &[u8; 32],
        tag: u64,
        cloves: &[EciesGarlicClove],
    ) -> Result<Vec<u8>> {
        let mut blocks: Vec<GarlicBlock> = cloves
            .iter()
            .cloned()
            .map(GarlicBlock::EciesGarlicClove)
            .collect();
        let len = serialize_blocks(&blocks)?.len();
        if let Some(size) = self.garlic_padding(len, Self::SYMMETRIC_GARLIC_OPTIMAL_SIZE) {
            blocks.push(GarlicBlock::Padding(size));
        }
        wrap_symmetric_blocks(key, tag, &blocks)
    }

    /// `OPTIMAL_SIZE` из `WrapECIESX25519Message`
    /// (`ECIESX25519AEADRatchetSession.cpp:1498`).
    const SYMMETRIC_GARLIC_OPTIMAL_SIZE: usize = 956;

    /// `OPTIMAL_SIZE` из `WrapECIESX25519MessageForRouter`
    /// (`ECIESX25519AEADRatchetSession.cpp:1540`).
    const ROUTER_GARLIC_OPTIMAL_SIZE: usize = 900;

    /// Оборачивает I2NP-сообщение в **роутерный** одноразовый
    /// `Noise_N`-garlic (`WrapECIESX25519MessageForRouter`,
    /// `ECIESX25519AEADRatchetSession.cpp:1519-1560`).
    ///
    /// Это обратная сторона [`Self::handle_router_garlic`]: так i2pd
    /// публикует `LeaseSet` (`Destination.cpp:711`), шлёт
    /// `DatabaseLookup` флудфиллу (`NetDbRequests.cpp:304`) и
    /// `ShortTunnelBuild` через чужой исходящий туннель
    /// (`Tunnel.cpp:129`).
    ///
    /// Внутри — `aepk(32) || AEAD(DateTime || clove(Local) || padding)`
    /// под `GarlicBody`-обёрткой. Секрет считается с **router
    /// encryption key** получателя (`recipient`), поэтому расшифровать
    /// сможет только его `RouterContext`.
    ///
    /// # Errors
    ///
    /// - [`I2PError::Malformed`] — ключ получателя низкого порядка;
    /// - ошибки [`serialize_blocks`], AEAD и [`GarlicBody::to_buffer`].
    pub fn wrap_router_garlic(
        &mut self,
        message: &I2npMessage,
        recipient: &[u8; 32],
        now_s: u64,
    ) -> Result<I2npMessage> {
        let ephemeral = I2PX25519Keys::generate();
        let aepk = *ephemeral.public_key();
        let shared = ephemeral
            .agree(recipient)
            .ok_or(I2PError::Malformed("router garlic: bad recipient key"))?;

        // Первый `new` — заглушка: `init_noise_n_state` целиком
        // перезаписывает состояние (как в `unwrap_router_garlic`).
        let mut noise = NoiseSymmetricState::new(&[0u8; 32], &[0u8; 32], recipient);
        init_noise_n_state(&mut noise, recipient);
        noise.mix_hash(&aepk);
        noise.mix_key(&shared);

        let clove = EciesGarlicClove {
            delivery: EciesDelivery::Local,
            message_type: message.message_type(),
            message_id: message.msg_id(),
            expiration_secs: crate::numeric::narrow::<u32, _>(
                crate::numeric::tags::ROUTER_GARLIC_EXPIRATION_SECONDS,
                message.expiration_ms() / 1000,
            )?,
            payload: message.payload().to_vec(),
        };
        let mut blocks = vec![
            GarlicBlock::DateTime(crate::numeric::narrow::<u32, _>(
                crate::numeric::tags::ROUTER_GARLIC_DATETIME,
                now_s,
            )?),
            GarlicBlock::EciesGarlicClove(clove),
        ];
        let len = serialize_blocks(&blocks)?.len();
        if let Some(size) = self.garlic_padding(len, Self::ROUTER_GARLIC_OPTIMAL_SIZE) {
            blocks.push(GarlicBlock::Padding(size));
        }
        let plain = serialize_blocks(&blocks)?;
        let mut cipher = vec![0u8; plain.len() + 16];
        let written = noise.encrypt(&plain, &mut cipher)?;
        cipher.truncate(written);

        let mut wire = Vec::with_capacity(32 + cipher.len());
        wire.extend_from_slice(&aepk);
        wire.extend_from_slice(&cipher);
        Ok(I2npMessage::new(
            I2npMessageType::Garlic,
            GarlicBody::new(wire).to_buffer()?,
        ))
    }

    /// Размер padding'а по `CreateGarlicPayload`
    /// (`ECIESX25519AEADRatchetSession.cpp:1472-1487`).
    ///
    /// `None` — i2pd не паддит, если до оптимума 0..3 байта.
    fn garlic_padding(&mut self, len: usize, optimal_size: usize) -> Option<usize> {
        let delta = i64::try_from(optimal_size).ok()? - i64::try_from(len).ok()?;
        if (0..=3).contains(&delta) {
            return None;
        }
        let mut size = u32::from(self.rng.random_range(0..=15u8));
        if delta > 3 {
            let delta = delta - 3;
            if i64::from(size) > delta {
                size %= u32::try_from(delta).ok()?;
            }
        }
        usize::try_from(size).ok()
    }

    /// Обрабатывает входящее I2NP-сообщение типа `Garlic` (type=11).
    ///
    /// `i2np_payload` — это байты после 16-байтового I2NP-заголовка,
    /// то есть то, что возвращает [`I2npMessage::payload`] для
    /// сообщения типа [`I2npMessageType::Garlic`]. Внутри —
    /// 4-байтовый BE `length` и зашифрованный garlic payload.
    ///
    /// ## Что делает
    ///
    /// 1. Разбирает [`GarlicBody`] — читает 4-байтовый префикс
    ///    длины и берёт payload.
    /// 2. Пробует ECIES-окружение своего destination'а (если он
    ///    включён), затем router identity: в i2pd это два разных
    ///    получателя garlic, у нас оба приходят одним I2NP-типом.
    /// 3. Для каждого полученного [`GarlicClove`] вызывает
    ///    [`Self::process_clove`] — тот в зависимости от `delivery`
    ///    либо обрабатывает I2NP у себя (Local/Destination), либо
    ///    игнорирует (Tunnel/Router — пока не реализованы).
    /// 4. Если сессия требует ответа (`handle_message` вернул
    ///    `needs_reply = true`, это означает, что получатель только
    ///    что обработал NS), собирает NSR через
    ///    [`EciesGarlicDestination::send_blocks`] с пустым списком
    ///    cloves и возвращает [`GarlicReply`] с готовым wire.
    ///
    /// Caller обязан отправить [`GarlicReply::wire`] обратно тому же
    /// peer'у **в том же соединении**, откуда пришёл исходный garlic:
    /// [`EciesGarlicDestination`] не хранит адреса, только ключ сессии.
    ///
    /// ## Что НЕ делает
    ///
    /// - не отправляет `DeliveryStatus` на входящие `DatabaseStore`
    ///   внутри garlic (в i2pd это делает `LocalDestination`, у нас
    ///   `RouterContext` — только netdb-уровень);
    /// - не обрабатывает NS от **роутеров** (это отдельная сессия
    ///   `RouterIncomingRatchetSession` в i2pd, у нас пока не нужна);
    /// - не учитывает `HandleResult::terminated` — сессия уже
    ///   удалена из пула `EciesGarlicDestination`, возвращать
    ///   нечего.
    ///
    /// # Errors
    ///
    /// - [`I2PError::InvalidLength`] — `i2np_payload` короче 4 байт
    ///   (не помещается length-префикс) или объявленная длина
    ///   payload'а больше доступного буфера;
    /// - ошибки [`EciesGarlicDestination::handle_message`] и
    ///   [`EciesGarlicDestination::send_blocks`] — битый session-tag,
    ///   провал AEAD-аутентификации, и т.п.
    pub fn handle_garlic(&mut self, i2np_payload: &[u8]) -> Result<Option<GarlicReply>> {
        trace!(payload_len = i2np_payload.len(), "handle_garlic: enter");

        // 1. Разбор внешнего конверта (4-байтовый length + payload).
        let body = GarlicBody::from_buffer(i2np_payload)?;
        debug!(
            garlic_payload_len = body.payload_len(),
            "handle_garlic: parsed GarlicBody"
        );

        // 2. Сначала destination'овое окружение (garlic на ключ
        //    destination'а), затем router identity. В i2pd это разные
        //    получатели; у нас оба приходят одним I2NP-типом.
        if self.destination_ecies.is_some() {
            match self.handle_garlic_with(GarlicEngine::Destination, &body.payload) {
                Ok(reply) => return Ok(reply),
                Err(error) => {
                    trace!(
                        error = %error,
                        "handle_garlic: не наша destination-сессия, пробуем router identity"
                    );
                }
            }
        }

        self.handle_garlic_with(GarlicEngine::Router, &body.payload)
    }

    /// Обрабатывает garlic в конкретном ECIES-окружении.
    ///
    /// Вынесено из [`Self::handle_garlic`], чтобы одно и то же
    /// разбиралось и для router identity, и для своего destination'а.
    ///
    /// # Errors
    ///
    /// См. [`Self::handle_garlic`].
    fn handle_garlic_with(
        &mut self,
        engine: GarlicEngine,
        payload: &[u8],
    ) -> Result<Option<GarlicReply>> {
        // 2. Расшифровка и разбор cloves на уровне сессии.
        let result = match engine {
            GarlicEngine::Router => self.ecies.handle_message(payload)?,
            GarlicEngine::Destination => self
                .destination_ecies
                .as_mut()
                .ok_or(I2PError::Malformed("handle_garlic: destination не включён"))?
                .handle_message(payload)?,
        };
        debug!(
            remote_static = %hex8(&result.remote_static),
            num_blocks = result.blocks.len(),
            needs_reply = result.needs_reply,
            terminated = result.terminated,
            "handle_garlic: EciesGarlicDestination handled message"
        );

        // 3. Обработка каждого clove.
        for clove in result.blocks {
            if let Err(e) = self.process_clove(&clove, result.remote_static, engine) {
                warn!(
                    error = %e,
                    "handle_garlic: process_clove failed; continuing"
                );
            }
        }

        // 3a. Подтверждения (`Ack`-блоки) наших сообщений этой сессии.
        //     На них завязана доставка `LeaseSet`
        //     (`GarlicRoutingSession::MessageConfirmed`,
        //     `Garlic.cpp:64-74`): `Ack` за сообщением с нашим
        //     `DatabaseStore` переводит сессию в `UpToDate`.
        let confirmed = match engine {
            GarlicEngine::Router => self.ecies.take_confirmed_msg_ids(&result.remote_static),
            GarlicEngine::Destination => self
                .destination_ecies
                .as_mut()
                .map_or_else(Vec::new, |ecies| {
                    ecies.take_confirmed_msg_ids(&result.remote_static)
                }),
        };
        if !confirmed.is_empty() {
            debug!(
                remote_static = %hex8(&result.remote_static),
                confirmed = ?confirmed,
                "handle_garlic: peer confirmed our messages"
            );
        }

        // 4. Если получатель получил NS и должен ответить NSR — собираем
        //    ответ, оборачиваем его в GarlicBody + I2npMessage и
        //    возвращаем наружу. Caller отправит как обычное I2NP.
        if result.needs_reply {
            // В NSR найдётся место и нашему `LeaseSet2`: иначе инициатор
            // не сможет ответить, не зная наших лиз. i2pd кладёт его в
            // `CreatePayload` при `eLeaseSetUpdated`
            // (`ECIESX25519AEADRatchetSession.cpp:1172-1186`).
            let now = now_ms();
            let mut lease_set_attached = false;
            let mut cloves = Vec::new();
            if engine == GarlicEngine::Destination {
                let attach = self.destination_ecies.as_mut().is_some_and(|ecies| {
                    ecies.lease_set_needs_attach_existing(&result.remote_static, now)
                });
                if attach && let Some(clove) = self.own_lease_set_clove()? {
                    cloves.push(clove);
                    lease_set_attached = true;
                }
            }
            let ecies = match engine {
                GarlicEngine::Router => &mut self.ecies,
                GarlicEngine::Destination => self.destination_ecies.as_mut().ok_or(
                    I2PError::Malformed("handle_garlic: destination исчез во время ответа"),
                )?,
            };
            if lease_set_attached {
                // До сборки: `send_blocks` переводит NSR-состояние в
                // `NewReplySent`, и `mark` перестал бы видеть `first`.
                ecies.mark_lease_set_attached(&result.remote_static, now);
            }
            let ecies_wire = ecies.send_blocks(result.remote_static, now, &cloves)?;
            let i2np_payload = GarlicBody::new(ecies_wire).to_buffer()?;
            let message = I2npMessage::new(I2npMessageType::Garlic, i2np_payload);
            info!(
                to = %hex8(&result.remote_static),
                i2np_len = message.total_len(),
                "handle_garlic: NSR I2NP message prepared"
            );
            Ok(Some(GarlicReply { message }))
        } else {
            Ok(None)
        }
    }

    /// Clove `Local` с нашим `LeaseSet2` для нового garlic'а.
    ///
    /// `Ok(None)` — destination не включён или его `LeaseSet2` ещё не
    /// собран (нет входящих туннелей).
    ///
    /// # Errors
    ///
    /// Ошибки [`LeaseSet2::to_buffer`],
    /// [`DatabaseStore::new_lease_set_typed`] и
    /// [`I2npMessage::from_body`].
    fn own_lease_set_clove(&self) -> Result<Option<EciesGarlicClove>> {
        let Some(lease_set) = self
            .local_destination
            .as_ref()
            .and_then(LocalDestination::lease_set)
        else {
            return Ok(None);
        };
        let bytes = lease_set.to_buffer()?;
        let store = DatabaseStore::new_lease_set_typed(
            *lease_set.ident_hash(),
            StoreType::LeaseSet2,
            bytes,
        )?;
        let store_msg = I2npMessage::from_body(I2npBody::DatabaseStore(store))?;
        Ok(Some(EciesGarlicClove::wrap_local(&store_msg)?))
    }

    /// Разбирает **роутерный** garlic: одноразовый `Noise_N`
    /// (`i2pd::garlic::WrapECIESX25519MessageForRouter`) на наш
    /// identity-ключ.
    ///
    /// ## Зачем отдельно от [`Self::handle_garlic`]
    ///
    /// У i2pd два разных способа доставить роутеру garlic:
    ///
    /// - **destination-сессия** ([`EciesGarlicDestination`]): session-tag
    ///   в начале, NS/NSR, ratchet — это [`Self::handle_garlic`];
    /// - **роутерный `Noise_N`** (`Garlic.cpp:752`,
    ///   `WrapECIESX25519MessageForRouter`): `aepk(32) || AEAD(blocks)`,
    ///   зашифровано на статический ключ получателя, без состояния и
    ///   без тега. Так i2pd посылает `DatabaseLookup` флудфиллу
    ///   (`NetDbRequests.cpp:304`), публикует свой RI
    ///   (`RouterContext.cpp:1541`) и `LeaseSet` (`Destination.cpp:711`).
    ///
    /// В i2pd обе ветки сводит `RouterContext::PostGarlicMessage`:
    /// сначала теги (`HandleECIESx25519TagMessage`), затем
    /// `Noise_N`-расшифровка. У нас ветки разделены, потому что вторая
    /// возвращает внутренние I2NP-сообщения наружу: ответить на
    /// `DatabaseLookup` можно только зная транспорт, а транспорт знает
    /// слой [`crate::router::Router`].
    ///
    /// ## Что возвращает
    ///
    /// I2NP-сообщения из cloves с delivery `Local` — **необработанными**
    /// (как i2pd `HandleCloveI2NPMessage`: он лишь пересобирает
    /// `I2NPMessage` и отдаёт глобальному диспетчеру).
    ///
    /// Если payload не расшифровывается (это не наш роутерный garlic,
    /// например чужая destination-сессия) — возвращается пустой список:
    /// это не ошибка, а «не нам».
    ///
    /// ## Одноразовый тег
    ///
    /// i2pd `GarlicDestination::HandleGarlicMessage` (`Garlic.cpp:503-524`)
    /// сначала пробует `HandleECIESx25519TagMessage`, и только потом
    /// `Noise_N`. Тег — ключ, который создатель туннеля заранее
    /// зарегистрировал через `SubmitECIESx25519Key`, чтобы получить
    /// ответ на `ShortTunnelBuild` через reply-туннель. Ключ
    /// одноразовый: при попадании тег удаляется.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] — payload не является `GarlicBody`;
    /// ошибки [`parse_blocks`] и AEAD одноразового garlic'а.
    pub fn handle_router_garlic(&mut self, i2np_payload: &[u8]) -> Result<Vec<I2npMessage>> {
        let body = GarlicBody::from_buffer(i2np_payload)?;
        // Источник важен: в i2pd теговый garlic принадлежит тому
        // туннельному пулу, который его доставил. Тег, выданный
        // клиентским запросом `LeaseSet2` (`AddECIESx25519Key` в
        // `SendLeaseSetRequest`), обрабатывает destination
        // (`LeaseSetDestination::HandleCloveI2NPMessage`,
        // `Destination.cpp:379-398`), а `Noise_N` — роутер
        // (`RouterContext::HandleCloveI2NPMessage`). У нас один пул,
        // поэтому различаем по типу garlic'а, как i2pd различал бы по
        // владельцу пула.
        let (from_tag, blocks) = if let Some(blocks) = self.unwrap_tag_garlic(&body.payload)? {
            (true, blocks)
        } else if let Some(plain) = self.unwrap_router_garlic(&body.payload) {
            (false, parse_blocks(&plain)?)
        } else {
            trace!("handle_router_garlic: ни тег, ни Noise_N не наши");
            return Ok(Vec::new());
        };

        let mut messages = Vec::new();
        for block in blocks {
            let GarlicBlock::EciesGarlicClove(clove) = block else {
                continue;
            };
            if clove.delivery != EciesDelivery::Local {
                debug!(
                    msg_type = %clove.message_type,
                    delivery = ?clove.delivery,
                    "handle_router_garlic: не Local; пропускаем"
                );
                continue;
            }
            let message = clove.to_i2np_message()?;
            if from_tag {
                match message.message_type() {
                    // `LeaseSetDestination::HandleDatabaseStoreMessage`
                    I2npMessageType::DatabaseStore => {
                        match self.handle_destination_database_store(message.payload(), now_ms()) {
                            Ok(handling) => debug!(
                                ?handling,
                                "handle_router_garlic: DatabaseStore в кэш destination'а"
                            ),
                            Err(error) => warn!(
                                %error,
                                "handle_router_garlic: DatabaseStore destination'а отброшен"
                            ),
                        }
                        continue;
                    }
                    // `LeaseSetDestination::HandleDatabaseSearchReplyMessage`
                    I2npMessageType::DatabaseSearchReply => {
                        if let Err(error) = self.handle_destination_search_reply(message.payload())
                        {
                            warn!(
                                %error,
                                "handle_router_garlic: DatabaseSearchReply destination'а отброшен"
                            );
                        }
                        continue;
                    }
                    _ => {}
                }
            }
            messages.push(message);
        }
        debug!(count = messages.len(), "handle_router_garlic: разобран");
        Ok(messages)
    }

    /// Одноразовый ECIES-garlic по тегу.
    ///
    /// `Ok(None)` — тег не наш (ключ не регистрировали). Если тег наш,
    /// ключ **удаляется**, и дальше либо блоки, либо ошибка AEAD —
    /// так же `GarlicDestination::HandleECIESx25519TagMessage`
    /// (`Garlic.cpp:560-574`) не оставляет тег на второй раз.
    ///
    /// # Errors
    ///
    /// См. [`unwrap_symmetric_message`].
    fn unwrap_tag_garlic(&mut self, wire: &[u8]) -> Result<Option<Vec<GarlicBlock>>> {
        let Some(tag) = symmetric_tag(wire) else {
            return Ok(None);
        };
        let Some(key) = self.tag_keys.remove(&tag) else {
            return Ok(None);
        };
        trace!(tag, "unwrap_tag_garlic: ключ найден");
        unwrap_symmetric_message(&key, wire).map(Some)
    }

    /// Одноразовая `Noise_N`-расшифровка роутерного garlic.
    ///
    /// `None` — шифртекст не наш (AEAD не сходится). У i2pd это
    /// `m_ECIESSession->HandleNextMessage` на свежей сессии: результат
    /// нигде не сохраняется, ключи одноразовые.
    fn unwrap_router_garlic(&self, wire: &[u8]) -> Option<Vec<u8>> {
        /// `aepk(32)` + минимум 16 байт тега Poly1305.
        const MIN_LEN: usize = 32 + 16;
        if wire.len() < MIN_LEN {
            debug!(len = wire.len(), "unwrap_router_garlic: слишком коротко");
            return None;
        }
        let keys = Self::ecies_static(&self.config).ok()?;
        let mut aepk = [0u8; 32];
        aepk.copy_from_slice(&wire[..32]);

        // Первый `new` — заглушка: `init_noise_n_state` целиком
        // перезаписывает состояние (так же, как в `tunnel_build_crypto`).
        let mut noise = NoiseSymmetricState::new(&[0u8; 32], &[0u8; 32], keys.public_key());
        init_noise_n_state(&mut noise, keys.public_key());
        noise.mix_hash(&aepk);
        let shared = keys.agree(&aepk)?;
        noise.mix_key(&shared);

        let mut plain = vec![0u8; wire.len() - MIN_LEN];
        let len = noise.decrypt(&wire[32..], &mut plain).ok()?;
        plain.truncate(len);
        Some(plain)
    }

    /// Диспетчер одного [`EciesGarlicClove`] по его `delivery`.
    ///
    /// Соответствует части `GarlicDestination::HandleECIESx25519GarlicClove`
    /// в i2pd — switch по `deliveryType`. Обрабатываются только
    /// cloves, адресованные **нам**: `Local` или `Destination(наш
    /// IdentHash)`. Остальные типы возвращаются как `Ok(())` с
    /// debug-логом: они либо требуют туннельного слоя (`Tunnel`),
    /// либо это не наша цель (`Router`, чужой `Destination`).
    ///
    /// # Errors
    ///
    /// См. [`Self::process_local_clove`]. Ошибки от `Tunnel`/`Router`
    /// веток не возвращаются — они не реализованы, но и не
    /// считаются ошибкой.
    fn process_clove(
        &mut self,
        clove: &EciesGarlicClove,
        from_static: [u8; 32],
        engine: GarlicEngine,
    ) -> Result<()> {
        trace!(
            msg_type = %clove.message_type,
            msg_id = clove.message_id,
            "process_clove: enter"
        );

        match &clove.delivery {
            EciesDelivery::Local => self.process_local_clove(clove, from_static, engine),
            EciesDelivery::Destination(ident) => {
                let ours = self
                    .local_destination
                    .as_ref()
                    .is_some_and(|dest| dest.ident_hash() == ident);
                if ours {
                    self.process_local_clove(clove, from_static, engine)
                } else {
                    debug!(
                        dest = %ident.to_base64(),
                        "process_clove: destination delivery is not ours; skipped"
                    );
                    Ok(())
                }
            }
            EciesDelivery::Tunnel { gateway, tunnel_id } => {
                debug!(
                    gateway = %gateway.to_base64(),
                    tunnel_id,
                    "process_clove: tunnel delivery requires tunnel layer; skipped"
                );
                Ok(())
            }
            EciesDelivery::Router(ident) => {
                debug!(
                    router = %ident.to_base64(),
                    "process_clove: router delivery requires forward path; skipped"
                );
                Ok(())
            }
        }
    }

    /// Обрабатывает clove с delivery `Local` или `Destination(наш)`.
    ///
    /// Разбирает тип I2NP внутри clove'а и вызывает соответствующую
    /// логику [`RouterContext`]:
    ///
    /// - `DatabaseStore` → [`Self::handle_database_store`] у роутера,
    ///   [`Self::handle_destination_database_store`] у destination'а
    ///   (i2pd: `HandleCloveI2NPMessage` → глобальный диспетчер либо
    ///   `LeaseSetDestination::HandleDatabaseStoreMessage`);
    /// - `DatabaseSearchReply` → [`Self::process_database_search_reply`]
    ///   у роутера, [`Self::handle_destination_search_reply`] у
    ///   destination'а;
    /// - `DeliveryStatus` → `msg_id` откладывается в
    ///   `pending_delivery_status` до конца обработки garlic'а:
    ///   сверку с токеном публикации делает [`Router`];
    /// - `Data` → [`streaming::unwrap_data_message`] и очередь
    ///   [`Self::take_destination_data`] (трафик приложения);
    /// - `Garlic` → `warn!` и возврат `Ok(())`: clove не должен нести
    ///   другой garlic, иначе получится рекурсивная обработка
    ///   (`HandleCloveI2NPMessage`, `RouterContext.cpp:1274`, коммит
    ///   `5ab332dd`);
    /// - всё остальное → `debug!` и возврат `Ok(())`.
    ///
    /// [`Router`]: crate::router::Router
    ///
    /// # Errors
    ///
    /// См. [`Self::handle_database_store`],
    /// [`Self::process_database_search_reply`], [`Self::handle_garlic`].
    fn process_local_clove(
        &mut self,
        clove: &EciesGarlicClove,
        from_static: [u8; 32],
        engine: GarlicEngine,
    ) -> Result<()> {
        let payload: &[u8] = &clove.payload;
        match clove.message_type {
            I2npMessageType::DatabaseStore => {
                let handling = match engine {
                    GarlicEngine::Router => self.handle_database_store(payload)?,
                    GarlicEngine::Destination => {
                        self.handle_destination_database_store(payload, now_ms())?
                    }
                };
                debug!(
                    msg_id = clove.message_id,
                    handling = ?handling,
                    "process_local_clove: DatabaseStore handled"
                );
            }
            I2npMessageType::DatabaseSearchReply => {
                match engine {
                    GarlicEngine::Router => self.process_database_search_reply(payload)?,
                    GarlicEngine::Destination => {
                        self.handle_destination_search_reply(payload)?;
                    }
                }
                debug!(
                    msg_id = clove.message_id,
                    "process_local_clove: DatabaseSearchReply handled"
                );
            }
            I2npMessageType::DeliveryStatus => {
                let ds = DeliveryStatus::from_buffer(payload)?;
                debug!(
                    msg_id = clove.message_id,
                    confirmed_msg_id = ds.msg_id,
                    "process_local_clove: DeliveryStatus received"
                );
                // i2pd `HandleCloveI2NPMessage` прогоняет clove через
                // `HandleI2NPMessage`, и `DeliveryStatus` попадает в
                // `RouterContext::ProcessDeliveryStatusMessage` — то есть
                // в сверку с токеном публикации своего RI. У нас сверка
                // в `Router`, поэтому статус откладываем до возврата из
                // `handle_garlic`.
                self.pending_delivery_status.push(ds.msg_id);
            }
            I2npMessageType::Data => {
                let data = streaming::unwrap_data_message(payload)?;
                debug!(
                    msg_id = clove.message_id,
                    from_port = data.from_port,
                    to_port = data.to_port,
                    protocol = data.protocol,
                    payload_len = data.payload.len(),
                    "process_local_clove: Data received"
                );
                if data.protocol == streaming::PROTOCOL_TYPE_STREAMING
                    && let Some(manager) = self.stream_manager.as_mut()
                {
                    // i2pd ищет `LeaseSet` отправителя в клиентском netDb
                    // (`FindLeaseSet`); без него входящий поток
                    // терминируется и не отдаётся acceptor'у.
                    let lease_sets = &self.remote_lease_sets;
                    let now = now_ms();
                    if let Err(error) = manager.handle_payload(
                        &data.payload,
                        data.from_port,
                        data.to_port,
                        now_s(),
                        &|ident| lease_sets.contains(ident, now),
                    ) {
                        warn!(
                            msg_id = clove.message_id,
                            %error,
                            "process_local_clove: streaming-пакет отброшен"
                        );
                    }
                    return Ok(());
                }
                self.destination_data.push_back(DestinationData {
                    from_static,
                    message_id: clove.message_id,
                    from_port: data.from_port,
                    to_port: data.to_port,
                    protocol: data.protocol,
                    payload: data.payload,
                });
            }
            I2npMessageType::Garlic => {
                // i2pd: `if (typeID == eI2NPGarlic) return false;` —
                // clove не должен нести другой garlic
                // (`RouterContext.cpp:1274`, коммит `5ab332dd`). Это не
                // ошибка протокола: clove просто не обрабатывается
                // (в i2pd — `false`), поэтому возвращаем `Ok(())`.
                warn!(
                    msg_id = clove.message_id,
                    payload_len = payload.len(),
                    "process_local_clove: nested garlic clove rejected"
                );
            }
            other => {
                debug!(
                    msg_id = clove.message_id,
                    msg_type = %other,
                    "process_local_clove: unhandled I2NP type; skipped"
                );
            }
        }
        Ok(())
    }

    /// Создаёт контекст с указанной конфигурацией.
    ///
    /// Собственный RI собирается сразу с текущим timestamp'ом; для
    /// пересборки (обновление timestamp'а, смена адресов) — см.
    /// [`Self::rebuild_own_ri`].
    ///
    /// # Errors
    ///
    /// - ошибки [`RouterConfig::build_router_info`];
    /// - [`Error::InvalidLength`], если приватный crypto key не 32 байта
    ///   или encryption public key не 32 байта (не должно случаться
    ///   для `EdDSA` + ECIES-X25519, но проверяем);
    /// - [`Error::Unsupported`], если `crypto_key_type()` не ECIES-X25519.
    pub fn new(config: RouterConfig) -> Result<Self> {
        let started_ms = now_ms();
        let own_ri = config.build_router_info(started_ms)?;
        let ecies_keys = Self::ecies_static(&config)?;
        // Туннельные записи шифруются на тот же router encryption key,
        // что и garlic (`CreateBuildRequestRecord` в
        // `TunnelConfig.cpp`), поэтому `TunnelParticipation` получает
        // копию этой пары.
        let tunnel_keys =
            I2PX25519Keys::from_private(&ecies_keys.private_key(), Some(ecies_keys.public_key()));
        let ecies = EciesGarlicDestination::new(ecies_keys);
        let tunnels = TunnelParticipation::new(*own_ri.ident_hash(), tunnel_keys);
        // Достижимость RI проверяется по нашей сети: i2pd сравнивает
        // `netId` из RI с `context.GetNetID ()` (`RouterInfo.cpp:508`).
        let netdb = Arc::new(NetDb::with_net_id(i32::from(config.net_id())));

        Ok(Self {
            config,
            netdb_requests: NetDbRequests::new(),
            own_ri,
            netdb,
            lsdb: Lsdb::new(),
            remote_lease_sets: Lsdb::new(),
            lease_set_requests: LeaseSetRequests::new(),
            tunnels,
            tunnel_pool: None,
            local_destination: None,
            rng: StdRng::from_rng(&mut rand::rng()),
            ecies,
            destination_ecies: None,
            destination_data: VecDeque::new(),
            stream_manager: None,
            tag_keys: HashMap::new(),
            pending_delivery_status: Vec::new(),
            started_ms,
        })
    }

    /// X25519-пара из **router encryption key** — того же ключа, что
    /// опубликован в RI.
    ///
    /// По нему другие роутеры шифруют нам свой garlic: и как
    /// destination-сессию ([`EciesGarlicDestination`]), и как
    /// одноразовый `Noise_N` (см. [`Self::handle_router_garlic`]).
    ///
    /// # Errors
    ///
    /// См. [`Self::x25519_static_from`].
    fn ecies_static(config: &RouterConfig) -> Result<I2PX25519Keys> {
        Self::x25519_static_from(config.keys())
    }

    /// X25519-пара из encryption-ключа произвольного identity.
    ///
    /// Так же собираются ключи destination'а для его собственного
    /// garlic-окружения.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidLength`], если приватный или публичный
    ///   crypto-ключ короче 32 байт (для `EdDSA` + ECIES-X25519 не
    ///   должно случаться, но проверяем);
    /// - [`Error::Unsupported`], если `crypto_key_type()` не ECIES-X25519.
    fn x25519_static_from(keys: &I2PPrivateKeys) -> Result<I2PX25519Keys> {
        let crypto_priv = keys.crypto_private();
        let crypto_pub = keys.public().encryption_public_key()?;
        if crypto_priv.len() < 32 || crypto_pub.len() < 32 {
            return Err(I2PError::InvalidLength {
                expected: 32,
                got: crypto_priv.len().min(crypto_pub.len()),
            });
        }
        let mut priv_arr = [0u8; 32];
        priv_arr.copy_from_slice(&crypto_priv[..32]);
        let mut pub_arr = [0u8; 32];
        pub_arr.copy_from_slice(&crypto_pub[..32]);
        Ok(I2PX25519Keys::from_private(&priv_arr, Some(&pub_arr)))
    }
    /// Пул активных поисков RI. Для тестов и диагностики.
    #[must_use]
    pub const fn netdb_requests(&self) -> &NetDbRequests {
        &self.netdb_requests
    }
    /// Конфигурация.
    #[must_use]
    pub const fn config(&self) -> &RouterConfig {
        &self.config
    }

    /// Собственный `RouterInfo`.
    #[must_use]
    pub const fn own_ri(&self) -> &FullRouterInfo {
        &self.own_ri
    }

    /// `IdentHash` собственного RI.
    #[must_use]
    pub const fn own_ident_hash(&self) -> &IdentHash {
        self.own_ri.ident_hash()
    }

    /// `NetDb`.
    #[must_use]
    pub fn netdb(&self) -> &NetDb {
        &self.netdb
    }

    /// Разделяемый `NetDb` — тот же экземпляр получают транспортные
    /// пулы (`TransportPool::attach_netdb`), чтобы проверять
    /// `SessionConfirmed` и обновлять RI, как i2pd
    /// (`netdb.AddRouterInfo`).
    #[must_use]
    pub fn netdb_handle(&self) -> Arc<NetDb> {
        Arc::clone(&self.netdb)
    }

    /// Забирает `msg_id` из `DeliveryStatus`, пришедших локальными
    /// clove'ами destination-garlic'а.
    ///
    /// См. поле `pending_delivery_status`: caller ([`Router`]) после
    /// `handle_garlic` сверяет их с токеном публикации своего RI так же,
    /// как прямой `DeliveryStatus`. В i2pd это делает
    /// `RouterContext::ProcessDeliveryStatusMessage` из
    /// `HandleCloveI2NPMessage` (`RouterContext.cpp:1275`).
    ///
    /// [`Router`]: crate::router::Router
    pub fn take_pending_delivery_status(&mut self) -> Vec<u32> {
        std::mem::take(&mut self.pending_delivery_status)
    }

    /// Хранилище `LeaseSet`'ов (вторая половина netDb флудфилла).
    #[must_use]
    pub const fn lsdb(&self) -> &Lsdb {
        &self.lsdb
    }

    /// Сколько `LeaseSet`'ов лежит (для логов и тестов).
    #[must_use]
    pub fn lsdb_len(&self) -> usize {
        self.lsdb.len()
    }

    /// Клиентский кэш чужих `LeaseSet2`
    /// (i2pd `LeaseSetDestination::m_RemoteLeaseSets`).
    #[must_use]
    pub const fn remote_lease_sets(&self) -> &Lsdb {
        &self.remote_lease_sets
    }

    /// Сколько чужих `LeaseSet2` в клиентском кэше (для логов и тестов).
    #[must_use]
    pub fn remote_lease_sets_len(&self) -> usize {
        self.remote_lease_sets.len()
    }

    /// Есть ли активный клиентский запрос `LeaseSet2` по `dest`.
    #[must_use]
    pub fn lease_set_request_pending(&self, dest: &IdentHash) -> bool {
        self.lease_set_requests.is_pending(dest)
    }

    /// Сколько клиентских запросов `LeaseSet2` идёт (для тестов).
    #[must_use]
    pub fn lease_set_requests_len(&self) -> usize {
        self.lease_set_requests.len()
    }

    /// Убирает просроченные `LeaseSet`'ы (i2pd `NetDb::ManageLeaseSets`).
    ///
    /// Заодно чистит клиентский кэш destination'а — i2pd делает это
    /// отдельным таймером `CleanupRemoteLeaseSets`
    /// (`Destination.cpp:1026-1041`), но правило то же: запись живёт
    /// до своего `expiration time`.
    ///
    /// Возвращает суммарное число удалённых. Дёшево на пустом/небольшом
    /// хранилище, поэтому зовётся с общего тика роутера.
    pub fn expire_lease_sets(&mut self, now_ms: u64) -> usize {
        let netdb = self.lsdb.expire(now_ms);
        let remote = self.remote_lease_sets.expire(now_ms);
        netdb.saturating_add(remote)
    }

    /// Туннели, в которых мы участвуем.
    #[must_use]
    pub const fn tunnels(&self) -> &TunnelParticipation {
        &self.tunnels
    }

    /// Туннели, в которых мы участвуем (изменяемо).
    pub const fn tunnels_mut(&mut self) -> &mut TunnelParticipation {
        &mut self.tunnels
    }

    /// Включает построение собственных туннелей.
    ///
    /// В i2pd пулы создаёт `Tunnels::AddPool`; у нас пока один пул на
    /// роутер. `rng` сеется из системного источника, как
    /// `m_Rng (i2p::util::GetRngSeed ())` в `TunnelPool.cpp:46`.
    ///
    /// Повторный вызов заменяет пул (старые туннели забываются — их
    /// никто не создавал заново).
    pub fn enable_tunnel_pool(&mut self, config: TunnelPoolConfig) {
        let rng = StdRng::from_rng(&mut rand::rng());
        self.tunnel_pool = Some(TunnelPool::new(config, *self.own_ri.ident_hash(), rng));
    }

    /// Пул собственных туннелей, если включён.
    #[must_use]
    pub const fn tunnel_pool(&self) -> Option<&TunnelPool> {
        self.tunnel_pool.as_ref()
    }

    /// Пул собственных туннелей, изменяемо.
    pub const fn tunnel_pool_mut(&mut self) -> Option<&mut TunnelPool> {
        self.tunnel_pool.as_mut()
    }

    /// Задаёт момент старта для [`Self::uptime`]
    /// (`RouterContext::m_StartupTime`).
    ///
    /// [`Router::with_clock`] вызывает это из подменяемых часов, чтобы
    /// `checkIsReal` в тестах считался от того же «сейчас», что и
    /// `manage_tunnels`.
    ///
    /// [`Router::with_clock`]: crate::router::Router::with_clock
    pub const fn set_started_ms(&mut self, started_ms: u64) {
        self.started_ms = started_ms;
    }

    /// Uptime роутера на момент `now_ms` (`RouterContext::GetUptime`).
    #[must_use]
    pub const fn uptime(&self, now_ms: u64) -> std::time::Duration {
        std::time::Duration::from_millis(now_ms.saturating_sub(self.started_ms))
    }

    /// Точная доля успешных сборок туннелей, проценты
    /// (`GetPreciseTunnelCreationSuccessRate`).
    ///
    /// Без пула — начальные 10% (`TCSR_START_VALUE`), как у i2pd до
    /// первой сборки: доля глобальная и создаётся вместе с `Tunnels`.
    #[must_use]
    pub fn tunnel_creation_success_rate(&self) -> f64 {
        self.tunnel_pool.as_ref().map_or(
            TCSR_START_VALUE * 100.0,
            TunnelPool::precise_tunnel_creation_success_rate,
        )
    }

    /// `checkIsReal` для выбора хопов клиентского туннеля
    /// (`GetRandomRouter`, `NetDb.cpp:1182-1183`).
    ///
    /// Включается, только если точная доля успеха ниже
    /// [`NETDB_TUNNEL_CREATION_RATE_THRESHOLD`] **и** uptime больше
    /// `NETDB_CHECK_FOR_EXPIRATION_UPTIME`: на старте профилей ещё нет,
    /// и фильтр отрезал бы всех.
    #[must_use]
    pub fn check_is_real_for_tunnels(&self, now_ms: u64) -> bool {
        self.tunnel_creation_success_rate() < NETDB_TUNNEL_CREATION_RATE_THRESHOLD
            && self.uptime(now_ms) > crate::netdb::NETDB_CHECK_FOR_EXPIRATION_UPTIME
    }

    /// Применяет событие пула к профилю хопа.
    ///
    /// Время — секунды с epoch, как у [`RouterProfile`]: профили
    /// сравниваются с `SaveUpdated` и истечением netDb, которые тоже
    /// живут в системном времени (а не в монотонном времени
    /// `RouterContext`).
    fn apply_peer_event(&self, event: PeerProfileEvent, now_s: u64) {
        match event {
            PeerProfileEvent::BuildResponse { hop, ret } => {
                self.netdb.update_profile(&hop, now_s, |profile| {
                    profile.tunnel_build_response(ret, now_s);
                });
            }
            PeerProfileEvent::NonReplied { hop, tunnel_length } => {
                self.netdb.update_profile(&hop, now_s, |profile| {
                    profile.tunnel_non_replied(tunnel_length, now_s);
                });
            }
        }
    }

    /// Забирает события профилей у пула и применяет их.
    fn apply_peer_events(&mut self) {
        let Some(pool) = self.tunnel_pool.as_mut() else {
            return;
        };
        let events = pool.take_peer_events();
        if events.is_empty() {
            return;
        }
        let now_s = now_s();
        for event in events {
            self.apply_peer_event(event, now_s);
        }
    }

    /// Прокручивает пул: истечение, пересоздание, новые build-запросы
    /// и `TunnelTest` через свои установленные туннели.
    ///
    /// Хопы выбираются из собственного netDb через
    /// [`NetDbPeerSelector`] — тот же шов, что в i2pd
    /// `SelectNextHop` → `GetRandomRouter`. Возвращённые
    /// [`TunnelBuildRequest`](crate::tunnel_pool::TunnelBuildRequest)
    /// и [`TunnelTransmit`] должен отправить вызывающий (роутер): сам
    /// `RouterContext` не делает ввода-вывода.
    ///
    /// Тест оборачивается в одноразовый ECIES-garlic ровно как
    /// `TunnelPool.cpp:455-477`: ключ/тег регистрируются у себя
    /// ([`Self::submit_garlic_reply_keys`]), garlic идёт
    /// `Delivery::Tunnel` на IBGW проверяемого входящего через
    /// исходящий туннель.
    ///
    /// Без пула возвращает пустой результат.
    pub fn manage_tunnels(&mut self, now_secs: u64, now_ms: u64) -> TunnelManageResult {
        // `checkIsReal` — только для клиентского пула: exploratory зовёт
        // `GetRandomRouter` с `clientTunnel = false`
        // (`TunnelPool.cpp:582-585`).
        let check_is_real = self.check_is_real_for_tunnels(now_ms);
        let success_rate = self.tunnel_creation_success_rate();
        let Some(mut pool) = self.tunnel_pool.take() else {
            return TunnelManageResult::default();
        };
        let high_bandwidth = pool.config().high_bandwidth();
        let exploratory = pool.config().exploratory();
        let selector = NetDbPeerSelector::new(&self.netdb, &self.own_ri, now_ms)
            .with_high_bandwidth(high_bandwidth)
            .with_exploratory(exploratory)
            .with_check_real(check_is_real && !exploratory)
            .with_success_rate(success_rate)
            // Группы хопов живут в пуле, как `m_Inbound/OutboundPeerOrdering`.
            .with_peer_ordering(pool.inbound_ordering(), pool.outbound_ordering());
        let mut result = pool.manage(now_secs, now_ms, &selector);

        let tests = std::mem::take(&mut result.tests);
        let mut transmits = Vec::new();
        for test in &tests {
            match self.wrap_tunnel_test(&mut pool, test) {
                Ok(mut sent) => transmits.append(&mut sent),
                Err(error) => {
                    warn!(
                        outbound = ?test.outbound,
                        error = %error,
                        "router: TunnelTest не отправлен"
                    );
                }
            }
        }
        result.tests = tests;
        result.transmits = transmits;
        self.tunnel_pool = Some(pool);
        // Профили хопов: ответы и таймауты pending-сборок этого тика.
        self.apply_peer_events();
        result
    }

    /// Заворачивает один `TunnelTest` в garlic и в `TunnelData`
    /// исходящего туннеля (`TestTunnels`, `TunnelPool.cpp:455-477`).
    fn wrap_tunnel_test(
        &mut self,
        pool: &mut TunnelPool,
        test: &TunnelTest,
    ) -> Result<Vec<TunnelTransmit>> {
        let mut key = [0u8; 32];
        self.rng.fill(&mut key);
        let tag: u64 = self.rng.random();

        // Тело — `TunnelTest` (12 байт), I2NP msg_id совпадает с
        // `msg_id` тела, как в `CreateTunnelTestMsg` (`I2NPProtocol.cpp:105-114`).
        let payload = test.body.to_buffer().to_vec();
        let header = I2npHeader::new(
            I2npMessageType::TunnelTest,
            test.body.msg_id,
            crate::numeric::narrow_usize::<u16>(
                crate::numeric::tags::TUNNEL_TEST_PAYLOAD_SIZE,
                payload.len(),
            )?,
        );
        let message = I2npMessage::with_header(header, payload);
        let clove = EciesGarlicClove {
            delivery: EciesDelivery::Local,
            message_type: message.message_type(),
            message_id: message.msg_id(),
            expiration_secs: crate::numeric::narrow::<u32, _>(
                crate::numeric::tags::TUNNEL_TEST_CLOVE_EXPIRATION_SECONDS,
                message.expiration_ms() / 1000,
            )?,
            payload: message.payload().to_vec(),
        };
        let wire = self.wrap_symmetric_garlic(&key, tag, &[clove])?;
        // Ключ регистрируется только когда есть что отправлять.
        self.submit_garlic_reply_keys(&GarlicReplyKeys {
            key,
            tag: tag.to_le_bytes(),
        });
        let garlic = I2npMessage::new(I2npMessageType::Garlic, GarlicBody::new(wire).to_buffer()?);
        let block = TunnelMessageBlock {
            delivery: Delivery::Tunnel {
                tunnel_id: test.inbound.tunnel_id,
                hash: test.inbound.gateway,
            },
            message: garlic.to_buffer()?,
        };
        // Если отправить не удалось, тег остаётся сиротой навсегда:
        // снимаем его сразу, чтобы не копить одноразовые ключи.
        match pool.wrap_outbound_block(test.outbound, &block) {
            Ok(sent) if !sent.is_empty() => Ok(sent),
            Ok(_) => {
                self.tag_keys.remove(&tag);
                Ok(Vec::new())
            }
            Err(error) => {
                self.tag_keys.remove(&tag);
                Err(error)
            }
        }
    }

    /// Подтверждает `TunnelTest`, вернувшийся через пару туннелей.
    ///
    /// `Some(dlt_us)` — задержка в микросекундах и обновлённые
    /// `Established`-состояния; `None` — такого теста пул не ждёт.
    pub fn process_tunnel_test(&mut self, body: &TunnelTestBody, now_ms: u64) -> Option<u64> {
        self.tunnel_pool.as_mut()?.process_tunnel_test(body, now_ms)
    }

    // --- Локальный destination -------------------------------------------

    /// Включает свой destination и публикацию его `LeaseSet2`.
    ///
    /// В i2pd destination'ы создаёт приложение (`ClientDestination`);
    /// у нас — явный вызов, потому что роутер, как и `RouterContext` в
    /// i2pd, сам `LeaseSet` не публикует. После включения
    /// [`Self::manage_lease_sets`] на каждом тике собирает LS2 из
    /// установленных входящих туннелей и публикует его.
    ///
    /// Заодно создаётся отдельное ECIES-окружение на encryption-ключ
    /// destination'а: garlic на destination шифруется им, а не router
    /// identity (см. [`Self::destination_ecies`]).
    ///
    /// # Errors
    ///
    /// Ошибки [`Self::x25519_static_from`] — ключи destination'а
    /// должны быть ECIES-X25519.
    pub fn enable_local_destination(&mut self, keys: I2PPrivateKeys) -> Result<()> {
        let static_keys = Self::x25519_static_from(&keys)?;
        self.destination_ecies = Some(EciesGarlicDestination::with_lease_set_attach(static_keys));
        self.local_destination = Some(LocalDestination::new(keys));
        Ok(())
    }

    /// Включает I2P streaming поверх своего destination'а.
    ///
    /// Аналог `StreamingDestination` у `ClientDestination` в i2pd
    /// (`Destination.cpp:1279-1313`): `Data` с протоколом
    /// [`streaming::PROTOCOL_TYPE_STREAMING`] больше не попадает в
    /// [`Self::take_destination_data`], а разбирается движком
    /// [`crate::stream`].
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`], если не включён свой destination;
    /// [`I2PError::NumericRange`], если `mtu`/`rto_ms` не влезают в
    /// wire-поля streaming-пакета (`uint16_t`/`uint8_t` секунд) —
    /// i2pd в этих местах усекает.
    pub fn enable_streaming(&mut self, config: StreamConfig) -> Result<()> {
        let Some(destination) = self.local_destination.as_ref() else {
            return Err(I2PError::Malformed(
                "router_context: streaming требует enable_local_destination",
            ));
        };
        crate::numeric::narrow_usize::<u16>(crate::numeric::tags::STREAM_MTU, config.mtu)?;
        crate::numeric::narrow::<u8, _>(
            crate::numeric::tags::STREAM_RESEND_DELAY_SECONDS,
            config.rto_ms / 1000,
        )?;
        self.stream_manager = Some(StreamManager::new(destination.keys(), config));
        Ok(())
    }

    /// ECIES-окружение своего destination'а (для тестов и диагностики).
    #[must_use]
    pub const fn destination_ecies(&self) -> Option<&EciesGarlicDestination> {
        self.destination_ecies.as_ref()
    }

    /// Забирает принятые `Data` для нашего destination'а.
    ///
    /// Очередь опустошается. С включённым
    /// [`Self::enable_streaming`] сюда попадает всё, кроме streaming-
    /// протокола: его разбирает [`crate::stream`] и отдаёт через
    /// [`Self::stream_take_received`].
    pub fn take_destination_data(&mut self) -> Vec<DestinationData> {
        self.destination_data.drain(..).collect()
    }

    /// Streaming-менеджер, если включён [`Self::enable_streaming`].
    #[must_use]
    pub const fn stream_manager(&self) -> Option<&StreamManager> {
        self.stream_manager.as_ref()
    }

    /// Streaming-менеджер (изменяемо), если включён.
    #[must_use]
    pub const fn stream_manager_mut(&mut self) -> Option<&mut StreamManager> {
        self.stream_manager.as_mut()
    }

    /// Включает приём входящих потоков на `port`
    /// (`StreamingDestination::m_LocalPort`).
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`], если streaming не включён.
    pub fn stream_listen(&mut self, port: u16) -> Result<()> {
        self.require_streams_mut()?.listen(port);
        Ok(())
    }

    /// Открывает исходящий поток к `remote`.
    ///
    /// `local_port` — наш порт в `Data.fromPort`, `remote_port` — порт
    /// приложения на той стороне. Возвращает наш `receiveStreamID`.
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`], если streaming не включён; ошибки
    /// [`StreamManager::connect`].
    pub fn stream_connect(
        &mut self,
        remote: &IdentHash,
        local_port: u16,
        remote_port: u16,
    ) -> Result<u32> {
        self.require_streams_mut()?
            .connect(*remote, local_port, remote_port)
    }

    /// `receiveStreamID` следующего принятого потока.
    #[must_use]
    pub fn stream_accept(&mut self) -> Option<u32> {
        self.stream_manager.as_mut()?.accept()
    }

    /// Ставит данные в очередь потока.
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`], если streaming не включён или потока
    /// нет.
    pub fn stream_write(&mut self, id: u32, data: &[u8]) -> Result<usize> {
        self.require_streams_mut()?.write(id, data)
    }

    /// Читает принятое из потока.
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`], если streaming не включён или потока
    /// нет.
    pub fn stream_read(&mut self, id: u32, out: &mut [u8]) -> Result<usize> {
        self.require_streams_mut()?.read(id, out)
    }

    /// Забирает всё принятое из потока.
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`], если streaming не включён или потока
    /// нет.
    pub fn stream_take_received(&mut self, id: u32) -> Result<Vec<u8>> {
        self.require_streams_mut()?.take_received(id)
    }

    /// Локально закрывает поток (FIN после очереди).
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`], если streaming не включён или потока
    /// нет.
    pub fn stream_close(&mut self, id: u32) -> Result<()> {
        self.require_streams_mut()?.close(id)
    }

    /// Состояние потока.
    #[must_use]
    pub fn stream_status(&self, id: u32) -> Option<StreamStatus> {
        self.stream_manager.as_ref()?.stream(id).map(Stream::status)
    }

    /// Сколько байт принято и не прочитано.
    #[must_use]
    pub fn stream_available(&self, id: u32) -> Option<usize> {
        self.stream_manager
            .as_ref()?
            .stream(id)
            .map(Stream::available)
    }

    /// Удаляет поток (после `Closed`/`Reset`).
    pub fn stream_remove(&mut self, id: u32) -> Option<Stream> {
        self.stream_manager.as_mut()?.remove(id)
    }

    fn require_streams_mut(&mut self) -> Result<&mut StreamManager> {
        self.stream_manager
            .as_mut()
            .ok_or(I2PError::Malformed("router_context: streaming не включён"))
    }

    /// Свой destination, если включён.
    #[must_use]
    pub const fn local_destination(&self) -> Option<&LocalDestination> {
        self.local_destination.as_ref()
    }

    /// Свой destination, если включён (изменяемо).
    pub const fn local_destination_mut(&mut self) -> Option<&mut LocalDestination> {
        self.local_destination.as_mut()
    }

    /// Прокручивает публикацию своего `LeaseSet2`
    /// (`LeaseSetDestination::UpdateLeaseSet` + `Publish`).
    ///
    /// Возвращает готовые `TunnelData` — вызывающий (роутер) отправляет
    /// их первым хопам. Внутри:
    ///
    /// 1. истёкший дедлайн подтверждения снимает токен и просит повтор
    ///    (`HandlePublishConfirmationTimer`);
    /// 2. набор лиз пересобирается из установленных входящих туннелей
    ///    (`UpdateLeaseSet`, `Destination.cpp:283-294`);
    /// 3. если пора, выбирается флудфилл, его ключ и пара туннелей,
    ///    `DatabaseStore` заворачивается в роутерный garlic и в
    ///    `Delivery::Router` исходящего туннеля
    ///    (`Publish`, `Destination.cpp:660-760`).
    ///
    /// Без destination'а или пула возвращает пустой список.
    pub fn manage_lease_sets(&mut self, now_ms: u64) -> Vec<TunnelTransmit> {
        let Some(mut dest) = self.local_destination.take() else {
            return Vec::new();
        };

        if let Some(token) = dest.handle_timeout(now_ms) {
            warn!(
                dest = %dest.ident_hash().to_base64(),
                token,
                "router: LeaseSet не подтверждён вовремя, повторяем публикацию"
            );
        }

        if let Some(pool) = self.tunnel_pool.as_ref() {
            let count = lease_set_lease_count(pool.config().inbound_count());
            let mut leases = pool.established_inbound_leases();
            leases.truncate(count);
            if let Err(error) = dest.update_lease_set(now_ms / 1000, &leases) {
                warn!(%error, "router: LeaseSet2 не собран");
            } else if dest.lease_set().is_some() {
                // `LeaseSetDestination::SetLeaseSet` →
                // `GarlicDestination::SetLeaseSetUpdated`
                // (`Destination.cpp:268-278`): новый LS прикладываем в
                // каждую ECIES-сессию.
                if let Some(ecies) = self.destination_ecies.as_mut() {
                    ecies.set_lease_set_updated();
                }
            }
        }

        let mut transmits = Vec::new();
        if dest.due(now_ms) {
            match self.publish_lease_set(&mut dest, now_ms) {
                Ok(mut sent) => transmits.append(&mut sent),
                Err(error) => {
                    dest.abort_publish();
                    dest.schedule_retry(now_ms);
                    warn!(%error, "router: LeaseSet не опубликован");
                }
            }
        }

        self.local_destination = Some(dest);
        transmits
    }

    /// Подтверждает публикацию `LeaseSet2` по `msg_id` из
    /// `DeliveryStatus` (`HandleDeliveryStatusMessage`,
    /// `Destination.cpp:628-650`).
    ///
    /// `true` — это был наш токен.
    pub fn confirm_lease_set_publish(&mut self, msg_id: u32) -> bool {
        self.local_destination
            .as_mut()
            .is_some_and(|dest| dest.confirm_publish(msg_id))
    }

    // --- Data destination'а ----------------------------------------------

    /// Прокручивает streaming-движок: таймеры, окно, ACK/повторы.
    ///
    /// Забирает [`crate::stream::StreamDatagram`] из
    /// [`StreamManager::poll`] и заворачивает каждый в garlic на
    /// получателя ([`Self::build_destination_garlic`]) — как
    /// `Stream::SendPackets` + `WrapSingleMessage` в i2pd
    /// (`Streaming.cpp:1564-1680`).
    ///
    /// Возвращает [`DestinationTransmit`]: вызывающий (роутер) сам
    /// решает, каким исходящим туннелем отправить
    /// ([`Self::wrap_destination_transmit`]). В тестах garlic можно
    /// отдать собеседнику напрямую через
    /// [`Self::handle_garlic`].
    ///
    /// Пакеты для получателей без `LeaseSet2` в LSDB запускают поиск
    /// через [`Self::request_lease_set`] (i2pd
    /// `Stream::UpdateCurrentRemoteLease` → `RequestDestination`) и
    /// теряются до ответа.
    ///
    /// # Errors
    ///
    /// Ошибки [`Self::build_destination_garlic`].
    pub fn manage_streams(&mut self, now_ms: u64) -> Result<Vec<DestinationTransmit>> {
        let Some(mut manager) = self.stream_manager.take() else {
            return Ok(Vec::new());
        };
        let datagrams = manager.poll(now_ms);
        self.stream_manager = Some(manager);

        let mut out = Vec::with_capacity(datagrams.len());
        for datagram in datagrams {
            let Some(transmit) = self.build_destination_garlic(
                &datagram.remote,
                datagram.from_port,
                datagram.to_port,
                streaming::PROTOCOL_TYPE_STREAMING,
                &datagram.packet,
                now_ms,
            )?
            else {
                continue;
            };
            out.push(transmit);
        }
        Ok(out)
    }

    /// Собирает garlic с I2NP `Data` для чужого destination'а.
    ///
    /// Повторяет путь i2pd `Stream::SendPackets` +
    /// `GarlicRoutingSession::WrapSingleMessage`:
    ///
    /// 1. `LeaseSet2` получателя берётся из клиентского кэша
    ///    destination'а ([`crate::lsdb::Lsdb`] `remote_lease_sets`,
    ///    i2pd `LeaseSetDestination::m_RemoteLeaseSets` через
    ///    `FindLeaseSet`); если его нет — начинается поиск
    ///    ([`Self::request_lease_set`]) и пакет теряется до ответа;
    /// 2. из `LeaseSet2` — его encryption-ключ (ECIES-X25519) и живая
    ///    лизa (gateway + `TunnelID`);
    /// 3. payload приложения заворачивается в I2NP `Data`
    ///    ([`streaming::wrap_data_message_protocol`]);
    /// 4. clove с delivery `Destination(получатель)`
    ///    ([`EciesGarlicClove::wrap_destination`]);
    /// 5. пока ECIES-сессия не подтвердила `Ack`'ом, первым clove'ом
    ///    прикладывается свой `DatabaseStore` с `LeaseSet2` — иначе
    ///    получатель не сможет ответить (состояние
    ///    `Updated`/`Submitted`, `CreatePayload`,
    ///    `ECIESX25519AEADRatchetSession.cpp:1172-1186`; NS/NSR
    ///    подтверждаются получением NSR).
    ///
    /// `Ok(None)` — отправить некуда: нет destination'а/`LeaseSet2`
    /// получателя, нет живой лизы или нет исходящего garlic-окружения.
    ///
    /// # Errors
    ///
    /// Ошибки разбора `LeaseSet2`, [`streaming::wrap_data_message_protocol`],
    /// [`EciesGarlicDestination::send_blocks`] и
    /// [`GarlicBody::to_buffer`].
    pub fn build_destination_garlic(
        &mut self,
        dest: &IdentHash,
        from_port: u16,
        to_port: u16,
        protocol: u8,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<Option<DestinationTransmit>> {
        // i2pd `Stream::UpdateCurrentRemoteLease`: `FindLeaseSet`, а
        // при промахе — `RequestDestination` (поиск флудфилла).
        let Some(entry) = self.remote_lease_sets.get(dest, now_ms) else {
            let outcome = self.request_lease_set(*dest, now_ms);
            debug!(
                dest = %dest.to_base64(),
                ?outcome,
                "build_destination_garlic: LeaseSet получателя неизвестен, ищем"
            );
            return Ok(None);
        };
        if entry.store_type() != StoreType::LeaseSet2 {
            debug!(
                dest = %dest.to_base64(),
                store_type = ?entry.store_type(),
                "build_destination_garlic: нужен LeaseSet2"
            );
            return Ok(None);
        }
        // Подпись уже проверена при вставке в клиентский кэш: i2pd
        // держит разобранный объект и повторно offline-подпись не
        // сверяет (`LeaseSet.cpp:343-348`).
        let lease_set = LeaseSet2::from_cached_buffer(entry.bytes())?;

        let Some(section) = lease_set.encryption_key() else {
            debug!(
                dest = %dest.to_base64(),
                "build_destination_garlic: в LeaseSet2 нет encryption-ключа"
            );
            return Ok(None);
        };
        if section.key_type != CryptoKeyType::EciesX25519Aead || section.key.len() < 32 {
            debug!(
                dest = %dest.to_base64(),
                key_type = ?section.key_type,
                "build_destination_garlic: нужен ECIES-X25519 ключ"
            );
            return Ok(None);
        }
        let mut remote_static = [0u8; 32];
        remote_static.copy_from_slice(&section.key[..32]);

        let live: Vec<_> = lease_set
            .leases()
            .iter()
            .filter(|lease| lease.is_valid() && !lease.is_expired(now_ms))
            .collect();
        if live.is_empty() {
            debug!(
                dest = %dest.to_base64(),
                "build_destination_garlic: нет живой лизы"
            );
            return Ok(None);
        }
        let lease = live[self.rng.random_range(0..live.len())];

        if self.destination_ecies.is_none() {
            debug!("build_destination_garlic: destination не включён");
            return Ok(None);
        }
        // Свой `LeaseSet2` прикладываем, пока сессия его не
        // подтвердила: `eLeaseSetUpdated` у i2pd
        // (`ECIESX25519AEADRatchetSession.cpp:1172-1186`).
        let attach_lease_set = self
            .destination_ecies
            .as_mut()
            .is_some_and(|ecies| ecies.lease_set_needs_attach(&remote_static, now_ms));

        let data = streaming::wrap_data_message_protocol(payload, from_port, to_port, protocol)?;
        let data_msg = I2npMessage::new(I2npMessageType::Data, data);
        let mut cloves = Vec::with_capacity(2);

        let lease_set_attached =
            if attach_lease_set && let Some(clove) = self.own_lease_set_clove()? {
                cloves.push(clove);
                true
            } else {
                false
            };

        cloves.push(EciesGarlicClove::wrap_destination(&data_msg, *dest)?);

        let Some(ecies) = self.destination_ecies.as_mut() else {
            debug!("build_destination_garlic: destination не включён");
            return Ok(None);
        };
        if lease_set_attached {
            // Existing-session сообщение запросит `Ack`, NS/NSR — нет:
            // статус останется `Updated` до следующего сообщения.
            // Отмечаем **до** сборки: `mark` смотрит на текущее
            // состояние сессии, а `send_blocks` его меняет.
            ecies.mark_lease_set_attached(&remote_static, now_ms);
        }
        let wire = ecies.send_blocks(remote_static, now_ms, &cloves)?;
        let message = I2npMessage::new(I2npMessageType::Garlic, GarlicBody::new(wire).to_buffer()?);
        debug!(
            dest = %dest.to_base64(),
            gateway = %lease.tunnel_gateway.to_base64(),
            tunnel_id = lease.tunnel_id,
            from_port,
            to_port,
            protocol,
            payload_len = payload.len(),
            "build_destination_garlic: garlic собран"
        );
        Ok(Some(DestinationTransmit {
            gateway: lease.tunnel_gateway,
            tunnel_id: lease.tunnel_id,
            message,
        }))
    }

    /// Отправляет `Data` destination'у через свой исходящий туннель.
    ///
    /// [`Self::build_destination_garlic`] + `Delivery::Tunnel` лиза
    /// получателя + [`TunnelPool::wrap_outbound_block`] — как i2pd
    /// `Stream::SendPackets` (`Streaming.cpp:1652-1672`).
    ///
    /// Пустой результат — нет garlic'а или нет установленного
    /// исходящего туннеля.
    ///
    /// # Errors
    ///
    /// См. [`Self::build_destination_garlic`],
    /// [`I2npMessage::to_buffer`] и ошибки `wrap_outbound_block`.
    pub fn send_to_destination(
        &mut self,
        dest: &IdentHash,
        from_port: u16,
        to_port: u16,
        protocol: u8,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<Vec<TunnelTransmit>> {
        let Some(transmit) =
            self.build_destination_garlic(dest, from_port, to_port, protocol, payload, now_ms)?
        else {
            return Ok(Vec::new());
        };
        self.wrap_destination_transmit(&transmit)
    }

    /// Заворачивает готовый [`DestinationTransmit`] в свой исходящий
    /// туннель (i2pd `OutboundTunnel::SendTunnelDataMsg`).
    ///
    /// # Errors
    ///
    /// [`I2npMessage::to_buffer`] и ошибки
    /// [`TunnelPool::wrap_outbound_block`].
    pub fn wrap_destination_transmit(
        &mut self,
        transmit: &DestinationTransmit,
    ) -> Result<Vec<TunnelTransmit>> {
        let Some(pool) = self.tunnel_pool.as_mut() else {
            debug!("wrap_destination_transmit: пула туннелей нет");
            return Ok(Vec::new());
        };
        let Some(outbound) = pool.next_outbound(None) else {
            debug!("wrap_destination_transmit: нет установленного исходящего");
            return Ok(Vec::new());
        };
        let block = TunnelMessageBlock {
            delivery: Delivery::Tunnel {
                tunnel_id: transmit.tunnel_id,
                hash: transmit.gateway,
            },
            message: transmit.message.to_buffer()?,
        };
        pool.wrap_outbound_block(outbound, &block)
    }

    /// Одна попытка публикации `LeaseSet2`.
    fn publish_lease_set(
        &mut self,
        dest: &mut LocalDestination,
        now_ms: u64,
    ) -> Result<Vec<TunnelTransmit>> {
        let Some((outbound, inbound_lease, in_hops, out_hops, in_lat, out_lat)) = ({
            let Some(pool) = self.tunnel_pool.as_mut() else {
                dest.schedule_retry(now_ms);
                debug!("router: LeaseSet не публикуем — пула туннелей нет");
                return Ok(Vec::new());
            };
            let Some(outbound) = pool.next_outbound(None) else {
                dest.schedule_retry(now_ms);
                debug!("router: LeaseSet не публикуем — нет установленного исходящего");
                return Ok(Vec::new());
            };
            let Some(inbound) = pool.next_inbound(None) else {
                dest.schedule_retry(now_ms);
                debug!("router: LeaseSet не публикуем — нет установленного входящего");
                return Ok(Vec::new());
            };
            let Some(inbound_lease) = pool.inbound_lease(inbound) else {
                dest.schedule_retry(now_ms);
                return Ok(Vec::new());
            };
            Some((
                outbound,
                inbound_lease,
                pool.num_hops(inbound),
                pool.num_hops(outbound),
                pool.latency_us(inbound),
                pool.latency_us(outbound),
            ))
        }) else {
            return Ok(Vec::new());
        };

        // `NetDb::GetClosestFloodfill`: ключ маршрутизации текущих суток.
        let routing_key = lease_set_routing_key(dest.ident_hash(), now_ms / 1000);
        let (floodfill, floodfill_key) = {
            let excluded = dest.excluded();
            let Some(ri) = self
                .netdb
                .closest_floodfills_excluding(&routing_key, 1, excluded)
                .into_iter()
                .next()
            else {
                // i2pd на «больше нет флудфиллов» чистит список
                // исключённых и повторяет позже
                // (`Destination.cpp:684-691`).
                dest.schedule_retry(now_ms);
                debug!("router: LeaseSet не публикуем — флудфиллов не найдено");
                return Ok(Vec::new());
            };
            (*ri.ident_hash(), ri.encryption_public_key())
        };
        let Some(floodfill_key) = floodfill_key else {
            dest.exclude(floodfill);
            dest.schedule_retry(now_ms);
            debug!(floodfill = %floodfill.to_base64(), "router: у флудфилла нет ECIES-ключа");
            return Ok(Vec::new());
        };

        let reply = ReplyInstruction {
            tunnel_id: inbound_lease.tunnel_id,
            gateway: inbound_lease.gateway,
        };
        let timeout = LocalDestination::publish_timeout_ms(in_lat, in_hops, out_lat, out_hops);
        let token = self.rng.random::<u32>().max(1);
        let store = dest.begin_publish(now_ms, token, reply, timeout)?;
        let message = I2npMessage::from_body(I2npBody::DatabaseStore(store))?;
        let garlic = self.wrap_router_garlic(&message, &floodfill_key, now_ms / 1000)?;
        let block = TunnelMessageBlock {
            delivery: Delivery::Router { hash: floodfill },
            message: garlic.to_buffer()?,
        };
        let sent = match self.tunnel_pool.as_mut() {
            Some(pool) => pool.wrap_outbound_block(outbound, &block)?,
            None => Vec::new(),
        };
        if sent.is_empty() {
            dest.abort_publish();
            dest.exclude(floodfill);
            debug!("router: LeaseSet не ушёл в исходящий туннель");
            return Ok(Vec::new());
        }
        dest.exclude(floodfill);
        dest.note_sent(now_ms);
        info!(
            dest = %dest.ident_hash().to_base64(),
            floodfill = %floodfill.to_base64(),
            token,
            timeout_ms = timeout,
            "router: LeaseSet2 опубликован через свой исходящий туннель"
        );
        Ok(sent)
    }

    /// Отдаёт ответ на build-запрос **входящего** туннеля.
    ///
    /// `reply_msg_id` — `msg_id` входящего `ShortTunnelBuild`, который
    /// последний хоп переслал создателю (`Tunnels::HandleShortTunnelBuildMsg`,
    /// `Tunnel.cpp:744-763`). Неизвестный id —
    /// [`TunnelReplyOutcome::Unknown`], и вызывающий обрабатывает
    /// сообщение как транзитное.
    ///
    /// # Errors
    ///
    /// Ошибки разбора записей ответа; сам туннель при этом помечается
    /// проваленным, как в i2pd.
    pub fn handle_inbound_tunnel_build(
        &mut self,
        reply_msg_id: u32,
        body: &mut ShortTunnelBuildBody,
    ) -> Result<TunnelReplyOutcome> {
        let Some(pool) = self.tunnel_pool.as_mut() else {
            return Ok(TunnelReplyOutcome::Unknown);
        };
        let outcome = pool.handle_inbound_reply(reply_msg_id, body)?;
        self.apply_peer_events();
        Ok(outcome)
    }

    /// Отдаёт ответ на build-запрос **исходящего** туннеля.
    ///
    /// `reply_msg_id` — `msg_id` входящего `ShortTunnelBuildReply`
    /// (`Tunnels::HandleTunnelBuildReplyMsg`, `Tunnel.cpp:786-809`).
    /// Неизвестный id — [`TunnelReplyOutcome::Unknown`].
    ///
    /// # Errors
    ///
    /// Ошибки разбора записей ответа; сам туннель при этом помечается
    /// проваленным, как в i2pd.
    pub fn handle_tunnel_build_reply(
        &mut self,
        reply_msg_id: u32,
        body: &mut ShortTunnelBuildBody,
    ) -> Result<TunnelReplyOutcome> {
        let Some(pool) = self.tunnel_pool.as_mut() else {
            return Ok(TunnelReplyOutcome::Unknown);
        };
        let outcome = pool.handle_outbound_reply(reply_msg_id, body)?;
        self.apply_peer_events();
        Ok(outcome)
    }

    /// Направляет принятый `TunnelData` своему адресату.
    ///
    /// Порядок как в `Tunnels::Run` (`Tunnel.cpp:652-662`): сначала
    /// собственные входящие туннели (их `tunnel_id` — это id последнего
    /// хопа), затем туннели, в которых мы участвуем.
    ///
    /// # Errors
    ///
    /// Ошибки расшифровки/разбора tunnel-сообщения и ошибка, если
    /// `TunnelData` пришёл на gateway чужого входящего туннеля.
    pub fn handle_tunnel_data(
        &mut self,
        msg: &TunnelDataBody,
        now_ms: u64,
    ) -> Result<TunnelDataHandling> {
        if let Some(pool) = self.tunnel_pool.as_mut()
            && let Some(blocks) = pool.handle_tunnel_data(msg, now_ms)?
        {
            return Ok(if blocks.is_empty() {
                TunnelDataHandling::Pending
            } else {
                TunnelDataHandling::Inbound(blocks)
            });
        }
        Ok(match self.tunnels.handle_tunnel_data(msg, now_ms)? {
            None => TunnelDataHandling::Unknown,
            Some(TunnelDataAction::Pending) => TunnelDataHandling::Pending,
            Some(TunnelDataAction::Forward { ident, message }) => {
                TunnelDataHandling::Forward { ident, message }
            }
            Some(TunnelDataAction::Delivered(blocks)) => {
                TunnelDataHandling::OutboundEndpoint(blocks)
            }
        })
    }

    /// Обрабатывает `TunnelGateway`: вкладывает I2NP в чужой входящий
    /// туннель, где мы `IBGW`.
    ///
    /// `None` — туннеля нет; [`TunnelGatewayAction::NotGateway`] — он
    /// наш, но мы в нём не gateway (i2pd: «We are not a gateway»).
    ///
    /// # Errors
    ///
    /// Ошибки упаковки/шифрования tunnel-сообщений.
    pub fn handle_tunnel_gateway(
        &mut self,
        tunnel_id: u32,
        data: Vec<u8>,
    ) -> Result<Option<TunnelGatewayAction>> {
        self.tunnels
            .handle_tunnel_gateway(tunnel_id, data, &mut self.rng)
    }

    /// Убирает истёкшие туннели. Возвращает их `receive_tunnel`.
    ///
    /// i2pd делает это в `TransitTunnels::ManageTunnels`
    /// (`TransitTunnel.cpp:531`), вызываемом с общего тика роутера.
    pub fn expire_tunnels(&mut self, now_ms: u64) -> Vec<u32> {
        self.tunnels.cleanup(now_ms)
    }

    /// ECIES garlic destination.
    #[must_use]
    pub const fn ecies(&self) -> &EciesGarlicDestination {
        &self.ecies
    }

    /// ECIES garlic destination, изменяемо.
    pub const fn ecies_mut(&mut self) -> &mut EciesGarlicDestination {
        &mut self.ecies
    }

    /// Пересобирает собственный RI с текущим timestamp'ом.
    ///
    /// В i2pd вызывается периодически (`RouterInfo::Update`), чтобы
    /// peer'ы видели свежий timestamp и не считали нас offline.
    /// Возвращает `Err`, если подпись/сборка не удались (не должно
    /// случаться для валидного `RouterConfig`).
    ///
    /// # Errors
    ///
    /// См. [`RouterConfig::build_router_info`].
    pub fn rebuild_own_ri(&mut self) -> Result<()> {
        self.rebuild_own_ri_at(now_ms())
    }

    /// То же, но timestamp RI задаётся вызывающим.
    ///
    /// Шов для [`crate::Router`]: периодическое обновление timestamp'а
    /// (`RouterContext::UpdateTimestamp`, `RouterContext.cpp:1127-1132`)
    /// идёт по часам роутера (`Clock`), а не по системным, — иначе в
    /// тестах с `FakeClock` RI получал бы «настоящее» время.
    ///
    /// # Errors
    ///
    /// См. [`RouterConfig::build_router_info`].
    pub fn rebuild_own_ri_at(&mut self, timestamp_ms: u64) -> Result<()> {
        self.own_ri = self.config.build_router_info(timestamp_ms)?;
        Ok(())
    }

    /// Находит RI роутера по `IdentHash`.
    ///
    /// Сначала смотрит **свой** RI (если `ident` совпадает с нашим),
    /// затем — `netdb`. Это соответствует поведению i2pd: свой RI
    /// всегда доступен, даже если его нет в netDb.
    #[must_use]
    pub fn find_router(&self, ident: &IdentHash) -> Option<Arc<FullRouterInfo>> {
        if ident == self.own_ident_hash() {
            Some(Arc::new(self.own_ri.clone()))
        } else {
            self.netdb.get(ident)
        }
    }

    /// Строит `DatabaseStore` с собственным RI.
    ///
    /// `reply_token` = 0 → `DeliveryStatus` не запрашивается. Для
    /// публикации в floodfill'ы обычно используется ненулевой token
    /// и `reply_instruction` с inbound-туннелем, но это уровень
    /// `RouterContext`-обвязки (шаг 3a-4), здесь только строитель.
    ///
    /// # Errors
    ///
    /// Ошибки [`FullRouterInfo::to_buffer`] и
    /// [`DatabaseStore::new_router_info`].
    pub fn build_own_database_store(&self) -> Result<DatabaseStore> {
        self.build_own_database_store_with_reply(0, None)
    }

    /// Строит `DatabaseStore` со своим RI и запросом `DeliveryStatus`.
    ///
    /// `reply_instruction == None` вместе с ненулевым `reply_token`
    /// означает «ответить напрямую отправителю»: так i2pd собирает
    /// сообщение в `CreateDatabaseStoreMsg` (`I2NPProtocol.cpp:247`),
    /// когда `replyTunnel` нет — `tunnel_id = 0`, gateway — свой
    /// `IdentHash`.
    ///
    /// # Errors
    ///
    /// Ошибки [`FullRouterInfo::to_buffer`] и
    /// [`DatabaseStore::new_router_info`].
    pub fn build_own_database_store_with_reply(
        &self,
        reply_token: u32,
        reply_instruction: Option<ReplyInstruction>,
    ) -> Result<DatabaseStore> {
        let ri_bytes = self.own_ri.to_buffer()?;
        let instruction = if reply_token == 0 {
            None
        } else {
            // i2pd `CreateDatabaseStoreMsg`: нет туннеля — прямой ответ.
            let direct = ReplyInstruction {
                tunnel_id: 0,
                gateway: *self.own_ident_hash(),
            };
            Some(reply_instruction.unwrap_or(direct))
        };
        DatabaseStore::new_router_info(*self.own_ident_hash(), &ri_bytes, reply_token, instruction)
    }

    /// Обрабатывает payload I2NP-сообщения типа `DatabaseStore`.
    ///
    /// `payload` — байты после 16-байтового I2NP-заголовка (то, что
    /// `I2npMessage::payload()` возвращает).
    ///
    /// ## Что делает
    ///
    /// - `store_type == RouterInfo` → распаковывает gzip, парсит
    ///   [`FullRouterInfo`], проверяет подпись и кладёт в `netdb`
    ///   (с учётом timestamp'а); RI с плохой подписью, из будущего или
    ///   старше `NETDB_MAX_EXPIRATION_TIMEOUT` отбрасывается
    ///   [`StoreHandling::Rejected`] — как в
    ///   `NetDb::AddRouterInfo` (`NetDb.cpp:255-361`); недостижимые RI
    ///   (нет валидных адресов, чужой `netId`, нет `router.version`)
    ///   отбрасывает [`NetDb::add_router_info`];
    /// - `LeaseSet` (тип 1), `LeaseSet2` (тип 3) и `EncryptedLeaseSet2`
    ///   (тип 5) → если мы флудфилл, проверяет и кладёт в
    ///   [`crate::lsdb::Lsdb`]; не флудфилл — [`StoreHandling::LeaseSetIgnored`],
    ///   как i2pd («Not Floodfill, `LeaseSet` store request ignored»).
    ///   У типа 5 разбирается только внешний слой: Layer 2 флудфиллу
    ///   недоступен (`LeaseSet.cpp:527-615`);
    /// - `MetaLeaseSet2` — [`StoreHandling::NotStorable`]: i2pd его тоже
    ///   отвергает.
    ///
    /// Ответ `DeliveryStatus` на `reply_token` и пересылку дальше
    /// (flood) делает [`crate::router::Router`]: контекст ничего не
    /// отправляет.
    ///
    /// # Errors
    ///
    /// - ошибки [`DatabaseStore::from_buffer`] — payload не парсится;
    /// - [`Error::Malformed`] — gzip не распаковывается, или
    ///   `FullRouterInfo` не парсится;
    /// - [`Error::Malformed`] — `store_type` `RouterInfo`, но key
    ///   в сообщении не совпадает с `ident_hash` разобранного RI
    ///   (защита от подмены);
    /// - ошибки [`crate::lsdb::Lsdb::insert`] — битый/невалидный
    ///   `LeaseSet` (сигнатура, длина).
    pub fn handle_database_store(&mut self, payload: &[u8]) -> Result<StoreHandling> {
        let ds = DatabaseStore::from_buffer(payload)?;
        if ds.key.is_zero() {
            return Err(I2PError::Malformed(
                "router_context: DatabaseStore с нулевым ключом",
            ));
        }
        if ds.store_type != StoreType::RouterInfo {
            return self.store_lease_set(&ds);
        }
        let ri_bytes = ds.payload_decoded()?;
        let ri = FullRouterInfo::from_buffer(&ri_bytes)?;
        let ident = *ri.ident_hash();
        // i2pd проверяет подпись в конструкторе `RouterInfo`
        // (`RouterInfo.cpp:58-70` → `ReadFromBuffer (true)`): без этого
        // можно подсунуть чужую identity с произвольным телом. При
        // обновлении i2pd оставляет прежнюю запись (`RouterInfo::Update`
        // возвращает `false` на плохой подписи), поэтому не удаляем её.
        if let Err(error) = ri.verify(&ri_bytes) {
            warn!(
                ident = %ident.to_base64(),
                %error,
                "handle_database_store: подпись RouterInfo не сходится, RI отброшен"
            );
            self.complete_lookup(&ident);
            return Ok(StoreHandling::Rejected(ident));
        }
        // `key` в DatabaseStore — это хеш RI, который должен совпадать
        // с identity. Если нет — злоумышленник или битый RI.
        if ds.key != ident {
            debug!(
                key = %ds.key.to_base64(),
                ident = %ident.to_base64(),
                "handle_database_store: DatabaseStore key != RI ident_hash"
            );
            return Err(I2PError::Malformed(
                "router_context: DatabaseStore key != RI ident_hash",
            ));
        }

        let now = now_ms();
        let timestamp = ri.body().timestamp;
        let existed_before = self.netdb.contains(&ident);

        // i2pd `NetDb::AddRouterInfo` (`NetDb.cpp:315-319`): новая запись
        // отбрасывается, если `timestamp` из будущего дальше
        // `NETDB_EXPIRATION_TIMEOUT_THRESHOLD` или старше
        // `NETDB_MAX_EXPIRATION_TIMEOUT`. То же правило — для
        // обновления (см. ниже), но там из будущего запись удаляется.
        if !existed_before && !Self::ri_timestamp_is_sane(timestamp, now) {
            warn!(
                ident = %ident.to_base64(),
                timestamp,
                now,
                "handle_database_store: RouterInfo по времени не годится, отброшен"
            );
            self.complete_lookup(&ident);
            return Ok(StoreHandling::Rejected(ident));
        }

        let outcome = self.netdb.add_router_info(ri);

        // i2pd при обновлении сначала кладёт RI, затем проверяет, не из
        // будущего ли новый `timestamp`, и в этом случае удаляет запись
        // целиком (`NetDb.cpp:270-284`). Недостижимость проверяет уже
        // `NetDb::add_router_info` — там же, где i2pd.
        if outcome == InsertOutcome::Updated && Self::ri_is_from_future(timestamp, now) {
            self.netdb.remove(&ident);
            self.complete_lookup(&ident);
            warn!(
                ident = %ident.to_base64(),
                timestamp,
                now,
                "handle_database_store: RouterInfo из будущего — запись удалена"
            );
            return Ok(StoreHandling::Rejected(ident));
        }

        // Кто-то мог ждать именно этот RI — снимаем ожидание.
        // В i2pd `RequestComplete` вызывается в конце `AddRouterInfo`
        // для всех веток (включая «уже есть более свежий»): то, что
        // у нас лежит новее, не отменяет того, что запрос найден.
        self.complete_lookup(&ident);

        Ok(match outcome {
            InsertOutcome::Inserted => StoreHandling::Inserted(ident),
            InsertOutcome::Updated => StoreHandling::Updated(ident),
            InsertOutcome::Stale => StoreHandling::Stale(ident),
            InsertOutcome::Rejected => {
                warn!(
                    ident = %ident.to_base64(),
                    "handle_database_store: RouterInfo недостижим, отброшен"
                );
                StoreHandling::Rejected(ident)
            }
        })
    }

    /// Вставляет `RouterInfo`, пришедший из reseed'а
    /// (`NetDb::AddRouterInfo (ident, buf, len)`, `NetDb.cpp:306-348`).
    ///
    /// Отличия от [`Self::handle_database_store`] только в источнике:
    /// здесь нет `DatabaseStore`-обёртки и `key`, но остаются те же
    /// правила времени (RI не из будущего и не старше
    /// [`NETDB_MAX_EXPIRATION_TIMEOUT`]; при обновлении RI из будущего
    /// запись удаляется), проверка подписи и достижимости
    /// ([`NetDb::add_router_info`]).
    ///
    /// Возвращает флаг `updated` из i2pd: `true`, если запись добавлена
    /// или заменена более свежей.
    pub fn add_reseeded_router_info(&mut self, bytes: &[u8], now_ms: u64) -> bool {
        let Ok(ri) = FullRouterInfo::from_buffer(bytes) else {
            debug!("add_reseeded_router_info: RouterInfo не разобран");
            return false;
        };
        // i2pd `RouterInfo (const uint8_t*, size_t)` проверяет подпись
        // (`RouterInfo.cpp:58-70`); reseed — такой же приём из сети.
        if let Err(error) = ri.verify(bytes) {
            debug!(%error, "add_reseeded_router_info: подпись не сходится");
            return false;
        }
        let ident = *ri.ident_hash();
        let timestamp = ri.body().timestamp;
        let existed_before = self.netdb.contains(&ident);
        if !existed_before && !Self::ri_timestamp_is_sane(timestamp, now_ms) {
            debug!(
                ident = %ident.to_base64(),
                timestamp,
                now_ms,
                "add_reseeded_router_info: RouterInfo по времени не годится"
            );
            return false;
        }
        let outcome = self.netdb.add_router_info(ri);
        if outcome == InsertOutcome::Updated && Self::ri_is_from_future(timestamp, now_ms) {
            self.netdb.remove(&ident);
            return false;
        }
        outcome.is_changed()
    }

    /// `timestamp` RI ушёл в будущее дальше допуска.
    ///
    /// i2pd `NetDb.cpp:317`: `now + NETDB_EXPIRATION_TIMEOUT_THRESHOLD >
    /// ts` — иначе RI считается «из будущего».
    fn ri_is_from_future(timestamp_ms: u64, now: u64) -> bool {
        let limit =
            u64::try_from(NETDB_EXPIRATION_TIMEOUT_THRESHOLD.as_millis()).unwrap_or(u64::MAX);
        now.saturating_add(limit) < timestamp_ms
    }

    /// `timestamp` RI годится по времени для **новой** записи.
    ///
    /// i2pd `NetDb.cpp:317-319`: не из будущего и не старше
    /// `NETDB_MAX_EXPIRATION_TIMEOUT`. Правило про uptime
    /// (`NETDB_CHECK_FOR_EXPIRATION_UPTIME/10` = 60 с) не переносим:
    /// uptime роутера у нас пока нигде не считается, а на практике оно
    /// нужно только чтобы не отбросить весь bootstrap-netDb сразу после
    /// старта.
    fn ri_timestamp_is_sane(timestamp_ms: u64, now: u64) -> bool {
        let max_age = u64::try_from(NETDB_MAX_EXPIRATION_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
        !Self::ri_is_from_future(timestamp_ms, now) && now < timestamp_ms.saturating_add(max_age)
    }
    /// Ветка `LeaseSet` из [`Self::handle_database_store`].
    fn store_lease_set(&mut self, ds: &DatabaseStore) -> Result<StoreHandling> {
        let key = ds.key;
        if !matches!(
            ds.store_type,
            StoreType::LeaseSet | StoreType::LeaseSet2 | StoreType::EncryptedLeaseSet2
        ) {
            debug!(
                key = %key.to_base32(),
                store_type = ?ds.store_type,
                "handle_database_store: такой LeaseSet-тип не храним"
            );
            return Ok(StoreHandling::NotStorable(ds.store_type));
        }
        if !self.config.is_floodfill() {
            // i2pd `NetDb::HandleDatabaseStoreMsg` (`NetDb.cpp:869-875`):
            // «Not Floodfill, LeaseSet store request ignored». Чужие LS
            // у клиента живут не в netDb, а в клиентском слое
            // destination'а — у нас
            // [`Self::handle_destination_database_store`] и
            // [`Self::remote_lease_sets`], как
            // `LeaseSetDestination::m_RemoteLeaseSets`
            // (`Destination.cpp:400-540`).
            debug!(
                key = %key.to_base32(),
                store_type = ?ds.store_type,
                "handle_database_store: LeaseSet, но мы не флудфилл"
            );
            return Ok(StoreHandling::LeaseSetIgnored(key));
        }

        let bytes = ds.payload_decoded()?;
        let outcome = self.lsdb.insert(key, ds.store_type, bytes, now_ms())?;
        Ok(match outcome {
            LsdbOutcome::Inserted => StoreHandling::LeaseSetInserted(key),
            LsdbOutcome::Updated => StoreHandling::LeaseSetUpdated(key),
            LsdbOutcome::Stale => StoreHandling::LeaseSetStale(key),
            LsdbOutcome::Rejected => StoreHandling::LeaseSetRejected(key),
        })
    }

    // --- Клиентский слой LeaseSet2 (i2pd LeaseSetDestination) ------------

    /// Кладёт чужой `LeaseSet2` в клиентский кэш destination'а.
    ///
    /// Повторяет `LeaseSetDestination::HandleDatabaseStoreMessage`
    /// (`Destination.cpp:401-568`) в части типов 1/3:
    ///
    /// 1. `LeaseSet` типа 1 не принимается: i2pd хранит его только в
    ///    старом «сыром» формате, который разработчик i2pd собирается
    ///    вырезать; клиентский путь — только `LeaseSet2`
    ///    (`Destination.cpp:426-427`);
    /// 2. объект разбирается и проверяется подписью, `GetIdentHash()`
    ///    обязан совпасть с `key` (`Destination.cpp:521`);
    /// 3. свой собственный LS не хранится («Own remote `LeaseSet`
    ///    dropped», `Destination.cpp:528-529`);
    /// 4. истёкший/unpublished LS не хранится
    ///    (`Destination.cpp:523-526`);
    /// 5. по этому `key` завершается ожидающий запрос
    ///    ([`Self::request_lease_set`]), независимо от того, удалось
    ///    ли сохранить (`Destination.cpp:560-567`).
    ///
    /// Кэш — [`crate::lsdb::Lsdb`], но отдельный от [`Self::lsdb`]:
    /// последний принадлежит netDb флудфилла, а этот — destination'у,
    /// как `m_LeaseSets` и `m_RemoteLeaseSets` в i2pd.
    ///
    /// # Errors
    ///
    /// Ошибки разбора `DatabaseStore`/`LeaseSet2`, а также слишком
    /// длинного payload'а ([`crate::lsdb::Lsdb::insert`]).
    pub fn handle_destination_database_store(
        &mut self,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<StoreHandling> {
        let ds = DatabaseStore::from_buffer(payload)?;
        let key = ds.key;
        if key.is_zero() {
            return Err(I2PError::Malformed(
                "router_context: DatabaseStore с нулевым ключом",
            ));
        }
        if ds.store_type != StoreType::LeaseSet2 {
            // `LeaseSet` типа 1 — legacy-формат, который в i2pd
            // собираются вырезать; клиентский кэш у нас только для
            // `LeaseSet2`. Остальные типы i2pd тоже отбрасывает:
            // «Unexpected client's DatabaseStore type ... dropped»
            // (`Destination.cpp:558-559`).
            debug!(
                key = %key.to_base32(),
                store_type = ?ds.store_type,
                "handle_destination_database_store: тип не принимаем"
            );
            let handling = if ds.store_type == StoreType::LeaseSet {
                StoreHandling::LeaseSetDropped(key)
            } else {
                StoreHandling::NotStorable(ds.store_type)
            };
            self.lease_set_requests.complete(&key);
            return Ok(handling);
        }

        // Сначала отдельный объект с проверкой подписи, как i2pd
        // (`std::make_shared<LeaseSet2>`, затем `IsValid`).
        let bytes = ds.payload_raw().to_vec();
        let parsed = LeaseSet2::from_buffer(&bytes, now_ms / 1000)?;
        parsed.verify(&bytes)?;
        let ident = *parsed.ident_hash();
        let handling = if ident != key {
            warn!(
                key = %key.to_base32(),
                ident = %ident.to_base32(),
                "handle_destination_database_store: ident не совпал с ключом"
            );
            StoreHandling::LeaseSetDropped(key)
        } else if self
            .local_destination
            .as_ref()
            .is_some_and(|dest| dest.ident_hash() == &key)
        {
            debug!(
                key = %key.to_base32(),
                "handle_destination_database_store: свой LeaseSet не храним"
            );
            StoreHandling::LeaseSetDropped(key)
        } else {
            match self
                .remote_lease_sets
                .insert(key, ds.store_type, bytes, now_ms)?
            {
                LsdbOutcome::Inserted => StoreHandling::LeaseSetInserted(key),
                LsdbOutcome::Updated => StoreHandling::LeaseSetUpdated(key),
                LsdbOutcome::Stale => StoreHandling::LeaseSetStale(key),
                LsdbOutcome::Rejected => StoreHandling::LeaseSetRejected(key),
            }
        };

        if self.lease_set_requests.complete(&key) {
            debug!(
                key = %key.to_base32(),
                "handle_destination_database_store: запрос LeaseSet завершён"
            );
        }
        Ok(handling)
    }

    /// `DatabaseSearchReply` в клиентском слое destination'а
    /// (`LeaseSetDestination::HandleDatabaseSearchReplyMessage`,
    /// `Destination.cpp:579-609`).
    ///
    /// Если по этому ключу идёт наш запрос: заводим поиск `RouterInfo`
    /// для незнакомых пиров и сразу пробуем следующего флудфилла. Когда
    /// флудфиллы кончились (лимит
    /// [`crate::lease_set_requests::MAX_NUM_FLOODFILLS_PER_REQUEST`]),
    /// запрос завершается провалом.
    ///
    /// # Errors
    ///
    /// См. [`DatabaseSearchReply::from_buffer`].
    pub fn handle_destination_search_reply(&mut self, payload: &[u8]) -> Result<()> {
        let reply = DatabaseSearchReply::from_buffer(payload)?;
        debug!(
            key = %reply.key.to_base32(),
            peers = reply.peer_hashes.len(),
            "destination: DatabaseSearchReply"
        );
        if !self.lease_set_requests.is_pending(&reply.key) {
            debug!(
                key = %reply.key.to_base32(),
                "destination: запроса по этому ключу нет"
            );
            return Ok(());
        }
        self.request_peers_from_search_reply(&reply);
        if !self.lease_set_requests.note_search_reply(&reply.key) {
            warn!(
                key = %reply.key.to_base32(),
                "destination: флудфиллы для запроса LeaseSet кончились"
            );
            self.lease_set_requests.complete(&reply.key);
        }
        Ok(())
    }

    /// Начать клиентский поиск `LeaseSet2` по `dest`.
    ///
    /// Повторяет `LeaseSetDestination::RequestDestination` +
    /// `RequestLeaseSet` (`Destination.cpp:813-916`):
    ///
    /// - destination не готов (`IsReady`, `Destination.h:157`) —
    ///   [`RequestOutcome::NotReady`];
    /// - в netDb нет флудфилла — [`RequestOutcome::NoFloodfills`];
    /// - иначе регистрируется запрос, и следующий
    ///   [`Self::tick_lease_set_requests`] отправит `DatabaseLookup`.
    ///
    /// # Errors
    ///
    /// Нет: ошибки сборки сообщения возвращает тик.
    pub fn request_lease_set(&mut self, dest: IdentHash, now_ms: u64) -> RequestOutcome {
        let ready = self.local_destination.as_ref().is_some_and(|local| {
            local
                .lease_set()
                .is_some_and(|ls| ls.expiration_time_ms() > now_ms)
        }) && self
            .tunnel_pool
            .as_ref()
            .is_some_and(|pool| pool.established_outbound_count() > 0);
        if !ready {
            debug!(dest = %dest.to_base32(), "request_lease_set: destination не готов");
            return RequestOutcome::NotReady;
        }
        // i2pd `NetDb::GetClosestFloodfill` ищет по суточному routing key
        // (`NetDb.cpp:1322`, `:1338`), а не по сырому адресу.
        let routing_key = lease_set_routing_key(&dest, now_ms / 1000);
        if self.netdb.closest_floodfills(&routing_key, 1).is_empty() {
            warn!(
                dest = %dest.to_base32(),
                "request_lease_set: флудфиллов в netDb нет"
            );
            return RequestOutcome::NoFloodfills;
        }
        let outcome = self.lease_set_requests.request(dest, now_ms);
        if outcome == RequestOutcome::Added {
            debug!(dest = %dest.to_base32(), "request_lease_set: запрос начат");
        }
        outcome
    }

    /// Один шаг клиентских запросов `LeaseSet2`: послать `DatabaseLookup`
    /// тем, кому пора, и завершить проваленные.
    ///
    /// Вызывается с общего тика роутера. Возвращает готовые
    /// [`TunnelTransmit`] — вызывающий отправляет их по транспорту.
    ///
    /// # Errors
    ///
    /// Ошибки сборки `DatabaseLookup`/garlic/`TunnelData`.
    pub fn tick_lease_set_requests(&mut self, now_ms: u64) -> Result<Vec<TunnelTransmit>> {
        let destinations: Vec<IdentHash> = self.lease_set_requests.destinations().collect();
        let mut out = Vec::new();
        for dest in destinations {
            match self.lease_set_requests.next_step(&dest, now_ms) {
                NextStep::Wait => {}
                NextStep::Failed => {
                    warn!(
                        dest = %dest.to_base32(),
                        "request_lease_set: LeaseSet не найден за отведённое время"
                    );
                    self.lease_set_requests.complete(&dest);
                }
                NextStep::Send => match self.send_lease_set_lookup(&dest, now_ms) {
                    Ok(Some(mut sent)) => out.append(&mut sent),
                    Ok(None) => {
                        // i2pd `RequestLeaseSet`: если первая отправка
                        // не удалась, флудфилл уже в `excluded`, и
                        // запрос пробует следующего
                        // (`Destination.cpp:884-897`). Повтор по
                        // таймеру такой второй попытки не делает
                        // (`Destination.cpp:986-995`), поэтому
                        // повод для неё — ровно первая отправка.
                        let first_attempt = self
                            .lease_set_requests
                            .get(&dest)
                            .is_some_and(|request| request.attempts == 1);
                        if first_attempt
                            && let Ok(Some(mut sent)) = self.send_lease_set_lookup(&dest, now_ms)
                        {
                            out.append(&mut sent);
                            continue;
                        }
                        warn!(
                            dest = %dest.to_base32(),
                            "request_lease_set: DatabaseLookup не отправлен"
                        );
                        self.lease_set_requests.complete(&dest);
                    }
                    Err(error) => {
                        warn!(
                            dest = %dest.to_base32(),
                            %error,
                            "request_lease_set: DatabaseLookup не собран"
                        );
                        self.lease_set_requests.complete(&dest);
                    }
                },
            }
        }
        Ok(out)
    }

    /// Собирает и заворачивает `DatabaseLookup` за `LeaseSet` для
    /// ближайшего ещё не опрошенного флудфилла.
    ///
    /// `LeaseSetDestination::SendLeaseSetRequest`
    /// (`Destination.cpp:918-970`): сначала выбираются свой входящий
    /// (для ответа) и исходящий туннели, затем флудфилл вносится в
    /// `excluded`, генерируются одноразовые `replyKey`/`replyTag`
    /// (`AddECIESx25519Key`), и `DatabaseLookup` уходит роутеру через
    /// свой исходящий туннель (`eDeliveryTypeRouter`).
    ///
    /// `Ok(None)` — отправить некуда: нет флудфилла, ECIES-ключа у
    /// него или установленных туннелей.
    fn send_lease_set_lookup(
        &mut self,
        dest: &IdentHash,
        now_ms: u64,
    ) -> Result<Option<Vec<TunnelTransmit>>> {
        let excluded: HashSet<IdentHash> = self
            .lease_set_requests
            .get(dest)
            .map_or_default(|request| request.excluded.clone());
        // `NetDb::GetClosestFloodfill(dest, excluded)` внутри переводит
        // адрес в суточный routing key (`NetDb.cpp:1322`, `:1338`);
        // публикация своего LS делает то же (`Destination.cpp:683`), так
        // что запрос идёт к тому же флудфиллу, у которого LS лежит.
        let routing_key = lease_set_routing_key(dest, now_ms / 1000);
        let Some(ri) = self
            .netdb
            .closest_floodfills_excluding(&routing_key, 1, &excluded)
            .into_iter()
            .next()
        else {
            debug!(dest = %dest.to_base32(), "send_lease_set_lookup: флудфиллов больше нет");
            return Ok(None);
        };
        let floodfill = *ri.ident_hash();
        let Some(floodfill_key) = ri.encryption_public_key() else {
            debug!(
                floodfill = %floodfill.to_base64(),
                "send_lease_set_lookup: у флудфилла нет ECIES-ключа"
            );
            self.lease_set_requests.mark_sent(dest, floodfill, now_ms);
            return Ok(None);
        };

        let Some(pool) = self.tunnel_pool.as_mut() else {
            return Ok(None);
        };
        let (Some(inbound), Some(outbound)) = (pool.next_inbound(None), pool.next_outbound(None))
        else {
            debug!("send_lease_set_lookup: нет установленных туннелей");
            return Ok(None);
        };
        let Some(inbound_lease) = pool.inbound_lease(inbound) else {
            return Ok(None);
        };

        // i2pd вставляет флудфилл в `excluded` до сборки сообщения —
        // он попадает в сам `DatabaseLookup`.
        self.lease_set_requests.mark_sent(dest, floodfill, now_ms);
        let excluded_now: Vec<IdentHash> = self
            .lease_set_requests
            .get(dest)
            .map_or_default(|request| request.excluded.iter().copied().collect());

        let mut reply_key = [0u8; 32];
        self.rng.fill(&mut reply_key);
        let reply_tag: u64 = self.rng.random();
        self.submit_garlic_reply_keys(&GarlicReplyKeys {
            key: reply_key,
            tag: reply_tag.to_le_bytes(),
        });

        let mut lookup = DatabaseLookup::new_lease_set(
            *dest,
            inbound_lease.gateway,
            Some(inbound_lease.tunnel_id),
            excluded_now,
        );
        lookup.encrypted_reply = Some(EncryptedReply {
            session_key: reply_key,
            tags: vec![reply_tag.to_le_bytes().to_vec()],
        });
        let message = I2npMessage::from_body(I2npBody::DatabaseLookup(lookup))?;
        let garlic = self.wrap_router_garlic(&message, &floodfill_key, now_ms / 1000)?;
        let block = TunnelMessageBlock {
            delivery: Delivery::Router { hash: floodfill },
            message: garlic.to_buffer()?,
        };
        let sent = match self.tunnel_pool.as_mut() {
            Some(pool) => pool.wrap_outbound_block(outbound, &block)?,
            None => Vec::new(),
        };
        if sent.is_empty() {
            return Ok(None);
        }
        debug!(
            dest = %dest.to_base32(),
            floodfill = %floodfill.to_base64(),
            reply_tunnel = inbound_lease.tunnel_id,
            "send_lease_set_lookup: DatabaseLookup отправлен"
        );
        Ok(Some(sent))
    }

    /// Начать поиск `RouterInfo` по `ident`.
    ///
    /// Возвращает `true`, если запрос зарегистрирован; `false` —
    /// если такой уже активен. Сама отправка — в
    /// [`Self::tick_netdb_requests`].
    ///
    /// Пока всегда `direct = true`: туннелей у нас нет, всё идёт
    /// через прямой NTCP2. Когда появятся туннели, сюда добавится
    /// параметр `prefer_tunnels`.
    pub fn request_router(&mut self, ident: IdentHash, now_ms: u64) -> bool {
        self.netdb_requests.new_request(ident, false, true, now_ms)
    }

    /// Начать exploratory-поиск (расширение netdb).
    ///
    /// Отличие от [`Self::request_router`]: ищем любые роутеры,
    /// не конкретный RI, и живёт такой запрос дольше.
    pub fn request_exploratory(&mut self, target: IdentHash, now_ms: u64) -> bool {
        self.netdb_requests.new_request(target, true, true, now_ms)
    }

    /// Обработать входящий `DatabaseSearchReply`.
    ///
    /// Пир, которому мы слали `DatabaseLookup`, вернул список
    /// известных ему роутеров. Записываем их в `excluded`, чтобы
    /// в следующей попытке спросить других, и заводим поиск
    /// `RouterInfo` для каждого неизвестного/устаревшего — иначе
    /// спросить новых флудфиллов будет не по чему
    /// (`NetDbRequests::RequestRouter`, `NetDbRequests.cpp:437-451`).
    ///
    /// # Errors
    ///
    /// См. [`Self::handle_database_search_reply`].
    pub fn process_database_search_reply(&mut self, payload: &[u8]) -> Result<()> {
        let reply = self.handle_database_search_reply(payload)?;
        self.netdb_requests.handle_search_reply(&reply);
        self.request_peers_from_search_reply(&reply);
        Ok(())
    }

    /// Заводит поиски `RouterInfo` по хешам из `DatabaseSearchReply`.
    ///
    /// Берём только те, которых нет в netDb или чей RI старше часа
    /// (`NetDbRequests::RequestRouter`, `NetDbRequests.cpp:437-451`).
    fn request_peers_from_search_reply(&mut self, reply: &DatabaseSearchReply) {
        let our_hash = *self.own_ident_hash();
        let now = now_ms();
        for hash in &reply.peer_hashes {
            if *hash == our_hash {
                continue;
            }
            let fresh = self
                .netdb
                .get(hash)
                .is_some_and(|ri| now < ri.body().timestamp.saturating_add(3_600_000));
            if fresh {
                continue;
            }
            if self.request_router(*hash, now) {
                debug!(
                    peer = %hash.to_base64(),
                    "process_database_search_reply: спрашиваем RouterInfo"
                );
            }
        }
    }

    /// Пометить поиск RI завершённым — вызывается из
    /// [`Self::handle_database_store`] при получении валидного RI
    /// с нужным `IdentHash`.
    ///
    /// Возвращает `true`, если был активный запрос по этому хэшу.
    pub fn complete_lookup(&mut self, ident: &IdentHash) -> bool {
        self.netdb_requests.complete(ident)
    }

    /// Прокрутить тайминги всех активных поисков, вернуть действия
    /// для отправки.
    ///
    /// Caller (обычно транспортный слой) сам решает, как доставить
    /// [`SendAction::message`] до [`SendAction::to`]: сейчас —
    /// через [`crate::ntcp2_pool::Ntcp2Pool::send_to`], в будущем —
    /// через туннели.
    ///
    /// Вызывать периодически (в i2pd — раз в 400–700 мс,
    /// `MANAGE_REQUESTS_INTERVAL`).
    #[must_use]
    pub fn tick_netdb_requests(&mut self, now_ms: u64) -> Vec<SendAction> {
        let our_hash = *self.own_ident_hash();
        // Замыкание читает `&self.netdb`, `tick` берёт `&mut self.netdb_requests`.
        // Разделяем поля вручную, чтобы борроучекер пропустил.
        let netdb = &self.netdb;
        self.netdb_requests
            .tick(&our_hash, now_ms, |target, excluded, our| {
                // Как i2pd `NetDbRequests::SendNextRequest`: выбираем
                // только floodfill'ы (`netdb.GetClosestFloodfill`).
                // Не-флудфиллов не спрашиваем: если флудфиллов ещё нет,
                // это задача reseed/bootstrap, а не смена семантики
                // поиска (`notes/todo`, 29.1).
                let candidates = netdb.closest_floodfills(target, 8);
                for ri in candidates {
                    let h = ri.ident_hash();
                    if h != our && !excluded.contains(h) {
                        return Some(*h);
                    }
                }
                None
            })
    }

    /// Разбирает payload `DatabaseLookup`.
    ///
    /// Возвращает разобранную структуру; решение о том, что и куда
    /// отвечать — задача вызывающего кода. У нас пока нет туннельного
    /// слоя, чтобы доставить ответ; когда появится (шаг 3b), здесь
    /// будет логика «посмотреть в netdb, если есть — ответить
    /// `DatabaseStore`, если нет — `DatabaseSearchReply` с ближайшими
    /// floodfill'ами».
    ///
    /// # Errors
    ///
    /// См. [`DatabaseLookup::from_buffer`].
    pub fn handle_database_lookup(&self, payload: &[u8]) -> Result<DatabaseLookup> {
        DatabaseLookup::from_buffer(payload)
    }

    /// Разбирает payload `DatabaseSearchReply`.
    ///
    /// Аналогично: разбираем и возвращаем; логика «попросить у
    /// указанных роутеров RI» — в слое запросов (шаг 3a-4).
    ///
    /// # Errors
    ///
    /// См. [`DatabaseSearchReply::from_buffer`].
    pub fn handle_database_search_reply(&self, payload: &[u8]) -> Result<DatabaseSearchReply> {
        DatabaseSearchReply::from_buffer(payload)
    }

    /// Сколько хешей класть в `DatabaseSearchReply`.
    ///
    /// i2pd использует `3` и в `GetClosestFloodfills`, и в
    /// `GetExploratoryNonFloodfill`. Не выдумываем.
    const LOOKUP_REPLY_PEER_COUNT: usize = 3;

    /// За сколько минут до полуночи `Flood` дублирует `RouterInfo` на
    /// завтрашние флудфиллы (`NETDB_NEXT_DAY_ROUTER_INFO_THRESHOLD`).
    pub const NETDB_NEXT_DAY_ROUTER_INFO_THRESHOLD_MIN: u64 = 45;

    /// То же для `LeaseSet` (`NETDB_NEXT_DAY_LEASESET_THRESHOLD`).
    pub const NETDB_NEXT_DAY_LEASESET_THRESHOLD_MIN: u64 = 10;

    /// Собирает ответ на `DatabaseLookup`.
    ///
    /// Не ходит по сети и не пишет в netdb — чистая функция от
    /// состояния. Вызывающий сам решает, куда деть `I2npMessage`.
    ///
    /// Соответствует `NetDb::HandleDatabaseLookupMsg` в части
    /// построения `replyMsg` (без части отправки), включая «молча
    /// игнорировать»: `None` — ответа не будет, ровно как i2pd
    /// возвращается без `replyMsg` для `Exploratory`/`LeaseSet`
    /// запросов к не-флудфиллу.
    ///
    /// # Errors
    ///
    /// - [`I2PError::Malformed`] — если не удалось собрать
    ///   `DatabaseStore` (RI больше 64 КБ, что для валидного RI
    ///   невозможно);
    /// - ошибки [`I2npMessage::from_body`].
    pub fn build_lookup_reply(&self, lookup: &DatabaseLookup) -> Result<Option<I2npMessage>> {
        let our_hash = *self.own_ident_hash();

        // Исключаем: то, что пир сам попросил исключить, плюс себя —
        // отвечать «спроси у меня же» бессмысленно.
        let mut excluded: HashSet<IdentHash> = lookup.excluded.iter().copied().collect();
        excluded.insert(our_hash);

        // Exploratory: пир ищет любые роутеры для расширения netdb.
        // Отдаём не-floodfill'ы, ближайшие к его ключу. Не-флудфиллу
        // i2pd на такой запрос не отвечает вообще.
        if lookup.lookup_type == LookupType::Exploratory {
            if !self.config.is_floodfill() {
                debug!(
                    key = %lookup.key.to_base32(),
                    "build_lookup_reply: exploratory-запрос к не-флудфиллу, игнорируем"
                );
                return Ok(None);
            }
            let hashes = self.exploratory_non_floodfills(&lookup.key, &excluded);
            let reply = DatabaseSearchReply::with_from(lookup.key, hashes, our_hash);
            return Ok(Some(I2npMessage::from_body(
                I2npBody::DatabaseSearchReply(reply),
            )?));
        }

        // RI-ветка (`RouterInfo` и `Normal`) — как i2pd: отвечаем
        // и не-флудфилл.
        //
        // Недостижимые RI не отдаём: i2pd рядом проверяет
        // `!router->IsUnreachable ()` (`NetDb.cpp:1018`), поэтому такой
        // запрос проваливается в LeaseSet-ветку и получает
        // `DatabaseSearchReply`. Признак считается по политике netDb:
        // нет валидных адресов / чужой `netId` / нет `router.version`.
        // Проверка по профилю пира (`NetDb.cpp:704`) пока не портирована
        // — профилей у нас нет.
        if matches!(
            lookup.lookup_type,
            LookupType::RouterInfo | LookupType::Normal
        ) && let Some(ri) = self.netdb.get(&lookup.key)
            && self.netdb.is_reachable(ri.as_ref())
        {
            let ri_bytes = ri.to_buffer()?;
            let ds = DatabaseStore::new_router_info(lookup.key, &ri_bytes, 0, None)?;
            return Ok(Some(I2npMessage::from_body(I2npBody::DatabaseStore(ds))?));
        }

        // LeaseSet-ветка (`LeaseSet` и `Normal`): только у флудфилла
        // есть что отдать. Явный `LeaseSet`-запрос к не-флудфиллу
        // i2pd молча дропает.
        if matches!(
            lookup.lookup_type,
            LookupType::LeaseSet | LookupType::Normal
        ) {
            if self.config.is_floodfill() {
                if let Some(entry) = self.lsdb.get(&lookup.key, now_ms()) {
                    let ds = DatabaseStore::new_lease_set_typed(
                        lookup.key,
                        entry.store_type(),
                        entry.bytes().to_vec(),
                    )?;
                    return Ok(Some(I2npMessage::from_body(I2npBody::DatabaseStore(ds))?));
                }
                debug!(
                    key = %lookup.key.to_base32(),
                    "build_lookup_reply: LeaseSet не найден, отдаём SearchReply"
                );
            } else if lookup.lookup_type == LookupType::LeaseSet {
                debug!(
                    key = %lookup.key.to_base32(),
                    "build_lookup_reply: LeaseSet-запрос к не-флудфиллу, игнорируем"
                );
                return Ok(None);
            }
        }

        // Ничего не нашли — ближайшие floodfill'ы.
        let hashes = self.closest_floodfills_for(&lookup.key, &excluded);
        let reply = DatabaseSearchReply::with_from(lookup.key, hashes, our_hash);
        Ok(Some(I2npMessage::from_body(
            I2npBody::DatabaseSearchReply(reply),
        )?))
    }

    /// Кому переслать обновление объекта `key` (i2pd `NetDb::Flood`).
    ///
    /// Возвращает до 3 ближайших флудфиллов к
    /// [`create_routing_key`] текущего дня, кроме себя и самого `key`.
    /// За 45 минут до полуночи для `RouterInfo` (и за 10 минут для
    /// `LeaseSet`) добавляет ещё до двух флудфиллов, ближайших к
    /// завтрашнему routing key, — чтобы объект пережил смену суток
    /// (`NetDb.cpp:1127-1164`). Совпавшие с текущими пропускаются.
    ///
    /// Пустой список — сеть из одного роутера (наш случай в локальном
    /// тесте).
    ///
    /// Суточная часть зависит от текущего времени; для тестов есть
    /// [`Self::database_store_flood_targets_at`].
    #[must_use]
    pub fn database_store_flood_targets(
        &self,
        key: &IdentHash,
        store_type: StoreType,
    ) -> Vec<IdentHash> {
        self.database_store_flood_targets_at(key, store_type, now_s())
    }

    /// [`Self::database_store_flood_targets`] с явным временем.
    ///
    /// `now_s` — unix-время в секундах; порог «скоро полночь» считается
    /// по UTC-минутам, как `GetMinutesSinceEpoch` в i2pd.
    #[must_use]
    pub fn database_store_flood_targets_at(
        &self,
        key: &IdentHash,
        store_type: StoreType,
        now_s: u64,
    ) -> Vec<IdentHash> {
        let our_hash = *self.own_ident_hash();
        let mut excluded = HashSet::with_capacity(2);
        excluded.insert(our_hash);
        excluded.insert(*key);

        // Три ближайших к ключу текущего дня (`Flood`, первый цикл).
        let current_key = create_routing_key(key, &date_string(now_s));
        let mut targets: Vec<IdentHash> = self
            .netdb
            .closest_floodfills_excluding(&current_key, Self::LOOKUP_REPLY_PEER_COUNT, &excluded)
            .into_iter()
            .map(|ri| *ri.ident_hash())
            .collect();

        // i2pd `HandleDatabaseStoreMsg` (`NetDb.cpp:939-940`): для RI
        // порог 45 минут, для любого LeaseSet — 10. За порогом
        // `andNextDay=false`.
        let threshold_min = if store_type == StoreType::RouterInfo {
            Self::NETDB_NEXT_DAY_ROUTER_INFO_THRESHOLD_MIN
        } else {
            Self::NETDB_NEXT_DAY_LEASESET_THRESHOLD_MIN
        };
        let minutes_since_midnight = (now_s % 86_400) / 60;
        let minutes_before_midnight = 24 * 60 - minutes_since_midnight;
        if minutes_before_midnight < threshold_min {
            let next_key = create_routing_key(key, &date_string(now_s.saturating_add(86_400)));
            // Второй цикл `Flood` тоже исключает только себя и `key`,
            // а совпавших с текущими адресатами просто не шлёт.
            for ri in self
                .netdb
                .closest_floodfills_excluding(&next_key, 2, &excluded)
            {
                let hash = *ri.ident_hash();
                if !targets.contains(&hash) {
                    targets.push(hash);
                }
            }
        }
        targets
    }

    /// Полный цикл обработки входящего `DatabaseLookup`.
    ///
    /// `payload` — байты после I2NP-заголовка (то, что даёт
    /// [`I2npMessage::payload`]).
    ///
    /// Возвращает `Some(reply)` — готовый `I2npMessage` для отправки
    /// отправителю; `None` — если по какой-то причине отвечать не
    /// нужно (сейчас такого нет, но API оставляем расширяемым).
    ///
    /// # Errors
    ///
    /// - ошибки [`Self::handle_database_lookup`];
    /// - ошибки [`Self::build_lookup_reply`].
    pub fn process_database_lookup(&mut self, payload: &[u8]) -> Result<Option<I2npMessage>> {
        let lookup = self.handle_database_lookup(payload)?;
        self.build_lookup_reply(&lookup)
    }

    // --- приватные хелперы -----------------------------------------------

    /// Ближайшие floodfill'ы к `target`, кроме `excluded`.
    ///
    /// Обёртка над [`NetDb::closest_floodfills`] с фильтром
    /// исключений — так же, как i2pd делает в
    /// `NetDb::HandleDatabaseLookupMsg`.
    fn closest_floodfills_for(
        &self,
        target: &IdentHash,
        excluded: &HashSet<IdentHash>,
    ) -> Vec<IdentHash> {
        self.netdb
            .closest_floodfills(target, Self::LOOKUP_REPLY_PEER_COUNT)
            .into_iter()
            .filter(|ri| !excluded.contains(ri.ident_hash()))
            .map(|ri| *ri.ident_hash())
            .collect()
    }

    /// Ближайшие **не**-floodfill'ы к `target`, кроме `excluded`.
    ///
    /// Порт `NetDb::GetExploratoryNonFloodfill` (`NetDb.cpp:1362`):
    /// netdb держит кэш выборки на 82 с, а расстояние считает до
    /// суточного routing key ([`create_routing_key`]), а не до
    /// сырого `target`. См.
    /// [`NetDb::exploratory_non_floodfills`].
    ///
    /// Недостижимые RI в ответ не попадают: отдавать пиру хеш роутера,
    /// до которого нельзя достучаться, бессмысленно (в i2pd
    /// `m_ExploratorySelection` тоже наполняется только из
    /// `m_RouterInfos`, прошедших проверку при вставке).
    fn exploratory_non_floodfills(
        &self,
        target: &IdentHash,
        excluded: &HashSet<IdentHash>,
    ) -> Vec<IdentHash> {
        // `NetDb.cpp:1383`: при плохой доле успеха в выборку попадают
        // только роутеры с «реальной» историей. Условие про uptime
        // здесь, в отличие от `GetRandomRouter`, i2pd не проверяет.
        let check_is_real =
            self.tunnel_creation_success_rate() < NETDB_TUNNEL_CREATION_RATE_THRESHOLD;
        self.netdb.exploratory_non_floodfills_at_with_rate(
            target,
            Self::LOOKUP_REPLY_PEER_COUNT,
            excluded,
            crate::timestamp::now_ms(),
            check_is_real,
        )
    }
}

impl std::fmt::Debug for RouterContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouterContext")
            .field("own_ident_hash", self.own_ident_hash())
            .field("netdb_size", &self.netdb.len())
            .field("ecies_sessions", &self.ecies.session_count())
            .finish_non_exhaustive()
    }
}

/// Приёмник RI из reseed'а (`netdb.AddRouterInfo`, `NetDb.cpp:306-348`).
impl crate::reseed::ReseedTarget for RouterContext {
    fn add_router_info(&mut self, bytes: &[u8], now_ms: u64) -> bool {
        self.add_reseeded_router_info(bytes, now_ms)
    }

    fn router_timestamps(&self) -> Vec<u64> {
        self.netdb
            .iter()
            .map(|(_, ri)| ri.body().timestamp)
            .collect()
    }

    fn floodfill_count(&self) -> usize {
        self.netdb.floodfills().count()
    }

    fn clear_router_infos(&mut self) {
        self.netdb.clear();
    }
}

/// Текущее время в миллисекундах since epoch.
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
/// Форматирует первые 8 байт ключа/хеша в hex-строку для логов.
///
/// Отдельная функция, а не inline-замыкание, потому что `format_args!`
/// в `tracing` не умеет вызывать методы на `[u8; 32]` через `%`
/// (нет `Display`). Возврат `String` — аллокация только на
/// время лога, что нормально: `tracing` при выключенном уровне
/// не вызовет её, потому что аргументы `trace!` вычисляются
/// лениво.
#[must_use]
fn hex8(bytes: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(16);
    for b in &bytes[..8] {
        // Запись в String не может провалиться; игнорируем результат.
        let _ = write!(s, "{b:02x}");
    }
    s
}
