//! Пул собственных туннелей: выбор хопов, построение, сроки жизни и
//! пересоздание.
//!
//! Соответствует `TunnelPool` из `TunnelPool.cpp`/`TunnelPool.h`. Модуль
//! сознательно не трогает транспорт и garlic: он только **планирует** и
//! хранит состояние, а наружу отдаёт [`TunnelBuildRequest`] — готовое
//! I2NP-сообщение `ShortTunnelBuild` плюс ident первого хопа. Отправить
//! его должен вызывающий (роутер), он же приносит обратно ответ через
//! [`TunnelPool::handle_reply`].
//!
//! ## Что повторяет i2pd
//!
//! - конфигурацию (`TunnelPool::TunnelPool`): число хопов, число
//!   туннелей, `variance` и его клампы (`ClampVariance`);
//! - выбор пути (`SelectPeers`/`StandardSelectPeers`/`SelectExplicitPeers`)
//!   через шов [`TunnelPeerSelector`];
//! - создание не более [`TUNNEL_POOL_MAX_NUM_BUILD_REQUESTS`] туннелей
//!   каждого направления за тик (`CreateTunnels`);
//! - связывание исходящего туннеля с уже установленным входящим
//!   (`CreateOutboundTunnel`: reply идёт на `first_hop_tunnel_id` и
//!   `next_ident_hash` входящего, то есть на его IBGW);
//! - сроки: `TUNNEL_EXPIRATION_TIMEOUT` (660 с), `TUNNEL_EXPIRATION_THRESHOLD`
//!   (60 с), `TUNNEL_RECREATION_THRESHOLD` (90 с), `TUNNEL_CREATION_TIMEOUT`
//!   (30 с), `TUNNEL_POOL_TUNNEL_CREATED_RECENTLY_INTERVAL` (120 с);
//! - пересоздание по тому же пути с сохранением числа записей build
//!   (`RecreateInboundTunnel`/`RecreateOutboundTunnel` +
//!   `SetNumRecords`, см. итерацию 14).
//!
//! ## Чего здесь нет
//!
//! - `TunnelTest` (нужен `TunnelTest` I2NP и garlic-destination),
//!   `ProcessGarlicMessage`/`ProcessDeliveryStatus`;
//! - latency/`IsSlow` и фильтрация дальнего конца по транспортам —
//!   соответствующие поля [`TunnelReplyOutcome`] и выбор в i2pd
//!   завязаны на профили роутеров, которых у нас пока нет;
//!   реальный выбор хопов из netDb — в
//!   [`crate::tunnel_peer_selector::NetDbPeerSelector`];
//! - нулевых туннелей (`ZeroHopsTunnelConfig`): сейчас `hops == 0`
//!   просто не создаёт туннель;
//! - отправки build-запроса **через** исходящий туннель: i2pd
//!   заворачивает его в garlic, если есть свободный outbound; мы
//!   возвращаем запрос для прямой отправки первому хопу. `// TODO(tunnels)`.
//!
//! ## Реестр и ключи
//!
//! Туннели нумеруются [`TunnelKey`] (направление + монотонный id).
//! Ответы сопоставляются по `reply_msg_id` из записи последнего хопа —
//! так же, как `Tunnels::GetPendingInboundTunnel/GetPendingOutboundTunnel`
//! в i2pd. Коллизия случайных id теоретически возможна; берётся первый
//! ожидающий туннель (как и в i2pd, где map хранит один указатель на id).

use rand::{Rng, rngs::StdRng};
use tracing::{debug, trace, warn};

use crate::error::{I2PError, Result};
use crate::i2np_message::I2npMessage;
use crate::inbound_tunnel::InboundTunnel;
use crate::outbound_tunnel::OutboundTunnel;
use crate::short_tunnel_build::ShortTunnelBuildBody;
use crate::tag::IdentHash;
use crate::tunnel_build_crypto::GarlicReplyKeys;
use crate::tunnel_build_record::NUM_TUNNEL_BUILD_RECORDS;
use crate::tunnel_config::{TunnelConfig, TunnelHopConfig};
use crate::tunnel_fragments::TunnelMessageBlock;
use crate::tunnel_messages::TunnelDataBody;
use crate::tunnel_participating::build_request_message;
use crate::tunnel_reassembly::FragmentReassembler;

/// Период управления пулом в i2pd (`TUNNEL_POOL_MANAGE_INTERVAL`).
pub const TUNNEL_POOL_MANAGE_INTERVAL: u64 = 10;
/// «Туннель только что создан» — окно, пока не считаем pool мёртвым.
pub const TUNNEL_POOL_TUNNEL_CREATED_RECENTLY_INTERVAL: u64 = 120;
/// Максимум входящих туннелей в пуле.
pub const TUNNEL_POOL_MAX_INBOUND_TUNNELS_QUANTITY: usize = 16;
/// Максимум исходящих туннелей в пуле.
pub const TUNNEL_POOL_MAX_OUTBOUND_TUNNELS_QUANTITY: usize = 16;
/// Сколько build-запросов пул отправляет за один тик на направление.
pub const TUNNEL_POOL_MAX_NUM_BUILD_REQUESTS: usize = 3;

/// Туннель живёт 11 минут (`TUNNEL_EXPIRATION_TIMEOUT`).
pub const TUNNEL_EXPIRATION_TIMEOUT: u64 = 660;
/// За минуту до истечения туннель помечается `Expiring`
/// (`TUNNEL_EXPIRATION_THRESHOLD`).
pub const TUNNEL_EXPIRATION_THRESHOLD: u64 = 60;
/// За 1.5 минуты до истечения туннель пора пересоздавать
/// (`TUNNEL_RECREATION_THRESHOLD`).
pub const TUNNEL_RECREATION_THRESHOLD: u64 = 90;
/// Незавершённое построение бросается через 30 секунд
/// (`TUNNEL_CREATION_TIMEOUT`).
pub const TUNNEL_CREATION_TIMEOUT: u64 = 30;

/// Направление туннеля.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TunnelDirection {
    /// Входящий: хопы добавляют слои, мы снимаем.
    Inbound,
    /// Исходящий: мы накладываем слои, хопы снимают.
    Outbound,
}

/// Идентификатор туннеля в пуле.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TunnelKey {
    /// Направление (по нему выбирается реестр).
    pub direction: TunnelDirection,
    /// Монотонный номер внутри пула.
    pub id: u64,
}

impl TunnelKey {
    /// Ключ нужного направления.
    #[must_use]
    pub const fn new(direction: TunnelDirection, id: u64) -> Self {
        Self { direction, id }
    }
}

/// Состояние туннеля в пуле.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelState {
    /// Build-запрос отправлен, ответа ещё нет.
    Pending,
    /// Все хопы приняли туннель.
    Established,
    /// Построение не удалось (отказ или битый ответ).
    Failed,
    /// До истечения меньше [`TUNNEL_EXPIRATION_THRESHOLD`].
    Expiring,
}

impl TunnelState {
    /// Туннель можно использовать как established.
    ///
    /// В i2pd `Tunnel::IsEstablished` возвращает `true` и для
    /// `eTunnelStateExpiring` (`Tunnel.cpp:270-274`).
    #[must_use]
    pub const fn is_established(self) -> bool {
        matches!(self, Self::Established | Self::Expiring)
    }
}

/// Роутер, пригодный в хоп: ident и статический X25519-ключ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterPeer {
    /// Ident роутера.
    pub ident: IdentHash,
    /// Его encryption public key (первые 32 байта, ECIES-X25519).
    pub encryption_public: [u8; 32],
}

/// Запрос на выбор следующего хопа.
#[derive(Debug, Clone, Copy)]
pub struct HopRequest<'a> {
    /// Предыдущий выбранный хоп (`None` — мы сами).
    pub prev: Option<&'a IdentHash>,
    /// Уже выбранные хопы этого пути (чтобы не повторяться).
    pub used: &'a [IdentHash],
    /// Хоп последний в туннеле (endpoint).
    pub endpoint: bool,
    /// Путь строится для входящего туннеля.
    pub inbound: bool,
}

/// Источник хопов для пула.
///
/// Шов отделяет пул от `NetDb`: в i2pd роль играет
/// `SelectNextHop` → `netdb.GetRandomRouter(...)`, у нас её реализует
/// [`crate::tunnel_peer_selector::NetDbPeerSelector`] (для роутера) и
/// детерминированная подделка в тестах.
pub trait TunnelPeerSelector {
    /// Выбирает следующего хопа. `None` — подходящих нет.
    fn select_hop(&self, request: HopRequest<'_>, rng: &mut dyn Rng) -> Option<RouterPeer>;

    /// Находит роутера по ident (для explicit peers и пересоздания).
    fn find_peer(&self, ident: &IdentHash) -> Option<RouterPeer>;
}

/// Конфигурация пула.
///
/// Числа клампятся как в конструкторе `TunnelPool`
/// (`TunnelPool.cpp:38-57`): хопы не больше
/// [`NUM_TUNNEL_BUILD_RECORDS`], туннели — не больше 16,
/// `variance` не выводит число хопов за `1..=8`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelPoolConfig {
    inbound_hops: usize,
    outbound_hops: usize,
    inbound_count: usize,
    outbound_count: usize,
    inbound_variance: i32,
    outbound_variance: i32,
    explicit_peers: Vec<IdentHash>,
    high_bandwidth: bool,
}

impl TunnelPoolConfig {
    /// Создаёт конфигурацию с клампами i2pd.
    #[must_use]
    pub fn new(
        inbound_hops: usize,
        outbound_hops: usize,
        inbound_count: usize,
        outbound_count: usize,
        inbound_variance: i32,
        outbound_variance: i32,
    ) -> Self {
        let mut config = Self {
            inbound_hops: inbound_hops.min(NUM_TUNNEL_BUILD_RECORDS),
            outbound_hops: outbound_hops.min(NUM_TUNNEL_BUILD_RECORDS),
            inbound_count: inbound_count.min(TUNNEL_POOL_MAX_INBOUND_TUNNELS_QUANTITY),
            outbound_count: outbound_count.min(TUNNEL_POOL_MAX_OUTBOUND_TUNNELS_QUANTITY),
            inbound_variance,
            outbound_variance,
            explicit_peers: Vec::new(),
            high_bandwidth: false,
        };
        config.clamp_variance();
        config
    }

    /// Явные хопы (в порядке `SelectExplicitPeers`).
    ///
    /// Непустой список укорачивает оба пути до его длины и оставляет
    /// по одному туннелю на направление (`TunnelPool.cpp:74-90`).
    pub fn set_explicit_peers(&mut self, peers: Vec<IdentHash>) {
        if !peers.is_empty() {
            let size = peers.len();
            self.inbound_hops = self.inbound_hops.min(size);
            self.outbound_hops = self.outbound_hops.min(size);
            self.inbound_count = 1;
            self.outbound_count = 1;
        }
        self.explicit_peers = peers;
    }

    /// Явные хопы.
    #[must_use]
    pub fn explicit_peers(&self) -> &[IdentHash] {
        &self.explicit_peers
    }

    /// Пул high-bandwidth (`TunnelPool::m_IsHighBandwidth`).
    ///
    /// Влияет только на выбор хопов: требует caps `O`/`P`/`X` и
    /// версию не ниже `NETDB_MIN_HIGH_BANDWIDTH_VERSION`.
    pub const fn set_high_bandwidth(&mut self, high_bandwidth: bool) {
        self.high_bandwidth = high_bandwidth;
    }

    /// Пул high-bandwidth?
    #[must_use]
    pub const fn high_bandwidth(&self) -> bool {
        self.high_bandwidth
    }

    /// Хопов у входящего туннеля (без variance).
    #[must_use]
    pub const fn inbound_hops(&self) -> usize {
        self.inbound_hops
    }

    /// Хопов у исходящего туннеля (без variance).
    #[must_use]
    pub const fn outbound_hops(&self) -> usize {
        self.outbound_hops
    }

    /// Сколько входящих туннелей держать.
    #[must_use]
    pub const fn inbound_count(&self) -> usize {
        self.inbound_count
    }

    /// Сколько исходящих туннелей держать.
    #[must_use]
    pub const fn outbound_count(&self) -> usize {
        self.outbound_count
    }

    /// `variance` входящих.
    #[must_use]
    pub const fn inbound_variance(&self) -> i32 {
        self.inbound_variance
    }

    /// `variance` исходящих.
    #[must_use]
    pub const fn outbound_variance(&self) -> i32 {
        self.outbound_variance
    }

    /// `ClampVariance` из `TunnelPool.cpp:56-72`.
    fn clamp_variance(&mut self) {
        self.inbound_variance = clamp_one(self.inbound_hops, self.inbound_variance);
        self.outbound_variance = clamp_one(self.outbound_hops, self.outbound_variance);
    }

    /// Число хопов на этот раз: база плюс случайный `variance`.
    fn hop_count(&self, inbound: bool, rng: &mut dyn Rng) -> usize {
        let (base, variance) = if inbound {
            (self.inbound_hops, self.inbound_variance)
        } else {
            (self.outbound_hops, self.outbound_variance)
        };
        if variance == 0 {
            return base;
        }
        let span = variance.unsigned_abs();
        let offset = usize::try_from(rng.next_u32() % (span + 1)).unwrap_or(0);
        if variance < 0 {
            base - offset
        } else {
            base + offset
        }
    }
}

/// Кламп одного `variance` по правилам i2pd.
fn clamp_one(hops: usize, variance: i32) -> i32 {
    let hops_i = i32::try_from(hops).unwrap_or(i32::MAX);
    if variance < 0 && hops_i + variance <= 0 {
        return if hops == 0 { 0 } else { -hops_i + 1 };
    }
    let standard = i32::try_from(NUM_TUNNEL_BUILD_RECORDS).unwrap_or(i32::MAX);
    if variance > 0 && hops_i + variance > standard {
        return if hops_i < standard {
            standard - hops_i
        } else {
            0
        };
    }
    variance
}

/// Готовый build-запрос для отправки первому хопу.
#[derive(Debug)]
pub struct TunnelBuildRequest {
    /// Какой туннель строится.
    pub key: TunnelKey,
    /// `reply_msg_id`, по которому вернётся ответ.
    pub reply_msg_id: u32,
    /// Кому отправлять (первый хоп).
    pub first_hop: IdentHash,
    /// I2NP `ShortTunnelBuild`.
    pub message: I2npMessage,
    /// Ключ и тег одноразового garlic'а, в который endpoint завернёт
    /// ответ (`Tunnel::Build` → `SubmitECIESx25519Key`,
    /// `Tunnel.cpp:133-146`). `None` — ответ придёт напрямую (нет
    /// reply-туннеля или IBGW совпал с endpoint'ом).
    pub garlic: Option<GarlicReplyKeys>,
}

/// Результат [`TunnelPool::manage`].
#[derive(Debug, Default)]
pub struct TunnelManageResult {
    /// Истёкшие/проваленные туннели (уже удалены из пула).
    pub expired: Vec<TunnelKey>,
    /// Что нужно отправить в этом тике.
    pub builds: Vec<TunnelBuildRequest>,
}

/// Итог разбора ответа на build-запрос.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelReplyOutcome {
    /// Туннель принят всеми хопами.
    Established(TunnelKey),
    /// Хотя бы один хоп отказал (или ответ битый).
    Failed(TunnelKey),
    /// Такого `reply_msg_id` пул не ждёт.
    Unknown,
}

/// Лиз для `LeaseSet`: куда слать, чтобы попасть во входящий туннель.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InboundLease {
    /// IBGW — первый хоп входящего туннеля.
    pub gateway: IdentHash,
    /// Tunnel ID, на котором IBGW принимает (`first_hop_tunnel_id`).
    pub tunnel_id: u32,
}

#[derive(Debug)]
struct PooledInbound {
    key: TunnelKey,
    tunnel: InboundTunnel,
    hop_publics: Vec<[u8; 32]>,
    reply_msg_id: u32,
    created_at: u64,
    state: TunnelState,
    recreated: bool,
    /// Сборка фрагментов входящего туннеля (`TunnelEndpoint` в i2pd).
    reassembler: FragmentReassembler,
}

#[derive(Debug)]
struct PooledOutbound {
    key: TunnelKey,
    tunnel: OutboundTunnel,
    hop_publics: Vec<[u8; 32]>,
    reply_msg_id: u32,
    created_at: u64,
    state: TunnelState,
    recreated: bool,
}

/// Пул собственных туннелей.
#[derive(Debug)]
pub struct TunnelPool {
    config: TunnelPoolConfig,
    our_ident: IdentHash,
    inbound: Vec<PooledInbound>,
    outbound: Vec<PooledOutbound>,
    next_id: u64,
    rng: StdRng,
    /// Когда снова строить/пересоздавать туннели
    /// (`TunnelPool::m_NextManageTime`). `0` — ещё не управляли.
    next_manage_at: u64,
}

impl TunnelPool {
    /// Создаёт пул.
    ///
    /// `rng` используется и для выбора путей, и для ключей сборки; в
    /// тестах удобно [`StdRng::seed_from_u64`].
    #[must_use]
    pub const fn new(config: TunnelPoolConfig, our_ident: IdentHash, rng: StdRng) -> Self {
        Self {
            config,
            our_ident,
            inbound: Vec::new(),
            outbound: Vec::new(),
            next_id: 0,
            rng,
            next_manage_at: 0,
        }
    }

    /// Конфигурация пула.
    #[must_use]
    pub const fn config(&self) -> &TunnelPoolConfig {
        &self.config
    }

    /// Собственный ident (создатель туннелей и получатель входящих).
    #[must_use]
    pub const fn our_ident(&self) -> &IdentHash {
        &self.our_ident
    }

    /// Туннель входящего направления.
    #[must_use]
    pub fn inbound(&self, key: TunnelKey) -> Option<&InboundTunnel> {
        self.inbound
            .iter()
            .find(|t| t.key == key)
            .map(|t| &t.tunnel)
    }

    /// Туннель исходящего направления.
    #[must_use]
    pub fn outbound(&self, key: TunnelKey) -> Option<&OutboundTunnel> {
        self.outbound
            .iter()
            .find(|t| t.key == key)
            .map(|t| &t.tunnel)
    }

    /// Состояние туннеля.
    #[must_use]
    pub fn state(&self, key: TunnelKey) -> Option<TunnelState> {
        match key.direction {
            TunnelDirection::Inbound => self.inbound.iter().find(|t| t.key == key).map(|t| t.state),
            TunnelDirection::Outbound => {
                self.outbound.iter().find(|t| t.key == key).map(|t| t.state)
            }
        }
    }

    /// Сколько входящих туннелей установлено.
    #[must_use]
    pub fn established_inbound_count(&self) -> usize {
        self.inbound
            .iter()
            .filter(|t| t.state.is_established())
            .count()
    }

    /// Сколько исходящих туннелей установлено.
    #[must_use]
    pub fn established_outbound_count(&self) -> usize {
        self.outbound
            .iter()
            .filter(|t| t.state.is_established())
            .count()
    }

    /// Лизы установленных входящих туннелей для `LeaseSet`.
    #[must_use]
    pub fn established_inbound_leases(&self) -> Vec<InboundLease> {
        self.inbound
            .iter()
            .filter(|t| t.state.is_established())
            .map(|t| InboundLease {
                gateway: *t.tunnel.config().next_ident_hash(),
                tunnel_id: t.tunnel.config().first_hop_tunnel_id(),
            })
            .collect()
    }

    /// Случайный установленный входящий туннель.
    #[must_use]
    pub fn next_inbound(&mut self, excluded: Option<TunnelKey>) -> Option<TunnelKey> {
        let keys = self
            .inbound
            .iter()
            .filter(|t| t.state.is_established())
            .map(|t| t.key)
            .collect::<Vec<_>>();
        pick_tunnel(&keys, excluded, &mut self.rng)
    }

    /// Случайный установленный исходящий туннель.
    #[must_use]
    pub fn next_outbound(&mut self, excluded: Option<TunnelKey>) -> Option<TunnelKey> {
        let keys = self
            .outbound
            .iter()
            .filter(|t| t.state.is_established())
            .map(|t| t.key)
            .collect::<Vec<_>>();
        pick_tunnel(&keys, excluded, &mut self.rng)
    }

    /// Принимает `TunnelData` своего входящего туннеля.
    ///
    /// `None` — туннеля с таким `tunnel_id` нет среди установленных.
    /// `Some(vec![])` — фрагменты ждут продолжения; иначе собранные
    /// блоки (у создателя входящего туннеля допустима только
    /// `Delivery::Local` — проверяет вызывающий).
    ///
    /// Соответствует `InboundTunnel::HandleTunnelDataMsg`
    /// (`Tunnel.cpp:294-311`): снимаем все слои
    /// [`InboundTunnel::decrypt`] и отдаём фрагменты сборщику. В i2pd
    /// такой `TunnelData` заодно помечает туннель живым; у нас
    /// установленным считается только получивший подтверждение
    /// построения.
    ///
    /// # Errors
    ///
    /// Ошибки расшифровки и разбора tunnel-сообщения.
    pub fn handle_tunnel_data(
        &mut self,
        msg: &TunnelDataBody,
        now_ms: u64,
    ) -> Result<Option<Vec<TunnelMessageBlock>>> {
        let Some(entry) = self
            .inbound
            .iter_mut()
            .find(|t| t.state.is_established() && t.tunnel.tunnel_id() == msg.tunnel_id)
        else {
            return Ok(None);
        };
        let plain = entry.tunnel.decrypt(msg)?;
        let blocks = entry.reassembler.accept(&plain, now_ms)?;
        trace!(
            tunnel_id = msg.tunnel_id,
            key = ?entry.key,
            messages = blocks.len(),
            partial = entry.reassembler.partial_len(),
            "tunnel pool: входящее tunnel-сообщение"
        );
        Ok(Some(blocks))
    }

    /// Создаёт недостающие туннели (не больше
    /// [`TUNNEL_POOL_MAX_NUM_BUILD_REQUESTS`] на направление).
    ///
    /// Сначала исходящие (как `CreateTunnels` в i2pd), затем входящие.
    /// Исходящему нужен установленный входящий туннель для reply-пути;
    /// если его нет, в этом тике создаются только входящие.
    pub fn create_tunnels(
        &mut self,
        now_secs: u64,
        selector: &dyn TunnelPeerSelector,
    ) -> Vec<TunnelBuildRequest> {
        let mut builds = Vec::new();
        let missing_out = self
            .config
            .outbound_count
            .saturating_sub(self.established_outbound_count())
            .min(TUNNEL_POOL_MAX_NUM_BUILD_REQUESTS);
        for _ in 0..missing_out {
            match self.create_outbound(now_secs, selector) {
                Some(request) => builds.push(request),
                None => break,
            }
        }

        let missing_in = self
            .config
            .inbound_count
            .saturating_sub(self.established_inbound_count())
            .min(TUNNEL_POOL_MAX_NUM_BUILD_REQUESTS);
        for _ in 0..missing_in {
            match self.create_inbound(now_secs, selector) {
                Some(request) => builds.push(request),
                None => break,
            }
        }
        builds
    }

    /// Разбирает пришедший ответ.
    ///
    /// Ответ адресуется по `reply_msg_id` (в i2pd — `msgID` сообщения
    /// `ShortTunnelBuild`/`ShortTunnelBuildReply`).
    ///
    /// # Errors
    ///
    /// Ошибки [`InboundTunnel::process_reply`]/
    /// [`OutboundTunnel::process_reply`]. Битый ответ не пробрасывается
    /// исключением: туннель помечается [`TunnelState::Failed`], а
    /// возвращается [`TunnelReplyOutcome::Failed`] — как
    /// `HandleTunnelBuildResponse == false` в i2pd.
    pub fn handle_reply(
        &mut self,
        reply_msg_id: u32,
        body: &mut ShortTunnelBuildBody,
    ) -> Result<TunnelReplyOutcome> {
        match self.handle_inbound_reply(reply_msg_id, body)? {
            TunnelReplyOutcome::Unknown => self.handle_outbound_reply(reply_msg_id, body),
            outcome => Ok(outcome),
        }
    }

    /// Ответ на build-запрос **входящего** туннеля.
    ///
    /// Так приходит `ShortTunnelBuild` от последнего хопа создателю:
    /// у входящего туннеля `is_endpoint` не выставлен, хоп пересылает
    /// тело дальше, а создатель находит ожидающий туннель по `msg_id`
    /// (`Tunnels::HandleShortTunnelBuildMsg`, `Tunnel.cpp:744-763`).
    ///
    /// # Errors
    ///
    /// Как у [`Self::handle_reply`].
    pub fn handle_inbound_reply(
        &mut self,
        reply_msg_id: u32,
        body: &mut ShortTunnelBuildBody,
    ) -> Result<TunnelReplyOutcome> {
        let Some(tunnel) = self
            .inbound
            .iter_mut()
            .find(|t| t.reply_msg_id == reply_msg_id && t.state == TunnelState::Pending)
        else {
            return Ok(TunnelReplyOutcome::Unknown);
        };
        Ok(finish_reply(
            &mut tunnel.state,
            tunnel.key,
            tunnel.tunnel.process_reply(body),
        ))
    }

    /// Ответ на build-запрос **исходящего** туннеля
    /// (`Tunnels::HandleTunnelBuildReplyMsg`).
    ///
    /// # Errors
    ///
    /// Как у [`Self::handle_reply`].
    pub fn handle_outbound_reply(
        &mut self,
        reply_msg_id: u32,
        body: &mut ShortTunnelBuildBody,
    ) -> Result<TunnelReplyOutcome> {
        let Some(tunnel) = self
            .outbound
            .iter_mut()
            .find(|t| t.reply_msg_id == reply_msg_id && t.state == TunnelState::Pending)
        else {
            return Ok(TunnelReplyOutcome::Unknown);
        };
        Ok(finish_reply(
            &mut tunnel.state,
            tunnel.key,
            tunnel.tunnel.process_reply(body),
        ))
    }

    /// Убирает проваленные и истёкшие туннели.
    ///
    /// Возвращает их ключи. Заодно помечает `Expiring` те, которым
    /// осталось меньше [`TUNNEL_EXPIRATION_THRESHOLD`].
    pub fn expire(&mut self, now_secs: u64) -> Vec<TunnelKey> {
        let mut expired = Vec::new();
        self.inbound.retain_mut(|t| {
            if is_dead(t.state, t.created_at, now_secs) {
                expired.push(t.key);
                false
            } else {
                mark_expiring(&mut t.state, t.created_at, now_secs);
                true
            }
        });
        self.outbound.retain_mut(|t| {
            if is_dead(t.state, t.created_at, now_secs) {
                expired.push(t.key);
                false
            } else {
                mark_expiring(&mut t.state, t.created_at, now_secs);
                true
            }
        });
        expired
    }

    /// Установленные туннели, которые пора пересоздать.
    ///
    /// Условие i2pd: `now + TUNNEL_RECREATION_THRESHOLD >
    /// created + TUNNEL_EXPIRATION_TIMEOUT`, туннель ещё не
    /// пересоздавался и число его хопов совпадает с текущей
    /// конфигурацией пула (`Tunnels::ManageInboundTunnels`).
    #[must_use]
    pub fn due_for_recreation(&self, now_secs: u64) -> Vec<TunnelKey> {
        let mut due = Vec::new();
        for t in &self.inbound {
            if t.state == TunnelState::Established
                && !t.recreated
                && t.tunnel.config().num_hops() == self.config.inbound_hops
                && recreation_due(t.created_at, now_secs)
            {
                due.push(t.key);
            }
        }
        for t in &self.outbound {
            if t.state == TunnelState::Established
                && !t.recreated
                && t.tunnel.config().num_hops() == self.config.outbound_hops
                && recreation_due(t.created_at, now_secs)
            {
                due.push(t.key);
            }
        }
        due
    }

    /// Пересоздаёт туннель по тому же пути.
    ///
    /// Старый туннель остаётся установленным до истечения, но больше не
    /// попадает в [`Self::due_for_recreation`] (`SetRecreated(true)` в
    /// `Tunnel::Recreate`). Число записей build сохраняется
    /// (`SetNumRecords` в `TunnelPool.cpp:798,869`).
    ///
    /// # Errors
    ///
    /// Ошибки [`TunnelConfig::set_num_records`] и сборки
    /// (`build_short_tunnel_request`).
    pub fn recreate(
        &mut self,
        key: TunnelKey,
        now_secs: u64,
    ) -> Result<Option<TunnelBuildRequest>> {
        match key.direction {
            TunnelDirection::Inbound => self.recreate_inbound(key, now_secs),
            TunnelDirection::Outbound => self.recreate_outbound(key, now_secs),
        }
    }

    /// Полный тик управления: истечение, пересоздание, добор
    /// недостающих туннелей.
    ///
    /// Порядок как в `Tunnels::ManageTunnels` + `TunnelPool::ManageTunnels`:
    /// сначала истечение, затем (не чаще раза в
    /// [`TUNNEL_POOL_MANAGE_INTERVAL`]) пересоздание «стареющих» и
    /// `CreateTunnels`.
    pub fn manage(
        &mut self,
        now_secs: u64,
        selector: &dyn TunnelPeerSelector,
    ) -> TunnelManageResult {
        let expired = self.expire(now_secs);
        let mut builds = Vec::new();
        // i2pd `TunnelPool::ManageTunnels` зовётся не каждый тик, а раз
        // в `TUNNEL_POOL_MANAGE_INTERVAL` (+ до половины интервала
        // сверху, `TunnelPool.cpp:481-494`). Иначе pending-туннели не
        // успевают построиться, и пул каждый тик просит новые.
        if self.manage_due(now_secs) {
            for key in self.due_for_recreation(now_secs) {
                match self.recreate(key, now_secs) {
                    Ok(Some(request)) => builds.push(request),
                    Ok(None) => {}
                    Err(error) => {
                        warn!(tunnel = ?key, %error, "tunnel pool: recreate failed");
                    }
                }
            }
            builds.extend(self.create_tunnels(now_secs, selector));
            self.next_manage_at = now_secs
                .saturating_add(TUNNEL_POOL_MANAGE_INTERVAL)
                .saturating_add(u64::from(self.rng.next_u32()) % (TUNNEL_POOL_MANAGE_INTERVAL / 2));
        }
        TunnelManageResult { expired, builds }
    }

    /// Пора ли строить/пересоздавать (`m_NextManageTime`).
    ///
    /// Условие с обратным интервалом — защита от перевода часов назад,
    /// как `ts + 2*TUNNEL_POOL_MANAGE_INTERVAL < m_NextManageTime`.
    const fn manage_due(&self, now_secs: u64) -> bool {
        self.next_manage_at == 0
            || now_secs > self.next_manage_at
            || now_secs.saturating_add(2 * TUNNEL_POOL_MANAGE_INTERVAL) < self.next_manage_at
    }

    fn create_inbound(
        &mut self,
        now_secs: u64,
        selector: &dyn TunnelPeerSelector,
    ) -> Option<TunnelBuildRequest> {
        let mut path = self.select_path(true, selector)?;
        path.reverse();
        let (idents, publics) = split_peers(&path);
        match self.build_inbound(&idents, publics, 0, now_secs) {
            Ok((request, pooled)) => {
                self.inbound.push(pooled);
                Some(request)
            }
            Err(error) => {
                warn!(%error, "tunnel pool: inbound build request failed");
                None
            }
        }
    }

    fn create_outbound(
        &mut self,
        now_secs: u64,
        selector: &dyn TunnelPeerSelector,
    ) -> Option<TunnelBuildRequest> {
        let path = self.select_path(false, selector)?;
        let (idents, publics) = split_peers(&path);
        match self.build_outbound(&idents, publics, 0, now_secs) {
            Ok(Some((request, pooled))) => {
                self.outbound.push(pooled);
                Some(request)
            }
            Ok(None) => None,
            Err(error) => {
                warn!(%error, "tunnel pool: outbound build request failed");
                None
            }
        }
    }

    fn recreate_inbound(
        &mut self,
        key: TunnelKey,
        now_secs: u64,
    ) -> Result<Option<TunnelBuildRequest>> {
        let Some(index) = self.inbound.iter().position(|t| t.key == key) else {
            return Ok(None);
        };
        if self.inbound[index].state != TunnelState::Established || self.inbound[index].recreated {
            return Ok(None);
        }
        let idents = hop_idents(self.inbound[index].tunnel.config());
        let publics = self.inbound[index].hop_publics.clone();
        let num_records = self.inbound[index].tunnel.config().num_records();
        self.inbound[index].recreated = true;
        let (request, pooled) = self.build_inbound(&idents, publics, num_records, now_secs)?;
        self.inbound.push(pooled);
        Ok(Some(request))
    }

    fn recreate_outbound(
        &mut self,
        key: TunnelKey,
        now_secs: u64,
    ) -> Result<Option<TunnelBuildRequest>> {
        let Some(index) = self.outbound.iter().position(|t| t.key == key) else {
            return Ok(None);
        };
        if self.outbound[index].state != TunnelState::Established || self.outbound[index].recreated
        {
            return Ok(None);
        }
        let idents = hop_idents(self.outbound[index].tunnel.config());
        let publics = self.outbound[index].hop_publics.clone();
        let num_records = self.outbound[index].tunnel.config().num_records();
        self.outbound[index].recreated = true;
        let Some((request, pooled)) =
            self.build_outbound(&idents, publics, num_records, now_secs)?
        else {
            return Ok(None);
        };
        self.outbound.push(pooled);
        Ok(Some(request))
    }

    fn build_inbound(
        &mut self,
        idents: &[IdentHash],
        publics: Vec<[u8; 32]>,
        num_records: usize,
        now_secs: u64,
    ) -> Result<(TunnelBuildRequest, PooledInbound)> {
        if idents.is_empty() {
            // TODO(tunnels): ZeroHopsInboundTunnel (i2pd допускает 0 хопов).
            return Err(I2PError::Malformed(
                "tunnel pool: inbound tunnel has no hops",
            ));
        }
        let mut config = TunnelConfig::inbound(idents, self.our_ident, &mut self.rng)?;
        if num_records != 0 {
            config.set_num_records(num_records)?;
        }
        let reply_msg_id = random_nonzero(&mut self.rng);
        let mut tunnel = InboundTunnel::new(config, publics.clone(), self.our_ident)?;
        let built = tunnel.build(reply_msg_id, minutes_since_epoch(now_secs), &mut self.rng)?;
        let message = build_request_message(reply_msg_id, &built.body)?;
        let first_hop = tunnel.config().first_hop().ident;
        let key = self.allocate_key(TunnelDirection::Inbound);
        let request = TunnelBuildRequest {
            key,
            reply_msg_id,
            first_hop,
            message,
            // У входящего ответ приходит `ShortTunnelBuild`-ом, garlic
            // не нужен (`Tunnel.cpp:744-763`).
            garlic: None,
        };
        let pooled = PooledInbound {
            key,
            tunnel,
            hop_publics: publics,
            reply_msg_id,
            created_at: now_secs,
            state: TunnelState::Pending,
            recreated: false,
            reassembler: FragmentReassembler::new(),
        };
        Ok((request, pooled))
    }

    fn build_outbound(
        &mut self,
        idents: &[IdentHash],
        publics: Vec<[u8; 32]>,
        num_records: usize,
        now_secs: u64,
    ) -> Result<Option<(TunnelBuildRequest, PooledOutbound)>> {
        if idents.is_empty() {
            // TODO(tunnels): ZeroHopsOutboundTunnel (i2pd допускает 0 хопов).
            return Ok(None);
        }
        let Some((reply_tunnel_id, reply_ident)) = self.reply_target() else {
            debug!("tunnel pool: no established inbound tunnel for outbound reply");
            return Ok(None);
        };
        let mut config =
            TunnelConfig::outbound(idents, reply_tunnel_id, reply_ident, &mut self.rng)?;
        if num_records != 0 {
            config.set_num_records(num_records)?;
        }
        let reply_msg_id = random_nonzero(&mut self.rng);
        let mut tunnel = OutboundTunnel::new(config, publics.clone(), self.our_ident)?;
        let built = tunnel.build(reply_msg_id, minutes_since_epoch(now_secs), &mut self.rng)?;
        // i2pd `Tunnel::Build` (`Tunnel.cpp:133-146`) регистрирует
        // garlic-ключ последнего хопа, только если reply-IBGW — не сам
        // endpoint; иначе ответ идёт локальным путём.
        let last = tunnel.config().last_hop();
        let garlic = built
            .hops
            .last()
            .and_then(|hop| hop.keys.garlic.clone())
            .filter(|_| last.ident != last.next_ident);
        let message = build_request_message(reply_msg_id, &built.body)?;
        let first_hop = tunnel.first_hop()?.ident;
        let key = self.allocate_key(TunnelDirection::Outbound);
        let request = TunnelBuildRequest {
            key,
            reply_msg_id,
            first_hop,
            message,
            garlic,
        };
        let pooled = PooledOutbound {
            key,
            tunnel,
            hop_publics: publics,
            reply_msg_id,
            created_at: now_secs,
            state: TunnelState::Pending,
            recreated: false,
        };
        Ok(Some((request, pooled)))
    }

    /// Reply-путь для нового исходящего: IBGW случайного установленного
    /// входящего (`GetNextTunnelID`/`GetNextIdentHash` в i2pd).
    fn reply_target(&mut self) -> Option<(u32, IdentHash)> {
        let established = self
            .inbound
            .iter()
            .filter(|t| t.state.is_established())
            .map(|t| t.key)
            .collect::<Vec<_>>();
        let key = pick_tunnel(&established, None, &mut self.rng)?;
        let tunnel = self.inbound.iter().find(|t| t.key == key)?;
        Some((
            tunnel.tunnel.config().first_hop_tunnel_id(),
            *tunnel.tunnel.config().next_ident_hash(),
        ))
    }

    fn select_path(
        &mut self,
        inbound: bool,
        selector: &dyn TunnelPeerSelector,
    ) -> Option<Vec<RouterPeer>> {
        if !self.config.explicit_peers.is_empty() {
            return self.select_explicit_path(inbound, selector);
        }
        let hops = self.config.hop_count(inbound, &mut self.rng);
        if hops == 0 {
            debug!("tunnel pool: zero hops are not supported yet");
            return None;
        }
        let mut peers = Vec::with_capacity(hops);
        let mut used = Vec::with_capacity(hops);
        let mut prev = self.our_ident;
        for index in 0..hops {
            let request = HopRequest {
                prev: Some(&prev),
                used: &used,
                endpoint: index + 1 == hops,
                inbound,
            };
            let peer = selector.select_hop(request, &mut self.rng)?;
            prev = peer.ident;
            used.push(peer.ident);
            peers.push(peer);
        }
        Some(peers)
    }

    fn select_explicit_path(
        &self,
        inbound: bool,
        selector: &dyn TunnelPeerSelector,
    ) -> Option<Vec<RouterPeer>> {
        let hops = if inbound {
            self.config.inbound_hops
        } else {
            self.config.outbound_hops
        };
        let mut peers = Vec::with_capacity(hops);
        for ident in self.config.explicit_peers.iter().take(hops) {
            peers.push(selector.find_peer(ident)?);
        }
        Some(peers)
    }

    const fn allocate_key(&mut self, direction: TunnelDirection) -> TunnelKey {
        let key = TunnelKey::new(direction, self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        key
    }
}

/// Ответ на build-запрос: установить или провалить туннель.
fn finish_reply(
    state: &mut TunnelState,
    key: TunnelKey,
    result: Result<crate::tunnel_build_message::BuildReplyResult>,
) -> TunnelReplyOutcome {
    match result {
        Ok(reply) if reply.is_established() => {
            *state = TunnelState::Established;
            TunnelReplyOutcome::Established(key)
        }
        Ok(_) => {
            *state = TunnelState::Failed;
            TunnelReplyOutcome::Failed(key)
        }
        Err(error) => {
            debug!(tunnel = ?key, %error, "tunnel pool: build reply rejected");
            *state = TunnelState::Failed;
            TunnelReplyOutcome::Failed(key)
        }
    }
}

fn split_peers(peers: &[RouterPeer]) -> (Vec<IdentHash>, Vec<[u8; 32]>) {
    let mut idents = Vec::with_capacity(peers.len());
    let mut publics = Vec::with_capacity(peers.len());
    for peer in peers {
        idents.push(peer.ident);
        publics.push(peer.encryption_public);
    }
    (idents, publics)
}

fn hop_idents(config: &TunnelConfig) -> Vec<IdentHash> {
    config
        .hops()
        .iter()
        .map(|hop: &TunnelHopConfig| hop.ident)
        .collect()
}

fn minutes_since_epoch(now_secs: u64) -> u32 {
    u32::try_from(now_secs / 60).unwrap_or(u32::MAX)
}

fn random_nonzero(rng: &mut dyn Rng) -> u32 {
    let value = rng.next_u32();
    if value == 0 { 1 } else { value }
}

fn pick_tunnel(
    keys: &[TunnelKey],
    excluded: Option<TunnelKey>,
    rng: &mut dyn Rng,
) -> Option<TunnelKey> {
    let candidates = keys
        .iter()
        .copied()
        .filter(|key| Some(*key) != excluded)
        .collect::<Vec<_>>();
    if candidates.is_empty() {
        // i2pd: если все установленные туннели — исключённый, отдаём его.
        return excluded.filter(|key| keys.contains(key));
    }
    let index = usize::try_from(rng.next_u32() % index_bound(candidates.len())).unwrap_or(0);
    candidates.get(index).copied()
}

fn index_bound(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX).max(1)
}

fn is_dead(state: TunnelState, created_at: u64, now_secs: u64) -> bool {
    if state == TunnelState::Failed {
        return true;
    }
    if state == TunnelState::Pending
        && (now_secs > created_at.saturating_add(TUNNEL_CREATION_TIMEOUT)
            || now_secs.saturating_add(TUNNEL_CREATION_TIMEOUT) < created_at)
    {
        return true;
    }
    now_secs > created_at.saturating_add(TUNNEL_EXPIRATION_TIMEOUT)
        || now_secs.saturating_add(TUNNEL_EXPIRATION_TIMEOUT) < created_at
}

fn mark_expiring(state: &mut TunnelState, created_at: u64, now_secs: u64) {
    if *state == TunnelState::Established
        && now_secs.saturating_add(TUNNEL_EXPIRATION_THRESHOLD)
            > created_at.saturating_add(TUNNEL_EXPIRATION_TIMEOUT)
    {
        *state = TunnelState::Expiring;
    }
}

const fn recreation_due(created_at: u64, now_secs: u64) -> bool {
    now_secs.saturating_add(TUNNEL_RECREATION_THRESHOLD)
        > created_at.saturating_add(TUNNEL_EXPIRATION_TIMEOUT)
}
