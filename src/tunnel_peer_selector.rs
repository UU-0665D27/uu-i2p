//! Выбор хопов туннеля из [`NetDb`].
//!
//! Реализует [`TunnelPeerSelector`] поверх netDb, повторяя
//! `TunnelPool::SelectNextHop` + `NetDb::GetRandomRouter`
//! (`TunnelPool.cpp:574-600`, `NetDb.cpp:1179-1260`). Пул сам по себе
//! остаётся без зависимости от netDb: он принимает шов, а роутер
//! передаёт сюда свой netDb и собственный RI.
//!
//! ## Что проверяется
//!
//! Условия совпадают с фильтром `GetRandomRouter`:
//!
//! - RI не наш (`router != compatibleWith`) и не в `used`;
//! - RI не hidden, достижим по правилам [`NetDb`] (`netId`, адреса,
//!   версия) и работает на ECIES-X25519;
//! - версия: не ниже `NETDB_MIN_ALLOWED_VERSION` (0.9.57); для
//!   high-bandwidth пула — не ниже `NETDB_MIN_HIGH_BANDWIDTH_VERSION`
//!   (0.9.62) и с caps `O`/`P`/`X`;
//! - загрузка не высокая (`RouterInfo::is_high_congestion`; для
//!   exploratory-пула средняя `D` допустима);
//! - достижимость в направлении пути: `IsReachableFrom` для
//!   `compatibleWith`, для входящего пути ещё и непустые
//!   `reachable_transports` кандидата;
//! - не «только NAT-to-NAT» с предыдущим хопом;
//! - endpoint — IPv4, а для входящего туннеля ещё и опубликованный
//!   (`IsPublished(true)`).
//!
//! `GetRandomRouter` в i2pd берёт случайный индекс и обходит соседей;
//! здесь кандидаты собираются целиком и выбирается случайный — при
//! равномерном `rng` распределение то же.
//!
//! ## Профили пиров
//!
//! Две проверки из i2pd подключены к [`NetDb`] (см.
//! [`crate::profiling::RouterProfile`]):
//!
//! - `checkIsReal` (`GetRandomRouter`/`GetHighBandwidthRandomRouter`,
//!   `NetDb.cpp:1182-1183,1227-1228`) — при низкой доле успешных сборок
//!   и uptime больше 10 минут остаются только роутеры с «реальной»
//!   историей. Флаг считает [`crate::RouterContext`] (у него есть доля и
//!   uptime) и передаёт через [`NetDbPeerSelector::with_check_real`];
//! - `IsBad` (`TunnelPool::SelectNextHop`, `TunnelPool.cpp:590`) —
//!   выбранный хоп отбрасывается, если профиль говорит, что он плохой.
//!   Как и в i2pd, попыток не больше
//!   [`TUNNEL_POOL_MAX_HOP_SELECTION_ATTEMPTS`] и «клиентский» путь с
//!   `checkIsReal` уступает фолбэку без него, если клиентских
//!   кандидатов не осталось (`tryClient`, `TunnelPool.cpp:577-600`).
//!
//! ## `PeerOrdering`: первые и последние хопы
//!
//! Как i2pd `GetRandomRouter`/`GetHighBandwidthRandomRouter`
//! (`NetDb.cpp:1187-1192`), селектор учитывает группы хопов из
//! [`PeerOrdering`]:
//!
//! - endpoint обязан быть «последним хопом» (бит `0x02` группы);
//! - не-endpoint не может быть последним хопом, если он IPv4
//!   (у v6 такого ограничения нет — проверка `router->IsV4 ()`).
//!
//! Группы живут в [`crate::tunnel_pool::TunnelPool`] (как
//! `m_InboundPeerOrdering`/`m_OutboundPeerOrdering`), потому что ключ
//! задаётся на пул и состояние переживает тики. На не-клиентском пути
//! (`tryClient == false`, то есть exploratory или fallback после
//! неудачного выбора) i2pd передаёт `peerOrdering = nullptr` — фильтр
//! по группам отключается.
//!
//! ## Чего нет
//!
//! - предпочтения уже подключённых пиров (`Transports::GetRandomPeer`,
//!   `StandardSelectPeers`): нет шва «подключённые сессии» у селектора.
//!   `// TODO(tunnels)`.

use crate::{
    IdentHash, NetDb,
    ident_metrics::PeerOrdering,
    netdb::{NETDB_MIN_ALLOWED_VERSION, NETDB_MIN_HIGH_BANDWIDTH_VERSION},
    router_info::FullRouterInfo,
    tunnel_pool::{HopRequest, RouterPeer, TCSR_START_VALUE, TunnelPeerSelector},
};
use std::sync::{Arc, Mutex};

/// Сколько раз `SelectNextHop` пробует выбрать хопа, прежде чем сдаться
/// (`TUNNEL_POOL_MAX_HOP_SELECTION_ATTEMPTS`, `TunnelPool.h:37`).
pub const TUNNEL_POOL_MAX_HOP_SELECTION_ATTEMPTS: usize = 3;

/// Селектор хопов поверх netDb.
#[derive(Debug, Clone)]
pub struct NetDbPeerSelector<'a> {
    netdb: &'a NetDb,
    own: Arc<FullRouterInfo>,
    now_ms: u64,
    now_s: u64,
    high_bandwidth: bool,
    exploratory: bool,
    /// `checkIsReal` из `GetRandomRouter`.
    check_is_real: bool,
    /// Точная доля успешных сборок для `IsBad`, проценты.
    ///
    /// По умолчанию — [`TCSR_START_VALUE`] в процентах: без пула i2pd
    /// тоже стартует с 10% (`Tunnel.h:60`).
    success_rate: f64,
    /// Группы хопов входящего пула (`m_InboundPeerOrdering`).
    ///
    /// `None` — как `peerOrdering = nullptr` в i2pd: фильтр по группам
    /// отключён.
    inbound_ordering: Option<Arc<Mutex<PeerOrdering>>>,
    /// Группы хопов исходящего пула (`m_OutboundPeerOrdering`).
    outbound_ordering: Option<Arc<Mutex<PeerOrdering>>>,
}

impl<'a> NetDbPeerSelector<'a> {
    /// Селектор для обычного клиентского пула.
    ///
    /// `now_ms` нужен для правила `IsHighCongestion`: высокая загрузка
    /// (`E`) действует 15 минут от timestamp'а RI.
    #[must_use]
    pub fn new(netdb: &'a NetDb, own: &FullRouterInfo, now_ms: u64) -> Self {
        Self {
            netdb,
            own: Arc::new(own.clone()),
            now_ms,
            now_s: now_ms / 1000,
            high_bandwidth: false,
            exploratory: false,
            check_is_real: false,
            success_rate: TCSR_START_VALUE * 100.0,
            inbound_ordering: None,
            outbound_ordering: None,
        }
    }

    /// Пул high-bandwidth (exploratory): хопы только с `O`/`P`/`X` и
    /// версией не ниже 0.9.62.
    #[must_use]
    pub const fn with_high_bandwidth(mut self, high_bandwidth: bool) -> Self {
        self.high_bandwidth = high_bandwidth;
        self
    }

    /// Exploratory-пул: средняя загрузка (`D`) не отбрасывается.
    #[must_use]
    pub const fn with_exploratory(mut self, exploratory: bool) -> Self {
        self.exploratory = exploratory;
        self
    }

    /// `checkIsReal`: отбрасывать роутеров без «реальной» истории.
    ///
    /// i2pd включает это при
    /// `GetPreciseTunnelCreationSuccessRate () <
    /// NETDB_TUNNEL_CREATION_RATE_THRESHOLD && uptime > 10 минут`, но
    /// только для клиентских туннелей (`clientTunnel`): exploratory-пул
    /// зовёт `GetRandomRouter` с `false`
    /// (`TunnelPool.cpp:582-585`), поэтому флаг для него не выставляется.
    #[must_use]
    pub const fn with_check_real(mut self, check_is_real: bool) -> Self {
        self.check_is_real = check_is_real;
        self
    }

    /// Точная доля успешных сборок туннелей, проценты
    /// (`GetPreciseTunnelCreationSuccessRate`).
    #[must_use]
    pub const fn with_success_rate(mut self, success_rate: f64) -> Self {
        self.success_rate = success_rate;
        self
    }

    /// Подключает группы хопов пула (`m_Inbound/OutboundPeerOrdering`).
    ///
    /// Селектор получает именно пул-овские [`PeerOrdering`]: i2pd
    /// создаёт их на пул и задаёт ключ опциями destination'а
    /// (`Destination.cpp:118-124`), поэтому группа роутера стабильна
    /// между тиками и не зависит от порядка создания селектора.
    #[must_use]
    pub fn with_peer_ordering(
        mut self,
        inbound: Arc<Mutex<PeerOrdering>>,
        outbound: Arc<Mutex<PeerOrdering>>,
    ) -> Self {
        self.inbound_ordering = Some(inbound);
        self.outbound_ordering = Some(outbound);
        self
    }

    /// Предыдущий хоп: собственный RI или запись из netDb.
    fn prev(&self, prev: Option<&IdentHash>) -> Option<Arc<FullRouterInfo>> {
        match prev {
            Some(ident) if ident == self.own.ident_hash() => Some(Arc::clone(&self.own)),
            Some(ident) => self.netdb.get(ident),
            None => Some(Arc::clone(&self.own)),
        }
    }

    /// Проходит ли кандидат фильтр `GetRandomRouter`.
    ///
    /// `check_is_real` — локальный `checkIsReal` конкретной попытки:
    /// клиентский путь проверяет `IsReal`, фолбэк без клиентских
    /// фильтров — нет.
    fn eligible(
        &self,
        candidate: &FullRouterInfo,
        prev: &FullRouterInfo,
        request: HopRequest<'_>,
        check_is_real: bool,
    ) -> bool {
        if candidate.ident_hash() == prev.ident_hash()
            || request.used.contains(candidate.ident_hash())
        {
            return false;
        }
        if !self.netdb.is_reachable(candidate)
            || candidate.body().is_hidden()
            || !candidate.is_ecies()
        {
            return false;
        }

        // `(!checkIsReal || router->GetProfile ()->IsReal ())`.
        if check_is_real
            && !self
                .netdb
                .profile_is_real(candidate.ident_hash(), self.now_s)
        {
            return false;
        }

        let version = candidate.body().version.unwrap_or(0);
        if self.high_bandwidth {
            if !candidate.body().caps.is_high_bandwidth()
                || version < NETDB_MIN_HIGH_BANDWIDTH_VERSION
            {
                return false;
            }
        } else if version < NETDB_MIN_ALLOWED_VERSION {
            return false;
        }

        if candidate
            .body()
            .is_high_congestion(!self.exploratory, self.now_ms)
        {
            return false;
        }

        // Направление пути: i2pd разворачивает проверку достижимости
        // для входящего туннеля (`NetDb.cpp:1193-1195`).
        if request.inbound {
            if !prev.body().is_reachable_from(candidate.body())
                || candidate.body().reachable_transports().is_empty()
            {
                return false;
            }
        } else if !candidate.body().is_reachable_from(prev.body()) {
            return false;
        }

        if candidate.body().is_nat2nat_only(prev.body()) {
            return false;
        }

        if request.endpoint
            && !(candidate.body().is_v4()
                && (!request.inbound || candidate.body().is_published(true)))
        {
            return false;
        }

        true
    }

    fn peer(ri: &FullRouterInfo) -> Option<RouterPeer> {
        Some(RouterPeer {
            ident: *ri.ident_hash(),
            encryption_public: ri.encryption_public_key()?,
        })
    }
}

impl TunnelPeerSelector for NetDbPeerSelector<'_> {
    fn select_hop(&self, request: HopRequest<'_>, rng: &mut dyn rand::Rng) -> Option<RouterPeer> {
        let prev = self.prev(request.prev)?;
        // `TunnelPool::SelectNextHop` (`TunnelPool.cpp:577-600`): до трёх
        // попыток. Клиентский путь (`tryClient`) включает `checkIsReal`
        // и `PeerOrdering`; если случайного клиентского роутера не
        // нашлось, i2pd следующей попыткой берёт
        // `GetRandomRouter(..., false)` — без клиентских фильтров и без
        // групп хопов. `IsLimitedConnectivity` здесь не моделируется.
        //
        // Как и i2pd, после исчерпания попыток возвращается **последний**
        // выбранный хоп, даже если профиль говорит `IsBad`: лучше плохой
        // хоп, чем пустой путь.
        let mut try_client = !self.exploratory;
        let mut check_is_real = self.check_is_real;
        let mut hop: Option<Arc<FullRouterInfo>> = None;
        for _ in 0..TUNNEL_POOL_MAX_HOP_SELECTION_ATTEMPTS {
            // i2pd передаёт `peerOrdering` только на клиентском пути;
            // fallback и exploratory зовут `GetRandomRouter` без него.
            let mut ordering = if try_client {
                if request.inbound {
                    self.inbound_ordering.as_ref()
                } else {
                    self.outbound_ordering.as_ref()
                }
                .map(|ordering| {
                    ordering
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                })
            } else {
                None
            };
            let candidates: Vec<Arc<FullRouterInfo>> = self
                .netdb
                .iter()
                .filter(|(_, ri)| {
                    // `NetDb.cpp:1187-1192`: группа проверяется до
                    // остальных условий фильтра.
                    if let Some(ordering) = ordering.as_mut() {
                        let last_hop = ordering.is_last_hop(ri.ident_hash(), self.now_s);
                        if request.endpoint && !last_hop {
                            return false;
                        }
                        if last_hop && !request.endpoint && ri.body().is_v4() {
                            return false;
                        }
                    }
                    self.eligible(ri.as_ref(), prev.as_ref(), request, check_is_real)
                })
                .map(|(_, ri)| ri)
                .collect();
            drop(ordering);
            if candidates.is_empty() {
                if try_client {
                    // Фолбэк без клиентских фильтров — тоже попытка.
                    try_client = false;
                    check_is_real = false;
                    continue;
                }
                return None;
            }
            // Повторы возможны: i2pd тоже не исключает уже проверенных.
            let index = usize::try_from(rng.next_u32()).unwrap_or(0) % candidates.len();
            let candidate = Arc::clone(&candidates[index]);
            hop = Some(Arc::clone(&candidate));
            if self.netdb.profile_is_bad(
                candidate.ident_hash(),
                self.now_s,
                self.success_rate,
                &mut *rng,
            ) {
                continue;
            }
            return Self::peer(candidate.as_ref());
        }
        hop.and_then(|ri| Self::peer(ri.as_ref()))
    }

    fn find_peer(&self, ident: &IdentHash) -> Option<RouterPeer> {
        let ri = self.netdb.get(ident)?;
        if !ri.is_ecies() {
            return None;
        }
        Self::peer(ri.as_ref())
    }
}
