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
//! ## Чего нет
//!
//! - Профилей роутеров: i2pd отбрасывает `IsBad` и понижает выбор
//!   при низком success rate. У нас профили есть в
//!   [`crate::profiling`], но ещё не подключены к netDb;
//!   `// TODO(floodfill)`.
//! - `PeerOrdering` (последние хопы, которые ещё не были endpoint'ом)
//!   и предпочтения уже подключённых пиров. `// TODO(tunnels)`.

use crate::{
    IdentHash, NetDb,
    netdb::{NETDB_MIN_ALLOWED_VERSION, NETDB_MIN_HIGH_BANDWIDTH_VERSION},
    router_info::FullRouterInfo,
    tunnel_pool::{HopRequest, RouterPeer, TunnelPeerSelector},
};

/// Селектор хопов поверх netDb.
#[derive(Debug, Clone, Copy)]
pub struct NetDbPeerSelector<'a> {
    netdb: &'a NetDb,
    own: &'a FullRouterInfo,
    now_ms: u64,
    high_bandwidth: bool,
    exploratory: bool,
}

impl<'a> NetDbPeerSelector<'a> {
    /// Селектор для обычного клиентского пула.
    ///
    /// `now_ms` нужен для правила `IsHighCongestion`: высокая загрузка
    /// (`E`) действует 15 минут от timestamp'а RI.
    #[must_use]
    pub const fn new(netdb: &'a NetDb, own: &'a FullRouterInfo, now_ms: u64) -> Self {
        Self {
            netdb,
            own,
            now_ms,
            high_bandwidth: false,
            exploratory: false,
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

    /// Предыдущий хоп: собственный RI или запись из netDb.
    fn prev(&self, prev: Option<&IdentHash>) -> Option<&'a FullRouterInfo> {
        match prev {
            Some(ident) if ident == self.own.ident_hash() => Some(self.own),
            Some(ident) => self.netdb.get(ident),
            None => Some(self.own),
        }
    }

    /// Проходит ли кандидат фильтр `GetRandomRouter`.
    fn eligible(
        &self,
        candidate: &FullRouterInfo,
        prev: &FullRouterInfo,
        request: HopRequest<'_>,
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
        let candidates: Vec<&FullRouterInfo> = self
            .netdb
            .iter()
            .filter(|(_, ri)| self.eligible(ri, prev, request))
            .map(|(_, ri)| ri)
            .collect();
        if candidates.is_empty() {
            return None;
        }
        let index = usize::try_from(rng.next_u32()).unwrap_or(0) % candidates.len();
        Self::peer(candidates[index])
    }

    fn find_peer(&self, ident: &IdentHash) -> Option<RouterPeer> {
        let ri = self.netdb.get(ident)?;
        if !ri.is_ecies() {
            return None;
        }
        Self::peer(ri)
    }
}
