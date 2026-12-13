//! Проверка `RouterInfo` из `SessionConfirmed` — решение после
//! `NetDb::AddRouterInfo`.
//!
//! i2pd сначала кладёт присланный RI в netDb, а дальше проверяет адрес
//! **уже сохранённого** RI (`ri1` в `NTCP2.cpp:1078-1119`,
//! `SSU2Session.cpp:1393-1428`). Разница принципиальна: если присланный
//! RI старее сохранённого, host/`s=` сверяются с сохранённым — так
//! ловится подмена адреса старым RI, а профиль пира помечается
//! `Duplicated`.
//!
//! ## Шов
//!
//! Пулы живут в собственных задачах и не могут держать `&mut NetDb`.
//! Поэтому всё, что решению нужно от netDb, собрано в трейте
//! [`SessionConfirmedNetDb`]: вставка RI с возвратом «текущего»
//! (`NetDb::AddRouterInfo`), наличие профиля, флаг `Duplicated`, его
//! установка и `SetLastEndpoint` для неопубликованного SSU2-адреса.
//! [`NetDb`] реализует трейт; фаззер и тесты подставляют
//! свою реализацию, заполняемую из входа, — сам код проверки от
//! хранилища не зависит.
//!
//! ## Чистота
//!
//! [`confirm_ntcp2`] и [`confirm_ssu2`] не читают часы и не делают I/O:
//! `now_ms` приходит параметром. Это позволяет гонять их фаззером
//! (`fuzz/fuzz_targets/SessionConfirmed.rs`) с поведенческими
//! инвариантами: «RI старее сохранённого и профиль `Duplicated` —
//! отказ», «host mismatch у старого RI помечает профиль», «`s=` чужого
//! RI не проходит».

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use crate::{
    IdentHash,
    error::I2PError,
    net_util::is_yggdrasil_address,
    netdb::{
        NETDB_EXPIRATION_TIMEOUT_THRESHOLD, NETDB_MIN_ALLOWED_VERSION,
        NETDB_MIN_EXPIRATION_TIMEOUT, NetDb,
    },
    router_info::FullRouterInfo,
    router_info_address::I2PAddress,
};

/// Часть `NetDb`, нужная проверке `SessionConfirmed`.
///
/// Объект-безопасен: пул хранит `Arc<NetDb>` и передаёт его как
/// `&dyn SessionConfirmedNetDb`, а тесты/фаззер — свою реализацию.
/// Время в `mark_duplicated` — секунды since epoch, как
/// `RouterProfile::Duplicated` в i2pd (метку времени ставит
/// `UpdateRouterProfile`).
pub trait SessionConfirmedNetDb {
    /// `NetDb::AddRouterInfo` (`NetDb.cpp:255-361`): кладёт RI и
    /// возвращает тот, что «теперь в netDb».
    ///
    /// `None` — i2pd вернул `nullptr`: обновление сделало RI
    /// недостижимым или он из будущего, запись удалена. Новый
    /// недостижимый RI не вставляется, но возвращается — поэтому
    /// `Some` здесь не значит «сохранён».
    fn store_router_info(&self, ri: &FullRouterInfo) -> Option<Arc<FullRouterInfo>>;

    /// Есть ли профиль пира (`RouterInfo::HasProfile`).
    fn has_profile(&self, ident: &IdentHash) -> bool;

    /// `RouterProfile::IsDuplicated`.
    fn profile_is_duplicated(&self, ident: &IdentHash) -> bool;

    /// `UpdateRouterProfile (... profile->Duplicated ())`: помечает
    /// профиль `Duplicated`, создавая его при необходимости.
    fn mark_duplicated(&self, ident: &IdentHash, now_s: u64);

    /// `RouterProfile::SetLastEndpoint`: запоминает SSU2-endpoint пира,
    /// у которого адрес в RI не опубликован (`SSU2Session.cpp:1431-1435`).
    fn set_last_endpoint(&self, ident: &IdentHash, endpoint: SocketAddr, now_s: u64);
}

impl SessionConfirmedNetDb for NetDb {
    fn store_router_info(&self, ri: &FullRouterInfo) -> Option<Arc<FullRouterInfo>> {
        let ident = *ri.ident_hash();
        let existed = self.get(&ident).is_some();
        let outcome = Self::add_router_info(self, ri.clone());
        if matches!(outcome, crate::netdb::InsertOutcome::Rejected) && existed {
            // i2pd удаляет запись, если обновление сделало RI
            // недостижимым или он из будущего.
            return None;
        }
        // `Stale` — в netDb остался прежний RI; `Inserted`/`Updated` —
        // новый. Новый недостижимый RI i2pd не вставляет, но отдаёт
        // вызывающему как есть.
        self.get(&ident).or_else(|| Some(Arc::new(ri.clone())))
    }

    fn has_profile(&self, ident: &IdentHash) -> bool {
        Self::has_profile(self, ident)
    }

    fn profile_is_duplicated(&self, ident: &IdentHash) -> bool {
        Self::profile_is_duplicated(self, ident)
    }

    fn mark_duplicated(&self, ident: &IdentHash, now_s: u64) {
        Self::mark_duplicated(self, ident, now_s);
    }

    fn set_last_endpoint(&self, ident: &IdentHash, endpoint: SocketAddr, now_s: u64) {
        Self::set_last_endpoint(self, ident, endpoint, now_s);
    }
}

/// Почему `SessionConfirmed` отвергнут.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmedError {
    /// RI не разбирается или подпись не сходится.
    Malformed,
    /// RI старше [`NETDB_MIN_EXPIRATION_TIMEOUT`].
    TooOld,
    /// RI из будущего дальше [`NETDB_EXPIRATION_TIMEOUT_THRESHOLD`].
    FromFuture,
    /// Версия ниже [`NETDB_MIN_ALLOWED_VERSION`] без `caps=O`.
    OldVersion,
    /// `NetDb::AddRouterInfo` вернул `nullptr` (запись удалена).
    NetDbRejected,
    /// Присланный RI старее сохранённого, а профиль уже `Duplicated`.
    Duplicated,
    /// В RI нет адреса нужного семейства.
    NoAddress,
    /// Опубликованный host не совпал с адресом соединения.
    ///
    /// `mark_duplicated` — RI старее сохранённого, профиль помечен
    /// `Duplicated` (`NTCP2.cpp:1105-1110`, `SSU2Session.cpp:1416-1422`).
    HostMismatch { mark_duplicated: bool },
    /// `s=` в RI не совпал с ключом рукопожатия.
    ///
    /// `ban` — адрес опубликован, i2pd банит источник
    /// (`NTCP2.cpp:1114-1119`, `SSU2Session.cpp:1425-1429`).
    StaticKeyMismatch { ban: bool },
}

impl ConfirmedError {
    /// Нужно ли банить IP источника (`Transports::AddBan`).
    ///
    /// i2pd банит только за подмену `s=` у опубликованного адреса;
    /// `Duplicated` и host mismatch лишь завершают сессию.
    #[must_use]
    pub const fn ban_address(self) -> bool {
        matches!(self, Self::StaticKeyMismatch { ban: true })
    }
}

impl ConfirmedError {
    /// Текст для [`I2PError::Malformed`] (статический — как у остальных
    /// ошибок библиотеки).
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Malformed => "SessionConfirmed: malformed RouterInfo",
            Self::TooOld => "SessionConfirmed: RouterInfo is too old",
            Self::FromFuture => "SessionConfirmed: RouterInfo is from the future",
            Self::OldVersion => "SessionConfirmed: RouterInfo version is too old",
            Self::NetDbRejected => "SessionConfirmed: netDb rejected RouterInfo",
            Self::Duplicated => "SessionConfirmed: RouterInfo is duplicated",
            Self::NoAddress => "SessionConfirmed: no address of that family",
            Self::HostMismatch { .. } => "SessionConfirmed: published host mismatch",
            Self::StaticKeyMismatch { .. } => "SessionConfirmed: static key mismatch",
        }
    }
}

impl std::fmt::Display for ConfirmedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HostMismatch { mark_duplicated } => {
                write!(f, "{} (mark_duplicated={mark_duplicated})", self.message())
            }
            Self::StaticKeyMismatch { ban } => write!(f, "{} (ban={ban})", self.message()),
            _ => f.write_str(self.message()),
        }
    }
}

impl std::error::Error for ConfirmedError {}

impl From<ConfirmedError> for I2PError {
    fn from(error: ConfirmedError) -> Self {
        Self::Malformed(error.message())
    }
}

/// Итог проверки SSU2: всё, что пул берёт из адреса собеседника.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ssu2Confirmed {
    /// `IdentHash` собеседника.
    pub ident: IdentHash,
    /// `i=` — intro-ключ для исходящих заголовков сессии.
    pub intro_key: [u8; 32],
    /// Адрес опубликован (для лога и решения о бане).
    pub published: bool,
    /// MTU адреса (`ssu->mtu`), по нему урезается payload сессии.
    pub mtu: u32,
}

/// Проверяет RI из NTCP2 `SessionConfirmed`
/// (`NTCP2.cpp:1047-1119`).
///
/// # Errors
///
/// См. [`ConfirmedError`].
pub fn confirm_ntcp2(
    ri_bytes: &[u8],
    remote: SocketAddr,
    static_key: &[u8; 32],
    now_ms: u64,
    netdb: Option<&dyn SessionConfirmedNetDb>,
) -> Result<IdentHash, ConfirmedError> {
    let received = parse_confirmed(ri_bytes, now_ms)?;
    let ident = *received.ident_hash();
    let (current, is_older) = resolve_current(received, now_ms, netdb)?;
    // `NTCP2.cpp:1090-1092`: v4, mesh или v6 — по адресу соединения.
    let addr = ntcp2_address_of_family(&current, remote.ip()).ok_or(ConfirmedError::NoAddress)?;
    if addr.published && !ntcp2_host_matches(addr.host, remote.ip()) {
        if is_older && let Some(netdb) = netdb {
            netdb.mark_duplicated(&ident, now_ms / 1000);
        }
        return Err(ConfirmedError::HostMismatch {
            mark_duplicated: is_older,
        });
    }
    if *addr.s.as_bytes() != *static_key {
        return Err(ConfirmedError::StaticKeyMismatch {
            ban: addr.published,
        });
    }
    Ok(ident)
}

/// Проверяет RI из SSU2 `SessionConfirmed`
/// (`SSU2Session.cpp:1355-1428`).
///
/// # Errors
///
/// См. [`ConfirmedError`].
pub fn confirm_ssu2(
    ri_bytes: &[u8],
    remote: SocketAddr,
    static_key: Option<[u8; 32]>,
    now_ms: u64,
    netdb: Option<&dyn SessionConfirmedNetDb>,
) -> Result<Ssu2Confirmed, ConfirmedError> {
    let received = parse_confirmed(ri_bytes, now_ms)?;
    let ident = *received.ident_hash();
    let (current, is_older) = resolve_current(received, now_ms, netdb)?;
    let addr = current
        .body()
        .ssu2_address(remote.is_ipv6())
        .ok_or(ConfirmedError::NoAddress)?;
    if addr.published && !ssu2_host_matches(addr.host, remote.ip()) {
        if is_older && let Some(netdb) = netdb {
            netdb.mark_duplicated(&ident, now_ms / 1000);
        }
        return Err(ConfirmedError::HostMismatch {
            mark_duplicated: is_older,
        });
    }
    if let Some(expected) = static_key
        && *addr.s.as_bytes() != expected
    {
        return Err(ConfirmedError::StaticKeyMismatch {
            ban: addr.published,
        });
    }
    // i2pd `:1431-1435`: для неопубликованного SSU2-адреса запоминаем
    // фактический endpoint пира в профиле — потом его можно предложить
    // как адрес подключения (`HasLastEndpoint`).
    if !addr.published
        && let Some(netdb) = netdb
    {
        netdb.set_last_endpoint(&ident, remote, now_ms / 1000);
    }
    // MTU адреса собеседника (`m_Address->ssu->mtu`): по нему
    // `AdjustMaxPayloadSize` урезает payload сессии.
    let mtu = addr.ssu.as_ref().map_or(0, |ssu| ssu.mtu);
    Ok(Ssu2Confirmed {
        ident,
        intro_key: *addr.i.as_bytes(),
        published: addr.published,
        mtu,
    })
}

/// Разбор и базовые проверки присланного RI (`NTCP2.cpp:1060-1078`,
/// `SSU2Session.cpp:1373-1391`): подпись, свежесть, версия.
fn parse_confirmed(ri_bytes: &[u8], now_ms: u64) -> Result<FullRouterInfo, ConfirmedError> {
    let ri = FullRouterInfo::from_buffer(ri_bytes).map_err(|_| ConfirmedError::Malformed)?;
    // i2pd проверяет подпись ещё при разборе RI (`ExtractRouterInfo` →
    // конструктор `RouterInfo`); непроверяемый RI не пускается дальше.
    ri.verify(ri_bytes).map_err(|_| ConfirmedError::Malformed)?;
    let ts = ri.body().timestamp;
    if now_ms > ts.saturating_add(millis(NETDB_MIN_EXPIRATION_TIMEOUT)) {
        return Err(ConfirmedError::TooOld);
    }
    if ts > now_ms.saturating_add(millis(NETDB_EXPIRATION_TIMEOUT_THRESHOLD)) {
        return Err(ConfirmedError::FromFuture);
    }
    if ri.body().version.unwrap_or(0) < NETDB_MIN_ALLOWED_VERSION
        && !ri.body().caps.is_high_bandwidth()
    {
        return Err(ConfirmedError::OldVersion);
    }
    Ok(ri)
}

/// Кладёт RI в netDb и возвращает «текущий» RI вместе с признаком
/// «присланный старее сохранённого» (`NTCP2.cpp:1078-1087`,
/// `SSU2Session.cpp:1393-1407`).
///
/// Без netDb (старые вызовы, чистые проверки) текущим считается
/// присланный RI, `is_older = false`.
fn resolve_current(
    received: FullRouterInfo,
    _now_ms: u64,
    netdb: Option<&dyn SessionConfirmedNetDb>,
) -> Result<(Arc<FullRouterInfo>, bool), ConfirmedError> {
    let Some(netdb) = netdb else {
        return Ok((Arc::new(received), false));
    };
    let ident = *received.ident_hash();
    let received_ts = received.body().timestamp;
    let current = netdb
        .store_router_info(&received)
        .ok_or(ConfirmedError::NetDbRejected)?;
    let is_older = received_ts.saturating_add(millis(NETDB_EXPIRATION_TIMEOUT_THRESHOLD))
        < current.body().timestamp;
    if is_older && netdb.has_profile(&ident) && netdb.profile_is_duplicated(&ident) {
        return Err(ConfirmedError::Duplicated);
    }
    Ok((current, is_older))
}

/// NTCP2-адрес того же семейства, что и соединение.
///
/// В i2pd: `GetNTCP2V4Address` для v4, `GetYggdrasilAddress` или
/// `GetNTCP2V6Address` для v6 (`NTCP2.cpp:1090-1092`). Yggdrasil
/// проверяется по адресу соединения, а не по RI: у роутера могут быть
/// одновременно обычный v6 и mesh-адрес.
pub(crate) fn ntcp2_address_of_family(ri: &FullRouterInfo, remote: IpAddr) -> Option<&I2PAddress> {
    match remote {
        IpAddr::V4(_) => ri.body().ntcp2_v4_address(),
        IpAddr::V6(_) if is_yggdrasil_address(remote) => ri.body().ntcp2_v6_mesh_address(),
        IpAddr::V6(_) => ri.body().ntcp2_v6_address(),
    }
}

/// Совпадает ли опубликованный host с адресом соединения (NTCP2).
///
/// Обычный IPv6 сравнивается по префиксу /64: адрес мог быть «temporary»
/// (`NTCP2.cpp:1098-1102`). Для Yggdrasil i2pd сравнивает 7 байт
/// **после первого** (`memcmp (data + 1, ..., 7)`): первый байт — регион
/// сети, внутри одного `/64` он может отличаться.
pub(crate) fn ntcp2_host_matches(published: IpAddr, remote: IpAddr) -> bool {
    if published == remote {
        return true;
    }
    match (published, remote) {
        (IpAddr::V6(a), IpAddr::V6(b)) if is_yggdrasil_address(remote) => {
            a.octets()[1..8] == b.octets()[1..8]
        }
        _ => same_subnet(published, remote),
    }
}

/// Совпадает ли опубликованный host с адресом соединения (SSU2).
///
/// `SSU2Session.cpp:1412-1414`: v4 — точное равенство, v6 — первые
/// 8 байт (`temporary address`).
fn ssu2_host_matches(published: IpAddr, remote: IpAddr) -> bool {
    published == remote || same_subnet(published, remote)
}

/// IPv4 — точное совпадение, IPv6 — общий префикс /64.
fn same_subnet(published: IpAddr, remote: IpAddr) -> bool {
    match (published, remote) {
        (IpAddr::V6(a), IpAddr::V6(b)) => a.octets()[..8] == b.octets()[..8],
        _ => false,
    }
}

fn millis(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}
