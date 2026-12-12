//! `RouterConfig` — конфигурация роутера.
//!
//! Собирается через [`RouterConfigBuilder`], проверяется в [`RouterConfig::build`].
//! Иммутабелен после сборки; для runtime-изменений (например, добавления
//! нового listen-адреса) нужно построить новый конфиг и передать его
//! `RouterContext::reconfigure`.
//!
//! ## Множественные listen-endpoints
//!
//! Роутер слушает на любом количестве `bind`-адресов — в том числе на
//! нескольких интерфейсах и на разных транспортах сразу. Ограничения «один
//! endpoint на роутер» здесь нет. Каждый [`ListenEndpoint`] независим:
//!
//! - **bind** — куда открывать listener;
//! - **transport** — [`Transport::Ntcp2`] (TCP) или [`Transport::Ssu2`]
//!   (UDP). NTCP2 и SSU2 могут слушать один и тот же `IP:порт`: это разные
//!   сокеты (TCP и UDP), и так делает i2pd;
//! - **advertise** — какой IP публиковать в своём `RouterInfo`.
//!   `None` — не публикуем (полезно для `127.0.0.1`, для NAT'нутых
//!   роутеров, для тестового окружения).
//!
//! ## Что НЕ реализовано
//!
//! - загрузка из файла (i2pd-style `i2pd.conf`) — caller сам заполняет
//!   builder;
//! - bandwidth limits, congestion, auto-caps — пока всё вручную через
//!   [`RouterInfoCaps`].

use crate::{
    I2PTag,
    crypto::I2PX25519Keys,
    error::{I2PError, Result},
    net_mtu::{self, InterfaceMtu, MTU_MAX, MTU_MIN, SystemInterfaceMtu},
    net_util::is_yggdrasil_v6,
    private_keys::I2PPrivateKeys,
    router_info::{FullRouterInfo, RouterInfo, RouterInfoCaps, ri_caps},
    router_info_address::I2PAddress,
    signature::{CryptoKeyType, SigningKeyType},
};
use std::{
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

/// Версия протокола по умолчанию (`0.9.71` → `971`, как i2pd 3.0).
pub const DEFAULT_VERSION: u32 = 971;

/// `netId` по умолчанию — основной I2P.
pub const DEFAULT_NET_ID: u8 = 2;

/// Транспорт listen-endpoint'а.
///
/// Отличается сокет: [`Transport::Ntcp2`] — TCP (`tokio::net::TcpListener`),
/// [`Transport::Ssu2`] — UDP (`tokio::net::UdpSocket`). Один и тот же
/// `IP:порт` может быть занят сразу обоими транспортами — это разные сокеты.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    /// TCP — NTCP2.
    Ntcp2,
    /// UDP — SSU2.
    Ssu2,
}

impl Transport {
    /// Имя транспорта (для логов и ошибок).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ntcp2 => "NTCP2",
            Self::Ssu2 => "SSU2",
        }
    }
}

impl std::fmt::Display for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// Один listen-endpoint.
///
/// ## Пример
///
/// ```ignore
/// // Слушаем на 0.0.0.0:2827, но не публикуем адрес — годится
/// // для NAT'нутого роутера, который сам инициирует соединения.
/// let ep = ListenEndpoint::unpublished("0.0.0.0:2827".parse().unwrap());
///
/// // Слушаем на 0.0.0.0:2827, публикуем 1.2.3.4:2827 — для
/// // опубликованного роутера за NAT'ом.
/// let ep = ListenEndpoint::published(
///     "0.0.0.0:2827".parse().unwrap(),
///     "1.2.3.4".parse().unwrap(),
/// );
///
/// // SSU2 (UDP) на том же порту, что TCP выше — это разные сокеты.
/// let ep = ListenEndpoint::ssu2_auto("0.0.0.0:2827".parse().unwrap());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenEndpoint {
    /// Адрес и порт, на которых открываем listener.
    pub bind: SocketAddr,
    /// IP, который публикуем в `RouterInfo`. `None` — не публикуем.
    ///
    /// Порт для advertise-адреса берётся из `bind.port()`.
    pub advertise: Option<IpAddr>,
    /// Транспорт (TCP — NTCP2, UDP — SSU2).
    pub transport: Transport,
}

impl ListenEndpoint {
    /// Непубликуемый endpoint транспорта `transport`.
    #[must_use]
    pub const fn unpublished_on(transport: Transport, bind: SocketAddr) -> Self {
        Self {
            bind,
            advertise: None,
            transport,
        }
    }

    /// Публикуемый endpoint транспорта `transport`.
    #[must_use]
    pub const fn published_on(transport: Transport, bind: SocketAddr, advertise: IpAddr) -> Self {
        Self {
            bind,
            advertise: Some(advertise),
            transport,
        }
    }

    /// Автоопределение advertise для транспорта `transport`: если `bind` —
    /// на конкретном IP (не unspecified), публикуем именно его; если на
    /// `0.0.0.0`/`::` — не публикуем.
    #[must_use]
    pub const fn auto_on(transport: Transport, bind: SocketAddr) -> Self {
        if bind.ip().is_unspecified() {
            Self::unpublished_on(transport, bind)
        } else {
            Self::published_on(transport, bind, bind.ip())
        }
    }

    /// NTCP2 (TCP), непубликуемый. Полезен для loopback'а, NAT-роутеров,
    /// тестового окружения.
    #[must_use]
    pub const fn unpublished(bind: SocketAddr) -> Self {
        Self::unpublished_on(Transport::Ntcp2, bind)
    }

    /// NTCP2 (TCP), публикуемый: `bind` для listener'а, `advertise` в RI.
    #[must_use]
    pub const fn published(bind: SocketAddr, advertise: IpAddr) -> Self {
        Self::published_on(Transport::Ntcp2, bind, advertise)
    }

    /// NTCP2 (TCP), автоопределение advertise.
    #[must_use]
    pub const fn auto(bind: SocketAddr) -> Self {
        Self::auto_on(Transport::Ntcp2, bind)
    }

    /// SSU2 (UDP), непубликуемый.
    #[must_use]
    pub const fn ssu2_unpublished(bind: SocketAddr) -> Self {
        Self::unpublished_on(Transport::Ssu2, bind)
    }

    /// SSU2 (UDP), публикуемый.
    #[must_use]
    pub const fn ssu2_published(bind: SocketAddr, advertise: IpAddr) -> Self {
        Self::published_on(Transport::Ssu2, bind, advertise)
    }

    /// SSU2 (UDP), автоопределение advertise.
    #[must_use]
    pub const fn ssu2_auto(bind: SocketAddr) -> Self {
        Self::auto_on(Transport::Ssu2, bind)
    }

    /// Сменить транспорт endpoint'а.
    #[must_use]
    pub const fn with_transport(mut self, transport: Transport) -> Self {
        self.transport = transport;
        self
    }
}

/// Конфигурация роутера.
///
/// ## Инварианты (проверяются в [`RouterConfigBuilder::build`])
///
/// - `keys.public().signing_key_type() == EdDsaSha512Ed25519`;
/// - `keys.public().crypto_key_type() == EciesX25519Aead`;
/// - `listen` непуст;
/// - в каждом публикуемом endpoint'е `advertise` не multicast,
///   не unspecified, порт ≠ 0; loopback запрещён, если не включён
///   [`RouterConfigBuilder::allow_reserved_advertise`].
///
/// ## Не `Clone`
///
/// `PrivateKeys` и `X25519Keys` содержат секреты и не реализуют `Clone`.
/// Один роутер — один конфиг; если нужны ссылки из нескольких мест,
/// оборачивай в `std::sync::Arc<RouterConfig>`.
pub struct RouterConfig {
    net_id: u8,
    version: u32,
    keys: I2PPrivateKeys,
    ntcp2_static: I2PX25519Keys,
    ntcp2_iv: [u8; 16],
    ssu2_static: I2PX25519Keys,
    ssu2_intro_key: Option<[u8; 32]>,
    listen: Vec<ListenEndpoint>,
    caps: RouterInfoCaps,
    is_floodfill: bool,
    allow_reserved_advertise: bool,
    zombies: f64,
    /// `ssu2.mtu4` (`0` — автоопределение по локальному адресу).
    ssu2_mtu4: u16,
    /// `ssu2.mtu6` (`0` — автоопределение по локальному адресу).
    ssu2_mtu6: u16,
    /// Источник MTU интерфейса (i2pd `GetMTU`).
    mtu_source: Arc<dyn InterfaceMtu>,
    /// `meshnets.yggaddress` — Yggdrasil-адрес, который публикуется
    /// отдельным NTCP2-адресом (`eNTCP2V6Mesh`).
    yggdrasil_address: Option<Ipv6Addr>,
}

impl RouterConfig {
    /// Возвращает новый [`RouterConfigBuilder`].
    #[must_use]
    pub fn builder() -> RouterConfigBuilder {
        RouterConfigBuilder::default()
    }

    /// `netId`.
    #[must_use]
    pub const fn net_id(&self) -> u8 {
        self.net_id
    }

    /// Версия роутера.
    #[must_use]
    pub const fn version(&self) -> u32 {
        self.version
    }

    /// Приватные ключи.
    #[must_use]
    pub const fn keys(&self) -> &I2PPrivateKeys {
        &self.keys
    }

    /// Static X25519-ключ NTCP2.
    #[must_use]
    pub const fn ntcp2_static(&self) -> &I2PX25519Keys {
        &self.ntcp2_static
    }

    /// NTCP2 IV.
    #[must_use]
    pub const fn ntcp2_iv(&self) -> &[u8; 16] {
        &self.ntcp2_iv
    }

    /// Static X25519-ключ SSU2 (`s=` в SSU2-адресах).
    ///
    /// В i2pd ключи NTCP2 и SSU2 раздельные (`m_NTCP2Keys` и
    /// `m_SSU2Keys`, `RouterContext.h:31-90`); если `[ssu2] static` не
    /// задан, builder подставляет пару из `ntcp2.keys` — это прежнее
    /// поведение, а не «фолбэк»: i2pd просто не делит их между собой.
    #[must_use]
    pub const fn ssu2_static(&self) -> &I2PX25519Keys {
        &self.ssu2_static
    }

    /// Intro-ключ SSU2 (`i=` в адресе SSU2). `None`, пока нет SSU2-endpoint'ов.
    ///
    /// Один ключ на все SSU2-интерфейсы — так же, как i2pd хранит его в
    /// `RouterContext::m_SSU2Keys->intro`.
    #[must_use]
    pub const fn ssu2_intro_key(&self) -> Option<&[u8; 32]> {
        self.ssu2_intro_key.as_ref()
    }

    /// Listen-endpoints.
    #[must_use]
    pub fn listen(&self) -> &[ListenEndpoint] {
        &self.listen
    }

    /// RI-level caps.
    #[must_use]
    pub const fn caps(&self) -> RouterInfoCaps {
        self.caps
    }

    /// Флаг floodfill.
    #[must_use]
    pub const fn is_floodfill(&self) -> bool {
        self.is_floodfill
    }

    /// Разрешено ли публиковать адрес из reserved-диапазона.
    ///
    /// См. [`RouterConfigBuilder::allow_reserved_advertise`]: в обычной
    /// конфигурации — `false`, включается только для локальных проверок.
    #[must_use]
    pub const fn allow_reserved_advertise(&self) -> bool {
        self.allow_reserved_advertise
    }

    /// `limits.zombies` — минимальный процент успешных сборок туннелей
    /// (`Config.cpp:104`).
    ///
    /// Ниже него `NetDb::SaveUpdated` считает сеть «зомби» и не даёт
    /// недостижимым RI истекать (`NetDb.cpp:658-660`).
    #[must_use]
    pub const fn zombies(&self) -> f64 {
        self.zombies
    }

    /// `ssu2.mtu4` — MTU SSU2 для IPv4 (`0` — автоопределение).
    #[must_use]
    pub const fn ssu2_mtu4(&self) -> u16 {
        self.ssu2_mtu4
    }

    /// `ssu2.mtu6` — MTU SSU2 для IPv6 (`0` — автоопределение).
    #[must_use]
    pub const fn ssu2_mtu6(&self) -> u16 {
        self.ssu2_mtu6
    }

    /// `meshnets.yggaddress` — публикуемый Yggdrasil-адрес.
    ///
    /// Это отдельный NTCP2-адрес (`eNTCP2V6Mesh`), а не listen-endpoint:
    /// i2pd добавляет его в RI через `SetSupportsMesh`
    /// (`RouterContext.cpp:1055-1082`), публикует
    /// (`Transports.cpp:1609-1613`) и не считает обычным IPv6
    /// (`RouterInfo.h:267`).
    #[must_use]
    pub const fn yggdrasil_address(&self) -> Option<Ipv6Addr> {
        self.yggdrasil_address
    }

    /// Семейство IPv6 у SSU2-адреса endpoint'а: у опубликованного — по
    /// `advertise`, у неопубликованного — по `bind`.
    fn endpoint_is_ipv6(ep: &ListenEndpoint) -> bool {
        ep.advertise
            .map_or_else(|| ep.bind.is_ipv6(), |ip| ip.is_ipv6())
    }

    /// MTU SSU2-адресов семейства (`None` — поля `mtu` в RI нет).
    ///
    /// Повторяет два пути i2pd:
    ///
    /// - `SSU2Server::SetLocalAddress` (`SSU2.cpp:169-200`) — по
    ///   локальному адресу семейства (`address4`/`address6`);
    /// - `Transports.cpp:288-296` — явный `ssu2.mtu4`/`ssu2.mtu6`
    ///   применяется даже без локального адреса.
    ///
    /// `RouterContext::SetMTU` (`RouterContext.cpp:1085-1098`) кладёт
    /// результат во все SSU2-адреса семейства, поэтому MTU считается
    /// один раз на семейство.
    fn ssu2_family_mtu(&self, ipv6: bool) -> Option<u32> {
        if !self
            .listen
            .iter()
            .any(|ep| ep.transport == Transport::Ssu2 && Self::endpoint_is_ipv6(ep) == ipv6)
        {
            return None;
        }
        let config_mtu = if ipv6 { self.ssu2_mtu6 } else { self.ssu2_mtu4 };
        // Детект идёт по локальному адресу семейства (`address4`/`address6`
        // в i2pd — общий для транспортов), но чужие endpoint'ы (NTCP2 или
        // другое семейство) в качестве источника MTU не берём: у нас bind
        // задаётся на endpoint, а не глобально.
        let local = self
            .listen
            .iter()
            .filter(|ep| ep.transport == Transport::Ssu2 && ep.bind.is_ipv6() == ipv6)
            .map(|ep| ep.bind.ip())
            .find(|ip| !ip.is_unspecified());
        match local {
            Some(ip) => Some(net_mtu::ssu2_local_mtu(
                config_mtu,
                ip,
                self.mtu_source.as_ref(),
            )),
            // Ни `address4/6`, ни `ssu2.mtu4/6` — MTU не публикуем и
            // сессии считаем от `SSU2_MAX_PACKET_SIZE`.
            None if config_mtu == 0 => None,
            None => Some(u32::from(config_mtu).clamp(MTU_MIN, MTU_MAX)),
        }
    }

    /// Собирает и подписывает собственный `RouterInfo`.
    ///
    /// `timestamp_ms` — метка времени в миллисекундах since epoch.
    /// Параметром, а не чтением системных часов — чтобы тесты были
    /// детерминированными.
    ///
    /// ## О стоимости
    ///
    /// Каждый вызов пересобирает RI заново и делает Ed25519-подпись
    /// (~50 мкс). В реальном `RouterContext` RI кэшируется и
    /// пересобирается только при `SetUnreachable` / смене адресов
    /// / периодическом обновлении `timestamp`. Здесь мы даём
    /// простой конструктор — caller сам решает про кэш.
    ///
    /// # Errors
    ///
    /// См. [`FullRouterInfo::from_keys`].
    pub fn build_router_info(&self, timestamp_ms: u64) -> Result<FullRouterInfo> {
        let mut ntcp2_static_bytes = [0u8; 32];
        ntcp2_static_bytes.copy_from_slice(self.ntcp2_static.public_key());
        let ntcp2_s = I2PTag::from_array(ntcp2_static_bytes);
        let mut ssu2_static_bytes = [0u8; 32];
        ssu2_static_bytes.copy_from_slice(self.ssu2_static.public_key());
        let ssu2_s = I2PTag::from_array(ssu2_static_bytes);

        let mut builder = RouterInfo::builder().timestamp(timestamp_ms);

        // Инвариант `build()`: если есть SSU2-endpoint'ы, intro-ключ задан.
        let intro = I2PTag::from_array(self.ssu2_intro_key.unwrap_or_default());

        // MTU SSU2-адресов по семействам (`SSU2.cpp:169-200`,
        // `Transports.cpp:288-296`). Считаем до цикла: i2pd кладёт
        // значение во все SSU2-адреса семейства.
        let ssu2_mtu_v4 = self.ssu2_family_mtu(false);
        let ssu2_mtu_v6 = self.ssu2_family_mtu(true);

        for ep in &self.listen {
            // Готовим общие параметры заранее, чтобы замыкания
            // в `map_or_else` были короткие.
            let port = ep.bind.port();
            let iv = self.ntcp2_iv;
            let is_v4 = ep.bind.is_ipv4();
            let is_v6 = ep.bind.is_ipv6();

            let address = match ep.transport {
                Transport::Ntcp2 => ep.advertise.map_or_else(
                    || I2PAddress::ntcp2_unpublished(port, ntcp2_s, is_v4, is_v6),
                    |ip| I2PAddress::ntcp2_published(ip, port, ntcp2_s, iv),
                ),
                Transport::Ssu2 => {
                    let mtu = if Self::endpoint_is_ipv6(ep) {
                        ssu2_mtu_v6
                    } else {
                        ssu2_mtu_v4
                    };
                    let mut address = ep.advertise.map_or_else(
                        || I2PAddress::ssu2_unpublished(port, ssu2_s, intro, is_v4, is_v6),
                        |ip| I2PAddress::ssu2_published(ip, port, ssu2_s, intro),
                    );
                    // `RouterContext::SetMTU` (`RouterContext.cpp:1091-1097`):
                    // значение попадает в `ssu->mtu` адреса.
                    if let Some(ssu) = address.ssu.as_mut() {
                        ssu.mtu = mtu.unwrap_or(0);
                    }
                    address
                }
            };
            builder = builder.add_address(address);
        }

        // `meshnets.yggaddress`: отдельный NTCP2-адрес в слоте
        // `eNTCP2V6MeshIdx` (`RouterContext::SetSupportsMesh`,
        // `RouterContext.cpp:1055-1082`). Если такой host уже
        // опубликован обычным endpoint'ом, второй записи не добавляем —
        // как проверка `eNTCP2V6MeshIdx` в i2pd.
        if let Some(ygg) = self.yggdrasil_address
            && !self
                .listen
                .iter()
                .any(|ep| ep.transport == Transport::Ntcp2 && ep.advertise == Some(IpAddr::V6(ygg)))
        {
            // `build()` гарантировал NTCP2-endpoint; порт берём тот же,
            // что у него (i2pd `PublishNTCP2Address (port, ...)`).
            let port = self
                .listen
                .iter()
                .find(|ep| ep.transport == Transport::Ntcp2)
                .map_or(0, |ep| ep.bind.port());
            builder = builder.add_address(I2PAddress::ntcp2_published(
                IpAddr::V6(ygg),
                port,
                ntcp2_s,
                self.ntcp2_iv,
            ));
        }

        let mut caps = self.caps;
        if self.is_floodfill {
            caps.bits |= ri_caps::FLOODFILL;
        }

        let body = builder
            .caps(caps)
            .version(self.version)
            .net_id(i32::from(self.net_id))
            .build();

        FullRouterInfo::from_keys(&self.keys, body)
    }
}

impl std::fmt::Debug for RouterConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouterConfig")
            .field("net_id", &self.net_id)
            .field("version", &self.version)
            .field("ident_hash", self.keys.public().ident_hash())
            .field("ntcp2_public", self.ntcp2_static.public_key())
            .field("ssu2_public", self.ssu2_static.public_key())
            .field("ssu2_intro_key_set", &self.ssu2_intro_key.is_some())
            .field("listen", &self.listen)
            .field("caps", &self.caps)
            .field("is_floodfill", &self.is_floodfill)
            .field("allow_reserved_advertise", &self.allow_reserved_advertise)
            .field("ssu2_mtu4", &self.ssu2_mtu4)
            .field("ssu2_mtu6", &self.ssu2_mtu6)
            .field("mtu_source", &self.mtu_source)
            .field("yggdrasil_address", &self.yggdrasil_address)
            .finish_non_exhaustive()
    }
}

/// Builder для [`RouterConfig`].
///
/// ## Дефолты
///
/// - `net_id` = [`DEFAULT_NET_ID`] (2);
/// - `version` = [`DEFAULT_VERSION`] (971);
/// - `caps` = `L` (low bandwidth, low congestion);
/// - `is_floodfill` = `false`;
/// - `listen` = пусто — **обязательно** заполнить через
///   [`Self::listen_auto`] / [`Self::listen_unpublished`] /
///   [`Self::listen_published`] (NTCP2) либо их SSU2-аналоги
///   [`Self::listen_ssu2_auto`] / [`Self::listen_ssu2_unpublished`] /
///   [`Self::listen_ssu2_published`].
#[derive(Default)]
pub struct RouterConfigBuilder {
    net_id: Option<u8>,
    version: Option<u32>,
    keys: Option<I2PPrivateKeys>,
    ntcp2_static: Option<I2PX25519Keys>,
    ntcp2_iv: Option<[u8; 16]>,
    ssu2_static: Option<I2PX25519Keys>,
    ssu2_intro_key: Option<[u8; 32]>,
    listen: Vec<ListenEndpoint>,
    caps: Option<RouterInfoCaps>,
    is_floodfill: bool,
    allow_reserved_advertise: bool,
    zombies: f64,
    ssu2_mtu4: u16,
    ssu2_mtu6: u16,
    mtu_source: Option<Arc<dyn InterfaceMtu>>,
    yggdrasil_address: Option<Ipv6Addr>,
}

impl std::fmt::Debug for RouterConfigBuilder {
    /// Печатает только «наличие» секретов, не сами секреты.
    ///
    /// `X25519Keys` не реализует `Debug` (`crypto.rs`), а `PrivateKeys`
    /// содержит приватные байты — оба попадают в builder как
    /// `Option<...>` без `Debug`. Ручной impl обходит это, выводя
    /// только публичный `ident_hash` (если есть) и флаги наличия
    /// остальных полей.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouterConfigBuilder")
            .field("net_id", &self.net_id)
            .field("version", &self.version)
            .field(
                "keys_ident_hash",
                &self.keys.as_ref().map(|k| k.public().ident_hash()),
            )
            .field("ntcp2_static_set", &self.ntcp2_static.is_some())
            .field("ntcp2_iv", &self.ntcp2_iv)
            .field("ssu2_static_set", &self.ssu2_static.is_some())
            .field("ssu2_intro_key_set", &self.ssu2_intro_key.is_some())
            .field("listen", &self.listen)
            .field("caps", &self.caps)
            .field("is_floodfill", &self.is_floodfill)
            .field("allow_reserved_advertise", &self.allow_reserved_advertise)
            .field("zombies", &self.zombies)
            .field("ssu2_mtu4", &self.ssu2_mtu4)
            .field("ssu2_mtu6", &self.ssu2_mtu6)
            .field("mtu_source_set", &self.mtu_source.is_some())
            .field("yggdrasil_address", &self.yggdrasil_address)
            .finish()
    }
}
/// Проверка `meshnets.yggaddress` для [`RouterConfigBuilder::build`].
///
/// i2pd включает mesh только при валидном локальном ygg-адресе
/// (`Transports.cpp:1573-1593`); адрес публикуется в порт NTCP2
/// (`RouterContext::SetSupportsMesh`, `RouterContext.cpp:1055-1082`).
fn check_yggdrasil_address(ygg: Option<Ipv6Addr>, listen: &[ListenEndpoint]) -> Result<()> {
    let Some(ygg) = ygg else {
        return Ok(());
    };
    if !is_yggdrasil_v6(ygg) {
        return Err(I2PError::Malformed(
            "config: yggdrasil address is not in 0200::/7",
        ));
    }
    if !listen.iter().any(|ep| ep.transport == Transport::Ntcp2) {
        return Err(I2PError::Malformed(
            "config: yggdrasil address requires an NTCP2 listen endpoint",
        ));
    }
    Ok(())
}

impl RouterConfigBuilder {
    /// `netId`.
    #[must_use]
    pub const fn net_id(mut self, net_id: u8) -> Self {
        self.net_id = Some(net_id);
        self
    }

    /// Версия роутера.
    #[must_use]
    pub const fn version(mut self, version: u32) -> Self {
        self.version = Some(version);
        self
    }

    /// Приватные ключи роутера.
    #[must_use]
    pub fn keys(mut self, keys: I2PPrivateKeys) -> Self {
        self.keys = Some(keys);
        self
    }

    /// NTCP2 static key + IV.
    #[must_use]
    pub fn ntcp2_keys(mut self, static_key: I2PX25519Keys, iv: [u8; 16]) -> Self {
        self.ntcp2_static = Some(static_key);
        self.ntcp2_iv = Some(iv);
        self
    }

    /// Static-ключ и intro-ключ SSU2 (как `ssu2.keys` в i2pd).
    ///
    /// Не вызван — SSU2 использует пару из [`Self::ntcp2_keys`], если
    /// отдельный файл ключей недоступен.
    #[must_use]
    pub fn ssu2_keys(mut self, static_key: I2PX25519Keys, intro_key: [u8; 32]) -> Self {
        self.ssu2_static = Some(static_key);
        self.ssu2_intro_key = Some(intro_key);
        self
    }

    /// Intro-ключ SSU2 без отдельного static-ключа.
    ///
    /// Обязателен, если среди listen-endpoint'ов есть SSU2. Static-ключ
    /// (`s=`) в этом случае берётся из [`Self::ntcp2_keys`].
    #[must_use]
    pub const fn ssu2_intro_key(mut self, intro_key: [u8; 32]) -> Self {
        self.ssu2_intro_key = Some(intro_key);
        self
    }

    /// Добавляет listen-endpoint.
    #[must_use]
    pub fn listen(mut self, ep: ListenEndpoint) -> Self {
        self.listen.push(ep);
        self
    }

    /// Удобный шорткат: `listen(ListenEndpoint::auto(bind))`.
    #[must_use]
    pub fn listen_auto(mut self, bind: SocketAddr) -> Self {
        self.listen.push(ListenEndpoint::auto(bind));
        self
    }

    /// Удобный шорткат: `listen(ListenEndpoint::unpublished(bind))`.
    #[must_use]
    pub fn listen_unpublished(mut self, bind: SocketAddr) -> Self {
        self.listen.push(ListenEndpoint::unpublished(bind));
        self
    }

    /// Удобный шорткат: `listen(ListenEndpoint::published(bind, advertise))`.
    #[must_use]
    pub fn listen_published(mut self, bind: SocketAddr, advertise: IpAddr) -> Self {
        self.listen.push(ListenEndpoint::published(bind, advertise));
        self
    }

    /// Шорткат SSU2: `listen(ListenEndpoint::ssu2_auto(bind))`.
    #[must_use]
    pub fn listen_ssu2_auto(mut self, bind: SocketAddr) -> Self {
        self.listen.push(ListenEndpoint::ssu2_auto(bind));
        self
    }

    /// Шорткат SSU2: `listen(ListenEndpoint::ssu2_unpublished(bind))`.
    #[must_use]
    pub fn listen_ssu2_unpublished(mut self, bind: SocketAddr) -> Self {
        self.listen.push(ListenEndpoint::ssu2_unpublished(bind));
        self
    }

    /// Шорткат SSU2: `listen(ListenEndpoint::ssu2_published(bind, advertise))`.
    #[must_use]
    pub fn listen_ssu2_published(mut self, bind: SocketAddr, advertise: IpAddr) -> Self {
        self.listen
            .push(ListenEndpoint::ssu2_published(bind, advertise));
        self
    }

    /// RI-level caps.
    #[must_use]
    pub const fn caps(mut self, caps: RouterInfoCaps) -> Self {
        self.caps = Some(caps);
        self
    }

    /// Флаг floodfill.
    #[must_use]
    pub const fn floodfill(mut self, floodfill: bool) -> Self {
        self.is_floodfill = floodfill;
        self
    }

    /// Разрешить публиковать адрес из reserved-диапазона (loopback и т.п.).
    ///
    /// По умолчанию запрещено: в настоящей сети такой `advertise`
    /// бесполезен, а loopback в RI — признак ошибки. Нужно только для
    /// локальных interop-проверок (`127.0.0.1`), где повторяет смысл
    /// i2pd `reservedrange = false`.
    #[must_use]
    pub const fn allow_reserved_advertise(mut self, allow: bool) -> Self {
        self.allow_reserved_advertise = allow;
        self
    }

    /// `limits.zombies` — минимальный процент успешных сборок туннелей.
    ///
    /// По умолчанию `0` (как `Config.cpp:104`): сеть никогда не
    /// считается «зомби». Отрицательное значение i2pd тоже принимает —
    /// тогда условие не выполняется никогда.
    #[must_use]
    pub const fn zombies(mut self, zombies: f64) -> Self {
        self.zombies = zombies;
        self
    }

    /// `ssu2.mtu4` / `ssu2.mtu6` — MTU SSU2 для IPv4/IPv6.
    ///
    /// `0` — автоопределение по локальному адресу (`GetMTU`), как в
    /// i2pd. Значения вне `[1280, 1500]` i2pd клампит
    /// (`SSU2.cpp:178-179,194-196`), поэтому здесь они не отвергаются.
    #[must_use]
    pub const fn ssu2_mtu(mut self, mtu4: u16, mtu6: u16) -> Self {
        self.ssu2_mtu4 = mtu4;
        self.ssu2_mtu6 = mtu6;
        self
    }

    /// Источник MTU интерфейса (i2pd `GetMTU`, `util.cpp:595-604`).
    ///
    /// По умолчанию — [`SystemInterfaceMtu`]; подделка нужна тестам,
    /// чтобы результат не зависел от интерфейсов машины.
    #[must_use]
    pub fn mtu_source(mut self, source: Arc<dyn InterfaceMtu>) -> Self {
        self.mtu_source = Some(source);
        self
    }

    /// `meshnets.yggaddress` — Yggdrasil-адрес для публикации.
    ///
    /// Создаёт отдельный NTCP2-адрес в RI (`eNTCP2V6Mesh`); для него
    /// нужен хотя бы один NTCP2 listen-endpoint (его порт попадает в
    /// адрес). `None` — Yggdrasil не публикуется.
    #[must_use]
    pub const fn yggdrasil_address(mut self, address: Option<Ipv6Addr>) -> Self {
        self.yggdrasil_address = address;
        self
    }

    /// Валидирует и собирает [`RouterConfig`].
    ///
    /// # Errors
    ///
    /// - [`Error::Malformed`] — отсутствуют обязательные поля
    ///   (`keys`, `ntcp2_keys`), `listen` пуст;
    /// - [`Error::Unsupported`] — ключи не `EdDSA` + ECIES-X25519;
    /// - [`Error::Malformed`] — публикуемый `advertise`-адрес
    ///   unspecified, multicast или loopback (loopback — если не включён
    ///   [`RouterConfigBuilder::allow_reserved_advertise`]); порт 0;
    /// - [`Error::Malformed`] — есть SSU2-endpoint, но не задан
    ///   `ssu2_intro_key`;
    /// - [`Error::Malformed`] — `yggdrasil_address` не из `0200::/7`
    ///   или нет NTCP2-endpoint'а (адрес публикуется в его порт);
    /// - [`Error::Malformed`] — два endpoint'а одного транспорта на одном
    ///   `bind` (такой сокет не открыть дважды; NTCP2 и SSU2 на одном
    ///   `IP:порт` — можно, это разные сокеты).
    pub fn build(self) -> Result<RouterConfig> {
        let keys = self
            .keys
            .ok_or(I2PError::Malformed("config: keys not set"))?;
        let ntcp2_static = self
            .ntcp2_static
            .ok_or(I2PError::Malformed("config: ntcp2 static key not set"))?;
        let ntcp2_iv = self
            .ntcp2_iv
            .ok_or(I2PError::Malformed("config: ntcp2 iv not set"))?;
        let mtu_source = self
            .mtu_source
            .unwrap_or_else(|| Arc::new(SystemInterfaceMtu));

        // Тип подписи и crypto: мы поддерживаем только EdDSA + ECIES-X25519.
        let skt = keys.public().signing_key_type()?;
        if skt != SigningKeyType::EdDsaSha512Ed25519 {
            return Err(I2PError::Unsupported(
                "config: only EdDSA-SHA512-Ed25519 signing key is supported",
            ));
        }
        let ckt = keys.public().crypto_key_type()?;
        if ckt != CryptoKeyType::EciesX25519Aead {
            return Err(I2PError::Unsupported(
                "config: only ECIES-X25519-AEAD crypto key is supported",
            ));
        }

        if self.listen.is_empty() {
            return Err(I2PError::Malformed(
                "config: at least one listen endpoint required",
            ));
        }

        check_yggdrasil_address(self.yggdrasil_address, &self.listen)?;

        for ep in &self.listen {
            if let Some(ip) = ep.advertise {
                if ip.is_unspecified() {
                    return Err(I2PError::Malformed("config: advertise IP is unspecified"));
                }
                if ip.is_multicast() {
                    return Err(I2PError::Malformed("config: advertise IP is multicast"));
                }
                if ip.is_loopback() && !self.allow_reserved_advertise {
                    return Err(I2PError::Malformed("config: advertise IP is loopback"));
                }
                if ep.bind.port() == 0 {
                    return Err(I2PError::Malformed("config: advertise endpoint has port 0"));
                }
            }
        }

        let mut seen: Vec<(Transport, SocketAddr)> = Vec::with_capacity(self.listen.len());
        for ep in &self.listen {
            let key = (ep.transport, ep.bind);
            if seen.contains(&key) {
                return Err(I2PError::Malformed(
                    "config: duplicate listen endpoint for the same transport",
                ));
            }
            seen.push(key);
        }

        // Отдельного `ssu2.keys` нет: та же пара, что у NTCP2
        // (i2pd в этом случае тоже не различает файлы).
        let ssu2_static = self.ssu2_static.unwrap_or_else(|| {
            I2PX25519Keys::from_private(
                &ntcp2_static.private_key(),
                Some(ntcp2_static.public_key()),
            )
        });
        let ssu2_intro_key = self.ssu2_intro_key;
        if self.listen.iter().any(|ep| ep.transport == Transport::Ssu2) && ssu2_intro_key.is_none()
        {
            return Err(I2PError::Malformed(
                "config: ssu2 intro key not set, but SSU2 endpoint present",
            ));
        }

        Ok(RouterConfig {
            net_id: self.net_id.unwrap_or(DEFAULT_NET_ID),
            version: self.version.unwrap_or(DEFAULT_VERSION),
            keys,
            ntcp2_static,
            ntcp2_iv,
            ssu2_static,
            ssu2_intro_key,
            listen: self.listen,
            caps: self.caps.unwrap_or_else(|| RouterInfoCaps::parse(b"L")),
            is_floodfill: self.is_floodfill,
            allow_reserved_advertise: self.allow_reserved_advertise,
            zombies: self.zombies,
            ssu2_mtu4: self.ssu2_mtu4,
            ssu2_mtu6: self.ssu2_mtu6,
            mtu_source,
            yggdrasil_address: self.yggdrasil_address,
        })
    }
}
