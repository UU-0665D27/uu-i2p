//! MTU сетевого интерфейса (i2pd `GetMTU`/`GetMaxMTU`, `util.cpp:540-673`).
//!
//! i2pd узнаёт MTU интерфейса, к которому относится локальный адрес
//! (`address4`/`address6`), и кладёт его в `ssu->mtu` своего `RouterInfo`
//! (`SSU2.cpp:169-200`). Явные значения `ssu2.mtu4`/`ssu2.mtu6` заменяют
//! автоопределение (`Transports.cpp:288-296`). От этого MTU зависят:
//!
//! - публикуемое поле `mtu=` SSU2-адреса (`RouterInfo.cpp:1496-1505`) —
//!   только когда MTU меньше [`crate::ssu2_policy::SSU2_MAX_PACKET_SIZE`];
//! - `m_MaxPayloadSize` сессии (`SSU2Session::AdjustMaxPayloadSize`,
//!   `SSU2Session.cpp:2987-3004`): MTU локального адреса, урезанный MTU
//!   собеседника, затем кламп `[SSU2_MIN_PACKET_SIZE, SSU2_MAX_PACKET_SIZE]`.
//!
//! ## Шов
//!
//! Сисколлы (`getifaddrs`/`ioctl (SIOCGIFMTU)`) спрятаны за трейтом
//! [`InterfaceMtu`]. Решения (как из ответа `GetMTU` получается MTU
//! адреса) — чистые функции [`ssu2_local_mtu`], [`max_mtu_v6`],
//! [`clamp_mtu`], их можно тестировать без сети и без root'а; конфиг
//! (`RouterConfigBuilder::mtu_source`) принимает подделку.
//!
//! ## Числовые конверсии
//!
//! В i2pd вся арифметика MTU идёт в `int`: `GetMTU` возвращает `int`
//! (`ifr.ifr_mtu`), `GetMaxMTU` — `int`, конфиг — `uint16_t`, который
//! расширяется до `int` без потерь. Поэтому здесь тоже `i32`: это не
//! «насыщение» и не `as` в узкий тип, а точное повторение диапазона
//! C++. Наружу отдаётся `u32` уже после клампа в `[1280, 1500]`
//! (см. [`clamp_mtu`]) — там усечения нет по построению.

use std::net::{IpAddr, Ipv6Addr};

use crate::ssu2_policy::{SSU2_MAX_PACKET_SIZE, SSU2_MIN_PACKET_SIZE};

/// Нижняя граница MTU, которую принимает `RouterContext::SetMTU`
/// (`RouterContext.cpp:1085-1088`). Совпадает с
/// [`SSU2_MIN_PACKET_SIZE`].
pub const MTU_MIN: u32 = 1280;

/// Верхняя граница MTU, которую принимает `RouterContext::SetMTU`
/// (`RouterContext.cpp:1085-1088`). Совпадает с
/// [`SSU2_MAX_PACKET_SIZE`].
pub const MTU_MAX: u32 = 1500;

/// Те же границы в `i32`: в i2pd вся арифметика MTU идёт в `int`.
const MTU_MIN_INT: i32 = 1280;
const MTU_MAX_INT: i32 = 1500;

// Границы выше должны совпадать с размерами пакетов SSU2 — проверяем
// на этапе компиляции, чтобы литералы не разъехались с политикой.
const _: () = assert!(MTU_MIN as usize == SSU2_MIN_PACKET_SIZE);
const _: () = assert!(MTU_MAX as usize == SSU2_MAX_PACKET_SIZE);

/// Фолбэк `GetMTU` для IPv4, если интерфейс не найден
/// (`util.cpp:597`).
pub const MTU_FALLBACK_V4: i32 = 620;

/// Фолбэк `GetMTU` для IPv6, если интерфейс не найден
/// (`util.cpp:597`).
pub const MTU_FALLBACK_V6: i32 = 1280;

/// Источник MTU интерфейса — i2pd `i2p::util::net::GetMTU`
/// (`util.cpp:595-604`).
///
/// Трейт нужен, чтобы конфиг мог принять подделку: тесты не должны
/// зависеть от реальных интерфейсов машины.
pub trait InterfaceMtu: Send + Sync + std::fmt::Debug {
    /// MTU интерфейса, которому принадлежит `local_address`.
    ///
    /// Как и i2pd, возвращает `int` и **сам подставляет фолбэк**
    /// ([`MTU_FALLBACK_V4`] / [`MTU_FALLBACK_V6`]), если интерфейса нет.
    fn interface_mtu(&self, local_address: IpAddr) -> i32;
}

/// Настоящее определение MTU через ОС.
///
/// Unix — `getifaddrs` + `ioctl (SIOCGIFMTU)` (как `GetMTUUnix`,
/// `util.cpp:540-593`); на прочих платформах — фолбэк, потому что
/// Windows-ветку i2pd (`GetAdaptersAddresses`) мы не переносим.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemInterfaceMtu;

impl InterfaceMtu for SystemInterfaceMtu {
    fn interface_mtu(&self, local_address: IpAddr) -> i32 {
        system::interface_mtu(local_address)
    }
}

/// Верхний предел MTU для IPv6-адреса — i2pd `GetMaxMTU`
/// (`util.cpp:660-673`).
///
/// Hurricane Electric (`2001:470::/32`, `2600:70ff::/32`) держит MTU
/// 1480; для остальных — 1500.
#[must_use]
pub const fn max_mtu_v6(addr: Ipv6Addr) -> i32 {
    let octets = addr.octets();
    let prefix = u32::from_be_bytes([octets[0], octets[1], octets[2], octets[3]]);
    match prefix {
        0x2001_0470 | 0x2600_70ff => 1480,
        _ => 1500,
    }
}

/// Кламп MTU в диапазон, который принимает `RouterContext::SetMTU`
/// (`RouterContext.cpp:1085-1088`: вне `[1280, 1500]` — адрес не
/// трогаем).
#[must_use]
pub fn clamp_mtu(mtu: u32) -> Option<u32> {
    (MTU_MIN..=MTU_MAX).contains(&mtu).then_some(mtu)
}

/// Эффективный MTU сессии — `SSU2Session::AdjustMaxPayloadSize`
/// (`SSU2Session.cpp:2987-3004`).
///
/// `local_mtu` — `ssu->mtu` своего SSU2-адреса семейства собеседника
/// (`FindLocalAddress`), `remote_mtu` — `ssu->mtu` адреса собеседника
/// (`m_Address->ssu->mtu`). `0` означает «не задан»: для своего адреса это
/// [`SSU2_MAX_PACKET_SIZE`], для собеседника — «не урезать». Результат
/// всегда в `[SSU2_MIN_PACKET_SIZE, SSU2_MAX_PACKET_SIZE]`.
///
/// Функция чистая: MTU приходит из `RouterInfo`, который может быть
/// подделан, поэтому именно здесь входные `u32` безопасно сужаются до
/// диапазона пакета — как `int`-арифметика i2pd.
#[must_use]
pub fn session_mtu(local_mtu: u32, remote_mtu: u32) -> usize {
    let mut mtu = if local_mtu == 0 {
        SSU2_MAX_PACKET_SIZE
    } else {
        mtu_usize(local_mtu)
    };
    if mtu > SSU2_MAX_PACKET_SIZE {
        mtu = SSU2_MAX_PACKET_SIZE;
    }
    let remote = mtu_usize(remote_mtu);
    if remote != 0 && remote < mtu {
        mtu = remote;
    }
    mtu.clamp(SSU2_MIN_MTU_INT, SSU2_MAX_PACKET_SIZE)
}

/// `u32` из wire в `usize` без усечения.
///
/// Поддерживаемые цели имеют `usize` не уже 32 бит, так что `try_from` не
/// падает; на гипотетической 16-битной цели значение упирается в
/// `usize::MAX`, а [`session_mtu`] всё равно клампит его до
/// [`SSU2_MAX_PACKET_SIZE`].
fn mtu_usize(mtu: u32) -> usize {
    usize::try_from(mtu).unwrap_or(usize::MAX)
}

/// Та же нижняя граница в `usize`.
const SSU2_MIN_MTU_INT: usize = 1280;

/// MTU, который `SSU2Server::SetLocalAddress` кладёт в свой RI
/// (`SSU2.cpp:169-200`).
///
/// `config_mtu` — значение `ssu2.mtu4`/`ssu2.mtu6` (`0` — автоопределение);
/// `local` — локальный адрес этого семейства (`address4`/`address6`).
/// `detect` вызывается только при `config_mtu == 0` — как в i2pd.
///
/// Возвращает уже сжатый в `[1280, 1500]` MTU: i2pd после
/// `SetLocalAddress` дополнительно зовёт `RouterContext::SetMTU`, который
/// отбрасывает всё вне диапазона, а `SetLocalAddress` сам гарантирует
/// диапазон.
#[must_use]
pub fn ssu2_local_mtu(config_mtu: u16, local: IpAddr, detect: &dyn InterfaceMtu) -> u32 {
    let mut mtu = i32::from(config_mtu);
    match local {
        IpAddr::V4(_) => {
            if mtu == 0 {
                mtu = detect.interface_mtu(local);
            }
            mtu = mtu.clamp(MTU_MIN_INT, MTU_MAX_INT);
        }
        IpAddr::V6(v6) => {
            if mtu == 0 {
                let max_mtu = max_mtu_v6(v6);
                mtu = detect.interface_mtu(local);
                if mtu > max_mtu {
                    mtu = max_mtu;
                }
            } else if mtu > MTU_MAX_INT {
                mtu = MTU_MAX_INT;
            }
            if mtu < MTU_MIN_INT {
                mtu = MTU_MIN_INT;
            }
        }
    }
    // Кламп выше гарантирует `[1280, 1500]`, обе границы положительны.
    u32::try_from(mtu).unwrap_or(MTU_MIN)
}

#[cfg(unix)]
mod system {
    use std::{ffi::CStr, net::IpAddr};

    use super::{MTU_FALLBACK_V4, MTU_FALLBACK_V6};

    pub(super) fn interface_mtu(local_address: IpAddr) -> i32 {
        let fallback = match local_address {
            IpAddr::V4(_) => MTU_FALLBACK_V4,
            IpAddr::V6(_) => MTU_FALLBACK_V6,
        };
        get_mtu_unix(local_address, fallback)
    }

    /// `GetMTUUnix` (`util.cpp:540-593`): найти интерфейс по адресу и
    /// спросить `SIOCGIFMTU`.
    fn get_mtu_unix(local_address: IpAddr, fallback: i32) -> i32 {
        let mut ifaddrs: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: `getifaddrs` заполняет указатель списком, который надо
        // освободить `freeifaddrs`; до этого момента список жив.
        if unsafe { libc::getifaddrs(&raw mut ifaddrs) } == -1 {
            return fallback;
        }

        let mut mtu = fallback;
        let mut cursor = ifaddrs;
        while !cursor.is_null() {
            // SAFETY: `cursor` — элемент списка, пока не освободили.
            let ifa = unsafe { &*cursor };
            if !ifa.ifa_addr.is_null() && address_matches(ifa, local_address) {
                // SAFETY: `ifa_name` — NUL-терминированная строка от ядра.
                let name = unsafe { CStr::from_ptr(ifa.ifa_name) };
                mtu = interface_mtu_by_name(name, local_address, fallback);
                break;
            }
            cursor = ifa.ifa_next;
        }

        // SAFETY: список получен из `getifaddrs` и ещё не освобождён.
        unsafe { libc::freeifaddrs(ifaddrs) };
        mtu
    }

    /// Совпадает ли адрес интерфейса с искомым (как `memcmp` в i2pd).
    fn address_matches(ifa: &libc::ifaddrs, local_address: IpAddr) -> bool {
        // SAFETY: `ifa_addr` ненулевой (проверено вызывающим) и указывает
        // на `sockaddr` нужного семейства, которое сообщает `sa_family`.
        let family = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
        match local_address {
            IpAddr::V4(v4) => {
                if family != libc::AF_INET {
                    return false;
                }
                // SAFETY: семейство `AF_INET` — это `sockaddr_in`.
                let sin = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in>()) };
                // `s_addr` — сетевой порядок байт в памяти; `to_ne_bytes`
                // отдаёт ровно эти байты.
                sin.sin_addr.s_addr.to_ne_bytes() == v4.octets()
            }
            IpAddr::V6(v6) => {
                if family != libc::AF_INET6 {
                    return false;
                }
                // SAFETY: семейство `AF_INET6` — это `sockaddr_in6`.
                let sin6 = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in6>()) };
                sin6.sin6_addr.s6_addr == v6.octets()
            }
        }
    }

    /// `ioctl (fd, SIOCGIFMTU)` для интерфейса `name`.
    fn interface_mtu_by_name(name: &CStr, local_address: IpAddr, fallback: i32) -> i32 {
        let family = match local_address {
            IpAddr::V4(_) => libc::AF_INET,
            IpAddr::V6(_) => libc::AF_INET6,
        };
        let mut ifr = std::mem::MaybeUninit::<libc::ifreq>::zeroed();
        // SAFETY: `ifreq` — POD, нули допустимы; поле имени копируется ниже.
        let mut ifr = unsafe { ifr.assume_init_mut() };
        let bytes = name.to_bytes();
        // `strncpy (ifr_name, ifa_name, IFNAMSIZ-1)` в i2pd: байты как есть,
        // остаток — нули (их уже дал `zeroed`). Ядро не отдаёт имена
        // длиннее `IFNAMSIZ`, но границу всё равно проверяем.
        if bytes.len() >= libc::IFNAMSIZ {
            return fallback;
        }
        // SAFETY: `ifr_name` — `[c_char; IFNAMSIZ]`, `bytes` короче.
        unsafe {
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr().cast::<libc::c_char>(),
                ifr.ifr_name.as_mut_ptr(),
                bytes.len(),
            );
        }

        // SAFETY: обычные сисколлы; `fd` закрывается ниже.
        let fd = unsafe { libc::socket(family, libc::SOCK_DGRAM, 0) };
        if fd < 0 {
            return fallback;
        }
        // SAFETY: `ifr` заполнен, `fd` — наш дескриптор.
        let result = unsafe { libc::ioctl(fd, libc::SIOCGIFMTU, &raw mut ifr) };
        // SAFETY: `fd` получен из `socket`.
        unsafe { libc::close(fd) };
        if result < 0 {
            return fallback;
        }
        // SAFETY: при успешном `SIOCGIFMTU` ядро заполнило `ifru_mtu`.
        unsafe { ifr.ifr_ifru.ifru_mtu }
    }
}

#[cfg(not(unix))]
mod system {
    use std::net::IpAddr;

    use super::{MTU_FALLBACK_V4, MTU_FALLBACK_V6};

    pub(super) fn interface_mtu(local_address: IpAddr) -> i32 {
        match local_address {
            IpAddr::V4(_) => MTU_FALLBACK_V4,
            IpAddr::V6(_) => MTU_FALLBACK_V6,
        }
    }
}
