//! Поиск Yggdrasil-адреса среди локальных интерфейсов
//! (i2pd `GetYggdrasilAddress`, `util.cpp:700-790`).
//!
//! i2pd при `meshnets.yggdrasil = true` без `meshnets.yggaddress`
//! перебирает `getifaddrs` и берёт **первый** IPv6-адрес с первым байтом
//! `0x02`/`0x03` (`GetLocalIPV6Address` + `IsYggdrasilAddress`). Тот же
//! список используется для проверки, что явно заданный `yggaddress`
//! действительно локальный (`IsLocalAddress`, `util.cpp:797-807`).
//!
//! ## Шов
//!
//! Сисколл спрятан за [`InterfaceAddresses`]. Решения — чистые функции
//! [`find_yggdrasil_address`] и [`has_address`]; тесты и конфиг могут
//! подставить список адресов, не завися от машины.
//!
//! Windows-ветка i2pd (`GetAdaptersAddresses`) не переносится: на
//! не-unix список пуст, ygg-адрес придётся задать явно.

use std::net::Ipv6Addr;

use crate::net_util::is_yggdrasil_v6;

/// Источник локальных IPv6-адресов — i2pd `getifaddrs` +
/// `GetLocalIPV6Address`.
pub trait InterfaceAddresses: Send + Sync + std::fmt::Debug {
    /// Все IPv6-адреса интерфейсов в порядке, который отдаёт ОС.
    ///
    /// Дубликаты и link-local не фильтруются: выбор делает
    /// [`find_yggdrasil_address`], как предикат в i2pd.
    fn ipv6_addresses(&self) -> Vec<Ipv6Addr>;
}

/// Первый Yggdrasil-адрес из списка (`GetYggdrasilAddress`).
#[must_use]
pub fn find_yggdrasil_address(source: &dyn InterfaceAddresses) -> Option<Ipv6Addr> {
    source
        .ipv6_addresses()
        .into_iter()
        .find(|addr| is_yggdrasil_v6(*addr))
}

/// Есть ли `addr` среди локальных IPv6-адресов
/// (i2pd `IsLocalAddress`: `GetMTUUnix(addr, 0) > 0`).
#[must_use]
pub fn has_address(source: &dyn InterfaceAddresses, addr: Ipv6Addr) -> bool {
    source.ipv6_addresses().contains(&addr)
}

/// Настоящий перебор интерфейсов через `getifaddrs`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemInterfaceAddresses;

impl InterfaceAddresses for SystemInterfaceAddresses {
    fn ipv6_addresses(&self) -> Vec<Ipv6Addr> {
        system::ipv6_addresses()
    }
}

#[cfg(unix)]
mod system {
    use std::net::Ipv6Addr;

    pub(super) fn ipv6_addresses() -> Vec<Ipv6Addr> {
        let mut out = Vec::new();
        let mut ifaddrs: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: `getifaddrs` заполняет указатель списком, который надо
        // освободить `freeifaddrs`; до этого момента список жив.
        if unsafe { libc::getifaddrs(&raw mut ifaddrs) } == -1 {
            return out;
        }

        let mut cursor = ifaddrs;
        while !cursor.is_null() {
            // SAFETY: `cursor` — элемент списка, пока не освободили.
            let ifa = unsafe { &*cursor };
            if !ifa.ifa_addr.is_null() {
                // SAFETY: `ifa_addr` ненулевой и сообщает семейство.
                let family = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
                if family == libc::AF_INET6 {
                    // SAFETY: семейство `AF_INET6` — это `sockaddr_in6`.
                    let sin6 = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in6>()) };
                    out.push(Ipv6Addr::from(sin6.sin6_addr.s6_addr));
                }
            }
            cursor = ifa.ifa_next;
        }

        // SAFETY: список получен из `getifaddrs` и ещё не освобождён.
        unsafe { libc::freeifaddrs(ifaddrs) };
        out
    }
}

#[cfg(not(unix))]
mod system {
    use std::net::Ipv6Addr;

    pub(super) fn ipv6_addresses() -> Vec<Ipv6Addr> {
        Vec::new()
    }
}
