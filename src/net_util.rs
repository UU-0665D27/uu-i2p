//! Сетевые утилиты `i2p::util::net`.
//!
//! Здесь [`is_reserved_range`] — зеркало
//! `i2p::util::net::IsInReservedRange` (`libi2pd/util.cpp`), а также
//! [`select_random_port`]/[`is_reserved_port`] — `SelectRandomPort` и
//! `IsPortInReservedRange` (`RouterContext.cpp:250-260`,
//! `util.cpp:686-701`). [`is_reserved_range`] нужна транспортам в двух
//! местах:
//!
//! - NTCP2: входящее соединение с reserved-адреса отвергается, пока в
//!   конфиге не выключена проверка (`Ntcp2Local::accept_reserved`);
//! - SSU2: `PeerTest` msg 2 не должен приводить к msg 5 на
//!   non-routable адрес (`SSU2Session.cpp:2704`, фикс `5d082222`).
//!
//! ## Отличия от i2pd
//!
//! Нет. Верхняя граница `198.18.0.0/15` здесь исправлена
//! (`198.19.255.255`), потому что это уже сделано апстримом в `55fde4b6`;
//! см. `notes/i2pd-bugs.md`, п. 10.
//!
//! Как и в i2pd (`util.cpp:811`), unspecified-адрес (`0.0.0.0`/`::`)
//! reserved **не** считается, хотя `0.0.0.0/8` и `::` есть в таблицах
//! ниже: проверка `is_unspecified` стоит до них. Yggdrasil (`0200::/7`,
//! первый байт `0x02`/`0x03`) reserved считается, как и в i2pd
//! (`IsYggdrasilAddress`, `util.cpp:675-684`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Адрес из reserved-диапазона (i2pd `i2p::util::net::IsInReservedRange`).
#[must_use]
pub fn is_reserved_range(ip: IpAddr) -> bool {
    // i2pd: `if (host.is_unspecified ()) return false;` (`util.cpp:811`).
    if ip.is_unspecified() {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => is_reserved_v4(v4),
        IpAddr::V6(v6) => is_reserved_v6(v6) || is_yggdrasil_v6(v6),
    }
}

/// Yggdrasil-адрес: IPv6, первый байт `0x02` или `0x03`
/// (`IsYggdrasilAddress`, `util.cpp:675-684`).
#[must_use]
pub const fn is_yggdrasil_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(_) => false,
        IpAddr::V6(v6) => is_yggdrasil_v6(v6),
    }
}

/// То же для уже разобранного IPv6 (`IsYggdrasilAddress`, `util.cpp:675-684`).
#[must_use]
pub const fn is_yggdrasil_v6(ip: Ipv6Addr) -> bool {
    matches!(ip.octets()[0], 0x02 | 0x03)
}

/// IPv4-диапазоны, которые i2pd считает reserved.
fn is_reserved_v4(ip: Ipv4Addr) -> bool {
    const RANGES: &[(&[u8; 4], &[u8; 4])] = &[
        (b"\x00\x00\x00\x00", b"\x00\xff\xff\xff"),
        (b"\x0a\x00\x00\x00", b"\x0a\xff\xff\xff"),
        (b"\x64\x40\x00\x00", b"\x64\x7f\xff\xff"),
        (b"\x7f\x00\x00\x00", b"\x7f\xff\xff\xff"),
        (b"\xa9\xfe\x00\x00", b"\xa9\xfe\xff\xff"),
        (b"\xac\x10\x00\x00", b"\xac\x1f\xff\xff"),
        (b"\xc0\x00\x00\x00", b"\xc0\x00\x00\xff"),
        (b"\xc0\x00\x02\x00", b"\xc0\x00\x02\xff"),
        (b"\xc0\x58\x63\x00", b"\xc0\x58\x63\xff"),
        (b"\xc0\xa8\x00\x00", b"\xc0\xa8\xff\xff"),
        (b"\xc6\x12\x00\x00", b"\xc6\x13\xff\xff"),
        (b"\xc6\x33\x64\x00", b"\xc6\x33\x64\xff"),
        (b"\xcb\x00\x71\x00", b"\xcb\x00\x71\xff"),
        (b"\xe0\x00\x00\x00", b"\xff\xff\xff\xff"),
    ];
    let bytes = ip.octets();
    RANGES.iter().any(|(lo, hi)| bytes >= **lo && bytes <= **hi)
}

/// IPv6-диапазоны, которые i2pd считает reserved.
fn is_reserved_v6(ip: Ipv6Addr) -> bool {
    const RANGES: &[(&[u8; 16], &[u8; 16])] = &[
        // NAT64
        (
            b"\x00\x64\xff\x9b\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            b"\x00\x64\xff\x9b\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff",
        ),
        // документация
        (
            b"\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            b"\x20\x01\x0d\xb8\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff",
        ),
        // unique local
        (
            b"\xfc\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            b"\xfd\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff",
        ),
        // link-local
        (
            b"\xfe\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            b"\xfe\xbf\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff",
        ),
        // multicast
        (
            b"\xff\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff",
        ),
        // unspecified и loopback
        (
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        ),
        (
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01",
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01",
        ),
        // IPv4-mapped
        (
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x00\x00\x00\x00",
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff",
        ),
    ];
    let bytes = ip.octets();
    RANGES.iter().any(|(lo, hi)| bytes >= **lo && bytes <= **hi)
}

/// Порт, который i2pd не выбирает для роутера
/// (`IsPortInReservedRange`, `util.cpp:686-701`).
///
/// Список дословный: IANA-порты известных сервисов плюс Tor browser
/// (9150) и Intel AMT (16992-16995).
#[must_use]
pub fn is_reserved_port(port: u16) -> bool {
    const RESERVED: &[u16] = &[
        9119, 9150, 9306, 9312, 9389, 9418, 9535, 9536, 9695, 9800, 9899, 10000, 10050, 10051,
        10110, 10212, 10933, 11001, 11112, 11235, 11371, 12222, 12223, 13075, 13400, 13720, 13721,
        13724, 13782, 13783, 13785, 13786, 15345, 16992, 16993, 16994, 16995, 17224, 17225, 17500,
        18104, 19788, 19812, 19813, 19814, 19999, 20000, 24465, 24554, 26000, 27000, 27001, 27002,
        27003, 27004, 27005, 27006, 27007, 27008, 27009, 28000,
    ];
    RESERVED.contains(&port)
}

/// Случайный порт I2P-диапазона (`SelectRandomPort`,
/// `RouterContext.cpp:250-260`).
///
/// i2pd берёт `rand () % (30777 - 9111) + 9111` и повторяет, пока порт
/// в reserved-списке. Один такой порт используется для всех адресов
/// `RouterInfo` (`port = 0` в конфиге).
#[must_use]
pub fn select_random_port() -> u16 {
    loop {
        let port = rand::random_range(9111..30777_u16);
        if !is_reserved_port(port) {
            return port;
        }
    }
}
