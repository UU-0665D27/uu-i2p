#![no_main]

//! Фаззинг фильтра входящих NTCP2-соединений
//! (`NTCP2Server::HandleAccept`/`HandleAcceptV6`,
//! `libi2pd/NTCP2.cpp:2024-2032`, `:2067-2082`).
//!
//! i2pd проверяет v4- и v6-acceptor по-разному: обе ветки отвергают
//! reserved-адрес (`Transports::IsInReservedRange`), но v6 пропускает
//! Yggdrasil, который эта проверка считает reserved
//! (`IsYggdrasilAddress`, `util.cpp:675-684`). [`accepts_incoming_ip`]
//! сводит это к одному правилу, общему для всех listener'ов.
//!
//! Behavior assert'ы на любом адресе и `accept_reserved`:
//!
//! - `accept_reserved` пропускает всё (`reservedrange = false`);
//! - Yggdrasil (`0200::/7`, первый байт `0x02`/`0x03`) проходит всегда;
//! - остальной reserved-адрес отвергается;
//! - результат в точности равен объединению правил i2pd
//!   `!IsInReservedRange || IsYggdrasilAddress`;
//! - IPv4-адрес никогда не считается Yggdrasil.

use libfuzzer_sys::fuzz_target;
use uu_i2p::net_util::{is_reserved_range, is_yggdrasil_address};
use uu_i2p::ntcp2_pool::accepts_incoming_ip;

fuzz_target!(|data: &[u8]| {
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };
    let accept_reserved = flags & 1 != 0;

    let mut v6 = [0_u8; 16];
    for (slot, byte) in v6.iter_mut().zip(rest) {
        *slot = *byte;
    }
    let mut v4 = [0_u8; 4];
    for (slot, byte) in v4.iter_mut().zip(rest) {
        *slot = *byte;
    }

    for ip in [
        std::net::IpAddr::V6(std::net::Ipv6Addr::from(v6)),
        std::net::IpAddr::V4(std::net::Ipv4Addr::from(v4)),
    ] {
        let actual = accepts_incoming_ip(ip, accept_reserved);
        let ygg = is_yggdrasil_address(ip);
        let reserved = is_reserved_range(ip);
        assert_eq!(actual, accept_reserved || ygg || !reserved, "{ip}");
        if accept_reserved || ygg {
            assert!(actual, "{ip}");
        }
        if !accept_reserved && reserved && !ygg {
            assert!(!actual, "{ip}");
        }
        if ip.is_ipv4() {
            assert!(!ygg);
        }
    }
});
