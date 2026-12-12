//! `i2p::util::net::IsInReservedRange` (`src/net_util.rs`).
//!
//! Таблицы повторяют `libi2pd/util.cpp:808-861`; проверяем границы
//! диапазонов и два особых случая: unspecified — не reserved, Yggdrasil
//! (`02xx::/7`) — reserved.

use std::net::IpAddr;

use uu_i2p::net_util::{is_reserved_range, is_yggdrasil_address, is_yggdrasil_v6};

fn v4(s: &str) -> IpAddr {
    s.parse::<std::net::Ipv4Addr>().expect("v4").into()
}

fn v6(s: &str) -> IpAddr {
    s.parse::<std::net::Ipv6Addr>().expect("v6").into()
}

#[track_caller]
fn yes(addr: IpAddr) {
    assert!(is_reserved_range(addr), "{addr} должен быть reserved");
}

#[track_caller]
fn no(addr: IpAddr) {
    assert!(!is_reserved_range(addr), "{addr} не должен быть reserved");
}

#[test]
fn ipv4_ranges_bounds() {
    for (first, last, next) in [
        ("0.0.0.1", "0.255.255.255", "1.0.0.0"),
        ("10.0.0.0", "10.255.255.255", "11.0.0.0"),
        ("100.64.0.0", "100.127.255.255", "100.128.0.0"),
        ("127.0.0.1", "127.255.255.255", "128.0.0.0"),
        ("169.254.0.0", "169.254.255.255", "169.255.0.0"),
        ("172.16.0.0", "172.31.255.255", "172.32.0.0"),
        ("192.0.0.0", "192.0.0.255", "192.0.1.0"),
        ("192.0.2.0", "192.0.2.255", "192.0.3.0"),
        ("192.88.99.0", "192.88.99.255", "192.88.100.0"),
        ("192.168.0.0", "192.168.255.255", "192.169.0.0"),
        ("198.18.0.0", "198.19.255.255", "198.20.0.0"),
        ("198.51.100.0", "198.51.100.255", "198.51.101.0"),
        ("203.0.113.0", "203.0.113.255", "203.0.114.0"),
        ("224.0.0.0", "255.255.255.255", "223.255.255.255"),
    ] {
        yes(v4(first));
        yes(v4(last));
        no(v4(next));
    }
}

#[test]
fn ipv4_public_addresses_are_not_reserved() {
    for addr in ["1.1.1.1", "8.8.8.8", "93.184.216.34", "198.20.0.1"] {
        no(v4(addr));
    }
}

#[test]
fn ipv4_unspecified_is_not_reserved() {
    // i2pd проверяет `is_unspecified` до таблиц.
    no(v4("0.0.0.0"));
}

#[test]
fn ipv6_ranges_bounds() {
    for (first, last, next) in [
        (
            "64:ff9b::",
            "64:ff9b:ffff:ffff:ffff:ffff:ffff:ffff",
            "64:ff9c::",
        ),
        (
            "2001:db8::",
            "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:db9::",
        ),
        (
            "fc00::",
            "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fe00::",
        ),
        (
            "fe80::",
            "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fec0::",
        ),
        (
            "ff00::",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "feff::",
        ),
        ("::1", "::1", "::2"),
        ("::ffff:0.0.0.0", "::ffff:255.255.255.255", "::1:0:0:0"),
    ] {
        yes(v6(first));
        yes(v6(last));
        no(v6(next));
    }
}

#[test]
fn ipv6_unspecified_is_not_reserved() {
    no(v6("::"));
}

#[test]
fn ipv6_public_addresses_are_not_reserved() {
    for addr in ["2606:4700::1111", "2a00:1450::1", "400::1"] {
        no(v6(addr));
    }
}

#[test]
fn yggdrasil_is_reserved() {
    // Первый байт 0x02/0x03 — Yggdrasil (`IsYggdrasilAddress`).
    yes(v6("200::1"));
    yes(v6("300::1"));
    // 0x2a — не Yggdrasil.
    no(v6("2a00::1"));
}

#[test]
fn yggdrasil_address_is_first_byte_02_or_03() {
    // `IsYggdrasilAddress` (`util.cpp:675-684`) смотрит только первый
    // байт: `0x02` и `0x03` — Yggdrasil, соседние значения — нет.
    assert!(is_yggdrasil_address(v6("200::1")));
    assert!(is_yggdrasil_address(v6(
        "3ff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
    )));
    assert!(is_yggdrasil_v6("200::1".parse().unwrap()));

    for addr in ["1ff::1", "400::1", "2a00::1", "::1", "::"] {
        assert!(!is_yggdrasil_address(v6(addr)), "{addr} не Yggdrasil");
    }
    // IPv4 Yggdrasil-адресом быть не может.
    assert!(!is_yggdrasil_address(v4("2.0.0.1")));
    assert!(!is_yggdrasil_address(v4("3.0.0.1")));
}

#[test]
fn yggdrasil_is_not_a_special_case_of_unspecified() {
    // `::` отсекается `is_unspecified` до проверки Yggdrasil, а
    // `200::` — уже Yggdrasil (первый байт 0x02).
    assert!(!is_yggdrasil_address(v6("::")));
    assert!(is_yggdrasil_address(v6("200::")));
}
