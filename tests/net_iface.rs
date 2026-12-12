//! Поиск Yggdrasil-адреса среди интерфейсов
//! (`GetYggdrasilAddress`/`IsLocalAddress`, `util.cpp:700-807`).
//!
//! Перебор `getifaddrs` подменён [`FakeInterfaces`]: i2pd берёт первый
//! IPv6-адрес с первым байтом `0x02`/`0x03` в порядке, который отдала
//! ОС, поэтому порядок в подделке — часть проверки.

use std::net::Ipv6Addr;

use uu_i2p::net_iface::{
    InterfaceAddresses, SystemInterfaceAddresses, find_yggdrasil_address, has_address,
};

#[derive(Debug)]
struct FakeInterfaces(Vec<Ipv6Addr>);

impl InterfaceAddresses for FakeInterfaces {
    fn ipv6_addresses(&self) -> Vec<Ipv6Addr> {
        self.0.clone()
    }
}

fn addr(s: &str) -> Ipv6Addr {
    s.parse().expect("IPv6")
}

#[test]
fn finds_first_yggdrasil_in_interface_order() {
    let interfaces = FakeInterfaces(vec![
        addr("::1"),
        addr("fe80::1"),
        addr("2001:db8::1"),
        addr("201:2:3:4::5"),
        addr("300::1"),
    ]);
    assert_eq!(
        find_yggdrasil_address(&interfaces),
        Some(addr("201:2:3:4::5")),
        "берётся первый 0200::/7, а не последний"
    );
}

#[test]
fn no_yggdrasil_means_none() {
    let interfaces = FakeInterfaces(vec![addr("::1"), addr("2a00:1450::1")]);
    assert_eq!(find_yggdrasil_address(&interfaces), None);
    assert_eq!(
        find_yggdrasil_address(&FakeInterfaces(Vec::new())),
        None,
        "пустой список интерфейсов"
    );
}

#[test]
fn explicit_address_must_be_local() {
    // `IsLocalAddress` у i2pd — это `GetMTUUnix(addr, 0) > 0`, то есть
    // адрес должен быть среди интерфейсов; Yggdrasil сам по себе этого
    // не гарантирует.
    let interfaces = FakeInterfaces(vec![addr("200::1"), addr("2a00::1")]);
    assert!(has_address(&interfaces, addr("200::1")));
    assert!(!has_address(&interfaces, addr("201::1")));
    assert!(!has_address(&interfaces, addr("::1")));
}

#[test]
fn system_source_does_not_panic() {
    // Настоящий `getifaddrs`: значения зависят от машины, поэтому
    // проверяем только то, что перебор не падает и не возвращает
    // мусорного ygg-адреса из пустого списка.
    let addresses = SystemInterfaceAddresses.ipv6_addresses();
    for ip in &addresses {
        let expected = uu_i2p::net_util::is_yggdrasil_v6(*ip);
        let found = find_yggdrasil_address(&FakeInterfaces(vec![*ip])).is_some();
        assert!(expected == found, "{ip}");
    }
}
