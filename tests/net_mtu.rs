//! MTU интерфейса: `GetMTU`/`GetMaxMTU` и то, как из них получается MTU
//! SSU2-адреса (`src/net_mtu.rs`).
//!
//! Сисколлы подменены подделкой [`InterfaceMtu`]: тест не должен зависеть
//! от интерфейсов машины и не требует root'а.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use uu_i2p::{
    net_mtu::{
        InterfaceMtu, MTU_FALLBACK_V4, MTU_FALLBACK_V6, MTU_MAX, MTU_MIN, SystemInterfaceMtu,
        clamp_mtu, max_mtu_v6, ssu2_local_mtu,
    },
    ssu2_policy::{SSU2_MAX_PACKET_SIZE, SSU2_MIN_PACKET_SIZE},
};

/// Подделка `GetMTU`: фиксированный ответ на любой адрес.
#[derive(Debug, Clone, Copy)]
struct Fixed(i32);

impl InterfaceMtu for Fixed {
    fn interface_mtu(&self, _local_address: IpAddr) -> i32 {
        self.0
    }
}

/// Подделка, которая паникует при вызове: значит, i2pd не должен был
/// определять MTU (задан явно).
#[derive(Debug, Clone, Copy)]
struct Untouchable;

impl InterfaceMtu for Untouchable {
    fn interface_mtu(&self, _local_address: IpAddr) -> i32 {
        panic!("GetMTU не должен вызываться при явном ssu2.mtu");
    }
}

fn v4() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
}

fn v6(addr: [u8; 16]) -> IpAddr {
    IpAddr::V6(Ipv6Addr::from(addr))
}

#[test]
fn bounds_match_ssu2_packet_sizes() {
    // `RouterContext::SetMTU` (`RouterContext.cpp:1085-1088`) принимает ровно
    // диапазон размеров пакета SSU2.
    assert_eq!(MTU_MIN, 1280);
    assert_eq!(MTU_MAX, 1500);
    assert_eq!(MTU_MIN as usize, SSU2_MIN_PACKET_SIZE);
    assert_eq!(MTU_MAX as usize, SSU2_MAX_PACKET_SIZE);
    // `GetMTU`-фолбэки (`util.cpp:597`).
    assert_eq!(MTU_FALLBACK_V4, 620);
    assert_eq!(MTU_FALLBACK_V6, 1280);
}

#[test]
fn clamp_rejects_out_of_range() {
    // Квирк i2pd: фолбэк IPv4 (620) меньше нижней границы, поэтому адрес с
    // ним до `SetMTU` не доходит — значение надо поднять до 1280.
    assert_eq!(clamp_mtu(620), None);
    assert_eq!(clamp_mtu(1279), None);
    assert_eq!(clamp_mtu(1280), Some(1280));
    assert_eq!(clamp_mtu(1400), Some(1400));
    assert_eq!(clamp_mtu(1500), Some(1500));
    assert_eq!(clamp_mtu(1501), None);
    assert_eq!(clamp_mtu(0), None);
}

#[test]
fn max_mtu_v6_covers_hurricane_electric() {
    // `util.cpp:660-673`: префиксы `2001:470::/32` и `2600:70ff::/32`.
    assert_eq!(max_mtu_v6("2001:470:1f0a::1".parse().expect("addr")), 1480);
    assert_eq!(max_mtu_v6("2600:70ff:1::1".parse().expect("addr")), 1480);
    // Рядом, но не тот префикс.
    assert_eq!(max_mtu_v6("2001:471:1f0a::1".parse().expect("addr")), 1500);
    assert_eq!(max_mtu_v6("2600:70fe:1::1".parse().expect("addr")), 1500);
    assert_eq!(max_mtu_v6("2001:db8::1".parse().expect("addr")), 1500);
}

#[test]
fn explicit_config_mtu_skips_detection() {
    // i2pd: `if (!mtu) mtu = GetMTU (...)` — заданный MTU детект не трогает.
    let mtu = ssu2_local_mtu(1400, v4(), &Untouchable);
    assert_eq!(mtu, 1400);
    let mtu = ssu2_local_mtu(
        1400,
        v6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        &Untouchable,
    );
    assert_eq!(mtu, 1400);
}

#[test]
fn explicit_config_mtu_is_clamped() {
    // `SSU2.cpp:178-179` (v4) и `:194-196` (v6): явное значение зажимается
    // в `[SSU2_MIN_PACKET_SIZE, SSU2_MAX_PACKET_SIZE]`.
    assert_eq!(ssu2_local_mtu(900, v4(), &Untouchable), 1280);
    assert_eq!(ssu2_local_mtu(9000, v4(), &Untouchable), 1500);
    assert_eq!(ssu2_local_mtu(900, v6([0u8; 16]), &Untouchable), 1280);
    // v6 с явным значением выше `SUU2_MAX_PACKET_SIZE` — тоже 1500, даже
    // для Hurricane Electric (`GetMaxMTU` вызывается только при детекте).
    assert_eq!(
        ssu2_local_mtu(
            9000,
            v6([0x20, 0x01, 0x04, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            &Untouchable
        ),
        1500
    );
}

#[test]
fn detected_mtu_v4_is_clamped_to_minimum() {
    // Квирк i2pd (`util.cpp:597` + `SSU2.cpp:178-179`): интерфейс не найден —
    // фолбэк 620, но `SetLocalAddress` требует не меньше 1280.
    assert_eq!(ssu2_local_mtu(0, v4(), &Fixed(MTU_FALLBACK_V4)), 1280);
    // Реальные 9000 (loopback) сжимаются до 1500.
    assert_eq!(ssu2_local_mtu(0, v4(), &Fixed(9000)), 1500);
    // Нормальный MTU проходит как есть.
    assert_eq!(ssu2_local_mtu(0, v4(), &Fixed(1400)), 1400);
}

#[test]
fn detected_mtu_v6_respects_get_max_mtu() {
    let he = v6([0x20, 0x01, 0x04, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let other = v6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    // Интерфейс отдаёт 1500, но для HE `GetMaxMTU` = 1480.
    assert_eq!(ssu2_local_mtu(0, he, &Fixed(1500)), 1480);
    // Уже 1480 — не растягиваем.
    assert_eq!(ssu2_local_mtu(0, he, &Fixed(1400)), 1400);
    // Остальным — 1500.
    assert_eq!(ssu2_local_mtu(0, other, &Fixed(1500)), 1500);
    // Фолбэк IPv6 (1280) — уже нижней границы, остаётся 1280.
    assert_eq!(ssu2_local_mtu(0, other, &Fixed(MTU_FALLBACK_V6)), 1280);
    // 9000 (loopback) → 1500, для HE → 1480.
    assert_eq!(ssu2_local_mtu(0, other, &Fixed(9000)), 1500);
    assert_eq!(ssu2_local_mtu(0, he, &Fixed(9000)), 1480);
}

#[test]
fn system_source_returns_fallback_for_unassigned_address() {
    // Адрес, которого заведомо нет на интерфейсах (`TEST-NET-1`).
    let mtu = SystemInterfaceMtu.interface_mtu(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    assert_eq!(mtu, MTU_FALLBACK_V4);
    let mtu = SystemInterfaceMtu.interface_mtu(IpAddr::V6(Ipv6Addr::LOCALHOST));
    // ::1 обычно есть только на loopback; конкретное значение зависит от
    // машины, но диапазон `GetMTU` предсказуем.
    assert!(mtu > 0, "MTU loopback должен быть положительным");
}
