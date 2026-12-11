#![no_main]

//! Фаззинг числовых решений MTU (`src/net_mtu.rs`).
//!
//! MTU приходит из двух недоверенных мест: `RouterInfo` собеседника
//! (`ssu->mtu`) и собственный RI, собранный из конфига/`GetMTU`. Оба —
//! `u32`/`int` с произвольным значением, а i2pd дальше считает в `int`
//! и клампит в `[1280, 1500]`. Цель подаёт произвольные
//! `ssu2.mtu4/6`, результат «`GetMTU`», MTU собеседника и IPv6-адрес во
//! все чистые функции и сверяет их с независимой эталонной арифметикой.
//!
//! Behavior assert'ы:
//!
//! - `ssu2_local_mtu` всегда в `[1280, 1500]` (значение вне диапазона не
//!   должно попасть в RI: `RouterContext::SetMTU` его отбросит);
//! - `ssu2_local_mtu` равен `clamp(config)` при явном MTU (детект не
//!   вызывается — проверяется счётчиком обращений) и
//!   `clamp(min(GetMTU, GetMaxMTU))` при `0`;
//! - `GetMaxMTU` для Hurricane Electric — 1480, иначе 1500;
//! - `session_mtu` всегда в `[1280, 1500]`, равен
//!   `clamp(min(свой или 1500, MTU собеседника))` и никогда не больше
//!   своего MTU, когда собеседник его не урезает;
//! - `max_payload_size` = MTU − IP-заголовок (20/40) − 8 − 32 и
//!   положителен: отрицательный payload — это усечение `size_t` в i2pd
//!   (`notes/i2pd-bugs.md`, п. 30), то есть находка.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};

use libfuzzer_sys::fuzz_target;
use uu_i2p::{
    net_mtu::{InterfaceMtu, MTU_MAX, MTU_MIN, clamp_mtu, max_mtu_v6, session_mtu, ssu2_local_mtu},
    ssu2_policy::{I2pdPolicy, SSU2_IPV4_HEADER_SIZE, SSU2_IPV6_HEADER_SIZE, Ssu2Policy},
};

/// Подделка `GetMTU`, которая считает обращения.
#[derive(Debug)]
struct Probe {
    value: i32,
    calls: AtomicUsize,
}

impl InterfaceMtu for Probe {
    fn interface_mtu(&self, _local_address: IpAddr) -> i32 {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.value
    }
}

/// Независимый эталон `SetLocalAddress` (`SSU2.cpp:169-200`).
fn reference_local_mtu(config_mtu: u16, local: IpAddr, detected: i32) -> u32 {
    let mut mtu = i64::from(config_mtu);
    if mtu == 0 {
        mtu = i64::from(detected);
        if let IpAddr::V6(v6) = local {
            let max = i64::from(reference_max_mtu_v6(v6));
            if mtu > max {
                mtu = max;
            }
        }
    }
    u32::try_from(mtu.clamp(i64::from(MTU_MIN), i64::from(MTU_MAX))).expect("кламп в u32")
}

/// Независимый эталон `GetMaxMTU` (`util.cpp:660-673`).
fn reference_max_mtu_v6(addr: Ipv6Addr) -> i32 {
    let [a, b, c, d, ..] = addr.octets();
    let prefix = u32::from_be_bytes([a, b, c, d]);
    if prefix == 0x2001_0470 || prefix == 0x2600_70ff {
        1480
    } else {
        1500
    }
}

/// Независимый эталон `AdjustMaxPayloadSize` (`SSU2Session.cpp:2987-3004`).
fn reference_session_mtu(local_mtu: u32, remote_mtu: u32) -> u32 {
    let mut mtu = if local_mtu == 0 {
        i64::from(MTU_MAX)
    } else {
        i64::from(local_mtu)
    };
    if mtu > i64::from(MTU_MAX) {
        mtu = i64::from(MTU_MAX);
    }
    let remote = i64::from(remote_mtu);
    if remote != 0 && remote < mtu {
        mtu = remote;
    }
    u32::try_from(mtu.clamp(i64::from(MTU_MIN), i64::from(MTU_MAX))).expect("кламп в u32")
}

fn u16_at(data: &[u8], at: usize) -> u16 {
    let a = data.get(at).copied().unwrap_or(0);
    let b = data.get(at.saturating_add(1)).copied().unwrap_or(0);
    u16::from_be_bytes([a, b])
}

fn u32_at(data: &[u8], at: usize) -> u32 {
    let mut bytes = [0u8; 4];
    for (i, slot) in bytes.iter_mut().enumerate() {
        *slot = data.get(at.saturating_add(i)).copied().unwrap_or(0);
    }
    u32::from_be_bytes(bytes)
}

fuzz_target!(|data: &[u8]| {
    let v6 = data.get(4).is_some_and(|b| b & 1 == 1);
    let config_mtu = u16_at(data, 0);
    let detected = i32::from_be_bytes([
        data.get(2).copied().unwrap_or(0),
        data.get(3).copied().unwrap_or(0),
        data.get(4).copied().unwrap_or(0),
        data.get(5).copied().unwrap_or(0),
    ]);
    let mut addr = [0u8; 16];
    for (i, slot) in addr.iter_mut().enumerate() {
        *slot = data.get(6 + i).copied().unwrap_or(0);
    }
    let local = if v6 {
        IpAddr::V6(Ipv6Addr::from(addr))
    } else {
        IpAddr::V4(Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]))
    };

    // --- `GetMaxMTU` -----------------------------------------------------
    assert_eq!(
        max_mtu_v6(Ipv6Addr::from(addr)),
        reference_max_mtu_v6(Ipv6Addr::from(addr))
    );

    // --- `ssu2_local_mtu` ------------------------------------------------
    let probe = Probe {
        value: detected,
        calls: AtomicUsize::new(0),
    };
    let mtu = ssu2_local_mtu(config_mtu, local, &probe);
    assert!(
        (MTU_MIN..=MTU_MAX).contains(&mtu),
        "локальный MTU {mtu} вне [{MTU_MIN}, {MTU_MAX}]"
    );
    assert_eq!(mtu, reference_local_mtu(config_mtu, local, detected));
    // При явном `ssu2.mtu4/6` i2pd `GetMTU` не зовёт.
    assert_eq!(
        probe.calls.load(Ordering::Relaxed),
        usize::from(config_mtu == 0),
        "GetMTU вызван не по правилам i2pd"
    );

    // --- `clamp_mtu` -----------------------------------------------------
    let clamped = clamp_mtu(mtu);
    assert_eq!(
        clamped,
        Some(mtu),
        "собственный результат {mtu} должен проходить RouterContext::SetMTU"
    );

    // --- `AdjustMaxPayloadSize` ------------------------------------------
    let local_mtu = u32_at(data, 22);
    let remote_mtu = u32_at(data, 26);
    let session = session_mtu(local_mtu, remote_mtu);
    assert!(
        (usize::try_from(MTU_MIN).expect("1280")..=usize::try_from(MTU_MAX).expect("1500"))
            .contains(&session),
        "MTU сессии {session} вне [{MTU_MIN}, {MTU_MAX}]"
    );
    assert_eq!(
        session,
        usize::try_from(reference_session_mtu(local_mtu, remote_mtu)).expect("кламп в u32")
    );
    // --- payload ---------------------------------------------------------
    for (ipv6, header) in [
        (false, SSU2_IPV4_HEADER_SIZE),
        (true, SSU2_IPV6_HEADER_SIZE),
    ] {
        let payload = I2pdPolicy.max_payload_size(ipv6, session);
        assert!(
            payload > 0,
            "payload {payload} не положителен: усечение size_t"
        );
        assert_eq!(payload, session - header - 8 - 32);
    }
});
