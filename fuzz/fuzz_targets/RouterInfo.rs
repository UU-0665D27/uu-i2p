#![no_main]

//! Фаззинг разбора `RouterInfo` и классификации адресов
//! (`src/router_info.rs`, `src/router_info_address.rs`).
//!
//! Повторяет `RouterInfo::ReadFromBuffer`/`UpdateSupportedTransports`
//! (`RouterInfo.cpp:227-420`, `:1140-1162`): произвольные байты RI дают
//! произвольные `host`/`caps`/`transportStyle`, а от них зависит
//! `m_SupportedTransports`. Ошибки разбора — штатный результат, но если
//! RI разобрался, маски обязаны быть согласованы.
//!
//! Behavior assert'ы:
//!
//! - published NTCP2-адрес с Yggdrasil-host даёт ровно
//!   `NTCP2_V6_MESH` и никогда `NTCP2_V6` (`RouterInfo.cpp:376`);
//! - обычный published NTCP2-v6 не даёт mesh-бита;
//! - ни один адрес не выставляет оба бита сразу;
//! - `is_mesh()` истинно ровно тогда, когда маска содержит mesh;
//! - mesh-only RI не считается `is_v6()`/`is_published(false)`
//!   (`RouterInfo.h:267`, `RouterInfo.cpp:1089-1093`);
//! - `ntcp2_v6_address()` не возвращает ygg-host, а
//!   `ntcp2_v6_mesh_address()` возвращает только его;
//! - `published_transports()` адреса — либо его
//!   `supported_transports()`, либо `NONE`;
//! - повторный разбор и round-trip через `to_buffer()` дают те же маски:
//!   классификация зависит от данных, а не от порядка вызовов.

use libfuzzer_sys::fuzz_target;
use uu_i2p::{
    router_info::FullRouterInfo,
    router_info_address::CompatibleTransports,
};

/// Проверки одного разобранного RI.
fn check(ri: &FullRouterInfo) {
    let body = ri.body();

    for addr in &body.addresses {
        let supported = addr.supported_transports();
        let published = addr.published_transports();
        assert!(supported.contains(published));
        if !addr.published {
            assert_eq!(published.bits(), CompatibleTransports::NONE.bits());
        }

        // `eNTCP2V6` и `eNTCP2V6Mesh` взаимоисключающие: i2pd кладёт
        // ygg-адрес в отдельный слот (`RouterInfo.cpp:368-392`).
        assert!(
            !(supported.intersects(CompatibleTransports::NTCP2_V6)
                && supported.intersects(CompatibleTransports::NTCP2_V6_MESH))
        );

        if addr.is_ntcp2() && addr.published && addr.is_yggdrasil_host() {
            assert_eq!(
                supported.bits(),
                CompatibleTransports::NTCP2_V6_MESH.bits(),
                "ygg-host обязан быть mesh"
            );
        }
        if addr.is_ntcp2()
            && addr.published
            && addr.host.is_ipv6()
            && !addr.is_yggdrasil_host()
        {
            assert_eq!(
                supported.bits(),
                CompatibleTransports::NTCP2_V6.bits(),
                "обычный v6 не должен становиться mesh"
            );
        }
    }

    let mask = body.supported_transports();
    assert_eq!(
        body.is_mesh(),
        mask.intersects(CompatibleTransports::NTCP2_V6_MESH)
    );

    // Mesh-only роутер (только ygg) не v6 и не published: i2pd
    // намеренно не смешивает mesh с обычными семействами.
    if mask.bits() == CompatibleTransports::NTCP2_V6_MESH.bits() {
        assert!(!body.is_v6());
        assert!(!body.is_published(false));
    }

    if let Some(v6) = body.ntcp2_v6_address() {
        assert!(!v6.is_yggdrasil_host(), "ygg попал в обычный v6-слот");
    }
    if let Some(mesh) = body.ntcp2_v6_mesh_address() {
        assert!(mesh.is_yggdrasil_host());
        assert!(mesh.is_ntcp2());
    }

    // `has_valid_addresses` — это «маска не пуста» (`RouterInfo.h:280`).
    assert_eq!(body.has_valid_addresses(), !mask.is_empty());
}

/// Маски всех адресов — для сравнения повторного разбора.
fn masks(ri: &FullRouterInfo) -> (Vec<u8>, u8, u8) {
    let body = ri.body();
    (
        body.addresses
            .iter()
            .map(|a| a.supported_transports().bits())
            .collect(),
        body.supported_transports().bits(),
        body.published_transports().bits(),
    )
}

fuzz_target!(|data: &[u8]| {
    let Ok(ri) = FullRouterInfo::from_buffer(data) else {
        return;
    };
    check(&ri);

    // Разбор детерминирован: тот же вход — те же адреса и маски.
    let again = FullRouterInfo::from_buffer(data).expect("повторный разбор того же RI");
    assert_eq!(masks(&ri), masks(&again));

    // Round-trip: `CreateBuffer` не должен менять классификацию и
    // проверяемость подписи.
    if let Ok(bytes) = ri.to_buffer() {
        let parsed = FullRouterInfo::from_buffer(&bytes).expect("разбор своего же RI");
        check(&parsed);
        assert_eq!(masks(&ri), masks(&parsed));
        assert_eq!(ri.verify(data).is_ok(), ri.verify(&bytes).is_ok());
    }
});
