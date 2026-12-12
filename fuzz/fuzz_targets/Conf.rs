#![no_main]

//! Фаззинг разбора i2pd-совместимого `i2pd.conf`
//! (`src/bin/common/conf.rs`): произвольный текст подаётся в
//! [`conf::Settings::load`], затем валидные значения — в `resolve`.
//!
//! Проверяются не только паники, но и инварианты конфигурации:
//!
//! - `load` не падает ни на каком входе (в т.ч. на битом UTF-8 —
//!   невалидные байты отбрасываются до вызова);
//! - `resolve` пропускает только версии транспортов
//!   [`conf::SUPPORTED_PROTOCOL_VERSION`] (постквантовые отвергаются);
//! - у принятой конфигурации включён хотя бы один транспорт и есть что
//!   слушать: `ipv4 || ipv6`, либо ygg-only (`meshnets.yggdrasil`);
//! - порт транспорта — свой, иначе общий, иначе случайный
//!   `selected_port` из диапазона `[9111, 30777)` без reserved-портов
//!   (`SelectRandomPort`, `RouterContext.cpp:250-260`);
//! - рекламируемый адрес всегда того семейства, которое включено;
//! - `persist.netdbinterval` всегда в 15..1800 с и равен clamp'у
//!   исходного значения (`NetDb::Start`);
//! - `limits.zombies` всегда конечен, иначе `resolve` его отвергает;
//! - повторный разбор того же текста даёт тот же результат
//!   (детерминизм, нет скрытого глобального состояния).

#[path = "../../src/bin/common/conf.rs"]
mod conf;

use std::time::Duration;

use libfuzzer_sys::fuzz_target;

fn check(text: &str) {
    let Ok(settings) = conf::Settings::load(text, &[]) else {
        return;
    };
    let ssu2_version = settings.ssu2.version;
    let ntcp2_version = settings.ntcp2.version;
    let raw_interval = settings.persist.netdbinterval;
    let raw_exploratory = settings.exploratory;
    let raw_zombies = settings.limits.zombies;
    let Ok(config) = settings.resolve() else {
        return;
    };

    assert_eq!(ssu2_version, conf::SUPPORTED_PROTOCOL_VERSION);
    assert_eq!(ntcp2_version, conf::SUPPORTED_PROTOCOL_VERSION);
    assert!(config.ipv4 || config.ipv6 || config.yggdrasil);
    assert!(config.ssu2.enabled || config.ntcp2.enabled);
    assert!(
        (9111..30777).contains(&config.selected_port),
        "{}",
        config.selected_port
    );
    assert!(!uu_i2p::net_util::is_reserved_port(config.selected_port));
    // `limits.zombies` сравнивается с долей успеха: `nan`/`inf` не
    // должны проходить `resolve` (осознанное отличие от boost).
    assert!(config.zombies.is_finite(), "zombies обязан быть конечным");
    if raw_zombies.is_finite() {
        assert_eq!(config.zombies, raw_zombies);
    }

    // `NetDb::Start` (`NetDb.cpp:87-91`): clamp 15..1800 с.
    let min = i32::try_from(conf::MIN_NETDB_INTERVAL_SECS).expect("минимум в i32");
    let max = i32::try_from(conf::MAX_NETDB_INTERVAL_SECS).expect("максимум в i32");
    let expected = u64::try_from(raw_interval.clamp(min, max)).expect("clamp неотрицателен");
    assert_eq!(config.netdb_interval, Duration::from_secs(expected));
    assert!(config.netdb_interval >= Duration::from_secs(conf::MIN_NETDB_INTERVAL_SECS));
    assert!(config.netdb_interval <= Duration::from_secs(conf::MAX_NETDB_INTERVAL_SECS));

    // i2pd передаёт `exploratory.*` как `int`, мы снизу упираем в 0
    // (`Tunnel.cpp:995-999`).
    let expected = |value: i32| usize::try_from(value.max(0)).expect("неотрицательно");
    assert_eq!(
        config.exploratory,
        conf::ExploratoryConfig {
            inbound_hops: expected(raw_exploratory.inbound.length),
            outbound_hops: expected(raw_exploratory.outbound.length),
            inbound_count: expected(raw_exploratory.inbound.quantity),
            outbound_count: expected(raw_exploratory.outbound.quantity),
        }
    );

    let port_of = |transport: conf::TransportConfig| {
        if transport.port != 0 {
            transport.port
        } else if config.port != 0 {
            config.port
        } else {
            config.selected_port
        }
    };
    assert_eq!(config.transport_port(config.ssu2), port_of(config.ssu2));
    assert_eq!(config.transport_port(config.ntcp2), port_of(config.ntcp2));

    for transport in [config.ssu2, config.ntcp2] {
        let addr = config.bind_addr(transport);
        assert_eq!(addr.port(), config.transport_port(transport));
        assert_eq!(addr.ip(), config.bind_ip());
        if let Some(ip) = config.advertise(transport) {
            assert_eq!(ip.is_ipv4(), config.ipv4);
        }
        if let Some(ip) = config.advertise_v4(transport) {
            assert!(ip.is_ipv4(), "{ip}");
        }
        if let Some(ip) = config.advertise_v6(transport) {
            assert!(ip.is_ipv6(), "{ip}");
        }
    }

    // Идемпотентность: тот же текст — та же конфигурация. Случайный
    // `selected_port` — единственное, что может отличаться.
    let mut again = conf::Settings::load(text, &[])
        .expect("повторный разбор")
        .resolve()
        .expect("повторное разрешение");
    again.selected_port = config.selected_port;
    assert_eq!(format!("{config:?}"), format!("{again:?}"));
}

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    check(&text);
});
