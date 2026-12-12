#![no_main]

//! Фаззинг state machine выбора reseed-серверов
//! (`Reseeder::ReseedFromServers`, `libi2pd/Reseed.cpp:106-165`).
//!
//! libfuzzer подаёт набор флагов (какие списки непусты и включён ли
//! mesh) и произвольную последовательность индексов `take_at`. Так же,
//! как `rng () % numReseeds` + `erase` в i2pd, каждый взятый сервер
//! удаляется из списка; индекс вне диапазона не меняет состояние.
//!
//! Behavior assert'ы:
//!
//! - `len == urls + (mesh ? yggurls : 0)`: без mesh Yggdrasil-серверы
//!   не попадают в список (`Reseed.cpp:118-127`);
//! - `attempts == min (len, MAX_NUM_RESEED_ATTEMPTS)`;
//! - `take_at (index)` с `index >= len` возвращает `None` и не меняет
//!   список;
//! - успешный `take_at` уменьшает длину ровно на 1 и никогда не
//!   выдаёт один сервер дважды;
//! - возвращённый сервер принадлежит исходному списку, а `secure`
//!   соответствует списку: `reseed.urls` — HTTPS, `reseed.yggurls` —
//!   plain HTTP;
//! - без mesh ни один `secure == false` сервер не выдаётся;
//! - после всех `take_at` `len + taken == initial_len` и
//!   `attempts <= MAX_NUM_RESEED_ATTEMPTS`;
//! - [`ReseedSupport::supports`]: v4 — только при `v4`, обычный v6 —
//!   только при `v6`, `0200::/7` — только при `mesh`, unspecified не
//!   проходит никогда (`Reseed.cpp:735-744`).

use libfuzzer_sys::fuzz_target;
use uu_i2p::reseed::{MAX_NUM_RESEED_ATTEMPTS, ReseedCandidates, ReseedSupport};

/// Фиксированные HTTPS-серверы (`reseed.urls`).
const HTTPS: [&str; 3] = [
    "https://a.example/",
    "https://b.example/",
    "https://c.example/",
];

/// Фиксированные Yggdrasil-серверы (`reseed.yggurls`).
const YGG: [&str; 2] = ["http://[200::1]/", "http://[300::2]/"];

fn selected(list: &[&'static str], flags: u8, mask: u8) -> Vec<String> {
    list.iter()
        .enumerate()
        .filter(|(index, _)| flags & (mask << index) != 0)
        .map(|(_, url)| (*url).to_owned())
        .collect()
}

/// Проверяет фильтр адресов прямого коннекта
/// (`Reseed.cpp:735-744`).
fn check_support(v4: bool, v6: bool, mesh: bool, ops: &[u8]) {
    let support = ReseedSupport { v4, v6, mesh };
    let cases: [(std::net::IpAddr, bool); 6] = [
        ("8.8.8.8".parse().unwrap(), v4),
        ("0.0.0.0".parse().unwrap(), false),
        ("2001:db8::1".parse().unwrap(), v6),
        ("::1".parse().unwrap(), v6),
        ("200::1".parse().unwrap(), mesh),
        ("::".parse().unwrap(), false),
    ];
    for (address, expected) in cases {
        assert_eq!(support.supports(address), expected, "{address}");
    }
    // Адрес из входа: первый байт `0x02`/`0x03` — Yggdrasil.
    let mut bytes = [0_u8; 16];
    for (slot, byte) in bytes.iter_mut().zip(ops) {
        *slot = *byte;
    }
    let address = std::net::Ipv6Addr::from(bytes);
    let expected = if address.is_unspecified() {
        false
    } else if bytes[0] & 0xfe == 0x02 {
        mesh
    } else {
        v6
    };
    assert_eq!(support.supports(address.into()), expected, "{address}");
}

fuzz_target!(|data: &[u8]| {
    let Some((&flags, ops)) = data.split_first() else {
        return;
    };
    check_support(flags & 0x40 != 0, flags & 0x80 != 0, flags & 1 != 0, ops);
    let supports_mesh = flags & 1 != 0;
    let urls = selected(&HTTPS, flags, 0b10);
    let yggurls = selected(&YGG, flags, 0b1_0000);

    let initial = ReseedCandidates::new(&urls, &yggurls, supports_mesh);
    let initial_len = initial.len();
    let expected_ygg = if supports_mesh { yggurls.len() } else { 0 };
    assert_eq!(initial_len, urls.len() + expected_ygg);
    assert_eq!(
        initial.attempts(),
        initial_len.min(MAX_NUM_RESEED_ATTEMPTS)
    );
    assert_eq!(
        initial
            .servers()
            .iter()
            .filter(|server| !server.secure)
            .count(),
        expected_ygg,
        "Yggdrasil-серверы только при mesh"
    );
    for server in initial.servers() {
        if server.secure {
            assert!(urls.contains(&server.url), "{server:?}");
        } else {
            assert!(yggurls.contains(&server.url), "{server:?}");
        }
    }

    let mut candidates = initial;
    let mut seen: Vec<String> = Vec::new();
    for &byte in ops {
        let len = candidates.len();
        // `% (len + 1)` даёт и валидный индекс, и ровно один
        // невалидный (`len`).
        let index = usize::from(byte) % (len + 1);
        match candidates.take_at(index) {
            None => {
                assert_eq!(index, len, "вне диапазона только len");
                assert_eq!(candidates.len(), len, "отказ не меняет список");
            }
            Some(server) => {
                assert!(index < len);
                assert_eq!(candidates.len(), len - 1, "взятый сервер удалён");
                assert!(
                    !seen.contains(&server.url),
                    "сервер выдан дважды: {server:?}"
                );
                if supports_mesh {
                    assert!(urls.contains(&server.url) || yggurls.contains(&server.url));
                } else {
                    assert!(server.secure, "без mesh только HTTPS: {server:?}");
                    assert!(urls.contains(&server.url));
                }
                if yggurls.contains(&server.url) {
                    assert!(!server.secure, "yggurls — plain HTTP");
                }
                if urls.contains(&server.url) {
                    assert!(server.secure, "urls — HTTPS");
                }
                seen.push(server.url);
            }
        }
        assert_eq!(candidates.len() + seen.len(), initial_len);
        assert!(candidates.attempts() <= MAX_NUM_RESEED_ATTEMPTS);
        assert_eq!(candidates.attempts(), candidates.len().min(MAX_NUM_RESEED_ATTEMPTS));
    }

    assert_eq!(candidates.len() + seen.len(), initial_len);
    if initial_len == 0 {
        assert!(candidates.is_empty());
        assert_eq!(candidates.attempts(), 0);
    }
});
