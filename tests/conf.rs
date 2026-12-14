//! Тесты разбора `i2pd.conf` (`src/bin/common/conf.rs`) без I/O.
//!
//! Модуль бинарника подключается через `#[path]`, поэтому те же
//! функции проверяются здесь и фаззером `fuzz/fuzz_targets/Conf.rs`.

#[path = "../src/bin/common/conf.rs"]
mod conf;

use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

use conf::{Error, LogLevel, LogTarget, Settings, expand_tilde};

const SAMPLE: &str = r"
# комментарий
datadir = /var/lib/uu-i2p
netid = 3
floodfill = true
reservedrange = false
nat = false
ipv4 = true
ipv6 = false
host = 198.51.100.10
address4 = 10.0.0.1
port = 2827
log = file
logfile = /tmp/uu-i2p.log
loglevel = debug

[ssu2]
enabled = true
published = false
port = 12345
version = 2

[ntcp2]
enabled = true
published = true
port = 0
version = 2

[limits]
zombies = 12.5
";

#[test]
fn empty_conf_matches_i2pd_defaults() {
    let config = Settings::load("", &[])
        .expect("пустой файл разбирается")
        .resolve()
        .expect("дефолты валидны");
    assert_eq!(config.datadir, "~/.i2pd");
    assert_eq!(config.net_id, 2);
    assert!(!config.floodfill);
    assert!(config.reserved_range);
    assert!(config.nat);
    assert!(config.ipv4);
    assert!(!config.ipv6);
    assert_eq!(config.host, None);
    assert_eq!(config.address4, None);
    assert_eq!(config.address6, None);
    assert_eq!(config.port, 0);
    assert_eq!(config.log, LogTarget::Stdout);
    assert_eq!(config.logfile, None);
    assert_eq!(config.log_level, LogLevel::Warn);
    assert!(config.ssu2.enabled && config.ssu2.published);
    assert!(config.ntcp2.enabled && config.ntcp2.published);
    assert_eq!(config.ssu2.port, 0);
    assert_eq!(config.ntcp2.port, 0);
    // `ssu2.mtu4`/`ssu2.mtu6` по умолчанию 0 — MTU определяется по
    // интерфейсу (`SSU2.cpp:169-200`).
    assert_eq!(config.ssu2_mtu4, 0);
    assert_eq!(config.ssu2_mtu6, 0);
    // `persist.netdbinterval` в i2pd по умолчанию 60 с.
    assert_eq!(config.netdb_interval, Duration::from_secs(60));
    // `limits.zombies` по умолчанию 0 — порог выключен.
    assert!((config.zombies - 0.0).abs() < f64::EPSILON);
    // Exploratory-пул: 2 хопа, 3 туннеля в каждую сторону.
    assert_eq!(
        config.exploratory,
        conf::ExploratoryConfig {
            inbound_hops: 2,
            outbound_hops: 2,
            inbound_count: 3,
            outbound_count: 3,
        }
    );
    // У i2pd по умолчанию reservedrange = true, значит loopback не
    // публикуем.
    assert!(!config.allow_reserved_advertise());
}

#[test]
fn parses_i2pd_style_file() {
    let config = Settings::load(SAMPLE, &[])
        .expect("образец разбирается")
        .resolve()
        .expect("образец валиден");
    assert_eq!(config.datadir, "/var/lib/uu-i2p");
    assert_eq!(config.net_id, 3);
    assert!(config.floodfill);
    assert!(!config.reserved_range);
    assert!(config.allow_reserved_advertise());
    assert!(!config.nat);
    assert_eq!(config.host, Some("198.51.100.10".parse().unwrap()));
    assert_eq!(config.address4, Some("10.0.0.1".parse().unwrap()));
    assert_eq!(config.port, 2827);
    assert_eq!(config.log, LogTarget::File);
    assert_eq!(config.logfile, Some(PathBuf::from("/tmp/uu-i2p.log")));
    assert_eq!(config.log_level, LogLevel::Debug);
    // Порт SSU2 свой, у NTCP2 — общий.
    assert_eq!(config.transport_port(config.ssu2), 12345);
    assert_eq!(config.transport_port(config.ntcp2), 2827);
    // Bind-адрес — локальный `address4` и порт транспорта.
    assert_eq!(
        config.bind_addr(config.ssu2),
        SocketAddr::new("10.0.0.1".parse().unwrap(), 12345)
    );
    assert_eq!(
        config.bind_addr(config.ntcp2),
        SocketAddr::new("10.0.0.1".parse().unwrap(), 2827)
    );
    assert!(!config.ssu2.published);
    assert!(config.ntcp2.published);
    // В образце MTU нет — остаются нули.
    assert_eq!(config.ssu2_mtu4, 0);
    assert_eq!(config.ssu2_mtu6, 0);
    assert!((config.zombies - 12.5).abs() < f64::EPSILON);
}

#[test]
fn cli_overrides_file() {
    let overrides = vec![
        ("ssu2.port".to_owned(), "4321".to_owned()),
        ("datadir".to_owned(), "/tmp/uu".to_owned()),
        ("floodfill".to_owned(), "false".to_owned()),
    ];
    let config = Settings::load(SAMPLE, &overrides)
        .expect("переопределения применяются")
        .resolve()
        .expect("результат валиден");
    assert_eq!(config.ssu2.port, 4321);
    assert_eq!(config.datadir, "/tmp/uu");
    assert!(!config.floodfill);
    // Не тронутые ключи остаются из файла.
    assert_eq!(config.ntcp2.port, 0);
}

#[test]
fn overrides_can_enable_missing_key() {
    let overrides = vec![("ipv6".to_owned(), "true".to_owned())];
    let config = Settings::load("", &overrides)
        .expect("ключ добавляется")
        .resolve()
        .expect("результат валиден");
    assert!(config.ipv6);
}

#[test]
fn duplicate_key_keeps_last_value() {
    // Отличие от boost (`multiple_occurrences`), задокументировано в
    // `conf.rs`: rust-ini оставляет последнее значение.
    let config = Settings::load("loglevel = debug\nloglevel = error\n", &[])
        .expect("повтор ключа не роняет разбор")
        .resolve()
        .expect("результат валиден");
    assert_eq!(config.log_level, LogLevel::Error);
}

#[test]
fn parses_ssu2_mtu() {
    // `ssu2.mtu4`/`ssu2.mtu6` — `uint16_t` в i2pd (`Config.cpp:358-359`).
    let config = Settings::load("\n[ssu2]\nmtu4 = 1400\nmtu6 = 1280\n", &[])
        .expect("разбор")
        .resolve()
        .expect("валидно");
    assert_eq!(config.ssu2_mtu4, 1400);
    assert_eq!(config.ssu2_mtu6, 1280);
}

#[test]
fn ssu2_mtu_out_of_range_is_parse_error() {
    // Больше `u16` — ошибка разбора, а не молчаливое усечение.
    let err = Settings::load("\n[ssu2]\nmtu4 = 70000\n", &[]).expect_err("70000 не влезает в u16");
    assert!(matches!(err, Error::Parse(_)), "получили {err:?}");
}

#[test]
fn rejects_bad_values() {
    fn error(text: &str) -> Error {
        Settings::load(text, &[])
            .expect("INI разбирается")
            .resolve()
            .expect_err("значение должно быть отвергнуто")
    }
    // Нечисловой порт отсекается уже на этапе десериализации.
    assert!(matches!(
        Settings::load("port = abc", &[]),
        Err(Error::Parse(_))
    ));
    assert!(matches!(
        error("host = not-an-ip"),
        Error::Invalid { key: "host", .. }
    ));
    assert!(matches!(
        error("address4 = ::1"),
        Error::Invalid {
            key: "address4",
            ..
        }
    ));
    assert!(matches!(
        error("address6 = 127.0.0.1"),
        Error::Invalid {
            key: "address6",
            ..
        }
    ));
    assert!(matches!(
        error("loglevel = loud"),
        Error::Invalid {
            key: "loglevel",
            ..
        }
    ));
    assert!(matches!(
        error("limits.zombies = nan"),
        Error::Invalid {
            key: "limits.zombies",
            ..
        }
    ));
    assert!(matches!(
        error("ipv4 = false\nipv6 = false"),
        Error::Invalid { key: "ipv4", .. }
    ));
    assert!(matches!(
        error("ipv4 = false\nipv6 = true\nhost = 127.0.0.1"),
        Error::Invalid { key: "host", .. }
    ));
    assert!(matches!(
        error("log = file"),
        Error::Invalid { key: "logfile", .. }
    ));
    assert!(matches!(
        error("log = syslog"),
        Error::Unsupported { key: "log", .. }
    ));
    assert!(matches!(
        error("[ssu2]\nversion = 4"),
        Error::Unsupported {
            key: "ssu2.version",
            ..
        }
    ));
    assert!(matches!(
        error("[ntcp2]\nversion = 3"),
        Error::Unsupported {
            key: "ntcp2.version",
            ..
        }
    ));
    assert!(matches!(
        error("[ssu2]\nenabled = false\n[ntcp2]\nenabled = false"),
        Error::Invalid {
            key: "ssu2.enabled",
            ..
        }
    ));
}

#[test]
fn unknown_i2pd_keys_are_ignored() {
    // Настоящий i2pd.conf содержит десятки незнакомых секций; они не
    // должны мешать запуску (отличие от i2pd задокументировано).
    let config = Settings::load(
        "[http]\nenabled = true\nport = 7070\n[sam]\nenabled = true\n",
        &[],
    )
    .expect("незнакомые ключи пропускаются")
    .resolve()
    .expect("результат валиден");
    assert_eq!(config.net_id, 2);
}

#[test]
fn advertises_host_only_without_nat() {
    let nat = Settings::load("host = 198.51.100.10\n", &[])
        .expect("разбор")
        .resolve()
        .expect("валидно");
    assert_eq!(
        nat.advertise(nat.ssu2),
        Some("198.51.100.10".parse::<IpAddr>().unwrap())
    );

    let no_nat = Settings::load(
        "nat = false\naddress4 = 10.0.0.1\nhost = 198.51.100.10\n",
        &[],
    )
    .expect("разбор")
    .resolve()
    .expect("валидно");
    assert_eq!(
        no_nat.advertise(no_nat.ssu2),
        Some("10.0.0.1".parse::<IpAddr>().unwrap())
    );

    // Без внешнего адреса не публикуем, но listener остаётся.
    let local = Settings::load("", &[])
        .expect("разбор")
        .resolve()
        .expect("валидно");
    assert_eq!(local.advertise(local.ssu2), None);
}

#[test]
fn published_flag_only_hides_address() {
    let config = Settings::load("[ssu2]\npublished = false\nhost = 198.51.100.10\n", &[])
        .expect("разбор")
        .resolve()
        .expect("валидно");
    assert!(config.ssu2.enabled);
    assert_eq!(config.advertise(config.ssu2), None);
}

#[test]
fn host_of_wrong_family_is_not_advertised() {
    let config = Settings::load("host = 2001:db8::1\n", &[])
        .expect("разбор")
        .resolve()
        .expect("валидно");
    // ipv4-ветка i2pd подменила бы адрес на 0.0.0.0; у нас — не
    // публикуем.
    assert_eq!(config.advertise(config.ssu2), None);
}

#[test]
fn ipv6_only_uses_address6() {
    let config = Settings::load(
        "ipv4 = false\nipv6 = true\naddress6 = 2001:db8::1\nhost = 2001:db8::2\n",
        &[],
    )
    .expect("разбор")
    .resolve()
    .expect("валидно");
    assert_eq!(config.bind_ip(), "2001:db8::1".parse::<IpAddr>().unwrap());
    assert_eq!(
        config.advertise(config.ntcp2),
        Some("2001:db8::1".parse::<IpAddr>().unwrap())
    );
}

#[test]
fn bind_ip_defaults_to_unspecified() {
    let v4 = Settings::load("", &[])
        .expect("разбор")
        .resolve()
        .expect("валидно");
    assert_eq!(v4.bind_ip(), "0.0.0.0".parse::<IpAddr>().unwrap());

    let v6 = Settings::load("ipv4 = false\nipv6 = true\n", &[])
        .expect("разбор")
        .resolve()
        .expect("валидно");
    assert_eq!(v6.bind_ip(), "::".parse::<IpAddr>().unwrap());
}

#[test]
fn expand_tilde_matches_i2pd() {
    assert_eq!(
        expand_tilde("~/.i2pd", Some("/home/u")).expect("раскрывается"),
        PathBuf::from("/home/u/.i2pd")
    );
    assert_eq!(
        expand_tilde("~", Some("/home/u")).expect("раскрывается"),
        PathBuf::from("/home/u")
    );
    assert_eq!(
        expand_tilde("/var/lib/i2pd", Some("/home/u")).expect("не трогается"),
        PathBuf::from("/var/lib/i2pd")
    );
    assert!(expand_tilde("~/i2pd", None).is_err());
}

#[test]
fn log_levels_map_to_filters() {
    for (raw, filter) in [
        ("debug", "debug"),
        ("info", "info"),
        ("warn", "warn"),
        ("error", "error"),
        ("none", "off"),
        ("DEBUG", "debug"),
    ] {
        let config = Settings::load(&format!("loglevel = {raw}\n"), &[])
            .expect("разбор")
            .resolve()
            .expect("валидно");
        assert_eq!(config.log_level.filter(), filter);
    }
}

#[test]
fn netdb_interval_is_clamped_like_netdb_start() {
    // `NetDb::Start` (`NetDb.cpp:87-91`): меньше 15 с -> 15, больше
    // 30 минут -> 30 минут.
    for (raw, secs) in [("5", 15), ("15", 15), ("120", 120), ("5000", 1800)] {
        let config = Settings::load(&format!("[persist]\nnetdbinterval = {raw}\n"), &[])
            .expect("разбор")
            .resolve()
            .expect("валидно");
        assert_eq!(
            config.netdb_interval,
            Duration::from_secs(secs),
            "netdbinterval = {raw}"
        );
    }
    // Отрицательное значение упирается в минимум, как и в i2pd.
    let config = Settings::load("[persist]\nnetdbinterval = -1\n", &[])
        .expect("разбор")
        .resolve()
        .expect("валидно");
    assert_eq!(config.netdb_interval, Duration::from_secs(15));
}

#[test]
fn persist_profiles_defaults_to_true_and_can_be_disabled() {
    // `persist.profiles` (`Config.cpp:385`) по умолчанию `true`:
    // i2pd выключает только запись, загрузка и удаление старых
    // профилей работают всегда.
    let config = Settings::load("", &[])
        .expect("разбор")
        .resolve()
        .expect("валидно");
    assert!(config.persist_profiles);

    let config = Settings::load("[persist]\nprofiles = false\n", &[])
        .expect("разбор")
        .resolve()
        .expect("валидно");
    assert!(!config.persist_profiles);
}

#[test]
fn parses_exploratory_pool() {
    let text = "
[exploratory.inbound]
length = 1
quantity = 2

[exploratory.outbound]
length = 4
quantity = 5
";
    let config = Settings::load(text, &[])
        .expect("разбор")
        .resolve()
        .expect("валидно");
    assert_eq!(
        config.exploratory,
        conf::ExploratoryConfig {
            inbound_hops: 1,
            outbound_hops: 4,
            inbound_count: 2,
            outbound_count: 5,
        }
    );
}

#[test]
fn exploratory_negative_values_are_zero() {
    // i2pd передаёт `int` в `TunnelPool` и клампит только сверху; у нас
    // отрицательное число хопов/туннелей упирается в 0 (нулевые
    // туннели — `TODO(tunnels)`).
    let text = "
[exploratory.inbound]
length = -2
quantity = -1
";
    let config = Settings::load(text, &[])
        .expect("разбор")
        .resolve()
        .expect("валидно");
    assert_eq!(config.exploratory.inbound_hops, 0);
    assert_eq!(config.exploratory.inbound_count, 0);
    // Второе направление остаётся дефолтным.
    assert_eq!(config.exploratory.outbound_hops, 2);
    assert_eq!(config.exploratory.outbound_count, 3);
}

#[test]
fn reseed_defaults_match_i2pd() {
    let config = Settings::load("", &[])
        .expect("дефолты")
        .resolve()
        .expect("валидно");
    assert!(!config.reseed.verify);
    assert_eq!(config.reseed.threshold, 25);
    assert_eq!(config.reseed.file, "");
    assert_eq!(config.reseed.zipfile, "");
    assert!(!config.reseed.follow_redirect);
    assert_eq!(config.reseed.urls.len(), 19);
    assert_eq!(config.reseed.urls[0], "https://reseed2.i2p.net/");
    assert_eq!(
        config.reseed.urls[18],
        "https://waw01.i2p-reseed.hosted-by-skhron.eu/"
    );
    assert!(
        config
            .reseed
            .urls
            .iter()
            .all(|url| url.starts_with("https://"))
    );
    // `reseed.yggurls` в i2pd тоже имеет дефолтный список
    // (`Config.cpp:295-300`).
    assert_eq!(config.reseed.yggurls.len(), 4);
    assert_eq!(
        config.reseed.yggurls[0],
        "http://[324:71e:281a:9ed3::ace]:7070/"
    );
    assert_eq!(
        config.reseed.yggurls[3],
        "http://[316:f9e0:f22e:a74f::216]/"
    );
    assert!(
        config
            .reseed
            .yggurls
            .iter()
            .all(|url| url.starts_with("http://"))
    );
}

#[test]
fn parses_reseed_section() {
    let text = "
[reseed]
verify = true
threshold = 10
file = /tmp/reseed.su3
zipfile = /tmp/reseed.zip
followredirect = true
urls = https://a.example/ , https://b.example/,,
";
    let config = Settings::load(text, &[])
        .expect("разбор")
        .resolve()
        .expect("валидно");
    assert!(config.reseed.verify);
    assert_eq!(config.reseed.threshold, 10);
    assert_eq!(config.reseed.file, "/tmp/reseed.su3");
    assert_eq!(config.reseed.zipfile, "/tmp/reseed.zip");
    assert!(config.reseed.follow_redirect);
    assert_eq!(
        config.reseed.urls,
        vec![
            "https://a.example/".to_owned(),
            "https://b.example/".to_owned()
        ]
    );
}

#[test]
fn reseed_proxy_is_parsed_like_i2pd() {
    use uu_i2p::reseed_proxy::ProxyScheme;

    let config = Settings::load("[reseed]\nproxy = socks://user:pw@127.0.0.1:9050", &[])
        .expect("разбор")
        .resolve()
        .expect("валидно");
    let proxy = config.reseed.proxy.expect("прокси");
    assert_eq!(proxy.scheme, ProxyScheme::Socks);
    assert_eq!(proxy.host, "127.0.0.1");
    assert_eq!(proxy.port, 9050);
    assert_eq!(proxy.user, "user");
    assert_eq!(proxy.pass, "pw");

    // Пустой proxy — прямое соединение.
    let config = Settings::load("[reseed]\nproxy =", &[])
        .expect("разбор")
        .resolve()
        .expect("валидно");
    assert!(config.reseed.proxy.is_none());

    // i2pd понимает только схемы `http` и `socks` (`Reseed.cpp:637-643`),
    // а порт по умолчанию подставляет по схеме.
    let config = Settings::load("[reseed]\nproxy = http://proxy.local", &[])
        .expect("разбор")
        .resolve()
        .expect("валидно");
    assert_eq!(config.reseed.proxy.expect("прокси").port, 80);

    // `socks5://` и мусор — «Bad proxy url» и отказ, как в i2pd.
    for bad in ["socks5://127.0.0.1:9050", "127.0.0.1:9050", "http://"] {
        let error = Settings::load(&format!("[reseed]\nproxy = {bad}"), &[])
            .expect("разбор")
            .resolve()
            .expect_err("плохой прокси");
        assert!(
            matches!(
                error,
                Error::Invalid {
                    key: "reseed.proxy",
                    ..
                }
            ),
            "{bad}"
        );
    }
}

#[test]
fn yggdrasil_without_explicit_address_is_auto_detected_later() {
    // Пустой `meshnets.yggaddress` — искать локальный при старте
    // (`GetYggdrasilAddress`, `util.cpp:784-787`).
    let config = Settings::load("[meshnets]\nyggdrasil = true", &[])
        .expect("разбор")
        .resolve()
        .expect("Yggdrasil включён");
    assert!(config.yggdrasil);
    assert_eq!(config.yggdrasil_address, None);
}

#[test]
fn yggdrasil_address_is_parsed() {
    let config = Settings::load(
        "[meshnets]\nyggdrasil = true\nyggaddress = 201:2:3:4::5",
        &[],
    )
    .expect("разбор")
    .resolve()
    .expect("валидно");
    assert!(config.yggdrasil);
    assert_eq!(
        config.yggdrasil_address,
        Some("201:2:3:4::5".parse::<std::net::Ipv6Addr>().unwrap())
    );
}

#[test]
fn yggdrasil_address_outside_0200_slash_7_disables_mesh() {
    // i2pd: «Can't find Yggdrasil address», `ygg = false`, роутер
    // продолжает работу (`Transports.cpp:1579-1586`).
    for bad in ["2a00:1450::1", "::1", "1.2.3.4"] {
        let config = Settings::load(
            &format!("[meshnets]\nyggdrasil = true\nyggaddress = {bad}"),
            &[],
        )
        .expect("разбор")
        .resolve()
        .expect("неверный ygg-адрес не фатален для i2pd");
        assert!(!config.yggdrasil, "{bad}");
        assert_eq!(config.yggdrasil_address, None, "{bad}");
    }
}

#[test]
fn unparsable_yggdrasil_address_is_an_error() {
    // `boost::asio::ip::make_address` в i2pd бросает исключение —
    // это фатально, в отличие от валидного не-ygg адреса.
    let error = Settings::load("[meshnets]\nyggdrasil = true\nyggaddress = not-an-ip", &[])
        .expect("разбор")
        .resolve()
        .expect_err("мусор вместо адреса");
    assert!(matches!(
        error,
        Error::Invalid {
            key: "meshnets.yggaddress",
            ..
        }
    ));
}

#[test]
fn yggdrasil_works_without_ntcp2() {
    // i2pd создаёт NTCP2-сервер ради mesh, даже когда `ntcp2.enabled`
    // выключен (`if (enableNTCP2 || SupportsMesh ())`,
    // `Transports.cpp:219-228`); mesh-адрес публикуется всё равно
    // (`Transports.cpp:1605-1612`).
    let config = Settings::load(
        "[meshnets]\nyggdrasil = true\n[ntcp2]\nenabled = false",
        &[],
    )
    .expect("разбор")
    .resolve()
    .expect("mesh без ntcp2");
    assert!(config.yggdrasil);
    assert!(!config.ntcp2.enabled);
    // Слушатель всё равно есть — но в RI он идёт как ygg-адрес, а не
    // как обычный v6 (`RouterContext.cpp:138-215`: все `AddNTCP2Address`
    // под `if (ntcp2)`).
    let ygg: std::net::Ipv6Addr = "200::1".parse().unwrap();
    let plan = config.ntcp2_v6_plan(Some(ygg)).expect("mesh-слушатель");
    assert_eq!(
        plan.bind,
        SocketAddr::new(IpAddr::V6(ygg), config.selected_port)
    );
    assert_eq!(plan.advertise, Some(IpAddr::V6(ygg)));

    // Без mesh v6-сокет не нужен вовсе.
    assert_eq!(config.ntcp2_v6_plan(None), None);
}

#[test]
fn ntcp2_v6_plan_covers_mesh_and_clearnet() {
    let ygg: std::net::Ipv6Addr = "200::1".parse().unwrap();

    // Обычный v6 + mesh: один слушатель на `[::]` принимает оба
    // (`NTCP2.cpp:1849-1852`), в RI идёт обычный v6-адрес, mesh
    // добавляется отдельно (`RouterContext.cpp:138-215`).
    let both = Settings::load(
        "ipv6 = true\naddress6 = 2001:db8::1\n[meshnets]\nyggdrasil = true\n",
        &[],
    )
    .expect("разбор")
    .resolve()
    .expect("валидно");
    let plan = both.ntcp2_v6_plan(Some(ygg)).expect("слушатель");
    assert_eq!(
        plan.bind,
        SocketAddr::new(
            IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            both.selected_port
        )
    );
    assert_eq!(
        plan.advertise,
        Some("2001:db8::1".parse::<IpAddr>().unwrap())
    );

    // Mesh без обычного v6: acceptor на самом ygg-адресе
    // (`NTCP2.cpp:1849-1852`, ветка `m_YggdrasilAddress && !SupportsV6`).
    let v4_mesh = Settings::load(
        "ipv4 = true\nipv6 = false\n[meshnets]\nyggdrasil = true\n",
        &[],
    )
    .expect("разбор")
    .resolve()
    .expect("валидно");
    let plan = v4_mesh.ntcp2_v6_plan(Some(ygg)).expect("слушатель");
    assert_eq!(
        plan.bind,
        SocketAddr::new(IpAddr::V6(ygg), v4_mesh.selected_port)
    );
    assert_eq!(plan.advertise, Some(IpAddr::V6(ygg)));

    // `ntcp2.published = false` при включённом IPv4: обычного v6-адреса
    // в RI нет (`if (!ipv4)` не срабатывает), слушатель нужен только
    // ради mesh.
    let unpublished = Settings::load(
        "ipv6 = true\naddress6 = 2001:db8::1\n[ntcp2]\npublished = false\n[meshnets]\nyggdrasil = true\n",
        &[],
    )
    .expect("разбор")
    .resolve()
    .expect("валидно");
    let plan = unpublished.ntcp2_v6_plan(Some(ygg)).expect("слушатель");
    assert_eq!(plan.advertise, Some(IpAddr::V6(ygg)));

    // IPv4 выключен — i2pd добавляет неопубликованный v6 с одними caps.
    let v6_only = Settings::load(
        "ipv4 = false\nipv6 = true\naddress6 = 2001:db8::1\n[ntcp2]\npublished = false\n",
        &[],
    )
    .expect("разбор")
    .resolve()
    .expect("валидно");
    let plan = v6_only.ntcp2_v6_plan(None).expect("слушатель");
    assert_eq!(
        plan.bind,
        SocketAddr::new(v6_only.address6.unwrap(), v6_only.selected_port)
    );
    assert_eq!(plan.advertise, None);

    // Ни обычного v6, ни mesh — сокет не нужен.
    let v4_only = Settings::load("ipv4 = true\nipv6 = false\n", &[])
        .expect("разбор")
        .resolve()
        .expect("валидно");
    assert_eq!(v4_only.ntcp2_v6_plan(None), None);
}

#[test]
fn yggdrasil_only_router_is_allowed() {
    // `ipv4 = ipv6 = false` + mesh — законный ygg-only роутер
    // (`Transports.cpp:1655-1661`); SSU2 при этом не нужен.
    let config = Settings::load(
        "ipv4 = false\nipv6 = false\n[meshnets]\nyggdrasil = true\n",
        &[],
    )
    .expect("разбор")
    .resolve()
    .expect("ygg-only валиден");
    assert!(!config.ipv4 && !config.ipv6);
    assert!(config.yggdrasil);
    assert_eq!(config.advertise(config.ntcp2), None);

    // Без mesh та же комбинация по-прежнему ошибка.
    let error = Settings::load("ipv4 = false\nipv6 = false\n", &[])
        .expect("разбор")
        .resolve()
        .expect_err("нечего слушать");
    assert!(matches!(error, Error::Invalid { key: "ipv4", .. }));
}

#[test]
fn yggurls_are_parsed_when_mesh_enabled() {
    // `reseed.yggurls` — обычная опция: i2pd читает её всегда, а гейт
    // `SupportsMesh()` уже в `ReseedCandidates` (`Reseed.cpp:118-127`).
    let config = Settings::load(
        "[meshnets]\nyggdrasil = true\n[ntcp2]\nenabled = true\n[reseed]\nyggurls = http://[200::1]:80/, http://[300::2]:7070/",
        &[],
    )
    .expect("разбор")
    .resolve()
    .expect("yggurls поддержаны");
    assert!(config.yggdrasil);
    assert_eq!(
        config.reseed.yggurls,
        vec![
            "http://[200::1]:80/".to_owned(),
            "http://[300::2]:7070/".to_owned()
        ]
    );
    assert!(
        !config.reseed.urls.iter().any(|url| url.contains("200::1")),
        "yggurls не смешиваются с urls"
    );
}

#[test]
fn yggurls_are_kept_without_mesh_but_not_used() {
    // Без mesh список тоже разбирается, но `ReseedCandidates` его не
    // включает (`Reseed.cpp:118-127`).
    let config = Settings::load("[reseed]\nyggurls = http://[200::1]:80/", &[])
        .expect("разбор")
        .resolve()
        .expect("без Yggdrasil список просто хранится");
    assert!(!config.yggdrasil);
    assert_eq!(
        config.reseed.yggurls,
        vec!["http://[200::1]:80/".to_owned()]
    );
    assert!(
        !config.reseed.urls.iter().any(|url| url.contains("200::1")),
        "yggurls не смешиваются с urls"
    );
}

#[test]
fn advertise_splits_address_families() {
    let both = Settings::load(
        "nat = false\nipv4 = true\nipv6 = true\naddress4 = 10.0.0.1\naddress6 = 2001:db8::1\n",
        &[],
    )
    .expect("разбор")
    .resolve()
    .expect("валидно");
    assert_eq!(
        both.advertise_v4(both.ntcp2),
        Some("10.0.0.1".parse::<IpAddr>().unwrap())
    );
    assert_eq!(
        both.advertise_v6(both.ntcp2),
        Some("2001:db8::1".parse::<IpAddr>().unwrap())
    );
    // `advertise` остался «одно семейство» для SSU2: при ipv4 — v4.
    assert_eq!(
        both.advertise(both.ntcp2),
        Some("10.0.0.1".parse::<IpAddr>().unwrap())
    );

    // `host` идёт в v6 только при ipv4 = false
    // (`RouterContext.cpp:155-157`).
    let v6_only = Settings::load("ipv4 = false\nipv6 = true\nhost = 2001:db8::2\n", &[])
        .expect("разбор")
        .resolve()
        .expect("валидно");
    assert_eq!(
        v6_only.advertise_v6(v6_only.ntcp2),
        Some("2001:db8::2".parse::<IpAddr>().unwrap())
    );

    let both_host = Settings::load(
        "ipv4 = true\nipv6 = true\nhost = 2001:db8::2\naddress6 = 2001:db8::1\n",
        &[],
    )
    .expect("разбор")
    .resolve()
    .expect("валидно");
    assert_eq!(both_host.advertise_v4(both_host.ntcp2), None);
    assert_eq!(
        both_host.advertise_v6(both_host.ntcp2),
        Some("2001:db8::1".parse::<IpAddr>().unwrap())
    );
}

#[test]
fn unpublished_transport_hides_both_families() {
    let config = Settings::load(
        "ipv4 = true\nipv6 = true\naddress4 = 10.0.0.1\naddress6 = 2001:db8::1\n[ntcp2]\npublished = false\n",
        &[],
    )
    .expect("разбор")
    .resolve()
    .expect("валидно");
    assert_eq!(config.advertise_v4(config.ntcp2), None);
    assert_eq!(config.advertise_v6(config.ntcp2), None);
}

#[test]
fn port_zero_is_replaced_by_random_i2p_port() {
    let config = Settings::load("", &[])
        .expect("разбор")
        .resolve()
        .expect("валидно");
    assert_eq!(config.port, 0);
    let port = config.transport_port(config.ntcp2);
    // `SelectRandomPort`: [9111, 30777) без reserved-портов
    // (`RouterContext.cpp:250-260`).
    assert!((9111..30777).contains(&port), "{port}");
    assert!(!uu_i2p::net_util::is_reserved_port(port), "{port}");
    assert_eq!(config.transport_port(config.ssu2), port);
    assert_eq!(config.bind_addr(config.ntcp2).port(), port);

    // Явный порт не подменяется.
    let explicit = Settings::load("port = 2827\n", &[])
        .expect("разбор")
        .resolve()
        .expect("валидно");
    assert_eq!(explicit.transport_port(explicit.ntcp2), 2827);
    assert_eq!(explicit.transport_port(explicit.ssu2), 2827);
}
