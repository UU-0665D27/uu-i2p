#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::Arc;
    use uu_i2p::{
        DEFAULT_NET_ID, DEFAULT_VERSION, I2PPrivateKeys, I2PX25519Keys, ListenEndpoint,
        RouterConfig, Transport, error::I2PError, net_mtu::InterfaceMtu,
    };

    /// Подделка `GetMTU`: фиксированный ответ (тест не зависит от сети).
    #[derive(Debug, Clone, Copy)]
    struct FixedMtu(i32);

    impl InterfaceMtu for FixedMtu {
        fn interface_mtu(&self, _local_address: IpAddr) -> i32 {
            self.0
        }
    }

    fn keys() -> I2PPrivateKeys {
        I2PPrivateKeys::generate_default().unwrap()
    }

    fn ntcp2() -> (I2PX25519Keys, [u8; 16]) {
        (I2PX25519Keys::generate(), [0x42u8; 16])
    }

    fn minimal_config() -> RouterConfig {
        let (static_key, iv) = ntcp2();
        RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .listen_unpublished("127.0.0.1:2827".parse().unwrap())
            .build()
            .unwrap()
    }

    // ---- builder validation ---------------------------------------------

    #[test]
    fn missing_keys_fails() {
        let (static_key, iv) = ntcp2();
        let r = RouterConfig::builder()
            .ntcp2_keys(static_key, iv)
            .listen_unpublished("127.0.0.1:2827".parse().unwrap())
            .build();
        assert!(matches!(r, Err(I2PError::Malformed(_))));
    }

    #[test]
    fn missing_ntcp2_keys_fails() {
        let r = RouterConfig::builder()
            .keys(keys())
            .listen_unpublished("127.0.0.1:2827".parse().unwrap())
            .build();
        assert!(matches!(r, Err(I2PError::Malformed(_))));
    }

    #[test]
    fn missing_listen_fails() {
        let (static_key, iv) = ntcp2();
        let r = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .build();
        assert!(matches!(r, Err(I2PError::Malformed(_))));
    }

    #[test]
    fn advertise_unspecified_fails() {
        let (static_key, iv) = ntcp2();
        let r = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .listen_published(
                "0.0.0.0:2827".parse().unwrap(),
                IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            )
            .build();
        assert!(matches!(r, Err(I2PError::Malformed(_))));
    }

    #[test]
    fn advertise_loopback_fails() {
        let (static_key, iv) = ntcp2();
        let r = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .listen_published(
                "0.0.0.0:2827".parse().unwrap(),
                "127.0.0.1".parse().unwrap(),
            )
            .build();
        assert!(matches!(r, Err(I2PError::Malformed(_))));
    }

    #[test]
    fn advertise_loopback_allowed_when_reserved_advertise_enabled() {
        // Локальный interop (i2pd `reservedrange = false`): loopback в RI
        // допустим, но только по явному флагу.
        let (static_key, iv) = ntcp2();
        let cfg = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .listen_published(
                "127.0.0.1:2827".parse().unwrap(),
                "127.0.0.1".parse().unwrap(),
            )
            .allow_reserved_advertise(true)
            .build()
            .expect("loopback разрешён флагом");

        let ri = cfg.build_router_info(1_700_000_000_000).expect("ri");
        let addr = &ri.body().addresses[0];
        assert!(addr.published);
        assert_eq!(addr.host, "127.0.0.1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn advertise_multicast_fails() {
        let (static_key, iv) = ntcp2();
        let r = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .listen_published(
                "0.0.0.0:2827".parse().unwrap(),
                "224.0.0.1".parse().unwrap(),
            )
            .build();
        assert!(matches!(r, Err(I2PError::Malformed(_))));
    }

    #[test]
    fn advertise_port_zero_fails() {
        let (static_key, iv) = ntcp2();
        let r = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .listen_published("0.0.0.0:0".parse().unwrap(), "1.2.3.4".parse().unwrap())
            .build();
        assert!(matches!(r, Err(I2PError::Malformed(_))));
    }

    // ---- defaults -------------------------------------------------------

    #[test]
    fn defaults_are_applied() {
        let cfg = minimal_config();
        assert_eq!(cfg.net_id(), DEFAULT_NET_ID);
        assert_eq!(cfg.version(), DEFAULT_VERSION);
        assert!(!cfg.is_floodfill());
        // Дефолтный caps печатается как "L".
        assert_eq!(cfg.caps().to_string(), "L");
    }

    #[test]
    fn version_and_net_id_override() {
        let (static_key, iv) = ntcp2();
        let cfg = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .listen_unpublished("127.0.0.1:0".parse().unwrap())
            .version(1234)
            .net_id(42)
            .build()
            .unwrap();
        assert_eq!(cfg.version(), 1234);
        assert_eq!(cfg.net_id(), 42);
    }

    // ---- ListenEndpoint ------------------------------------------------

    #[test]
    fn auto_endpoint_unspecified_is_unpublished() {
        let ep = ListenEndpoint::auto("0.0.0.0:2827".parse().unwrap());
        assert!(ep.advertise.is_none());
    }

    #[test]
    fn auto_endpoint_specific_is_published() {
        let ep = ListenEndpoint::auto("1.2.3.4:2827".parse().unwrap());
        assert_eq!(ep.advertise, Some("1.2.3.4".parse().unwrap()));
    }

    #[test]
    fn multiple_endpoints() {
        let (static_key, iv) = ntcp2();
        let cfg = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .listen_unpublished("0.0.0.0:2827".parse().unwrap())
            .listen_published("0.0.0.0:2828".parse().unwrap(), "1.2.3.4".parse().unwrap())
            .listen_unpublished("[::]:2829".parse().unwrap())
            .build()
            .unwrap();
        assert_eq!(cfg.listen().len(), 3);
    }

    #[test]
    fn same_address_two_transports_is_allowed() {
        let (static_key, iv) = ntcp2();
        let cfg = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .ssu2_intro_key([0x11; 32])
            .listen_unpublished("0.0.0.0:2827".parse().unwrap())
            .listen_ssu2_unpublished("0.0.0.0:2827".parse().unwrap())
            .build()
            .unwrap();
        assert_eq!(cfg.listen().len(), 2);
        assert_eq!(cfg.listen()[0].transport, Transport::Ntcp2);
        assert_eq!(cfg.listen()[1].transport, Transport::Ssu2);
    }

    #[test]
    fn duplicate_bind_same_transport_fails() {
        let (static_key, iv) = ntcp2();
        let r = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .listen_unpublished("0.0.0.0:2827".parse().unwrap())
            .listen_unpublished("0.0.0.0:2827".parse().unwrap())
            .build();
        assert!(matches!(r, Err(I2PError::Malformed(_))));
    }

    #[test]
    fn ssu2_endpoint_requires_intro_key() {
        let (static_key, iv) = ntcp2();
        let r = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .listen_ssu2_unpublished("0.0.0.0:2827".parse().unwrap())
            .build();
        assert!(matches!(r, Err(I2PError::Malformed(_))));
    }

    #[test]
    fn ssu2_auto_unspecified_is_unpublished() {
        let ep = ListenEndpoint::ssu2_auto("0.0.0.0:2827".parse().unwrap());
        assert_eq!(ep.transport, Transport::Ssu2);
        assert!(ep.advertise.is_none());
    }

    #[test]
    fn with_transport_switches_transport() {
        let ep = ListenEndpoint::unpublished("1.2.3.4:2827".parse().unwrap())
            .with_transport(Transport::Ssu2);
        assert_eq!(ep.transport, Transport::Ssu2);
        assert_eq!(Transport::Ssu2.name(), "SSU2");
    }

    // ---- build_router_info ---------------------------------------------

    #[test]
    fn build_router_info_unpublished_has_no_published_address() {
        let cfg = minimal_config();
        let ri = cfg.build_router_info(1_700_000_000_000).unwrap();
        assert_eq!(ri.body().addresses.len(), 1);
        assert!(!ri.body().addresses[0].published);
        assert!(ri.body().addresses[0].host.is_unspecified());
    }

    #[test]
    fn build_router_info_published_has_ip() {
        let (static_key, iv) = ntcp2();
        let cfg = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .listen_published("0.0.0.0:2827".parse().unwrap(), "1.2.3.4".parse().unwrap())
            .build()
            .unwrap();
        let ri = cfg.build_router_info(1_700_000_000_000).unwrap();
        assert_eq!(ri.body().addresses.len(), 1);
        let addr = &ri.body().addresses[0];
        assert!(addr.published);
        assert_eq!(addr.host, "1.2.3.4".parse::<IpAddr>().unwrap());
        assert_eq!(addr.port, 2827);
    }

    #[test]
    fn build_router_info_has_version_and_net_id() {
        let cfg = minimal_config();
        let ri = cfg.build_router_info(1_700_000_000_000).unwrap();
        assert_eq!(ri.body().version, Some(DEFAULT_VERSION));
        assert_eq!(ri.body().net_id, Some(i32::from(DEFAULT_NET_ID)));
    }

    #[test]
    fn build_router_info_floodfill_sets_caps() {
        let (static_key, iv) = ntcp2();
        let cfg = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .listen_unpublished("127.0.0.1:0".parse().unwrap())
            .floodfill(true)
            .build()
            .unwrap();
        let ri = cfg.build_router_info(1_700_000_000_000).unwrap();
        assert!(ri.body().caps.is_floodfill());
    }

    #[test]
    fn build_router_info_signature_verifies() {
        let cfg = minimal_config();
        let ri = cfg.build_router_info(1_700_000_000_000).unwrap();
        let buf = ri.to_buffer().unwrap();
        ri.verify(&buf).unwrap();
        assert_eq!(ri.ident_hash(), cfg.keys().public().ident_hash());
    }

    #[test]
    fn build_router_info_multiple_addresses() {
        let (static_key, iv) = ntcp2();
        let cfg = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .listen_published("0.0.0.0:2827".parse().unwrap(), "1.2.3.4".parse().unwrap())
            .listen_unpublished("[::]:2827".parse().unwrap())
            .build()
            .unwrap();
        let ri = cfg.build_router_info(1_700_000_000_000).unwrap();
        assert_eq!(ri.body().addresses.len(), 2);
    }

    #[test]
    fn build_router_info_publishes_both_ntcp2_families() {
        // i2pd держит отдельные v4- и v6-acceptor'ы и публикует оба
        // адреса, когда оба семейства включены (`NTCP2.cpp:1802-1866`,
        // `RouterContext.cpp:138-180`).
        let (static_key, iv) = ntcp2();
        let cfg = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .listen_published("0.0.0.0:2827".parse().unwrap(), "1.2.3.4".parse().unwrap())
            .listen_published("[::]:2827".parse().unwrap(), "2001:db8::1".parse().unwrap())
            .build()
            .unwrap();
        let ri = cfg.build_router_info(1_700_000_000_000).unwrap();
        assert_eq!(ri.body().addresses.len(), 2);
        assert!(
            ri.body()
                .addresses
                .iter()
                .any(|a| a.published && a.host.is_ipv4())
        );
        assert!(
            ri.body()
                .addresses
                .iter()
                .any(|a| a.published && a.host.is_ipv6())
        );
    }

    #[test]
    fn build_router_info_publishes_ssu2() {
        let (static_key, iv) = ntcp2();
        let expected_s = *static_key.public_key();
        let intro = [0x11u8; 32];
        let cfg = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .ssu2_intro_key(intro)
            .listen_ssu2_published("0.0.0.0:2827".parse().unwrap(), "1.2.3.4".parse().unwrap())
            .build()
            .unwrap();
        let ri = cfg.build_router_info(1_700_000_000_000).unwrap();
        assert_eq!(ri.body().addresses.len(), 1);
        let a = &ri.body().addresses[0];
        assert!(a.is_ssu2());
        assert!(a.published);
        assert_eq!(a.port, 2827);
        // Static-ключ общий с NTCP2, intro-ключ — из конфига.
        assert_eq!(a.s.0, expected_s);
        assert_eq!(a.i.0, intro);
    }

    #[test]
    fn build_router_info_ssu2_has_separate_static_key() {
        let (ntcp2_static, iv) = ntcp2();
        let ntcp2_public = *ntcp2_static.public_key();
        let ssu2_static = I2PX25519Keys::generate();
        let ssu2_public = *ssu2_static.public_key();
        let intro = [0x22u8; 32];
        let cfg = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(ntcp2_static, iv)
            .ssu2_keys(ssu2_static, intro)
            .listen_published("0.0.0.0:2827".parse().unwrap(), "1.2.3.4".parse().unwrap())
            .listen_ssu2_published("0.0.0.0:2828".parse().unwrap(), "1.2.3.4".parse().unwrap())
            .build()
            .unwrap();
        assert_ne!(ntcp2_public, ssu2_public);
        assert_eq!(cfg.ssu2_static().public_key(), &ssu2_public);
        let ri = cfg.build_router_info(1_700_000_000_000).unwrap();
        assert_eq!(ri.body().addresses.len(), 2);
        // `s=` каждого транспорта — из своего файла ключей
        // (`m_NTCP2Keys`/`m_SSU2Keys` в i2pd), intro — только у SSU2.
        assert_eq!(ri.body().addresses[0].s.0, ntcp2_public);
        assert_eq!(ri.body().addresses[1].s.0, ssu2_public);
        assert_eq!(ri.body().addresses[1].i.0, intro);
    }

    #[test]
    fn ssu2_static_defaults_to_ntcp2_pair() {
        let (static_key, iv) = ntcp2();
        let public = *static_key.public_key();
        let cfg = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .ssu2_intro_key([0x11; 32])
            .listen_ssu2_unpublished("127.0.0.1:2827".parse().unwrap())
            .build()
            .unwrap();
        // Без отдельного `ssu2.keys` пара совпадает с NTCP2.
        assert_eq!(cfg.ssu2_static().public_key(), &public);
    }

    #[test]
    fn build_router_info_ntcp2_and_ssu2_share_port() {
        let (static_key, iv) = ntcp2();
        let cfg = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .ssu2_intro_key([0x11; 32])
            .listen_published("0.0.0.0:2827".parse().unwrap(), "1.2.3.4".parse().unwrap())
            .listen_ssu2_published("0.0.0.0:2827".parse().unwrap(), "1.2.3.4".parse().unwrap())
            .build()
            .unwrap();
        let ri = cfg.build_router_info(1_700_000_000_000).unwrap();
        assert_eq!(ri.body().addresses.len(), 2);
        assert!(ri.body().addresses[0].is_ntcp2());
        assert!(ri.body().addresses[1].is_ssu2());
        assert_eq!(ri.body().addresses[0].port, ri.body().addresses[1].port);
    }

    #[test]
    fn build_router_info_ssu2_unpublished_has_no_host() {
        let (static_key, iv) = ntcp2();
        let cfg = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .ssu2_intro_key([0x11; 32])
            .listen_ssu2_unpublished("[::]:2827".parse().unwrap())
            .build()
            .unwrap();
        let ri = cfg.build_router_info(1_700_000_000_000).unwrap();
        assert_eq!(ri.body().addresses.len(), 1);
        let a = &ri.body().addresses[0];
        assert!(a.is_ssu2());
        assert!(!a.published);
        assert!(a.host.is_unspecified());
    }

    // ---- MTU SSU2 ------------------------------------------------------

    /// MTU SSU2-адреса семейства `ipv6` из собранного `RouterInfo`.
    fn ssu2_mtu(ri: &uu_i2p::router_info::FullRouterInfo, ipv6: bool) -> u32 {
        let addr = ri.body().ssu2_address(ipv6).expect("SSU2 address");
        addr.ssu.as_ref().expect("SSU2 extension").mtu
    }

    #[test]
    fn ssu2_mtu_from_config_reaches_router_info() {
        // `Transports.cpp:288-296`: явный `ssu2.mtu4` применяется и без
        // локального адреса (`address4`).
        let (static_key, iv) = ntcp2();
        let cfg = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .ssu2_intro_key([0x11; 32])
            .listen_ssu2_published("0.0.0.0:2827".parse().unwrap(), "1.2.3.4".parse().unwrap())
            .ssu2_mtu(1400, 0)
            .build()
            .unwrap();
        let ri = cfg.build_router_info(1_700_000_000_000).unwrap();
        assert_eq!(ssu2_mtu(&ri, false), 1400);
    }

    #[test]
    fn ssu2_mtu_absent_without_config_or_local_address() {
        // Без `address4`/`ssu2.mtu4` i2pd нечего публиковать: `mtu=0`.
        let (static_key, iv) = ntcp2();
        let cfg = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .ssu2_intro_key([0x11; 32])
            .listen_ssu2_published("0.0.0.0:2827".parse().unwrap(), "1.2.3.4".parse().unwrap())
            .build()
            .unwrap();
        let ri = cfg.build_router_info(1_700_000_000_000).unwrap();
        assert_eq!(ssu2_mtu(&ri, false), 0);
        // `mtu=` не публикуется (`RouterInfo.cpp:1496-1505`).
        let bytes = ri.to_buffer().unwrap();
        assert!(
            !bytes.windows(4).any(|w| w == b"mtu="),
            "mtu= не должен попадать в RI при нулевом MTU"
        );
    }

    #[test]
    fn ssu2_mtu_detected_from_bind_address() {
        // `SSU2.cpp:169-200`: MTU определяется по локальному `address4`,
        // а не по внешнему `host`.
        let (static_key, iv) = ntcp2();
        let cfg = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .ssu2_intro_key([0x11; 32])
            .listen_ssu2_published(
                "192.0.2.7:2827".parse().unwrap(),
                "1.2.3.4".parse().unwrap(),
            )
            .mtu_source(Arc::new(FixedMtu(1430)))
            .build()
            .unwrap();
        let ri = cfg.build_router_info(1_700_000_000_000).unwrap();
        assert_eq!(ssu2_mtu(&ri, false), 1430);
    }

    #[test]
    fn ssu2_mtu_ignores_other_transport_bind() {
        // `address4` в i2pd общий, но у нас bind — свойство endpoint'а;
        // MTU SSU2 не должен детектиться по NTCP2-адресу.
        let (static_key, iv) = ntcp2();
        let cfg = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .ssu2_intro_key([0x11; 32])
            .listen_published(
                "192.0.2.7:2827".parse().unwrap(),
                "1.2.3.4".parse().unwrap(),
            )
            .listen_ssu2_unpublished("0.0.0.0:2828".parse().unwrap())
            .mtu_source(Arc::new(FixedMtu(1430)))
            .build()
            .unwrap();
        let ri = cfg.build_router_info(1_700_000_000_000).unwrap();
        assert_eq!(
            ssu2_mtu(&ri, false),
            0,
            "SSU2 без локального адреса не должен брать MTU у NTCP2"
        );
    }

    #[test]
    fn ssu2_mtu_detection_fallback_is_clamped() {
        // Квирк: `GetMTU` для IPv4 отдаёт 620, если интерфейса нет, а
        // `SetLocalAddress` требует не меньше 1280 (`SSU2.cpp:178-179`).
        let (static_key, iv) = ntcp2();
        let cfg = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .ssu2_intro_key([0x11; 32])
            .listen_ssu2_unpublished("192.0.2.7:2827".parse().unwrap())
            .mtu_source(Arc::new(FixedMtu(620)))
            .build()
            .unwrap();
        let ri = cfg.build_router_info(1_700_000_000_000).unwrap();
        assert_eq!(ssu2_mtu(&ri, false), 1280);
    }

    #[test]
    fn ssu2_mtu_config_is_clamped() {
        let (static_key, iv) = ntcp2();
        let cfg = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .ssu2_intro_key([0x11; 32])
            .listen_ssu2_unpublished("0.0.0.0:2827".parse().unwrap())
            .ssu2_mtu(900, 9000)
            .build()
            .unwrap();
        let ri = cfg.build_router_info(1_700_000_000_000).unwrap();
        assert_eq!(ssu2_mtu(&ri, false), 1280);
        // IPv6-адреса нет — MTU семейства некуда положить, но при появлении
        // адреса он был бы 1500.
        assert_eq!(cfg.ssu2_mtu6(), 9000);
    }

    #[test]
    fn ssu2_mtu_v6_honours_get_max_mtu() {
        // Hurricane Electric (`2001:470::/32`): интерфейс даёт 1500, а
        // `GetMaxMTU` — 1480 (`util.cpp:660-673`).
        let (static_key, iv) = ntcp2();
        let cfg = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .ssu2_intro_key([0x11; 32])
            .listen_ssu2_unpublished("[2001:470:1f0a::1]:2827".parse().unwrap())
            .mtu_source(Arc::new(FixedMtu(1500)))
            .build()
            .unwrap();
        let ri = cfg.build_router_info(1_700_000_000_000).unwrap();
        assert_eq!(ssu2_mtu(&ri, true), 1480);
    }

    #[test]
    fn ssu2_mtu_applies_to_all_addresses_of_family() {
        // `RouterContext::SetMTU` (`RouterContext.cpp:1085-1098`) кладёт
        // значение во **все** SSU2-адреса семейства.
        let (static_key, iv) = ntcp2();
        let cfg = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .ssu2_intro_key([0x11; 32])
            .ssu2_mtu(1400, 0)
            .listen_ssu2_unpublished("0.0.0.0:2827".parse().unwrap())
            .listen_ssu2_published("0.0.0.0:2828".parse().unwrap(), "1.2.3.4".parse().unwrap())
            .build()
            .unwrap();
        let ri = cfg.build_router_info(1_700_000_000_000).unwrap();
        assert_eq!(ri.body().addresses.len(), 2);
        for addr in &ri.body().addresses {
            assert_eq!(addr.ssu.as_ref().expect("SSU2 ext").mtu, 1400);
        }
    }

    #[test]
    fn ssu2_mtu_below_max_is_serialized() {
        // `RouterInfo.cpp:1496-1505`: `mtu=` пишется, когда
        // `0 < mtu < SSU2_MAX_PACKET_SIZE`.
        let (static_key, iv) = ntcp2();
        let cfg = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .ssu2_intro_key([0x11; 32])
            .listen_ssu2_unpublished("0.0.0.0:2827".parse().unwrap())
            .ssu2_mtu(1400, 0)
            .build()
            .unwrap();
        let ri = cfg.build_router_info(1_700_000_000_000).unwrap();
        let bytes = ri.to_buffer().unwrap();
        // Свойства в RI — mapping'и с длиной впереди (`\x03mtu=\x041400`),
        // поэтому ищем ключ, а не подстроку значения.
        assert!(
            bytes.windows(4).any(|w| w == b"mtu="),
            "RI должен содержать mtu="
        );
        assert!(
            bytes.windows(5).any(|w| w == b"1400;"),
            "после mtu= должен идти MTU"
        );
        // Разбор возвращает то же значение.
        let parsed = uu_i2p::router_info::FullRouterInfo::from_buffer(&bytes).unwrap();
        assert_eq!(ssu2_mtu(&parsed, false), 1400);
    }

    #[test]
    fn ssu2_mtu_at_max_is_not_serialized() {
        let (static_key, iv) = ntcp2();
        let cfg = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .ssu2_intro_key([0x11; 32])
            .listen_ssu2_unpublished("0.0.0.0:2827".parse().unwrap())
            .ssu2_mtu(1500, 0)
            .build()
            .unwrap();
        let ri = cfg.build_router_info(1_700_000_000_000).unwrap();
        assert_eq!(ssu2_mtu(&ri, false), 1500);
        let bytes = ri.to_buffer().unwrap();
        assert!(
            !bytes.windows(4).any(|w| w == b"mtu="),
            "mtu=1500 не публикуется (значение по умолчанию)"
        );
    }

    // ---- meshnets.yggaddress -------------------------------------------

    #[test]
    fn yggdrasil_address_is_published_as_ntcp2_mesh() {
        let (static_key, iv) = ntcp2();
        let ygg: std::net::Ipv6Addr = "200::1".parse().unwrap();
        let cfg = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .listen_unpublished("0.0.0.0:2827".parse().unwrap())
            .yggdrasil_address(Some(ygg))
            .build()
            .unwrap();
        assert_eq!(cfg.yggdrasil_address(), Some(ygg));

        let ri = cfg.build_router_info(1_700_000_000_000).unwrap();
        let mesh = ri.body().ntcp2_v6_mesh_address().expect("mesh-адрес в RI");
        assert_eq!(mesh.host, IpAddr::V6(ygg));
        assert_eq!(mesh.port, 2827, "порт NTCP2-endpoint'а");
        assert!(mesh.published);

        // `RouterInfo.cpp:376`: ygg-host — mesh, не обычный v6.
        assert!(ri.body().is_mesh());
        assert!(!ri.body().is_v6());
        assert!(ri.body().has_valid_addresses());
        // Обычный (неопубликованный v4) NTCP2-адрес остался на месте.
        assert!(ri.body().ntcp2_v4_address().is_some());
        assert!(ri.body().ntcp2_v6_address().is_none());
    }

    #[test]
    fn ygg_only_router_publishes_only_mesh_address() {
        // `ntcp2.enabled = false` + mesh: обычный NTCP2-адрес не
        // публикуется — все `AddNTCP2Address` в i2pd под `if (ntcp2)`
        // (`RouterContext.cpp:138-215`), а слушатель нужен только как
        // несущий слой Yggdrasil (`Transports.cpp:222`). Так выглядит
        // endpoint от `conf::Config::ntcp2_v6_plan` для ygg-only.
        let (static_key, iv) = ntcp2();
        let ygg: std::net::Ipv6Addr = "200::1".parse().unwrap();
        let cfg = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .listen_published("[::]:2827".parse().unwrap(), IpAddr::V6(ygg))
            .yggdrasil_address(Some(ygg))
            .build()
            .unwrap();
        let ri = cfg.build_router_info(1_700_000_000_000).unwrap();
        assert_eq!(ri.body().addresses.len(), 1, "только mesh-адрес");
        let mesh = ri.body().ntcp2_v6_mesh_address().expect("mesh-адрес");
        assert_eq!(mesh.host, IpAddr::V6(ygg));
        assert_eq!(mesh.port, 2827);
        assert!(mesh.published);
        assert!(ri.body().ntcp2_v4_address().is_none());
        assert!(ri.body().ntcp2_v6_address().is_none());
        assert!(ri.body().is_mesh());
        assert!(!ri.body().is_v6());
    }

    #[test]
    fn yggdrasil_address_is_not_duplicated() {
        // Если endpoint уже публикует этот ygg-host, отдельной записи
        // нет — как проверка `eNTCP2V6MeshIdx` в `SetSupportsMesh`.
        let (static_key, iv) = ntcp2();
        let ygg: std::net::Ipv6Addr = "300::1".parse().unwrap();
        let cfg = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .listen_published("[::]:2827".parse().unwrap(), IpAddr::V6(ygg))
            .yggdrasil_address(Some(ygg))
            .build()
            .unwrap();
        let ri = cfg.build_router_info(1_700_000_000_000).unwrap();
        assert_eq!(ri.body().addresses.len(), 1);
        assert!(ri.body().ntcp2_v6_mesh_address().is_some());
    }

    #[test]
    fn yggdrasil_address_outside_0200_slash_7_fails() {
        let (static_key, iv) = ntcp2();
        let r = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .listen_unpublished("0.0.0.0:2827".parse().unwrap())
            .yggdrasil_address(Some("2a00:1450::1".parse().unwrap()))
            .build();
        assert!(matches!(r, Err(I2PError::Malformed(_))));
    }

    #[test]
    fn yggdrasil_address_requires_ntcp2_endpoint() {
        // Порт mesh-адреса берётся у NTCP2-endpoint'а; без него
        // публиковать некуда.
        let (static_key, iv) = ntcp2();
        let r = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .ssu2_intro_key([0x11; 32])
            .listen_ssu2_unpublished("0.0.0.0:2827".parse().unwrap())
            .yggdrasil_address(Some("200::1".parse().unwrap()))
            .build();
        assert!(matches!(r, Err(I2PError::Malformed(_))));
    }

    // ---- Debug ---------------------------------------------------------
    #[test]
    fn debug_does_not_panic() {
        let cfg = minimal_config();
        let s = format!("{cfg:?}");
        assert!(s.contains("RouterConfig"));
        // Публичный ключ NTCP2 — не секрет, попадает в вывод.
        assert!(s.contains("ntcp2_public"));
    }
}

#[cfg(test)]
mod reseed_support_tests {
    use std::sync::Arc;
    use uu_i2p::{
        I2PPrivateKeys, I2PX25519Keys, RouterConfig, net_mtu::InterfaceMtu, reseed::ReseedSupport,
    };

    #[derive(Debug, Clone, Copy)]
    struct FixedMtu(i32);

    impl InterfaceMtu for FixedMtu {
        fn interface_mtu(&self, _local_address: std::net::IpAddr) -> i32 {
            self.0
        }
    }

    fn keys() -> I2PPrivateKeys {
        I2PPrivateKeys::generate_default().unwrap()
    }

    fn ntcp2() -> (I2PX25519Keys, [u8; 16]) {
        (I2PX25519Keys::generate(), [0x42u8; 16])
    }

    #[test]
    fn support_follows_published_addresses() {
        let (static_key, iv) = ntcp2();
        let config = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .mtu_source(Arc::new(FixedMtu(1500)))
            .listen_published("0.0.0.0:2827".parse().unwrap(), "8.8.8.8".parse().unwrap())
            .build()
            .unwrap();
        let support = ReseedSupport::for_router(&config);
        assert!(support.v4);
        assert!(!support.v6);
        assert!(!support.mesh);

        let config = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(ntcp2().0, ntcp2().1)
            .listen_unpublished("127.0.0.1:2827".parse().unwrap())
            .build()
            .unwrap();
        let support = ReseedSupport::for_router(&config);
        assert!(!support.v4, "неопубликованный адрес не в RI");
        assert!(!support.v6);
        assert!(!support.mesh);
    }

    #[test]
    fn support_distinguishes_v6_and_mesh() {
        let (static_key, iv) = ntcp2();
        let config = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .mtu_source(Arc::new(FixedMtu(1500)))
            .listen_published(
                "[::]:2827".parse().unwrap(),
                "2606:4700::1111".parse().unwrap(),
            )
            .yggdrasil_address(Some("200::1".parse().unwrap()))
            .build()
            .unwrap();
        let support = ReseedSupport::for_router(&config);
        assert!(!support.v4);
        assert!(support.v6);
        assert!(support.mesh);

        // Yggdrasil-адрес без отдельного mesh-слота — всё равно mesh,
        // а не обычный v6 (классификация RouterInfo).
        let (static_key, iv) = ntcp2();
        let config = RouterConfig::builder()
            .keys(keys())
            .ntcp2_keys(static_key, iv)
            .mtu_source(Arc::new(FixedMtu(1500)))
            .listen_published("[::]:2827".parse().unwrap(), "200::1".parse().unwrap())
            .allow_reserved_advertise(true)
            .build()
            .unwrap();
        let support = ReseedSupport::for_router(&config);
        assert!(support.mesh);
        assert!(!support.v6, "ygg-адрес не считается обычным IPv6");
    }
}
