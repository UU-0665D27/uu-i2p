//! Тесты [`NetDbPeerSelector`]: какие RI попадают в хопы туннеля.

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::{Arc, Mutex};

    use rand::{SeedableRng, rngs::StdRng};
    use uu_i2p::{
        I2PAddress, I2PTag, IdentHash, NetDb, NetDbPeerSelector, RouterInfo, RouterInfoCaps,
        TunnelPeerSelector,
        ident_metrics::PeerOrdering,
        private_keys::I2PPrivateKeys,
        router_info::FullRouterInfo,
        router_info_address::{Introducer, SsuExt, TransportStyle, caps as addr_caps},
        tunnel_pool::HopRequest,
    };

    /// Условное «сейчас» в миллисекундах.
    const NOW_MS: u64 = 1_700_000_000_000;

    /// Вариант адреса в RI.
    #[derive(Debug, Clone, Copy)]
    enum Addr {
        /// Опубликованный NTCP2 IPv4.
        PublishedV4,
        /// Неопубликованный NTCP2 IPv4 (за NAT).
        UnpublishedV4,
        /// SSU2 IPv4 только через introducer'ы: достижим, но не
        /// опубликован (host/port нет).
        Ssu2IntroducerV4,
    }

    fn tag(seed: u8) -> I2PTag<32> {
        I2PTag::from_array([seed; 32])
    }

    fn ssu2_introducer() -> I2PAddress {
        I2PAddress {
            transport_style: TransportStyle::Ssu2,
            host: IpAddr::from([0, 0, 0, 0]),
            s: tag(3),
            i: tag(4),
            v: 2,
            port: 0,
            date: 0,
            caps: addr_caps::V4,
            published: false,
            ssu: Some(SsuExt {
                mtu: 0,
                introducers: vec![Introducer::new(
                    IdentHash::from_array([0x55; 32]),
                    1,
                    u32::MAX,
                )],
            }),
        }
    }

    fn make_ri(version: u32, caps: &[u8], addr: Addr, timestamp: u64) -> FullRouterInfo {
        let keys = I2PPrivateKeys::generate_default().unwrap();
        let address = match addr {
            Addr::PublishedV4 => {
                I2PAddress::ntcp2_published(IpAddr::from([127, 0, 0, 1]), 9000, tag(1), [2; 16])
            }
            Addr::UnpublishedV4 => I2PAddress::ntcp2_unpublished(9000, tag(1), true, false),
            Addr::Ssu2IntroducerV4 => ssu2_introducer(),
        };
        let body = RouterInfo::builder()
            .timestamp(timestamp)
            .caps(RouterInfoCaps::parse(caps))
            .version(version)
            .net_id(2)
            .add_address(address)
            .build();
        FullRouterInfo::from_keys(&keys, body).unwrap()
    }

    /// Свой RI: NTCP2 и SSU2 опубликованы, чтобы быть совместимым и
    /// с NTCP2-, и с SSU2-кандидатами.
    fn own_ri() -> FullRouterInfo {
        let keys = I2PPrivateKeys::generate_default().unwrap();
        let body = RouterInfo::builder()
            .timestamp(NOW_MS / 1000)
            .caps(RouterInfoCaps::parse(b"R"))
            .version(970)
            .net_id(2)
            .add_address(I2PAddress::ntcp2_published(
                IpAddr::from([127, 0, 0, 1]),
                9000,
                tag(1),
                [2; 16],
            ))
            .add_address(I2PAddress {
                transport_style: TransportStyle::Ssu2,
                host: IpAddr::from([127, 0, 0, 1]),
                s: tag(3),
                i: tag(4),
                v: 2,
                port: 9001,
                date: 0,
                caps: addr_caps::V4,
                published: true,
                ssu: Some(SsuExt::new()),
            })
            .build();
        FullRouterInfo::from_keys(&keys, body).unwrap()
    }

    fn db_of(ris: Vec<FullRouterInfo>) -> NetDb {
        let db = NetDb::new();
        for ri in ris {
            assert!(db.insert(ri));
        }
        db
    }

    fn select(
        selector: &NetDbPeerSelector<'_>,
        prev: &IdentHash,
        used: &[IdentHash],
        endpoint: bool,
        inbound: bool,
    ) -> Option<IdentHash> {
        let mut rng = StdRng::seed_from_u64(7);
        let request = HopRequest {
            prev: Some(prev),
            used,
            endpoint,
            inbound,
        };
        selector.select_hop(request, &mut rng).map(|p| p.ident)
    }

    #[test]
    fn picks_reachable_ecies_router() {
        let own = own_ri();
        let good = make_ri(970, b"R", Addr::PublishedV4, NOW_MS / 1000);
        let old = make_ri(950, b"R", Addr::PublishedV4, NOW_MS / 1000);
        let hidden = make_ri(970, b"RH", Addr::PublishedV4, NOW_MS / 1000);
        let good_ident = *good.ident_hash();

        let db = db_of(vec![good, old, hidden]);
        let selector = NetDbPeerSelector::new(&db, &own, NOW_MS);
        let got = select(&selector, own.ident_hash(), &[], false, false);

        assert_eq!(got, Some(good_ident));
    }

    #[test]
    fn excludes_used_and_previous() {
        let own = own_ri();
        let first = make_ri(970, b"R", Addr::PublishedV4, NOW_MS / 1000);
        let second = make_ri(970, b"R", Addr::PublishedV4, NOW_MS / 1000);
        let first_ident = *first.ident_hash();
        let second_ident = *second.ident_hash();

        let db = db_of(vec![first, second]);
        let selector = NetDbPeerSelector::new(&db, &own, NOW_MS);

        assert_eq!(
            select(&selector, own.ident_hash(), &[first_ident], false, false),
            Some(second_ident)
        );
        // `used` содержит оба — выбора нет.
        assert_eq!(
            select(
                &selector,
                own.ident_hash(),
                &[first_ident, second_ident],
                false,
                false
            ),
            None
        );
    }

    #[test]
    fn inbound_endpoint_must_be_published_v4() {
        let own = own_ri();
        // SSU2 через introducer'ы достижим, но host/port не опубликованы.
        let relay = make_ri(970, b"R", Addr::Ssu2IntroducerV4, NOW_MS / 1000);
        let relay_ident = *relay.ident_hash();

        let db = db_of(vec![relay]);
        let selector = NetDbPeerSelector::new(&db, &own, NOW_MS);

        // Не-endpoint и исходящий endpoint — годится.
        assert_eq!(
            select(&selector, own.ident_hash(), &[], false, true),
            Some(relay_ident)
        );
        assert_eq!(
            select(&selector, own.ident_hash(), &[], true, false),
            Some(relay_ident)
        );
        // Входящий endpoint обязан быть опубликованным.
        assert_eq!(select(&selector, own.ident_hash(), &[], true, true), None);
    }

    #[test]
    fn unpublished_ntcp2_is_never_a_hop() {
        let own = own_ri();
        let unpublished = make_ri(970, b"R", Addr::UnpublishedV4, NOW_MS / 1000);
        let db = db_of(vec![unpublished]);
        let selector = NetDbPeerSelector::new(&db, &own, NOW_MS);

        // У неопубликованного NTCP2 нет reachable transports —
        // i2pd тоже не берёт его из netDb (только уже подключённых).
        for (endpoint, inbound) in [(false, false), (true, false), (false, true), (true, true)] {
            assert_eq!(
                select(&selector, own.ident_hash(), &[], endpoint, inbound),
                None
            );
        }
    }

    #[test]
    fn high_bandwidth_pool_requires_caps_and_version() {
        let own = own_ri();
        let hb_old = make_ri(961, b"O", Addr::PublishedV4, NOW_MS / 1000);
        let hb_ok = make_ri(962, b"O", Addr::PublishedV4, NOW_MS / 1000);
        let low_bw = make_ri(970, b"R", Addr::PublishedV4, NOW_MS / 1000);
        let hb_ok_ident = *hb_ok.ident_hash();
        let low_bw_ident = *low_bw.ident_hash();

        let db = db_of(vec![hb_old, hb_ok]);
        let selector = NetDbPeerSelector::new(&db, &own, NOW_MS).with_high_bandwidth(true);
        assert_eq!(
            select(&selector, own.ident_hash(), &[], false, false),
            Some(hb_ok_ident)
        );

        // Low-bandwidth роутер в HB-пул не годится, в обычный — годится.
        let db = db_of(vec![low_bw]);
        let hb = NetDbPeerSelector::new(&db, &own, NOW_MS).with_high_bandwidth(true);
        assert_eq!(select(&hb, own.ident_hash(), &[], false, false), None);
        let normal = NetDbPeerSelector::new(&db, &own, NOW_MS);
        assert_eq!(
            select(&normal, own.ident_hash(), &[], false, false),
            Some(low_bw_ident)
        );
    }

    #[test]
    fn medium_congestion_only_for_exploratory() {
        let own = own_ri();
        let medium = make_ri(970, b"RD", Addr::PublishedV4, NOW_MS / 1000);
        let medium_ident = *medium.ident_hash();
        let db = db_of(vec![medium]);

        let client = NetDbPeerSelector::new(&db, &own, NOW_MS);
        assert_eq!(select(&client, own.ident_hash(), &[], false, false), None);

        let exploratory = NetDbPeerSelector::new(&db, &own, NOW_MS).with_exploratory(true);
        assert_eq!(
            select(&exploratory, own.ident_hash(), &[], false, false),
            Some(medium_ident)
        );
    }

    #[test]
    fn reject_all_congestion_always_rejected() {
        let own = own_ri();
        let rejects = make_ri(970, b"RG", Addr::PublishedV4, NOW_MS / 1000);
        let db = db_of(vec![rejects]);

        for exploratory in [false, true] {
            let selector = NetDbPeerSelector::new(&db, &own, NOW_MS).with_exploratory(exploratory);
            assert_eq!(select(&selector, own.ident_hash(), &[], false, false), None);
        }
    }

    #[test]
    fn high_congestion_expires_after_fifteen_minutes() {
        let own = own_ri();
        // Свежая высокая загрузка — отказ, через 20 минут — снова годится.
        let fresh = make_ri(970, b"RE", Addr::PublishedV4, NOW_MS);
        let stale = make_ri(970, b"RE", Addr::PublishedV4, NOW_MS - 20 * 60 * 1000);

        let db_fresh = db_of(vec![fresh]);
        let selector = NetDbPeerSelector::new(&db_fresh, &own, NOW_MS);
        assert_eq!(select(&selector, own.ident_hash(), &[], false, false), None);
        let selector = NetDbPeerSelector::new(&db_fresh, &own, NOW_MS).with_exploratory(true);
        assert_eq!(select(&selector, own.ident_hash(), &[], false, false), None);

        let db_stale = db_of(vec![stale]);
        let selector = NetDbPeerSelector::new(&db_stale, &own, NOW_MS);
        assert!(select(&selector, own.ident_hash(), &[], false, false).is_some());
    }

    #[test]
    fn check_real_skips_router_without_history() {
        let own = own_ri();
        let fresh = make_ri(970, b"R", Addr::PublishedV4, NOW_MS / 1000);
        let known = make_ri(970, b"R", Addr::PublishedV4, NOW_MS / 1000);
        let fresh_ident = *fresh.ident_hash();
        let known_ident = *known.ident_hash();

        let db = db_of(vec![fresh, known]);
        // У `known` есть согласие на build-запрос — профиль «реальный».
        db.update_profile(&known_ident, NOW_MS / 1000, |profile| {
            profile.tunnel_build_response(0, NOW_MS / 1000);
        });

        // Без флага оба кандидата равноправны.
        let plain = NetDbPeerSelector::new(&db, &own, NOW_MS);
        assert!(select(&plain, own.ident_hash(), &[], false, false).is_some());

        // `checkIsReal`: остаётся только тот, у кого есть история.
        let strict = NetDbPeerSelector::new(&db, &own, NOW_MS).with_check_real(true);
        for _ in 0..5 {
            assert_eq!(
                select(&strict, own.ident_hash(), &[], false, false),
                Some(known_ident),
                "роутер без профиля не должен выбираться при checkIsReal"
            );
        }
        // Клиентских кандидатов не осталось (`used`) — i2pd откатывается
        // на `GetRandomRouter(..., false)` и берёт пира без истории.
        assert_eq!(
            select(&strict, own.ident_hash(), &[known_ident], false, false),
            Some(fresh_ident),
            "фолбэк без checkIsReal"
        );
    }

    /// `IsBad` заставляет `SelectNextHop` брать **нового** кандидата,
    /// но после трёх попыток i2pd возвращает последнего выбранного, даже
    /// если он плохой (`TunnelPool.cpp:588-600`). Единственный плохой
    /// хоп поэтому всё равно будет выбран.
    #[test]
    fn declining_router_falls_back_to_last_candidate() {
        let own = own_ri();
        let peer = make_ri(970, b"R", Addr::PublishedV4, NOW_MS / 1000);
        let peer_ident = *peer.ident_hash();

        let db = db_of(vec![peer]);
        // Отказ только что: `IsBad` истинно без броска rng.
        db.update_profile(&peer_ident, NOW_MS / 1000, |profile| {
            profile.tunnel_build_response(30, NOW_MS / 1000);
        });

        let selector = NetDbPeerSelector::new(&db, &own, NOW_MS);
        assert_eq!(
            select(&selector, own.ident_hash(), &[], false, false),
            Some(peer_ident),
            "i2pd возвращает последний хоп, даже если он IsBad"
        );

        // Отказ истёк (`PEER_PROFILE_DECLINED_RECENTLY_INTERVAL`) —
        // профиль больше не считает роутера плохим.
        let later_ms = NOW_MS + 400 * 1000;
        let decline_expired_s = later_ms / 1000;
        assert!(!db.profile_is_bad(
            &peer_ident,
            decline_expired_s,
            10.0,
            &mut StdRng::seed_from_u64(7)
        ));
        let selector = NetDbPeerSelector::new(&db, &own, later_ms);
        assert_eq!(
            select(&selector, own.ident_hash(), &[], false, false),
            Some(peer_ident)
        );
    }

    #[test]
    fn find_peer_returns_known_router() {
        let own = own_ri();
        let peer = make_ri(970, b"R", Addr::PublishedV4, NOW_MS / 1000);
        let peer_ident = *peer.ident_hash();
        let public = peer.encryption_public_key().unwrap();
        let db = db_of(vec![peer]);
        let selector = NetDbPeerSelector::new(&db, &own, NOW_MS);

        let found = selector.find_peer(&peer_ident).unwrap();
        assert_eq!(found.ident, peer_ident);
        assert_eq!(found.encryption_public, public);

        assert!(
            selector
                .find_peer(&IdentHash::from_array([0xAA; 32]))
                .is_none()
        );
    }

    // --- PeerOrdering -----------------------------------------------------

    /// Пустой `PeerOrdering` с фиксированным ключом: группы стабильны,
    /// как у пула, переживающего тики.
    fn ordering() -> Arc<Mutex<PeerOrdering>> {
        Arc::new(Mutex::new(PeerOrdering::with_key([0x5A; 16])))
    }

    fn group_is_last(ordering: &Arc<Mutex<PeerOrdering>>, ident: &IdentHash) -> bool {
        ordering
            .lock()
            .expect("ordering")
            .is_last_hop(ident, NOW_MS / 1000)
    }

    /// i2pd `GetRandomRouter` (`NetDb.cpp:1187-1192`): endpoint обязан
    /// быть «последним хопом», поэтому селектор не должен отдавать
    /// роутеров из остальных групп.
    #[test]
    fn endpoint_requires_last_hop_group() {
        let own = own_ri();
        let peers: Vec<_> = (0..16)
            .map(|_| make_ri(970, b"R", Addr::PublishedV4, NOW_MS / 1000))
            .collect();
        let db = db_of(peers.clone());
        let inbound = ordering();
        let outbound = ordering();
        // Заполняем группы заранее: тест сверяет выбор с теми же
        // значениями, что увидит селектор.
        for peer in &peers {
            inbound
                .lock()
                .expect("ordering")
                .group_of(peer.ident_hash(), NOW_MS / 1000);
        }
        let expected: Vec<IdentHash> = peers
            .iter()
            .map(FullRouterInfo::ident_hash)
            .copied()
            .filter(|ident| group_is_last(&inbound, ident))
            .collect();
        assert!(!expected.is_empty(), "нужен хотя бы один last hop");
        assert!(
            expected.len() < peers.len(),
            "нужны и не-last хопы, иначе тест ничего не проверяет"
        );

        let selector = NetDbPeerSelector::new(&db, &own, NOW_MS)
            .with_peer_ordering(Arc::clone(&inbound), outbound);
        for seed in 0..8 {
            let mut rng = StdRng::seed_from_u64(seed);
            let request = HopRequest {
                prev: Some(own.ident_hash()),
                used: &[],
                endpoint: true,
                inbound: false,
            };
            let hop = selector.select_hop(request, &mut rng).expect("hop");
            assert!(expected.contains(&hop.ident), "endpoint выбрал не last hop");
        }
    }

    /// Не-endpoint не может быть last hop'ом, если он IPv4
    /// (`NetDb.cpp:1190`); IPv6-исключения у нас нет в этом наборе.
    #[test]
    fn non_endpoint_skips_v4_last_hop() {
        let own = own_ri();
        let mut last_peer = None;
        let mut plain_peer = None;
        for _ in 0..64 {
            let ri = make_ri(970, b"R", Addr::PublishedV4, NOW_MS / 1000);
            let ident = *ri.ident_hash();
            let inbound = ordering();
            if group_is_last(&inbound, &ident) {
                last_peer.get_or_insert(ri);
            } else {
                plain_peer.get_or_insert(ri);
            }
            if last_peer.is_some() && plain_peer.is_some() {
                break;
            }
        }
        let last_peer = last_peer.expect("last hop");
        let plain_peer = plain_peer.expect("не-last hop");
        let plain_ident = *plain_peer.ident_hash();

        let db = db_of(vec![last_peer, plain_peer]);
        let inbound = ordering();
        let selector = NetDbPeerSelector::new(&db, &own, NOW_MS)
            .with_peer_ordering(Arc::clone(&inbound), ordering());
        let hop = select(&selector, own.ident_hash(), &[], false, false).expect("hop");
        assert_eq!(hop, plain_ident, "v4 last hop не годится на не-endpoint");
    }

    /// Если клиентских кандидатов нет, i2pd второй попыткой зовёт
    /// `GetRandomRouter(..., false)`: фильтр групп снимается, и путь
    /// всё-таки собирается (`TunnelPool.cpp:577-600`).
    #[test]
    fn fallback_without_ordering_still_builds_path() {
        let own = own_ri();
        let mut peers = Vec::new();
        for _ in 0..64 {
            let ri = make_ri(970, b"R", Addr::PublishedV4, NOW_MS / 1000);
            let ident = *ri.ident_hash();
            let inbound = ordering();
            if !group_is_last(&inbound, &ident) {
                peers.push(ri);
            }
            if peers.len() == 3 {
                break;
            }
        }
        assert_eq!(peers.len(), 3, "нужны только не-last хопы");
        let db = db_of(peers);
        let selector =
            NetDbPeerSelector::new(&db, &own, NOW_MS).with_peer_ordering(ordering(), ordering());
        assert!(
            select(&selector, own.ident_hash(), &[], true, false).is_some(),
            "без клиентских кандидатов i2pd отключает фильтр групп"
        );
    }

    /// Exploratory-пул идёт не-клиентским путём (`tryClient == false`),
    /// поэтому `PeerOrdering` ему не передаётся вообще
    /// (`TunnelPool.cpp:582-585`).
    #[test]
    fn exploratory_ignores_peer_ordering() {
        let own = own_ri();
        let mut peers = Vec::new();
        for _ in 0..64 {
            let ri = make_ri(970, b"R", Addr::PublishedV4, NOW_MS / 1000);
            let ident = *ri.ident_hash();
            let inbound = ordering();
            if !group_is_last(&inbound, &ident) {
                peers.push(ri);
            }
            if peers.len() == 3 {
                break;
            }
        }
        assert_eq!(peers.len(), 3);
        let db = db_of(peers);
        let selector = NetDbPeerSelector::new(&db, &own, NOW_MS)
            .with_exploratory(true)
            .with_peer_ordering(ordering(), ordering());
        assert!(
            select(&selector, own.ident_hash(), &[], true, false).is_some(),
            "exploratory не должен фильтровать по группам"
        );
    }
}
