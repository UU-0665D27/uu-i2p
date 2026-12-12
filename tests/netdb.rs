#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::time::Duration;

    use uu_i2p::{
        I2PAddress, I2PTag, IdentHash, NetDb,
        ident_metrics::create_routing_key,
        netdb::{
            ExpirationFacts, InsertOutcome, NETDB_CHECK_FOR_EXPIRATION_UPTIME,
            NETDB_EXPIRATION_UPTIME, NETDB_MIN_ROUTERS, xor_distance,
        },
        private_keys::I2PPrivateKeys,
        profiling::PEER_PROFILE_EXPIRATION_TIMEOUT,
        router_info::{FullRouterInfo, RouterInfo, RouterInfoCaps},
        timestamp::date_string,
    };

    /// Собирает «достижимый по правилам i2pd» RI: опубликованный
    /// NTCP2-адрес, `netId` и `router.version`.
    ///
    /// Иначе `I2pdReachability` (дефолт [`NetDb`]) отбросил бы такой RI
    /// из выбора флудфиллов и ответов на `DatabaseLookup` — см.
    /// `RouterInfo.cpp:508`.
    fn make_ri(seed: u8, timestamp: u64, floodfill: bool) -> FullRouterInfo {
        let keys = I2PPrivateKeys::generate_default().unwrap();
        // Идентичность разная из-за rand; `seed` нужен только чтобы у
        // вызывающего было чем различать RI в отладочном выводе.
        let _ = seed;

        let caps = if floodfill {
            RouterInfoCaps::parse(b"fR")
        } else {
            RouterInfoCaps::parse(b"R")
        };
        let body = RouterInfo::builder()
            .timestamp(timestamp)
            .caps(caps)
            .version(970)
            .net_id(2)
            .add_address(I2PAddress::ntcp2_published(
                "127.0.0.1".parse().unwrap(),
                9000,
                I2PTag::from_array([0x11; 32]),
                [0x22; 16],
            ))
            .build();
        FullRouterInfo::from_keys(&keys, body).unwrap()
    }

    /// RI без единого адреса — i2pd считает такой недостижимым.
    fn make_unreachable_ri(timestamp: u64, floodfill: bool) -> FullRouterInfo {
        let keys = I2PPrivateKeys::generate_default().unwrap();
        let caps = if floodfill {
            RouterInfoCaps::parse(b"fR")
        } else {
            RouterInfoCaps::parse(b"R")
        };
        let body = RouterInfo::builder()
            .timestamp(timestamp)
            .caps(caps)
            .version(970)
            .net_id(2)
            .build();
        FullRouterInfo::from_keys(&keys, body).unwrap()
    }

    fn ident(seed: u8) -> IdentHash {
        I2PTag::from_array([seed; 32])
    }

    // ---- базовые операции -----------------------------------------------

    #[test]
    fn empty_store() {
        let db = NetDb::new();
        assert_eq!(db.len(), 0);
        assert!(db.is_empty());
        assert!(!db.contains(&ident(1)));
        assert!(db.get(&ident(1)).is_none());
    }

    #[test]
    fn insert_and_get() {
        let mut db = NetDb::new();
        let ri = make_ri(1, 100, false);
        let h = *ri.ident_hash();

        assert!(db.insert(ri));
        assert_eq!(db.len(), 1);
        assert!(db.contains(&h));

        let got = db.get(&h).unwrap();
        assert_eq!(got.ident_hash(), &h);
    }

    #[test]
    fn insert_same_ri_twice_is_noop() {
        let mut db = NetDb::new();
        let ri = make_ri(1, 100, false);
        let h = *ri.ident_hash();

        assert!(db.insert(ri.clone()));
        assert!(!db.insert(ri));
        assert_eq!(db.len(), 1);
        assert_eq!(db.get(&h).unwrap().body().timestamp, 100);
    }

    #[test]
    fn insert_updates_when_newer() {
        let keys = I2PPrivateKeys::generate_default().unwrap();
        let body_old = RouterInfo::builder().timestamp(100).build();
        let body_new = RouterInfo::builder().timestamp(200).build();
        let ri_old = FullRouterInfo::from_keys(&keys, body_old).unwrap();
        let ri_new = FullRouterInfo::from_keys(&keys, body_new).unwrap();
        let h = *ri_old.ident_hash();

        let mut db = NetDb::new();
        assert!(db.insert(ri_old));
        assert!(db.insert(ri_new));
        assert_eq!(db.get(&h).unwrap().body().timestamp, 200);
    }

    #[test]
    fn insert_ignores_when_older() {
        let keys = I2PPrivateKeys::generate_default().unwrap();
        let body_old = RouterInfo::builder().timestamp(100).build();
        let body_new = RouterInfo::builder().timestamp(200).build();
        let ri_old = FullRouterInfo::from_keys(&keys, body_old).unwrap();
        let ri_new = FullRouterInfo::from_keys(&keys, body_new).unwrap();
        let h = *ri_old.ident_hash();

        let mut db = NetDb::new();
        assert!(db.insert(ri_new));
        assert!(!db.insert(ri_old));
        assert_eq!(db.get(&h).unwrap().body().timestamp, 200);
    }

    #[test]
    fn insert_ignores_when_equal_timestamp() {
        let keys = I2PPrivateKeys::generate_default().unwrap();
        let body1 = RouterInfo::builder().timestamp(100).build();
        let body2 = RouterInfo::builder().timestamp(100).build();
        let ri1 = FullRouterInfo::from_keys(&keys, body1).unwrap();
        let ri2 = FullRouterInfo::from_keys(&keys, body2).unwrap();

        let mut db = NetDb::new();
        assert!(db.insert(ri1));
        assert!(!db.insert(ri2), "equal timestamp must not replace");
    }

    // ---- add_router_info: проверка достижимости на вставке ---------------

    /// RI того же роутера, что `make_ri`, но без единого адреса.
    fn unreachable_twin(keys: &I2PPrivateKeys, timestamp: u64, floodfill: bool) -> FullRouterInfo {
        let caps = if floodfill {
            RouterInfoCaps::parse(b"fR")
        } else {
            RouterInfoCaps::parse(b"R")
        };
        let body = RouterInfo::builder()
            .timestamp(timestamp)
            .caps(caps)
            .version(970)
            .net_id(2)
            .build();
        FullRouterInfo::from_keys(keys, body).unwrap()
    }

    #[test]
    fn add_router_info_inserts_reachable() {
        let mut db = NetDb::new();
        let ri = make_ri(1, 100, false);
        let h = *ri.ident_hash();

        assert_eq!(db.add_router_info(ri), InsertOutcome::Inserted);
        assert!(db.contains(&h));
    }

    #[test]
    fn add_router_info_rejects_unreachable_new_entry() {
        // i2pd `NetDb.cpp:315`: новый RI без валидных адресов в netDb не
        // попадает вовсе.
        let mut db = NetDb::new();
        let ri = make_unreachable_ri(100, false);
        let h = *ri.ident_hash();

        assert_eq!(db.add_router_info(ri), InsertOutcome::Rejected);
        assert!(!db.contains(&h));
        assert!(db.is_empty());
    }

    #[test]
    fn add_router_info_reports_stale() {
        let mut db = NetDb::new();
        let keys = I2PPrivateKeys::generate_default().unwrap();
        let addr = I2PAddress::ntcp2_published(
            "127.0.0.1".parse().unwrap(),
            9000,
            I2PTag::from_array([0x11; 32]),
            [0x22; 16],
        );
        let make = |timestamp: u64| {
            FullRouterInfo::from_keys(
                &keys,
                RouterInfo::builder()
                    .timestamp(timestamp)
                    .version(970)
                    .net_id(2)
                    .add_address(addr.clone())
                    .build(),
            )
            .unwrap()
        };
        let h = *make(200).ident_hash();
        assert_eq!(db.add_router_info(make(200)), InsertOutcome::Inserted);
        assert_eq!(db.add_router_info(make(100)), InsertOutcome::Stale);
        assert_eq!(db.get(&h).unwrap().body().timestamp, 200);
    }

    #[test]
    fn add_router_info_removes_entry_on_unreachable_update() {
        // i2pd `NetDb.cpp:272-284`: обновление, принёсшее недостижимый
        // RI, удаляет запись целиком.
        let mut db = NetDb::new();
        let keys = I2PPrivateKeys::generate_default().unwrap();
        let addr = I2PAddress::ntcp2_published(
            "127.0.0.1".parse().unwrap(),
            9000,
            I2PTag::from_array([0x11; 32]),
            [0x22; 16],
        );
        let live = FullRouterInfo::from_keys(
            &keys,
            RouterInfo::builder()
                .timestamp(100)
                .version(970)
                .net_id(2)
                .add_address(addr)
                .build(),
        )
        .unwrap();
        let h = *live.ident_hash();
        assert_eq!(db.add_router_info(live), InsertOutcome::Inserted);

        let dead = unreachable_twin(&keys, 200, false);
        assert_eq!(db.add_router_info(dead), InsertOutcome::Rejected);
        assert!(!db.contains(&h), "недостижимое обновление удаляет запись");
    }

    #[test]
    fn add_router_info_keeps_entry_when_unreachable_is_older() {
        // i2pd сначала проверяет `IsNewer`, и только потом достижимость:
        // старый недостижимый RI не должен выбивать живую запись.
        let mut db = NetDb::new();
        let keys = I2PPrivateKeys::generate_default().unwrap();
        let addr = I2PAddress::ntcp2_published(
            "127.0.0.1".parse().unwrap(),
            9000,
            I2PTag::from_array([0x11; 32]),
            [0x22; 16],
        );
        let live = FullRouterInfo::from_keys(
            &keys,
            RouterInfo::builder()
                .timestamp(200)
                .version(970)
                .net_id(2)
                .add_address(addr)
                .build(),
        )
        .unwrap();
        let h = *live.ident_hash();
        assert_eq!(db.add_router_info(live), InsertOutcome::Inserted);

        let dead = unreachable_twin(&keys, 100, false);
        assert_eq!(db.add_router_info(dead), InsertOutcome::Stale);
        assert!(db.contains(&h), "старая версия запись не трогает");
    }

    #[test]
    fn add_router_info_updates_reachable_newer() {
        let mut db = NetDb::new();
        let keys = I2PPrivateKeys::generate_default().unwrap();
        let addr = I2PAddress::ntcp2_published(
            "127.0.0.1".parse().unwrap(),
            9000,
            I2PTag::from_array([0x11; 32]),
            [0x22; 16],
        );
        let old = FullRouterInfo::from_keys(
            &keys,
            RouterInfo::builder()
                .timestamp(100)
                .version(970)
                .net_id(2)
                .add_address(addr.clone())
                .build(),
        )
        .unwrap();
        let new = FullRouterInfo::from_keys(
            &keys,
            RouterInfo::builder()
                .timestamp(200)
                .version(970)
                .net_id(2)
                .add_address(addr)
                .build(),
        )
        .unwrap();
        let h = *old.ident_hash();

        assert_eq!(db.add_router_info(old), InsertOutcome::Inserted);
        assert_eq!(db.add_router_info(new), InsertOutcome::Updated);
        assert_eq!(db.get(&h).unwrap().body().timestamp, 200);
    }

    #[test]
    fn remove_returns_ri() {
        let mut db = NetDb::new();
        let ri = make_ri(1, 100, false);
        let h = *ri.ident_hash();
        db.insert(ri);

        let removed = db.remove(&h).unwrap();
        assert_eq!(removed.ident_hash(), &h);
        assert!(db.is_empty());
        assert!(db.remove(&h).is_none());
    }

    #[test]
    fn clear_empties_store() {
        let mut db = NetDb::new();
        for s in 0..10 {
            db.insert(make_ri(s, 100, false));
        }
        assert_eq!(db.len(), 10);
        db.clear();
        assert!(db.is_empty());
    }

    // ---- floodfills -----------------------------------------------------

    #[test]
    fn floodfills_filters_by_caps() {
        let mut db = NetDb::new();
        db.insert(make_ri(1, 100, true));
        db.insert(make_ri(2, 100, false));
        db.insert(make_ri(3, 100, true));

        let floods: Vec<_> = db.floodfills().collect();
        assert_eq!(floods.len(), 2);
        for (_, ri) in &floods {
            assert!(ri.body().caps.is_floodfill());
        }
    }

    #[test]
    fn floodfills_empty_when_no_floodfill() {
        let mut db = NetDb::new();
        for s in 0..5 {
            db.insert(make_ri(s, 100, false));
        }
        assert_eq!(db.floodfills().count(), 0);
    }

    // ---- closest_to -----------------------------------------------------

    #[test]
    fn xor_distance_basic() {
        let a = I2PTag::from_array([0u8; 32]);
        let b = I2PTag::from_array([0u8; 32]);
        assert_eq!(xor_distance(&a, &b), [0u8; 32]);

        let mut c = [0u8; 32];
        c[0] = 0xFF;
        let c = I2PTag::from_array(c);
        let d = xor_distance(&a, &c);
        assert_eq!(d[0], 0xFF);
        assert!(d[1..].iter().all(|&x| x == 0));
    }

    #[test]
    fn xor_distance_is_symmetric() {
        let a = I2PTag::from_array([0x11; 32]);
        let b = I2PTag::from_array([0x22; 32]);
        assert_eq!(xor_distance(&a, &b), xor_distance(&b, &a));
    }

    #[test]
    fn closest_to_returns_sorted_by_distance() {
        // Создаём фейковые RI с известными идентичностями — но
        // они генерируются случайно. Значит, проверяем свойство:
        // среди возвращённых `n` расстояние монотонно возрастает.
        let mut db = NetDb::new();
        for s in 0..20 {
            db.insert(make_ri(s, 100, false));
        }
        let target = ident(0x77);
        let closest = db.closest_to(&target, 5, |_| true);
        assert_eq!(closest.len(), 5);

        let distances: Vec<_> = closest
            .iter()
            .map(|ri| xor_distance(ri.ident_hash(), &target))
            .collect();
        for w in distances.windows(2) {
            assert!(w[0] <= w[1], "distances must be non-decreasing");
        }
    }

    #[test]
    fn closest_to_zero_returns_empty() {
        let mut db = NetDb::new();
        db.insert(make_ri(1, 100, false));
        let closest = db.closest_to(&ident(0), 0, |_| true);
        assert_eq!(closest.len(), 0);
    }

    #[test]
    fn closest_to_more_than_available() {
        let mut db = NetDb::new();
        db.insert(make_ri(1, 100, false));
        db.insert(make_ri(2, 100, false));
        let closest = db.closest_to(&ident(0), 10, |_| true);
        assert_eq!(closest.len(), 2);
    }

    #[test]
    fn closest_floodfills_only_floodfills() {
        let mut db = NetDb::new();
        for s in 0..10 {
            let is_flood = s % 3 == 0;
            db.insert(make_ri(s, 100, is_flood));
        }
        let floods = db.closest_floodfills(&ident(0), 5);
        assert!(floods.len() <= 5);
        for ri in &floods {
            assert!(ri.body().caps.is_floodfill());
        }
    }

    #[test]
    fn closest_floodfills_excluding_skips_excluded() {
        let mut db = NetDb::new();
        for s in 0..10 {
            db.insert(make_ri(s, 100, true));
        }
        let target = ident(0);
        let all = db.closest_floodfills(&target, 4);
        assert_eq!(all.len(), 4);

        let excluded: HashSet<IdentHash> = [*all[0].ident_hash(), *all[2].ident_hash()]
            .into_iter()
            .collect();
        let filtered = db.closest_floodfills_excluding(&target, 3, &excluded);

        // Исключённые не занимают место в результате: берутся следующие
        // по расстоянию, а не «n минус исключённые».
        assert_eq!(filtered.len(), 3);
        for ri in &filtered {
            assert!(!excluded.contains(ri.ident_hash()));
        }
        assert_eq!(*filtered[0].ident_hash(), *all[1].ident_hash());
        assert_eq!(*filtered[1].ident_hash(), *all[3].ident_hash());
    }

    #[test]
    fn closest_with_filter() {
        let mut db = NetDb::new();
        for s in 0..10 {
            let is_flood = s % 2 == 0;
            db.insert(make_ri(s, 100, is_flood));
        }
        // Фильтр «не floodfill» — берём только обычных.
        let non_floods = db.closest_to(&ident(0), 3, |ri| !ri.body().caps.is_floodfill());
        assert_eq!(non_floods.len(), 3);
        for ri in &non_floods {
            assert!(!ri.body().caps.is_floodfill());
        }
    }

    // ---- retain ---------------------------------------------------------

    #[test]
    fn retain_removes_by_predicate() {
        let mut db = NetDb::new();
        for s in 0..10 {
            db.insert(make_ri(s, u64::from(s) * 100, false));
        }
        // Оставляем только RI с timestamp > 500.
        db.retain(|_, ri| ri.body().timestamp > 500);
        assert!(db.len() < 10);
        for (_, ri) in db.iter() {
            assert!(ri.body().timestamp > 500);
        }
    }

    // ---- iter -----------------------------------------------------------

    #[test]
    fn iter_yields_all() {
        let mut db = NetDb::new();
        for s in 0..5 {
            db.insert(make_ri(s, 100, false));
        }
        let count = db.iter().count();
        assert_eq!(count, 5);
    }

    #[test]
    fn iter_entries_match_get() {
        let mut db = NetDb::new();
        for s in 0..5 {
            db.insert(make_ri(s, 100, false));
        }
        for (h, ri) in db.iter() {
            assert_eq!(db.get(&h).unwrap().ident_hash(), ri.ident_hash());
        }
    }

    // ---- достижимость ---------------------------------------------------

    #[test]
    fn reachable_ri_has_valid_addresses_and_transport_mask() {
        let ri = make_ri(1, 100, false);
        assert!(ri.has_valid_addresses());
        assert!(!ri.is_unreachable(2));
        assert_eq!(
            ri.body().reachable_transports().bits(),
            uu_i2p::CompatibleTransports::NTCP2_V4.bits()
        );
    }

    #[test]
    fn ri_without_addresses_is_unreachable() {
        let ri = make_unreachable_ri(100, true);
        assert!(!ri.has_valid_addresses());
        assert!(ri.is_unreachable(2));
    }

    #[test]
    fn foreign_net_id_is_unreachable() {
        let keys = I2PPrivateKeys::generate_default().unwrap();
        let body = RouterInfo::builder()
            .timestamp(100)
            .caps(RouterInfoCaps::parse(b"R"))
            .version(970)
            .net_id(42)
            .add_address(I2PAddress::ntcp2_published(
                "127.0.0.1".parse().unwrap(),
                9000,
                I2PTag::from_array([0x11; 32]),
                [0x22; 16],
            ))
            .build();
        let ri = FullRouterInfo::from_keys(&keys, body).unwrap();
        assert!(ri.is_unreachable(2));
        assert!(!ri.is_unreachable(42));
    }

    #[test]
    fn missing_router_version_is_unreachable() {
        let keys = I2PPrivateKeys::generate_default().unwrap();
        let body = RouterInfo::builder()
            .timestamp(100)
            .caps(RouterInfoCaps::parse(b"R"))
            .net_id(2)
            .add_address(I2PAddress::ntcp2_published(
                "127.0.0.1".parse().unwrap(),
                9000,
                I2PTag::from_array([0x11; 32]),
                [0x22; 16],
            ))
            .build();
        let ri = FullRouterInfo::from_keys(&keys, body).unwrap();
        assert!(ri.is_unreachable(2));
    }

    #[test]
    fn closest_routers_skips_unreachable() {
        let mut db = NetDb::new();
        db.insert(make_ri(1, 100, false));
        let bad = make_unreachable_ri(100, false);
        let bad_hash = *bad.ident_hash();
        db.insert(bad);

        assert_eq!(db.unreachable(&bad_hash), Some(true));
        let picked = db.closest_routers(&ident(0), 5);
        assert_eq!(picked.len(), 1);
        assert_ne!(*picked[0].ident_hash(), bad_hash);
    }

    #[test]
    fn closest_floodfills_skips_unreachable() {
        let mut db = NetDb::new();
        db.insert(make_ri(1, 100, true));
        db.insert(make_unreachable_ri(100, true));

        let floods = db.closest_floodfills(&ident(0), 5);
        assert_eq!(floods.len(), 1);
        assert!(floods[0].has_valid_addresses());
    }

    #[test]
    fn accept_all_reachability_keeps_synthetic_ris() {
        let mut db = NetDb::with_reachability(uu_i2p::AcceptAllReachability);
        db.insert(make_unreachable_ri(100, true));
        db.insert(make_unreachable_ri(100, false));

        assert_eq!(db.closest_routers(&ident(0), 5).len(), 2);
        assert_eq!(db.closest_floodfills(&ident(0), 5).len(), 1);
        for (h, _) in db.iter() {
            assert_eq!(db.unreachable(&h), Some(false));
        }
    }

    #[test]
    fn net_db_for_foreign_network_rejects_default_ris() {
        let mut db = NetDb::with_net_id(42);
        db.insert(make_ri(1, 100, true));
        assert_eq!(db.closest_floodfills(&ident(0), 5).len(), 0);
    }

    // ---- exploratory-выборка --------------------------------------------

    #[test]
    fn exploratory_selection_returns_only_reachable_non_floodfills() {
        let mut db = NetDb::new();
        let wanted_ri = make_ri(1, 100, false);
        let wanted = *wanted_ri.ident_hash();
        db.insert(wanted_ri);
        db.insert(make_ri(2, 100, true));
        db.insert(make_unreachable_ri(100, false));

        let got =
            db.exploratory_non_floodfills_at(&ident(0), 10, &HashSet::new(), 1_700_000_000_000);
        assert_eq!(got, vec![wanted], "только достижимые не-флудфиллы");
    }

    #[test]
    fn exploratory_selection_sorts_by_daily_routing_key() {
        let mut db = NetDb::new();
        db.insert(make_ri(1, 100, false));
        db.insert(make_ri(2, 100, false));
        db.insert(make_ri(3, 100, false));
        let all: Vec<IdentHash> = db.iter().map(|(h, _)| h).collect();

        let target = ident(0x77);
        let now = 1_700_000_000_000u64;
        let got = db.exploratory_non_floodfills_at(&target, all.len(), &HashSet::new(), now);

        let key = create_routing_key(&target, &date_string(now / 1000));
        let mut expected = all;
        expected.sort_by_key(|h| xor_distance(&key, h));
        assert_eq!(got, expected, "расстояние — до SHA256(target || YYYYMMDD)");
    }

    #[test]
    fn exploratory_selection_is_cached_until_interval() {
        let mut db = NetDb::new();
        let first_ri = make_ri(1, 100, false);
        let first = *first_ri.ident_hash();
        db.insert(first_ri);
        let now = 1_700_000_000_000u64;
        let target = ident(0);

        assert_eq!(
            db.exploratory_non_floodfills_at(&target, 10, &HashSet::new(), now),
            vec![first]
        );

        db.insert(make_ri(2, 100, false));
        assert_eq!(
            db.exploratory_non_floodfills_at(&target, 10, &HashSet::new(), now + 81_000),
            vec![first],
            "внутри 82 с выборка не пересобирается"
        );

        let refreshed =
            db.exploratory_non_floodfills_at(&target, 10, &HashSet::new(), now + 82_001);
        assert_eq!(refreshed.len(), 2, "после интервала видит новый RI");
    }

    #[test]
    fn exploratory_selection_respects_excluded_and_limit() {
        let mut db = NetDb::new();
        let ri_a = make_ri(1, 100, false);
        let ri_b = make_ri(2, 100, false);
        let ri_c = make_ri(3, 100, false);
        let a = *ri_a.ident_hash();
        let b = *ri_b.ident_hash();
        let c = *ri_c.ident_hash();
        db.insert(ri_a);
        db.insert(ri_b);
        db.insert(ri_c);

        let now = 1_700_000_000_000u64;
        let target = ident(0);
        let excluded: HashSet<IdentHash> = std::iter::once(a).collect();
        let got = db.exploratory_non_floodfills_at(&target, 10, &excluded, now);
        assert_eq!(got.len(), 2);
        assert!(!got.contains(&a));
        assert!(got.contains(&b) && got.contains(&c));

        let limited = db.exploratory_non_floodfills_at(&target, 1, &HashSet::new(), now);
        assert_eq!(limited.len(), 1);
    }
    #[test]
    fn exploratory_selection_respects_check_is_real() {
        let now = 1_700_000_000_000u64;
        let now_s = now / 1000;
        let mut db = NetDb::new();
        let known_ri = make_ri(1, now_s, false);
        let known = *known_ri.ident_hash();
        db.insert(known_ri);
        db.insert(make_ri(2, now_s, false));
        // Только у первого есть история: одно согласие на build.
        db.update_profile(&known, now_s, |profile| {
            profile.tunnel_build_response(0, now_s);
        });
        assert!(db.profile_is_real(&known, now_s));

        let all =
            db.exploratory_non_floodfills_at_with_rate(&ident(0), 10, &HashSet::new(), now, false);
        assert_eq!(all.len(), 2, "без checkIsReal — все не-флудфиллы");

        // Другой netDb, чтобы не попасть в кэш выборки 82 с.
        let mut strict = NetDb::new();
        let known_ri = make_ri(1, now_s, false);
        let known = *known_ri.ident_hash();
        strict.insert(known_ri);
        strict.insert(make_ri(2, now_s, false));
        strict.update_profile(&known, now_s, |profile| {
            profile.tunnel_build_response(0, now_s);
        });
        let real_only = strict.exploratory_non_floodfills_at_with_rate(
            &ident(0),
            10,
            &HashSet::new(),
            now,
            true,
        );
        assert_eq!(
            real_only,
            vec![known],
            "checkIsReal оставляет только IsReal"
        );
    }

    // ---- профили пиров ---------------------------------------------------

    #[test]
    fn update_profile_creates_and_touches() {
        let now_s = 1_700_000_000u64;
        let db = NetDb::new();
        let peer = ident(7);
        assert!(!db.has_profile(&peer));

        let agreed = db.update_profile(&peer, now_s, |profile| {
            profile.tunnel_build_response(0, now_s);
            profile.is_real()
        });
        assert!(agreed, "согласие делает профиль «реальным»");
        assert!(db.has_profile(&peer));
        assert!(db.profile_is_real(&peer, now_s));

        // Повторное обновление — тот же профиль, время доступа свежее.
        db.update_profile(&peer, now_s + 5, |_| ());
        assert!(db.profile_is_real(&peer, now_s + 5));
    }

    #[test]
    fn set_unreachable_syncs_profile() {
        let now = 1_700_000_000_000u64;
        let now_s = now / 1000;
        let mut db = NetDb::new();
        let ri = make_ri(1, now_s, false);
        let peer = *ri.ident_hash();
        db.insert(ri);

        assert!(db.set_unreachable(&peer, true, now_s));
        assert!(db.profile_is_unreachable(&peer, now_s), "профиль помнит");

        assert!(db.set_unreachable(&peer, false, now_s));
        assert!(!db.profile_is_unreachable(&peer, now_s));

        // Неизвестный пир: ни флага, ни профиля.
        let stranger = ident(9);
        assert!(!db.set_unreachable(&stranger, true, now_s));
        assert!(!db.has_profile(&stranger));
    }

    #[test]
    fn profile_unreachable_marks_router_info() {
        let now = 1_700_000_000_000u64;
        let now_s = now / 1000;
        let mut db = db_over_threshold(now);
        let peer = db.iter().next().map(|(ident, _)| ident).unwrap();
        db.update_profile(&peer, now_s, |profile| {
            profile.set_unreachable(true, now_s);
        });

        let own = ident(0);
        let connected = HashSet::new();
        // uptime меньше 10 минут: остальные RI не истекают, но пометка
        // профиля (`NetDb.cpp:703-704`) действует всегда.
        let report = db.expire_router_infos(&facts(
            now,
            NETDB_CHECK_FOR_EXPIRATION_UPTIME
                .checked_sub(Duration::from_secs(1))
                .expect("10 мин - 1 с"),
            &own,
            &connected,
        ));
        assert_eq!(
            report.expired, 1,
            "помечен только пир с unreachable-профилем"
        );
        assert_eq!(db.unreachable(&peer), Some(true));
    }

    #[test]
    fn stale_profile_unreachable_does_not_mark_router_info() {
        let now = 1_700_000_000_000u64;
        let now_s = now / 1000;
        let mut db = db_over_threshold(now);
        let peer = db.iter().next().map(|(ident, _)| ident).unwrap();
        // Пометка старше `PEER_PROFILE_UNREACHABLE_INTERVAL`.
        db.update_profile(&peer, now_s, |profile| {
            profile.set_unreachable(true, now_s.saturating_sub(500));
        });

        let own = ident(0);
        let connected = HashSet::new();
        let report = db.expire_router_infos(&facts(
            now,
            NETDB_CHECK_FOR_EXPIRATION_UPTIME
                .checked_sub(Duration::from_secs(1))
                .expect("10 мин - 1 с"),
            &own,
            &connected,
        ));
        assert_eq!(report.expired, 0);
        assert_eq!(db.unreachable(&peer), Some(false));
        assert!(!db.profile_is_unreachable(&peer, now_s), "пометка сброшена");
    }

    #[test]
    fn delete_obsolete_profiles_keeps_recent() {
        let now_s = 1_700_000_000u64;
        let mut db = NetDb::new();
        let recent = ident(1);
        let stale = ident(2);
        db.update_profile(&recent, now_s, |_| ());
        db.update_profile(
            &stale,
            now_s.saturating_sub(PEER_PROFILE_EXPIRATION_TIMEOUT),
            |_| (),
        );

        assert_eq!(db.delete_obsolete_profiles(now_s), 1);
        assert!(db.has_profile(&recent));
        assert!(!db.has_profile(&stale));
        assert_eq!(
            db.delete_obsolete_profiles(now_s),
            0,
            "повтор ничего не удаляет"
        );
    }

    // ---- истечение RI (`NetDb::SaveUpdated`) -------------------------

    /// RI с заданной версией: версия ниже 0.9.57 без `O`/`P`/`X`
    /// считается недостижимой (`NetDb.cpp:719`).
    fn make_ri_version(timestamp: u64, version: u32, floodfill: bool) -> FullRouterInfo {
        let keys = I2PPrivateKeys::generate_default().unwrap();
        let caps = if floodfill {
            RouterInfoCaps::parse(b"fR")
        } else {
            RouterInfoCaps::parse(b"R")
        };
        let body = RouterInfo::builder()
            .timestamp(timestamp)
            .caps(caps)
            .version(version)
            .net_id(2)
            .add_address(I2PAddress::ntcp2_published(
                "127.0.0.1".parse().unwrap(),
                9000,
                I2PTag::from_array([0x11; 32]),
                [0x22; 16],
            ))
            .build();
        FullRouterInfo::from_keys(&keys, body).unwrap()
    }

    /// `NETDB_MIN_ROUTERS` записей + своя: ровно столько, чтобы
    /// `checkForExpiration` включился (`total > 90`).
    fn db_over_threshold(timestamp: u64) -> NetDb {
        let mut db = NetDb::new();
        for _ in 0..NETDB_MIN_ROUTERS {
            db.insert(make_ri(0, timestamp, false));
        }
        assert_eq!(db.len(), NETDB_MIN_ROUTERS);
        db
    }

    fn facts<'a>(
        now_ms: u64,
        uptime: Duration,
        own: &'a IdentHash,
        connected: &'a HashSet<IdentHash>,
    ) -> ExpirationFacts<'a> {
        ExpirationFacts {
            now_ms,
            uptime,
            own,
            is_floodfill: false,
            num_peers: 0,
            is_low_rate: false,
            connected,
            trusted: &EMPTY,
        }
    }

    static EMPTY: std::sync::LazyLock<HashSet<IdentHash>> = std::sync::LazyLock::new(HashSet::new);

    #[test]
    fn expiration_is_skipped_before_ten_minutes() {
        let now = 1_700_000_000_000u64;
        let mut db = db_over_threshold(now - 26 * 60 * 60 * 1000);
        let own = ident(0);
        let connected = HashSet::new();
        let report = db.expire_router_infos(&facts(
            now,
            NETDB_CHECK_FOR_EXPIRATION_UPTIME
                .checked_sub(Duration::from_secs(1))
                .expect("10 мин - 1 с"),
            &own,
            &connected,
        ));
        assert!(!report.checked, "uptime меньше 10 минут");
        assert_eq!(report.expired, 0, "без проверки никто не истекает");
        assert!(
            db.iter().all(|(_, ri)| db.is_reachable(ri.as_ref())),
            "флаги не тронуты"
        );
    }

    #[test]
    fn expired_router_is_marked_and_revived_by_connection() {
        let now = 1_700_000_000_000u64;
        // 27 ч — больше сокращённого срока при total = 91
        // (90 мин + (27 ч - 90 мин) * 90 / 91 ≈ 26.7 ч).
        let mut db = db_over_threshold(now - 27 * 60 * 60 * 1000);
        let own = ident(0);
        let connected = HashSet::new();
        let report = db.expire_router_infos(&facts(
            now,
            NETDB_EXPIRATION_UPTIME + Duration::from_secs(1),
            &own,
            &connected,
        ));
        assert!(report.checked);
        // i2pd останавливает проверку, как только `total - deleted`
        // опускается до 90 (`NetDb.cpp:733`), поэтому при 91 записи
        // истекают ровно две.
        assert_eq!(report.expired, 2);
        assert_eq!(report.unreachable, 2);
        assert_eq!(
            db.iter()
                .filter(|(_, ri)| db.is_reachable(ri.as_ref()))
                .count(),
            db.len() - 2
        );

        // Подключение к одному из помеченных снимает флаг
        // (`NetDb.cpp:724`), второй остаётся недостижимым.
        let first = db
            .iter()
            .find(|(_, ri)| !db.is_reachable(ri.as_ref()))
            .map(|(ident, _)| ident)
            .unwrap();
        let connected: HashSet<IdentHash> = std::iter::once(first).collect();
        let report = db.expire_router_infos(&facts(
            now,
            NETDB_EXPIRATION_UPTIME + Duration::from_secs(1),
            &own,
            &connected,
        ));
        assert_eq!(report.revived, 1);
        assert_eq!(db.unreachable(&first), Some(false));
        // Второй ранее помеченный остаётся, и на его место истекает
        // ещё одна старая запись (проверка останавливается на 90).
        assert_eq!(report.unreachable, 2);
        assert_eq!(
            db.iter()
                .filter(|(_, ri)| !db.is_reachable(ri.as_ref()))
                .count(),
            2
        );
    }

    #[test]
    fn floodfill_router_uses_one_hour_timeout() {
        let now = 1_700_000_000_000u64;
        let mut db = db_over_threshold(now - 2 * 60 * 60 * 1000);
        let own = ident(0);
        let connected = HashSet::new();
        let mut facts = facts(
            now,
            NETDB_EXPIRATION_UPTIME + Duration::from_secs(1),
            &own,
            &connected,
        );
        facts.is_floodfill = true;
        let report = db.expire_router_infos(&facts);
        assert_eq!(
            report.expired, 2,
            "флудфилл-роутер истекает через час; проверка останавливается на 90"
        );
    }

    #[test]
    fn too_few_routers_revives_expired() {
        let now = 1_700_000_000_000u64;
        let ri = make_ri(1, now - 27 * 60 * 60 * 1000, false);
        let ident_ri = *ri.ident_hash();
        let mut db = NetDb::new();
        db.insert(ri);
        db.set_unreachable(&ident_ri, true, now / 1000);

        let own = ident(0);
        let connected = HashSet::new();
        let report = db.expire_router_infos(&facts(
            now,
            NETDB_EXPIRATION_UPTIME + Duration::from_secs(1),
            &own,
            &connected,
        ));
        assert!(report.revived >= 1, "меньше 90 роутеров — оживляем");
        assert_eq!(db.unreachable(&ident_ri), Some(false));
    }

    #[test]
    fn future_and_old_version_are_unreachable() {
        let now = 1_700_000_000_000u64;
        let mut db = NetDb::new();
        let future = make_ri(1, now + 60 * 60 * 1000, false);
        let future_ident = *future.ident_hash();
        let old = make_ri_version(now, 950, false);
        let old_ident = *old.ident_hash();
        let current = make_ri(2, now, false);
        let current_ident = *current.ident_hash();
        db.insert(future);
        db.insert(old);
        db.insert(current);

        let own = ident(0);
        let connected = HashSet::new();
        // uptime ещё не дорос до проверки истечения: правила про
        // будущее и версию действуют всегда.
        let report = db.expire_router_infos(&facts(
            now,
            NETDB_CHECK_FOR_EXPIRATION_UPTIME
                .checked_sub(Duration::from_secs(1))
                .expect("10 мин - 1 с"),
            &own,
            &connected,
        ));
        assert!(!report.checked);
        assert_eq!(report.expired, 2);
        assert_eq!(db.unreachable(&future_ident), Some(true));
        assert_eq!(db.unreachable(&old_ident), Some(true));
        assert_eq!(db.unreachable(&current_ident), Some(false));
    }

    #[test]
    fn fresh_ri_clears_the_dynamic_flag() {
        let now = 1_700_000_000_000u64;
        let keys = I2PPrivateKeys::generate_default().unwrap();
        let build = |timestamp| {
            let body = RouterInfo::builder()
                .timestamp(timestamp)
                .caps(RouterInfoCaps::parse(b"R"))
                .version(970)
                .net_id(2)
                .add_address(I2PAddress::ntcp2_published(
                    "127.0.0.1".parse().unwrap(),
                    9000,
                    I2PTag::from_array([0x11; 32]),
                    [0x22; 16],
                ))
                .build();
            FullRouterInfo::from_keys(&keys, body).unwrap()
        };
        let mut db = NetDb::new();
        let ri = build(now);
        let ident_ri = *ri.ident_hash();
        db.insert(ri);
        assert!(db.set_unreachable(&ident_ri, true, now / 1000));
        assert_eq!(db.unreachable(&ident_ri), Some(true));
        assert!(
            !db.set_unreachable(&ident_ri, true, now / 1000),
            "повтор идемпотентен"
        );

        assert!(db.insert(build(now + 1_000)));
        assert_eq!(
            db.unreachable(&ident_ri),
            Some(false),
            "новый RI приходит с unreachable = false"
        );
    }
}
