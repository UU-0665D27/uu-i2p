//! Тесты [`TunnelPool`]: создание, связывание, ответы, сроки и
//! пересоздание.

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use rand::{SeedableRng, rngs::StdRng};
    use uu_i2p::{
        BuildHandling, BuildNext, HopRequest, I2PX25519Keys, I2npMessage, I2npMessageType,
        IdentHash, PeerProfileEvent, RouterPeer, ShortTunnelBuildBody, TCSR_SMOOTHING_CONSTANT,
        TUNNEL_CREATION_TIMEOUT, TunnelBuildRequest, TunnelCreationStats, TunnelDirection,
        TunnelKey, TunnelParticipation, TunnelPeerSelector, TunnelPool, TunnelPoolConfig,
        TunnelReplyOutcome, TunnelState,
        tunnel_config::TunnelHopConfig,
        tunnel_fragments::{Delivery, build_plain_tunnel_message},
        tunnel_layer::TunnelEncryption,
    };

    /// Время в секундах: минута `1_000_000` (удобно для build-записей).
    const NOW: u64 = 60_000_000;

    fn ident(seed: u8) -> IdentHash {
        IdentHash::from_array([seed; 32])
    }

    fn our_ident() -> IdentHash {
        ident(0xEE)
    }

    struct FakeSelector {
        peers: Vec<RouterPeer>,
    }

    impl TunnelPeerSelector for FakeSelector {
        fn select_hop(
            &self,
            request: HopRequest<'_>,
            _rng: &mut dyn rand::Rng,
        ) -> Option<RouterPeer> {
            self.peers.iter().copied().find(|peer| {
                Some(&peer.ident) != request.prev && !request.used.contains(&peer.ident)
            })
        }

        fn find_peer(&self, ident: &IdentHash) -> Option<RouterPeer> {
            self.peers.iter().copied().find(|peer| &peer.ident == ident)
        }
    }

    struct Fakes {
        peers: Vec<RouterPeer>,
        parts: Vec<TunnelParticipation>,
        index: HashMap<IdentHash, usize>,
        now_secs: u64,
    }

    impl Fakes {
        fn new(count: usize, now_secs: u64) -> Self {
            let mut peers = Vec::with_capacity(count);
            let mut parts = Vec::with_capacity(count);
            let mut index = HashMap::with_capacity(count);
            for k in 0..count {
                let seed = u8::try_from(k + 1).unwrap();
                let id = ident(seed);
                let keys = I2PX25519Keys::generate();
                peers.push(RouterPeer {
                    ident: id,
                    encryption_public: *keys.public_key(),
                });
                index.insert(id, parts.len());
                parts.push(TunnelParticipation::new(id, keys));
            }
            Self {
                peers,
                parts,
                index,
                now_secs,
            }
        }

        fn selector(&self) -> FakeSelector {
            FakeSelector {
                peers: self.peers.clone(),
            }
        }

        fn run(
            &mut self,
            request: &TunnelBuildRequest,
            hops: &[TunnelHopConfig],
        ) -> ShortTunnelBuildBody {
            let mut body = ShortTunnelBuildBody::from_buffer(request.message.payload()).unwrap();
            let mut from = our_ident();
            for (k, hop) in hops.iter().enumerate() {
                let part = &mut self.parts[self.index[&hop.ident]];
                let outcome = part
                    .handle_build_request(&from, &mut body, self.now_secs * 1000)
                    .unwrap();
                match outcome {
                    BuildHandling::Accepted { next, .. } | BuildHandling::Rejected { next, .. } => {
                        match next {
                            BuildNext::Forward {
                                body: next_body, ..
                            } => body = next_body,
                            BuildNext::Reply { message, .. } => {
                                return ShortTunnelBuildBody::from_buffer(message.payload())
                                    .unwrap();
                            }
                        }
                    }
                    BuildHandling::NotOurs => panic!("hop {k} not ours"),
                }
                from = hop.ident;
            }
            body
        }

        fn reject(&mut self, ident: &IdentHash) {
            let idx = self.index[ident];
            self.parts[idx].set_max_tunnels(0);
        }
    }

    fn hops_of(pool: &TunnelPool, key: TunnelKey) -> Vec<TunnelHopConfig> {
        match key.direction {
            TunnelDirection::Inbound => pool.inbound(key).unwrap().config().hops().to_vec(),
            TunnelDirection::Outbound => pool.outbound(key).unwrap().config().hops().to_vec(),
        }
    }

    fn establish(
        pool: &mut TunnelPool,
        fakes: &mut Fakes,
        request: &TunnelBuildRequest,
    ) -> TunnelKey {
        let hops = hops_of(pool, request.key);
        let mut body = fakes.run(request, &hops);
        match pool.handle_reply(request.reply_msg_id, &mut body).unwrap() {
            TunnelReplyOutcome::Established(key) => key,
            other => panic!("{other:?}"),
        }
    }

    fn idents(hops: &[TunnelHopConfig]) -> Vec<IdentHash> {
        hops.iter().map(|hop| hop.ident).collect()
    }

    fn pool(config: TunnelPoolConfig, seed: u64) -> TunnelPool {
        TunnelPool::new(config, our_ident(), StdRng::seed_from_u64(seed))
    }

    /// `TunnelTest` измеряет задержку пары и помечает `TestFailed`
    /// туннели, чей тест не вернулся до следующего manage.
    #[test]
    fn tunnel_tests_measure_latency_and_mark_stale() {
        let config = TunnelPoolConfig::new(1, 1, 2, 2, 0, 0);
        let mut pool = pool(config, 5);
        let mut fakes = Fakes::new(10, NOW);
        let selector = fakes.selector();

        let requests = pool.create_tunnels(NOW, &selector);
        assert_eq!(requests.len(), 2);
        for request in &requests {
            establish(&mut pool, &mut fakes, request);
        }
        let requests = pool.create_tunnels(NOW, &selector);
        assert_eq!(requests.len(), 2);
        for request in &requests {
            establish(&mut pool, &mut fakes, request);
        }
        assert_eq!(pool.established_inbound_count(), 2);
        assert_eq!(pool.established_outbound_count(), 2);

        // Шаг 1: тест на каждую пару, timestamp — монотонные микросекунды.
        let now_ms = NOW * 1000;
        let (tests, failed) = pool.test_tunnels(now_ms);
        assert!(failed.is_empty(), "первый цикл ничего не проваливает");
        assert_eq!(tests.len(), 2);
        for test in &tests {
            assert_eq!(test.body.timestamp, now_ms * 1000);
            let lease = pool.established_inbound_leases();
            assert!(
                lease
                    .iter()
                    .any(|l| l.gateway == test.inbound.gateway
                        && l.tunnel_id == test.inbound.tunnel_id),
                "тест идёт на IBGW установленного входящего"
            );
        }

        // Шаг 2: один тест вернулся через 10 мс — задержка делится по
        // числу хопов (по 1), EMA для нового туннеля = первое значение.
        let first = tests[0];
        let dlt = pool
            .process_tunnel_test(&first.body, now_ms + 10)
            .expect("тест подтверждён");
        assert_eq!(dlt, 10_000, "10 мс в микросекундах");
        assert_eq!(pool.latency_us(first.outbound), Some(5_000));
        assert!(
            pool.process_tunnel_test(&first.body, now_ms + 20).is_none(),
            "тест одноразовый"
        );

        // Шаг 3: второй не вернулся — пара помечается `TestFailed`;
        // из established остаётся только успешная пара.
        let (next, failed) = pool.test_tunnels(now_ms + 20);
        assert!(failed.is_empty(), "первый провал только помечает");
        assert_eq!(next.len(), 1, "новая проверка только для established");
        assert_eq!(pool.established_inbound_count(), 1);
        assert_eq!(pool.established_outbound_count(), 1);
        assert_eq!(pool.established_inbound_leases().len(), 1);

        // Шаг 4: последний тест тоже не вернулся — все пары TestFailed
        // (i2pd оставляет туннель в этом состоянии, `TunnelPool.cpp:352-370`).
        let (last, failed) = pool.test_tunnels(now_ms + 40);
        assert!(failed.is_empty(), "второго провала у пары ещё нет");
        assert!(last.is_empty(), "TestFailed-туннели не тестируются");
        assert_eq!(pool.established_inbound_count(), 0);
        assert_eq!(pool.established_outbound_count(), 0);
    }

    #[test]
    fn inbound_then_outbound_uses_established_inbound_lease() {
        let config = TunnelPoolConfig::new(2, 2, 2, 2, 0, 0);
        let mut pool = pool(config, 1);
        let mut fakes = Fakes::new(10, NOW);
        let selector = fakes.selector();

        // Первый тик: без установленного входящего исходящие создать
        // нельзя, поэтому только входящие.
        let requests = pool.create_tunnels(NOW, &selector);
        assert_eq!(requests.len(), 2);
        for request in &requests {
            assert_eq!(request.key.direction, TunnelDirection::Inbound);
            assert_eq!(
                request.message.message_type(),
                uu_i2p::I2npMessageType::ShortTunnelBuild
            );
            assert!(
                request.garlic.is_none(),
                "ответ на входящий приходит `ShortTunnelBuild`-ом"
            );
            establish(&mut pool, &mut fakes, request);
        }
        assert_eq!(pool.established_inbound_count(), 2);
        assert_eq!(pool.established_outbound_count(), 0);

        // Второй тик: теперь есть входящие для reply-пути.
        let requests = pool.create_tunnels(NOW, &selector);
        assert_eq!(requests.len(), 2);
        let leases = pool.established_inbound_leases();
        assert_eq!(leases.len(), 2);
        for request in &requests {
            assert_eq!(request.key.direction, TunnelDirection::Outbound);
            let config = pool.outbound(request.key).unwrap().config();
            let last = config.last_hop();
            assert!(
                leases.iter().any(|lease| lease.gateway == last.next_ident
                    && lease.tunnel_id == last.next_tunnel_id),
                "outbound reply должен идти на IBGW установленного inbound"
            );
            assert_eq!(
                request.garlic.is_some(),
                last.ident != last.next_ident,
                "garlic-ключ endpoint'а нужен, только если reply-IBGW — не он сам"
            );
            establish(&mut pool, &mut fakes, request);
        }
        assert_eq!(pool.established_outbound_count(), 2);

        // Выбор случайного установленного туннеля и исключение.
        let inbound = pool.next_inbound(None).unwrap();
        assert_eq!(pool.state(inbound), Some(TunnelState::Established));
        let other = pool.next_inbound(Some(inbound)).unwrap();
        assert_ne!(inbound, other);
        assert_eq!(pool.state(other), Some(TunnelState::Established));

        let outbound = pool.next_outbound(None).unwrap();
        assert_eq!(pool.state(outbound), Some(TunnelState::Established));

        // Неизвестный reply_msg_id.
        let mut empty = ShortTunnelBuildBody::default();
        assert_eq!(
            pool.handle_reply(0xFFFF_FFFF, &mut empty).unwrap(),
            TunnelReplyOutcome::Unknown
        );
    }

    #[test]
    fn established_inbound_accepts_its_tunnel_data() {
        let mut pool = pool(TunnelPoolConfig::new(2, 0, 1, 0, 0, 0), 2);
        let mut fakes = Fakes::new(4, NOW);
        let selector = fakes.selector();
        let requests = pool.create_tunnels(NOW, &selector);
        assert_eq!(requests.len(), 1);
        let key = establish(&mut pool, &mut fakes, &requests[0]);
        let hops = hops_of(&pool, key);
        let our_tunnel = pool.inbound(key).unwrap().tunnel_id();

        // I2NP-сообщение с локальной доставкой: флаг 0, длина, payload.
        let i2np = I2npMessage::new(I2npMessageType::Data, vec![1, 2, 3, 4])
            .to_buffer()
            .unwrap();
        let mut fragment = vec![0x00];
        fragment.extend_from_slice(&u16::try_from(i2np.len()).unwrap().to_be_bytes());
        fragment.extend_from_slice(&i2np);
        let mut rng = StdRng::seed_from_u64(8);
        let mut wire = build_plain_tunnel_message(&fragment, &mut rng).unwrap();

        // Хопы накладывают слои по пути: gateway первым, последний —
        // снаружи; владелец снимает их в обратном порядке.
        for hop in &hops {
            wire = TunnelEncryption::new(&hop.layer_key, &hop.iv_key)
                .encrypt_tunnel_data(&wire)
                .unwrap();
        }
        wire.tunnel_id = our_tunnel;

        let now_ms = NOW * 1000;
        let blocks = pool
            .handle_tunnel_data(&wire, now_ms)
            .unwrap()
            .expect("свой входящий туннель найден");
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].delivery, Delivery::Local);
        assert_eq!(blocks[0].message, i2np);

        // Чужой/неизвестный id (в том числе id первого хопа) — не наш.
        let mut foreign = wire.clone();
        foreign.tunnel_id = hops[0].tunnel_id;
        assert!(pool.handle_tunnel_data(&foreign, now_ms).unwrap().is_none());
        let mut unknown = wire;
        unknown.tunnel_id ^= 0xFFFF_FFFF;
        assert!(pool.handle_tunnel_data(&unknown, now_ms).unwrap().is_none());
    }

    #[test]
    fn config_clamps_and_explicit_peers() {
        let clamped = TunnelPoolConfig::new(20, 20, 99, 99, 5, -99);
        assert_eq!(clamped.inbound_hops(), uu_i2p::NUM_TUNNEL_BUILD_RECORDS);
        assert_eq!(clamped.outbound_hops(), uu_i2p::NUM_TUNNEL_BUILD_RECORDS);
        assert_eq!(
            clamped.inbound_count(),
            uu_i2p::TUNNEL_POOL_MAX_INBOUND_TUNNELS_QUANTITY
        );
        assert_eq!(
            clamped.outbound_count(),
            uu_i2p::TUNNEL_POOL_MAX_OUTBOUND_TUNNELS_QUANTITY
        );
        // 8 + 5 > 8 -> 0; 8 - 99 <= 0 -> -8 + 1.
        assert_eq!(clamped.inbound_variance(), 0);
        assert_eq!(clamped.outbound_variance(), -7);

        let mut explicit = TunnelPoolConfig::new(3, 3, 5, 5, -99, 0);
        assert_eq!(explicit.inbound_variance(), -2, "3 - 99 клампится к -2");
        explicit.set_explicit_peers(vec![ident(3), ident(1)]);
        assert_eq!(explicit.inbound_hops(), 2);
        assert_eq!(explicit.outbound_hops(), 2);
        assert_eq!(explicit.inbound_count(), 1);
        assert_eq!(explicit.outbound_count(), 1);

        let mut pool = pool(explicit, 3);
        let fakes = Fakes::new(4, NOW);
        let selector = fakes.selector();
        let requests = pool.create_tunnels(NOW, &selector);
        assert_eq!(requests.len(), 1);
        let key = requests[0].key;
        // Path = explicit order, inbound-reverse: gateway первым.
        let hops = hops_of(&pool, key);
        assert_eq!(hops.len(), 2);
        assert_eq!(hops[0].ident, ident(1));
        assert_eq!(hops[1].ident, ident(3));
    }

    #[test]
    fn recreation_keeps_path_and_record_count() {
        let config = TunnelPoolConfig::new(4, 4, 1, 1, 0, 0);
        let mut pool = pool(config, 4);
        let mut fakes = Fakes::new(10, NOW);
        let selector = fakes.selector();

        let inbound = pool.create_tunnels(NOW, &selector);
        assert_eq!(inbound.len(), 1);
        let old_in = establish(&mut pool, &mut fakes, &inbound[0]);
        let outbound = pool.create_tunnels(NOW, &selector);
        assert_eq!(outbound.len(), 1);
        let old_out = establish(&mut pool, &mut fakes, &outbound[0]);

        // 4 хопа -> класс hops + 1 = 5 записей.
        assert_eq!(pool.inbound(old_in).unwrap().config().num_records(), 5);
        assert_eq!(pool.outbound(old_out).unwrap().config().num_records(), 5);
        let old_in_hops = hops_of(&pool, old_in);
        let old_out_hops = hops_of(&pool, old_out);

        let later = NOW + 580; // 580 + 90 > 660, но ещё не истёк
        fakes.now_secs = later;
        let due = pool.due_for_recreation(later);
        assert!(due.contains(&old_in));
        assert!(due.contains(&old_out));

        let managed = pool.manage(later, later * 1000, &selector);
        assert_eq!(managed.expired, Vec::<TunnelKey>::new());
        assert_eq!(managed.builds.len(), 2);
        for request in &managed.builds {
            match request.key.direction {
                TunnelDirection::Inbound => {
                    let hops = hops_of(&pool, request.key);
                    assert_eq!(idents(&hops), idents(&old_in_hops));
                    assert_eq!(pool.inbound(request.key).unwrap().config().num_records(), 5);
                }
                TunnelDirection::Outbound => {
                    let hops = hops_of(&pool, request.key);
                    assert_eq!(idents(&hops), idents(&old_out_hops));
                    assert_eq!(
                        pool.outbound(request.key).unwrap().config().num_records(),
                        5
                    );
                }
            }
        }

        // Старые помечены recreated: повторного пересоздания нет.
        assert_eq!(pool.due_for_recreation(later), Vec::<TunnelKey>::new());

        // Новые ответы устанавливают новые туннели; старые живы до 660 с.
        for request in &managed.builds {
            establish(&mut pool, &mut fakes, request);
        }
        assert_eq!(pool.established_inbound_count(), 2);
        assert_eq!(pool.established_outbound_count(), 2);

        let expired = pool.expire(NOW + 661);
        assert!(expired.contains(&old_in));
        assert!(expired.contains(&old_out));
        assert!(pool.inbound(old_in).is_none());
        assert!(pool.outbound(old_out).is_none());
        assert_eq!(pool.established_inbound_count(), 1);
        assert_eq!(pool.established_outbound_count(), 1);
    }

    #[test]
    fn pending_timeout_and_rejection() {
        let config = TunnelPoolConfig::new(1, 1, 1, 1, 0, 0);
        let mut pool = pool(config, 5);
        let mut fakes = Fakes::new(4, NOW);
        let selector = fakes.selector();

        let requests = pool.create_tunnels(NOW, &selector);
        assert_eq!(requests.len(), 1);
        let key = requests[0].key;
        assert_eq!(pool.state(key), Some(TunnelState::Pending));

        // Ответа нет — через 30 секунд ожидание снимается.
        let expired = pool.expire(NOW + 31);
        assert_eq!(expired, vec![key]);
        assert!(pool.inbound(key).is_none());

        // Отказ хопа -> Failed и удаление на ближайшем expire.
        let requests = pool.create_tunnels(NOW + 31, &selector);
        assert_eq!(requests.len(), 1);
        let key = requests[0].key;
        let hops = hops_of(&pool, key);
        fakes.now_secs = NOW + 31;
        fakes.reject(&hops[0].ident);
        let mut body = fakes.run(&requests[0], &hops);
        assert_eq!(
            pool.handle_reply(requests[0].reply_msg_id, &mut body)
                .unwrap(),
            TunnelReplyOutcome::Failed(key)
        );
        assert_eq!(pool.state(key), Some(TunnelState::Failed));
        assert_eq!(pool.expire(NOW + 31), vec![key]);
    }

    /// `Tunnel::HandleTunnelBuildResponse` (`Tunnel.cpp:198-206`): по
    /// событию профиля на каждый хоп, `ret == 0` — согласие.
    #[test]
    fn build_reply_records_peer_events_per_hop() {
        let config = TunnelPoolConfig::new(1, 1, 1, 1, 0, 0);
        let mut pool = pool(config, 7);
        let mut fakes = Fakes::new(4, NOW);
        let selector = fakes.selector();

        let requests = pool.create_tunnels(NOW, &selector);
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        let hops = hops_of(&pool, request.key);
        let mut body = fakes.run(request, &hops);
        assert!(matches!(
            pool.handle_reply(request.reply_msg_id, &mut body).unwrap(),
            TunnelReplyOutcome::Established(_)
        ));

        let expected: Vec<PeerProfileEvent> = hops
            .iter()
            .map(|hop| PeerProfileEvent::BuildResponse {
                hop: hop.ident,
                ret: 0,
            })
            .collect();
        assert_eq!(pool.take_peer_events(), expected);
        assert!(
            pool.take_peer_events().is_empty(),
            "события забираются один раз"
        );
    }

    /// Отказ хопа приходит как `BuildResponse` с ненулевым `ret`
    /// (`BuildRetCode::Reject`).
    #[test]
    fn rejected_hop_reports_nonzero_ret() {
        let config = TunnelPoolConfig::new(1, 1, 1, 1, 0, 0);
        let mut pool = pool(config, 8);
        let mut fakes = Fakes::new(4, NOW);
        let selector = fakes.selector();

        let requests = pool.create_tunnels(NOW, &selector);
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        let hops = hops_of(&pool, request.key);
        fakes.reject(&hops[0].ident);
        let mut body = fakes.run(request, &hops);
        assert!(matches!(
            pool.handle_reply(request.reply_msg_id, &mut body).unwrap(),
            TunnelReplyOutcome::Failed(_)
        ));

        let events = pool.take_peer_events();
        assert_eq!(events.len(), hops.len(), "ответ есть на каждый хоп");
        let PeerProfileEvent::BuildResponse { hop, ret } = events[0] else {
            panic!("ожидался BuildResponse");
        };
        assert_eq!(hop, hops[0].ident);
        assert_ne!(ret, 0, "отказ — ненулевой код");
    }

    /// Молчание pending-туннеля — `TunnelNonReplied` каждому хопу с
    /// длиной туннеля (`Tunnel.cpp:854-867`).
    #[test]
    fn pending_timeout_records_non_replied() {
        let config = TunnelPoolConfig::new(1, 1, 2, 2, 0, 0);
        let mut pool = pool(config, 9);
        let fakes = Fakes::new(6, NOW);
        let selector = fakes.selector();

        let requests = pool.create_tunnels(NOW, &selector);
        assert_eq!(requests.len(), 2);
        let mut expected = Vec::new();
        for request in &requests {
            let hops = hops_of(&pool, request.key);
            expected.extend(hops.iter().map(|hop| PeerProfileEvent::NonReplied {
                hop: hop.ident,
                tunnel_length: hops.len(),
            }));
        }

        assert_eq!(pool.expire(NOW + TUNNEL_CREATION_TIMEOUT + 1).len(), 2);
        assert_eq!(pool.take_peer_events(), expected);
    }

    #[test]
    fn expiring_state_keeps_tunnel_selectable() {
        let config = TunnelPoolConfig::new(1, 1, 1, 1, 0, 0);
        let mut pool = pool(config, 6);
        let mut fakes = Fakes::new(4, NOW);
        let selector = fakes.selector();

        let requests = pool.create_tunnels(NOW, &selector);
        let key = establish(&mut pool, &mut fakes, &requests[0]);
        assert_eq!(pool.state(key), Some(TunnelState::Established));

        // 601 с: до истечения меньше 60 с.
        assert_eq!(pool.expire(NOW + 601), Vec::<TunnelKey>::new());
        assert_eq!(pool.state(key), Some(TunnelState::Expiring));
        assert_eq!(pool.next_inbound(None), Some(key));

        // 661 с: истёк.
        assert_eq!(pool.expire(NOW + 661), vec![key]);
    }

    /// EWMA доли успеха повторяет `Tunnels::SuccesiveTunnelCreation`/
    /// `FailedTunnelCreation` (`Tunnel.h:294-311`).
    #[test]
    fn creation_stats_follow_i2pd_ewma() {
        let mut stats = TunnelCreationStats::default();
        assert!((stats.precise_success_rate_percent() - 10.0).abs() < 1e-12);
        assert_eq!(stats.total_success_rate_percent(), 0);
        assert_eq!(stats.success_rate_percent(), 10);

        // Первая попытка: alpha = C + (1 - C) / 1 = 1.
        stats.record_success();
        assert!((stats.precise_success_rate_percent() - 100.0).abs() < 1e-12);
        assert_eq!(stats.total_success(), 1);
        assert_eq!(stats.total_success_rate_percent(), 100);

        // Вторая: alpha = 0.0005 + 0.9995 / 2 = 0.50025,
        // rate = 0.50025 * 0 + 0.49975 * 1.
        stats.record_failure();
        let expected =
            (1.0 - (TCSR_SMOOTHING_CONSTANT + (1.0 - TCSR_SMOOTHING_CONSTANT) / 2.0)) * 100.0;
        assert!((stats.precise_success_rate_percent() - expected).abs() < 1e-9);
        assert_eq!(stats.total_success(), 1);
        assert_eq!(stats.total_failed(), 1);
        assert_eq!(stats.total_success_rate_percent(), 50);
        // std::round(49.975) == 50.
        assert_eq!(stats.success_rate_percent(), 50);
    }

    /// Успех считается ровно один раз — при ответе на build-запрос;
    /// ожидающий таймаут — провал; обычное истечение установленного
    /// туннеля счётчики не трогает.
    #[test]
    fn pool_counts_build_outcomes_once() {
        let config = TunnelPoolConfig::new(1, 1, 1, 1, 0, 0);
        let mut pool = pool(config, 7);
        let mut fakes = Fakes::new(4, NOW);
        let selector = fakes.selector();

        let requests = pool.create_tunnels(NOW, &selector);
        assert_eq!(requests.len(), 1);
        let key = establish(&mut pool, &mut fakes, &requests[0]);
        assert_eq!(pool.creation_stats().total_success(), 1);
        assert_eq!(pool.creation_stats().total_failed(), 0);
        assert!((pool.precise_tunnel_creation_success_rate() - 100.0).abs() < 1e-12);

        // Истечение установленного туннеля — не провал сборки.
        assert_eq!(pool.expire(NOW + 661), vec![key]);
        assert_eq!(pool.creation_stats().total_success(), 1);
        assert_eq!(pool.creation_stats().total_failed(), 0);

        // Новый pending-туннель не дождался ответа — провал.
        let requests = pool.create_tunnels(NOW + 661, &selector);
        assert_eq!(requests.len(), 1);
        assert_eq!(
            pool.expire(NOW + 661 + TUNNEL_CREATION_TIMEOUT + 1).len(),
            1
        );
        assert_eq!(pool.creation_stats().total_success(), 1);
        assert_eq!(pool.creation_stats().total_failed(), 1);
    }
}
