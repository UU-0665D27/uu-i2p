//! Тесты для `tunnel_participating`: участие в чужих туннелях.
//!
//! Сценарии строятся «как в жизни»: создатель собирает
//! `ShortTunnelBuild` штатной [`build_short_tunnel_request`], сообщение
//! идёт вперёд по хопам, последний хоп (endpoint) отдаёт
//! `ShortTunnelBuildReply`, а создатель разбирает его
//! [`process_short_build_reply`].

#[cfg(test)]
mod tests {
    use rand::{SeedableRng, rngs::StdRng};
    use uu_i2p::{
        IdentHash,
        crypto::I2PX25519Keys,
        i2np::I2npMessageType,
        i2np_message::I2npMessage,
        short_tunnel_build::ShortTunnelBuildBody,
        tunnel_build_crypto::{decrypt_short_request, encrypt_short_request, request_for_hop},
        tunnel_build_message::{
            ShortBuildRequest, build_short_tunnel_request, process_short_build_reply,
        },
        tunnel_build_record::BuildRetCode,
        tunnel_config::{TunnelConfig, TunnelHopConfig},
        tunnel_fragments::build_plain_tunnel_message,
        tunnel_layer::TunnelDecryption,
        tunnel_messages::TunnelDataBody,
        tunnel_participating::{
            BUILD_RET_EXPIRED, BUILD_RET_NO_NEXT_TUNNEL_IDREQ, BUILD_RET_NO_TUNNEL_IDREQ,
            BUILD_RET_TUNNEL_ID_EXISTS, BuildHandling, BuildNext, DEFAULT_AVAILABLE_BANDWIDTH_KB,
            TunnelDataAction, TunnelGatewayAction, TunnelParticipation, TunnelRole,
        },
    };

    /// Время запроса в минутах since epoch (произвольная точка).
    const REQUEST_MINUTES: u32 = 1_000_000;
    /// То же время в миллисекундах.
    const NOW_MS: u64 = REQUEST_MINUTES as u64 * 60_000;
    /// Срок жизни записи — 10 минут.
    const EXPIRATION_MS: u64 = 600_000;
    /// `msg_id` финального ответа (его назначает создатель).
    const REPLY_MSG_ID: u32 = 0xDEAD_BEEF;
    /// Tunnel ID reply-туннеля создателя.
    const REPLY_TUNNEL_ID: u32 = 0x0101;

    fn ident(seed: u8) -> IdentHash {
        IdentHash::from_array([seed; 32])
    }

    fn creator() -> IdentHash {
        ident(0xEE)
    }

    fn hop_idents(n: usize) -> Vec<IdentHash> {
        (1..=n)
            .map(|k| IdentHash::from_array([u8::try_from(k).unwrap(); 32]))
            .collect()
    }

    fn statics(n: usize) -> Vec<I2PX25519Keys> {
        (0..n).map(|_| I2PX25519Keys::generate()).collect()
    }

    fn publics(keys: &[I2PX25519Keys]) -> Vec<[u8; 32]> {
        keys.iter().map(|k| *k.public_key()).collect()
    }

    fn outbound_config(n: usize, seed: u64) -> TunnelConfig {
        let mut rng = StdRng::seed_from_u64(seed);
        TunnelConfig::outbound(&hop_idents(n), REPLY_TUNNEL_ID, creator(), &mut rng).unwrap()
    }

    fn inbound_config(n: usize, seed: u64) -> TunnelConfig {
        let mut rng = StdRng::seed_from_u64(seed);
        TunnelConfig::inbound(&hop_idents(n), creator(), &mut rng).unwrap()
    }

    fn build(config: &mut TunnelConfig, keys: &[I2PX25519Keys], seed: u64) -> ShortBuildRequest {
        let mut rng = StdRng::seed_from_u64(seed);
        build_short_tunnel_request(
            config,
            &publics(keys),
            &creator(),
            REPLY_MSG_ID,
            REQUEST_MINUTES,
            &mut rng,
        )
        .unwrap()
    }

    /// Реестры хопов по порядку туннеля (ключ хопа `k` — ident `k`).
    fn participations(keys: Vec<I2PX25519Keys>) -> Vec<TunnelParticipation> {
        let n = keys.len();
        keys.into_iter()
            .zip(hop_idents(n))
            .map(|(k, id)| TunnelParticipation::new(id, k))
            .collect()
    }

    /// Принятый или отвергнутый хоп: общая часть проверок.
    struct HopOutcome {
        receive_tunnel: Option<u32>,
        role: Option<TunnelRole>,
        send_msg_id: u32,
        code: Option<BuildRetCode>,
        next: BuildNext,
    }

    fn handle(
        part: &mut TunnelParticipation,
        from: &IdentHash,
        body: &mut ShortTunnelBuildBody,
    ) -> HopOutcome {
        match part.handle_build_request(from, body, NOW_MS).unwrap() {
            BuildHandling::Accepted {
                send_msg_id,
                receive_tunnel,
                role,
                next,
            } => HopOutcome {
                receive_tunnel: Some(receive_tunnel),
                role: Some(role),
                send_msg_id,
                code: None,
                next,
            },
            BuildHandling::Rejected {
                send_msg_id,
                code,
                next,
            } => HopOutcome {
                receive_tunnel: None,
                role: None,
                send_msg_id,
                code: Some(code),
                next,
            },
            BuildHandling::NotOurs => panic!("ожидалась наша запись"),
        }
    }

    // ---- построение туннеля --------------------------------------------

    #[test]
    fn outbound_build_goes_forward_and_endpoint_replies() {
        let mut config = outbound_config(3, 1);
        let keys = statics(3);
        let built = build(&mut config, &keys, 2);
        let mut parts = participations(keys);

        let mut body = built.body;
        let mut from = creator();
        let mut forwarded = 0;
        let mut final_body = None;

        for (k, part) in parts.iter_mut().enumerate() {
            let outcome = handle(part, &from, &mut body);
            assert_eq!(outcome.code, None, "hop {k} должен принять");
            let receive_tunnel = outcome.receive_tunnel.unwrap();
            assert_eq!(receive_tunnel, config.hops()[k].tunnel_id);
            assert_eq!(
                part.tunnel(receive_tunnel).unwrap().reply_ident(),
                from,
                "hop {k}: создатель запомнен"
            );

            let expected_role = if config.hops()[k].is_endpoint {
                TunnelRole::OutboundEndpoint
            } else if config.hops()[k].is_gateway {
                TunnelRole::InboundGateway
            } else {
                TunnelRole::Transit
            };
            assert_eq!(outcome.role, Some(expected_role), "hop {k}: роль");

            from = config.hops()[k].ident;
            match outcome.next {
                BuildNext::Forward {
                    ident,
                    body: next_body,
                } => {
                    forwarded += 1;
                    assert_eq!(ident, config.hops()[k + 1].ident);
                    body = next_body;
                }
                BuildNext::Reply {
                    ident,
                    tunnel_id,
                    message,
                    garlic,
                } => {
                    assert_eq!(k, 2, "отвечает только последний хоп");
                    assert_eq!(ident, creator());
                    assert_eq!(tunnel_id, REPLY_TUNNEL_ID);
                    assert!(garlic.is_some(), "endpoint получает garlic-ключ");
                    assert_eq!(
                        message.message_type(),
                        I2npMessageType::ShortTunnelBuildReply
                    );
                    assert_eq!(message.msg_id(), REPLY_MSG_ID, "msg_id из записи");
                    final_body =
                        Some(ShortTunnelBuildBody::from_buffer(message.payload()).unwrap());
                }
            }
        }

        assert_eq!(forwarded, 2, "два первых хопа пересылают тело");
        let mut final_body = final_body.expect("endpoint собрал ответ");
        let result = process_short_build_reply(&mut final_body, &built.hops).unwrap();
        assert!(result.is_established(), "все хопы приняли туннель");
        assert_eq!(result.first_rejection(), None);
        for k in 0..3 {
            assert_eq!(
                result.available_bandwidth(k),
                Some(DEFAULT_AVAILABLE_BANDWIDTH_KB),
                "hop {k}: полоса в ответе"
            );
        }
    }

    #[test]
    fn single_hop_is_endpoint_and_replies_to_creator() {
        let mut config = outbound_config(1, 3);
        let keys = statics(1);
        let built = build(&mut config, &keys, 4);
        let mut parts = participations(keys);

        let mut body = built.body.clone();
        let outcome = handle(&mut parts[0], &creator(), &mut body);
        assert_eq!(outcome.role, Some(TunnelRole::OutboundEndpoint));
        assert_eq!(outcome.send_msg_id, REPLY_MSG_ID);

        let BuildNext::Reply {
            ident,
            tunnel_id,
            message,
            garlic,
        } = outcome.next
        else {
            panic!("единственный хоп обязан ответить создателю");
        };
        assert_eq!(ident, creator());
        assert_eq!(tunnel_id, REPLY_TUNNEL_ID);
        assert!(garlic.is_some(), "endpoint получает garlic-ключ");

        let mut final_body = ShortTunnelBuildBody::from_buffer(message.payload()).unwrap();
        let result = process_short_build_reply(&mut final_body, &built.hops).unwrap();
        assert!(result.is_established());
    }

    #[test]
    fn inbound_last_hop_forwards_to_creator() {
        // В inbound-туннеле последний хоп не endpoint: он отправляет
        // тело создателю (нам) как обычный `ShortTunnelBuild`.
        let mut config = inbound_config(3, 5);
        let keys = statics(3);
        let built = build(&mut config, &keys, 6);
        let mut parts = participations(keys);

        let mut body = built.body;
        let mut from = creator();
        let mut final_body = None;
        for (k, part) in parts.iter_mut().enumerate() {
            let outcome = handle(part, &from, &mut body);
            assert_eq!(outcome.code, None);
            from = config.hops()[k].ident;
            match outcome.next {
                BuildNext::Forward {
                    ident,
                    body: next_body,
                } => {
                    body = next_body;
                    if k == 2 {
                        assert_eq!(ident, creator());
                        final_body = Some(body.clone());
                    }
                }
                BuildNext::Reply { .. } => panic!("hop {k} не должен отвечать создателю"),
            }
        }

        let mut final_body = final_body.expect("тело дошло до создателя");
        let result = process_short_build_reply(&mut final_body, &built.hops).unwrap();
        assert!(result.is_established());
    }

    #[test]
    fn foreign_record_is_not_ours_and_body_is_untouched() {
        let mut config = outbound_config(2, 7);
        let keys = statics(2);
        let built = build(&mut config, &keys, 8);
        let mut body = built.body;
        let before = body.clone();

        let mut stranger = TunnelParticipation::new(ident(0x77), I2PX25519Keys::generate());
        assert_eq!(
            stranger
                .handle_build_request(&creator(), &mut body, NOW_MS)
                .unwrap(),
            BuildHandling::NotOurs
        );
        assert_eq!(body, before, "чужое сообщение не меняем");
        assert!(stranger.is_empty());
    }

    #[test]
    fn rejection_keeps_forwarding_and_creator_sees_code() {
        let mut config = outbound_config(3, 9);
        let keys = statics(3);
        let built = build(&mut config, &keys, 10);
        let mut parts = participations(keys);

        let mut body = built.body;
        let mut from = creator();
        let mut rejection = None;
        let mut final_body = None;
        for (k, part) in parts.iter_mut().enumerate() {
            if k == 1 {
                // У хопа 1 нет места под ещё один туннель.
                part.set_max_tunnels(0);
            }
            let outcome = handle(part, &from, &mut body);
            from = config.hops()[k].ident;
            if let Some(code) = outcome.code {
                rejection = Some((k, code, outcome.send_msg_id));
            }
            match outcome.next {
                BuildNext::Forward {
                    body: next_body, ..
                } => body = next_body,
                BuildNext::Reply { message, .. } => {
                    final_body =
                        Some(ShortTunnelBuildBody::from_buffer(message.payload()).unwrap());
                }
            }
        }

        assert_eq!(
            rejection.map(|(k, c, _)| (k, c)),
            Some((1, BuildRetCode::Bandwidth))
        );
        assert!(parts[1].is_empty(), "отказанный туннель не храним");
        assert_eq!(parts[0].len(), 1);

        let mut final_body = final_body.expect("endpoint собрал ответ");
        let result = process_short_build_reply(&mut final_body, &built.hops).unwrap();
        assert!(!result.is_established());
        assert_eq!(result.first_rejection(), Some((1, BuildRetCode::Bandwidth)));
    }

    #[test]
    fn duplicate_receive_tunnel_is_rejected() {
        let mut config = outbound_config(2, 11);
        let keys = statics(2);
        let built = build(&mut config, &keys, 12);
        let mut parts = participations(keys);

        let original = built.body;
        let mut first = original.clone();
        let outcome = handle(&mut parts[0], &creator(), &mut first);
        assert_eq!(outcome.code, None);

        // То же сообщение ещё раз: `receive_tunnel` уже занят.
        let mut again = original;
        let outcome = handle(&mut parts[0], &creator(), &mut again);
        assert_eq!(
            outcome.code,
            Some(BuildRetCode::Other(BUILD_RET_TUNNEL_ID_EXISTS))
        );
        assert_eq!(parts[0].len(), 1);
    }

    // ---- отказы на синтетической записи ---------------------------------

    fn transit_hop() -> TunnelHopConfig {
        TunnelHopConfig {
            ident: ident(1),
            next_ident: ident(2),
            tunnel_id: 0x1234,
            next_tunnel_id: 0,
            layer_key: [0x11; 32],
            iv_key: [0x22; 32],
            reply_key: [0x33; 32],
            is_gateway: true,
            is_endpoint: false,
            record_index: 0,
        }
    }

    #[test]
    fn transit_without_next_tunnel_is_rejected() {
        let hop = transit_hop();
        let keys = I2PX25519Keys::generate();
        let request = request_for_hop(&hop, REQUEST_MINUTES, 0x7777);
        let ephemeral = I2PX25519Keys::generate();
        let (record, _) =
            encrypt_short_request(&request, &hop.ident, keys.public_key(), &ephemeral).unwrap();
        let mut body = ShortTunnelBuildBody::new(vec![record]).unwrap();

        let mut part = TunnelParticipation::new(hop.ident, keys);
        match part
            .handle_build_request(&creator(), &mut body, NOW_MS)
            .unwrap()
        {
            BuildHandling::Rejected { code, next, .. } => {
                assert_eq!(code, BuildRetCode::Other(BUILD_RET_NO_NEXT_TUNNEL_IDREQ));
                // Отказ всё равно уходит дальше по цепочке.
                assert!(
                    matches!(next, BuildNext::Forward { ident, .. } if ident == hop.next_ident)
                );
            }
            other => panic!("ожидался отказ: {other:?}"),
        }
        assert!(part.is_empty());
    }

    #[test]
    fn zero_receive_tunnel_is_rejected() {
        let mut hop = transit_hop();
        hop.tunnel_id = 0;
        hop.next_tunnel_id = 0x5678;
        let keys = I2PX25519Keys::generate();
        let request = request_for_hop(&hop, REQUEST_MINUTES, 0x7777);
        let ephemeral = I2PX25519Keys::generate();
        let (record, _) =
            encrypt_short_request(&request, &hop.ident, keys.public_key(), &ephemeral).unwrap();
        let mut body = ShortTunnelBuildBody::new(vec![record]).unwrap();

        let mut part = TunnelParticipation::new(hop.ident, keys);
        match part
            .handle_build_request(&creator(), &mut body, NOW_MS)
            .unwrap()
        {
            BuildHandling::Rejected { code, .. } => {
                assert_eq!(code, BuildRetCode::Other(BUILD_RET_NO_TUNNEL_IDREQ));
            }
            other => panic!("ожидался отказ: {other:?}"),
        }
    }

    #[test]
    fn expired_request_is_rejected() {
        let mut hop = transit_hop();
        hop.next_tunnel_id = 0x5678;
        let keys = I2PX25519Keys::generate();
        let request = request_for_hop(&hop, REQUEST_MINUTES, 0x7777);
        let ephemeral = I2PX25519Keys::generate();
        let (record, _) =
            encrypt_short_request(&request, &hop.ident, keys.public_key(), &ephemeral).unwrap();
        let mut body = ShortTunnelBuildBody::new(vec![record]).unwrap();

        let mut part = TunnelParticipation::new(hop.ident, keys);
        match part
            .handle_build_request(&creator(), &mut body, NOW_MS + EXPIRATION_MS)
            .unwrap()
        {
            BuildHandling::Rejected { code, .. } => {
                assert_eq!(code, BuildRetCode::Other(BUILD_RET_EXPIRED));
            }
            other => panic!("ожидался отказ: {other:?}"),
        }
    }

    // ---- TunnelData -----------------------------------------------------

    #[test]
    fn transit_reencrypts_and_endpoint_delivers() {
        let mut config = outbound_config(3, 13);
        let keys = statics(3);
        let built = build(&mut config, &keys, 14);
        let mut parts = participations(keys);

        let mut body = built.body;
        let mut from = creator();
        let mut accepted = Vec::new();
        for (k, part) in parts.iter_mut().enumerate() {
            let outcome = handle(part, &from, &mut body);
            assert_eq!(outcome.code, None);
            accepted.push(outcome.receive_tunnel.unwrap());
            from = config.hops()[k].ident;
            if let BuildNext::Forward {
                body: next_body, ..
            } = outcome.next
            {
                body = next_body;
            }
        }

        // I2NP-сообщение, которое должно доехать до endpoint. В
        // tunnel-сообщении оно лежит одним фрагментом с delivery
        // `Local` (`0x00`) и 16-битной длиной.
        let i2np = I2npMessage::new(I2npMessageType::Data, vec![1, 2, 3, 4])
            .to_buffer()
            .unwrap();
        let mut fragment = vec![0x00];
        fragment.extend_from_slice(&u16::try_from(i2np.len()).unwrap().to_be_bytes());
        fragment.extend_from_slice(&i2np);
        let mut rng = StdRng::seed_from_u64(15);
        let plain = build_plain_tunnel_message(&fragment, &mut rng).unwrap();

        // Создатель накладывает слои от последнего хопа к первому.
        let mut wire = TunnelDecryption::new(&config.hops()[2].layer_key, &config.hops()[2].iv_key)
            .decrypt_tunnel_data(&plain)
            .unwrap();
        wire = TunnelDecryption::new(&config.hops()[1].layer_key, &config.hops()[1].iv_key)
            .decrypt_tunnel_data(&wire)
            .unwrap();
        assert_eq!(wire.tunnel_id, 0);
        wire.tunnel_id = config.hops()[1].tunnel_id;
        assert_eq!(wire.tunnel_id, accepted[1]);

        // Транзитный хоп снимает свой слой и накладывает заново.
        let action = parts[1].handle_tunnel_data(&wire, NOW_MS).unwrap();
        let Some(TunnelDataAction::Forward { ident, message }) = action else {
            panic!("транзитный хоп обязан переслать: {action:?}");
        };
        assert_eq!(ident, config.hops()[2].ident);
        assert_eq!(message.message_type(), I2npMessageType::TunnelData);
        let forwarded = TunnelDataBody::from_buffer(message.payload()).unwrap();
        assert_eq!(
            forwarded.tunnel_id,
            config.hops()[1].next_tunnel_id,
            "хоп подставляет tunnel_id следующего"
        );
        assert_eq!(forwarded.tunnel_id, config.hops()[2].tunnel_id);

        // Endpoint собирает фрагменты и отдаёт исходное I2NP.
        match parts[2].handle_tunnel_data(&forwarded, NOW_MS).unwrap() {
            Some(TunnelDataAction::Delivered(blocks)) => {
                assert_eq!(blocks.len(), 1);
                assert_eq!(blocks[0].message, i2np);
            }
            other => panic!("endpoint обязан доставить: {other:?}"),
        }
    }

    #[test]
    fn tunnel_data_for_unknown_tunnel_is_ignored() {
        let mut part = TunnelParticipation::new(ident(1), I2PX25519Keys::generate());
        let msg = TunnelDataBody {
            tunnel_id: 0xAAAA,
            iv: [0; 16],
            encrypted: Box::new([0; 1008]),
        };
        assert!(part.handle_tunnel_data(&msg, NOW_MS).unwrap().is_none());
    }

    // ---- TunnelGateway --------------------------------------------------

    /// Прогоняет build по хопам и возвращает их `receive_tunnel`
    /// вместе с реестрами хопов: тестам gateway'я нужны оба.
    fn accept_inbound(
        config: &mut TunnelConfig,
        keys: Vec<I2PX25519Keys>,
        seed: u64,
    ) -> (Vec<u32>, Vec<TunnelParticipation>) {
        let built = build(config, &keys, seed);
        let mut parts = participations(keys);
        let mut body = built.body;
        let mut from = creator();
        let mut accepted = Vec::new();
        for (k, part) in parts.iter_mut().enumerate() {
            let outcome = handle(part, &from, &mut body);
            assert_eq!(outcome.code, None, "hop {k} должен принять");
            accepted.push(outcome.receive_tunnel.unwrap());
            from = config.hops()[k].ident;
            if let BuildNext::Forward {
                body: next_body, ..
            } = outcome.next
            {
                body = next_body;
            }
        }
        (accepted, parts)
    }

    #[test]
    fn gateway_packs_message_and_transit_hop_forwards_it() {
        let mut config = inbound_config(2, 23);
        let keys = statics(2);
        let (accepted, mut parts) = accept_inbound(&mut config, keys, 24);

        // IBGW: `TunnelData` — не его сообщение (i2pd
        // `TransitTunnel::HandleTunnelDataMsg`: «Incoming tunnel message
        // is not supported»).
        let wrong = TunnelDataBody {
            tunnel_id: accepted[0],
            iv: [0; 16],
            encrypted: Box::new([0; 1008]),
        };
        assert!(parts[0].handle_tunnel_data(&wrong, NOW_MS).is_err());

        // `TunnelGateway` упаковывается в `TunnelData` следующего хопа.
        let inner = I2npMessage::new(I2npMessageType::Data, vec![0x7; 100])
            .to_buffer()
            .unwrap();
        let mut rng = StdRng::seed_from_u64(25);
        let action = parts[0]
            .handle_tunnel_gateway(accepted[0], inner.clone(), &mut rng)
            .unwrap();
        let Some(TunnelGatewayAction::Forward { ident, messages }) = action else {
            panic!("gateway обязан переслать: {action:?}");
        };
        assert_eq!(ident, config.hops()[1].ident);
        assert_eq!(messages.len(), 1, "100 байт влезают в одно TunnelData");
        assert_eq!(messages[0].message_type(), I2npMessageType::TunnelData);
        let data = TunnelDataBody::from_buffer(messages[0].payload()).unwrap();
        assert_eq!(
            data.tunnel_id,
            config.hops()[0].next_tunnel_id,
            "gateway подставляет tunnel_id следующего"
        );

        // Транзитный хоп снимает слой и отдаёт дальше — создателю.
        let action = parts[1].handle_tunnel_data(&data, NOW_MS).unwrap();
        let Some(TunnelDataAction::Forward { ident, message }) = action else {
            panic!("транзитный хоп обязан переслать: {action:?}");
        };
        assert_eq!(ident, creator());
        let forwarded = TunnelDataBody::from_buffer(message.payload()).unwrap();
        assert_eq!(forwarded.tunnel_id, config.hops()[1].next_tunnel_id);

        // Не-gateway на `TunnelGateway` отвечает `NotGateway`.
        let mut rng = StdRng::seed_from_u64(26);
        assert_eq!(
            parts[1]
                .handle_tunnel_gateway(accepted[1], inner, &mut rng)
                .unwrap(),
            Some(TunnelGatewayAction::NotGateway)
        );
    }

    #[test]
    fn gateway_for_unknown_tunnel_is_ignored() {
        let mut part = TunnelParticipation::new(ident(1), I2PX25519Keys::generate());
        let mut rng = StdRng::seed_from_u64(27);
        assert!(
            part.handle_tunnel_gateway(0xAAAA, vec![1, 2, 3], &mut rng)
                .unwrap()
                .is_none()
        );
    }

    // ---- срок жизни и полоса -------------------------------------------

    #[test]
    fn expired_tunnel_is_cleaned_up() {
        let mut config = outbound_config(1, 17);
        let keys = statics(1);
        let built = build(&mut config, &keys, 18);
        let mut parts = participations(keys);

        let mut body = built.body;
        let outcome = handle(&mut parts[0], &creator(), &mut body);
        let receive_tunnel = outcome.receive_tunnel.unwrap();
        let expires = parts[0].tunnel(receive_tunnel).unwrap().expires_ms();
        assert_eq!(expires, NOW_MS + EXPIRATION_MS);

        assert_eq!(parts[0].cleanup(expires - 1), []);
        assert_eq!(parts[0].cleanup(expires), vec![receive_tunnel]);
        assert!(parts[0].is_empty());
    }

    #[test]
    fn accepted_reply_carries_configured_bandwidth() {
        let mut config = outbound_config(1, 19);
        let keys = statics(1);
        let built = build(&mut config, &keys, 20);
        let mut parts = participations(keys);
        parts[0].set_available_bandwidth_kb(777);

        let mut body = built.body;
        let outcome = handle(&mut parts[0], &creator(), &mut body);
        let BuildNext::Reply { message, .. } = outcome.next else {
            panic!("ожидался ответ создателю");
        };
        let mut final_body = ShortTunnelBuildBody::from_buffer(message.payload()).unwrap();
        let result = process_short_build_reply(&mut final_body, &built.hops).unwrap();
        assert_eq!(result.available_bandwidth(0), Some(777));
    }

    #[test]
    fn later_records_open_only_after_previous_hop() {
        // Создатель пред-расшифровывает записи поздних хопов ключами
        // ранних (`Tunnel::Build`), поэтому в исходном теле адресуема
        // только запись первого хопа. После его обработки открывается
        // следующая.
        let mut config = outbound_config(2, 21);
        let keys = statics(2);
        let built = build(&mut config, &keys, 22);
        let mut parts = participations(
            keys.iter()
                .map(|k| I2PX25519Keys::from_private(&k.private_key(), Some(k.public_key())))
                .collect(),
        );

        let mut body = built.body;
        let outcome = handle(&mut parts[0], &creator(), &mut body);
        let BuildNext::Forward { body: next, .. } = outcome.next else {
            panic!("hop 0 не последний");
        };

        let hop = &config.hops()[1];
        let (index, record) = next
            .find_record_for(&hop.ident)
            .expect("после hop 0 его запись открыта");
        assert_eq!(index, hop.record_index);
        let (request, _keys) = decrypt_short_request(record, &keys[1]).unwrap();
        assert_eq!(
            request,
            request_for_hop(hop, REQUEST_MINUTES, request.send_msg_id)
        );
        assert_eq!(
            request.send_msg_id, REPLY_MSG_ID,
            "последний хоп получает reply_msg_id"
        );
        assert!(request.is_endpoint);

        let mut forwarded = next.clone();
        let outcome = handle(&mut parts[1], &config.hops()[0].ident, &mut forwarded);
        assert_eq!(outcome.receive_tunnel, Some(hop.tunnel_id));
        let tunnel = parts[1].tunnel(hop.tunnel_id).unwrap();
        assert_eq!(tunnel.next_ident(), hop.next_ident);
        assert_eq!(tunnel.reply_ident(), config.hops()[0].ident);
        assert_eq!(tunnel.record_index(), hop.record_index);
    }
}
