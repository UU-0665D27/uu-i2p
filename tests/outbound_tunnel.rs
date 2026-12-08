//! Тесты [`OutboundTunnel`]: построение и упаковка `TunnelData`.

#[cfg(test)]
mod tests {
    use rand::{SeedableRng, rngs::StdRng};
    use uu_i2p::{
        I2PX25519Keys, I2npMessage, I2npMessageType, IdentHash, OutboundTunnel,
        ShortTunnelBuildBody, TunnelDataAction, TunnelDataBody, TunnelParticipation,
        tunnel_config::TunnelConfig, tunnel_fragments::parse_tunnel_message,
    };

    const REQUEST_MINUTES: u32 = 1_000_000;
    const NOW_MS: u64 = REQUEST_MINUTES as u64 * 60_000;
    const REPLY_MSG_ID: u32 = 0xDEAD_BEEF;
    const REPLY_TUNNEL_ID: u32 = 0x0101;

    fn ident(seed: u8) -> IdentHash {
        IdentHash::from_array([seed; 32])
    }

    fn creator() -> IdentHash {
        ident(0xEE)
    }

    fn hop_idents(n: usize) -> Vec<IdentHash> {
        (1..=n).map(|k| ident(u8::try_from(k).unwrap())).collect()
    }

    fn statics(n: usize) -> Vec<I2PX25519Keys> {
        (0..n).map(|_| I2PX25519Keys::generate()).collect()
    }

    fn publics(keys: &[I2PX25519Keys]) -> Vec<[u8; 32]> {
        keys.iter().map(|k| *k.public_key()).collect()
    }

    fn build_tunnel(n: usize) -> (OutboundTunnel, Vec<I2PX25519Keys>) {
        let mut rng = StdRng::seed_from_u64(1);
        let config =
            TunnelConfig::outbound(&hop_idents(n), REPLY_TUNNEL_ID, creator(), &mut rng).unwrap();
        let keys = statics(n);
        let tunnel = OutboundTunnel::new(config, publics(&keys), creator()).unwrap();
        (tunnel, keys)
    }

    fn participations(keys: Vec<I2PX25519Keys>) -> Vec<TunnelParticipation> {
        let n = keys.len();
        keys.into_iter()
            .zip(hop_idents(n))
            .map(|(key, id)| TunnelParticipation::new(id, key))
            .collect()
    }

    /// Прогоняет запрос по хопам и возвращает тело ответа endpoint'а.
    fn run_build(
        built: &uu_i2p::tunnel_build_message::ShortBuildRequest,
        tunnel: &OutboundTunnel,
        parts: &mut [TunnelParticipation],
    ) -> ShortTunnelBuildBody {
        let mut body = built.body.clone();
        let mut from = creator();
        let mut reply = None;
        for (k, part) in parts.iter_mut().enumerate() {
            let outcome = part.handle_build_request(&from, &mut body, NOW_MS).unwrap();
            from = tunnel.config().hops()[k].ident;
            match outcome {
                uu_i2p::BuildHandling::Accepted { next, .. }
                | uu_i2p::BuildHandling::Rejected { next, .. } => match next {
                    uu_i2p::BuildNext::Forward {
                        body: next_body, ..
                    } => body = next_body,
                    uu_i2p::BuildNext::Reply { message, .. } => {
                        reply = Some(ShortTunnelBuildBody::from_buffer(message.payload()).unwrap());
                    }
                },
                uu_i2p::BuildHandling::NotOurs => panic!("запись хопа {k} не найдена"),
            }
        }
        reply.expect("endpoint собрал ответ")
    }

    #[test]
    fn build_wrap_and_process_reply() {
        let (mut tunnel, keys) = build_tunnel(3);
        let mut rng = StdRng::seed_from_u64(2);
        let built = tunnel
            .build(REPLY_MSG_ID, REQUEST_MINUTES, &mut rng)
            .unwrap();
        assert!(tunnel.is_built());
        assert!(!tunnel.is_established());
        assert_eq!(tunnel.first_hop().unwrap().ident, hop_idents(3)[0]);

        // Хопы принимают туннель.
        let mut parts = participations(keys);
        let mut reply = run_build(&built, &tunnel, &mut parts);
        let result = tunnel.process_reply(&mut reply).unwrap();
        assert!(result.is_established());
        assert!(tunnel.is_established());

        // Упакованное сообщение проходит те же хопы и доходит до endpoint.
        let i2np = I2npMessage::new(I2npMessageType::Data, vec![9, 8, 7])
            .to_buffer()
            .unwrap();
        let wire = tunnel.wrap(&i2np, &mut rng).unwrap();
        assert_eq!(wire.tunnel_id, tunnel.first_hop().unwrap().tunnel_id);

        let mut delivered = None;
        let mut current = wire.clone();
        for (k, part) in parts.iter_mut().enumerate() {
            match part.handle_tunnel_data(&current, NOW_MS).unwrap() {
                Some(TunnelDataAction::Forward { message, .. }) => {
                    assert!(k < 2, "endpoint не пересылает");
                    current = TunnelDataBody::from_buffer(message.payload()).unwrap();
                }
                Some(TunnelDataAction::Delivered(blocks)) => {
                    assert_eq!(k, 2);
                    delivered = Some(blocks);
                }
                other => panic!("hop {k}: неожиданный результат {other:?}"),
            }
        }
        let blocks = delivered.expect("endpoint доставил");
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].message, i2np);

        // Контроль: без хопов сообщение действительно зашифровано.
        let parsed = parse_tunnel_message(&wire).unwrap_err();
        assert!(matches!(parsed, uu_i2p::I2PError::Malformed(_)));

        // `build` без последующего `build` нельзя упаковать.
        let (unbuilt, _keys) = build_tunnel(1);
        assert!(unbuilt.wrap(&i2np, &mut rng).is_err());
    }

    #[test]
    fn four_hop_outbound_uses_five_records_and_keeps_it_on_rebuild() {
        let (mut tunnel, _keys) = build_tunnel(4);
        let mut rng = StdRng::seed_from_u64(4);
        let built = tunnel
            .build(REPLY_MSG_ID, REQUEST_MINUTES, &mut rng)
            .unwrap();
        // Класс считается по hops + 1: 4 хопа -> 5 записей, как в
        // i2pd/Java.
        assert_eq!(built.body.records.len(), 5);
        assert_eq!(tunnel.config().num_records(), 5);

        // Пересборка тем же конфигом сохраняет класс (cover не
        // пересчитывается).
        let again = tunnel
            .build(REPLY_MSG_ID, REQUEST_MINUTES, &mut rng)
            .unwrap();
        assert_eq!(again.body.records.len(), 5);
        assert_eq!(tunnel.config().num_records(), 5);
    }

    #[test]
    fn rejection_leaves_tunnel_unestablished() {
        let (mut tunnel, keys) = build_tunnel(2);
        let mut rng = StdRng::seed_from_u64(3);
        let built = tunnel
            .build(REPLY_MSG_ID, REQUEST_MINUTES, &mut rng)
            .unwrap();
        let mut parts = participations(keys);
        parts[0].set_max_tunnels(0);

        let mut reply = run_build(&built, &tunnel, &mut parts);
        let result = tunnel.process_reply(&mut reply).unwrap();
        assert!(!result.is_established());
        assert!(!tunnel.is_established());
        assert_eq!(
            result.first_rejection(),
            Some((0, uu_i2p::tunnel_build_record::BuildRetCode::Bandwidth))
        );
    }
}
