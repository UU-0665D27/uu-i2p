//! Тесты [`InboundTunnel`]: построение и снятие слоёв с `TunnelData`.

#[cfg(test)]
mod tests {
    use rand::{SeedableRng, rngs::StdRng};
    use uu_i2p::{
        I2PX25519Keys, I2npMessage, I2npMessageType, IdentHash, InboundTunnel,
        ShortTunnelBuildBody, TunnelDataBody, TunnelEncryption, TunnelParticipation,
        tunnel_config::TunnelConfig,
        tunnel_fragments::{
            Delivery, FragmentKind, build_plain_tunnel_message, parse_tunnel_message,
        },
        tunnel_messages::{TUNNEL_DATA_ENCRYPTED_SIZE, TUNNEL_DATA_IV_SIZE},
    };

    const REQUEST_MINUTES: u32 = 1_000_000;
    const NOW_MS: u64 = REQUEST_MINUTES as u64 * 60_000;
    const REPLY_MSG_ID: u32 = 0xDEAD_BEEF;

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

    fn build_tunnel(n: usize) -> (InboundTunnel, Vec<I2PX25519Keys>) {
        let mut rng = StdRng::seed_from_u64(1);
        let config = TunnelConfig::inbound(&hop_idents(n), creator(), &mut rng).unwrap();
        let keys = statics(n);
        let tunnel = InboundTunnel::new(config, publics(&keys), creator()).unwrap();
        (tunnel, keys)
    }

    fn participations(keys: Vec<I2PX25519Keys>) -> Vec<TunnelParticipation> {
        let n = keys.len();
        keys.into_iter()
            .zip(hop_idents(n))
            .map(|(key, id)| TunnelParticipation::new(id, key))
            .collect()
    }

    /// Прогоняет запрос по хопам и возвращает тело, пришедшее обратно
    /// создателю.
    ///
    /// У inbound-туннеля последний настоящий хоп **не** помечен
    /// endpoint'ом (`TunnelConfig::inbound` → `set_next_ident`): он
    /// пересылает `ShortTunnelBuild` создателю напрямую
    /// (`TransitTunnel.cpp:496-502`), и именно это тело мы разбираем
    /// через [`InboundTunnel::process_reply`].
    fn run_build(
        built: &uu_i2p::tunnel_build_message::ShortBuildRequest,
        tunnel: &InboundTunnel,
        parts: &mut [TunnelParticipation],
    ) -> ShortTunnelBuildBody {
        let mut body = built.body.clone();
        let mut from = creator();
        for (k, part) in parts.iter_mut().enumerate() {
            let outcome = part.handle_build_request(&from, &mut body, NOW_MS).unwrap();
            from = tunnel.config().hops()[k].ident;
            match outcome {
                uu_i2p::BuildHandling::Accepted { next, .. }
                | uu_i2p::BuildHandling::Rejected { next, .. } => match next {
                    uu_i2p::BuildNext::Forward {
                        body: next_body, ..
                    } => body = next_body,
                    uu_i2p::BuildNext::Reply { .. } => {
                        panic!("inbound: хоп {k} не должен сам отвечать создателю")
                    }
                },
                uu_i2p::BuildHandling::NotOurs => panic!("запись хопа {k} не найдена"),
            }
        }
        body
    }

    /// Прогоняет plaintext-туннельное сообщение через всех хопов в прямом
    /// порядке, как это делают они сами: каждый добавляет свой слой
    /// (`TransitTunnel::EncryptTunnelMsg`) и переставляет `tunnel_id`.
    fn wrap_as_hops(tunnel: &InboundTunnel, plain: &TunnelDataBody) -> TunnelDataBody {
        let hops = tunnel.config().hops();
        let mut current = plain.clone();
        for (k, hop) in hops.iter().enumerate() {
            let layer = TunnelEncryption::new(&hop.layer_key, &hop.iv_key);
            current = layer.encrypt_tunnel_data(&current).unwrap();
            current.tunnel_id = if k + 1 < hops.len() {
                hops[k + 1].tunnel_id
            } else {
                hop.next_tunnel_id
            };
        }
        current
    }

    /// `Delivery::Local`, один нефрагментированный I2NP.
    fn local_payload(i2np: &[u8]) -> Vec<u8> {
        let mut payload = vec![0u8];
        payload.extend_from_slice(&u16::try_from(i2np.len()).unwrap().to_be_bytes());
        payload.extend_from_slice(i2np);
        payload
    }

    fn empty_body(tunnel_id: u32) -> TunnelDataBody {
        TunnelDataBody {
            tunnel_id,
            iv: [0u8; TUNNEL_DATA_IV_SIZE],
            encrypted: Box::new([0u8; TUNNEL_DATA_ENCRYPTED_SIZE]),
        }
    }

    #[test]
    fn build_and_decrypt_all_layers() {
        let (mut tunnel, keys) = build_tunnel(3);
        let mut rng = StdRng::seed_from_u64(2);
        let built = tunnel
            .build(REPLY_MSG_ID, REQUEST_MINUTES, &mut rng)
            .unwrap();
        assert!(tunnel.is_built());
        assert!(!tunnel.is_established());
        // inbound: gateway — первый хоп, принимать будем на next_tunnel_id
        // последнего.
        assert_eq!(tunnel.config().next_ident_hash(), &hop_idents(3)[0]);
        assert_eq!(
            tunnel.tunnel_id(),
            tunnel.config().last_hop().next_tunnel_id
        );

        let mut parts = participations(keys);
        let mut reply = run_build(&built, &tunnel, &mut parts);
        let result = tunnel.process_reply(&mut reply).unwrap();
        assert!(result.is_established());
        assert!(tunnel.is_established());

        let i2np = I2npMessage::new(I2npMessageType::Data, vec![4, 5, 6])
            .to_buffer()
            .unwrap();
        let plain = build_plain_tunnel_message(&local_payload(&i2np), &mut rng).unwrap();

        let wire = wrap_as_hops(&tunnel, &plain);
        assert_eq!(wire.tunnel_id, tunnel.tunnel_id());

        // Без снятия слоёв контрольная сумма не сходится.
        assert!(parse_tunnel_message(&wire).is_err());

        let parsed = tunnel.decrypt_and_parse(&wire).unwrap();
        assert!(parsed.error.is_none(), "{:?}", parsed.error);
        assert_eq!(parsed.fragments.len(), 1);
        match &parsed.fragments[0].kind {
            FragmentKind::First {
                delivery: Delivery::Local,
                msg_id: None,
            } => {}
            other => panic!("ожидалась локальная доставка, получено {other:?}"),
        }
        assert_eq!(parsed.fragments[0].data, i2np);
    }

    #[test]
    fn four_hop_inbound_uses_five_records() {
        let (mut tunnel, _keys) = build_tunnel(4);
        let mut rng = StdRng::seed_from_u64(5);
        let built = tunnel
            .build(REPLY_MSG_ID, REQUEST_MINUTES, &mut rng)
            .unwrap();
        // Класс `hops + 1`: 4 real-хопа + создатель как phony -> 5 записей.
        assert_eq!(built.body.records.len(), 5);
    }

    #[test]
    fn wrong_tunnel_id_and_unbuilt_tunnel_are_rejected() {
        let (mut tunnel, keys) = build_tunnel(2);
        let mut rng = StdRng::seed_from_u64(6);

        let body = empty_body(tunnel.tunnel_id());
        assert!(tunnel.decrypt(&body).is_err(), "до build ключей нет");

        let built = tunnel
            .build(REPLY_MSG_ID, REQUEST_MINUTES, &mut rng)
            .unwrap();
        let mut parts = participations(keys);
        let mut reply = run_build(&built, &tunnel, &mut parts);
        assert!(tunnel.process_reply(&mut reply).unwrap().is_established());

        let foreign = empty_body(tunnel.tunnel_id().wrapping_add(1));
        assert!(tunnel.decrypt(&foreign).is_err(), "чужой tunnel_id");
    }

    #[test]
    fn rejection_leaves_tunnel_unestablished() {
        let (mut tunnel, keys) = build_tunnel(2);
        let mut rng = StdRng::seed_from_u64(7);
        let built = tunnel
            .build(REPLY_MSG_ID, REQUEST_MINUTES, &mut rng)
            .unwrap();
        let mut parts = participations(keys);
        parts[1].set_max_tunnels(0);

        let mut reply = run_build(&built, &tunnel, &mut parts);
        let result = tunnel.process_reply(&mut reply).unwrap();
        assert!(!result.is_established());
        assert!(!tunnel.is_established());
    }
}
