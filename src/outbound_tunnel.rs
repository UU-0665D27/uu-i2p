//! Исходящий туннель на стороне создателя: построение и упаковка
//! `TunnelData`.
//!
//! Соответствует `OutboundTunnel` + `Tunnel::Build`/`Tunnel::EncryptTunnelMsg`
//! в i2pd (`Tunnel.cpp:45-137,222-231`). Модуль связывает уже готовые
//! примитивы:
//!
//! 1. [`crate::build_short_tunnel_request`] собирает `ShortTunnelBuild` и
//!    выводит ключи слоёв, записывая их в [`TunnelConfig`];
//! 2. [`Self::wrap`] кладёт I2NP-сообщение в tunnel-сообщение и
//!    накладывает слои **от последнего хопа к первому** — так первый
//!    хоп снимает свой слой первым (`Tunnel::EncryptTunnelMsg`);
//! 3. [`Self::process_reply`] разбирает `ShortTunnelBuildReply` через
//!    [`crate::process_short_build_reply`].
//!
//! ## Чего здесь нет
//!
//! - выбора хопов и пула туннелей (`TunnelPool` в i2pd);
//! - входящих туннелей (владелец расшифровывает цепочку сам,
//!   `InboundTunnel::HandleTunnelDataMsg`, `Tunnel.cpp:285-305`);
//! - проверки тестового сообщения (`TunnelTest`) и пересоздания;
//! - `TunnelGateway`-обёртки: [`Self::wrap`] отдаёт готовое `TunnelData`,
//!   а какой транспорт и какой хоп — решает вызывающий.

use rand::Rng;

use crate::error::{I2PError, Result};
use crate::i2np::I2npMessageType;
use crate::i2np_message::I2npMessage;
use crate::tag::IdentHash;
use crate::tunnel_build_crypto::HopCrypto;
use crate::tunnel_build_message::{
    BuildReplyResult, ShortBuildRequest, build_short_tunnel_request, process_short_build_reply,
};
use crate::tunnel_config::TunnelConfig;
use crate::tunnel_fragments::build_plain_tunnel_message;
use crate::tunnel_layer::TunnelLayerChain;
use crate::tunnel_messages::TunnelDataBody;

/// Исходящий туннель: конфигурация хопов плюс собранная цепочка слоёв.
#[derive(Debug)]
pub struct OutboundTunnel {
    config: TunnelConfig,
    hop_publics: Vec<[u8; 32]>,
    creator: IdentHash,
    built: Option<Vec<HopCrypto>>,
    chain: Option<TunnelLayerChain>,
    /// Ответы хопов после успешного разбора (для диагностики).
    reply: Option<BuildReplyResult>,
}

impl OutboundTunnel {
    /// Создаёт туннель из готовой конфигурации.
    ///
    /// `hop_publics` — статические X25519-ключи хопов в порядке
    /// [`TunnelConfig::hops`] (из их `RouterInfo`). `creator` нужен,
    /// чтобы выбрать `reply_msg_id` последнего хопа при построении.
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`], если число ключей не совпадает с числом
    /// хопов.
    pub fn new(
        config: TunnelConfig,
        hop_publics: Vec<[u8; 32]>,
        creator: IdentHash,
    ) -> Result<Self> {
        if hop_publics.len() != config.num_hops() {
            return Err(I2PError::Malformed(
                "outbound tunnel: wrong number of hop public keys",
            ));
        }
        if config.is_inbound() {
            return Err(I2PError::Malformed("outbound tunnel: config is inbound"));
        }
        Ok(Self {
            config,
            hop_publics,
            creator,
            built: None,
            chain: None,
            reply: None,
        })
    }

    /// Конфигурация хопов (с выведенными ключами после [`Self::build`]).
    #[must_use]
    pub const fn config(&self) -> &TunnelConfig {
        &self.config
    }

    /// Собран ли запрос на построение.
    #[must_use]
    pub const fn is_built(&self) -> bool {
        self.built.is_some()
    }

    /// Приняли ли туннель все хопы.
    #[must_use]
    pub fn is_established(&self) -> bool {
        self.reply
            .as_ref()
            .is_some_and(BuildReplyResult::is_established)
    }

    /// Ответы хопов, если ответ уже разобран.
    #[must_use]
    pub const fn reply(&self) -> Option<&BuildReplyResult> {
        self.reply.as_ref()
    }

    /// Первый хоп: кому отправлять `ShortTunnelBuild` и `TunnelData`.
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`] для пустой конфигурации (её не бывает:
    /// [`TunnelConfig`] непустой по построению).
    pub fn first_hop(&self) -> Result<&crate::tunnel_config::TunnelHopConfig> {
        self.config
            .hops()
            .first()
            .ok_or(I2PError::Malformed("outbound tunnel: no hops"))
    }

    /// Собирает `ShortTunnelBuild` и выводит ключи слоёв.
    ///
    /// `reply_msg_id` достаётся последнему хопу; остальные получают
    /// случайные ID (`Tunnel::Build`, `Tunnel.cpp:65-72`).
    ///
    /// # Errors
    ///
    /// Ошибки [`build_short_tunnel_request`] (ключи хопов, крипто).
    pub fn build(
        &mut self,
        reply_msg_id: u32,
        request_time_minutes: u32,
        rng: &mut impl Rng,
    ) -> Result<ShortBuildRequest> {
        let built = build_short_tunnel_request(
            &mut self.config,
            &self.hop_publics,
            &self.creator,
            reply_msg_id,
            request_time_minutes,
            rng,
        )?;
        self.chain = Some(TunnelLayerChain::from_config(&self.config)?);
        self.built = Some(built.hops.clone());
        self.reply = None;
        Ok(built)
    }

    /// Разбирает ответ и запоминает результат.
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`], если [`Self::build`] не вызывался, и
    /// ошибки [`process_short_build_reply`].
    pub fn process_reply(
        &mut self,
        body: &mut crate::short_tunnel_build::ShortTunnelBuildBody,
    ) -> Result<BuildReplyResult> {
        let hops = self.built.as_ref().ok_or(I2PError::Malformed(
            "outbound tunnel: build has not been called",
        ))?;
        let result = process_short_build_reply(body, hops)?;
        self.reply = Some(result.clone());
        Ok(result)
    }

    /// Кладёт I2NP-сообщение в `TunnelData` и накладывает все слои.
    ///
    /// `tunnel_id` — ID первого хопа (`TunnelData` уходит именно ему).
    /// Слои накладываются от последнего хопа к первому, как
    /// `Tunnel::EncryptTunnelMsg` (`Tunnel.cpp:222-231`).
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`], если [`Self::build`] не вызывался; ошибки
    /// [`build_plain_tunnel_message`] и [`TunnelLayerChain::decrypt_tunnel_data`].
    pub fn wrap(&self, i2np: &[u8], rng: &mut impl Rng) -> Result<TunnelDataBody> {
        let chain = self.chain.as_ref().ok_or(I2PError::Malformed(
            "outbound tunnel: build has not been called",
        ))?;
        // Один фрагмент с локальной доставкой: `flag=0`, 16-битная длина,
        // само I2NP-сообщение (`Delivery::Local`).
        let size = u16::try_from(i2np.len())
            .map_err(|_| I2PError::Malformed("outbound tunnel: I2NP message too large"))?;
        let mut payload = Vec::with_capacity(3 + i2np.len());
        payload.push(0);
        payload.extend_from_slice(&size.to_be_bytes());
        payload.extend_from_slice(i2np);
        let plain = build_plain_tunnel_message(&payload, rng)?;
        let mut wrapped = chain.decrypt_tunnel_data(&plain)?;
        wrapped.tunnel_id = self.first_hop()?.tunnel_id;
        Ok(wrapped)
    }

    /// `TunnelData`-сообщение для первого хопа.
    ///
    /// # Errors
    ///
    /// Как [`Self::wrap`].
    pub fn wrap_message(&self, i2np: &[u8], rng: &mut impl Rng) -> Result<I2npMessage> {
        let body = self.wrap(i2np, rng)?;
        Ok(I2npMessage::new(
            I2npMessageType::TunnelData,
            body.to_buffer(),
        ))
    }
}
