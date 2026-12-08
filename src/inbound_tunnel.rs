//! Входящий туннель на стороне создателя: построение и снятие слоёв с
//! пришедшего `TunnelData`.
//!
//! Соответствует `InboundTunnel` + `Tunnel::Build`/`Tunnel::EncryptTunnelMsg`
//! в i2pd (`Tunnel.cpp:294-311,238-247`). Модуль связывает готовые
//! примитивы:
//!
//! 1. [`crate::build_short_tunnel_request`] собирает `ShortTunnelBuild`
//!    (для inbound с числом хопов меньше 8 добавляется phony-запись) и
//!    выводит ключи слоёв, записывая их в [`TunnelConfig`];
//! 2. [`Self::decrypt`] снимает **все** слои — так же, как
//!    `Tunnel::EncryptTunnelMsg`: `Decrypt` по хопам от последнего к
//!    первому;
//! 3. [`Self::process_reply`] разбирает пришедшее обратно тело
//!    `ShortTunnelBuild` через [`crate::process_short_build_reply`]:
//!    у inbound-туннеля последний настоящий хоп не помечен endpoint'ом
//!    (он пересылает запрос создателю напрямую,
//!    `TransitTunnel.cpp:496-502`), поэтому ответ приходит тем же типом
//!    сообщения, а не `ShortTunnelBuildReply`.
//!
//! ## Кто в каком направлении шифрует
//!
//! В I2P хопы **добавляют** по слою: входной gateway заворачивает
//! локальное сообщение своим слоем (`TransitTunnelGateway` →
//! [`crate::tunnel_layer::TunnelEncryption::encrypt`]), транзитные хопы
//! делают то же самое (`TransitTunnelParticipant::HandleTunnelDataMsg`), и
//! последний хоп отдаёт пакет нам. Поэтому создатель inbound-туннеля
//! (он же endpoint) снимает ровно `num_hops` слоёв — тем же проходом, что
//! `Tunnel::EncryptTunnelMsg` у i2pd. У исходящего туннеля наоборот:
//! создатель **накладывает** слои (тем же `Decrypt`-проходом), а хопы
//! снимают.
//!
//! ## Чего здесь нет
//!
//! - выбора хопов и пула (`TunnelPool` в i2pd) и выдачи leases;
//! - `TunnelGateway`-стороны (клиентские I2NP в gateway входящего
//!   туннеля приходят типом `TunnelGateway`, а не `TunnelData`);
//! - сборки фрагментов до I2NP-сообщений — для этого вызывающему нужен
//!   [`crate::tunnel_reassembly::FragmentReassembler`];
//! - `TunnelTest` и пересоздания.

use rand::Rng;

use crate::error::{I2PError, Result};
use crate::tag::IdentHash;
use crate::tunnel_build_crypto::HopCrypto;
use crate::tunnel_build_message::{
    BuildReplyResult, ShortBuildRequest, build_short_tunnel_request, process_short_build_reply,
};
use crate::tunnel_config::TunnelConfig;
use crate::tunnel_fragments::{ParsedTunnelMessage, parse_tunnel_message};
use crate::tunnel_layer::TunnelLayerChain;
use crate::tunnel_messages::TunnelDataBody;

/// Входящий туннель: конфигурация хопов плюс цепочка снятия слоёв.
#[derive(Debug)]
pub struct InboundTunnel {
    config: TunnelConfig,
    hop_publics: Vec<[u8; 32]>,
    creator: IdentHash,
    built: Option<Vec<HopCrypto>>,
    chain: Option<TunnelLayerChain>,
    /// Ответы хопов после успешного разбора (для диагностики).
    reply: Option<BuildReplyResult>,
}

impl InboundTunnel {
    /// Создаёт туннель из готовой inbound-конфигурации.
    ///
    /// `hop_publics` — статические X25519-ключи хопов в порядке
    /// [`TunnelConfig::hops`] (из их `RouterInfo`). `creator` нужен как
    /// `reply_msg_id` последнего хопа при построении.
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`], если конфигурация не inbound или число
    /// ключей не совпадает с числом хопов.
    pub fn new(
        config: TunnelConfig,
        hop_publics: Vec<[u8; 32]>,
        creator: IdentHash,
    ) -> Result<Self> {
        if hop_publics.len() != config.num_hops() {
            return Err(I2PError::Malformed(
                "inbound tunnel: wrong number of hop public keys",
            ));
        }
        if !config.is_inbound() {
            return Err(I2PError::Malformed("inbound tunnel: config is outbound"));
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

    /// ID, на котором последний хоп отдаёт пакет нам (`next_tunnel_id`
    /// последнего хопа).
    ///
    /// В `LeaseSet` публикуется не он, а
    /// [`TunnelConfig::first_hop_tunnel_id`] вместе с ident'ом gateway.
    #[must_use]
    pub fn tunnel_id(&self) -> u32 {
        self.config.tunnel_id()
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
            "inbound tunnel: build has not been called",
        ))?;
        let result = process_short_build_reply(body, hops)?;
        self.reply = Some(result.clone());
        Ok(result)
    }

    /// Снимает все слои с пришедшего `TunnelData`.
    ///
    /// Соответствует `InboundTunnel::HandleTunnelDataMsg` →
    /// `Tunnel::EncryptTunnelMsg` (`Tunnel.cpp:294-311,238-247`): хопы
    /// добавили по слою, мы снимаем все.
    ///
    /// `tunnel_id` проверяется по [`Self::tunnel_id`] — в i2pd это делает
    /// диспетчер `Tunnels::PostI2NPMsg` перед вызовом
    /// `HandleTunnelDataMsg`.
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`], если [`Self::build`] не вызывался или
    /// `tunnel_id` чужой; ошибки [`TunnelLayerChain::decrypt_tunnel_data`].
    pub fn decrypt(&self, msg: &TunnelDataBody) -> Result<TunnelDataBody> {
        let chain = self.chain.as_ref().ok_or(I2PError::Malformed(
            "inbound tunnel: build has not been called",
        ))?;
        if msg.tunnel_id != self.tunnel_id() {
            return Err(I2PError::Malformed(
                "inbound tunnel: TunnelData for another tunnel id",
            ));
        }
        chain.decrypt_tunnel_data(msg)
    }

    /// [`Self::decrypt`] плюс разбор туннельного сообщения (заголовки
    /// доставки и фрагменты).
    ///
    /// `Delivery::Local`-фрагменты содержат I2NP-сообщения целиком; для
    /// склейки фрагментированных сообщений нужен
    /// [`crate::tunnel_reassembly::FragmentReassembler`].
    ///
    /// # Errors
    ///
    /// Ошибки [`Self::decrypt`] и [`parse_tunnel_message`].
    pub fn decrypt_and_parse(&self, msg: &TunnelDataBody) -> Result<ParsedTunnelMessage> {
        parse_tunnel_message(&self.decrypt(msg)?)
    }
}
