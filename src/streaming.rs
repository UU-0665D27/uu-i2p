//! `StreamingMessage` — пакет протокола I2P Streaming.
//!
//! Streaming — это TCP поверх I2NP: SYN/данные/ACK/CLOSE едут
//! обычными I2NP `Data`-сообщениями (type 20) внутри garlic-clove'ов.
//! Формат пакета — `libi2pd/Streaming.h:86-113`, поля читаются прямо
//! из `Packet::buf`.
//!
//! ## Wire-формат
//!
//! ```text
//!   offset  size  field
//!   ------  ----  -----
//!        0     4  sendStreamID      — id отправителя
//!        4     4  receiveStreamID   — id получателя
//!        8     4  seqn              — номер пакета
//!       12     4  ackThrough        — подтверждён «всё до» (включительно)
//!       16     1  nackCount         — сколько NACK'ов идёт следом
//!       17  4*n  nacks             — отсутствующие seqn'ы (BE u32)
//!    17+4n     1  resendDelay       — секунды до повтора
//!    18+4n     2  flags             — см. [`FLAG_SYNCHRONIZE`] и т.д.
//!    20+4n     2  optionSize        — длина options
//!    22+4n     ?  options
//!       ?     ?  payload
//! ```
//!
//! Все многобайтовые поля — big-endian.
//!
//! ## Обёртка I2NP `Data`
//!
//! Пакет едет не «как есть», а внутри gzip-контейнера, в заголовок
//! которого i2pd подмешивает порты (`Streaming.cpp:CreateDataMessage`):
//!
//! ```text
//!   payload[0..4]  — BE u32: длина gzip-контейнера
//!   payload[4..]   — gzip-контейнер, у которого перезаписаны байты:
//!                    [4..6]  fromPort (BE u16)
//!                    [6..8]  toPort   (BE u16)
//!                    [9]     protocol (6 = streaming)
//! ```
//!
//! `mtime` и `OS` в gzip-заголовке i2pd не проверяет, поэтому порты
//! спокойно живут на их месте. См. [`wrap_data_message`] /
//! [`unwrap_data_message`].

use crate::endian::{read_u16_be, read_u32_be, write_u16_be};
use crate::error::{I2PError, Result};
use crate::gzip;
use crate::identity::{IdentityEx, verify_signing_key};
use crate::signature::SigningKeyType;

/// Пакет открывает/подтверждает поток.
pub const FLAG_SYNCHRONIZE: u16 = 0x0001;
/// Закрыть поток после обработки пакета.
pub const FLAG_CLOSE: u16 = 0x0002;
/// Сбросить поток (аналог RST).
pub const FLAG_RESET: u16 = 0x0004;
/// В options лежит подпись отправителя.
pub const FLAG_SIGNATURE_INCLUDED: u16 = 0x0008;
/// Отправитель просит подпись.
pub const FLAG_SIGNATURE_REQUESTED: u16 = 0x0010;
/// В options лежит identity отправителя.
pub const FLAG_FROM_INCLUDED: u16 = 0x0020;
/// В options лежит запрошенная задержка ACK.
pub const FLAG_DELAY_REQUESTED: u16 = 0x0040;
/// В options лежит максимальный размер пакета.
pub const FLAG_MAX_PACKET_SIZE_INCLUDED: u16 = 0x0080;
/// Профиль «интерактивный» (используется для выбора MTU/окна).
pub const FLAG_PROFILE_INTERACTIVE: u16 = 0x0100;
/// Эхо-пакет (ping/pong).
pub const FLAG_ECHO: u16 = 0x0200;
/// Не подтверждать пакет.
pub const FLAG_NO_ACK: u16 = 0x0400;
/// В options лежит offline-подпись.
pub const FLAG_OFFLINE_SIGNATURE: u16 = 0x0800;

/// `PROTOCOL_TYPE_STREAMING` из `I2CP` — байт протокола в `Data`.
pub const PROTOCOL_TYPE_STREAMING: u8 = 6;
/// `PROTOCOL_TYPE_DATAGRAM` (repliable datagrams) — `Destination.h:41`.
pub const PROTOCOL_TYPE_DATAGRAM: u8 = 17;
/// `PROTOCOL_TYPE_RAW` (raw datagrams) — `Destination.h:42`.
pub const PROTOCOL_TYPE_RAW: u8 = 18;
/// `PROTOCOL_TYPE_DATAGRAM2` — `Destination.h:43`.
pub const PROTOCOL_TYPE_DATAGRAM2: u8 = 19;
/// `PROTOCOL_TYPE_DATAGRAM3` — `Destination.h:44`.
pub const PROTOCOL_TYPE_DATAGRAM3: u8 = 20;

/// Минимальный размер пакета: поля до `nackCount` включительно.
const MIN_PACKET_LEN: usize = 17;

/// Заголовок I2NP `Data` до полезной нагрузки (порты и протокол).
const DATA_HEADER_LEN: usize = 10;

/// Разобранный streaming-пакет.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamingPacket {
    /// Id потока отправителя.
    pub send_stream_id: u32,
    /// Id потока получателя.
    pub receive_stream_id: u32,
    /// Номер этого пакета в потоке.
    pub seqn: u32,
    /// «Всё до этого номера включительно получено».
    pub ack_through: u32,
    /// Номера, которых не хватает (максимум 255).
    pub nacks: Vec<u32>,
    /// Через сколько секунд повторять, если ACK не придёт.
    pub resend_delay: u8,
    /// Битовая маска `FLAG_*`.
    pub flags: u16,
    /// Данные опций (identity, подпись, задержка…).
    pub options: Vec<u8>,
    /// Полезная нагрузка (для SYN/SYNACK обычно пусто).
    pub payload: Vec<u8>,
}

impl StreamingPacket {
    /// Пустой пакет для потока `send_stream_id` → `receive_stream_id`.
    #[must_use]
    pub const fn new(send_stream_id: u32, receive_stream_id: u32) -> Self {
        Self {
            send_stream_id,
            receive_stream_id,
            seqn: 0,
            ack_through: 0,
            nacks: Vec::new(),
            resend_delay: 0,
            flags: 0,
            options: Vec::new(),
            payload: Vec::new(),
        }
    }

    /// SYN или SYNACK?
    #[must_use]
    pub const fn is_syn(&self) -> bool {
        self.flags & FLAG_SYNCHRONIZE != 0
    }

    /// Закрытие потока?
    #[must_use]
    pub const fn is_close(&self) -> bool {
        self.flags & FLAG_CLOSE != 0
    }

    /// Сброс потока?
    #[must_use]
    pub const fn is_reset(&self) -> bool {
        self.flags & FLAG_RESET != 0
    }

    /// Есть ли identity отправителя в опциях?
    #[must_use]
    pub const fn has_from(&self) -> bool {
        self.flags & FLAG_FROM_INCLUDED != 0
    }

    /// Собирает пакет в wire-формат.
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`], если NACK'ов больше 255.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let nack_count = u8::try_from(self.nacks.len())
            .map_err(|_| I2PError::Malformed("streaming: more than 255 NACKs"))?;
        let option_size = u16::try_from(self.options.len())
            .map_err(|_| I2PError::Malformed("streaming: options too long"))?;

        let mut out = Vec::with_capacity(
            MIN_PACKET_LEN + self.nacks.len() * 4 + self.options.len() + self.payload.len(),
        );
        out.extend_from_slice(&self.send_stream_id.to_be_bytes());
        out.extend_from_slice(&self.receive_stream_id.to_be_bytes());
        out.extend_from_slice(&self.seqn.to_be_bytes());
        out.extend_from_slice(&self.ack_through.to_be_bytes());
        out.push(nack_count);
        for nack in &self.nacks {
            out.extend_from_slice(&nack.to_be_bytes());
        }
        out.push(self.resend_delay);
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.extend_from_slice(&option_size.to_be_bytes());
        out.extend_from_slice(&self.options);
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Разбирает пакет.
    ///
    /// Возвращает пакет и число занятых байт (payload дочитывается
    /// до конца буфера — длина пакета определяется контекстом, как
    /// в `Packet::len` у i2pd).
    ///
    /// # Errors
    ///
    /// [`I2PError::InvalidLength`], если буфер короче заголовка или
    /// заявленных NACK'ов/options.
    pub fn from_buffer(buf: &[u8]) -> Result<(Self, usize)> {
        if buf.len() < MIN_PACKET_LEN {
            return Err(I2PError::InvalidLength {
                expected: MIN_PACKET_LEN,
                got: buf.len(),
            });
        }
        let send_stream_id = read_u32_be(&buf[0..4]);
        let receive_stream_id = read_u32_be(&buf[4..8]);
        let seqn = read_u32_be(&buf[8..12]);
        let ack_through = read_u32_be(&buf[12..16]);
        let nack_count = usize::from(buf[16]);

        let nacks_end = MIN_PACKET_LEN
            .checked_add(nack_count * 4)
            .ok_or(I2PError::Malformed("streaming: NACK count overflow"))?;
        // + resendDelay(1) + flags(2) + optionSize(2)
        let options_len_at = nacks_end
            .checked_add(5)
            .ok_or(I2PError::Malformed("streaming: header overflow"))?;
        if buf.len() < options_len_at {
            return Err(I2PError::InvalidLength {
                expected: options_len_at,
                got: buf.len(),
            });
        }
        let mut nacks = Vec::with_capacity(nack_count);
        for i in 0..nack_count {
            let at = MIN_PACKET_LEN + i * 4;
            nacks.push(read_u32_be(&buf[at..at + 4]));
        }
        let resend_delay = buf[nacks_end];
        let flags = read_u16_be(&buf[nacks_end + 1..nacks_end + 3]);
        let option_size = usize::from(read_u16_be(&buf[nacks_end + 3..nacks_end + 5]));
        let options_end = options_len_at
            .checked_add(option_size)
            .ok_or(I2PError::Malformed("streaming: option size overflow"))?;
        if buf.len() < options_end {
            return Err(I2PError::InvalidLength {
                expected: options_end,
                got: buf.len(),
            });
        }
        Ok((
            Self {
                send_stream_id,
                receive_stream_id,
                seqn,
                ack_through,
                nacks,
                resend_delay,
                flags,
                options: buf[options_len_at..options_end].to_vec(),
                payload: buf[options_end..].to_vec(),
            },
            buf.len(),
        ))
    }
}

/// Верификатор transient-ключа из offline-подписи.
///
/// В i2pd это `std::shared_ptr<i2p::crypto::Verifier>`, который создаёт
/// `ProcessOfflineSignature` (`LeaseSet.h:204-220`) и который проверяет
/// подпись самого streaming-пакета вместо identity destination'а.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransientVerifier {
    key_type: SigningKeyType,
    public_key: Vec<u8>,
}

impl TransientVerifier {
    const fn new(key_type: SigningKeyType, public_key: Vec<u8>) -> Self {
        Self {
            key_type,
            public_key,
        }
    }
    /// Тип ключа offline-подписи.
    #[must_use]
    pub const fn key_type(&self) -> SigningKeyType {
        self.key_type
    }

    /// Публичный ключ transient-подписи.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Длина публичного ключа.
    #[must_use]
    pub const fn public_key_len(&self) -> usize {
        self.public_key.len()
    }

    /// Длина подписи этого типа.
    ///
    /// # Errors
    ///
    /// [`I2PError::Unsupported`], если тип подписи не описан.
    pub fn signature_len(&self) -> Result<usize> {
        self.key_type.signature_len().ok_or(I2PError::Unsupported(
            "streaming: unsupported transient signing key type",
        ))
    }

    /// Проверяет подпись пакета transient-ключом.
    ///
    /// # Errors
    ///
    /// См. [`verify_signing_key`].
    pub fn verify(&self, msg: &[u8], signature: &[u8]) -> Result<()> {
        verify_signing_key(self.key_type, &self.public_key, msg, signature)
    }
}

/// Результат [`process_options`] — то, что `Stream::ProcessOptions`
/// сохраняет в состоянии потока.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessedOptions {
    /// Identity из `FROM` (или уже известная удалённая identity).
    pub identity: Option<IdentityEx>,
    /// Transient-верификатор из `OFFLINE_SIGNATURE`.
    pub transient: Option<TransientVerifier>,
    /// `MAX_PACKET_SIZE_INCLUDED` (i2pd только логирует значение).
    pub max_packet_size: Option<u16>,
    /// `DELAY_REQUESTED` (i2pd использует для RTT/ACK, у нас — видимость).
    pub delay_requested: Option<u16>,
    /// Запрошен немедленный ACK (`delay_requested == 0`).
    pub immediate_ack: bool,
}

/// Разбирает и проверяет options streaming-пакета.
///
/// Повторяет `Stream::ProcessOptions` из `Streaming.cpp:470-730`:
///
/// 1. `DELAY_REQUESTED` — 2 байта (0 = немедленный ACK);
/// 2. `FROM_INCLUDED` — identity destination'а; если она уже известна,
///    i2pd её не разбирает, а только пропускает `full_len` байт
///    (не сверяя содержимое — так и у нас); RSA отвергается;
/// 3. `MAX_PACKET_SIZE_INCLUDED` — 2 байта;
/// 4. `CLOSE`/`RESET` сбрасывают «пакет уже проверен ratchet-сессией»;
/// 5. `OFFLINE_SIGNATURE` — transient-ключ и его подпись у identity
///    (срок действия проверяется по `now_s`);
/// 6. `SIGNATURE_INCLUDED` — подпись пакета поверх всего wire-буфера,
///    у которого байты подписи обнулены (как `memset` в i2pd); если
///    пакет уже «проверен» ratchet-сессией, подпись только пропускается;
/// 7. если ни FROM, ни ratchet, ни подпись не дали проверки —
///    «Missing signature» и пакет отбрасывается.
///
/// `packet->from` (ratchet-сессия) в нашем стеке всегда `None`, поэтому
/// сверка статического ключа с `LeaseSet` и `m_DontSign` для ratchets
/// здесь недостижимы — это отмечено в `Stream`.
///
/// Особенность i2pd: подпись проверяется по `packet->len`, а не по
/// границе options, поэтому «подпись», залезшая в payload, тоже
/// проверяется и принимается (если сходится). Это повторено.
///
/// # Errors
///
/// [`I2PError::Malformed`] на любой проверке, которая в i2pd приводит к
/// `ProcessOptions == false` (пакет отбрасывается, поток
/// терминируется), и [`I2PError::Unsupported`] для типов подписи,
/// которых у нас нет.
pub fn process_options(
    packet: &StreamingPacket,
    remote_identity: Option<&IdentityEx>,
    transient: Option<&TransientVerifier>,
    now_s: u64,
) -> Result<ProcessedOptions> {
    if packet.flags == 0 {
        return Ok(ProcessedOptions::default());
    }
    let options = packet.options.as_slice();
    let mut offset = 0usize;
    let mut result = ProcessedOptions::default();
    // i2pd: пакет считается проверенным, пока не встретился FROM или
    // CLOSE/RESET без ratchet-сессии.
    let mut verified = true;

    if packet.flags & FLAG_DELAY_REQUESTED != 0 {
        if options.len().saturating_sub(offset) < 2 {
            return Err(I2PError::Malformed(
                "streaming: options too short for requested delay",
            ));
        }
        let delay = read_u16_be(&options[offset..offset + 2]);
        result.delay_requested = Some(delay);
        result.immediate_ack = delay == 0;
        offset += 2;
    }

    if packet.flags & FLAG_FROM_INCLUDED != 0 {
        verified = false;
        let identity = if let Some(known) = remote_identity {
            known.clone()
        } else {
            IdentityEx::from_buffer(&options[offset..])
                .map_err(|_| I2PError::Malformed("streaming: invalid FROM identity"))?
        };
        if identity.full_len() > options.len().saturating_sub(offset) {
            return Err(I2PError::Malformed(
                "streaming: options too short for FROM identity",
            ));
        }
        if identity.is_rsa() {
            return Err(I2PError::Malformed(
                "streaming: incoming stream from RSA destination",
            ));
        }
        offset += identity.full_len();
        // `packet->from` == None: ratchet-сессии нет, статический ключ с
        // LeaseSet не сверяем; verified остаётся false — нужна подпись.
        result.identity = Some(identity);
    }

    if packet.flags & FLAG_MAX_PACKET_SIZE_INCLUDED != 0 {
        if options.len().saturating_sub(offset) < 2 {
            return Err(I2PError::Malformed(
                "streaming: options too short for max packet size",
            ));
        }
        result.max_packet_size = Some(read_u16_be(&options[offset..offset + 2]));
        offset += 2;
    }

    if packet.flags & (FLAG_CLOSE | FLAG_RESET) != 0 {
        // i2pd переводит verified в true только при `packet->from` и
        // совпадении статического ключа с LeaseSet. У нас ratchets нет.
        verified = false;
    }

    if packet.flags & FLAG_OFFLINE_SIGNATURE != 0 {
        apply_offline_signature(
            options,
            &mut offset,
            &mut result,
            remote_identity,
            transient,
            verified,
            now_s,
        )?;
    }

    if packet.flags & FLAG_SIGNATURE_INCLUDED != 0 {
        verify_packet_signature(
            packet,
            offset,
            &result,
            remote_identity,
            transient,
            &mut verified,
        )?;
    }

    if !verified {
        return Err(I2PError::Malformed("streaming: missing signature"));
    }
    Ok(result)
}

/// Шаг `OFFLINE_SIGNATURE` из [`process_options`].
fn apply_offline_signature(
    options: &[u8],
    offset: &mut usize,
    result: &mut ProcessedOptions,
    remote_identity: Option<&IdentityEx>,
    transient: Option<&TransientVerifier>,
    verified: bool,
    now_s: u64,
) -> Result<()> {
    let identity = result
        .identity
        .as_ref()
        .or(remote_identity)
        .ok_or(I2PError::Malformed(
            "streaming: offline signature without identity",
        ))?;
    let signature_len = identity.signature_len()?;
    if verified {
        // Пакет уже проверен ratchet-сессией — offline-подпись
        // только пропускаем.
        let key_type = offline_key_type(options, *offset)?;
        let key_len = key_type.public_key_len().ok_or(I2PError::Malformed(
            "streaming: unsupported offline signature key type",
        ))?;
        skip_offline_signature(options, *offset, key_len, signature_len)?;
        *offset += 6 + key_len + signature_len;
    } else if let Some(known) = transient {
        skip_offline_signature(options, *offset, known.public_key_len(), signature_len)?;
        *offset += 6 + known.public_key_len() + signature_len;
        result.transient = Some(known.clone());
    } else {
        let Some((parsed, new_offset)) =
            parse_offline_signature(identity, options, *offset, now_s)?
        else {
            return Err(I2PError::Malformed("streaming: offline signature failed"));
        };
        result.transient = Some(parsed);
        *offset = new_offset;
    }
    Ok(())
}

/// Проверяет, что в options хватает `6 + key_len + signature_len` байт
/// offline-подписи, и возвращает ошибку так же, как i2pd отбрасывает
/// пакет.
fn skip_offline_signature(
    options: &[u8],
    offset: usize,
    key_len: usize,
    signature_len: usize,
) -> Result<()> {
    let need = 6usize
        .checked_add(key_len)
        .and_then(|n| n.checked_add(signature_len))
        .ok_or(I2PError::Malformed(
            "streaming: offline signature length overflow",
        ))?;
    if options.len().saturating_sub(offset) < need {
        return Err(I2PError::Malformed(
            "streaming: options too short for offline signature",
        ));
    }
    Ok(())
}

/// Шаг `SIGNATURE_INCLUDED` из [`process_options`].
///
/// Подпись проверяется по всему wire-буферу с обнулёнными байтами
/// подписи (`Streaming.cpp:600-720`), а не только по options.
fn verify_packet_signature(
    packet: &StreamingPacket,
    offset: usize,
    result: &ProcessedOptions,
    remote_identity: Option<&IdentityEx>,
    transient: Option<&TransientVerifier>,
    verified: &mut bool,
) -> Result<()> {
    let effective_transient = result.transient.as_ref().or(transient);
    let identity = result.identity.as_ref().or(remote_identity);
    if effective_transient.is_none() && identity.is_none() {
        return Err(I2PError::Malformed(
            "streaming: signature included without remote identity",
        ));
    }
    let signature_len = if let Some(transient) = effective_transient {
        transient.signature_len()?
    } else {
        identity
            .ok_or(I2PError::Malformed(
                "streaming: signature included without remote identity",
            ))?
            .signature_len()?
    };

    let bytes = packet.to_bytes()?;
    let options_start = bytes
        .len()
        .checked_sub(packet.options.len() + packet.payload.len())
        .ok_or(I2PError::Malformed("streaming: packet layout overflow"))?;
    let signature_at = options_start + offset;
    // i2pd проверяет по `packet->len`, а не по концу options.
    if signature_at > bytes.len() || signature_len > bytes.len() - signature_at {
        return Err(I2PError::Malformed(
            "streaming: signature does not fit packet",
        ));
    }
    if !*verified {
        let mut signed = bytes;
        let signature = signed[signature_at..signature_at + signature_len].to_vec();
        signed[signature_at..signature_at + signature_len].fill(0);
        if let Some(transient) = effective_transient {
            transient.verify(&signed, &signature)?;
        } else if let Some(identity) = identity {
            identity.verify(&signed, &signature)?;
        }
        *verified = true;
    }
    Ok(())
}

/// Тип ключа из заголовка offline-подписи (4 байта срока + 2 байта типа).
fn offline_key_type(options: &[u8], offset: usize) -> Result<SigningKeyType> {
    if options.len().saturating_sub(offset) < 6 {
        return Err(I2PError::Malformed(
            "streaming: options too short for offline signature",
        ));
    }
    SigningKeyType::from_u16(read_u16_be(&options[offset + 4..offset + 6]))
        .map_err(|_| I2PError::Malformed("streaming: unknown offline signature key type"))
}

/// Разбирает и проверяет offline-подпись, повторяя
/// `ProcessOfflineSignature` (`LeaseSet.h:204-220`).
///
/// Возвращает transient-верификатор и новый offset или `None`, если
/// i2pd вернул бы `nullptr` (срок истёк, не хватает байт, подпись не
/// сходится, неизвестный/RSA тип ключа).
fn parse_offline_signature(
    identity: &IdentityEx,
    options: &[u8],
    offset: usize,
    now_s: u64,
) -> Result<Option<(TransientVerifier, usize)>> {
    // i2pd: `if (offset + 6 >= len) return nullptr;`
    if options.len().saturating_sub(offset) < 7 {
        return Ok(None);
    }
    let signed_start = offset;
    let expires = u64::from(read_u32_be(&options[offset..offset + 4]));
    if expires < now_s {
        return Ok(None);
    }
    let Ok(key_type) = SigningKeyType::from_u16(read_u16_be(&options[offset + 4..offset + 6]))
    else {
        return Ok(None);
    };
    let Some(key_len) = key_type.public_key_len() else {
        return Ok(None);
    };
    if !matches!(
        key_type,
        SigningKeyType::EdDsaSha512Ed25519 | SigningKeyType::RedDsaSha512Ed25519
    ) {
        return Err(I2PError::Unsupported(
            "streaming: unsupported offline signature key type",
        ));
    }
    let mut cursor = offset + 6;
    // i2pd: `if (offset + keyLen >= len) return nullptr;`
    if options.len().saturating_sub(cursor) < key_len + 1 {
        return Ok(None);
    }
    let public_key = options[cursor..cursor + key_len].to_vec();
    cursor += key_len;
    let signature_len = identity.signature_len()?;
    // i2pd: `if (offset + verifier->GetSignatureLen() >= len) ...`
    if options.len().saturating_sub(cursor) < signature_len + 1 {
        return Ok(None);
    }
    let signed = &options[signed_start..signed_start + 6 + key_len];
    if identity
        .verify(signed, &options[cursor..cursor + signature_len])
        .is_err()
    {
        return Ok(None);
    }
    cursor += signature_len;
    Ok(Some((TransientVerifier::new(key_type, public_key), cursor)))
}

/// Собирает тело I2NP `Data` из готового streaming-пакета.
///
/// Порты пишутся в gzip-заголовок — так же, как
/// `StreamingDestination::CreateDataMessage` в i2pd
/// (`Streaming.cpp:2538-2564`).
///
/// # Errors
///
/// Ошибки [`crate::gzip::compress`] и [`I2PError::Malformed`], если
/// контейнер меньше 10 байт (не должно случаться).
pub fn wrap_data_message(packet: &[u8], from_port: u16, to_port: u16) -> Result<Vec<u8>> {
    wrap_data_message_protocol(packet, from_port, to_port, PROTOCOL_TYPE_STREAMING)
}

/// То же, что [`wrap_data_message`], но с явным байтом протокола.
///
/// i2pd пишет в gzip-заголовок `protocol`, переданный приложением:
/// `6` — streaming, `17`/`18`/`19`/`20` — datagram/raw
/// (`Destination.h:40-44`). Формат контейнера от протокола не
/// зависит, поэтому общая обёртка просто параметризована.
///
/// # Errors
///
/// Ошибки [`crate::gzip::compress`] и [`I2PError::Malformed`], если
/// контейнер меньше 10 байт (не должно случаться).
pub fn wrap_data_message_protocol(
    packet: &[u8],
    from_port: u16,
    to_port: u16,
    protocol: u8,
) -> Result<Vec<u8>> {
    let mut container = gzip::compress(packet)?;
    if container.len() < DATA_HEADER_LEN {
        return Err(I2PError::Malformed("streaming: gzip container too short"));
    }
    write_u16_be(&mut container[4..6], from_port);
    write_u16_be(&mut container[6..8], to_port);
    container[9] = protocol;

    let len = u32::try_from(container.len())
        .map_err(|_| I2PError::Malformed("streaming: container too long"))?;
    let mut out = Vec::with_capacity(4 + container.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&container);
    Ok(out)
}

/// Разобранное тело I2NP `Data`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataMessage {
    /// Порт отправителя.
    pub from_port: u16,
    /// Порт получателя.
    pub to_port: u16,
    /// Байт протокола (`6` — streaming, `17`/`18`/… — datagram/raw).
    pub protocol: u8,
    /// Разжатая полезная нагрузка (streaming-пакет).
    pub payload: Vec<u8>,
}

/// Разбирает тело I2NP `Data` — обратная операция к
/// [`wrap_data_message`].
///
/// # Errors
///
/// [`I2PError::InvalidLength`], если буфер короче 14 байт или
/// заявленной длины; [`I2PError::Malformed`], если gzip не разжался.
pub fn unwrap_data_message(buf: &[u8]) -> Result<DataMessage> {
    // 4 (длина) + 10 (порты/протокол) — тот же минимум, что в
    // `ClientDestination::HandleDataMessage` (`Destination.cpp:1264`).
    if buf.len() < 4 + DATA_HEADER_LEN {
        return Err(I2PError::InvalidLength {
            expected: 4 + DATA_HEADER_LEN,
            got: buf.len(),
        });
    }
    let len = usize::try_from(read_u32_be(&buf[..4]))
        .map_err(|_| I2PError::Malformed("streaming: data length overflow"))?;
    if len > buf.len() - 4 {
        return Err(I2PError::InvalidLength {
            expected: 4 + len,
            got: buf.len(),
        });
    }
    let container = &buf[4..4 + len];
    let from_port = read_u16_be(&container[4..6]);
    let to_port = read_u16_be(&container[6..8]);
    let protocol = container[9];
    let payload = gzip::decompress(container)?;
    Ok(DataMessage {
        from_port,
        to_port,
        protocol,
        payload,
    })
}
