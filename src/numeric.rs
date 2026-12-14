//! Проверяемые числовые конверсии.
//!
//! C++-код i2pd постоянно кладёт числа в типы уже/уже, чем источник:
//! `uint16_t mtu = GetMTU()` (там `int`), `uint8_t num = leases.size()`,
//! `htobe32(endDate / 1000)` (там `uint64_t`), `size_t` из отрицательного
//! `int`. По стандарту часть таких преобразований — UB, часть —
//! implementation-defined; на практике они усекают значение или меняют
//! знак, и именно на таких входах ломается i2pd.
//!
//! Наш Rust не должен повторять это молча: `as`, `unwrap_or(MAX)` и
//! `saturating_*` прячут проблему от фаззера. Вместо них — [`narrow`] /
//! [`narrow_usize`], которые возвращают [`I2PError::NumericRange`] и тем
//! самым отдают решение вызывающему (и фаззинг-цели).
//!
//! # Метки мест конверсии
//!
//! Часть вызовов намеренно игнорирует ошибку (`if let Ok(..) = ...`,
//! `let Ok(x) = ... else { return }`). Без метки новая находка в таком
//! месте неотличима от уже известной, и фаззинг её «не замечает».
//! Поэтому у ошибки есть числовая метка [`NumericRangeTag`] с реестром
//! [`tags`]: `id` стабилен, `what` берётся из реестра, а фаззинг-цель
//! может пускать известные `id` и падать на новых.
//!
//! Правило записано в `AGENTS.md`, раздел «Требования к тестируемости».

use std::fmt;

use crate::error::{I2PError, Result};

/// Метка места числовой конверсии.
///
/// Числовой `id` стабилен: он не меняется и не переиспользуется, чтобы
/// тесты и фаззинг-цели отличали уже известную находку от новой, не
/// разбирая человекочитаемый `what`. Реестр — [`tags`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NumericRangeTag {
    id: u64,
    what: &'static str,
}

impl NumericRangeTag {
    /// Метка для тестов и фаззеров; в реестр [`tags`] не входит.
    pub const AD_HOC: Self = Self::new(0, "ad hoc");

    /// Создаёт метку. `id` выдаётся один раз: см. [`tags`].
    #[must_use]
    pub const fn new(id: u64, what: &'static str) -> Self {
        Self { id, what }
    }

    /// Числовой идентификатор места конверсии.
    #[must_use]
    pub const fn id(self) -> u64 {
        self.id
    }

    /// Человекочитаемое описание места конверсии.
    #[must_use]
    pub const fn what(self) -> &'static str {
        self.what
    }
}

impl fmt::Display for NumericRangeTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{} {}", self.id, self.what)
    }
}

/// Реестр меток [`NumericRangeTag`].
///
/// `id` стабилен: новое место конверсии получает следующий свободный
/// номер и добавляется в [`ALL`]; старые номера не меняются и не
/// переиспользуются.
pub mod tags {
    use super::NumericRangeTag;

    /// `Lease::to_buffer_ls2`: `end_date_ms / 1000` → `u32`
    /// (`Lease.cpp:115`, `lease.rs`).
    pub const LEASE_END_DATE_SECONDS: NumericRangeTag =
        NumericRangeTag::new(1, "lease: end date seconds");

    /// `LeaseSet2`: `published + expires` → `u32` (`LeaseSet.cpp:338`,
    /// запись 48 в `notes/i2pd-bugs.md`).
    pub const LEASESET2_PUBLISHED_PLUS_EXPIRES: NumericRangeTag =
        NumericRangeTag::new(2, "leaseset2: published + expires");

    /// I2NP-заголовок: срок жизни в секундах (`i2np_message.rs`).
    pub const I2NP_EXPIRATION_SECONDS: NumericRangeTag =
        NumericRangeTag::new(3, "i2np: expiration seconds");

    /// Garlic-clove: срок жизни в секундах (`garlic_block.rs`).
    pub const GARLIC_CLOVE_EXPIRATION_SECONDS: NumericRangeTag =
        NumericRangeTag::new(4, "garlic clove: expiration seconds");

    /// Garlic-clove: длина вложенного I2NP-сообщения → `u16`
    /// (`garlic_block.rs`).
    pub const GARLIC_CLOVE_I2NP_PAYLOAD_SIZE: NumericRangeTag =
        NumericRangeTag::new(5, "garlic clove: i2np payload size");

    /// `ShortTunnelBuild`: число записей → `u8` (`short_tunnel_build.rs`).
    pub const SHORT_TUNNEL_BUILD_RECORDS_COUNT: NumericRangeTag =
        NumericRangeTag::new(6, "short tunnel build: records count");

    /// `VariableTunnelBuild`: число записей → `u8`
    /// (`variable_tunnel_build.rs`).
    pub const VARIABLE_TUNNEL_BUILD_RECORDS_COUNT: NumericRangeTag =
        NumericRangeTag::new(7, "variable tunnel build: records count");

    /// `TunnelGateway`: размер первого фрагмента → `u16`
    /// (`tunnel_gateway.rs`).
    pub const TUNNEL_GATEWAY_FIRST_FRAGMENT_SIZE: NumericRangeTag =
        NumericRangeTag::new(8, "tunnel gateway: first fragment size");

    /// `TunnelGateway`: размер продолжения фрагмента → `u16`
    /// (`tunnel_gateway.rs`).
    pub const TUNNEL_GATEWAY_FOLLOW_ON_FRAGMENT_SIZE: NumericRangeTag =
        NumericRangeTag::new(9, "tunnel gateway: follow-on fragment size");

    /// Garlic для роутера: срок жизни в секундах (`router_context.rs`).
    pub const ROUTER_GARLIC_EXPIRATION_SECONDS: NumericRangeTag =
        NumericRangeTag::new(10, "router garlic: expiration seconds");

    /// Garlic для роутера: `DateTime`-блок → `u32`
    /// (`router_context.rs`).
    pub const ROUTER_GARLIC_DATETIME: NumericRangeTag =
        NumericRangeTag::new(11, "router garlic: datetime");

    /// `TunnelTest`: размер payload → `u16` (`router_context.rs`).
    pub const TUNNEL_TEST_PAYLOAD_SIZE: NumericRangeTag =
        NumericRangeTag::new(12, "tunnel test: payload size");

    /// `TunnelTest`: срок жизни clove в секундах (`router_context.rs`).
    pub const TUNNEL_TEST_CLOVE_EXPIRATION_SECONDS: NumericRangeTag =
        NumericRangeTag::new(13, "tunnel test clove: expiration seconds");

    /// Streaming: `mtu` → `u16` (`stream.rs`, `router_context.rs`).
    pub const STREAM_MTU: NumericRangeTag = NumericRangeTag::new(14, "stream: mtu");

    /// Streaming: `rto_ms / 1000` → `u8` (`stream.rs`,
    /// `router_context.rs`).
    pub const STREAM_RESEND_DELAY_SECONDS: NumericRangeTag =
        NumericRangeTag::new(15, "stream: resend delay seconds");

    /// `LocalDestination`: published timestamp → `u32`
    /// (`local_destination.rs`).
    pub const LOCAL_DESTINATION_PUBLISHED_TIMESTAMP: NumericRangeTag =
        NumericRangeTag::new(16, "leaseset2: published timestamp");

    /// `LocalDestination`: `expires` → `u16` (`local_destination.rs`).
    pub const LOCAL_DESTINATION_EXPIRES: NumericRangeTag =
        NumericRangeTag::new(17, "leaseset2: expires");

    /// Encrypted reply на tunnel build: срок жизни clove в секундах
    /// (`router.rs`).
    pub const BUILD_REPLY_CLOVE_EXPIRATION_SECONDS: NumericRangeTag =
        NumericRangeTag::new(18, "build reply clove: expiration seconds");

    /// `EncryptedLeaseSet2`: `published + expires` → `u32`
    /// (`LeaseSet.cpp:514`, та же находка, что у типа 3).
    pub const ENCRYPTED_LEASESET2_PUBLISHED_PLUS_EXPIRES: NumericRangeTag =
        NumericRangeTag::new(19, "encrypted leaseset2: published + expires");

    /// Все метки реестра — для тестов и фаззинг-целей.
    pub const ALL: &[NumericRangeTag] = &[
        LEASE_END_DATE_SECONDS,
        LEASESET2_PUBLISHED_PLUS_EXPIRES,
        I2NP_EXPIRATION_SECONDS,
        GARLIC_CLOVE_EXPIRATION_SECONDS,
        GARLIC_CLOVE_I2NP_PAYLOAD_SIZE,
        SHORT_TUNNEL_BUILD_RECORDS_COUNT,
        VARIABLE_TUNNEL_BUILD_RECORDS_COUNT,
        TUNNEL_GATEWAY_FIRST_FRAGMENT_SIZE,
        TUNNEL_GATEWAY_FOLLOW_ON_FRAGMENT_SIZE,
        ROUTER_GARLIC_EXPIRATION_SECONDS,
        ROUTER_GARLIC_DATETIME,
        TUNNEL_TEST_PAYLOAD_SIZE,
        TUNNEL_TEST_CLOVE_EXPIRATION_SECONDS,
        STREAM_MTU,
        STREAM_RESEND_DELAY_SECONDS,
        LOCAL_DESTINATION_PUBLISHED_TIMESTAMP,
        LOCAL_DESTINATION_EXPIRES,
        BUILD_REPLY_CLOVE_EXPIRATION_SECONDS,
        ENCRYPTED_LEASESET2_PUBLISHED_PLUS_EXPIRES,
    ];
}

/// Целевой целочисленный тип с известными границами.
pub trait NumericBounds: TryFrom<i128> + Copy {
    /// Минимальное представимое значение.
    const MIN: i128;
    /// Максимальное представимое значение.
    const MAX: i128;
}

macro_rules! impl_bounds {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl NumericBounds for $ty {
                const MIN: i128 = <$ty>::MIN as i128;
                const MAX: i128 = <$ty>::MAX as i128;
            }
        )+
    };
}

impl_bounds!(u8, u16, u32, u64, usize, i8, i16, i32, i64);

/// Сужает `value` до `T`, возвращая [`I2PError::NumericRange`] при выходе
/// за границы.
///
/// `tag` — место конверсии из реестра [`tags`]: по нему фаззинг-цель
/// отличает известную находку от новой.
///
/// # Errors
///
/// [`I2PError::NumericRange`], если `value` не представимо в `T`.
pub fn narrow<T, V>(tag: NumericRangeTag, value: V) -> Result<T>
where
    T: NumericBounds,
    V: Into<i128>,
{
    let value = value.into();
    T::try_from(value).map_err(|_| I2PError::NumericRange {
        tag,
        value,
        min: T::MIN,
        max: T::MAX,
    })
}

/// То же, что [`narrow`], но для `usize`-величин (длины буферов).
///
/// # Errors
///
/// [`I2PError::NumericRange`], если длина не представима ни в `i128`
/// (теоретически — 128-битный `usize`), ни в `T`.
pub fn narrow_usize<T>(tag: NumericRangeTag, value: usize) -> Result<T>
where
    T: NumericBounds,
{
    let value = i128::try_from(value).map_err(|_| I2PError::NumericRange {
        tag,
        value: i128::MAX,
        min: T::MIN,
        max: T::MAX,
    })?;
    narrow(tag, value)
}
