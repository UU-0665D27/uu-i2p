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
//! Правило записано в `AGENTS.md`, раздел «Требования к тестируемости».

use crate::error::{I2PError, Result};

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
/// # Errors
///
/// [`I2PError::NumericRange`], если `value` не представимо в `T`.
pub fn narrow<T, V>(what: &'static str, value: V) -> Result<T>
where
    T: NumericBounds,
    V: Into<i128>,
{
    let value = value.into();
    T::try_from(value).map_err(|_| I2PError::NumericRange {
        what,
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
pub fn narrow_usize<T>(what: &'static str, value: usize) -> Result<T>
where
    T: NumericBounds,
{
    let value = i128::try_from(value).map_err(|_| I2PError::NumericRange {
        what,
        value: i128::MAX,
        min: T::MIN,
        max: T::MAX,
    })?;
    narrow(what, value)
}
