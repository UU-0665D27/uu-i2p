//! Проверяемые числовые конверсии (`src/numeric.rs`).
//!
//! `AGENTS.md`, «Числовые конверсии»: там, где i2pd неявно усекает
//! значение (`uint16_t mtu = int`, `htobe32(uint64_t)`, ...), наш код
//! обязан вернуть [`I2PError::NumericRange`], а не насыщать/оборачивать.

use uu_i2p::{
    error::I2PError,
    numeric::{narrow, narrow_usize},
};

fn is_numeric_range(result: Result<impl std::fmt::Debug, I2PError>) -> I2PError {
    match result {
        Ok(value) => panic!("ожидали NumericRange, получили Ok({value:?})"),
        Err(error @ I2PError::NumericRange { .. }) => error,
        Err(other) => panic!("ожидали NumericRange, получили {other:?}"),
    }
}

#[test]
fn narrow_accepts_bounds() {
    assert_eq!(narrow::<u8, _>("v", 0).unwrap(), 0);
    assert_eq!(narrow::<u8, _>("v", 255).unwrap(), 255);
    assert_eq!(narrow::<u16, _>("v", 65_535).unwrap(), 65_535);
    assert_eq!(
        narrow::<u32, _>("v", u64::from(u32::MAX)).unwrap(),
        u32::MAX
    );
    assert_eq!(narrow::<i8, _>("v", -128).unwrap(), i8::MIN);
    assert_eq!(narrow::<i8, _>("v", 127).unwrap(), i8::MAX);
}

#[test]
fn narrow_rejects_overflow() {
    let error = is_numeric_range(narrow::<u8, _>("count", 256));
    assert_eq!(
        error,
        I2PError::NumericRange {
            what: "count",
            value: 256,
            min: 0,
            max: 255,
        }
    );
    assert!(matches!(
        narrow::<u16, _>("count", 65_536),
        Err(I2PError::NumericRange { .. })
    ));
    assert!(matches!(
        narrow::<u32, _>("secs", u64::from(u32::MAX) + 1),
        Err(I2PError::NumericRange { .. })
    ));
}

#[test]
fn narrow_rejects_negative_for_unsigned() {
    let error = is_numeric_range(narrow::<u32, _>("len", -1i64));
    assert_eq!(
        error,
        I2PError::NumericRange {
            what: "len",
            value: -1,
            min: 0,
            max: i128::from(u32::MAX),
        }
    );
    assert!(matches!(
        narrow::<u32, _>("len", -2_147_483_648i64),
        Err(I2PError::NumericRange { .. })
    ));
}

#[test]
fn narrow_rejects_below_signed_min() {
    assert!(matches!(
        narrow::<i8, _>("delta", -129i16),
        Err(I2PError::NumericRange { .. })
    ));
    assert!(matches!(
        narrow::<i32, _>("delta", i64::from(i32::MIN) - 1),
        Err(I2PError::NumericRange { .. })
    ));
}

#[test]
fn narrow_usize_checks_lengths() {
    assert_eq!(narrow_usize::<u16>("payload", 65_535).unwrap(), 65_535);
    let error = is_numeric_range(narrow_usize::<u16>("payload", 65_536));
    assert_eq!(
        error,
        I2PError::NumericRange {
            what: "payload",
            value: 65_536,
            min: 0,
            max: 65_535,
        }
    );
}

#[test]
fn numeric_range_display_names_value_and_bounds() {
    let text = I2PError::NumericRange {
        what: "lease: end date seconds",
        value: 4_294_967_296,
        min: 0,
        max: i128::from(u32::MAX),
    }
    .to_string();
    assert!(text.contains("numeric range"), "{text}");
    assert!(
        text.contains("lease: end date seconds = 4294967296"),
        "{text}"
    );
    assert!(text.contains("0..=4294967295"), "{text}");
    assert!(text.contains("truncate"), "{text}");
}
