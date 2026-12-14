//! Проверяемые числовые конверсии (`src/numeric.rs`).
//!
//! `AGENTS.md`, «Числовые конверсии»: там, где i2pd неявно усекает
//! значение (`uint16_t mtu = int`, `htobe32(uint64_t)`, ...), наш код
//! обязан вернуть [`I2PError::NumericRange`], а не насыщать/оборачивать.
//!
//! У ошибки есть стабильная числовая метка (`NumericRangeTag`): по ней
//! фаззинг-цель отличает известную находку от новой даже там, где
//! вызывающий код ошибку игнорирует (`if let Ok(..)`).

use uu_i2p::{
    error::I2PError,
    numeric::{
        NumericRangeTag, narrow, narrow_usize,
        tags::{self, ALL},
    },
};

const TEST_TAG: NumericRangeTag = NumericRangeTag::AD_HOC;

fn is_numeric_range(result: Result<impl std::fmt::Debug, I2PError>) -> I2PError {
    match result {
        Ok(value) => panic!("ожидали NumericRange, получили Ok({value:?})"),
        Err(error @ I2PError::NumericRange { .. }) => error,
        Err(other) => panic!("ожидали NumericRange, получили {other:?}"),
    }
}

#[test]
fn narrow_accepts_bounds() {
    assert_eq!(narrow::<u8, _>(TEST_TAG, 0).unwrap(), 0);
    assert_eq!(narrow::<u8, _>(TEST_TAG, 255).unwrap(), 255);
    assert_eq!(narrow::<u16, _>(TEST_TAG, 65_535).unwrap(), 65_535);
    assert_eq!(
        narrow::<u32, _>(TEST_TAG, u64::from(u32::MAX)).unwrap(),
        u32::MAX
    );
    assert_eq!(narrow::<i8, _>(TEST_TAG, -128).unwrap(), i8::MIN);
    assert_eq!(narrow::<i8, _>(TEST_TAG, 127).unwrap(), i8::MAX);
}

#[test]
fn narrow_rejects_overflow() {
    let error = is_numeric_range(narrow::<u8, _>(TEST_TAG, 256));
    assert_eq!(
        error,
        I2PError::NumericRange {
            tag: TEST_TAG,
            value: 256,
            min: 0,
            max: 255,
        }
    );
    assert!(matches!(
        narrow::<u16, _>(TEST_TAG, 65_536),
        Err(I2PError::NumericRange { .. })
    ));
    assert!(matches!(
        narrow::<u32, _>(TEST_TAG, u64::from(u32::MAX) + 1),
        Err(I2PError::NumericRange { .. })
    ));
}

#[test]
fn narrow_rejects_negative_for_unsigned() {
    let error = is_numeric_range(narrow::<u32, _>(TEST_TAG, -1i64));
    assert_eq!(
        error,
        I2PError::NumericRange {
            tag: TEST_TAG,
            value: -1,
            min: 0,
            max: i128::from(u32::MAX),
        }
    );
    assert!(matches!(
        narrow::<u32, _>(TEST_TAG, -2_147_483_648i64),
        Err(I2PError::NumericRange { .. })
    ));
}

#[test]
fn narrow_rejects_below_signed_min() {
    assert!(matches!(
        narrow::<i8, _>(TEST_TAG, -129i16),
        Err(I2PError::NumericRange { .. })
    ));
    assert!(matches!(
        narrow::<i32, _>(TEST_TAG, i64::from(i32::MIN) - 1),
        Err(I2PError::NumericRange { .. })
    ));
}

#[test]
fn narrow_usize_checks_lengths() {
    assert_eq!(narrow_usize::<u16>(TEST_TAG, 65_535).unwrap(), 65_535);
    let error = is_numeric_range(narrow_usize::<u16>(TEST_TAG, 65_536));
    assert_eq!(
        error,
        I2PError::NumericRange {
            tag: TEST_TAG,
            value: 65_536,
            min: 0,
            max: 65_535,
        }
    );
}

#[test]
fn error_keeps_tag_of_conversion_site() {
    // Метка — не часть текста, а данные: по ней фаззинг-цель отличает
    // известное место конверсии от нового.
    let error = is_numeric_range(narrow::<u16, _>(tags::STREAM_MTU, 65_536));
    match error {
        I2PError::NumericRange { tag, value, .. } => {
            assert_eq!(tag, tags::STREAM_MTU);
            assert_eq!(tag.id(), tags::STREAM_MTU.id());
            assert_eq!(tag.what(), "stream: mtu");
            assert_eq!(value, 65_536);
        }
        other => panic!("ожидали NumericRange, получили {other:?}"),
    }
}

#[test]
fn tag_registry_is_stable_and_unique() {
    // id выдаётся один раз и не переиспользуется: иначе фаззинг-цель
    // примет новую находку за известную.
    let mut ids: Vec<u64> = ALL.iter().map(|tag| tag.id()).collect();
    ids.sort_unstable();
    let unique = ids.len();
    ids.dedup();
    assert_eq!(ids.len(), unique, "в реестре повторяются id");

    for tag in ALL {
        assert_ne!(*tag, NumericRangeTag::AD_HOC);
        assert_ne!(tag.id(), 0, "0 зарезервирован за AD_HOC");
        assert!(!tag.what().is_empty(), "у метки {} нет описания", tag.id());
    }
    // Реестр отсортирован по id — так проще добавлять новые в конец.
    assert!(ALL.windows(2).all(|pair| pair[0].id() < pair[1].id()));
}

#[test]
fn numeric_range_display_names_tag_value_and_bounds() {
    let text = I2PError::NumericRange {
        tag: tags::LEASE_END_DATE_SECONDS,
        value: 4_294_967_296,
        min: 0,
        max: i128::from(u32::MAX),
    }
    .to_string();
    assert!(text.contains("numeric range #1"), "{text}");
    assert!(text.contains("lease: end date seconds"), "{text}");
    assert!(text.contains("4294967296 does not fit"), "{text}");
    assert!(text.contains("0..=4294967295"), "{text}");
    assert!(text.contains("truncate"), "{text}");
}
