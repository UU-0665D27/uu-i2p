//! Тесты разбора SU3 (`src/su3.rs`) — без сети и без реальных
//! reseed-серверов.
//!
//! Заголовок собирается вручную по формату `Reseed.cpp:213-260`;
//! подпись проверяется настоящим RSA-ключом (модуль/экспонента
//! встроены ниже), чтобы проверить нестандартный padding SU3, а не
//! только отрицательные ветки.

use num_bigint::BigUint;
use sha2::{Digest, Sha512};
use uu_i2p::su3::{
    MAX_RESEED_CONTENT_LENGTH, SHA512_DIGEST_LENGTH, SU3_CONTENT_TYPE_RESEED, SU3_FILE_TYPE_ZIP,
    SU3_MAGIC, SU3_SIGNATURE_TYPE, Su3Error, parse,
};

/// Тестовый RSA-модуль (1024 бита): достаточно, чтобы recovered
/// значение было шире 64-байтового digest'а.
const TEST_RSA_N: &str = "b4fe16026bbccd301423a21bf3fe080787f5c54f1ee417b5b49b06529d8eca90aaf5340d7f2f2f6cf6c46cbe43f07d48ffc536f10bf5bb9799494d4f8643c111677030389f6d8092fb29486afd99b3c8e94d7dfda7369eb521e4365f9f1b9e2e2c8c91c3aa572121badcabedcad5f302db5fd3b0d792f40f760b0cde38d6d947";

/// Приватная экспонента того же ключа.
const TEST_RSA_D: &str = "a324cd2e0d7337f9788dce18284cf96be06ff714a4a1b18586709eb865714ac23077aa1de860ddfcf84a8242d6f6b5d7d145318b01ded4e387b67d4b8b9913335a26a27fdc891f794ac30f88399184a1f7500f8dd1b1f495ae645ab134e88a119d497499a988d304385b95eb4c0b63a899dc077190c238bf6fc3c87361c6e311";

const SIGNER: &str = "reseed.test";

/// Собирает SU3 с нулевой подписью.
fn build_su3(
    version: &[u8],
    signer: &[u8],
    file_type: u8,
    content_type: u8,
    signature_len: u16,
    content: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(SU3_MAGIC);
    buf.push(0); // завершающий нуль магического поля
    buf.push(0); //su3FileFormatVersion
    buf.extend_from_slice(&SU3_SIGNATURE_TYPE.as_u16().to_be_bytes());
    buf.extend_from_slice(&signature_len.to_be_bytes());
    buf.push(0); // unused
    buf.push(u8::try_from(version.len()).expect("версия короткая"));
    buf.push(0); // unused
    buf.push(u8::try_from(signer.len()).expect("signerID короткий"));
    buf.extend_from_slice(
        &u64::try_from(content.len())
            .expect("содержимое короткое")
            .to_be_bytes(),
    );
    buf.push(0); // unused
    buf.push(file_type);
    buf.push(0); // unused
    buf.push(content_type);
    buf.extend_from_slice(&[0u8; 12]); // unused
    buf.extend_from_slice(version);
    buf.extend_from_slice(signer);
    buf.extend(std::iter::repeat_n(0u8, usize::from(signature_len)));
    buf.extend_from_slice(content);
    buf
}

/// Подписывает SU3 встроенным ключом: `s = digest^d mod n`.
fn sign_su3(buf: &mut [u8]) {
    let parsed = parse(buf).expect("SU3 разбирается до подписи");
    assert_eq!(parsed.signature.len(), 128);
    let mut hasher = Sha512::new();
    hasher.update(parsed.signed_prefix);
    hasher.update(parsed.content);
    let digest = hasher.finalize();

    let n = BigUint::parse_bytes(TEST_RSA_N.as_bytes(), 16).expect("модуль");
    let d = BigUint::parse_bytes(TEST_RSA_D.as_bytes(), 16).expect("экспонента");
    let signature = BigUint::from_bytes_be(&digest).modpow(&d, &n);
    let signed = signature.to_bytes_be();
    assert!(signed.len() <= 128);
    let start = parsed.signature.as_ptr() as usize - buf.as_ptr() as usize;
    buf[start + 128 - signed.len()..start + 128].copy_from_slice(&signed);
}

#[test]
fn parses_header_and_content() {
    let content = b"zip-bytes";
    let buf = build_su3(
        b"0.1",
        SIGNER.as_bytes(),
        SU3_FILE_TYPE_ZIP,
        SU3_CONTENT_TYPE_RESEED,
        128,
        content,
    );
    let su3 = parse(&buf).expect("SU3 разобран");
    assert_eq!(su3.format_version, 0);
    assert_eq!(su3.signature_type, SU3_SIGNATURE_TYPE.as_u16());
    assert_eq!(su3.signature_length, 128);
    assert_eq!(su3.version, b"0.1");
    assert_eq!(su3.signer_id, SIGNER.as_bytes());
    assert_eq!(su3.content, content);
    assert!(su3.content_complete);
    assert_eq!(su3.signed_prefix.len(), 40 + 3 + SIGNER.len());
}

#[test]
fn rejects_bad_magic() {
    let buf = build_su3(
        b"0.1",
        SIGNER.as_bytes(),
        SU3_FILE_TYPE_ZIP,
        SU3_CONTENT_TYPE_RESEED,
        0,
        b"",
    );
    for index in 0..SU3_MAGIC.len() {
        let mut broken = buf.clone();
        broken[index] ^= 0x40;
        assert_eq!(parse(&broken), Err(Su3Error::UnexpectedMagic));
    }
    let mut no_nul = buf;
    no_nul[SU3_MAGIC.len()] = 1;
    assert_eq!(parse(&no_nul), Err(Su3Error::UnexpectedMagic));
}

#[test]
fn rejects_large_content() {
    let mut buf = build_su3(
        b"0.1",
        SIGNER.as_bytes(),
        SU3_FILE_TYPE_ZIP,
        SU3_CONTENT_TYPE_RESEED,
        0,
        b"",
    );
    let length = u64::try_from(MAX_RESEED_CONTENT_LENGTH).expect("usize → u64") + 1;
    let start = 7 + 1 + 2 + 2 + 1 + 1 + 1 + 1;
    buf[start..start + 8].copy_from_slice(&length.to_be_bytes());
    assert_eq!(parse(&buf), Err(Su3Error::ContentTooLarge { length }));
}

#[test]
fn rejects_unknown_types() {
    let file = build_su3(
        b"0.1",
        SIGNER.as_bytes(),
        1,
        SU3_CONTENT_TYPE_RESEED,
        0,
        b"",
    );
    assert_eq!(parse(&file), Err(Su3Error::UnsupportedFileType(1)));

    let content = build_su3(b"0.1", SIGNER.as_bytes(), SU3_FILE_TYPE_ZIP, 5, 0, b"");
    assert_eq!(parse(&content), Err(Su3Error::UnexpectedContentType(5)));
}

#[test]
fn rejects_truncated_header_and_signature() {
    let buf = build_su3(
        b"0.1",
        SIGNER.as_bytes(),
        SU3_FILE_TYPE_ZIP,
        SU3_CONTENT_TYPE_RESEED,
        128,
        b"content",
    );
    for len in [20, 39] {
        assert!(
            matches!(parse(&buf[..len]), Err(Su3Error::Truncated { .. })),
            "длина {len}"
        );
    }
    // Заголовок и версия/signerID целы, подписи не хватает.
    let header = 40 + 3 + SIGNER.len();
    assert!(matches!(
        parse(&buf[..header + 127]),
        Err(Su3Error::Truncated { .. })
    ));
}

#[test]
fn truncated_content_is_not_an_error() {
    let buf = build_su3(
        b"0.1",
        SIGNER.as_bytes(),
        SU3_FILE_TYPE_ZIP,
        SU3_CONTENT_TYPE_RESEED,
        0,
        b"abcdef",
    );
    let cut = buf.len() - 2;
    let su3 = parse(&buf[..cut]).expect("обрезанное содержимое допустимо");
    assert_eq!(su3.content, b"abcd");
    assert!(!su3.content_complete);
}

#[test]
fn verifies_real_signature() {
    let content = b"PK\x03\x04 reseed payload";
    let mut buf = build_su3(
        b"0.1",
        SIGNER.as_bytes(),
        SU3_FILE_TYPE_ZIP,
        SU3_CONTENT_TYPE_RESEED,
        128,
        content,
    );
    sign_su3(&mut buf);
    let su3 = parse(&buf).expect("SU3 разобран");
    let modulus = hex_to_bytes(TEST_RSA_N);
    assert!(su3.verify_rsa_sha512(&modulus));

    // Любое изменение содержимого ломает подпись.
    let mut tampered = buf.clone();
    *tampered.last_mut().expect("непустой буфер") ^= 1;
    assert!(
        !parse(&tampered)
            .expect("разбор")
            .verify_rsa_sha512(&modulus)
    );

    // Обрезанное содержимое не проверяется.
    let cut = buf.len() - 1;
    assert!(
        !parse(&buf[..cut])
            .expect("разбор")
            .verify_rsa_sha512(&modulus)
    );
}

#[test]
fn refuses_degenerate_modulus_and_wrong_type() {
    let mut buf = build_su3(
        b"0.1",
        SIGNER.as_bytes(),
        SU3_FILE_TYPE_ZIP,
        SU3_CONTENT_TYPE_RESEED,
        128,
        b"content",
    );
    sign_su3(&mut buf);
    let su3 = parse(&buf).expect("SU3 разобран");
    let modulus = hex_to_bytes(TEST_RSA_N);
    assert!(!su3.verify_rsa_sha512(&[]));
    assert!(!su3.verify_rsa_sha512(&[0]));
    assert!(!su3.verify_rsa_sha512(&[0u8; 128]));

    // Тип подписи из заголовка обязан быть RSA-SHA512-4096; подменяем
    // его на Ed25519 и ждём отказ, хотя байты подписи валидны.
    let mut wrong_type = buf;
    let start = SU3_MAGIC.len() + 1;
    wrong_type[start..start + 2].copy_from_slice(&1u16.to_be_bytes());
    assert!(
        !parse(&wrong_type)
            .expect("разбор")
            .verify_rsa_sha512(&modulus)
    );
    assert_eq!(SHA512_DIGEST_LENGTH, 64);
}

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let text = std::str::from_utf8(pair).expect("hex");
            u8::from_str_radix(text, 16).expect("hex")
        })
        .collect()
}
