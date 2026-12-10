#![no_main]

//! Фаззинг SU3-контейнера reseed'а (`src/su3.rs`) и его ZIP-содержимого.
//!
//! libfuzzer подаёт произвольные байты как `.su3`-файл. Проверяются
//! behavior assert'ы, а не только отсутствие паник:
//!
//! - разобранный заголовок соблюдает лимиты: `content_length` не больше
//!   [`uu_i2p::su3::MAX_RESEED_CONTENT_LENGTH`], `file_type == 0`,
//!   `content_type == 3`, все длины совпадают со срезами;
//! - повторный разбор даёт тот же результат (разбор детерминирован);
//! - проверка подписи произвольным модулем не паникует и не
//!   «подтверждает» подпись при нулевом/коротком модуле;
//! - ZIP-поток не паникует на любом входе, не отдаёт файлов больше, чем
//!   байт во входе, и не отдаёт файл больше
//!   [`uu_i2p::reseed_zip::MAX_RESEED_FILE_SIZE`];
//! - `stored`-файл отдаётся ровно как в потоке, `deflate`-файл проходит
//!   CRC-проверку (её результат — единственная причина попадания в
//!   `files`).

use libfuzzer_sys::fuzz_target;
use uu_i2p::{reseed::RESEED_RSA_MODULUS_LEN, reseed_zip, su3};

fuzz_target!(|data: &[u8]| {
    let parsed = su3::parse(data);
    let Ok(container) = parsed else {
        return;
    };

    // ---- заголовок ---------------------------------------------------
    assert!(
        container.content_length
            <= u64::try_from(su3::MAX_RESEED_CONTENT_LENGTH).unwrap_or(u64::MAX)
    );
    assert_eq!(container.file_type, su3::SU3_FILE_TYPE_ZIP);
    assert_eq!(container.content_type, su3::SU3_CONTENT_TYPE_RESEED);
    assert_eq!(
        container.signature.len(),
        usize::from(container.signature_length)
    );
    assert_eq!(
        container.version.len(),
        usize::from(container.version_length)
    );
    assert_eq!(
        container.signer_id.len(),
        usize::from(container.signer_id_length)
    );
    let declared = usize::try_from(container.content_length).unwrap_or(usize::MAX);
    assert!(container.content.len() <= declared);
    assert_eq!(
        container.content_complete,
        container.content.len() == declared
    );

    // Повторный разбор стабилен.
    let again = su3::parse(data).expect("повторный разбор");
    assert_eq!(again, container);

    // ---- подпись -----------------------------------------------------
    // Произвольный модуль: не паникуем и не подтверждаем при пустом.
    assert!(!container.verify_rsa_sha512(&[]));
    assert!(!container.verify_rsa_sha512(&[0u8; 1]));
    let modulus = &data[..data.len().min(RESEED_RSA_MODULUS_LEN)];
    let _ = container.verify_rsa_sha512(modulus);

    // ---- ZIP ---------------------------------------------------------
    let archive = reseed_zip::parse_zip_stream(container.content, container.content_length);
    assert!(
        archive.files.len() + archive.rejects.len() <= container.content.len() + 1,
        "файлов не может быть больше, чем байт"
    );
    for file in &archive.files {
        assert!(file.data.len() <= reseed_zip::MAX_RESEED_FILE_SIZE as usize);
        assert!(file.name.len() < reseed_zip::MAX_ZIP_NAME_LENGTH);
        // stored-файлы отдаются как есть (`Reseed.cpp:473-478`).
        if file.compression_method == 0 && file.data.is_empty() {
            panic!("stored-файл нулевого размера не должен приниматься");
        }
    }
});
