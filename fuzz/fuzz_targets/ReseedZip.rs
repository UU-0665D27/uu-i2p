#![no_main]

//! Фаззинг ZIP-потока reseed'а (`src/reseed_zip.rs`).
//!
//! Отличие от цели `Su3`: сюда подаётся произвольный буфер как
//! содержимое SU3, без необходимости собирать валидный SU3-заголовок.
//! Так до парсера доходят все ветки data descriptor/CRC/deflate.
//!
//! Инварианты:
//!
//! - никаких паник и выходов за границы на любом входе;
//! - принятых файлов не больше, чем байт (каждая итерация цикла читает
//!   минимум 4 байта подписи);
//! - размер данных каждого файла не больше
//!   [`uu_i2p::reseed_zip::MAX_RESEED_FILE_SIZE`], имя короче 255 байт;
//! - `stored`-файлы отдаются как есть (CRC не проверяется — так в
//!   i2pd), поэтому их данные непусты;
//! - `ZeroSize`-отвержение не попадает в принятые файлы.

use libfuzzer_sys::fuzz_target;
use uu_i2p::reseed_zip::{self, ZipRejectReason, ZipStop};

fuzz_target!(|data: &[u8]| {
    // Длину содержимого берём из входа, чтобы проверить и ранний
    // останов по `contentLength`, и разбор до конца буфера.
    let content_length = data.get(..8).map_or(u64::MAX, |head| {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(head);
        u64::from_le_bytes(bytes)
    });
    let body = data.get(8..).unwrap_or_default();
    let archive = reseed_zip::parse_zip_stream(body, content_length);

    assert!(archive.files.len() + archive.rejects.len() <= body.len() + 1);
    for file in &archive.files {
        assert!(
            file.data.len()
                <= usize::try_from(reseed_zip::MAX_RESEED_FILE_SIZE).unwrap_or(usize::MAX)
        );
        assert!(file.name.len() < reseed_zip::MAX_ZIP_NAME_LENGTH);
        if file.compression_method == 0 {
            assert!(!file.data.is_empty(), "stored-файл нулевого размера");
        }
    }
    for reject in &archive.rejects {
        if reject.reason == ZipRejectReason::ZeroSize {
            assert!(
                !archive
                    .files
                    .iter()
                    .any(|file| file.name == reject.name && file.data.is_empty()),
                "нулевой файл не должен попасть в принятые"
            );
        }
    }
    // `FileTooLarge` несовместим с принятыми файлами: i2pd возвращает
    // `numFiles` сразу, не обрабатывая запись.
    if archive.stop == ZipStop::FileTooLarge {
        assert!(
            archive
                .files
                .iter()
                .all(|file| file.data.len() <= reseed_zip::MAX_RESEED_FILE_SIZE as usize)
        );
    }
});
