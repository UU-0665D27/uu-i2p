//! Тесты ZIP-потока reseed'а (`src/reseed_zip.rs`).
//!
//! Поток собирается вручную из локальных заголовков: так проверяются
//! именно те ветки, которые есть в `Reseeder::ProcessZIPStream`
//! (`Reseed.cpp:350-513`), включая квирки i2pd (stored без CRC,
//! `compressedSize + 4` при data descriptor).

use flate2::Crc;
use flate2::write::DeflateEncoder;
use std::io::Write;
use uu_i2p::reseed_zip::{
    MAX_ZIP_NAME_LENGTH, ZIP_BIT_FLAG_DATA_DESCRIPTOR, ZIP_CENTRAL_DIRECTORY_SIGNATURE,
    ZIP_DATA_DESCRIPTOR_SIGNATURE, ZIP_LOCAL_HEADER_SIGNATURE, ZipRejectReason, ZipStop,
    parse_zip_stream,
};

/// Локальный заголовок + данные файла.
fn entry(
    name: &[u8],
    flags: u16,
    method: u16,
    crc: u32,
    sizes: (u32, u32),
    data: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&ZIP_LOCAL_HEADER_SIGNATURE.to_le_bytes());
    buf.extend_from_slice(&20u16.to_le_bytes()); // version needed
    buf.extend_from_slice(&flags.to_le_bytes());
    buf.extend_from_slice(&method.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes()); // time
    buf.extend_from_slice(&0u16.to_le_bytes()); // date
    buf.extend_from_slice(&crc.to_le_bytes());
    buf.extend_from_slice(&sizes.0.to_le_bytes());
    buf.extend_from_slice(&sizes.1.to_le_bytes());
    buf.extend_from_slice(
        &u16::try_from(name.len())
            .expect("имя короче u16")
            .to_le_bytes(),
    );
    buf.extend_from_slice(&0u16.to_le_bytes()); // extra field
    buf.extend_from_slice(name);
    buf.extend_from_slice(data);
    buf
}

/// Deflate без zlib-обёртки (raw), как в ZIP.
fn deflate(data: &[u8]) -> Vec<u8> {
    let mut encoder = DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).expect("deflate");
    encoder.finish().expect("finish")
}

fn len32(data: &[u8]) -> u32 {
    u32::try_from(data.len()).expect("данные короче u32")
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = Crc::new();
    crc.update(data);
    crc.sum()
}

#[test]
fn accepts_stored_without_crc_check() {
    let data = b"router info bytes";
    let buf = entry(b"r0.dat", 0, 0, 0, (len32(data), len32(data)), data);
    let archive = parse_zip_stream(&buf, u64::try_from(buf.len()).expect("буфер короче u64"));
    assert_eq!(archive.stop, ZipStop::EndOfContent);
    assert_eq!(archive.rejects.len(), 0);
    assert_eq!(archive.files.len(), 1);
    assert_eq!(archive.files[0].name, b"r0.dat");
    assert_eq!(archive.files[0].data, data);
    assert_eq!(archive.files[0].compression_method, 0);
}

#[test]
fn accepts_deflate_with_matching_crc() {
    let data = b"router info bytes compressed";
    let compressed = deflate(data);
    let buf = entry(
        b"r1.dat",
        0,
        8,
        crc32(data),
        (len32(&compressed), len32(data)),
        &compressed,
    );
    let archive = parse_zip_stream(&buf, u64::try_from(buf.len()).expect("буфер короче u64"));
    assert_eq!(archive.stop, ZipStop::EndOfContent);
    assert_eq!(archive.rejects.len(), 0);
    assert_eq!(archive.files.len(), 1);
    assert_eq!(archive.files[0].data, data);
}

#[test]
fn skips_deflate_with_bad_crc() {
    let data = b"router info bytes compressed";
    let compressed = deflate(data);
    let buf = entry(
        b"r2.dat",
        0,
        8,
        crc32(data) ^ 0xffff_ffff,
        (len32(&compressed), len32(data)),
        &compressed,
    );
    let archive = parse_zip_stream(&buf, u64::try_from(buf.len()).expect("буфер короче u64"));
    assert_eq!(archive.stop, ZipStop::EndOfContent);
    assert_eq!(archive.files.len(), 0);
    assert_eq!(archive.rejects.len(), 1);
    assert_eq!(archive.rejects[0].reason, ZipRejectReason::CrcMismatch);
}

#[test]
fn skips_zero_sized_entry() {
    let buf = entry(b"empty.dat", 0, 8, 0, (0, 0), b"");
    let archive = parse_zip_stream(&buf, u64::try_from(buf.len()).expect("буфер короче u64"));
    assert_eq!(archive.files.len(), 0);
    assert_eq!(archive.rejects.len(), 1);
    assert_eq!(archive.rejects[0].reason, ZipRejectReason::ZeroSize);
}

#[test]
fn stops_on_truncated_data() {
    let mut buf = entry(b"r3.dat", 0, 0, 0, (10, 10), b"short");
    buf.truncate(buf.len() - 1);
    let archive = parse_zip_stream(&buf, u64::try_from(buf.len()).expect("буфер короче u64"));
    assert_eq!(archive.stop, ZipStop::TruncatedData);
}

#[test]
fn rejects_long_name_and_stops_on_central_directory() {
    let long_name = vec![b'a'; MAX_ZIP_NAME_LENGTH];
    let buf = entry(&long_name, 0, 0, 0, (1, 1), b"x");
    let archive = parse_zip_stream(&buf, u64::MAX);
    assert_eq!(archive.stop, ZipStop::NameTooLong);

    let mut buf = entry(b"r4.dat", 0, 0, 0, (1, 1), b"x");
    buf.extend_from_slice(&ZIP_CENTRAL_DIRECTORY_SIGNATURE.to_le_bytes());
    let archive = parse_zip_stream(&buf, u64::MAX);
    assert_eq!(archive.stop, ZipStop::CentralDirectory);
    assert_eq!(archive.files.len(), 1);
}

#[test]
fn data_descriptor_quirk_includes_signature_in_stored_data() {
    let data = b"stored payload";
    let mut buf = entry(b"r5.dat", ZIP_BIT_FLAG_DATA_DESCRIPTOR, 0, 0, (0, 0), data);
    // i2pd добавляет 4 к размеру, поэтому в данные попадает сигнатура
    // дескриптора; после этого `skip (12)` дочитывает остаток.
    buf.extend_from_slice(&ZIP_DATA_DESCRIPTOR_SIGNATURE);
    buf.extend_from_slice(&crc32(data).to_le_bytes());
    buf.extend_from_slice(&len32(data).to_le_bytes());
    buf.extend_from_slice(&len32(data).to_le_bytes());

    let archive = parse_zip_stream(&buf, u64::MAX);
    assert_eq!(archive.files.len(), 1);
    assert_eq!(archive.files[0].data.len(), data.len() + 4);
    assert_eq!(&archive.files[0].data[..data.len()], data);
    assert_eq!(
        &archive.files[0].data[data.len()..],
        &ZIP_DATA_DESCRIPTOR_SIGNATURE
    );
}

#[test]
fn stops_early_on_content_length() {
    let first = entry(b"r6.dat", 0, 0, 0, (1, 1), b"x");
    let second = entry(b"r7.dat", 0, 0, 0, (1, 1), b"y");
    let mut buf = first.clone();
    buf.extend_from_slice(&second);
    let archive = parse_zip_stream(&buf, u64::try_from(first.len()).expect("буфер короче u64"));
    assert_eq!(archive.stop, ZipStop::EndOfContent);
    assert_eq!(archive.files.len(), 1);
    assert_eq!(archive.files[0].name, b"r6.dat");

    let archive = parse_zip_stream(&buf, u64::try_from(buf.len()).expect("буфер короче u64"));
    assert_eq!(archive.files.len(), 2);
}
