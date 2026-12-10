//! ZIP-поток внутри SU3: распаковка файлов reseed'а.
//!
//! Повторяет `Reseeder::ProcessZIPStream` и
//! `Reseeder::FindZipDataDescriptor` (`libi2pd/Reseed.cpp:350-533`):
//! i2pd не использует полноценный ZIP-парсер, а идёт по локальным
//! заголовкам, поддерживает `stored` и `deflate`, CRC32 для
//! сжатых файлов, data descriptor (`PK\x07\x08`) и ограничения
//! [`MAX_RESEED_FILE_SIZE`].
//!
//! ## Отличия от «нормального» ZIP
//!
//! Это зеркало i2pd, а не общий ZIP-парсер:
//!
//! - у `stored`-файлов CRC **не проверяется** (i2pd проверяет только
//!   ветку deflate);
//! - при data descriptor размер сжатых данных увеличивается на 4
//!   (`compressedSize + 4`, «signature as part of compressed data») —
//!   так в i2pd, хотя по формату это лишние 4 байта;
//! - поиск data descriptor — побайтовый скан без учёта ZIP-структуры.
//!
//! Всё это сохранено намеренно: наша задача — находить баги i2pd, а не
//! сглаживать их.
//!
//! ## Швы
//!
//! Функция [`parse_zip_stream`] чистая: вход — байты содержимого SU3,
//! выход — список принятых файлов. Вставка `RouterInfo` в netDb и
//! проверка «слишком старых» роутеров — в [`crate::reseed`].

use flate2::{Crc, Decompress, FlushDecompress, Status};
use std::fmt;

/// Подпись локального заголовка ZIP (`0x04034B50`).
pub const ZIP_LOCAL_HEADER_SIGNATURE: u32 = 0x0403_4b50;

/// Подпись центрального каталога ZIP (`0x02014B50`).
pub const ZIP_CENTRAL_DIRECTORY_SIGNATURE: u32 = 0x0201_4b50;

/// Подпись data descriptor (`PK\x07\x08`).
pub const ZIP_DATA_DESCRIPTOR_SIGNATURE: [u8; 4] = [0x50, 0x4b, 0x07, 0x08];

/// Бит `data descriptor` в general purpose flags.
pub const ZIP_BIT_FLAG_DATA_DESCRIPTOR: u16 = 0x0008;

/// Максимальный размер одного файла внутри SU3
/// (`MAX_RESEED_FILE_SIZE`, `Reseed.cpp:40`): 64 МБ.
pub const MAX_RESEED_FILE_SIZE: u32 = 64 * 1024 * 1024;

/// Максимальная длина имени файла, которую принимает i2pd
/// (`fileNameLength >= 255` отвергается, `Reseed.cpp:390`).
pub const MAX_ZIP_NAME_LENGTH: usize = 255;

/// Принятый файл из ZIP-потока.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipFile {
    /// Имя файла как в заголовке (для логов; i2pd не интерпретирует).
    pub name: Vec<u8>,
    /// Метод сжатия: 0 — stored, иное — deflate.
    pub compression_method: u16,
    /// Содержимое после распаковки/проверки.
    pub data: Vec<u8>,
}

/// Почему файл не попал в [`ZipArchive::files`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZipRejectReason {
    /// Размер сжатых или распакованных данных 0 — i2pd пропускает
    /// такой файл (`Reseed.cpp:432-436`).
    ZeroSize,
    /// `inflate` вернул ошибку (`Reseed.cpp:469-470`).
    DecompressionError,
    /// CRC32 распакованных данных не совпал (`Reseed.cpp:463-468`).
    CrcMismatch,
}

/// Отвергнутый файл с причиной — для логов и behavior assert'ов.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipReject {
    /// Имя файла.
    pub name: Vec<u8>,
    /// Причина.
    pub reason: ZipRejectReason,
}

/// Почему закончился разбор ZIP-потока.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZipStop {
    /// `end - contentPos >= contentLength` (`Reseed.cpp:490-491`).
    EndOfContent,
    /// Дошли до центрального каталога или неизвестной подписи
    /// (`Reseed.cpp:480-487`).
    CentralDirectory,
    /// Заголовок файла обрезан (`Reseed.cpp:383-387`).
    TruncatedHeader,
    /// Данные файла обрезаны (`Reseed.cpp:448-453`).
    TruncatedData,
    /// `fileNameLength >= 255` (`Reseed.cpp:388-393`).
    NameTooLong,
    /// Не нашли `PK\x07\x08` после данных (`Reseed.cpp:402-406`).
    MissingDataDescriptor,
    /// Файл больше [`MAX_RESEED_FILE_SIZE`] (`Reseed.cpp:438-442`).
    FileTooLarge,
}

impl fmt::Display for ZipStop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EndOfContent => f.write_str("reached content length"),
            Self::CentralDirectory => f.write_str("central directory or unknown signature"),
            Self::TruncatedHeader => f.write_str("truncated zip local file header"),
            Self::TruncatedData => f.write_str("truncated zip file data"),
            Self::NameTooLong => f.write_str("zip file name too long"),
            Self::MissingDataDescriptor => f.write_str("zip data descriptor not found"),
            Self::FileTooLarge => f.write_str("zip file too large"),
        }
    }
}

/// Результат разбора ZIP-потока.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipArchive {
    /// Принятые файлы в порядке появления.
    pub files: Vec<ZipFile>,
    /// Отвергнутые файлы с причинами.
    pub rejects: Vec<ZipReject>,
    /// Причина остановки.
    pub stop: ZipStop,
}

/// Разбирает ZIP-поток из содержимого SU3.
///
/// `content_length` — `contentLength` из заголовка SU3; разбор
/// останавливается, когда прочитано не меньше (`Reseed.cpp:490-491`).
///
/// Функция не паникует на любом входе: все чтения проверяют границы, а
/// число итераций ограничено длиной буфера (каждая итерация читает
/// минимум 4 байта подписи).
#[must_use]
pub fn parse_zip_stream(buf: &[u8], content_length: u64) -> ZipArchive {
    let mut cursor = Cursor::new(buf);
    let mut archive = ZipArchive {
        files: Vec::new(),
        rejects: Vec::new(),
        stop: ZipStop::EndOfContent,
    };

    while cursor.good() {
        match read_local_entry(&mut cursor, &mut archive) {
            EntryAction::Continue => continue,
            EntryAction::Accepted(file) => archive.files.push(file),
            EntryAction::Skipped => {}
            EntryAction::Stop(stop) => {
                archive.stop = stop;
                break;
            }
        }
        // `end - contentPos >= contentLength` (`Reseed.cpp:489-491`).
        let consumed = u64::try_from(cursor.pos).unwrap_or(u64::MAX);
        if consumed >= content_length {
            archive.stop = ZipStop::EndOfContent;
            break;
        }
    }

    archive
}

/// Что делать после обработки одного локального заголовка.
enum EntryAction {
    /// Файл принят.
    Accepted(ZipFile),
    /// `continue` в i2pd: нулевой размер, ни проверки `contentLength`,
    /// ни пропуска data descriptor (`Reseed.cpp:432-436`).
    Continue,
    /// Запись пропущена (CRC/декомпрессия), разбор идёт дальше.
    Skipped,
    /// Разбор всего потока прекращается с этой причиной.
    Stop(ZipStop),
}

/// Результат обработки данных файла.
enum EntryOutcome {
    /// Файл принят.
    Accepted(ZipFile),
    /// Ошибка CRC/декомпрессии: запись пропущена, разбор идёт дальше.
    Skipped,
    /// Нулевой размер — `continue` без пропуска data descriptor.
    ZeroSize,
}

/// Читает один локальный заголовок и его данные.
fn read_local_entry(cursor: &mut Cursor<'_>, archive: &mut ZipArchive) -> EntryAction {
    macro_rules! stop {
        ($stop:expr) => {
            return EntryAction::Stop($stop)
        };
    }
    macro_rules! read {
        ($method:ident) => {
            match cursor.$method() {
                Some(value) => value,
                None => stop!(ZipStop::TruncatedHeader),
            }
        };
    }

    let signature = read!(read_u32_le);
    if signature != ZIP_LOCAL_HEADER_SIGNATURE {
        stop!(ZipStop::CentralDirectory);
    }
    // version (2), general purpose flags (2), method (2)
    if cursor.skip(2).is_none() {
        stop!(ZipStop::TruncatedHeader);
    }
    let bit_flag = read!(read_u16_le);
    let compression_method = read!(read_u16_le);
    // time, date (4)
    if cursor.skip(4).is_none() {
        stop!(ZipStop::TruncatedHeader);
    }
    let mut crc_32 = read!(read_u32_le);
    let mut compressed_size = read!(read_u32_le);
    let mut uncompressed_size = read!(read_u32_le);
    let file_name_length = read!(read_u16_le);
    let extra_field_length = read!(read_u16_le);
    if usize::from(file_name_length) >= MAX_ZIP_NAME_LENGTH {
        stop!(ZipStop::NameTooLong);
    }
    let Some(name) = cursor.read_bytes(usize::from(file_name_length)) else {
        stop!(ZipStop::TruncatedHeader);
    };
    if cursor.skip(usize::from(extra_field_length)).is_none() {
        stop!(ZipStop::TruncatedHeader);
    }

    // data descriptor: найти его, прочитать реальные размеры и
    // вернуться к началу сжатых данных (`Reseed.cpp:398-428`).
    if bit_flag & ZIP_BIT_FLAG_DATA_DESCRIPTOR != 0 {
        let data_pos = cursor.pos;
        if !find_data_descriptor(cursor) {
            stop!(ZipStop::MissingDataDescriptor);
        }
        crc_32 = read!(read_u32_le);
        let descriptor_compressed = read!(read_u32_le);
        uncompressed_size = read!(read_u32_le);
        // «signature as part of compressed data» — дословно как в
        // i2pd (`Reseed.cpp:415`).
        compressed_size = descriptor_compressed.wrapping_add(4);
        cursor.pos = data_pos;
    }

    let outcome = match process_entry(
        cursor,
        name,
        compression_method,
        crc_32,
        compressed_size,
        uncompressed_size,
        &mut archive.rejects,
    ) {
        Ok(outcome) => outcome,
        Err(stop) => return EntryAction::Stop(stop),
    };
    if bit_flag & ZIP_BIT_FLAG_DATA_DESCRIPTOR != 0
        && matches!(outcome, EntryOutcome::Accepted(_) | EntryOutcome::Skipped)
    {
        // `skip (12)` = 16 - 4: сигнатура уже прочитана
        // (`Reseed.cpp:475`). Для нулевого размера i2pd делает
        // `continue` и сюда не доходит.
        if cursor.skip(12).is_none() {
            return EntryAction::Stop(ZipStop::TruncatedData);
        }
    }

    match outcome {
        EntryOutcome::Accepted(file) => EntryAction::Accepted(file),
        EntryOutcome::Skipped => EntryAction::Skipped,
        EntryOutcome::ZeroSize => EntryAction::Continue,
    }
}

/// Обрабатывает данные одного файла: проверяет размеры, распаковывает,
/// сверяет CRC (только deflate).
fn process_entry(
    cursor: &mut Cursor<'_>,
    name: &[u8],
    compression_method: u16,
    crc_32: u32,
    compressed_size: u32,
    uncompressed_size: u32,
    rejects: &mut Vec<ZipReject>,
) -> Result<EntryOutcome, ZipStop> {
    if compressed_size == 0 {
        // `continue` в i2pd — пропускаем запись, разбор идёт дальше.
        rejects.push(ZipReject {
            name: name.to_vec(),
            reason: ZipRejectReason::ZeroSize,
        });
        return Ok(EntryOutcome::ZeroSize);
    }
    if compressed_size > MAX_RESEED_FILE_SIZE || uncompressed_size > MAX_RESEED_FILE_SIZE {
        return Err(ZipStop::FileTooLarge);
    }
    let compressed = cursor
        .read_bytes(usize::try_from(compressed_size).unwrap_or(usize::MAX))
        .ok_or(ZipStop::TruncatedData)?;

    if compression_method == 0 {
        // stored: CRC не проверяется — как в i2pd
        // (`Reseed.cpp:473-478`).
        return Ok(EntryOutcome::Accepted(ZipFile {
            name: name.to_vec(),
            compression_method,
            data: compressed.to_vec(),
        }));
    }

    let mut inflator = Decompress::new(false); // raw deflate, -MAX_WBITS
    let mut out = vec![0u8; usize::try_from(uncompressed_size).unwrap_or(0)];
    match inflator.decompress(compressed, &mut out, FlushDecompress::Sync) {
        Ok(Status::Ok | Status::StreamEnd) => {
            let produced = usize::try_from(inflator.total_out()).unwrap_or(usize::MAX);
            out.truncate(produced);
            let mut crc = Crc::new();
            crc.update(&out);
            if crc.sum() == crc_32 {
                Ok(EntryOutcome::Accepted(ZipFile {
                    name: name.to_vec(),
                    compression_method,
                    data: out,
                }))
            } else {
                rejects.push(ZipReject {
                    name: name.to_vec(),
                    reason: ZipRejectReason::CrcMismatch,
                });
                Ok(EntryOutcome::Skipped)
            }
        }
        Ok(Status::BufError) | Err(_) => {
            rejects.push(ZipReject {
                name: name.to_vec(),
                reason: ZipRejectReason::DecompressionError,
            });
            Ok(EntryOutcome::Skipped)
        }
    }
}

/// Побайтовый поиск `PK\x07\x08` (`Reseeder::FindZipDataDescriptor`,
/// `Reseed.cpp:517-534`).
///
/// При несовпадении счётчик сбрасывается в 0, и текущий байт заново не
/// проверяется как начало сигнатуры — ровно как в i2pd.
fn find_data_descriptor(cursor: &mut Cursor<'_>) -> bool {
    let mut next = 0;
    while let Some(byte) = cursor.read_u8() {
        if byte == ZIP_DATA_DESCRIPTOR_SIGNATURE[next] {
            next += 1;
            if next >= ZIP_DATA_DESCRIPTOR_SIGNATURE.len() {
                return true;
            }
        } else {
            next = 0;
        }
    }
    false
}

/// Курсор-читатель в стиле `std::istream`: позиция + флаг «сломан».
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    const fn good(&self) -> bool {
        self.pos <= self.buf.len()
    }

    fn read_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        if end > self.buf.len() {
            self.pos = self.buf.len() + 1; // failbit
            return None;
        }
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Some(out)
    }

    fn read_u8(&mut self) -> Option<u8> {
        self.read_bytes(1).map(|b| b[0])
    }

    fn read_u16_le(&mut self) -> Option<u16> {
        let b = self.read_bytes(2)?;
        Some(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32_le(&mut self) -> Option<u32> {
        let b = self.read_bytes(4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn skip(&mut self, len: usize) -> Option<()> {
        self.read_bytes(len).map(|_| ())
    }
}
