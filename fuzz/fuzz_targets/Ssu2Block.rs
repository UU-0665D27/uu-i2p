#![no_main]

//! Фаззинг блоков SSU2 (`src/ssu2_block.rs`, `src/ssu2_ack.rs`).
//!
//! libfuzzer подаёт произвольный payload, который режется 3-байтовыми
//! заголовками (`type` + `u16` BE size) на блоки. Для каждого
//! зарегистрированного типа тело разбирается типизированным парсером,
//! затем сериализуется обратно.
//!
//! Behavior assert'ы:
//!
//! - успешно разобранный блок обязан сериализоваться обратно без
//!   [`I2PError::NumericRange`]: поля прочитаны из wire-типов, поэтому
//!   обратная конверсия всегда влезает. `NumericRange` здесь означал бы
//!   вход, на котором i2pd усекает размер/номер/время;
//! - запись детерминирована (два `to_body` дают одни байты), заголовок —
//   ровно `type` + `u16` BE длина, а тело совпадает с `to_body`;
//! - наш собственный payload снова режется на ровно один блок того же
//!   типа и с тем же телом;
//! - для блоков без заимствований тело после `to_body` разбирается
//!   обратно в равный блок (round-trip);
//! - итератор блоков не читает за пределами входа: сумма длин блоков не
//!   больше исходного payload'а;
//! - неизвестный тип пересобирается «как есть», не превращаясь в другой.

use libfuzzer_sys::fuzz_target;
use uu_i2p::{
    error::I2PError,
    ssu2_ack::Ssu2AckBlock,
    ssu2_block::{
        AddressBlock, Blocks, DateTimeBlock, FirstFragmentBlock, FirstPacketNumberBlock,
        FollowOnFragmentBlock, I2npBlock, NewTokenBlock, OptionsBlock, PaddingBlock,
        PathChallengeBlock, PathResponseBlock, PeerTestBlock, RawBlock, RelayIntroBlock,
        RelayRequestBlock, RelayResponseBlock, RelayTagBlock, RelayTagRequestBlock,
        RouterInfoBlock, Ssu2Block, Ssu2BlockType, TerminationBlock, write_raw_block,
    },
};

/// Разбор → сериализация → структурная проверка заголовка и тела.
fn check_block<'a, T>(raw: &RawBlock<'a>)
where
    T: Ssu2Block<'a> + std::fmt::Debug,
{
    let block = match raw.parse::<T>() {
        Ok(block) => block,
        // Отказ парсера на произвольных байтах — норма.
        Err(_) => return,
    };
    let body = match block.to_body() {
        Ok(body) => body,
        Err(I2PError::NumericRange { .. }) => {
            panic!(
                "{}: NumericRange при сериализации разобранного блока",
                T::TYPE
            );
        }
        Err(error) => panic!("{}: to_body после успешного parse: {error}", T::TYPE),
    };
    assert_eq!(
        block.to_body().expect("повторный to_body"),
        body,
        "{}: сериализация не детерминирована",
        T::TYPE
    );

    let mut out = Vec::new();
    block
        .write(&mut out)
        .unwrap_or_else(|error| panic!("{}: write: {error}", T::TYPE));
    assert_eq!(
        out.len(),
        body.len() + 3,
        "{}: заголовок блока не 3 байта",
        T::TYPE
    );
    assert_eq!(out[0], T::TYPE.as_u8(), "{}: тип в заголовке", T::TYPE);
    assert_eq!(
        u16::from_be_bytes([out[1], out[2]]) as usize,
        body.len(),
        "{}: длина в заголовке",
        T::TYPE
    );
    assert_eq!(&out[3..], body.as_slice(), "{}: write ≠ to_body", T::TYPE);

    let mut blocks = Blocks::new(&out);
    let again = match blocks.next() {
        Some(Ok(block)) => block,
        Some(Err(error)) => panic!("{}: наш payload не разбирается: {error}", T::TYPE),
        None => panic!("{}: наш payload пуст", T::TYPE),
    };
    assert_eq!(again.block_type, T::TYPE.as_u8(), "{}: тип блока", T::TYPE);
    assert_eq!(again.body, body.as_slice(), "{}: тело блока", T::TYPE);
    assert!(
        blocks.next().is_none(),
        "{}: после одного блока остался хвост",
        T::TYPE
    );
}

/// Дополнительно к [`check_block`]: тело разбирается обратно в равный
/// блок. Только для типов без заимствований — у остальных тело живёт
/// меньше входа и типизированный re-parse невозможен без копии.
fn check_reparse<'a, T>(raw: &RawBlock<'a>)
where
    T: Ssu2Block<'a> + PartialEq + std::fmt::Debug,
    for<'b> T: Ssu2Block<'b>,
{
    let Ok(block) = raw.parse::<T>() else {
        return;
    };
    let Ok(body) = block.to_body() else {
        return;
    };
    let back = T::parse(&body)
        .unwrap_or_else(|error| panic!("{}: тело после to_body не разбирается: {error}", T::TYPE));
    assert_eq!(back, block, "{}: round-trip изменил блок", T::TYPE);
}

fuzz_target!(|data: &[u8]| {
    let mut consumed = 0usize;
    for item in Blocks::new(data) {
        let raw = match item {
            Ok(raw) => raw,
            // Хвост короче заголовка или тела — ошибка, дальше итератор
            // молчит; частичного блока наружу не отдаёт.
            Err(_) => break,
        };
        consumed += raw.body.len() + 3;
        assert!(
            consumed <= data.len(),
            "Blocks прочитал больше, чем есть во входе"
        );

        match raw.kind() {
            Some(Ssu2BlockType::DateTime) => {
                check_block::<DateTimeBlock>(&raw);
                check_reparse::<DateTimeBlock>(&raw);
            }
            Some(Ssu2BlockType::Options) => {
                check_block::<OptionsBlock>(&raw);
                check_reparse::<OptionsBlock>(&raw);
            }
            Some(Ssu2BlockType::RouterInfo) => check_block::<RouterInfoBlock<'_>>(&raw),
            Some(Ssu2BlockType::I2npMessage) => {
                check_block::<I2npBlock>(&raw);
                check_reparse::<I2npBlock>(&raw);
            }
            Some(Ssu2BlockType::FirstFragment) => {
                check_block::<FirstFragmentBlock>(&raw);
                check_reparse::<FirstFragmentBlock>(&raw);
            }
            Some(Ssu2BlockType::FollowOnFragment) => check_block::<FollowOnFragmentBlock<'_>>(&raw),
            Some(Ssu2BlockType::Termination) => check_block::<TerminationBlock<'_>>(&raw),
            Some(Ssu2BlockType::RelayRequest) => check_block::<RelayRequestBlock<'_>>(&raw),
            Some(Ssu2BlockType::RelayResponse) => check_block::<RelayResponseBlock<'_>>(&raw),
            Some(Ssu2BlockType::RelayIntro) => check_block::<RelayIntroBlock<'_>>(&raw),
            Some(Ssu2BlockType::PeerTest) => check_block::<PeerTestBlock<'_>>(&raw),
            Some(Ssu2BlockType::Ack) => {
                check_block::<Ssu2AckBlock>(&raw);
                check_reparse::<Ssu2AckBlock>(&raw);
            }
            Some(Ssu2BlockType::Address) => {
                check_block::<AddressBlock>(&raw);
                check_reparse::<AddressBlock>(&raw);
            }
            Some(Ssu2BlockType::RelayTagRequest) => {
                check_block::<RelayTagRequestBlock>(&raw);
                check_reparse::<RelayTagRequestBlock>(&raw);
            }
            Some(Ssu2BlockType::RelayTag) => {
                check_block::<RelayTagBlock>(&raw);
                check_reparse::<RelayTagBlock>(&raw);
            }
            Some(Ssu2BlockType::NewToken) => {
                check_block::<NewTokenBlock>(&raw);
                check_reparse::<NewTokenBlock>(&raw);
            }
            Some(Ssu2BlockType::PathChallenge) => check_block::<PathChallengeBlock<'_>>(&raw),
            Some(Ssu2BlockType::PathResponse) => check_block::<PathResponseBlock<'_>>(&raw),
            Some(Ssu2BlockType::FirstPacketNumber) => {
                check_block::<FirstPacketNumberBlock>(&raw);
                check_reparse::<FirstPacketNumberBlock>(&raw);
            }
            Some(Ssu2BlockType::Padding) => check_block::<PaddingBlock<'_>>(&raw),
            // 12/15 (`NextNonce`/`IntroKey`) разбираются на уровне
            // заголовка сессии, а не как блоки. Неизвестный тип должен
            // пересобираться «как есть», не превращаясь в другой.
            Some(Ssu2BlockType::NextNonce | Ssu2BlockType::IntroKey) | None => {
                let mut out = Vec::new();
                write_raw_block(&mut out, raw.block_type, raw.body)
                    .expect("raw block с длиной из wire влезает в u16");
                assert_eq!(out.len(), raw.body.len() + 3);
                assert_eq!(out[0], raw.block_type);
                assert_eq!(&out[3..], raw.body);
            }
        }
    }
});
