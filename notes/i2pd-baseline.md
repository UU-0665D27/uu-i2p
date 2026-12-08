# Зафиксированный базовый i2pd

Обновлено 2026-12-07 (вечер): источник `/home/u_uu/Documents/o/code/c/I2PD`
пересобран на `3.0.0-245-gc536494c`, там же лежат все четыре бинарника.
Предыдущий срез — `3.0.0-244-ga75bfb78` (описан ниже), он отличался одним
коммитом про `m_Profile`.
Это **единственный** эталон: ссылки `File.cpp:line` в `src/` и в
`notes/` проверяются по этому дереву.

## Источник

| поле | значение |
| --- | --- |
| путь | `/home/u_uu/Documents/o/code/c/I2PD` |
| remote | `origin` = `github.com:PurpleI2P/i2pd.git` (push — `uu/i2pd.git`) |
| ветка | `openssl` (== `origin/openssl`, `origin/HEAD`) |
| HEAD | `c536494c6bd519e2f41b2095fa4ba431c4f5056c` |
| describe | `3.0.0-245-gc536494c` |
| дата коммита | 2026-12-07 18:31:33 -0500 (atomic pointer to `m_Profile`) |
| базовый тег | `3.0.0` = `137dde2f433b2142eec7a2307608d7d082be086f` |

Исходники лежат подкаталогами: `libi2pd/`, `libi2pd_client/`, `daemon/`,
`tests/`, `fuzzers/`; бинарники `i2pd_*` — неотслеживаемые файлы в корне.

Комментарии вида `File.cpp:line` в `src/` и старых разделах `notes/todo`
сняты со старого дерева `bbfd3485` и **не гарантированно совпадают** с
`c536494c`: при правке модуля номера строк нужно сверять заново
(`grep -n "<функция>" <файл>`), а не доверять записанному.

Локальные незакоммиченные правки:

- `daemon/UnixDaemon.cpp` (+78 строк) — подмена
  `std::__glibcxx_assert_fail` своей реализацией, печатающей assert и
  `boost::stacktrace` (нужно для стектрейсов в asan+ubsan). Копия —
  `notes/i2pd-baseline-UnixDaemon.patch`.
- `libi2pd/Base.cpp` — явные `unsigned char`-касты в base64, чтобы
  заглушить benign UBSan. Копия —
  `patch-0001-base-silence-benign-ubsan.patch` в корне `I2PD`.

## Сборки

В `/home/u_uu/Documents/o/code/c/I2PD/` четыре бинарника
`3.0.0-245-gc536494c` (2026-12-07 23:43-23:56), полная пересборка
`./uu_build.sh` заняла ~5 мин 18 с:

| файл | размер |
| --- | --- |
| `i2pd_asan_ubsan_3.0.0-245-gc536494c` | 310 623 104 Б |
| `i2pd_fast_debug_3.0.0-245-gc536494c` | 144 298 296 Б |
| `i2pd_tsan_3.0.0-245-gc536494c` | 155 329 984 Б |
| `i2pd_cpu_3.0.0-245-gc536494c` | 13 220 560 Б |

`tsan` и `cpu` — новые варианты сборки (раньше были только asan+ubsan и
fast_debug). Старые `…_3.0.0-244-ga75bfb78`, `…_3.0.0-92-gb8936035`,
`…_3.0.0-5-g9725b8b2` и `…_3.0.0-20-g5bcf6101` устарели.

## Стенд

`~/.local/opt/i2pd-uu/run-ssu2.sh` переведён на новый бинарник
(2026-12-07, повторно после обновления до `c536494c`):

```sh
I2PD=/home/u_uu/Documents/o/code/c/I2PD/i2pd_asan_ubsan_3.0.0-245-gc536494c
```

Старый процесс остановлен через `kill -9 <pid>` (именно так: asan-бинарник
после `killall` зависает), скрипт сам почистил datadir и поднял новую
версию. Живой прогон `tests/live_i2pd_ssu2.rs` на новом стенде зелёный,
разбор — в `notes/router-live-i2pd.md` (раздел «Стенд переведён на
`3.0.0-244-ga75bfb78`», повторный перевод на `3.0.0-245-gc536494c` там же).

- лог: `/tmp/opencode/i2pd-ssu2.log`; SSU2 `127.0.0.1:12345`,
  NTCP2 `:12346`, HTTP-прокси `:4445`;
- RI для live-тестов: `~/.local/opt/i2pd-uu/datadir/router.info`.

При старте asan+ubsan-сборки в логе UBSan-сообщения, все не про наш код:
`libi2pd/SSU2.cpp:176` (усечение MTU, `notes/i2pd-bugs.md` п. 27), шум
`libstdc++` (`ext/atomicity.h:120`, `shared_ptr` в `LogPrint`) и начиная с
`c536494c` — переполнение в `libstdc++` `format`/`chrono` при печати
времени в лог (`chrono:1780`, `1470026 + 4293499296`; `--logclftime`).

## Что приехало в `bbfd3485..a75bfb78` (только то, что нас касается)

Транспорты:

- `253b060a`, `f20c084e` — лимит `m_IncompleteMessages`
  (`SSU2_MAX_NUM_INCOMPLETE_MESSAGES = 256`), при переполнении эвикция
  недособранных старше `SSU2_INCOMPLETE_MESSAGES_EVICTION_TIMEOUT = 5` с
  (для first fragment и для follow-on); иначе новый дропается.
- `8f51358f` — `FromNTCP2()` вызывается и для сообщения, собранного из
  out-of-sequence follow-on.
- `6a8fb1cf` — блок `Address` игнорируется в состояниях
  `TokenRequestReceived`/`SessionRequestReceived` (anti-spoofing нашего
  внешнего IP через TokenRequest).
- `21090583`, `3ae3c99b`, `0c55911d`, `cbd31492` — контейнеры
  (intrusive list / `unordered_flat_map`), без изменения протокола.
- `6575efa0` — не обновлять внешний IP «unspecified»-адресом.
- `979a2074`, `2aed0b7e`, `77ffa86e`, `f0a9258b` — PQ follow-on NSR
  (SSU2 v3/v4; мы сознательно на v2).

Туннели:

- `c4c5ad15`, `d6f991a6`, `7132bd07`, `e5c3ef3b` — правило числа записей
  build: `recordClass = hops + 1` в обе стороны, 4 → 4 (но **1 из 16**
  short-build несёт 5-ю запись как cover), 5 → 5, ≥6 → 8; выбранное число
  запоминается в конфиге и в `Tunnel` (см. итерацию 14 в `notes/todo`).
- `9e3e5165` — `SetRecreated` для исходящего туннеля.
- `6c11b662` — `TunnelPool::Reconfigure` заново зажимает variance, чтобы
  hops остались в границах.
- `afcaa919`, `b0ef3616` — не создавать туннель под мьютексом, flat_map.

NetDb / LSDB / крипта:

- `0c8c0e85` — проверка длины буфера `DatabaseStore` перед чтением size
  в `NetDb::Store`.
- `117364a0` — `CreateDatabaseStoreMsg` выделяет буфер по длине LeaseSet.
- `a4891998` — валидность remote LeaseSet сбрасывается до разбора и
  выставляется только при успехе (`SetIsValid`), т.е. нет in-place
  обновления невалидным LS.
- `b8936035` — не парсить LeaseSet1, пришедший из ECIES-сессии.
- `6420b663` — `ElGamalDecrypt` возвращает `false`, если расшифрованное
  значение не влезает в буфер.
- `38c987d2` — ECDSA: проверка результата `Sign` (не оставлять подпись
  неинициализированной, не разыменовывать NULL).
- `ff9a00a5`, `a2cc539a` — GOST: проверка `0 < r,s < q`, инкрементальный
  хеш совпадает с one-shot.
- `55fde4b6` — исправлена верхняя граница `198.18.0.0/15` в
  `IsInReservedRange` (наш `notes/i2pd-bugs.md` §10).

Streaming:

- `fd436b14` — `m_NACKedPackets` стал intrusive-list'ом значений, а
  список чистится в начале обработки ACK (наш §26; фикс совпал с
  предложенным нами).
- `aec25b35` — проверка длин streaming-опций и tunnel-clove перед чтением.
- `5ba569ed` — не рвать активный поток при потере пакета 1.

Клиенты (не наш профиль, но пересекается с баг-заметками): `de22c170`
(переполнения в I2CP/SOCKS/SAM, включая нулевой host — §24).

Статусы наших баг-записей по этому обновлению — в шапке
`notes/i2pd-bugs.md`.

## Что приехало в `a75bfb78..c536494c`

Один коммит `c536494c` «atomic pointer to m_Profile when possible»:

- `RouterInfo::m_Profile` под `#ifdef __cpp_lib_atomic_shared_ptr` стал
  `mutable std::atomic<std::shared_ptr<RouterProfile>>`; чтение/запись —
  `load()`/`store()`, `HasProfile()` — `(bool)m_Profile.load()`;
- `GetProfile()` по-прежнему может посчитать профиль дважды при гонке
  «увидели null в двух потоках» — это осознанно безвредно (так и написал
  `pobregato` в IRC);
- у нас `RouterInfo` профиль не хранит: он лежит отдельно
  (`src/profiling.rs` + будущий глобальный пул), поэтому патч к нам
  напрямую не применим. Если/когда будем кешировать профиль внутри
  `RouterInfo`, брать не `Mutex`, а атомарный указатель
  (`ArcSwap`-подобный или `Mutex<Option<Arc<_>>>` с документированной
  гонкой) — иначе получим ту же гонку `shared_ptr`.

## Как обновлять

```sh
cd /home/u_uu/Documents/o/code/c/I2PD
git pull
git rev-parse HEAD; git describe --tags --always
./uu_build.sh                       # тихая сборка, ждать ~4 с
# бинарники появляются рядом; никуда копировать не нужно
# затем поправить I2PD= в ~/.local/opt/i2pd-uu/run-ssu2.sh и kill -9 старого процесса
```

После этого дописать строку в историю ниже, обновить шапку
`notes/i2pd-bugs.md` (что исправлено/открыто) и перепроверить grep'ом
комментарии с номерами строк по изменившимся `.cpp`/`.hpp`.

## История

| дата | наша ветка | i2pd (I2PD) | стенд |
| --- | --- | --- | --- |
| 2026-10-25 | `928f217` | `5bcf6101` / 3.0.0-20-g | 3.0.0-20-g (asan+ubsan) |
| 2026-10-25 | `6ded7e9` | `5bcf6101` / 3.0.0-20-g | 3.0.0-20-g (asan+ubsan) |
| 2026-10-27 | `6ded7e9` | `bbfd3485` / 3.0.0-41-g | 3.0.0-20-g (asan+ubsan) |
| 2026-12-07 | `11b5887` | `a75bfb78` / 3.0.0-244-g | 3.0.0-92-gb8936035 (старый) |
| 2026-12-07 | `11b5887` + итерации 14-15 | `a75bfb78` / 3.0.0-244-g | 3.0.0-244-ga75bfb78 (в `run-ssu2.sh`) |
| 2026-12-07 | `11b5887` + итерации 14-17 | `c536494c` / 3.0.0-245-g | 3.0.0-245-gc536494c (в `run-ssu2.sh`) |
