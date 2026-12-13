# За что банит i2pd и Java-роутер (памятка)

Собрано 2026-12-07 из ответов `orignal` в IRC (`#dev`,
`irc.ilita.i2p`) на вопрос «что нужно реализовать, чтобы роутер не улетел
в бан» и из кода i2pd `c536494c`. Java-роутер локально недоступен —
там только то, что сказал `orignal`; i2pd проверяем по исходникам.

## Что сказал `orignal`

- «i2pd банит, если опубликованный адрес не совпадает с реальным».
- «Java ещё банит Tor-адреса» (выходные узлы Tor).
- «И если много запросов туннелей прёт» — бан на короткое время.
- «А ещё баню за расхождение статического ключа в `RouterInfo` и в
  `SessionConfirmed`».
- Сам `orignal` тоже регулярно ловит баны «за транзитные запросы».

## Как это выглядит в i2pd

### 1. Несовпадение статического ключа

Бан IP на `IP_BAN_TIME = 1800` с + случайный разброс до
`IP_BAN_TIME_VARIANCE = 540` секунд (`libi2pd/Transports.h:130-131`,
`Transports::AddBan`, `Transports.cpp:1485-1491`), т.е. 30-39 минут.

- SSU2: `s` из `RouterInfo` не совпал с ключом рукопожатия в
  `SessionConfirmed` → `AddBan`, но только если адрес RI
  *опубликован* (`SSU2Session.cpp:1415-1420`).
- SSU2: неизвестный/битый блок в `SessionConfirmed` → `AddBan` при
  опубликованном адресе (`SSU2Session.cpp:1445-1451`).
- NTCP2: то же самое — `m_RemoteStaticKey` не совпал с `s` из RI →
  `AddBan` + `Terminate` (`NTCP2.cpp:1114-1119`).
- NTCP2: неопубликованный адрес не банится, но сессия рвётся.

У нас есть обе части: `published_static_key_mismatch` + `BanList::ban`
в `src/ssu2_pool.rs` и `src/ntcp2_pool.rs` (итерация 18).

### 2. Опубликованный адрес не совпадает с реальным

Проверяется в `SessionConfirmed`, когда адрес помечен как published и
его host не равен IP, с которого пришло соединение:

- SSU2: `m_Address->published && m_RemoteEndpoint.address() != host` →
  сессия не принимается. Для «старого» RI (timestamp в RI старее, чем
  в netDb) профиль помечается `Duplicated()`; для нового — только
  `LogInfo` (`SSU2Session.cpp:1401-1413`).
- NTCP2: то же + `SendTerminationAndTerminate(eNTCP2Banned)` при
  расхождении (`NTCP2.cpp:1088-1112`); для старого RI с уже
  `Duplicated`-профилем — тоже `eNTCP2Banned` (`NTCP2.cpp:1078-1087`).
- IPv6: для обычных адресов сравниваются первые 8 байт (`/64`), для
  Yggdrasil — байты 1..8 (одна подсеть), «temporary address» — как в
  коде (`NTCP2.cpp:1098-1102`, `SSU2Session.cpp:1404-1408`).

Практический вывод: публиковать в RI только тот адрес/порт, с которого
нас реально видно (NAT/UPnP!), обновлять RI при смене IP, не
публиковать локальные адреса при `reservedrange = true`. Иначе каждый
входящий рвёт `SessionConfirmed` и мы копим `Duplicated`/баны.

### 3. Старый или «из будущего» RouterInfo

- старше `NETDB_MIN_EXPIRATION_TIMEOUT` (90 минут) →
  `eNTCP2Message3Error` (`NTCP2.cpp:1047-1052`), SSU2 — отказ;
- timestamp в будущем больше чем на
  `NETDB_EXPIRATION_TIMEOUT_THRESHOLD` (2 минуты) — то же;
- версия ниже `NETDB_MIN_ALLOWED_VERSION` (0.9.57,
  `libi2pd/NetDb.hpp:58`) и не high-bandwidth → `eNTCP2Banned`
  (`NTCP2.cpp:1058-1063`); в SSU2 то же условие с отказом
  (`SSU2Session.cpp:1367`).

### 4. Слишком много build-запросов туннелей

В i2pd явного «IP-бана за флуд build» нет: при переполнении таблицы
участия он отвечает отказом, а профиль копит `declined`, после чего
роутер перестаёт выбираться первым/последним хопом
(`RouterProfile::IsDeclinedRecently`, `IsLowPartcipationRate`,
`Profiling.cpp:196-251`). Со слов `orignal`, **Java** за поток
транзитных запросов банит IP на короткое время. Вывод для нас: не
слать build пачками (у нас лимит 3 за тик, `TUNNEL_POOL_MAX_NUM_BUILD_REQUESTS`),
не пересоздавать туннели раньше срока и отвечать на чужие запросы
отказом, а не молчанием (молчание = `nonreplied`, тоже ухудшает
профиль).

### 5. Tor-адреса

Java банит выходные узлы Tor. На нашей стороне не исправить: не
запускать роутер за Tor.

### 6. Профиль `RouterInfo` (`Duplicated`, `Unreachable`)

Это не бан IP, но роутер перестают выбирать:

- `Duplicated` ставится, когда нам прислали RI с более старым
  timestamp, чем уже лежит в netDb (`NTCP2.cpp:1074-1087`,
  `SSU2Session.cpp:1401-1413`);
- `Unreachable` — после неудачных входящих; сбрасывается через
  `PEER_PROFILE_UNREACHABLE_INTERVAL = 480` секунд;
- `IsBad` также смотрит на declined/nonreplied (`Profiling.h:61-116`).

### 7. Невалидный блок в хвосте `SessionConfirmed` (SSU2)

i2pd обрабатывает остаток payload'а `SessionConfirmed` после блока
`RouterInfo` тем же `HandlePayload`, что и data-пакеты
(`SSU2Session.cpp:1455`). Если там окажется I2NP-блок короче 9 байт,
I2NP-блок больше буфера `NewI2NPShortMessage`/`NewI2NPTunnelMessage`,
`FirstFragment` не по размеру или слишком большой `FollowOnFragment`
(`:1852`, `:1859`, `:2231`, `:2238`, `:2291`), выставляется
`m_IsInvalidMessage`, и рукопожатие отвергается: сессия не переходит в
`Established`, а если адрес собеседника в RI опубликован — его IP
уходит в `AddBan` (`:1459-1465`). Неопубликованный адрес не банится.

Наш аналог: `Ssu2Connection::recv_session_confirmed` разбирает хвост
через `Ssu2DataSession::apply_blocks` в состоянии `SessionCreatedSent`,
`ConnReport::confirmed_extras` отдаёт отчёт пулу; `Ssu2Pool::apply_report`
применяет его (I2NP/`RouterInfo`/`Termination`) до `QuickAck`/
`Established`, а при `invalid_message` банит опубликованный адрес и
снимает сессию (`src/ssu2_conn.rs`, `src/ssu2_pool.rs`). Проверки длины
блоков живут в `src/ssu2_recv.rs` (`handle_payload`).

## Что должны гарантировать мы (чек-лист для uu_i2p)

1. `s` в нашем `RouterInfo` — тот же ключ, которым мы делаем
   рукопожатие во всех транспортах (у нас один `I2PX25519Keys` на
   `Ntcp2Local`/SSU2 — проверить при появлении отдельных ключей).
2. Публикуемый адрес/порт = реальный внешний (NAT, смена IP → сразу
   пересобрать RI и разослать `DatabaseStore`/свой RI по сессиям).
3. `timestamp` RI — актуальный, не старше 90 минут и не в будущем.
4. `router.version` ≥ 0.9.57 или флаг high-bandwidth (у нас 971).
5. Не флудить build-запросами и не молчать на чужие build: отказ
   лучше тишины.
6. Принимать чужие `SessionConfirmed` так же строго, как i2pd
   (иначе сами становимся удобной мишенью для спуфинга и «дублей»).

## Где это у нас

| проверка | SSU2 | NTCP2 |
| --- | --- | --- |
| подпись и разбор RI | `confirm_ssu2` | `confirm_ntcp2` |
| свежесть/будущее | есть | есть |
| версия ≥ 0.9.57 | есть | есть |
| вставка RI в netDb до проверок | есть (`attach_netdb`) | есть (`attach_netdb`) |
| published host == peer IP | есть | есть |
| `s` == ключ рукопожатия | есть | есть |
| бан IP при `s`-mismatch | есть (`BanList`) | есть (`BanList`) |
| бан IP при невалидном блоке в хвосте `SessionConfirmed` | есть (`BanList`, только published) | — (в NTCP2 хвоста нет) |
| «старый RI» + `Duplicated` | есть | есть |
| пометка `Duplicated` при host mismatch старого RI | есть | есть |

Разбор `SessionConfirmed` общий: `src/session_confirmed.rs`, шов
`SessionConfirmedNetDb`, фаззер `fuzz/fuzz_targets/SessionConfirmed.rs`
(независимое ожидание из сырых полей входа).

## Grep-выражения

```sh
grep -rn "AddBan\|IsBanned" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/*.cpp
grep -n "Host mismatch" -B6 -A12 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NTCP2.cpp
grep -n "Wrong static key" -B6 -A6 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/SSU2Session.cpp
grep -n "NETDB_MIN_ALLOWED_VERSION\|NETDB_MIN_EXPIRATION_TIMEOUT\|NETDB_EXPIRATION_TIMEOUT_THRESHOLD" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDb.hpp
grep -n "confirm_ssu2\|confirm_ntcp2\|SessionConfirmedNetDb" -A40 src/session_confirmed.rs
grep -n "process_session_confirmed" -A80 src/ntcp2.rs
```
