# Баги и уязвимости в самом i2pd

Список находок по коду i2pd (не по нашему порту). Референс-клон для разбора:
`/home/u_uu/Documents/o/code/c/I2PD/libi2pd` (по состоянию на 2026-12-07 ещё HEAD
`bbfd3485`, зеркало отстаёт от источника; см. `notes/i2pd-baseline.md`).
Нумерация — сквозная, чтобы на неё ссылаться из коммитов и заметок.

Пункты 1-4 найдены на HEAD `7ab983ac`, пункты 5-11 — на `79ae673d`,
пункт 12 — на `5bcf6101` (там же он и исправлен), пункт 13 — на
`3.0.0-40-g67714be7` (исправлен в `bbfd3485`). При обновлении зеркала до
`5bcf6101` (2026-10-25) статусы 1-11 перепроверены по diff'у: в
`9725b8b2..5bcf6101` менялись только `libi2pd/Signature.cpp`,
`libi2pd_client/Torrents*`, `Makefile.linux` и UPnP-патч, ни один из
пунктов 1-11 эти файлы не затрагивает — значит, все они по-прежнему не
исправлены.

Пункты 15-16 найдены на `3.0.0-90-ge20cf4c9` в сборке `i2pd-fuzzing`
(ASan+UBSan, фаззеры `fuzz_leaseset*`). Для 16 сетевой путь через
ECIES-сессию закрыт в `b8936035`; сам off-by-one в
`ExtractExpirationTimestamp` при этом не исправлен.

**Перепроверка 2026-12-07 на `3.0.0-244-ga75bfb78`** (все 26 пунктов по
коду HEAD, `notes/i2pd-baseline.md`). Затем эталон сдвинулся на
`3.0.0-245-gc536494c` (`c536494c`, atomic `m_Profile` в `RouterInfo`) —
на статусы ниже это не влияет, разобран один коммит:

- исправлено апстримом: **10** (`55fde4b6`), **24** (`de22c170`),
  **26** (`fd436b14`, фикс совпал с предложенным нами);
- по-прежнему открыто: **15, 16, 18, 19, 21, 22, 23, 25** (проверено
  по коду; см. отметки в разделах);
- не перепроверялось после обновления (SSU2/ECIES-код переписан,
  номера строк уже неактуальны): **1–9, 11, 14, 17, 20**.

Новый пункт, найденный на этом же стенде (не из перепроверки): **27** —
усечение MTU в `SSU2Server::SetLocalAddress` (UBSan на loopback с MTU
65536).

Дополнительно к 12: тот же класс ошибки («не проверять
`EVP_DigestSign*`/`d2i_*`, оставить подпись неинициализированной») был в
`ECDSASigner::Sign`; закрыт `38c987d2` (2026-12-07) — `memset`
подписи, проверка контекста, результата и `d2i_ECDSA_SIG`.

Для каждой находки: что именно, где, как воспроизводится, чем грозит и в каком
фиксе (если есть) i2pd это починил.

---

## 1. ECIES-X25519: null-deref в `HandleNextKey` (remote crash)

- Файл: `ECIESX25519AEADRatchetSession.cpp`, `HandleNextKey` (forward-ветка).
- До фикса `m_NextReceiveRatchet->key` не проверялся, и код делал
  `m_NextReceiveRatchet->key->Agree(...)` при `key == nullptr` → SEGV в
  `i2p::crypto::X25519Keys::Agree` (`Crypto.cpp:319`).
- Триггер: established-сессия + garlic-блок `NextKey` c `flag` без
  `REVERSE_KEY_FLAG` и без `REQUEST_REVERSE_KEY_FLAG` (`newKey == false`) при
  пустом ключе свежесозданного `DHRatchet`.
- Последствие: детерминированный remote-crash роутера/дестинейшена.
- Фикс: `e5621949` — «chech ratchets payload size and key».
- Подтверждено живым POC (2026-10-17): `examples/uu-i2p-poc-i2pd-dest-nextkey.rs`
  доводит destination i2pd (httpproxy) до строки фикса
  `Garlic: Forward next key received, but key is not set` — до фикса здесь был
  null-deref. Разбор и полный лог: `notes/ecies-nextkey-vuln.md` §7.
- Разбор: `notes/ecies-nextkey-vuln.md`.

## 2. ECIES-X25519: OOB-чтение в `HandlePayload` (усечённый заголовок блока)

- Файл: `ECIESX25519AEADRatchetSession.cpp`, `HandlePayload`.
- `while (offset < len)` при 1–2 байтах хвоста payload читает `size` за концом
  буфера (`bufbe16toh (buf + offset)`).
- Последствие: OOB-read (утечка/креш под ASan; сам по себе minor).
- Фикс: `cc77898b` — «check the whole block header fits before reading block
  size in ratchets payload» (плюс `if (len < 3) return;` из `e5621949`).

## 3. SSU2: троттлинг переотправки не работает (`Resend`)

- Файл: `SSU2Session.cpp:616`, `SSU2Session::Resend`.
- Код:
  ```cpp
  if (ts + SSU2_RESEND_ATTEMPT_MIN_INTERVAL < m_LastResendAttemptTime) return 0;
  m_LastResendAttemptTime = ts;
  ```
  `m_LastResendAttemptTime` инициализируется нулём и всегда равен `ts`
  предыдущего вызова, а `ts` монотонно растёт. Условие «предыдущая попытка
  больше чем на 3 мс в будущем» практически недостижимо, поэтому лимит
  `SSU2_RESEND_ATTEMPT_MIN_INTERVAL` (3 мс) никогда не срабатывает.
- Очевидно задумывалось наоборот: `ts < m_LastResendAttemptTime +
  SSU2_RESEND_ATTEMPT_MIN_INTERVAL` → `return 0`.
- Последствие: `Resend` можно вызвать сколько угодно часто; сам лимит
  задумывался против шторма переотправок. Не security, но логическая ошибка.
- Статус: **исправлено апстримом** `b14a4eb9` (PR #2693, 2026-12-09):
  ```cpp
  if (ts < m_LastResendAttemptTime + SSU2_RESEND_ATTEMPT_MIN_INTERVAL) return 0;
  ```
- У нас: `Ssu2Policy::can_attempt_resend` (`src/ssu2_policy.rs`) повторяет
  исправленное условие (`now >= last + MIN`), тест —
  `tests/ssu2_policy.rs::can_attempt_resend_throttles_min_interval`. Тик
  переотправки — `SessionTimers::resend_step` (`src/ssu2_timers.rs`).

## 4. `std::string_view`: assert при подсчёте длины — точка DoS

- `std::string_view::substr (pos, ...)` требует `pos <= size()`: иначе в
  libstdc++ бросается `std::out_of_range`, а с `-D_GLIBCXX_ASSERTIONS` (в
  релизных сборках часто включено харденингом) срабатывает
  `__glibcxx_assert` → `abort`.
- Так как `string_view`'ы в i2pd строятся прямо над сетевыми буферами
  (HTTP/reseed/webconsole, разбор `Host`/заголовков, Base32/Base64,
  `ExtractIdentHashes`), необработанное исключение/ассерт = remote DoS:
  процесс роняет не атакующий код, а сам парсер.
- **Считаем этот класс точкой DoS**, наравне с сетевыми входами. Конкретные
  места под подтверждение (TODO): `HTTP.cpp` (`HTTPReq::parse`, `strsplit`,
  `parse_header_line`, `URL::parse`), `Identity.cpp::ExtractIdentHashes`,
  `Tag.h::FromBase64`, `Base.h/.cpp` (`Base32ToByteStream`,
  `Base64ToByteStream`).
- TODO(uu): найти конкретный вход с атакующим `pos`/`length`, оформить
  отдельным пунктом с точным стеком.

## 5. SSU2: `TokenRequest` и `Retry` не переотправляются

- Файл: `SSU2Session.cpp`, `SendTokenRequest` (`:1475`), `SendRetry` (`:1562`).
- Каждый handshake-пакет, который i2pd умеет повторять, кладётся в
  `m_SentHandshakePacket` (`SendSessionRequest` `:733`, `SendSessionCreated`
  `:963`, `SendSessionConfirmed` `:1135`), а `Resend` раз в
  `SSU2_HANDSHAKE_RESEND_INTERVAL` (1 с) зовёт `ResendHandshakePacket`
  (`:619-625`). `SendTokenRequest` и `SendRetry` в `m_SentHandshakePacket`
  ничего не кладут, поэтому повторить их нечем.
- При этом `Resend` для них всё равно вызывается: `SSU2Server::HandleResendTimer`
  обходит и `m_PendingOutgoingSessions` (`SSU2.cpp:1232`), где живёт сессия
  Alice до `ProcessSessionCreated`.
- Последствие: одна потерянная UDP-датаграмма (`TokenRequest` от Alice или
  `Retry` от Bob) лечится только `SSU2_CONNECT_TIMEOUT` (5 с) — сессия просто
  падает по таймауту, хотя у i2pd есть всё, чтобы повторить пакет.
  Состояния на стороне Bob при этом не остаётся вовсе: `ProcessTokenRequest`
  (`:1519`) возвращает `true`, но сессию в `m_Sessions` добавляет только
  `ProcessSessionRequest` (`m_Server.AddSession`), так что временный объект
  сессии из `ProcessNextPacket` (`SSU2.cpp:778-782`) умирает вместе с
  обработчиком.
- Статус: в локальном клоне (`79ae673d`) не исправлено.
- У нас: `ConnReport::packets` повторяются одинаково для всех handshake-пакетов
  (`Ssu2Connection::remember_handshake` + `poll_resend`), так что `TokenRequest`
  и `Retry` переотправляются как в исправленном варианте.

## 6. SSU2: повторный `SessionRequest` в `SessionCreatedSent` игнорируется

- Файлы: `SSU2.cpp:712-718`, `SSU2Session.cpp:1227-1232`.
- Пакет для сессии в состоянии `SessionCreatedSent` уходит в
  `ProcessSessionConfirmed`, потому что диспетчер i2pd выбирает обработчик по
  состоянию сессии, а не по типу пакета. Тот снимает маску второй половины
  заголовка ключом `k_header_2` из Noise-состояния, видит там `SessionRequest`
  вместо `SessionConfirmed` и возвращает `true`, не отвечая ничего
  (`// TODO: queue up`).
- То есть повторный `SessionRequest` от Alice не приводит ни к повтору
  `SessionCreated`, ни к завершению сессии: i2pd полагается на свой
  `SSU2_HANDSHAKE_RESEND_INTERVAL` (1 с) для повтора `SessionCreated`.
- Последствие: при потере `SessionCreated` рукопожатие ждёт до секунды, хотя
  повторный `SessionRequest` — явный сигнал, что пакет не дошёл. Плюс сессия
  висит в `m_Sessions` до общего таймаута.
- Статус: в локальном клоне (`79ae673d`) не исправлено.
- У нас: поведение повторено намеренно (`PoolState::deliver`, проверка типа по
  `session_confirmed_header_key()`) — иначе расходились бы с i2pd; в коде это
  отмечено комментарием (исправленный вариант — отвечать на повторный
  `SessionRequest` повтором `SessionCreated`).

## 7. SSU2: запись `m_PendingOutgoingSessions` переживает неудачное подключение

- Файлы: `SSU2.cpp`, `RemoveSession` (`:504`), `HandleConnectTimer` /
  `Terminate` (`SSU2Session.cpp:146`, `:279`), разбор в `SSU2Server::ProcessNextPacket`
  (`:755-766`), очистка в `HandleTerminationTimer` (`SSU2.cpp:1094-1105`).
- Исходящая сессия живёт в `m_PendingOutgoingSessions` (ключ — endpoint) до
  принятого `SessionCreated`. Запись удаляется ровно в двух местах: успешный
  `ProcessSessionCreated` (`SSU2.cpp:762`) и `HandleTerminationTimer`, когда
  `IsTerminationTimeoutExpired` (`:1099`).
- Connect-таймаут (`SSU2_CONNECT_TIMEOUT`, 5 с) зовёт `Terminate()`, тот —
  `m_Server.RemoveSession (m_SourceConnID)` (`SSU2Session.cpp:308`), а
  `RemoveSession` чистит только `m_Sessions`; `m_PendingOutgoingSessions` не
  трогает. (`HandleTerminationTimer` рядом специально закомментировал
  `Terminate()` — расчёт на то, что запись уберёт метла.)
- Метла (`HandleTerminationTimer`) ходит раз в `SSU2_TERMINATION_CHECK_TIMEOUT`
  (23 с) ± 5 с, а порог для ещё не установленной сессии — тот же
  `SSU2_CONNECT_TIMEOUT` (5 с: базовый конструктор `TransportSession` получает
  его как termination timeout, `Established()` поднимает до
  `SSU2_TERMINATION_TIMEOUT` только после установления).
- Последствие: после одной неудачной попытки подключения (`CreateSession` →
  таймаут) запись живёт ещё ~23-28 с, и всё это время
  `CheckPendingOutgoingSession` (`SSU2.cpp:865`) заставляет `CreateSession`
  для того же endpoint вернуть `false`, а входящие пакеты с этого endpoint
  уходят в уже завершённую сессию (`ProcessRetry`), а не в новую. То есть
  повторное подключение к узлу откладывается на десятки секунд.
- Статус: в локальном клоне (`79ae673d`) не исправлено.
- У нас: `remove_session` чистит `by_endpoint`/`by_ident` вместе с сессией, так
  что endpoint освобождается сразу; зафиксировано тестом
  `pending_endpoint_blocks_duplicate_connect_until_session_dies`
  (`tests/ssu2_pool.rs`).

## 8. SSU2: рассинхрон часов в рукопожатии — причина завершения вместо решения

- Файлы: `SSU2Session.cpp` — `HandleDateTime` (`:1964`), `ProcessSessionRequest`
  (`:944-955`), `SendRetry` (`:1562`), `ProcessRetry` (`:1602`),
  `HandlePayload`/Termination (`:1843`), `SendTermination` (`:3286`).
- Что не так: `HandleDateTime` в фазах `SessionRequestReceived`,
  `TokenRequestReceived`, `Established` при `|offset| > SSU2_CLOCK_SKEW` (60 с)
  просто пишет `m_TerminationReason = ClockSkew` и ничего больше. А эта
  переменная в рукопожатии используется как **управляющий флаг**: сразу после
  `HandlePayload` в `ProcessSessionRequest` стоит
  `if (m_TerminationReason == NormalClose) SendSessionCreated(); else SendRetry();`.
  То есть рассинхрон часов превращается в «ответить `Retry` вместо
  `SessionCreated`».
- Усугубляет `SendRetry`: токен он кладёт только при `NormalClose`
  (`:1577`), а `Termination`-блок — наоборот, только когда причина **не**
  `NormalClose` (`:1586`). Значит `Retry` про рассинхрон часов всегда приходит
  с нулевым токеном.
- На стороне Alice `ProcessRetry` разбирает payload (`HandlePayload` видит
  `Termination` с причиной `ClockSkew` и делает `Done()`), после чего упирается
  в `if (!token) return false` и пишет в лог `SSU2: Retry token is zero`
  (комментарий рядом: «we should handle payload even for zero token to handle
  Datetime block and adjust clock in case of clock skew»). В итоге в логе
  причина — «нулевой токен», а не рассинхрон часов.
- Там же мёртвый код: `if (m_TerminationReason == IncompatibleVersion) m_Version = 2;`
  (`:1639`) стоит **до** проверки нулевого токена, а `Retry` с
  `Termination(IncompatibleVersion)` всегда с нулевым токеном (см. выше).
  Значит понижение версии (PQ → 2) в рамках одной попытки недостижимо: вместо
  повторного `SessionRequest` на версии 2 Alice просто ждёт connect-таймаут.
- В установленной сессии та же запись `m_TerminationReason = ClockSkew` не
  читается никем: в data-пути этой переменной не пользуются (только
  `SendRetry`/`SendSessionCreated`, обработка блока `Termination` и
  `SendTermination`). Рассинхрон часов молча игнорируется, а если сессия
  позже закроется по другой причине, `SendTermination` (`:3286`) отправит
  `reason = ClockSkew` — неверную причину.
- Триггер: разница часов между роутерами больше 60 с (или подмена
  `DateTime`-блока в `SessionRequest`).
- Последствие: установление соединения срывается, причём в логах Alice причина
  выглядит как «Retry token is zero»; в установленной сессии рассинхрон часов
  не приводит ни к чему, зато портит причину в `Termination`.
- Статус: в локальном клоне (`79ae673d`) не исправлено.
- У нас: поведение разобрано и повторено на уровне решений — фаза для
  `DateTime` считается по состоянию сессии (`ssu2_engine::handshake_phase`),
  решение отдаётся наружу (`ConnReport::datetime`, `RecvReport::datetime`), а
  `Retry` с блоком `Termination` отвергает соединение сразу
  (`ConnReport::rejected`, `recv_retry`) — без опоры на нулевой токен и с
  понятной причиной в логе. (В i2pd `Termination` вместе с **ненулевым**
  токеном привёл бы к попытке продолжить уже завершённую сессию; такого
  сочетания i2pd не отправляет, у нас это тоже отказ.)

## 9. SSU2: смена адреса собеседника — уборка убивает сессию, а параметры урезаются навсегда

- Файлы: `SSU2Session.cpp` — `ProcessData` (`:1752`), `SendPathChallenge`
  (`:3405`), `CleanUp` (`:3506`), `AdjustMaxPayloadSize` (`:2879`); `SSU2.cpp:1131`
  (`ScheduleCleanup`), `SSU2.h:31` (`SSU2_CLEANUP_INTERVAL = 72`).
- Что не так:
  1. `CleanUp` закрывает сессию по «висящему» челленджу без сверки времени:
     `if (m_PathChallenge) RequestTermination (NormalClose);` (`:3506`).
     Зовётся `CleanUp` по общему таймеру уборки — раз в
     `SSU2_CLEANUP_INTERVAL` (72 с). То есть срок ожидания `Path Response`
     гуляет от «почти сразу» до 72 с: если челлендж отправили незадолго до
     очередного тика уборки, сессию закроют через пару миллисекунд. Для
     законного NAT rebinding этого достаточно, чтобы оборвать живую сессию —
     при том, что данные по старому адресу продолжали бы ходить.
  2. `SendPathChallenge` делает `AdjustMaxPayloadSize (SSU2_MIN_PACKET_SIZE)` и
     `m_WindowSize = SSU2_MIN_WINDOW_SIZE` («reduce to minimum»). До
     `4bf3dbf1` параметры не восстанавливались ни при подтверждении пути, ни
     где-либо ещё: сессия **навсегда** отправляла пакеты с payload ≤ 1220
     байт вместо 1440 (`AdjustMaxPayloadSize` считает от mtu: 1280 против
     1500), окно — 16 пакетов вместо рассчитанного. Урезается при этом
     сторона **отправки** — в ответ на изменение **входящего** пути.
     `4bf3dbf1` («SSU2: restore max payload size after a confirmed path
     response») восстановил только `m_MaxPayloadSize`
     (`SSU2Session.cpp:2001`), окно по-прежнему остаётся минимальным до
     конца жизни сессии (его потом растит congestion control).
- Триггер: собеседник сменил адрес источника (NAT rebinding, смена интерфейса)
  либо адрес подменили (спуфинг).
- Последствие: (1) сессия может закрыться сразу после отправки челленджа —
  обрыв при смене адреса; (2) после смены пути сессия до конца жизни шлёт
  меньше данных в пакете и держит минимальное окно.
- Статус: (1) не исправлено; (2) `m_MaxPayloadSize` исправлен в
  `4bf3dbf1`, окно — нет.
- У нас: `Path Challenge`/`Path Response` реализованы полностью
  (`ssu2_pool::maybe_send_path_challenge`/`send_path_challenge`/
  `send_path_response`; адрес `remote` меняется только по совпавшему ответу).
  Расхождения осознанные: (а) висящий челлендж закрывает сессию **ровно** через
  `SSU2_CLEANUP_INTERVAL` от отправки (сравниваем время, а не «попали в тик»).
  `max payload`/окно урезаем и восстанавливаем как i2pd после `4bf3dbf1`:
  `SendPathChallenge` ставит `max_payload_size(ipv6, 1280)` и
  `SSU2_MIN_WINDOW_SIZE`, подтверждённый `Path Response` возвращает
  `m_MaxPayloadSize` к прежнему (`Ssu2DataSession::max_payload_before_challenge`);
  окно остаётся минимальным, как в i2pd.

## 10. `IsInReservedRange`: перевёрнутая граница диапазона `198.18.0.0/15` (логика)

- Файл: `libi2pd/util.cpp:825` (`i2p::util::net::IsInReservedRange`).
- Что не так: в таблице `reservedIPv4Ranges` строка
  `address_pair_v4("198.18.0.0", "192.19.255.255")` — верхняя граница
  (`192.19.255.255`) **меньше** нижней (`198.18.0.0`). Проверка в цикле
  `if (ipv4_address >= it.first && ipv4_address <= it.second)` для такого
  диапазона не выполняется ни разу (очевидно, опечатка: должно быть
  `198.19.255.255`).
- Что теряется: диапазон `198.18.0.0/15` (IETF benchmarking, RFC 2544) и,
  из-за опечатки, вообще любой адрес в него не считается reserved —
  `IsInReservedRange` для них возвращает `false`.
- Триггер: адрес источника/собеседника из `198.18.0.0/15`.
- Последствие: проверка «reserved» в `Transports` (`reservedrange = true`,
  по умолчанию) пропускает эти адреса. Там, где на неё рассчитывают как на
  фильтр (подключения к приватным/служебным сетям — рядом соседствуют
  `10.0.0.0/8`, `192.168.0.0/16`, `169.254.0.0/16`), защиты нет: i2pd
  готов подключаться к хостам в `198.18.0.0/15` и принимать входящие
  сессии оттуда.
- Статус: не исправлено на `79ae673d` и на `3.0.0-5-g9725b8b2`
  (`libi2pd/util.cpp:826` — граница та же).
- **Исправлено апстримом** в `55fde4b6` («fix end address of
  198.18.0.0/15 in reserved IPv4 ranges», 2026-11-15): верхняя граница
  стала `198.19.255.255`. Проверено на `3.0.0-244-ga75bfb78`
  (`libi2pd/util.cpp:826`).
- У нас: граница правильная (`is_reserved_v4`, `198.18.0.0`–`198.19.255.255`),
  в коде есть комментарий со ссылкой сюда.

---

## 11. `Tunnels::Run`: потерянный wakeup и молчаливый дроп очереди (логика)

- Файлы: `libi2pd/Tunnel.cpp:602-612` (`Tunnels::Run`),
  `libi2pd/Queue.h:75` (`Queue::Wait`). В 2.61.0 код тот же.
- Что не так:
  (а) `Tunnels::Run` разбирает `m_Queue` только когда `m_Queue.Wait (1,0)`
  вернул `true`, а `Queue::Wait` — это `wait_for` без проверки
  `IsEmpty ()`. `Put` уведомляет `m_NonEmpty` под мьютексом, поэтому
  уведомление, пришедшее, пока туннельный поток занят другим делом,
  теряется; следующий `Wait` отсиживает свою секунду, возвращает `false`,
  и сообщение остаётся в очереди до следующего `Put`;
  (б) просроченные элементы очереди отбрасываются **молча** —
  `if (!msg || msg->IsExpired (mts)) continue;` без единого лога.
- Триггер: `TunnelData`/`TunnelGateway` (в том числе `DeliveryStatus` в
  публикации `LeaseSet` и `TunnelTest`) приходят в момент, когда
  туннельный поток занят `ManageTunnels`/`ManageTunnelPools`.
- Последствие: сообщение не обрабатывается и ничем не отмечается в логе.
  Для `TunnelGateway` это потеря `DeliveryStatus` публикации (отправитель
  ретраит публикацию), для `TunnelTest` — вечное «тест не пройден»,
  для `TunnelData` — потеря данных входящего туннеля. В одиночной
  конфигурации (нет транзитного трафика) эффект устойчив.
- Наблюдение живьём: i2pd 2.61.0 принимает наш `TunnelGateway` на уровне
  SSU2 (`SSU2: Block type 3 of size 43`, `SSU2: I2NP message`), но
  туннельный слой не пишет ни `Tunnel: Gateway of ...`, ни `Tunnel: Tunnel
  not found`; копия того же сообщения с `expiration +1 час` тоже исчезает
  молча; при этом собственный `Tunnels: Test of tunnel <id> failed` для
  0-hop inbound-туннеля i2pd вылетает с самого старта, задолго до нашего
  подключения.
- Статус: не исправлено на `79ae673d`; механизм подтверждён только
  чтением кода, отдельного репро на живом трафике (2+ роутера) нет.
  На `3.0.0-5-g9725b8b2` эффект **не воспроизводится**: 0-hop туннели
  проходят тест, наш `TunnelGateway` с `DeliveryStatus` доходит до
  destination. `Tunnel.cpp`/`Queue.h` в диапазоне
  `79ae673d..9725b8b2` не менялись, так что гипотеза о потерянном
  wakeup остаётся неподтверждённой — прежнее наблюдение могло быть
  следствием окружения (debug-сборка/тайминг), а не этого кода.
- Разбор: `notes/router-live-i2pd.md`, раздел «Флудфилл: что видно
  живьём».

## 12. `DSASigner::Sign`: NULL-deref и неинициализированная подпись при отказе OpenSSL (crash)

- Файл: `libi2pd/Signature.cpp`, `DSASigner::Sign` (две ветки: `EVP_DigestSign`).
- Что не так: результат `EVP_DigestSignInit`/`EVP_DigestSign` не проверялся;
  при провале `sign[]` оставался неинициализированным, `l` — равным
  `DSA_SIGNATURE_LENGTH + 8`, `d2i_DSA_SIG` возвращал `nullptr`, и дальше
  шло `DSA_SIG_get0 (sig, ...)` с `sig == nullptr` → разыменование NULL в
  `bn2buf (r, ...)`. Во второй ветке то же самое с `DSA_do_sign`.
- Триггер: OpenSSL 3 без legacy-провайдера (Fedora/RHEL, где DSA-SHA1
  выпилен) — роутер/дестинейшн с DSA-ключом пытается подписать
  `RouterInfo`/`LeaseSet`.
- Последствие: локальный крэш подписавшего; до падения в буфер подписи
  успевали попасть байты стека, то есть даже без падения на проводе
  оказалась бы мусорная подпись.
- Фикс: `b31431ba` (PR #2606) — проверка контекста, результата подписи и
  `d2i_DSA_SIG`, обнуление `signature` перед работой, логирование ошибки.
  Приехал в зеркало с обновлением до `5bcf6101`.
- Разбор: чтение кода, репро не снималось — в нашем порте DSA-подписи нет
  (`src/signature.rs` знает только тип `DsaSha1`, без sign/verify), так что
  баг для нас пока теоретический. Урок общий: выходной буфер не оставлять
  неинициализированным, а `None`/`nullptr` от крипто-бэкенда проверять до
  `get0`.

---

## 13. Streaming: `packet->from` — use-after-free при CLOSE/RESET из сохранённого пакета (crash)

- Файл: `libi2pd/Streaming.cpp`, `Stream::ProcessOptions` (CLOSE/RESET-ветка,
  строка 578) + `Stream::SavePacket` (406).
- Что не так: `SavePacket` кладёт `Packet*` в `m_SavedPackets` вместе с
  `packet->from` — **сырым** указателем на
  `ECIESX25519AEADRatchetSession`. Сессия живёт только на время
  `GarlicDestination::HandleGarlicMessage` (`Garlic.cpp:550`, локальный
  `shared_ptr` умирает на выходе). Когда отложенный пакет позже достаёт
  цикл `Stream::HandleNextPacket` (301-310), `ProcessOptions` для флагов
  CLOSE/RESET делает `packet->from->GetRemoteStaticKey()` на уже
  освобождённой сессии.
- Триггер (все условия обязательны):
  1. у потокового destination'а i2pd уже есть **живая** сессия S2 с нашим
     static-ключом (`ECIESX25519_RESTART_TIMEOUT` = 120 c ещё не вышло);
  2. приходит garlic с **New Session** от того же static-ключа: i2pd
     создаёт одноразовую сессию S, `AddECIESx25519Session`
     (`Garlic.cpp:1108`) видит S2, `CanBeRestarted()` = false, пишет
     `ECIESx25519 session with static key ... already exists` и делает
     `return`, **не сохраняя S**;
  3. внутри этого NS лежит clove `I2NP Data` со streaming-пакетом с
     «дыркой» по seqn (например `seqn=2 | FLAG_CLOSE` при ожидаемом 1) —
     `HandlePayload` обрабатывает его несмотря на отказ, а S идёт в
     `packet->from`;
  4. NS должен прийти не раньше `INCOMING_SESSIONS_MINIMAL_INTERVAL`
     = 200 мс после предыдущего входящего NS (`Garlic.h:58`), иначе он
     вообще не разбирается (`Garlic: Incoming sessions come too often`);
  5. по живой S2 приходит пакет с закрывающим дырку seqn — срабатывает
     цикл сохранённых пакетов и читается освобождённая S.
- Последствие: чтение 32 байт из освобождённой кучи; под ASan —
  `heap-use-after-free` в `memcmp`, без ASan — сравнение с мусором
  (ложный `Remote LeaseSet static key mismatch`/рассинхрон состояния) и
  потенциальный remote-crash.
- Почему не спасает соседняя ветка: в `StreamingDestination::HandleNextPacket`
  (`Streaming.cpp:2331`) перед сохранением пакета для **неизвестного**
  потока стоит `packet->from = nullptr;` (комментарий «session might be
  invalid when saved packet gets handled»). Для **известного** потока
  (`m_IncomingStreams`/`m_Streams`) вызов идёт напрямую в
  `Stream::HandleNextPacket`, обнуления нет — дыра остаётся.
- Фикс в i2pd: **`bbfd3485`** («reset from before saving packet»,
  `3.0.0-41-gbbfd3485`) — `Stream::SavePacket` теперь первым делом делает
  `packet->from = nullptr;` (плюс `insert` → `emplace`, для
  `std::set<Packet*>` это косметика). Проверено живьём на том же PoC:
  ASan-отчётов нет, вместо UAF в логе
  `Streaming: Process seqn=2, flags=2` →
  `Streaming: Missing signature` → `closing stream ... status=5`.
  Побочный эффект: у сохранённого CLOSE/RESET `verified` остаётся
  `false`, поэтому легитимное «отложенное» закрытие идёт не по
  graceful-ветке, а по отказу (`Missing signature` +
  `Unexpected stream status=5`). Поток всё равно завершается, но
  static-ключ больше не сверяется, а лог шумит `error`/`warn`.
- Репро: `examples/uu-i2p-poc-i2pd-streaming-uaf.rs`. Снятый трейс
  до фикса (i2pd `3.0.0-40-g67714be7`, ASan+UBSan):

  ```text
  ERROR: AddressSanitizer: heap-use-after-free ... READ of size 32
      #0 memcmp
      #2 Stream::ProcessOptions            Streaming.cpp:578
      #3 Stream::ProcessPacket             Streaming.cpp:418
      #4 Stream::HandleNextPacket          Streaming.cpp:304
      #6 StreamingDestination::HandleDataMessagePayload  Streaming.cpp:2532
  0x... is located 202 bytes inside of 544-byte region ...
  freed by thread T20 here:
      #12 GarlicDestination::HandleGarlicMessage  Garlic.cpp:550
  ```

  Плюс UBSan до ASan:
  `Streaming.cpp:578:32: runtime error: member call on address ... which
  does not point to an object of type 'ECIESX25519AEADRatchetSession'`.

### Как воспроизвести (ран-бук)

Нужен destination i2pd, который сам пойдёт на наш адрес, — HTTP-прокси
стенда. Со стороны uu-i2p POC играет сервер D и флудфилл:

```sh
# 1. чистый стенд, лог в файл (ASan пишет в stderr!)
~/.local/opt/i2pd-uu/run-ssu2.sh > /tmp/opencode/i2pd-ssu2.log 2>&1 &

# 2. наполнить netDb: без ~20 роутеров i2pd не публикует LS destination'а
#    и не доходит до LeaseSet-lookup. Соседи — НЕ флудфиллы, иначе
#    GetClosestFloodfill уводит lookup от POC к соседу.
for i in $(seq 1 50); do
    UU_I2P_FLOODFILL=0 UU_I2P_SECS=1800 \
    UU_I2P_LIVE_RI=~/.local/opt/i2pd-uu/datadir/router.info \
    UU_I2P_LIVE_SSU2=127.0.0.1:12345 \
        target/debug/examples/uu-i2p-router-i2pd >/dev/null 2>&1 &
done

# 3. POC и запрос через прокси
UU_I2P_LIVE_RI=~/.local/opt/i2pd-uu/datadir/router.info \
UU_I2P_LIVE_SSU2=127.0.0.1:12345 \
    target/debug/examples/uu-i2p-poc-i2pd-streaming-uaf &
curl -x http://127.0.0.1:4445 --max-time 30 http://<b32-адрес из вывода POC>/
```

Что должно быть в логе: `ECIESx25519 session with static key ... already
exists`, затем `Streaming: Process seqn=2, flags=2` и ASan-трейс.

## 14. Exploratory-lookup без туннелей уходит как обычный RouterInfo-lookup (логика)

- Файл: `libi2pd/NetDbRequests.cpp`,
  `RequestedDestination::CreateRequestMessage(const IdentHash& floodfill)`
  (строки 56-64); вызывается из `NetDbRequests::Explore` (строка 513),
  когда exploratory-туннелей ещё нет.
- Что не так: перегрузка для «прямой» отправки жёстко передаёт
  `exploratory = false` в
  `CreateRouterInfoDatabaseLookupMsg(m_Destination,
  context.GetRouterInfo().GetIdentHash(), 0, false, &m_ExcludedPeers)`.
  Парная перегрузка `CreateRequestMessage(router, replyTunnel)`
  (строка 38) передаёт `m_IsExploratory` — то есть в прямой ветке флаг
  просто потерян. В итоге lookup уходит с
  `DATABASE_LOOKUP_TYPE_ROUTERINFO_LOOKUP` (0x08) вместо
  `DATABASE_LOOKUP_TYPE_EXPLORATORY_LOOKUP` (0x0C).
- Триггер: у роутера нет ни одного exploratory-туннеля
  (`GetExploratoryPool() == nullptr` или не готов ни inbound, ни
  outbound), поэтому `Explore` идёт по ветке
  `transports.SendMessage(floodfill, dest->CreateRequestMessage(floodfill))`.
  Это ровно состояние только что поднявшегося роутера и стенда.
- Последствие:
  1. принимающий флудфилл видит RouterInfo-lookup и отвечает по ветке
     `GetClosestFloodfills` (или вообще `DatabaseStore`, если знает
     цель), а не по `GetExploratoryNonFloodfill` (`NetDb.cpp:1008`).
     Вместо адресов не-флудфиллов приходит список флудфиллов — netDb
     не растёт;
  2. на приёме `HandleDatabaseSearchReplyMsg` (`NetDbRequests.cpp:361`)
     определяет тип по своему объекту запроса: `isExploratory = false`,
     поэтому ветка «запросить все `m_DiscoveredRouterHashes`» не
     срабатывает, и `SendNextRequest` повторяет тот же exploratory
     запрос до `MAX_NUM_REQUEST_ATTEMPTS` (5), хотя ответ уже был;
  3. срабатывает только на роутере без туннелей — то есть там, где
     exploratory-выборка нужнее всего; после появления туннелей всё
     работает как задумано.
- Фикс в i2pd: не исправлено на `bbfd3485`. Правка — передавать
  `m_IsExploratory` в прямой ветке (одно слово) плюс тест на `Explore`
  без туннелей.
- Живое подтверждение (2026-10-27, стенд `/tmp/opencode/i2pd-lab`,
  i2pd `3.0.0-41-gbbfd3485` с `floodfill = true`): в логе i2pd
  `NetDbReq: Exploring new 9 routers ...`, а наш роутер принимал эти
  запросы как `lookup_type=RouterInfo` (`len=99`: 65 + 2 + 32, один
  excluded, `reply_tunnel_id=0`), ответ уходил `DatabaseSearchReply`
  с `num=0`. i2pd логировал
  `NetDbReq: DatabaseSearchReply for <random target> num=0` и повторял
  запрос на следующем тике. Полный разбор —
  `notes/router-live-i2pd.md`, раздел про exploratory.

## 15. LeaseSet2: OOB read/write `buf[-1]` в `VerifySignature` (crash / OOB)

- Файл: `libi2pd/LeaseSet.cpp`, `LeaseSet2::VerifySignature`
  (строки 381-394, ключевые — 387-390).
- Что не так: функция безусловно читает и пишет один байт **перед**
  переданным буфером:
  ```cpp
  if (signatureOffset + verifier->GetSignatureLen () > len) return false;
  // we assume buf inside DatabaseStore message, so buf[-1] is valid memory
  uint8_t c = buf[-1];                                  // OOB read
  const_cast<uint8_t *>(buf)[-1] = m_StoreType;         // OOB write
  bool verified = verifier->Verify (buf - 1, signatureOffset + 1,
                                    buf + signatureOffset);
  const_cast<uint8_t *>(buf)[-1] = c;                   // OOB write (restore)
  ```
  Комментарий в коде прямо признаёт допущение: `buf` указывает внутрь
  `DatabaseStore`, поэтому `buf[-1]` — это store type. Проверка
  `signatureOffset + GetSignatureLen () > len` контролирует только
  подпись внутри `[buf, buf+len)`, но не наличие байта перед буфером.
  При `signatureOffset == len - GetSignatureLen ()` проверка проходит,
  и дальше идёт обращение на 1 байт до буфера.
- Триггер: любой вызов `LeaseSet2` с буфером, перед которым нет байта
  store type, при корректной длине «тела + подпись». В продакшене
  `Destination::HandleDatabaseStoreMessage` (`Destination.cpp:436`)
  передаёт `buf + offset`, где перед данными действительно лежит store
  type, и `NetDb::AddLeaseSet2` (`NetDb.cpp:898`) — то же самое, так что
  там баг замаскирован. Но публичный конструктор
  `LeaseSet2 (storeType, buf, len)` и `ReadFromBufferEncrypted`
  такой гарантии не дают; фаззеры и любой прямой вызов получают OOB.
- Последствие: OOB read 1 байта и OOB write 1 байта (запись
  `m_StoreType`, затем восстановление исходного значения). Под ASan —
  `heap-buffer-overflow`; без санитайзера — SIGSEGV, если буфер начинается
  на границе страницы, либо тихая порча чужого байта перед буфером
  (в т.ч. гонка, если буфер общий). Плюс `Verify` получает
  `buf - 1` — указатель за границу объекта, что само по себе UB даже
  без разыменования.
- Фикс в i2pd: не исправлено на `3.0.0-90-ge20cf4c9`. Варианты:
  передавать в `VerifySignature` данные вместе с байтом store type
  (`buf - 1`, `len + 1`) и требовать это в контракте, либо собирать
  подписываемый буфер локально
  (`storeType || buf[0 .. signatureOffset)`) и вызывать `Verify` на нём.
- Статус на 2026-12-07: **не исправлено** и на `3.0.0-244-ga75bfb78` —
  `LeaseSet2::VerifySignature`, `libi2pd/LeaseSet.cpp:388`, всё те же
  безусловные `buf[-1]` / `buf - 1`.
- Разбор/репро: фаззеры `fuzz_leaseset2_standard` (вход 439 байт:
  387 identity + published/expires/flags + type-specific + 40 подписи)
  и `fuzz_leaseset2_encrypted_outer` (180 байт, `VerifySignature`
  вызывается безусловно). ASan:
  ```
  heap-buffer-overflow READ of size 1
  #0 LeaseSet2::VerifySignature ... LeaseSet.cpp:387:15
  #1 LeaseSet2::ReadFromBuffer ... LeaseSet.cpp:368:5
  #2 LeaseSet2::LeaseSet2 ... LeaseSet.cpp:295:4
  1 bytes before 439-byte region
  ```

## 16. LeaseSet v1: off-by-one OOB read в `ExtractExpirationTimestamp` (OOB)

- Файл: `libi2pd/LeaseSet.cpp`,
  `LeaseSet::ExtractExpirationTimestamp` (строки 180-201, ключевая —
  188).
- Что не так: после проверки `if (size > len) return 0;` код читает
  `uint8_t num = buf[size];` при `size == len`, то есть на 1 байт за
  концом буфера. Нужно `size >= len` (или `size + 1 > len`).
  ```cpp
  if (size > len) return 0;
  uint8_t num = buf[size];   // OOB read при size == len
  size++;                    // num
  if (size + num*LEASE_SIZE > len) return 0;
  ```
- Триггер: `IsNewer (buf, len)` вызывается из
  `Destination::HandleDatabaseStoreMessage` (`Destination.cpp:436`)
  **до** `Update`/валидации, поэтому усечённый LeaseSet доходит до
  парсера. Достаточно, чтобы `len` совпал с
  `identityFullLen + 256 + signingPublicKeyLen` (ровно без байта `num`):
  для 387-байтной identity (certificate type 0, length 0) это
  387 + 256 + 128 = 771 байт.
- Последствие: OOB read 1 байта. После чтения `num` значение `size`
  становится `len + 1`, поэтому следующая проверка
  `size + num*LEASE_SIZE > len` всегда истинна и функция возвращает 0 —
  то есть читается ровно один байт за границей. Под ASan —
  `heap-buffer-overflow`; без санитайзера чтение может попасть в
  соседнюю память, но результат далее не используется (кроме `num`,
  который сразу отбрасывается проверкой).
- Фикс в i2pd: **сетевой путь закрыт в `b8936035`**
  (`don't parse LeaseSet1 came from ECIESx25519 session`). В
  `Destination::HandleDatabaseStoreMessage` LS1 теперь создаётся только
  при `from == nullptr`; если LS1 пришёл через ECIES-сессию, он не
  парсится и в `m_RemoteLeaseSets` не попадает:
  ```cpp
  if (!from)
  {
      leaseSet = std::make_shared<i2p::data::LeaseSet> (...);
      if (!SupportsEncryptionType (ELGAMAL))
          leaseSet->SetIsIncompatibleCrypto (true);
  }
  else
      LogPrint (eLogError, "Destination: LeaseSet1 received from ECIESx25519 session");
  ```
  Сам off-by-one в `ExtractExpirationTimestamp` **остался** — фикс
  защищает только конкретный вход. Правка самого бага:
  `if (size >= len) return 0;` перед чтением `num` (плюс аналогичная
  проверка в других местах, где считается `size`). Фаззер
  `fuzz_leaseset_v1` на `b8936035` по-прежнему воспроизводит OOB.
  Остаточный путь: LS1 через classic garlic (`from == nullptr`) всё ещё
  принимается — дестинация поддерживает ElGamal (в её LS2 есть
  ElGamal-key section), и `IsNewer` там тоже вызывается. `ASan` это не
  ловит, потому что classic-payload лежит в `I2NPMessage` фиксированного
  размера (`I2NP_MAX_MESSAGE_SIZE = 62708`), но логический OOB read
  остаётся.
- Разбор/репро: фаззер `fuzz_leaseset_v1`, вход 772 байта
  (387 identity + 256 нулей + 128 нулей + один байт `num = 0`); ASan
  сообщает `0 bytes after 772-byte region` на `LeaseSet.cpp:188:17`.
  Трасса: `ExtractExpirationTimestamp` ← `IsNewer` ←
  `LLVMFuzzerTestOneInput` (`fuzz_leaseset_v1.cpp:21`).
- Репро по сети: подтверждено на локальном стенде
  (`i2pd_asan_ubsan_3.0.0-90-ge20cf4c9`), пример
  `examples/uu-i2p-poc-i2pd-lease-set1-oob.rs` в `uu-i2p`.
  В отличие от находки 15 (LS2, `buf[-1]`) здесь чтение выходит за
  **логический** конец сообщения, поэтому нужен буфер точного размера.
  Он есть на пути New Session: i2pd расшифровывает garlic-payload в
  `std::vector<uint8_t> payload(len - 16)`
  (`ECIESX25519AEADRatchetSession.cpp:376`), и `HandlePayload` идёт по
  блокам без запаса в конце.
  Схема POC:
  1. POC подключается к i2pd по SSU2 и объявляет себя флудфиллом
     (`f` в caps, опубликованный SSU2v4-адрес).
  2. Клиентский destination i2pd C (HTTP-прокси) запрашивает у нас
     `LeaseSet` фейкового destination'а D; мы отвечаем `DatabaseStore`.
  3. i2pd шлёт NS к D; в NS приложен собственный `LeaseSet2` C. Из него
     берём lease, а static-ключ — из самого NS (`res.remote_static`).
     **Важно:** в LS2 C первой идёт key section
     `EciesMlKem768X25519Aead` (32 байта), и `encryption_key()` в
     `uu-i2p` возвращает именно её; для classic-X25519 NS нужен ключ из
     секции `EciesX25519Aead`, он же static из NS.
  4. Мы сами инициируем NS к C (Alice = POC, Bob = i2pd) и кладём в
     garlic-payload два `DatabaseStore`-клова:
     - валидный `LeaseSet` (type 1) — i2pd добавляет его в
       `m_RemoteLeaseSets` (`Destination: New remote LeaseSet added`);
     - тот же LS1 без байта `num` (префикс
       `identityFullLen + 256 + signingPublicKeyLen`) — ключ и store
       type совпадают, поэтому вызывается `IsNewer` → `buf[size]` за
       концом вектора.
     Последний клов должен заканчиваться ровно на конце payload'а —
     тогда OOB-байт попадает в красную зону ASan.
  5. NS доставляется через lease C (`TunnelGateway`), i2pd расшифровывает
     payload в вектор точного размера и падает.
  Живая трасса ASan (payload 1567 байт, `READ of size 1`,
  `0 bytes after 1567-byte region`):
  ```text
  #0 LeaseSet::ExtractExpirationTimestamp        LeaseSet.cpp:188:17
  #1 LeaseSet::IsNewer                           LeaseSet.cpp:205:10
  #2 LeaseSetDestination::HandleDatabaseStoreMessage Destination.cpp:436:20
  #3 LeaseSetDestination::HandleCloveI2NPMessage Destination.cpp:386:5
  #4 GarlicDestination::HandleECIESx25519GarlicClove Garlic.cpp:1061:6
  #5 ECIESX25519AEADRatchetSession::HandlePayload ECIESX25519AEADRatchetSession.cpp:416:20
  #6 ECIESX25519AEADRatchetSession::HandleNewIncomingSession ECIESX25519AEADRatchetSession.cpp:389:3
  #7 ECIESX25519AEADRatchetSession::HandleNextMessage ECIESX25519AEADRatchetSession.cpp:1028:12
  #8 GarlicDestination::HandleGarlicMessage      Garlic.cpp:546:20
  ```
  В логе i2pd перед падением видно оба шага: валидный LS1
  (`Destination: Remote LeaseSet` → `Read num=1` → `New remote LeaseSet
  added`), затем усечённый (`Destination: Remote LeaseSet` → ASan).
  Запуск (стенд на `127.0.0.1:12345`, HTTP-прокси `127.0.0.1:4445`):
  ```text
  UU_I2P_LIVE_RI=~/.local/opt/i2pd-uu/datadir/router.info \
  UU_I2P_LIVE_SSU2=127.0.0.1:12345 \
      cargo run --example uu-i2p-poc-i2pd-lease-set1-oob
  ```
  Пример печатает b32-адрес и `curl`-команду через HTTP-прокси; запрос к
  адресу — триггер (без него i2pd не полезет за `LeaseSet`).
- Проверка фикса `b8936035`: тот же POC на пересобранном стенде
  (`i2pd_asan_ubsan_3.0.0-92-gb8936035`) ASan больше не вызывает. В логе
  оба LS1-клова отбиваются:
  ```text
  Destination: Remote LeaseSet
  Destination: LeaseSet1 received from ECIESx25519 session
  Destination: New remote LeaseSet failed
  ```
  (первая строка — LS2 для D, дальше по одному разу на каждый LS1-клов;
  `IsNewer` не вызывается). Т.е. сетевой путь через NS закрыт, но сам
  off-by-one в `ExtractExpirationTimestamp` остался и ловится фаззером.
- Статус на 2026-12-07: на `3.0.0-244-ga75bfb78` **не исправлено** —
  `LeaseSet.cpp:188`, проверка всё ещё `if (size > len)`, чтение
  `buf[size]` при `size == len`.

## 17. `IdentityEx::FromBuffer`: утечка `m_ExtendedBufferPtr` при повторном разборе (memory leak)

- Файл: `libi2pd/Identity.cpp`, `IdentityEx::FromBuffer` (строки 262-309,
  ключевые — 271-302); деструктор — 209-213.
- Что не так: буфер расширенного сертификата бывает двух видов — inline
  `m_ExtendedBuffer[8]` при `m_ExtendedLen <= MAX_EXTENDED_BUFFER_SIZE`
  и heap-указатель `m_ExtendedBufferPtr` при `m_ExtendedLen > 8`.
  `FromBuffer` сохраняет старое значение (`oldLen = m_ExtendedLen`), но
  освобождает heap-буфер только в одной ветке — когда новый
  `m_ExtendedLen` тоже `> 8` **и** больше старого (строки 283-284).
  Во всех остальных переходах «heap → inline/ноль» указатель теряется:
  ```cpp
  size_t oldLen = m_ExtendedLen;
  m_ExtendedLen = bufbe16toh (m_StandardIdentity.certificate + 1);
  ...
  else
      memcpy (m_ExtendedBuffer, buf + DEFAULT_IDENTITY_SIZE, m_ExtendedLen); // 292
  ...
  else
      m_ExtendedLen = 0;                                                    // 302
  ```
  После этого `m_ExtendedLen <= 8`, поэтому деструктор (условие
  `if (m_ExtendedLen > MAX_EXTENDED_BUFFER_SIZE)`) старый блок уже не
  удаляет. То же самое при ошибке «сертификат длиннее буфера»:
  `m_ExtendedLen = 0; return 0;` (строки 296-298).
- Триггер: повторно использовать один и тот же объект `IdentityEx`:
  1) разобрать identity с `extendedLen = 41` (`> 8`) — выделяется
     `new uint8_t[41]`;
  2) разобрать identity с `extendedLen = 0` (или `<= 8`, или битым
     сертификатом) — heap-блок остаётся без владельца.
  На практике так делают переиспользуемые `IdentityEx` в
  `NetDb`/`Destination`/`I2CP` (`identity->FromBuffer (...)`).
- Последствие: утечка памяти размером `extendedLen` на каждый переход
  «большой сертификат → маленький/нулевой». При потоке входящих
  RouterInfo/LeaseSet с валидной подписью и большим сертификатом это
  неограниченный рост RSS (DoS по памяти), если объект переиспользуется.
  LSan: `41-byte direct leak`, точка выделения — `Identity.cpp:288`.
- Фикс в i2pd: не исправлено на `b8936035`. Достаточно в начале
  `FromBuffer` (и `operator=`) освобождать старый указатель при переходе
  в inline-режим:
  ```cpp
  if (oldLen > MAX_EXTENDED_BUFFER_SIZE && m_ExtendedLen <= MAX_EXTENDED_BUFFER_SIZE)
      delete[] m_ExtendedBufferPtr;
  ```
  и не забыть про ветку `m_ExtendedLen = 0` при ошибке длины.
- Разбор/репро: `fuzzers/fuzz_identity_invariant.cpp` (детерминированный
  триггер: первый разбор с `extendedLen > 8`, второй — с `extendedLen = 0`),
  запуск под ASan+LSan:
  ```text
  ./build/fuzz_identity_invariant -runs=1 corpus/fuzz_identity_invariant
  ```

## 18. `Mapping::ToBuffer`: запись 2 байт при `len < 2` (OOB write, латентный)

- Файл: `libi2pd/util.cpp`, `Mapping::ToBuffer` (строки 279-291,
  ключевая — 289).
- Что не так: функция всегда пишет 2-байтовый префикс размера, не
  проверяя длину буфера:
  ```cpp
  size_t offset = 2;
  for (auto it: m_Options)
  {
      if (len <= offset) break;      // для len 0/1 цикл не выполняется
      ...
  }
  htobe16buf (buf, offset - 2);      // безусловная запись buf[0..1]
  return offset;
  ```
  При `len == 0` или `len == 1` цикл пропускается, и `htobe16buf`
  пишет два байта в буфер, который их не вмещает. `WriteString`
  (строки 293-302) от такой ситуации защищён (`if (!len) return 0;`),
  а `ToBuffer` — нет.
- Триггер: `i2p::util::Mapping m; uint8_t buf[1]; m.ToBuffer (buf, 1);`
  (даже пустой `Mapping`). ASan: `WRITE of size 2` в
  `memcpy`/`htobe16buf`, `stack-buffer-overflow`.
- Последствие: порча одного байта за буфером. Сейчас все вызовы в
  `libi2pd` передают буферы не меньше 2 байт (например, опции
  `Datagram`/`I2NP`), поэтому баг латентный, но публичный API не
  защищает контрактом и легко ломается при рефакторинге.
- Фикс в i2pd: не исправлено на `b8936035`. Добавить в начало:
  ```cpp
  if (len < 2) return 0;
  ```
- Статус на 2026-12-07: на `3.0.0-244-ga75bfb78` **не исправлено**
  (`Mapping::ToBuffer` переехал в `libi2pd/util.cpp:279`, запись
  `htobe16buf (buf, offset - 2)` по-прежнему безусловна).
- Разбор/репро: `fuzzers/fuzz_mapping_invariant.cpp` (проверка
  `ToBuffer` на буферах длиной 0/1/2) и отдельный пробник с
  `uint8_t buf[1]`.

## 19. `RouterInfo`: `m_Timestamp` не инициализируется конструкторами (robustness / UB)

- Файл: `libi2pd/RouterInfo.cpp`, конструкторы (строки 42-56, 58-75),
  `ReadFromBuffer (bool)` (163-203), `IsNewer` (601-607);
  объявление поля — `libi2pd/RouterInfo.h:370`.
- Что не так: ни `RouterInfo ()`, ни `RouterInfo (const path&)`, ни
  `RouterInfo (shared_ptr<Buffer>&&, len)` не инициализируют
  `m_Timestamp` (в списках инициализации его нет). Значение появляется
  только в `ReadFromBuffer (const uint8_t *, size_t)` (строка 209) или
  в `SetRouterIdentity` (126). При этом `ReadFromBuffer (bool)` умеет
  выходить **до** разбора тела: короткий буфер, RSA-подпись, неверная
  подпись, битое тело (строки 173-202) — во всех этих случаях
  `m_Timestamp` остаётся неинициализированным, а `m_RouterIdentity`
  уже может быть выставлен (строка 171).
- Триггер: `RouterInfo r (path)` для файла с валидным identity, но
  битым телом/подписью, затем `r.GetTimestamp ()` или `r.IsNewer (buf, len)`.
  `RouterInfo (path)` вызывает `ReadFromFile → ReadFromBuffer (false)`
  (строки 155-161), т.е. путь достижим при загрузке netDb с диска.
- Последствие: `IsNewer` сравнивает входящий timestamp с мусором →
  произвольное «новее/старее»; `GetTimestamp` может дать гигантское
  значение. Сейчас в `NetDb::LoadRouterInfo` (`NetDb.cpp:534-553`)
  такие объекты отсекаются проверкой `!IsUnreachable ()` до чтения
  timestamp, поэтому через netDb баг не эксплуатируется. Это дефект
  контракта класса: любой новый вызывающий, читающий `GetTimestamp`
  до проверки `IsUnreachable`, получит UB.
- Фикс в i2pd: не исправлено на `b8936035`. Инициализировать поле
  нулём во всех конструкторах (`m_Timestamp (0)`) либо в
  `ReadFromBuffer (bool)` при раннем выходе.
- Статус на 2026-12-07: на `3.0.0-244-ga75bfb78` **не исправлено** —
  конструкторы (42-56 и далее) по-прежнему без `m_Timestamp`, поле в
  `RouterInfo.h:370` без инициализатора.
- Разбор/репро: `fuzzers/fuzz_routerinfo_invariant.cpp` (проверки
  timestamp/`IsNewer` под `IsParsed ()`); отдельный пробник на
  `RouterInfo (path)` с обрезанным RI.

## 20. `BlindedPublicKey (string_view)`: неинициализированный публичный ключ в усечённом b33 (info leak / UB)

- Файл: `libi2pd/Blinding.cpp`, `BlindedPublicKey::BlindedPublicKey
  (std::string_view)` (строки 45-82), `IsValid` (84-94), `ToB33`
  (96-110); поле — `libi2pd/Blinding.h:50`.
- Что не так: `m_PublicKey` — это `std::array<uint8_t, 32>` без
  инициализатора, а конструктор заполняет его только при
  `offset + m_PublicKey.size () <= l` (строка 75). Проверка длины
  буфера в начале требует лишь `l >= 32` (строка 50), поэтому для
  `l == 32, 33, 34` (3-байтовый заголовок + меньше 32 байт ключа)
  `memcpy` не выполняется, но `m_SigType` уже равен 11, и
  `IsValid ()` возвращает `true`. `ToB33 ()` затем безусловно
  копирует 32 неинициализированных байта и считает по ним CRC:
  ```cpp
  if (m_PublicKey.size () > 32) return ""; // не спасает: размер всегда 32
  memcpy (addr + 3, m_PublicKey.data (), m_PublicKey.size ());
  uint32_t checksum = crc32 (0, addr + 3, m_PublicKey.size ());
  ```
  При этом строка лога «Public key in b33 address is too short…»
  печатается, но объект остаётся «валидным».
- Триггер: 53-символьный b33 (декодируется в 33 байта; порог
  `B33_ADDRESS_THRESHOLD == 52`, поэтому `AddressBook` выбирает ветку
  b33). Пример детерминированной строки:
  ```text
  dnqxiqkbifaucqkbifaucqkbifaucqkbifaucqkbifaucqkbifauc
  ```
  (flags=0, sigtype=11, blindedSigType=11, за заголовком 30 байт).
  Проверено пробником с placement new поверх памяти, заполненной
  `0xAA`: `IsValid()==1`, `ToB33()` вернул все 32 байта `0xAA`.
- Путь в продакшене: `AddressBookFilesystemStorage::LoadFromFile`
  (`libi2pd_client/AddressBook.cpp:198`) читает строки `name,b33` из
  index-файла; `Address::Address (string_view)` (333-347) при
  `length > 52` создаёт `BlindedPublicKey` и по `IsValid ()` помечает
  адрес как `eAddressBlindedPublicKey`. Дальше:
  * `AddressBookFilesystemStorage::Save` (`AddressBook.cpp:249`)
    записывает `ToB33 ()` обратно в index-файл — утечка содержимого
    кучи/стека на диск;
  * `HTTPProxy` (`libi2pd_client/HTTPProxy.cpp:532-537`) подставляет
    `ToB33 ()` в заголовок `Host` — те же байты уходят удалённому
    серверу.
- Последствие: чтение неинициализированной памяти (UB) и утечка до
  32 байт памяти процесса в файл/сетевой запрос. Требует, чтобы в
  локальном index-файле адресной книги оказался усечённый b33;
  самостоятельный сетевой триггер не найден, но подписка/импорт
  адресной книги — реалистичный вектор доставки такого файла.
- Фикс в i2pd: не исправлено на `b8936035`. Инициализировать
  `m_PublicKey {}` и/или в конструкторе из b33 при нехватке байт
  обнулять `m_SigType` (делать `IsValid () == false`), а не только
  логировать. Проверять `l == offset + m_PublicKey.size ()` для
  поддерживаемых sigtype.
- Разбор/репро: пробник на базе `BlindedPublicKey`/`Address`
  (см. строку выше); `fuzz_addressbook_invariant` этот случай не
  ловит, потому что round-trip самосогласован — `Address → ToBase32 →
  Address` сравнивает уже «прочитанные» байты с ними же.

## 21. I2CP: `HostLookupMessageHandler` читает сообщение за пределами `len` (stale/uninit read)

- Файл: `libi2pd_client/I2CP.cpp`,
  `I2CPSession::HostLookupMessageHandler` (строки 1013-1069, ключевые —
  1015-1028).
- Что не так: обработчик не проверяет минимальную длину сообщения.
  После чтения `sessionID` (2 байта) он сразу читает:
  ```cpp
  uint16_t sessionID = bufbe16toh (buf);                 // нужны 2 байта
  if (sessionID == m_SessionID || sessionID == 0xFFFF)   // 0xFFFF = без сессии
  {
      uint32_t requestID = bufbe32toh (buf + 2);         // нужны 6 байт
      ...
      switch (buf[10])                                   // нужны 11 байт
      {
          case 0: ident = IdentHash (buf + 11); break;   // нужны 43 байта
          case 1: name = ExtractString (buf + 11, len - 11); // len < 11 -> underflow
  ```
  Проверок `len >= 11` (заголовок запроса) и `len >= 43` (хэш для
  `case 0`) нет. Для `case 1` при `len < 11` выражение `len - 11`
  переполняется (`size_t`), и `ExtractString` читает до 255 байт за
  логической границей сообщения.
- Триггер: I2CP-клиент отправляет `HostLookup` с payload из двух байт
  `FF FF` (sessionless) и произвольным `I2CP_HEADER.length = 2`.
  `m_SessionID` инициализируется `0xFFFF`, поэтому условие проходит
  даже до `CreateSession`.
- Последствие: в продакшене `m_Payload` — это фиксированный массив
  `uint8_t m_Payload[65535]` (`I2CP.h:209`), поэтому ASan не видит
  выхода за объект. Но читаются **неинициализированные** байты при
  первом сообщении и **остатки предыдущего payload** при последующих —
  классический stale read (ловится MSan/дифференциальной проверкой).
  Следствия:
  * `requestID` в ответе `HostReply` эхом отдаёт stale-байты;
  * `switch (buf[10])` выбирает ветку по stale-байту;
  * при stale `case 0` lookup идёт по 32 stale-байтам как по
    `IdentHash`; при stale `case 1` имя длиной до 255 байт берётся из
    stale-области (может дойти до `Address`/`BlindedPublicKey`, см.
    находку 20).
  Граница доверия — локальный I2CP-клиент (по умолчанию
  `127.0.0.1:7654`), поэтому это не удалённый info leak между
  клиентами, но нарушение контракта «обработчик видит только `len`
  байт» и потенциальный вектор странного поведения/DoS.
- Фикс в i2pd: не исправлено на `b8936035`. В начале обработчика:
  ```cpp
  if (len < 11) return;
  ...
  case 0:
      if (len < 43) return;
      ident = IdentHash (buf + 11);
  ```
  и для `case 1` использовать `len >= 12 ? ExtractString (buf + 11, len - 11) : {}`.
- Статус на 2026-12-07: на `3.0.0-244-ga75bfb78` **не исправлено** —
  `I2CP.cpp:1025` по-прежнему читает `buf`, `buf + 2`, `buf[10]` без
  проверки `len` (`de22c170` правил `SendMsgTo`/`CreateDataMessage` и
  NULL-`m_Destination`, но не этот обработчик).
- Разбор/репро: `fuzzers/fuzz_i2cp_invariant.cpp` — дифференциальная
  проверка containment: один и тот же вход кладётся в `m_Payload` с
  padding `0x11` и `0x22`, ответы сравниваются. Вход `FF FF` (2 байта)
  даёт разные `requestID` в `HostReply`, т.е. обработчик прочитал
  padding. Для остальных обработчиков (`DestLookup`,
  `SendMessage`, `SendMessageExpires`, `CreateLeaseSet[2]`,
  `GetBandwidthLimits`) 3000 прогонов прошли без расхождений.
  Запуск:
  ```text
  ./build/fuzz_i2cp_invariant -runs=3000 corpus/fuzz_i2cp_invariant
  ```

## 22. AddressBook: `GetAddress` ищет `.b32.i2p` как подстроку, а не как суффикс (логика / подмена адреса)

- Файл: `libi2pd_client/AddressBook.cpp`,
  `AddressBook::GetAddress` (470-494, ключевая строка 472).
- Что не так: ветка b32 выбирается по `address.find(".b32.i2p")`
  в любом месте строки, после чего адресом считается `substr(0, pos)`:
  ```cpp
  auto pos = address.find(".b32.i2p");
  if (pos != std::string::npos)
  {
      auto addr = std::make_shared<const Address>(address.substr (0, pos));
      return addr->IsValid () ? addr : nullptr;
  }
  ```
  Для обычного имени `.i2p`, содержащего `.b32.i2p` в середине,
  `FindAddress` находит запись в адресной книге, а `GetAddress` её
  игнорирует и разбирает префикс как b32. `LoadHostsFromStream`
  (587-665) такие имена принимает: он отбрасывает только
  `name.ends_with(".b32.i2p")`, а `exa.b32.i2pmple.i2p` этому условию
  не удовлетворяет.
- Триггер (минимальный):
  ```text
  exa.b32.i2px.i2p=<валидный base64 IdentityEx>
  ```
  `FindAddress("exa.b32.i2px.i2p")` возвращает сохранённый destination,
  а `GetAddress(...)` возвращает `Address("exa")` (1 декодированный
  байт, остальные 31 — неинициализированы, см. находку 23). Для
  префикса из одного символа (`a.b32.i2px.i2p`) `GetAddress` вообще
  возвращает `nullptr`.
- Последствие: имя вида `*.b32.i2p*` не резолвится через адресную
  книгу, а превращается в b32-адрес из своего префикса. Это обходит
  `FindAddress`/`m_IsEnabled`, даёт расхождение между двумя публичными
  API и позволяет подменить destination для такого имени. В
  `HTTPProxy.cpp:527-537` результат `GetAddress` используется для
  подключения и для заголовка `Host` (через `ToBase32()`), поэтому
  байты неинициализированного хэша могут уйти удалённому destination.
  Триггер — ссылка/запись hosts.txt с таким именем, т.е. доступен
  удалённо через HTTP-прокси/SOCKS.
- Фикс в i2pd: не исправлено на `b8936035`. Проверять суффикс:
  ```cpp
  if (address.ends_with (".b32.i2p"))
  {
      auto b32 = address.substr (0, address.size () - 8);
      if (b32.size () != 52) return nullptr;
      ...
  }
  ```
  (и отдельно валидировать длину b32, см. находку 23).
- Статус на 2026-12-07: на `3.0.0-244-ga75bfb78` **не исправлено** —
  `libi2pd_client/AddressBook.cpp:472` всё ещё `address.find(".b32.i2p")`.
- Разбор/репро: `fuzzers/fuzz_addressbook_invariant.cpp` — инвариант
  «для принятой строки hosts.txt `GetAddress(name) == FindAddress(name)`».
  Артефакт длинного прогона:
  `long-addressbook-crash-dab039ee...` (2130 байт). Минимальный вход
  выше воспроизводит падение на строке 126. В фаззере известный случай
  теперь пропускается для имён с подстрокой `.b32.i2p` (с комментарием),
  чтобы длинные прогоны искали другие расхождения.

## 23. `Address (string_view)`: усечённый b32 принимается как валидный, остаток `IdentHash` не инициализирован (info leak / UB)

- Файл: `libi2pd_client/AddressBook.cpp`,
  `Address::Address (std::string_view)` (333-347), `Address::ToBase32`
  (355-369); `libi2pd/Tag.h:83-86` (`Tag::FromBase32`),
  `libi2pd/Base.cpp:223-253` (`Base32ToByteStream`).
- Что не так: для строк длиной `<= B33_ADDRESS_THRESHOLD` (52)
  конструктор считает адрес валидным при любом непустом результате
  декодирования:
  ```cpp
  if (identHash.FromBase32 (b32) > 0)
      addressType = eAddressIndentHash;
  ```
  `Base32ToByteStream` возвращает число записанных байт и не требует,
  чтобы их было ровно 32. Для 2-51 символа записывается 1-31 байт;
  `IdentHash` — это `Tag<32>` с `Tag () = default`, без инициализации.
  `IsValid ()` возвращает `true`, а `ToBase32 ()` кодирует все 32
  байта, включая неинициализированные.
- Триггер: `Address("exa")` или `AddressBook::GetAddress("exa.b32.i2p")`
  (ветка `substr(0, pos)` из находки 22). `GetAddress("xx.b32.i2p")`
  возвращает валидный `Address` с одним заданным байтом хэша.
- Последствие: чтение неинициализированной памяти (UB) и утечка до
  31 байта содержимого стека/кучи:
  * `HTTPProxy.cpp:532-537` подставляет `addr->ToBase32()` в заголовок
    `Host` — байты уходят удалённому destination;
  * `AddressBookFilesystemStorage::Save` (`AddressBook.cpp:247`)
    записывает `identHash.ToBase32()` в index-файл;
  * логи `AddressBook.cpp:909` содержат тот же хэш.
  Кроме утечки, destination выбирается по частично
  неинициализированному хэшу: 2 символа префикса дают 1
  контролируемый байт, остальные 31 — мусор. Это делает поведение
  недетерминированным и может направить запрос не туда.
- Фикс в i2pd: не исправлено на `b8936035`. Требовать точную длину:
  ```cpp
  if (b32.size () == 52 && identHash.FromBase32 (b32) == 32)
      addressType = eAddressIndentHash;
  ```
  и инициализировать `identHash {}` в конструкторе.
- Статус на 2026-12-07: на `3.0.0-244-ga75bfb78` **не исправлено** —
  `Address::Address (std::string_view)`, `libi2pd_client/AddressBook.cpp:333`,
  принимает любой непустой результат `FromBase32` для
  `b32.length () <= B33_ADDRESS_THRESHOLD`; `IdentHash` — `Tag<32>`
  без инициализации.
- Разбор/репро: тот же артефакт/минимальный вход, что в находке 22
  (`exa.b32.i2px.i2p=...`). Round-trip-инвариант
  `Address -> ToBase32 -> Address` этого не ловит: он сравнивает
  неинициализированные байты с ними же. Отдельная проверка длины b32
  в фаззере не добавлена, чтобы известный случай не прерывал длинные
  прогоны; баг воспроизводится прямым вызовом `Address("exa")`.

## 24. SOCKS5: host size 0 приводит к underflow `m_parseleft` и OOB-записи `dns.value[255]` (OOB write / UB)

- Файл: `libi2pd_client/SOCKS.cpp`,
  `SOCKSDnsAddress::push_back` (43), `SOCKSHandler::HandleData`
  `GET5_HOST_SIZE`/`GET5_HOST` (567-573), `EnterState` (385-390).
- Что не так: `GET5_HOST_SIZE` не отвергает нулевую длину имени:
  ```cpp
  case GET5_HOST_SIZE:
      EnterState(GET5_HOST, *sock_buff); // 0 -> m_parseleft = 0
  break;
  case GET5_HOST:
      m_address.dns.push_back(*sock_buff);
      m_parseleft--; // 0-- -> 255 (uint8_t)
      if (m_parseleft == 0) EnterState(GET_PORT);
  break;
  ```
  При `host size == 0` счётчик `m_parseleft` (uint8_t) переполняется
  на первом же байте, и парсер съедает 256 байт вместо нуля. В
  `SOCKSDnsAddress::push_back`:
  ```cpp
  void push_back (char c) { value[size++] = c; } // size тоже uint8_t
  ```
  на 256-м байте `size == 255`, запись идёт в `value[255]`, хотя
  массив объявлен как `char value[max_socks_hostname_size]` (255
  элементов, индексы 0..254), после чего `size` переполняется в 0.
  В `GET4A_HOST` аналогичная проверка есть
  (`if (m_address.dns.size >= max_socks_hostname_size) ...`), а в
  `GET5_HOST` её нет.
- Триггер (SOCKS5 без аутентификации):
  ```text
  05 01 00            # version 5, 1 method, AUTH_NONE
  05 01 00 03 00      # CONNECT, RSV=0, ADDR_DNS, host size = 0
  41 * 256            # 256 байт "host"
  00 50               # port (не обязателен для самой OOB-записи)
  ```
  Всего 266 байт. UBSan:
  ```text
  SOCKS.cpp:43:39: runtime error: implicit conversion from type 'int'
  of value 256 ... to type 'uint8_t' ... changed the value to 0
  ```
- Последствие: запись одного байта за пределы `m_address` — в текущей
  раскладке это младший байт следующего поля `m_remaining_data_len`
  (`std::size_t`), т.е. intra-object OOB write (ASan его не видит,
  потому что объект тот же). Сейчас `m_remaining_data_len`
  перезаписывается при переходе в `READY`, поэтому практический эффект
  ограничен, но это UB и layout-dependent повреждение памяти; кроме
  того, длина имени теряется (`size` становится 0), а парсер
  захватывает лишние 256 байт, что может путать потоковый протокол.
- Фикс в i2pd: не исправлено на `b8936035`. В `GET5_HOST_SIZE`
  отвергать `*sock_buff == 0` (или обрабатывать как пустое имя без
  входа в `GET5_HOST`), в `GET5_HOST` добавить такую же проверку
  `m_address.dns.size >= max_socks_hostname_size`, а `push_back`
  сделать с проверкой границы.
- **Исправлено апстримом** в `de22c170` (2026-11-13): `GET5_HOST_SIZE`
  отвергает нулевую длину (`SOCKS: v5 rejected zero-length hostname` +
  `SocksRequestFailed(SOCKS5_GEN_FAIL)`), проверено на
  `3.0.0-244-ga75bfb78` (`libi2pd_client/SOCKS.cpp:565`).
- Статус: закрыто; в `#dev` репорт не отправляли (SOCKS-код писал
  другой автор), но фикс приехал независимо.
- Разбор/репро: `fuzzers/fuzz_socks_invariant.cpp`, вход
  `/tmp/opencode/socks_host0` (266 байт, см. выше). Запуск:
  ```text
  ASAN_OPTIONS=detect_leaks=0 ./build/fuzz_socks_invariant /tmp/opencode/socks_host0
  ```
  UBSan печатает `SOCKS.cpp:43:39`; инвариант детерминизма не падает,
  потому что известные неинициализированные `m_port`/`m_cmd`
  нормализованы в фаззере (находка 23).

  Через `curl` баг не воспроизводится: curl сам собирает SOCKS5-запрос
  и не отправляет `ATYP=3` с `host size = 0` — пустой хост отсекается
  ещё при разборе URL (`curl: (3) URL rejected: No host present`).
  Поэтому отправляем сырые 266 байт через `ncat`. Порт SOCKS-прокси
  i2pd по умолчанию `4447`; на текущем стенде он слушается (проверено:
  `05 01 00 -> 05 00`), хотя в `ssu2.conf` стоит
  `[socksproxy] enabled = false` — видимо, процесс запущен с
  оверрайдом/другим конфигом. Если у вас прокси выключен, включить:
  ```bash
  # ssu2.conf:
  # [socksproxy]
  # enabled = true
  # address = 127.0.0.1
  # port = 4447

  python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex("0501000501000300") + b"A"*256 + bytes.fromhex("0050"))' \
    | timeout 2 ncat 127.0.0.1 4447
  ```
  Проверено на локальном приёмнике: уходит ровно 266 байт
  (`05 01 00 05 01 00 03 00`, 256×`41`, `00 50`). На обычной сборке
  i2pd внешнего падения не будет: запись внутри объекта, ASan её не
  видит; UB виден в UBSan-сборке (`SOCKS.cpp:43:39`) или в
  инструментированном фаззере.

## 25. SOCKS5: `nmeth = 0` приводит к underflow `m_parseleft` в `GET5_AUTH` (парсер / протокол)

- Файл: `libi2pd_client/SOCKS.cpp`, `SOCKSHandler::HandleData`,
  `GET5_AUTHNUM`/`GET5_AUTH` (444-458), `EnterState` (385-390).
- Что не так: число методов аутентификации не проверяется на 0:
  ```cpp
  case GET5_AUTHNUM:
      EnterState(GET5_AUTH, *sock_buff); // 0 -> m_parseleft = 0
  break;
  case GET5_AUTH:
      m_parseleft--; // 0-- -> 255 (uint8_t)
      ...
      if (m_parseleft == 0) { ... }
  break;
  ```
  При `nmeth == 0` счётчик под которым должен сразу вызываться
  `Socks5ChooseAuth()` (и вернуть отказ, т.к. `m_authchosen` остаётся
  `AUTH_UNACCEPTABLE`), вместо этого уходит в 255 и парсер съедает
  следующие 256 байт как «методы аутентификации». Если среди них
  встретится `0x00` (`AUTH_NONE`), сервер выберет аутентификацию без
  пароля и перейдёт в `GET5_REQUESTV`, хотя клиент объявил 0 методов.
- Триггер:
  ```text
  05 00          # version 5, nmethods = 0
  41 * 256       # 256 байт, среди них можно положить 0x00
  ```
  UBSan:
  ```text
  SOCKS.cpp:447:18: runtime error: implicit conversion from type 'int'
  of value -1 ... to type 'uint8_t' ... changed the value to 255
  ```
- Последствие: нарушение протокола SOCKS5 (сервер должен отвергнуть
  пустой список методов), desync парсера: реальный запрос клиента
  может быть съеден как методы аутентификации, после чего сервер ждёт
  новые байты. OOB-записи, в отличие от находки 24, нет; эффект —
  логическая ошибка/зависание обработчика до таймаута.
- Фикс в i2pd: не исправлено на `b8936035`. В `GET5_AUTHNUM`
  обрабатывать `*sock_buff == 0` сразу через `Socks5ChooseAuth()`
  (или отправлять отказ), не входя в `GET5_AUTH` с `m_parseleft == 0`.
- Статус на 2026-12-07: **не исправлено** на `3.0.0-244-ga75bfb78` —
  соседняя находка 24 закрыта в `de22c170`, а `GET5_AUTHNUM`
  (`SOCKS.cpp:443`) по-прежнему без проверки нуля:
  `EnterState(GET5_AUTH, *sock_buff)`.
- Разбор/репро: `fuzzers/fuzz_socks_invariant.cpp`, вход
  `/tmp/opencode/socks_nmeth0` (258 байт). Через `ncat`:
  ```bash
  python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex("0500") + b"A"*256)' \
    | timeout 2 ncat 127.0.0.1 4447
  ```
  (SOCKS-прокси должен быть включён, см. находку 24).

## 26. Streaming: удалённый Packet остаётся в m_NACKedPackets (категория: UAF/логика)

- Файл: `libi2pd/Streaming.cpp`, `Stream::ProcessAck` (около 744-800),
  `Stream::ResendPacket` (1818-1830), `Stream::CleanUp` (206-211).
- Что не так: NACK-нутый пакет не удаляется из `m_SentPackets` (его
  пропускают через `it++; continue;`), а дополнительно кладётся в
  `m_NACKedPackets`. То есть `m_NACKedPackets` — это *подмножество*
  `m_SentPackets`, а не отдельный набор объектов.
  В начале `ProcessAck` старый список не очищается: новый список
  собирается в локальный `newNACKedPackets` и подменяется через
  `m_NACKedPackets.swap(...)` только в конце функции. Поэтому если
  пакет был NACK-нут в предыдущем ACK, а в текущем ACK он
  подтверждается (`seqn <= ackThrough` и его нет в NACK-списке), то
  внутри цикла выполняется:
  ```cpp
  it = m_SentPackets.erase (it);
  m_LocalDestination.DeletePacket (sentPacket); // ~Packet + возврат в пул
  ```
  хотя `sentPacket` всё ещё лежит в `m_NACKedPackets`. Удаление
  происходит до `swap`.
- Последствие: со `std::list<Packet *>` это «тихо» — узел списка
  отдельный, а до `swap` по указателю никто не ходит, поэтому
  dangling-указатель живёт только до конца функции и не используется.
  Но при замене на `boost::intrusive::list<Packet>` хук находится
  внутри `Packet`: `list_base_hook::~list_base_hook()` в режиме
  `safe_link` проверяет `!is_linked()` и падает, а `MemoryPool::Release`
  перезаписывает первые байты объекта указателем free-list, ломая
  список. Именно поэтому переход на intrusive и падает.
- Триггер (поток пакетов):
  1. ACK №1: `ackThrough >= N`, в NACK-списке есть `N` → пакет `P(N)`
     остаётся в `m_SentPackets` и попадает в `m_NACKedPackets`.
  2. ACK №2: `ackThrough >= N`, но `N` в NACK-списке уже нет → `P(N)`
     удаляется в цикле, пока ещё связан с `m_NACKedPackets`.
- Фикс: ровно этот подход реализован апстримом в `fd436b14` («use
  boost::intrusive::list for m_NACKedPackets», 2026-11-10): очищать
  `m_NACKedPackets` после проверки `ackThrough > m_SequenceNumber` и до
  цикла, а NACK-нутые пакеты класть сразу в него:
  ```cpp
  m_IsNAcked = false;
  m_IsResendNeeded = false;
  m_NACKedPackets.clear ();
  ...
  m_NACKedPackets.push_back (*it);
  ```
  Проверку `ackThrough > m_SequenceNumber` оставляем до `clear()`,
  чтобы битый ACK не сбрасывал прошлый NACK-список.
- Важно для intrusive: даже после фикса NACK-нутый пакет одновременно
  лежит в `m_SentPackets` и `m_NACKedPackets`. Если оба списка сделать
  intrusive с одним и тем же хуком, будет двойная привязка. Нужен
  отдельный hook/tag для одного из списков, либо оставить
  `m_SentPackets` обычным `std::list`, либо хранить в `Packet` флаг
  `nacked` и фильтровать `m_SentPackets` в `ResendPacket`.
- Статус: **исправлено апстримом** `fd436b14` (2026-11-10):
  `m_NACKedPackets` — `boost::intrusive::list<Packet>` (значения, не
  указатели), список чистится в начале `ProcessAck` до цикла удаления, а
  NACK-нутые пакеты копируются в него сразу. Проверено на
  `3.0.0-244-ga75bfb78` (`libi2pd/Streaming.cpp:789`,
  `libi2pd/Streaming.h:300`). Отправлять репорт уже не нужно.

## 27. SSU2: `mtu` из `GetMTU` усекается в `uint16_t` (OOB / логика)

- Файл: `libi2pd/SSU2.cpp`, `SSU2Server::SetLocalAddress`
  (строки 175-178 на `3.0.0-244-ga75bfb78`); источник значения —
  `libi2pd/util.cpp:540` `GetMTUUnix` (`mtu = ifr.ifr_mtu`).
- Что не так: `uint16_t mtu; GetOption("ssu2.mtu4", mtu); if (!mtu)
  mtu = GetMTU (localAddress);`, а `GetMTU` возвращает `int`. На loopback
  Linux MTU интерфейса `lo` равен **65536**, т.е. в `uint16_t` он не
  влезает. В остальных ветках сравнения `(int)SSU2_MIN_PACKET_SIZE`
  потом всё равно клампят 65536 к 1280, поэтому значение в итоге
  «случайно правильное», но само усечение — UB, и на интерфейсе с MTU
  вида 66560 (`66560 & 0xFFFF = 1024` → кламп к 1280) или 68000
  (`& 0xFFFF = 2488` → кламп к 1500) получается неверный MTU, а не отказ.
- Триггер: любой запуск на хосте, где MTU > 65535 (loopback в Linux).
  Воспроизводится в asan+ubsan-сборке на стенде как
  `runtime error: implicit conversion from type 'int' of value 65536 to
  type 'uint16_t' changed the value to 0` при
  `Transports::Start` → `SSU2Server::SetLocalAddress`
  (`notes/router-live-i2pd.md`, прогон 2026-12-07 на `a75bfb78`).
- Последствие: неверный/обнулённый MTU (до клампа), скрытое поведение
  вместо явной ошибки; сам по себе крэш не вызывает.
- Фикс в i2pd: **исправлено** на `3.0.0-253-gbd9ad9fb`
  (`SSU2.cpp:174-175`: `int mtu = ssuMtu; // GetMTU returns int, don't
  narrow it to uint16_t`), т.е. ровно предлагаемый ниже вариант. На
  `3.0.0-244-ga75bfb78` не было. Брать MTU в `int`/`size_t` и клампить
  до присваивания:
  ```cpp
  int mtu = 0; i2p::config::GetOption ("ssu2.mtu4", mtu);
  if (mtu <= 0) mtu = i2p::util::net::GetMTU (localAddress);
  mtu = std::clamp (mtu, (int)SSU2_MIN_PACKET_SIZE, (int)SSU2_MAX_PACKET_SIZE);
  m_MTU = static_cast<uint16_t>(mtu);
  ```
- Разбор/репро: `RUST_LOG=uu_i2p=debug cargo test --test live_i2pd_ssu2 --
  --ignored` на стенде `3.0.0-244-ga75bfb78`; строка UBSan в
  `/tmp/opencode/i2pd-ssu2.log` сразу после `Daemon: Starting Transports`.

## 28. SSU2: introducers мутируются без `m_RouterInfoMutex` → UAF в `RouterInfo` (crash)

- Нашёл **cry4me** (IRC `#dev@irc.ilita.i2p`, 2026-12-08 03:22:50:
  «uaf is in RouterInfo»); `orignal` смотрит причину.
- Файл: `libi2pd/RouterContext.cpp:619-647` —
  `AddSSU2Introducer`/`RemoveSSU2Introducer`/`UpdateSSU2Introducer`/
  `ClearSSU2Introducers`; сами мутации — в
  `libi2pd/RouterInfo.cpp:1561-1610` (`LocalRouterInfo::*SSU2Introducer`).
  Сериализация — `RouterContext::UpdateRouterInfo`
  (`RouterContext.cpp:262-269`) под `m_RouterInfoMutex` →
  `LocalRouterInfo::CreateBuffer`/`WriteToStream`
  (`RouterInfo.cpp:1227-1240`, `1306+`).
- Что не так: четыре mutator'а меняют `ssu->introducers`
  (`push_back`/`erase`/изменение `iTag`/`iExp`/`clear`) **без**
  `m_RouterInfoMutex`. При этом `RouterInfo::GetAddresses`
  (`RouterInfo.cpp:958-964`) лишь атомарно копирует `shared_ptr` на
  контейнер `Addresses`, а не сами `Address`; `WriteToStream` идёт по
  тем же объектам и читает `introducers`, пока другой поток их меняет.
  `orignal` в чате: «it makes copy under mutex» → «well not mutex but
  atomic»; `cry4me`: «the atomic only copies the shared_ptr to the
  address array, not the addresses themselves, while
  CreateBuffer/WriteToStream iterates it under that mutex».
- Триггер: обновление introducer'ов (SSU2 NAT/внешний адрес) параллельно
  с сериализацией своего `RouterInfo` — публикация RI, ответы
  `DatabaseStore`, рукопожатия SSU2/NTCP2, сохранение netDb.
- Последствие: use-after-free/порча кучи в `RouterInfo`, падение роутера.
- Фикс в i2pd: исправлено в `3.0.0-253-gbd9ad9fb` (merge PR #2686,
  `f9bfcaac` «RouterInfo: copy-on-write SSU2 introducers to fix
  CreateBuffer race»; заодно #2687, `9b119202` — copy-on-write для
  адресов/NTCP2/SSU2-слотов). Теперь mutator'ы не меняют общий
  `Addresses`: копируют массив под `NewAddresses`, правят копию и
  публикуют её через `RouterInfo::SetAddresses` (atomic replace,
  `RouterInfo.h:361`); читатели продолжают держать свой snapshot.
  `ClearSSU2Introducers` ушёл в `LocalRouterInfo` и тоже работает
  copy-on-write (`RouterContext.cpp:638-644`).
- Разбор/репро: лог `#dev` —
  `/home/u/.config/hexchat/logs/i2p-ilita/#dev.log` (строки около
  `дек 08 03:22:50`). У нас в uu-i2p своего `LocalRouterInfo` нет:
  свой RI собирается заново ([`crate::RouterContext::build_own_database_store`]),
  поэтому гонка не воспроизводится.

## 29. `URL::parse`: host не валидируется (`]`/`[`/`@` внутри), `%` не раскодируется, порт 0 = дефолтный (логика / мелкое)

- Файл: `libi2pd/HTTP.cpp:104-200`, `i2p::http::URL::parse`; используется в
  `libi2pd_client/HTTPProxy.cpp` и в reseed (`libi2pd/Reseed.cpp`,
  `reseed.proxy`).
- Что не так: парсер режет строку по `://`, первому `/`, первому `@` и
  первому `:`/`/`, но не проверяет, что осталось в host. Поэтому
  принимаются заведомо кривые адреса:
  - `http://a]b:1` → host `a]b` (закрывающая скобка без открывающей);
  - `http://a@b@c:1` → user `a`, host `b@c` (второй `@` остаётся в host);
  - `http://[::1]/x` → host `::1`, порт дефолтный — ок, а `http://[::1]` →
    host `::1`; но `[` не в начале host (`http://a[b:1`) — host `a[b`;
  - `host:0` → `strtoul` даёт 0, `port == 0` трактуется вызывающим кодом
    как «порт по умолчанию» (`GetPort()` подставляет 80/1080), т.е. явный
    `:0` молча превращается в обычный порт;
  - `%XX` в user/pass/host **не раскодируется** — `%40` остаётся `%40`,
    а не `@`; для `Proxy-Authorization` это даёт другую строку, чем ждёт
    пользователь.
- Триггер: любой `reseed.proxy`/HTTP-прокси с таким URL; на практике —
  опечатка или попытка передать пароль с `@`/`%` без кодирования.
- Последствие: подключение к не тому хосту (`b@c`), неверные учётные
  данные, либо тихое использование дефолтного порта вместо явного `0`.
  Крэша/OOB нет — чисто семантика.
- Фикс в i2pd: не будет. Разработчик (`orignal`) знает об этом классе
  проблем в своём HTTP-коде и собирается заменить реализацию на
  `boost.http` (см. отдельный стенд с фаззингом boost.http), а текущий
  `URL::parse` оставлен как есть. На `3.0.0-289-gb0e0f321` поведение
  прежнее; у нас оно повторено один в один.
- Разбор/репро: собрал `/tmp/opencode/url_parse_test.cpp` против
  `libi2pd.a` и прогнал набор строк — результаты выше. Наш
  `src/reseed_proxy.rs` повторяет это один в один (тест
  `tests/reseed_proxy.rs`), чтобы фаззинг искал расхождения с i2pd, а не
  с «правильным» URL-парсером.

## 30. Молчаливые числовые усечения в I2NP/LeaseSet2/garlic (категория: логика / UB)

- Файлы и места (все — неявное сужение `uint64`/`size_t` в более узкий
  тип, без проверки диапазона):
  - `libi2pd/I2NPProtocol.h:242-247` (`I2NPMessage::ToNTCP2`):
    `htobe32buf (..., bufbe64toh (expiration) / 1000LL)`, а
    `htobe32buf` объявлен как `void htobe32buf(void*, uint32_t)`
    (`libi2pd/I2PEndian.h:149`) — `uint64_t` усекается до `uint32_t`.
    То же в `libi2pd/SSU2Session.cpp:3227,3240` и
    `libi2pd/NTCP2.cpp:1437` (они зовут `ToNTCP2`).
  - `libi2pd/ECIESX25519AEADRatchetSession.cpp:1319-1341`
    (`CreateGarlicClove`): `uint16_t cloveSize = payloadLength + 9 + 1`
    (payloadLength уже `uint16_t`, `+10` может переполнить) и
    `htobe32buf (buf + 5, GetExpiration () / 1000)` — снова
    `uint64_t` → `uint32_t`.
  - `libi2pd/LeaseSet.cpp:928-962` (`LocalLeaseSet2`): `auto expires =
    (int)expirationTime - publishedTimestamp;` — `expirationTime`
    (`uint32_t`) кастуется в `int` (после 2038 года это уже
    implementation-defined), разность с `uint64_t` идёт в
    `htobe16buf` — усечение до `uint16_t`.
  - Наш прежний код повторял это через `u32::try_from(...).unwrap_or(u32::MAX)`,
    `u16::try_from(...).unwrap_or(u16::MAX)`, `u64 → u16` и т.п.
- Триггер: сообщение/Lease` с `expiration`/`endDate` за границей целевого
  типа (год > 2106 для `u32` секунд, `expires > 65535` секунд для LS2,
  payload > 64 КиБ для I2NP-заголовка). На обычном времени не видно, на
  фаззинге — тихое искажение поля, а не отказ.
- Последствие: i2pd отправляет на провод усечённое время/размер;
  принимающая сторона видит «просроченное» или «слишком позднее»
  сообщение, размер блока не сходится с payload'ом. OOB нет, но
  поведение зависит от реализации C++ (UB в `(int)`), а не от протокола.
- Фикс в i2pd: нет; это класс `uint64_t → uint32_t/uint16_t`, апстрим
  его не трогает. У нас заведён [`I2PError::NumericRange`]
  (`src/error.rs`, `src/numeric.rs`): функция, выполняющая конверсию,
  возвращает ошибку, а вызывающий (вплоть до фаззера) решает, что с ней
  делать. Правило записано в `AGENTS.md`, «Числовые конверсии».
- Разбор/репро: `cargo test --test numeric`, тесты
  `tests/lease.rs::ls2_end_date_overflow_is_numeric_range`,
  `tests/i2np_message.rs::ntcp2_bytes_expiration_overflow_is_numeric_range`,
  `tests/garlic_block.rs::{wrap_local_expiration_overflow_is_numeric_range,
  to_i2np_message_payload_overflow_is_numeric_range}`; фаззер
  `LeaseSet2` считает `NumericRange` при пере-сериализации находкой.
- Отдельно: `SSU2Session.cpp:3101-3208` (`CreateAckBlock`) усекает `acnt`
  до `uint8_t` **намеренно** — перед записью стоит
  `std::min (..., SSU2_MAX_NUM_ACNT)`; у нас это
  `ssu2_ack::clamp_u8`, и это не баг.

## 31. `URL::parse`: CTL/`\0` в host → подмена DNS и инъекция в `CONNECT` (категория: безопасность / логика)

- Файлы: `libi2pd/HTTP.cpp:104-200` (`i2p::http::URL::parse`),
  `libi2pd/Reseed.cpp:665-677` (`resolver.resolve (proxyUrl.host, ...)`,
  `boost::beast::http::request(verb::connect, url.host + ":" + port)`),
  `libi2pd/HTTP.cpp:662` (`CreateBasicAuthorizationString`).
- Что не так: `host` — просто подстрока URL, без проверки символов.
  Последствия для `reseed.proxy` и `reseed.urls`:
  - `\0` в хосте: boost передаёт `std::string` в `getaddrinfo` как
    C-строку, поэтому `http://evil.example\0.attacker:80` резолвится
    как `evil.example` — хост после NUL отбрасывается молча;
  - `\r`/`\n`/пробел в хосте цели: beast пишет `target` в строку
    запроса без проверки, т.е. `CONNECT` можно разорвать и подмешать
    свои заголовки; цель берётся из `reseed.urls`, а они приходят из
    подписанного SU3-списка — не только из локального конфига;
  - пустой хост (`http://:80`) принимается и даёт нерабочий запрос.
- Триггер: `reseed.proxy = http://host\0junk:80` (или URL хоста
  reseed'а с `\r\n`). На нормальном конфиге не видно; фаззинг
  `ReseedProxy` находит сразу.
- Последствие: bypass ожидаемого прокси/DNS и инъекция заголовков в
  HTTP CONNECT. OOB нет, но доверять разбору нельзя.
- Фикс в i2pd: нет, `URL::parse` намеренно лоялен (см. п. 29).
- Наш фикс (осознанное отличие, как с `NumericRange`): `validate_host`
  в `src/reseed_proxy.rs` отвергает пустой хост и байты `<= ' '`/`0x7f`;
  `parse_proxy` возвращает [`ProxyError::BadHost`], а
  `http_connect_request` — `Result` (в i2pd-стиле он был
  infallible). Лояльность к `[`/`]`/`@`/висящему `:` сохранена — это
  не CTL и строку запроса не рвёт (`http://[.1:]` → host `.1:`, как в
  i2pd).
- Разбор/репро: `tests/reseed_proxy.rs::{http_connect_rejects_host_that_breaks_the_request_line,
  proxy_rejects_host_that_breaks_dns_or_connect}`; фаззер
  `ReseedProxy` проверяет CTL-свободу хоста и точную структуру
  `CONNECT` (одна пустая строка в конце, без инъекций). Прогон:
  766 997 исполнений, артефактов нет.

## 32. `TunnelPool::SelectNextHop`: `IsBad` не мешает выбрать последнего кандидата (категория: логика)

- Файл: `libi2pd/TunnelPool.cpp:577-600` (`TunnelPool::SelectNextHop`).
- Что не так: цикл делает до `TUNNEL_POOL_MAX_HOP_SELECTION_ATTEMPTS`
  попыток и выходит по `break` только когда хоп **не** `IsBad`; после
  цикла стоит `return hop;` без повторной проверки. Если единственный
  кандидат плохой (недавно отказал, помечен unreachable/duplicated),
  все три попытки берут его же, и он всё равно возвращается. `IsBad`
  работает только как «попробовать другого», а не как фильтр.
- Триггер: пул с одним подходящим RI, у профиля которого
  `m_LastDeclineTime` свежий.
- Последствие: туннель строится через роутера, которого профиль
  считает плохим; при малом netDb (или узком фильтре caps) это
  систематически, а не редко.
- Фикс в i2pd: не исправлено на `3.0.0-253-gbd9ad9fb`.
- Наш код повторяет это один в один (`NetDbPeerSelector::select_hop`:
  `hop.and_then(Self::peer)` после цикла) — отклонение скрыло бы
  поведение i2pd. Если upstream исправит (проверять `IsBad` перед
  возвратом), поправить и нас.
- Разбор/репро: `tests/tunnel_peer_selector.rs::declining_router_falls_back_to_last_candidate`.

## 33. `GetMTUUnix`: в `ioctl (SIOCGIFMTU)` уходит неинициализированный `ifreq` (категория: UB / info leak, мелкое)

- Файл: `libi2pd/util.cpp:568-580` (`GetMTUUnix`), вызов из
  `SSU2Server::SetLocalAddress` (`SSU2.cpp:169-200`).
- Что не так:
  ```cpp
  ifreq ifr;                                             // не инициализирован
  strncpy(ifr.ifr_name, ifa->ifa_name, IFNAMSIZ-1);      // максимум 15 байт
  ioctl(fd, SIOCGIFMTU, &ifr);
  ```
  `strncpy` с `n = IFNAMSIZ-1` не трогает `ifr_name[IFNAMSIZ-1]`
  (последний байт), а остальные поля `ifreq` (`ifr_ifru`) остаются
  неинициализированными. В `ioctl` уходит структура с байтом стека,
  значение которого не определено.
- Триггер: любой вызов `GetMTU` (`ssu2` без явного `mtu4/mtu6`,
  `address4`/`address6` заданы). Читается ли этот байт ядром — зависит
  от длины имени интерфейса: `dev_get_by_name` делает
  `strnlen(ifr_name, IFNAMSIZ)`, поэтому при имени ровно 15 символов
  байт попадёт в имя; при более коротком имени `strncpy` добивает нулями
  до 15 и байт не читается. Запись `ifr_ifru.ifru_mtu` ядро делает
  само, до этого она не читается.
- Последствие: неопределённое поведение (чтение неинициализированной
  памяти) и потенциальная утечка одного байта стека в ядро; на практике
  крэша нет, но UBSan/MSan такое ловят.
- Фикс в i2pd: исправлено в `a47aa661` («util: zero-initialize ifreq
  before SIOCGIFMTU ioctl»), вошло в `3.0.0-295-gc483ec40`:
  `ifreq ifr{};` (value-initialization).
- Наш код (`src/net_mtu.rs::get_mtu_unix`) повторяет поведение, но
  структуру обнуляет: `MaybeUninit::<libc::ifreq>::zeroed()`, имя
  копируется `ptr::copy_nonoverlapping` — байт не читается и не течёт.
  Это не отклонение по поведению: на валидных именах результат
  `SIOCGIFMTU` тот же.
- Разбор/репро: `cargo test --test net_mtu` (детект через
  `SystemInterfaceMtu`), сверка `util.cpp:568-580` на
  `3.0.0-253-gbd9ad9fb`; в наших прогонах стенда UBSan этого не ловил,
  потому что `.cc` i2pd собирается без MSan.

## 34. Yggdrasil-адрес публикуется с глобальным `port`, а не с `ntcp2.port` (категория: логика)

- Файл: `libi2pd/Transports.cpp:1615-1620`,
  `libi2pd/RouterContext.cpp:1055-1082` (`SetSupportsMesh`),
  `:417-461` (`PublishNTCP2Address`).
- Что не так:
  ```cpp
  i2p::context.SetSupportsMesh (ygg, yggaddr);   // ntcp2.port -> port -> ...
  ...
  if (ygg)
  {
      i2p::context.PublishNTCP2Address (port, true, false, false, true, 2);
      //                                       ^ глобальный port
      i2p::context.UpdateNTCP2V6Address (yggaddr);
  }
  ```
  `SetSupportsMesh` выбирает порт mesh-адреса как `ntcp2.port`, затем
  глобальный `port`, затем порт уже существующего адреса, затем
  случайный. Сразу после этого `PublishNTCP2Address` для mesh вызывает
  `PublishNTCP2Address (addr, port, ...)`, где `port` — **глобальный**
  `port`, и перезаписывает выбранное значение, если оно ненулевое.
  Для v4/v6 используется `ntcp2Port` (`Transports.cpp:1641-1652`), для
  mesh — общий `port`.
- Триггер: `meshnets.yggdrasil = true`, `port` и `ntcp2.port` заданы
  разными ненулевыми значениями. Тогда v6-acceptor слушает
  `ntcp2.port` (адрес `eNTCP2V6`/mesh в одном массиве), а в RI
  публикуется `port`.
- Последствие: опубликованный Yggdrasil-адрес недостижим — входящие на
  него не приходят на acceptor. Если `port = 0`, бага нет (порт из
  `SetSupportsMesh` сохраняется).
- Фикс в i2pd: не исправлено на `3.0.0-295-gc483ec40`.
- Наш код: `RouterConfig::build_router_info` берёт порт первого
  NTCP2-listen-endpoint'а (`src/config.rs`), то есть фактический порт
  listener'а. Это сознательное расхождение на уровне конфигурации:
  повторять баг — значит публиковать недостижимый mesh-адрес.
  Проверка — `tests/config.rs::yggdrasil_address_is_published_as_ntcp2_mesh`
  (порт mesh-адреса равен порту NTCP2-endpoint'а).

## 35. SSU2: `handshakeState` не включает `SessionCreatedSent` — I2NP/fragments принимаются в `SessionConfirmed` (категория: логика / лояльность парсера)

- Файл: `libi2pd/SSU2Session.cpp`, `SSU2Session::HandlePayload`
  (`:1809-1812`).
- Что не так: комментарий говорит «I2NP and fragment blocks are not
  valid in handshake messages, reject them in those states», но
  `handshakeState` вычисляется как `m_State != Established && (Token
  RequestReceived || SessionRequestReceived || SessionCreatedReceived)`.
  Состояния `SessionCreatedSent` — в котором принимается
  `SessionConfirmed` — в списке нет. Поэтому в хвосте
  `SessionConfirmed` (`ProcessSessionConfirmed` зовёт `HandlePayload` на
  остатке payload'а, `:1455`) I2NP-блоки и фрагменты **не** отсекаются
  как «unexpected», а обрабатываются: `HandleI2NPMsg` / сборка
  фрагментов.
- Триггер: собеседник кладёт в `SessionConfirmed` после `RouterInfo`
  блок `I2NPMessage`/`FirstFragment` (i2pd сам так не делает,
  `SendSessionConfirmed` шлёт только RI + `Padding`, `:1172-1186`).
- Последствие: рукопожатие — единственная точка, где невалидный
  I2NP-блок приводит к бану; при этом валидный I2NP-блок в этом же
  пакете доставляется роутеру до `Established()`, хотя в остальных
  handshake-состояниях такие блоки игнорируются. Также фрагменты
  собираются до установки data-ключей.
- Фикс в i2pd: не исправлено на `3.0.0-295-gc483ec40`.
- Наш код: поведение повторено — `recv_session_confirmed` обрабатывает
  хвост через `Ssu2DataSession::apply_blocks` в состоянии
  `SessionCreatedSent`, I2NP/фрагменты доходят до пула
  (`tests/ssu2_conn.rs::valid_block_after_router_info_is_processed_and_session_establishes`,
  фаззер `Ssu2Accept`).

## 36. SSU2: `m_IsInvalidMessage` в data-фазе выставляется и никогда не проверяется (категория: логика)

- Файл: `libi2pd/SSU2Session.cpp`; запись — `:1852`, `:1859`,
  `:2231`, `:2238`, `:2291`, единственное чтение — `:1461`.
- Что не так: флаг получает значение при неверном размере
  I2NP/`FirstFragment`/`FollowOnFragment`, но читается только в
  `ProcessSessionConfirmed`. В установленной сессии `HandlePayload`
  флаг выставляет и идёт дальше; сброса флага в `Established()` тоже
  нет.
- Триггер: data-пакет с блоком `I2NPMessage` короче 9 байт (или
  фрагментом не по размеру) уже после установки сессии.
- Последствие: невалидный блок молча игнорируется, сессия живёт,
  адрес не банится; флаг остаётся `true` до конца сессии (на поведение
  не влияет, но и смысла не несёт).
- Фикс в i2pd: не исправлено на `3.0.0-295-gc483ec40`.
- Наш код: `apply_data_report` при `invalid_message` пишет `warn!` и
  продолжает — как i2pd после установки; при хвосте
  `SessionConfirmed` `apply_report` банит и снимает сессию, как `:1459-1465`.

## 37. SSU2: `Termination` в хвосте `SessionConfirmed` — `Done()` срабатывает после `Established()` (категория: логика / порядок)

- Файл: `libi2pd/SSU2Session.cpp`; `HandlePayload` → `eSSU2BlkTermination`
  (`:1889-1904`), `ProcessSessionConfirmed` (`:1455-1467`), `Done`
  (`:374-377`), `Established` (`:348-372`), `Terminate` (`:279-345`).
- Что не так: в состоянии `SessionCreatedSent` ветка `Termination`
  вызывает `Done()`, а тот лишь `post`-ит `Terminate` в io_service.
  Управление возвращается в `ProcessSessionConfirmed`, где
  `m_IsInvalidMessage == false`, поэтому вызывается `Established()`:
  сессия становится `Establish`-ed, `SendQueue()`, `PeerConnected()`,
  `m_OnEstablished`, и только после этого отложенный `Terminate` её
  снимает. `Terminate` при этом не отправляет `Termination` в ответ.
- Триггер: злонамеренный `SessionConfirmed` с блоком `Termination`
  после `RouterInfo`.
- Последствие: роутер на мгновение сообщает наверх о «подключении» и
  сразу — об отключении; профиль собеседника может получить
  `StanSession` с нулевой длительностью (в `eRouterStatusStan`). Наш пул
  в этом случае снимает сессию сразу (`apply_data_report` →
  `TerminationAction::CloseNow`) и `Established` не зовёт — сознательное
  расхождение: повторять гонку `Done`/`Established` бессмысленно, а
  наблюдаемое состояние (сессия не живёт) совпадает.
- Фикс в i2pd: не исправлено на `3.0.0-295-gc483ec40`.

## 38. Streaming: acceptor получает уже терминированный поток (категория: логика)

- Файл: `libi2pd/Streaming.cpp`, `StreamingDestination::HandleNextPacket`
  (`:2310-2332`), `Stream::ProcessPacket` (`:411-418`), `Stream::Terminate`
  (`:178-189`), `Stream::ProcessOptions` (`:459+`).
- Что не так: для нового входящего SYN создаётся поток
  (`CreateNewIncomingStream`), затем `HandleNextPacket` → `ProcessPacket`
  → `ProcessOptions`. Любая ошибка в options (битая `FROM`-identity, RSA,
  отсутствующая/неверная подпись, плохая offline-подпись) приводит к
  `Terminate ()` с `deleteFromDestination = true`: поток получает статус
  `eStreamStatusTerminated` и удаляется из `m_Streams`/`m_IncomingStreams`.
  Но `StreamingDestination::HandleNextPacket` продолжает работу с локальным
  `shared_ptr`: если `GetRemoteLeaseSet ()` непустой (identity уже была
  известна destination'у по его netDb), проверка «No remote LeaseSet»
  не срабатывает и вызывается `m_Acceptor (incomingStream)` — приложение
  получает **терминированный** поток, которого больше нет в destination.
- Триггер: SYN с неверной подписью/options от destination'а, чей
  `LeaseSet` уже есть у получателя (типичный случай для повторных
  соединений и для потока, пришедшего через ratchet-сессию).
- Последствие: колбэк приёма видит «соединение», которое немедленно
  мертво; `Stream::HandleNextPacket` для него уже не работает
  (`m_Status == eStreamStatusTerminated` отбрасывает пакеты). Внешне это
  ложный accept — приложение может выделить ресурсы/залогировать
  соединение и обязано само проверять статус. Для нашего порта это
  значит: невалидный SYN нельзя «принимать», даже если он создал объект.
- Наш код: `StreamManager::handle_payload` передаёт в
  `Stream::incoming` шов `has_lease_set: &dyn Fn(&IdentHash) -> bool` —
  аналог `FindLeaseSet` клиентского netDb. Порядок повторён: поток
  создаётся сразу после разбора NACK'ов и `FROM`, `process_options`
  может его терминировать, затем проверяется «LeaseSet известен» и
  только потом поток попадает в `pending` (acceptor). Ветки:
  - ошибка options + LeaseSet неизвестен → `Err` и потока нет (i2pd:
    `Terminate` + «No remote LeaseSet»);
  - ошибка options + LeaseSet известен → в `pending` кладётся
    `StreamStatus::Terminated` (i2pd: acceptor получает мёртвый поток);
  - успешные options + LeaseSet неизвестен → `Err` (i2pd терминирует);
  - успешные options + LeaseSet известен → обычный accept.
  Тесты: `tests/stream.rs::syn_with_bad_signature_is_not_accepted`,
  `::syn_with_bad_signature_and_known_lease_set_is_accepted_terminated`;
  фаззер `Streaming` гоняет оба варианта шва.
- Фикс в i2pd: не исправлено на `3.0.0-295-gc483ec40`.


## 39. `ProcessOfflineSignature`: `>=` вместо `>` отвергает блок ровно по размеру (категория: логика / лояльность парсера)

- Файл: `libi2pd/LeaseSet.h`, `ProcessOfflineSignature` (`:202-220`).
- Что не так: все три проверки длины — `offset + 6 >= len`,
  `offset + keyLen >= len`, `offset + signatureLen >= len`. Если
  offline-блок заканчивается ровно на конце буфера, валидный по формату
  вход отвергается: требуется ещё хотя бы один байт после подписи.
- Триггер: offline-signature как последний элемент входа; для
  streaming/LS2/datagram2 обычно после блока есть подпись/лизы, поэтому
  в живом протоколе почти не проявляется.
- Последствие: ложный отказ `Offline signature failed`; наш
  `streaming::parse_offline_signature` повторяет `>=` намеренно
  (см. `notes/todo.md`, итерация 56).
- Фикс в i2pd: не исправлено на `3.0.0-295-gc483ec40`.

## 40. Лимит одновременных streaming-потоков превышается на один (категория: логика)

- Файл: `libi2pd/Streaming.cpp`, `StreamingDestination::HandleNextPacket`
  (`:2290`).
- Что не так: `if (m_Owner->GetStreamingMaxConcurrentStreams () > 0 &&
  (int)m_Streams.size () > m_Owner->GetStreamingMaxConcurrentStreams ())`.
  Строгое `>` пропускает новый поток, когда текущее число уже равно
  лимиту, поэтому фактический максимум — `limit + 1`.
- Триггер: ровно `StreamingMaxConcurrentStreams` открытых потоков и ещё
  один входящий SYN.
- Последствие: на один поток больше заявленного лимита (расход памяти/
  сокетов); для consistency с проверкой «exceeds» ожидалось `>=`.
- Фикс в i2pd: не исправлено на `3.0.0-295-gc483ec40`.

## 41. Счётчик входящих соединений тратится до проверки SYN (категория: логика / DoS)

- Файл: `libi2pd/Streaming.cpp`, `StreamingDestination::HandleNextPacket`
  (`:2296-2307` против `:2310-2317`).
- Что не так: при `GetStreamingMaxConnsPerMinute () > 0 && packet->from`
  метка времени добавляется в `m_NumIncomingConnectionsPerSecond` сразу
  после проверки лимита — **до** `CreateNewIncomingStream` →
  `HandleNextPacket` (проверка options/подписи/NACK) и до проверки
  `GetRemoteLeaseSet ()`. Невалидный SYN (битая подпись, чужой
  destination, отсутствующий `LeaseSet`) съедает бюджет, но никогда из
  него не вычитается.
- Триггер: серия SYN с seqn 0 через ratchet-сессию (`packet->from`):
  каждый мусорный SYN уменьшает остаток `StreamingMaxConnsPerMinute` для
  этой сессии.
- Последствие: само-DoS — владелец ratchet-сессии может исчерпать свой
  лимит мусорными SYN и получать отказ на валидные; при ошибке
  `GetRemoteLeaseSet` запись тоже остаётся. Лимит ключуется статическим
  ключом ratchet-сессии, поэтому чужие сессии не страдают.
- Фикс в i2pd: не исправлено на `3.0.0-295-gc483ec40`.

## 42. Повтор SYN/SYNACK с битой подписью не терминирует поток (категория: логика / лояльность)

- Файл: `libi2pd/Streaming.cpp`, `Stream::HandleNextPacket`
  (`:245-256`), `Stream::ProcessOptions` (`:459+`).
- Что не так: ветка «`receivedSeqn == 0` при уже полученных пакетах»
  (plain ACK или повтор SYN/SYNACK) вызывает
  `ProcessOptions (flags, packet)` и **игнорирует** результат. При
  `false` пакет просто удаляется, `Terminate ()` не вызывается — в
  отличие от обычного пути `ProcessPacket` (`:411-418`).
- Триггер: повтор SYN/SYNACK с неверной подписью/options после
  установления соединения.
- Последствие: ошибка подписи на повторе не рвёт поток; состояние не
  меняется, поэтому это скорее расхождение с «любая ошибка options →
  Terminate», чем уязвимость. Наш `handle_packet` повторяет это
  поведение (игнорирует `Err` в ветке `seqn == 0`).
- Фикс в i2pd: не исправлено на `3.0.0-295-gc483ec40`.

## 43. FIN может быть отправлен при неподтверждённых data и потеряться (категория: логика / потеря данных — наблюдение)

- Файл: `libi2pd/Streaming.cpp`, `Stream::SendBuffer` (`:1221`),
  `Stream::Close` (`:1445`), `Stream::SendPacket` (`:1543-1560`),
  `Stream::ProcessAck` → `Terminate` при `Closed` (`:960-963`),
  `Stream::HandleNextPacket` (`:450-456`).
- Что не так: `Close ()` отправляет FIN только при
  `m_SentPackets.empty () && m_SendBuffer.IsEmpty ()`, а `SendBuffer`
  после отправки данных шлёт FIN по одному условию
  `m_SendBuffer.IsEmpty ()`, не глядя на `m_SentPackets`. Если хвостовой
  data-пакет ещё не подтверждён, FIN уходит с бо́льшим seqn и встаёт в
  `m_SentPackets`; `ScheduleResend` при этом не перевзводится, потому что
  список не был пуст. При потере FIN и последующем ACK на data
  `ProcessAck` видит `m_Status == eStreamStatusClosed` и вызывает
  `Terminate ()`, отменяя таймеры — FIN уже не повторяется, а удалённая
  сторона остаётся с открытым потоком до собственного таймаута.
- Триггер: `close()` при непустом `m_SendBuffer` + потеря последнего data
  или FIN.
- Последствие: возможен «висящий» поток у получателя; при потере data
  получатель держит out-of-order FIN до повтора data, а если поток уже
  терминирован — данных не получит. Требует проверки на живом стенде с
  `tc netem loss`.
- Фикс в i2pd: не исправлено на `3.0.0-295-gc483ec40`.

## 44. `m_LastACKRequestTime` как sentinel: при `ts == 0` ACK запрашивается каждый пакет (категория: логика / косметика)

- Файл: `libi2pd/Streaming.cpp`, `Stream::SendBuffer` (`:1177`).
- Что не так: условие `if (!m_LastACKRequestTime || ts -
  m_LastACKRequestTime > m_MinRTT / 10)` использует 0 как «ещё не
  запрашивали». На старте процесса `GetMillisecondsSinceEpoch ()` может
  быть 0 (или тестовые часы), тогда после установки
  `m_LastACKRequestTime = ts` значение остаётся 0 и `DELAY_REQUESTED`
  ставится в каждый следующий data-пакет.
- Триггер: время процесса/стенда ровно 0 мс.
- Последствие: лишние запросы немедленного ACK, повышенный трафик ACK;
  в реальном времени (эпоха UNIX) не проявляется. Наш код повторяет
  условие один в один.
- Фикс в i2pd: не исправлено на `3.0.0-295-gc483ec40`.

## 45. Флаг `IsFloodfill` и набор `m_Floodfills` расходятся: смена статуса при обновлении не перепроверяет `IsEligibleFloodfill` (категория: логика / DHT — наблюдение)

- Файл: `libi2pd/NetDb.cpp`, `NetDb::AddRouterInfo` (`:255-372`,
  ветки `:288-300` и `:348-355`), `NetDb::SetUnreachable`
  (`:464-478`), `libi2pd/RouterInfo.cpp` (`:450`).
- Что не так: при разборе/обновлении RI `m_IsFloodfill` всегда
  выставляется из caps (`IsDeclaredFloodfill ()`). Ветка смены статуса
  срабатывает только при `wasFloodfill != r->IsFloodfill ()`, то есть
  только при появлении/исчезновении caps `f`. Если caps не менялся,
  `IsEligibleFloodfill ()` не перепроверяется:
  - объявленный флудфилл, не прошедший `IsEligibleFloodfill`
    (версия < 0.9.62, нет опубликованного IPv4, DSA), остаётся с
    `m_IsFloodfill = true`, но в `m_Floodfills` не попадает
    (`:348-355`). При обновлении до подходящей версии флаг остаётся
    `true == true`, поэтому RI **никогда** не добавляется в набор;
  - `SetUnreachable (false)` тоже не спасает: его условие требует
    `!IsFloodfill ()`, а у такого RI флаг `true`;
  - обратный случай: подходящий флудфилл, обновлённый до версии
    0.9.61, остаётся в `m_Floodfills`, хотя больше не проходит
    `IsEligibleFloodfill`, и продолжает выбираться в DHT
    (`GetClosestFloodfill`).
- Триггер: обновление `RouterInfo` без изменения caps `f` (обычная
  перепубликация RI).
- Последствие: `m_Floodfills` и `IsFloodfill ()` описывают разные
  множества. Это влияет на истечение RI (`NetDb::SaveUpdated`, `:707`,
  `:727`: `IsFloodfill ()` против `m_Floodfills.GetSize ()`) и на
  `VisitRandomRouterInfos` (`:782`), а в DHT может попасть флудфилл,
  который сеть уже не считает подходящим, либо не попасть подходящий.
- Наш `NetDb` повторяет это один в один: отдельно `floodfills`
  (`m_Floodfills`), отдельно `reset_floodfills` (`ResetFloodfill`), а
  `NetDb::add_router_info` сравнивает `was_floodfill` с объявленным
  caps и не перепроверяет `IsEligibleFloodfill` без смены статуса.
- Фикс в i2pd: не исправлено на `3.0.0-295-gc483ec40`. Подтверждено в
  IRC `#dev` (pobregato, лог от 2025-12-13): расхождение реальное,
  ветка статуса срабатывает только на смену caps `f`, «объявленный, но
  не годный флудфилл в набор не попадёт, даже когда станет годным после
  обновления»; на перезапуске набор собирается заново и расхождение
  само выправляется. orignal назвал это мелкой логикой без срочности;
  на момент записи исправления нет.

## 46. `Piece::BlockReceived` переполняет `size_t` на 32-битных сборках и пишет до начала буфера (категория: OOB / crash на 32-бит)

- Файл: `libi2pd/Torrents.cpp`, `Piece::BlockReceived` (`:442`, `:453`).
- Что не так: пир присылает `PIECE` со смещением около предела 32 бит и
  длиной 16 К. Сумма смещения и длины в `size_t` переполняется в ноль,
  проверка «за предел `m_Size`» проходит, затем `memcpy` заворачивает
  указатель на 16 К назад и пишет **до** начала буфера.
- Триггер: 32-битная сборка (android armv7, x86-32) и вредный/битый пир
  bittorrent'а; смещение берётся из сети как есть.
- Последствие: запись за пределы выделенного буфера (порча памяти) на
  32-битных платформах; на 64-битных не переполняется — там чисто.
- Фикс в i2pd: не исправлено на `3.0.0-295-gc483ec40`; orignal обещал
  починить `BlockReceived` в IRC `#dev` (pobregato, лог от 2025-12-13,
  «лечится сверкой суммы в 64 битах до проверки»). Наш код торренты не
  портирует — запись для истории.
- Разбор/репро: IRC `#dev`, pobregato; 32-битную сборку он не гонял.

## 47. `TunnelEndpoint` копит незавершённые сообщения без предела по числу (категория: DoS / память — наблюдение)

- Файл: `libi2pd/TunnelEndpoint.cpp`, `HandleFollowOnFragment`
  (`:164-202`), `AddOutOfSequenceFragment` (`:263-270`), `Cleanup`
  (`:356-377`).
- Что не так: `m_IncompleteMessages` и `m_OutOfSequenceFragments` растут
  по `msgID`/`(msgID << 32 | fragmentNum)` из сети; предела по числу
  записей нет. Единственное ограничение — `Cleanup` удаляет записи
  старше `I2NP_MESSAGE_EXPIRATION_TIMEOUT` = 8000 мс
  (`I2NPProtocol.h:159`), то есть память держится ~8 с на темп заливки.
  В SSU2 ровно та же карта `m_IncompleteMessages` уже имеет предел
  `SSU2_MAX_NUM_INCOMPLETE_MESSAGES` с вытеснением старых
  (`SSU2Session.cpp:2255-2265`).
- Триггер: поток фрагментированных tunnel-сообщений с новыми `msgID` от
  пира, который является gateway'ем туннеля к нам.
- Последствие: всплеск памяти на время заливки (в Java аналог уже
  ограничили числом с вытеснением старых, их J-009 / `32b58c9`).
  orignal в IRC `#dev` (pobregato, лог от 2025-12-13) отказался добавлять
  предел: «разница с SSU2 — там весь трафик идёт, а в TunnelEndpoint
  только одного туннеля», то есть это поток одного туннеля, и предел не
  нужен. pobregato снял вопрос.
- Фикс в i2pd: не исправлено и не планируется (сознательное решение
  orignal на `3.0.0-295-gc483ec40`).
- Наш код: `FragmentReassembler` (`src/tunnel_reassembly.rs`) раньше имел
  выдуманный лимит `MAX_PARTIAL_MESSAGES = 64` и срок 60 с; оба
  расходились с i2pd. После этой записи лимит по числу снят, срок
  равен `I2NP_MESSAGE_EXPIRATION_TIMEOUT` = 8000 мс, размерная проверка
  повторяет `len + size < I2NP_MAX_MESSAGE_SIZE`.

## 48. `LeaseSet2`: `(published + expires) * 1000LL` заворачивается по модулю 2^32 (категория: числовая конверсия / потеря значения)

- Файл: `libi2pd/LeaseSet.cpp`, `LeaseSet2::ReadFromBuffer` (`:338`) и
  тот же расчёт в `LeaseSet2::ReadFromBufferEncrypted` (`:514`), то есть
  достижимо и через обычный LS2 (store type 3), и через encrypted LS2
  (store type 5; `NetDb.cpp:405` вызывает конструктор с `key == nullptr`).
- Что не так:

  ```cpp
  m_PublishedTimestamp = bufbe32toh (buf + offset); offset += 4;  // seconds
  uint16_t expires = bufbe16toh (buf + offset); offset += 2;      // seconds
  SetExpirationTime ((m_PublishedTimestamp + expires)*1000LL);     // :338
  ```

  `uint16_t` повышается до `int`, а затем приводится к `unsigned int`
  (обычные арифметические преобразования: `int` не вмещает весь диапазон
  `uint32_t`), поэтому сумма считается в 32-битном **беззнаковом** типе и
  заворачивается по модулю 2^32. Это не UB стандарта C++ (поэтому
  `-fsanitize=signed-integer-overflow` молчит), но `uu_build.au.sh`
  собирает i2pd с `-fsanitize=unsigned-integer-overflow`, и такой вход
  даёт `runtime error`. К `1000LL` уходит уже завернувшаяся сумма:
  `m_ExpirationTime` (`uint64_t`) получает маленькое значение.
- Триггер: `DatabaseStore` (store type 3 или 5) с валидно подписанным
  LS2, у которого `published + expires >= 2^32`. Например
  `published = 0xFFFF_FFFF`, `expires = 0xFFFF`: сумма `0xFFFE`,
  `m_ExpirationTime = 65_534_000` мс — 2 января 1970.
- Последствие:
  - `LeaseSet2::IsExpired` (`LeaseSet.cpp:246-251`) сравнивает срок с
    текущим временем, поэтому LS2 считается просроченным:
    `NetDb::AddLeaseSet2` (`NetDb.cpp:405-428`) пишет «Unpublished or
    expired or future LeaseSet2 received» и **удаляет** запись по этому
    ключу (`m_LeaseSets.erase (ident)`), если присланный `published`
    больше сохранённого или store type отличается. Такой LS2 не только
    не сохраняется — он вытесняет уже лежащий в netDb LS2 с тем же
    ключом.
  - Проверки в том же `ReadFromBuffer` считают без заворота и такой вход
    не отсекают: `GetExpirationTime() > ts + 12*60*1000` — ложь
    (завернувшийся срок в 1970), `ts > m_PublishedTimestamp*1000LL +
    12*60*1000` — ложь (`published` в 2106). «Срок» и проверка
    «published из будущего» живут в разных системах счисления.
  - Для честных LS2 (`published` ≈ сейчас, `expires` ≤ часа) недостижимо.
- Наш код: `LeaseSet2::from_buffer` проверяет сумму
  `u64::from(published) + u64::from(expires)` через `numeric::narrow` и
  возвращает `I2PError::NumericRange` — заворот не повторяется, ошибка
  поднимается до вызывающего/фаззера (`AGENTS.md`, «Числовые
  конверсии»). У принятого LS2 сумма всегда влезает в `u32`, поэтому
  `expiration_time_ms` совпадает с i2pd. Граница и переполнение покрыты
  `tests/lease_set2.rs` (`parse_published_plus_expires_*`), инвариант
  «принятый LS2 не заворачивается» — в `fuzz/fuzz_targets/LeaseSet2.rs`.
- Фикс в i2pd: не исправлено на `3.0.0-295-gc483ec40`.
- Разбор/репро: `examples/uu-i2p-poc-i2pd-lease-set2-timestamp-wrap.rs`.
  Стенд обязан быть флудфиллом (`NetDb.cpp:879-884`), а `DatabaseStore`
  должен прийти **напрямую**, не из туннеля: LS-store с
  `msg->from != nullptr` i2pd молча пропускает (`NetDb.cpp:885`), прямой
  I2NP по SSU2 приходит с `from == nullptr`. Запуск:

  ```sh
  UU_I2P_FLOODFILL=1 ./run-ssu2.sh 2>&1 | tee /tmp/opencode/i2pd-ssu2.log
  UU_I2P_LIVE_RI=~/.local/opt/i2pd-uu/datadir/router.info \
  UU_I2P_LIVE_SSU2=127.0.0.1:12345 \
      cargo run --example uu-i2p-poc-i2pd-lease-set2-timestamp-wrap
  ```

  Наблюдаемое (i2pd `3.0.0-295-gc483ec40`, `i2pd_build_asan_ubsan_*`):
  завернувшийся LS2 отвергнут, контрольный с теми же ключами и
  нормальными `published`/`expires` сохранён и отдан на lookup. Стирание
  чужой записи этим же входом (другой store-ключ) подтверждено POC'ом
  записи 49 (`uu-i2p-poc-i2pd-netdb-key-mismatch`, опыт 5). UBSan
  печатает отчёт один раз на адрес исходника за процесс, поэтому при
  повторном прогоне на том же стенде строки `runtime error` уже нет —
  для чистого отчёта стенд перезапускают.

  ```text
  @245/debug - NetDb: Store request: LeaseSet2 of type 3 for xg2u7wusdtcowtbjsmwbgj577d6paqiwiloitepofryvnd5yabxq
  <отчёт UBSan, ниже>
  @245/warn  - NetDb: Unpublished or expired or future LeaseSet2 received: xg2u7wusdtcowtbjsmwbgj577d6paqiwiloitepofryvnd5yabxq
  @245/debug - NetDb: Requested LeaseSet not found for xg2u7wusdtcowtbjsmwbgj577d6paqiwiloitepofryvnd5yabxq
  @245/info  - NetDb: LeaseSet2 updated: xg2u7wusdtcowtbjsmwbgj577d6paqiwiloitepofryvnd5yabxq   <-- контрольный
  @245/debug - NetDb: Requested LeaseSet <key> found                                                  <-- контрольный lookup
  ```

```
libi2pd/LeaseSet.cpp:338:44: runtime error: unsigned integer overflow: 4294967295 + 65535 cannot be represented in type 'uint32_t' (aka 'unsigned int')
    #0 0x561963cd146c in i2p::data::LeaseSet2::ReadFromBuffer(unsigned char const*, unsigned long, std::shared_ptr<i2p::data::LocalDestination>, bool, bool) /home/u_uu/Documents/o/code/c/I2PD/libi2pd/LeaseSet.cpp:338:44
    #1 0x561963ccc89a in i2p::data::LeaseSet2::LeaseSet2(unsigned char, unsigned char const*, unsigned long, bool, std::shared_ptr<i2p::data::LocalDestination>, unsigned short) /home/u_uu/Documents/o/code/c/I2PD/libi2pd/LeaseSet.cpp:295:4
    #2 0x561963d5e74b in void std::_Construct<i2p::data::LeaseSet2, unsigned char&, unsigned char const*&, int&, bool>(i2p::data::LeaseSet2*, unsigned char&, unsigned char const*&, int&, bool&&) /usr/bin/../lib64/gcc/x86_64-pc-linux-gnu/16/../../../../include/c++/16/bits/stl_construct.h:133:38
    #3 0x561963d5e63d in void std::allocator_traits<std::allocator<void>>::construct<i2p::data::LeaseSet2, unsigned char&, unsigned char const*&, int&, bool>(std::allocator<void>&, i2p::data::LeaseSet2*, unsigned char&, unsigned char const*&, int&, bool&&) /usr/bin/../lib64/gcc/x86_64-pc-linux-gnu/16/../../../../include/c++/16/bits/alloc_traits.h:845:4
    #4 0x561963d5e63d in std::_Sp_counted_ptr_inplace<i2p::data::LeaseSet2, std::allocator<void>, (__gnu_cxx::_Lock_policy)2>::_Sp_counted_ptr_inplace<unsigned char&, unsigned char const*&, int&, bool>(std::allocator<void>, unsigned char&, unsigned char const*&, int&, bool&&) /usr/bin/../lib64/gcc/x86_64-pc-linux-gnu/16/../../../../include/c++/16/bits/shared_ptr_base.h:671:4
    #5 0x561963d5e4c6 in std::__shared_count<(__gnu_cxx::_Lock_policy)2>::__shared_count<i2p::data::LeaseSet2, std::allocator<void>, unsigned char&, unsigned char const*&, int&, bool>(i2p::data::LeaseSet2*&, std::_Sp_alloc_shared_tag<std::allocator<void>>, unsigned char&, unsigned char const*&, int&, bool&&) /usr/bin/../lib64/gcc/x86_64-pc-linux-gnu/16/../../../../include/c++/16/bits/shared_ptr_base.h:1038:6
    #6 0x561963d5e3e9 in std::__shared_ptr<i2p::data::LeaseSet2, (__gnu_cxx::_Lock_policy)2>::__shared_ptr<std::allocator<void>, unsigned char&, unsigned char const*&, int&, bool>(std::_Sp_alloc_shared_tag<std::allocator<void>>, unsigned char&, unsigned char const*&, int&, bool&&) /usr/bin/../lib64/gcc/x86_64-pc-linux-gnu/16/../../../../include/c++/16/bits/shared_ptr_base.h:1813:14
    #7 0x561963d5e361 in std::shared_ptr<i2p::data::LeaseSet2>::shared_ptr<std::allocator<void>, unsigned char&, unsigned char const*&, int&, bool>(std::_Sp_alloc_shared_tag<std::allocator<void>>, unsigned char&, unsigned char const*&, int&, bool&&) /usr/bin/../lib64/gcc/x86_64-pc-linux-gnu/16/../../../../include/c++/16/bits/shared_ptr.h:463:4
    #8 0x561963d48390 in std::shared_ptr<i2p::data::LeaseSet2> std::make_shared<i2p::data::LeaseSet2, unsigned char&, unsigned char const*&, int&, bool>(unsigned char&, unsigned char const*&, int&, bool&&) /usr/bin/../lib64/gcc/x86_64-pc-linux-gnu/16/../../../../include/c++/16/bits/shared_ptr.h:1065:14
    #9 0x561963d1b3e7 in i2p::data::NetDb::AddLeaseSet2(i2p::data::Tag<32ul> const&, unsigned char const*, int, unsigned char) /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDb.cpp:405:19
    #10 0x561963d100a5 in i2p::data::NetDb::HandleDatabaseStoreMsg(std::shared_ptr<i2p::I2NPMessage const>) /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDb.cpp:898:16
    #11 0x561963d0cda5 in i2p::data::NetDb::Run() /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDb.cpp:150:9
    #12 0x561963d5c6d1 in void std::__invoke_impl<void, void (i2p::data::NetDb::*&)(), i2p::data::NetDb*&>(std::__invoke_memfun_deref, void (i2p::data::NetDb::*&)(), i2p::data::NetDb*&) /usr/bin/../lib64/gcc/x86_64-pc-linux-gnu/16/../../../../include/c++/16/bits/invoke.h:76:14
    #13 0x561963d5c61c in std::__invoke_result<void (i2p::data::NetDb::*&)(), i2p::data::NetDb*&>::type std::__invoke<void (i2p::data::NetDb::*&)(), i2p::data::NetDb*&>(void (i2p::data::NetDb::*&)(), i2p::data::NetDb*&) /usr/bin/../lib64/gcc/x86_64-pc-linux-gnu/16/../../../../include/c++/16/bits/invoke.h:98:14
    #14 0x561963d5c5d9 in void std::_Bind<void (i2p::data::NetDb::* (i2p::data::NetDb*))()>::__call<void, 0ul>(std::tuple<>&&, std::_Index_tuple<0ul>) /usr/bin/../lib64/gcc/x86_64-pc-linux-gnu/16/../../../../include/c++/16/functional:541:11
    #15 0x561963d5c572 in void std::_Bind<void (i2p::data::NetDb::* (i2p::data::NetDb*))()>::operator()<void>() /usr/bin/../lib64/gcc/x86_64-pc-linux-gnu/16/../../../../include/c++/16/functional:685:17
    #16 0x561963d5c534 in void std::__invoke_impl<void, std::_Bind<void (i2p::data::NetDb::* (i2p::data::NetDb*))()>>(std::__invoke_other, std::_Bind<void (i2p::data::NetDb::* (i2p::data::NetDb*))()>&&) /usr/bin/../lib64/gcc/x86_64-pc-linux-gnu/16/../../../../include/c++/16/bits/invoke.h:63:14
    #17 0x561963d5c4f4 in std::__invoke_result<std::_Bind<void (i2p::data::NetDb::* (i2p::data::NetDb*))()>>::type std::__invoke<std::_Bind<void (i2p::data::NetDb::* (i2p::data::NetDb*))()>>(std::_Bind<void (i2p::data::NetDb::* (i2p::data::NetDb*))()>&&) /usr/bin/../lib64/gcc/x86_64-pc-linux-gnu/16/../../../../include/c++/16/bits/invoke.h:98:14
    #18 0x561963d5c4cc in void std::thread::_Invoker<std::tuple<std::_Bind<void (i2p::data::NetDb::* (i2p::data::NetDb*))()>>>::_M_invoke<0ul>(std::_Index_tuple<0ul>) /usr/bin/../lib64/gcc/x86_64-pc-linux-gnu/16/../../../../include/c++/16/bits/std_thread.h:303:13
    #19 0x561963d5c4a4 in std::thread::_Invoker<std::tuple<std::_Bind<void (i2p::data::NetDb::* (i2p::data::NetDb*))()>>>::operator()() /usr/bin/../lib64/gcc/x86_64-pc-linux-gnu/16/../../../../include/c++/16/bits/std_thread.h:310:11
    #20 0x561963d5c368 in std::thread::_State_impl<std::thread::_Invoker<std::tuple<std::_Bind<void (i2p::data::NetDb::* (i2p::data::NetDb*))()>>>>::_M_run() /usr/bin/../lib64/gcc/x86_64-pc-linux-gnu/16/../../../../include/c++/16/bits/std_thread.h:255:13
    #21 0x7f729f2ea858 in execute_native_thread_routine /usr/src/debug/gcc/gcc-build/x86_64-pc-linux-gnu/libstdc++-v3/src/c++11/../../../../../gcc/libstdc++-v3/src/c++11/thread.cc:105:18
    #22 0x561963891366 in asan_thread_start(void*) (/home/u_uu/Documents/o/code/c/I2PD/i2pd_build_asan_ubsan_3.0.0-295-gc483ec40+0x2002366) (BuildId: ba083dc75071f8e337e71d1c75818cabf774ea58)
    #23 0x7f729ee98041 in start_thread /usr/src/debug/glibc/glibc/nptl/pthread_create.c:454:8
    #24 0x7f729ef20b2b in __GI___clone3 /usr/src/debug/glibc/glibc/misc/../sysdeps/unix/sysv/linux/x86_64/clone3.S:78
```

  Тот же заворот в **encrypted**-ветке (`LeaseSet.cpp:514`) подтверждён
  живьём (2026-12-14, POC записи 49, опыт 9, `3.0.0-295-gc483ec40`):
  под ключом, где лежал настоящий LS2 жертвы, ушёл тип 5 с
  `published = 0xFFFF_FFFF` и `expires = 0xFFFF`. UBSan-стенд напечатал
  отчёт (первый раз за процесс на этот адрес исходника), после чего
  запись была стёрта:

  ```text
  NetDb: Store request: LeaseSet2 of type 5 for <F.ident base32>
  libi2pd/LeaseSet.cpp:514:44: runtime error: unsigned integer overflow: 4294967295 + 65535 cannot be represented in type 'uint32_t' (aka 'unsigned int')
      #0 … i2p::data::LeaseSet2::ReadFromBufferEncrypted … LeaseSet.cpp:514:44
      #9 … i2p::data::NetDb::AddLeaseSet2 … NetDb.cpp:405:19
  NetDb: Unpublished or expired or future LeaseSet2 received: <F.ident base32>
  ```

  А `DatabaseLookup` этого ключа после опыта 9 вернул
  `DatabaseSearchReply` — записи нет. То есть заворот в
  `ReadFromBufferEncrypted` не только помечает объект просроченным, но и
  стирает чужую запись под любым store-ключом.

## 49. Floodfill не сверяет ключ `DatabaseStore` с identity `LeaseSet2` — выбивание чужого LS2 (категория: логика / netDb poisoning)

- Файл: `libi2pd/NetDb.cpp`, `HandleDatabaseStoreMsg` → `AddLeaseSet2`
  (`:816`, `:898`, `:403-428`); так же у типа 1 — `AddLeaseSet`
  (`:363-398`).
- Что не так: ключ store (`IdentHash ident (buf + DATABASE_STORE_KEY_OFFSET)`,
  `NetDb.cpp:816`) передаётся в `AddLeaseSet2` и становится ключом
  `m_LeaseSets`, но нигде не сверяется с identity самого LS2:
  `LeaseSet2` разбирает identity из тела и `ident` не получает, а
  `AddLeaseSet2` не сравнивает `leaseSet->GetIdentHash ()`
  (`LeaseSet.h:237`) с `ident`. Подпись при этом проверяется по identity
  **из тела** (`LeaseSet.cpp:368-369`, `:383-395`), то есть атакующему
  достаточно подписать **свой** LS2 своим ключом и выбрать чужой
  store-ключ. Возражение «чужой LS2 нельзя подписать» верно только про
  содержимое; ключ netDb — отдельное, неаутентифицированное поле.
- Триггер: прямой `DatabaseStore` (флудфилл, `msg->from == nullptr`) с
  валидным LS2 от своего identity под чужим ключом store. Для типа 5
  ключ destination'а не нужен вовсе: `ReadFromBufferEncrypted` берёт
  blinded-ключ из самого буфера.
- Последствие (проверено POC'ом на живом флудфилле, 9 опытов):
  - **занятие ключа**: LS2 атакующего ложится под ключ жертвы и
    отдаётся на `DatabaseLookup` этого ключа (`NetDb.cpp:1036-1046`).
    Настоящий LS2 под тем же ключом не сохраняется, пока его `published`
    не больше (`NetDb.cpp:410-411`). Хранимая запись не может иметь
    `published` дальше `now + 12 мин` (иначе «Expiration time is from
    future», `LeaseSet.cpp:460-464`), поэтому блокировка публикации —
    до ~12 минут, повторяемая;
  - **выбивание** (опыт 5): под ключом жертвы (публичный b32/ident)
    шлётся **свой** LS2, подписанный A, с `published = now + 600`,
    `expires = 60` и флагом `UNPUBLISHED_LEASESET`. `published` больше
    лежащего, `IsPublic ()` ложно → `m_LeaseSets.erase (ident)`
    (`NetDb.cpp:417-424`): запись жертвы исчезает. Заворот из записи 48
    для этого **не нужен** — достаточно обычного LS2 в пределах
    12-минутного окна. Если у жертвы `published` в будущем (до
    `now + 12 мин`), тот же эффект даёт `published = 0xFFFF_FFFF`
    (опыт 7) или смена store type. Жертва может перепубликовать, но
    атаку можно повторять; у флудфилла запись каждый раз стирается;
  - **подмена на LS1 — цепочка 49+51** (опыт 6): под ключ жертвы
    кладётся `LeaseSet` (тип 1), подписанный A. `AddLeaseSet` видит,
    что лежит не тип 1, уходит в `else` и **безусловно** заменяет LS2
    на LS1 (`m_LeaseSets[ident] = leaseSet`, `NetDb.cpp:394`) — без
    сравнения `published` и без сверки identity с ключом. Проверено:
    сначала настоящий LS2 жертвы под её ключом, затем LS1 атакующего
    под тем же ключом → `LeaseSet added: <key>`, lookup отдаёт
    `DatabaseStore` типа 1 (788 байт) с identity A. Это уже не гонка по
    времени, а детерминированная замена: тип 1 специально обходит
    `AddLeaseSet2` и его проверки;
  - **границы ущерба**: клиент i2pd сверяет identity с ключом и на
    вставке (`Destination.cpp:495`), и на обновлении (`:449-450`),
    поэтому подмены содержимого (MITM) нет — только отказ в разрешении
    адреса (netDb отдаёт мусор/пусто, пока жертва не перепубликует).
    «Заблокировать публикацию с `published = 0xFFFF_FFFF`» (как было
    записано раньше) неверно: такой LS2 истёк (1970) и не хранится,
    он только стирает; блокировка — это первый пункт;
  - **тип 5 — отдельная ловушка для фикса**: на флудфилле
    `ReadFromBufferEncrypted (buf, len, nullptr, …)` не расшифровывает
    Layer 2 и не заполняет `m_Identity`; `GetIdentHash ()` там вообще
    не инициализирован. Store-ключ типа 5 — это hash blinded-ключа
    (`BlindedPublicKey::GetStoreHash`), а не identity destination'а,
    поэтому проверка «`ident == leaseSet->GetIdentHash ()`» для типа 5
    не годится: нужен blinded-ключ из внешнего слоя.
  - **живое подтверждение типа 5** (опыты 8–9): под ключом жертвы с
    настоящим LS2 кладётся валидный внешний слой типа 5, подписанный
    blinded-ключом атакующего, с `published` на 10 минут **меньше**
    (`now - 600`). Условие `it->second->GetStoreType () != storeType`
    (`NetDb.cpp:410-411`) входит в ветку без сравнения `published`;
    `IsPublic () == true` (внешние флаги не читаются), поэтому
    `m_LeaseSets[ident] = leaseSet` (`:418`) — lookup отдаёт 140-байтовый
    тип 5 вместо LS2. Тот же слой с завернувшимся сроком (`published =
    0xFFFF_FFFF`, `expires = 0xFFFF`) стирает запись (`erase`, `:424`) и
    даёт UBSan-отчёт `LeaseSet.cpp:514` (запись 48).
- Почему это веский повод чинить, а не «теоретический DoS»:
  1. ключ — публичный b32/ident; подпись жертвы не нужна, атакующий
     подписывает свой объект;
  2. одно сообщение `DatabaseStore` на флудфилл, без туннеля, без
     состояния и без ожидания: повторил — снова выбил;
  3. жертва не может ни опубликовать (блокировка по `published` до
     ~12 мин), ни удержать запись (её LS2 стирается или заменяется
     снова); блокировка и выбивание комбинируются;
  4. страдают все, кто ещё не закэшировал LS2: lookup получает not
     found или чужой объект, новые соединения к destination'у
     невозможны; кэш клиента помогает только до истечения его lease;
  5. `AddLeaseSet` (тип 1) делает замену **безусловной** — это не
     гонка, а детерминированный захват ключа;
  6. netDb-контракт «ключ = hash/store hash объекта» нарушается на
     самом сервере; клиенты вынуждены защищаться сами (`ident == key`
     в i2pd — защита клиента, а не флудфилла), а сторонний клиент,
     доверяющий ключу, получит чужой LS — для него это уже MITM.
- Наш код: сверки нет (`src/lsdb.rs` принимает LS2 под ключом store, как
  i2pd); клиентский слой
  (`src/router_context.rs::handle_destination_database_store`) проверяет
  `ident == key` и такой объект отбрасывает — mirror `Destination.cpp:495`.
  Детерминированные зеркала в `tests/lsdb.rs`:
  `unpublished_lease_set2_is_rejected_and_removes_old` (стирание) и
  `lease_set1_replaces_lease_set2` (замена LS2 на LS1).
- Фикс в i2pd: не исправлено на `3.0.0-301-g38bf40e0`; POC снят на
  `3.0.0-295-gc483ec40`. Минимально: в `AddLeaseSet`/`AddLeaseSet2`
  сверять `ident` с identity/store-hash объекта (для типа 5 — с hash'ем
  blinded-ключа), а `AddLeaseSet` не должен заменять LS2 на LS1.
- Разбор/репро: `examples/uu-i2p-poc-i2pd-netdb-key-mismatch.rs` — POC на
  живом флудфилле (обязателен `UU_I2P_FLOODFILL=1`, store должен прийти
  напрямую, не из туннеля). Запуск:

  ```sh
  UU_I2P_FLOODFILL=1 ./run-ssu2.sh 2>&1 | tee /tmp/opencode/i2pd-ssu2.log
  UU_I2P_LIVE_RI=~/.local/opt/i2pd-uu/datadir/router.info \
  UU_I2P_LIVE_SSU2=127.0.0.1:12345 \
      cargo run --example uu-i2p-poc-i2pd-netdb-key-mismatch
  ```

  Опыты: (1) poison под чужим `K` → `LeaseSet2 updated: <K>`, lookup
  `K` отдаёт его байты; (2) lookup по identity poison'а → «not found»;
  (3) victim под `K` с меньшим `published` → lookup `K` всё ещё poison;
  (4) контроль: victim под своим identity → «updated» и отдаётся;
  (5) **настоящий victim LS2 под своим `B.ident`** → `Unpublished or
  expired or future LeaseSet2 received: <B.ident>`, lookup `B.ident` →
  not found; (6) **цепочка 49+51**: настоящий LS2 под `C.ident`, затем
  LS1 от A под `C.ident` → `LeaseSet added: <C.ident>`, lookup `C.ident`
  отдаёт `DatabaseStore` типа `LeaseSet` (788 байт); (7) wrapped с
  `published = 0xFFFF_FFFF` под `K` → «Unpublished or expired or future
  LeaseSet2 received: <K>», lookup `K` → not found; (8) **тип 5**:
  настоящий LS2 под `D.ident`, затем внешний слой типа 5 (140 байт) с
  `published = now - 600` под тем же ключом → `LeaseSet2 updated:
  <D.ident>`, lookup отдаёт тип 5; (9) завернувшийся тип 5 под `F.ident`,
  где лежал настоящий LS2 → UBSan `LeaseSet.cpp:514`, «Unpublished or
  expired or future LeaseSet2 received», lookup `F.ident` → not found.

  Наблюдаемый лог (прогон 2026-12-14, `@747`, бинарник
  `3.0.0-295-gc483ec40`):

  ```text
  @747/debug - NetDb: Store request: LeaseSet2 of type 3 for <K base32>
  @747/info  - NetDb: LeaseSet2 updated: <K base32>              <-- poison, K != identity
  @747/debug - NetDb: Requested LeaseSet not found for <A.ident base32>
  @747/info  - NetDb: LeaseSet2 updated: <B.ident base32>        <-- опыт 4: victim под своим ключом
  @747/debug - NetDb: Store request: LeaseSet2 of type 3 for <B.ident base32>
  @747/warn  - NetDb: Unpublished or expired or future LeaseSet2 received: <B.ident base32>  <-- опыт 5
  @747/debug - NetDb: Requested LeaseSet not found for <B.ident base32>
  @747/info  - NetDb: LeaseSet2 updated: <C.ident base32>        <-- опыт 6: victim2 LS2
  @747/debug - NetDb: Store request: LeaseSet for <C.ident base32>
  @747/info  - NetDb: LeaseSet added: <C.ident base32>           <-- опыт 6: LS1 от A
  @747/debug - NetDb: DatabaseLookup for <C.ident base64> received flags=4
  @747/debug - NetDb: Requested LeaseSet <C.ident base64> found  <-- lookup отдал LS1
  ```

- Полная цепочка (варианты A–D, доставка, что видит клиент, контраргументы
  и фикс) выписана отдельно: `notes/i2pd-ls2-eviction-chain.md`.

## 50. EncryptedLeaseSet2: не проверяет длину ciphertext'а и игнорирует флаги внешнего слоя (категория: логика / netDb poisoning — наблюдение)

- Файл: `libi2pd/LeaseSet.cpp`, `LeaseSet2::ReadFromBufferEncrypted`
  (`:495-616`), ветка `key == nullptr` (`NetDb.cpp:403-431` создаёт
  объект без ключа destination'а).
- Что не так:
  - `lenOuterCiphertext` (`:527-528`) не сверяется с `len`: `offset +=
    lenOuterCiphertext` (`:530`) может уйти за конец буфера, и это ловится
    только косвенно — `VerifySignature` требует `signatureOffset +
    sigLen <= len` (`:385`). При `lenOuterCiphertext = 0` объект с
    валидной подписью проходит; проверка `lenOuterCiphertext >= 32` есть
    только в ветке расшифровки (`:536`), до которой флудфилл не доходит;
  - флаги `UNPUBLISHED_LEASESET`/`PUBLISHED_ENCRYPTED` во внешнем слое
    не читаются: `m_IsPublic` остаётся `true` (`LeaseSet.h:194`), поэтому
    `IsPublic()` не мешает хранению (`NetDb.cpp:413`). «Непубличный»
    encrypted LS2 флудфилл хранит и отдаёт на lookup;
  - проверки границ непоследовательны: `offset + blindedKeyLen >= len`
    (`:506`) и `offset + 8 >= len` (`:510`) требуют лишний байт, а
    `offset + 2 > len` (`:527`) — нет. На корректных входах разницы нет.
- Триггер: подписанный тип 5 с `lenOuterCiphertext = 0` (или с мусором
  в ciphertext) под любым ключом store.
- Последствие: netDb poisoning (вместе с записью 49) — мусорная запись
  под чужим ключом, которую ни один destination не расшифрует; на lookup
  она возвращается (`NetDb.cpp:1042`).
- Наш код: `src/encrypted_lease_set2.rs` повторяет разбор и тоже
  принимает пустой ciphertext (тест
  `empty_outer_ciphertext_is_accepted_like_i2pd`); выход `offset` за
  границу отвергаем на разборе (`InvalidLength`), i2pd — через
  `VerifySignature`.
- Фикс в i2pd: не исправлено на `3.0.0-301-g38bf40e0`.
- Разбор/репро: чтение кода + тесты `tests/encrypted_lease_set2.rs`;
  фаззинг `EncryptedLeaseSet2`; живой прогон — опыты 8–9 POC'а записи 49
  (`examples/uu-i2p-poc-i2pd-netdb-key-mismatch.rs`, `3.0.0-295-gc483ec40`).
  Внешний слой типа 5 (140 байт) под ключом чужого LS2:
  `Store request: LeaseSet2 of type 5 for <key>` → `LeaseSet2 updated:
  <key>`, `DatabaseLookup` вернул `DatabaseStore` типа 5 побайтово;
  завернувшийся тип 5 (`published = 0xFFFF_FFFF`) стёр запись. Пустой
  `lenOuterCiphertext = 0` на стенде отдельно не проверяли — его
  приемлемость следует из ветки `key == nullptr` и теста
  `empty_outer_ciphertext_is_accepted_like_i2pd`; живой прогон с
  `ciphertext` = 32 байта подтверждает, что содержимое ciphertext'а
  флудфилл вообще не смотрит.

## 51. AddLeaseSet: комментарий расходится с кодом, LeaseSet (тип 1) затирает LeaseSet2 (категория: логика / downgrade — наблюдение)

- Файл: `libi2pd/NetDb.cpp`, `NetDb::AddLeaseSet` (`:363-398`).
- Что не так: ветка обновления входит только если лежащая запись — тип 1
  (`it->second->GetStoreType () == NETDB_STORE_TYPE_LEASESET`), а
  комментарий `// we update only is existing LeaseSet is not LeaseSet2`
  (`:370`) не соответствует ни коду, ни грамматике. Если лежит
  `LeaseSet2`, управление уходит в `else`, где создаётся новый `LeaseSet`
  и **безусловно** заменяет `LeaseSet2` (`m_LeaseSets[ident] = leaseSet`,
  `:394`). Обратного правила («LS2 не заменяется на LS1») нет.
- Триггер: `DatabaseStore` с типом 1 и валидной подписью по тому же
  ключу, где уже лежит LS2; ключ store с identity не сверяется —
  запись 49.
- Последствие: откат destination'а с LS2 на устаревший LS1; далее
  `HandleDatabaseLookupMsg` отдаёт LS1, пока его не вытеснит новый LS2.
- Наш код: `Lsdb::is_newer_than` повторяет поведение, тест
  `lease_set1_replaces_lease_set2` (`tests/lsdb.rs`).
- Фикс в i2pd: не исправлено на `3.0.0-301-g38bf40e0`.
- Разбор/репро: чтение кода + тест; на живом стенде подтверждено
  опытом 6 POC'а записи 49
  (`examples/uu-i2p-poc-i2pd-netdb-key-mismatch.rs`): настоящий LS2
  жертвы под её ключом, затем LS1 атакующего под тем же ключом →
  `NetDb: LeaseSet added: <key>`, а `DatabaseLookup` отдаёт
  `DatabaseStore` типа 1 (788 байт) с чужим identity.

## 52. EncryptedLeaseSet2 принимает любой Verifier, а не только blindable-тип (категория: логика / спека — наблюдение)

- Файл: `libi2pd/LeaseSet.cpp:503`,
  `i2p::data::IdentityEx::CreateVerifier` (`Identity.cpp:395-424`).
- Что не так: blinded signature type берётся из буфера и передаётся в
  `CreateVerifier`, который умеет DSA/ECDSA/GOST/EdDSA/RedDSA. Blinding
  (proposal 123) определён для EdDSA/RedDSA, но i2pd не проверяет, что
  тип blindable: внешний слой, подписанный, например, ECDSA-ключом,
  пройдёт проверку и будет храниться флудфиллом.
- Триггер: тип 5 с `blindedKeyType` 1/2/3/4/6 и подписью соответствующим
  ключом.
- Последствие: нарушение спеки на стороне флудфилла; для нас —
  `Unsupported`, потому что ECDSA/DSA/GOST не реализованы.
- Наш код: `EncryptedLeaseSet2::from_buffer` отвергает не-blindable типы
  (`SigningKeyType::is_blindable`), тест
  `non_blindable_signing_type_is_unsupported`.
- Фикс в i2pd: не исправлено на `3.0.0-301-g38bf40e0`.
- Разбор/репро: чтение кода; подписать внешний слой ECDSA-ключом и
  отправить `DatabaseStore` на флудфилл.

## Шаблон новой записи

```markdown
## N. Краткое имя (категория: crash / DoS / OOB / логика)

- Файл: `...`, функция.
- Что не так: ...
- Триггер: ...
- Последствие: ...
- Фикс в i2pd: `хеш` или «не исправлено на `7ab983ac`».
- Разбор/репро: ссылка.
```
