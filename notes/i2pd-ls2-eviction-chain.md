# Цепочка выбивания чужого `LeaseSet2` из netDb i2pd

Разбор багов **49**, **51** и **48** (`notes/i2pd-bugs.md`) как одной
атаки: любой роутер одним `DatabaseStore` стирает или подменяет
`LeaseSet2` (LS2) чужого destination'а на флудфилле. Референс-клон i2pd —
`/home/u_uu/Documents/o/code/c/I2PD/libi2pd`, состояние
`3.0.0-301-g38bf40e0`; живой POC снят на `3.0.0-295-gc483ec40`.
Ниже все ссылки `File.cpp:line` — по клону `301`.

Кратко: корень — **баг 49**, ключ `DatabaseStore` не аутентифицирован и
не сверяется с identity объекта. **Баг 51** делает замену LS2 на LS1
безусловной, **баг 48** (заворот `published + expires`) позволяет стереть
запись независимо от `published` жертвы.

---

## 0. Роли и исходные данные

- **Жертва** — любой destination с известным b32/ident. Ключ netDb для
  LS2 — это ident hash (тип 3) либо blinded store hash (тип 5); и то, и
  другое вычисляется из публичного адреса.
- **Атакующий** — обычный роутер, не флудфилл. Нужны только свои ключи и
  прямая I2NP-сессия (SSU2/NTCP2) до флудфилла.
- **Флудфилл** — хранит `m_LeaseSets[key]` и отдаёт объект по
  `DatabaseLookup`.

**Условие доставки.** `DatabaseStore` с LS должен прийти **напрямую**, не
из туннеля. Ветка обработки LS в `NetDb::HandleDatabaseStoreMsg` стоит под
`else if (!m->from)` (`NetDb.cpp:886`); при `from != nullptr` сообщение
молча пропускается. Прямая SSU2-сессия даёт `from == nullptr`.

---

## 1. Что i2pd проверяет, а что нет

`HandleDatabaseStoreMsg` (`NetDb.cpp:807-930`):

- берёт ключ store: `IdentHash ident (buf + DATABASE_STORE_KEY_OFFSET)`
  (`:816`);
- проверяет, что **получатель** — флудфилл (`:881-884`);
- требует прямую доставку (`:886`);
- для типа 1 зовёт `AddLeaseSet(ident, …)` (`:892`), для остальных —
  `AddLeaseSet2(ident, …)` (`:898`).

`AddLeaseSet2` (`:403-428`):

- конструирует `LeaseSet2(storeType, buf, len, false)` и проверяет
  `IsValid()`, то есть подпись по identity **из тела**
  (`LeaseSet.cpp:368-369`, `:383-395`);
- **не** сравнивает `leaseSet->GetIdentHash()` (`LeaseSet.h:237`) с
  `ident`;
- входит в ветку, если записи нет, **или** store type не совпал, **или**
  новый `published >` старого (`NetDb.cpp:410-411`);
- если `IsPublic() && !IsExpired()` — кладёт объект под чужой ключ
  (`:418`), иначе **удаляет** запись: `m_LeaseSets.erase (ident)`
  (`:424`).

`AddLeaseSet` (`:363-398`):

- если лежит тип 1 — обновляет по expiration;
- **иначе** (лежит LS2 типа 3 **или** encrypted LS2 типа 5) уходит в
  `else`, конструирует LS1, проверяет `IsValid()` и **безусловно** пишет
  `m_LeaseSets[ident] = leaseSet` (`:394`). Ни `published`, ни identity с
  ключом не сверяются.

Lookup (`:1036-1046`): `FindLeaseSet(ident)` → `!IsExpired()` →
`CreateDatabaseStoreMsg (ident, leaseSet)`. В ответе ключ — это
**lookup-ключ**, а не identity объекта. Поэтому чужой объект отдаётся под
ключом жертвы.

---

## 2. Подготовка объекта (варианты)

### Вариант A — стирание (баг 49)

Свой LS2, подписанный ключами A:

```text
published = now + 600
expires   = 60
flags     = UNPUBLISHED_LEASESET (0x0002)
```

Проверки проходят: expiration `now + 660` ≤ `now + 720`
(`LeaseSet.cpp:460-464`), `published` не старше 12 минут (`:465-469`). В
`AddLeaseSet2` `published` больше типичного `published` жертвы (`now`),
ветка входится; `IsPublic() == false` → `erase`.

Если у жертвы `published` в будущем — вариант A может не войти. Тогда:

### Вариант B — блокировка/занятие ключа (баг 49)

Тот же LS2, но:

```text
published = now + 600
expires   = 60
flags     = 0   // public
```

`IsPublic() && !IsExpired()` → объект **ложится под ключ жертвы**. Lookup
отдаёт его. Жертва не может перепубликовать свой LS2 с меньшим
`published` до ~12 минут; атакующий refresh'ит объект. Самая устойчивая
DoS-форма.

### Вариант C — вытеснение через заворот (баги 49 + 48)

```text
published = 0xFFFF_FFFF
expires   = 0xFFFF  (или любое > 0)
```

Сумма `(published + expires) * 1000LL` заворачивается по модулю 2^32
(`LeaseSet.cpp:338`); expiration становится 1970. Проверка «из будущего»
проходит (1970 не в будущем), проверка «published слишком старый» тоже
(из-за `published * 1000LL`). Объект `IsExpired() == true` →
`erase(ident)` — **независимо** от `published` жертвы. Требует бага 48.

### Вариант D — цепочка 49 + 51, детерминированная замена на LS1

Собрать `LeaseSet` типа 1, подписанный A, с одним неистёкшим lease.
Отправить под ключ жертвы.

В `AddLeaseSet` лежащий LS2 имеет store type 3 (или 5), значит условие
«лежит тип 1» ложно → `else` → `IsValid()` (подпись A сходится) →
`m_LeaseSets[ident] = leaseSet` (`NetDb.cpp:394`). **Гонки по `published`
нет**: замена происходит всегда, если LS1 валиден.

### Вариант E — замена типом 5 (`EncryptedLeaseSet2`)

Собрать внешний слой типа 5: blinded-тип (RedDSA, 11), свой blinded-ключ,
`published`/`expires`/`flags`, ciphertext (его содержимое флудфилл не
смотрит) и подпись **своим** blinded-ключом. Отправить под ключ жертвы.

`AddLeaseSet2` конструирует `LeaseSet2(storeType=5, buf, len, false)`
(`NetDb.cpp:405`), `ReadFromBufferEncrypted (…, nullptr, …)` проверяет
только внешнюю подпись по ключу **из буфера** (`LeaseSet.cpp:495-535`).
`it->second->GetStoreType () != storeType` (`NetDb.cpp:410-411`) входит в
ветку **без сравнения `published`**; флаги внешнего слоя не читаются,
`IsPublic ()` остаётся `true`, поэтому объект кладётся под чужой ключ
(`:418`). Вариант не требует ни `published` жертвы, ни типа 1 — только
валидную внешнюю подпись.

Тот же слой с `published = 0xFFFF_FFFF` и `expires = 0xFFFF` даёт
заворот в 1970 (`LeaseSet.cpp:514`, баг 48), `IsExpired ()` истинно — и
`AddLeaseSet2` **стирает** запись (`:424`).

---

## 3. Доставка

Одно сообщение на флудфилл:

```text
I2NP DatabaseStore
  key        = <публичный ident/store hash жертвы>
  store type = 3 (LS2), 1 (LS1) или 5 (EncryptedLeaseSet2)
  payload    = <подписанный объект атакующего>
```

Прямая SSU2/NTCP2-сессия, `from == nullptr`. Флудфилл не проверяет, что
он вообще «ответственен» за этот ключ: подойдёт любой флудфилл. Значит,
poison можно заранее разослать на все флудфиллы, которые могут попасть в
lookup-путь жертвы.

---

## 4. Что происходит на флудфилле

1. `ident` из `DatabaseStore` (`NetDb.cpp:816`).
2. Проверка «я флудфилл» и «пришло напрямую» (`:881-886`).
3. `AddLeaseSet2(ident, …)` или `AddLeaseSet(ident, …)` (`:892`/`:898`).
4. Подпись проверяется по identity из тела — **подпись атакующего
   валидна**.
5. Ключ `ident` с identity не сверяется.
6. В зависимости от варианта:
   - A/C: `m_LeaseSets.erase(ident)` — записи жертвы больше нет;
   - B: `m_LeaseSets[ident] = attacker_ls2` — под ключом жертвы лежит
     чужой LS2;
   - D: `m_LeaseSets[ident] = attacker_ls1` — под ключом жертвы лежит
     чужой LS1;
   - E: `m_LeaseSets[ident] = attacker_ls5` (или `erase`, если срок
     завернулся) — под ключом жертвы лежит внешний слой типа 5.
7. `DatabaseLookup` этого ключа:
   - A/C: `Requested LeaseSet not found` → `DatabaseSearchReply`;
   - B/D/E: `DatabaseStore` с **чужим** объектом.

---

## 5. Что видит клиент

i2pd-клиент для типов 1/3 проверяет `GetIdentHash() == key`:

- новый LS: `Destination.cpp:448`, `:451`;
- вставка: `:498`.

Чужой объект отвергается. Для lookup-ответа запрос завершается с
`nullptr` (`:562-574`), то есть клиент не получает LS и не продолжает
запрос по этому ответу. Поэтому:

- **для i2pd-клиентов это DoS**, а не MITM: подменить содержимое они не
  дают;
- но **флудфилл нарушает контракт netDb** и отдаёт чужой объект под
  ключом жертвы. Клиент, который доверяет ключу и не делает проверку
  `ident == key`, получит чужой LS; для него это уже потенциальный MITM
  (проверять по каждой реализации отдельно);
- клиенты, у которых LS2 уже в кэше, живут до истечения lease; новые и
  обновляющиеся — ломаются.

---

## 6. Живое подтверждение

Стенд: i2pd `3.0.0-295-gc483ec40`, флудфилл на `127.0.0.1:12345`,
`UU_I2P_FLOODFILL=1`, POC
`examples/uu-i2p-poc-i2pd-netdb-key-mismatch.rs`.

```sh
UU_I2P_FLOODFILL=1 ./run-ssu2.sh 2>&1 | tee /tmp/opencode/i2pd-ssu2.log
UU_I2P_LIVE_RI=~/.local/opt/i2pd-uu/datadir/router.info \
UU_I2P_LIVE_SSU2=127.0.0.1:12345 \
    cargo run --example uu-i2p-poc-i2pd-netdb-key-mismatch
```

Фрагменты лога (store-ключи i2pd печатает в base32, lookup «found» — в
base64):

```text
# опыт 4: настоящий LS2 жертвы под её B.ident
@747/debug - NetDb: Store request: LeaseSet2 of type 3 for l7yudl...
@747/info  - NetDb: LeaseSet2 updated: l7yudl...

# опыт 5: чужой UNPUBLISHED LS2 под тем же B.ident
@747/debug - NetDb: Store request: LeaseSet2 of type 3 for l7yudl...
@747/warn  - NetDb: Unpublished or expired or future LeaseSet2 received: l7yudl...

# lookup B.ident после этого
@747/debug - NetDb: Requested LeaseSet not found for l7yudl...

# опыт 6: настоящий LS2 victim2 под C.ident
@747/debug - NetDb: Store request: LeaseSet2 of type 3 for y5w6zo...
@747/info  - NetDb: LeaseSet2 updated: y5w6zo...

# опыт 6: LS1, подписанный A, под тем же C.ident
@747/debug - NetDb: Store request: LeaseSet for y5w6zo...
@747/info  - NetDb: LeaseSet added: y5w6zo...

# lookup C.ident: флудфилл отдал LS1
@747/debug - NetDb: DatabaseLookup for x23su-...= received flags=4
@747/debug - NetDb: Requested LeaseSet x23su-...= found
```

POC дополнительно сверяет payload: в ответ на lookup `C.ident` приходит
`DatabaseStore` **типа 1** (788 байт), побайтово равный LS1 атакующего.
То есть это не «потеряли запись», а именно подмена содержимого под чужим
ключом.

Ещё два снятых опыта: (7) `published = 0xFFFF_FFFF` / `expires = 0xFFFF`
под `K` → `Unpublished or expired or future LeaseSet2 received: <K>`,
lookup `K` пуст; (5) стирание под `B.ident` уже описано выше.

**Тип 5, живой прогон (опыты 8–9).** Под `D.ident` лежит настоящий LS2
жертвы; затем туда же уходит внешний слой типа 5 (140 байт), подписанный
blinded-ключом A, с `published = now - 600`:

```text
@747/debug - NetDb: Store request: LeaseSet2 of type 3 for <D.ident>
@747/info  - NetDb: LeaseSet2 updated: <D.ident>                 <-- настоящий LS2 жертвы
@747/debug - NetDb: Store request: LeaseSet2 of type 5 for <D.ident>
@747/info  - NetDb: LeaseSet2 updated: <D.ident>                 <-- тип 5, published МЕНЬШЕ
@747/debug - NetDb: Requested LeaseSet <D.ident> found            <-- lookup отдал тип 5
```

`DatabaseLookup` вернул `DatabaseStore` типа 5 (140 байт), побайтово
равный отправленному. Завернувшийся тип 5 под `F.ident`, где тоже лежал
настоящий LS2, дал UBSan-отчёт (стенд ASan+UBSan) и стёр запись:

```text
@747/debug - NetDb: Store request: LeaseSet2 of type 5 for <F.ident>
@747 ... libi2pd/LeaseSet.cpp:514:44: runtime error: unsigned integer overflow: 4294967295 + 65535 cannot be represented in type 'uint32_t' (aka 'unsigned int')
    #0 … ReadFromBufferEncrypted … LeaseSet.cpp:514:44
    #9 … NetDb::AddLeaseSet2 … NetDb.cpp:405:19
@747/warn  - NetDb: Unpublished or expired or future LeaseSet2 received: <F.ident>
```

После этого lookup `F.ident` — `DatabaseSearchReply` (записи нет).

---

## 7. Цепочка багов

- **49 — корень.** Ключ `DatabaseStore` не аутентифицирован; подпись
  проверяется по identity из тела. Без 49 остальные звенья бесполезны.
- **51 — усилитель.** `AddLeaseSet` заменяет LS2 на LS1 **безусловно**
  (`NetDb.cpp:394`). Это делает атаку детерминированной: не нужен
  `published` жертвы, не нужна гонка. Тип 5 (вариант E) даёт ту же
  детерминированную замену через `AddLeaseSet2`: смена store type
  обходит сравнение `published` (`NetDb.cpp:410-411`), а внешняя подпись
  проверяется по ключу из буфера.
- **48 — усилитель стирания.** Заворот `(published + expires) * 1000LL`
  позволяет стереть запись даже при `published` жертвы в будущем.
- **52** — рядом, но для этой цепочки не обязателен: он про type 5 и
  не-blindable verifier. Для type 5 цепочка 49+51 работает и без него: в
  `AddLeaseSet` всё равно `else`, потому что лежит тип 5, а не 1.

---

## 8. Почему это веский повод (и ответы на контрвопросы)

**«Чужой LS2 нельзя подписать».** Верно, но и не нужно. Атакующий
подписывает **свой** LS2; ключ netDb — отдельное поле, оно не входит в
подпись.

**«Клиенты проверяют `ident == key`».** Да, i2pd проверяет — поэтому для
i2pd это DoS, а не MITM. Но это защита **клиента**, а не флудфилла.
Флудфилл обязан не отдавать объект под чужим ключом; сторонние клиенты
могут такой проверки не делать.

**«Жертва перепубликует».** Вариант B блокирует перепубликацию до ~12
минут (чужой `published` больше), атакующий refresh'ит. Вариант D
повторяется после каждой публикации жертвы. Вариант A/C повторяется
сколько угодно раз. Это не одноразовый сбой, а управляемый DoS.

**«Нужно быть флудфиллом».** Нет. Флудфиллом должен быть **получатель**
(`context.IsFloodfill()`), отправитель — любой роутер. POC — обычный
роутер, подключающийся по SSU2.

**«Это только один destination».** Ключ — публичный b32; атака
автоматизируется на любое число destination'ов. Флудфилл не проверяет,
что он ответственен за ключ, поэтому poison можно разослать на все
флудфиллы заранее.

**«Клиент всё равно отвергнет и сходит на другой флудфилл».** Для типа
3/1 ответ с чужим объектом завершает запрос с `nullptr`
(`Destination.cpp:562-574`), а не «пробует следующий». Для
`DatabaseSearchReply` — да, попробует; поэтому для надёжного DoS
используется вариант B (вариант A оставляет клиенту шанс найти другой
флудфилл).

---

## 9. Что чинить

1. В `AddLeaseSet`/`AddLeaseSet2` сверять store-ключ с объектом:
   - типы 1/3: `ident == leaseSet->GetIdentHash()`;
   - тип 5: store-ключ — это hash blinded-ключа
     (`BlindedPublicKey::GetStoreHash`), а **не** `GetIdentHash()`. На
     флудфилле `ReadFromBufferEncrypted(..., nullptr, ...)` не
     расшифровывает Layer 2 и не заполняет `m_Identity`; наивная проверка
     `GetIdentHash()` там либо упадёт, либо отбросит валидный type 5.
2. `AddLeaseSet` не должен заменять LS2 (тип 3/5) на LS1; нужны явные
   правила приоритета типов и expiration.
3. По желанию — проверка «я действительно ответственный за этот ключ» и
   rate-limit на `DatabaseStore`; но корневой фикс — пункт 1.

Наш код повторяет поведение i2pd: `src/lsdb.rs` принимает LS2 под ключом
store, а клиентский слой
(`src/router_context.rs::handle_destination_database_store`) сверяет
`ident == key` — это зеркало `Destination.cpp:498`. Детерминированные
зеркала в `tests/lsdb.rs`:
`unpublished_lease_set2_is_rejected_and_removes_old` (стирание) и
`lease_set1_replaces_lease_set2` (замена LS2 на LS1).

---

## 10. Ограничения проверки

- Живой прогон — на одном флудфилле, i2pd `3.0.0-295-gc483ec40`;
  ссылки на строки — по `3.0.0-301-g38bf40e0`.
- Type-5-ветка проверена **живьём** (опыты 8–9): замена чужого LS2
  внешним слоем типа 5 с меньшим `published`, отдача его на lookup и
  стирание завернувшимся сроком (UBSan `LeaseSet.cpp:514`). Не проверяли
  отдельно пустой `lenOuterCiphertext`: на стенде ciphertext был 32 байта,
  и его содержимое флудфилл не смотрел.
- MITM для сторонних клиентов не проверялся; для i2pd-клиента есть
  проверка `ident == key`, поэтому там DoS.
- Подпись жертвы не подделывается ни в одном варианте.

---

## Связанное

- `notes/i2pd-bugs.md` — 48, 49, 51, 52 (исходные записи и статусы).
- `examples/uu-i2p-poc-i2pd-netdb-key-mismatch.rs` — POC на 9 опытов.
- `notes/todo.md` — итерация 59 (разбор и мотивация фикса).
