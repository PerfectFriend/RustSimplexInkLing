# simplex-rs — план финальной эволюции до v1.0

> **⚠️ SUPERSEDED → `docs/plans/2026-12-04-evolution-v2.md` (2026-12-04).**
> Главное допущение этого плана — «наш sb_chain не может расшифровать стоковый блок» — оказалось ложным:
> причина была в том, что simplexmq xSalsa20 = двойной HSalsa20 (см. 2026-12-04, живой прогон против
> стокового `simplexchat/smp-server:latest` зелёный). Пункты, основанные на блокере, пересмотрены в v2.

Дата: 2026-12-03 · Статус: **SUPERSEDED (см. выше)**
База: `~/Projects/InkLing/RustSimplex` @ `3184c8e` (клон `PerfectFriend/RustSimplex`, 27 коммитов впереди тега `v0.99.3`)
Основано на: `docs/AUDIT-2026-12-03.md` (этот прогон), `docs/RELEASE-READINESS.md` (ред. 13),
`docs/ROADMAP.md`, `docs/ADR-OPEN-DECISIONS.md`, `docs/ПОСЛАНИЕ-КОДЕРУ-2026-11-18.md`,
`docs/plans/2026-11-21_v1-evolution-plan.md`, `docs/plans/2026-11-25-evolution.md`.

Исполнительская оценка — в человеко-днях (чд) при одном разработчике full-time. Календарное время
больше там, где есть внешние зависимости (аудит, публичная инфраструктура).

---

## 0. Сверка реальности (verified в этом прогоне)

| Факт | Значение |
|---|---|
| Тесты | 209 passed / 0 failed (`cargo test --offline`) |
| Clippy | 0 warnings: default / ffi / v71-probes |
| `cargo package` | OK, 92 файла / 239.7 KiB (было 55 файлов — состав пакета надо проверить) |
| `cargo audit` | **КРАСНЫЙ**: RUSTSEC-2026-0620 (curve25519-dalek 4.1.3, AVX-512 backend) — новая, в `audit.toml` отсутствует |
| HEAD vs release | 27 коммитов неопубликованного кода (весь audit#3 + stock-server interop); `Cargo.toml` всё ещё `0.99.3` |
| X3DH | `src/x3dh.rs` — только примитив (128 строк), в `agent.rs` не подключён; `agent_link.rs` умеет только эмитить `e2e=`-параметр |
| Stock server | TLS+pin проходит, hello отклонён («all-padding block») — байт-дифф против known-good захвата не сделан |
| Документы | README: версии 0.99.1 / «162 tests» (ES) / ES-секция отстала; RELEASE-READINESS ред. 13 не знает про audit#3 и stock-interop |
| Простой/сложность docs↔code | `README`, `ROADMAP`, `RELEASE-READINESS`, `ADR-OPEN-DECISIONS` местами противоречат друг другу и коду |

## 1. Что осталось до «финала» — цели из собственных документов проекта

| # | Цель | Источник | Статус сегодня |
|---|---|---|---|
| F1 | Зелёный security-гейт (audit) | CI `audit` job | ❌ RUSTSEC-2026-0620 |
| F2 | HEAD → release (0.99.4): audit#3 + stock-interop за тегом | Cargo.toml / CHANGELOG | ❌ 27 коммитов неопубликовано |
| F3 | Доки = код (1 источник правды) | POSLANIE, ADR D6 | ❌ рассинхрон (README/ES, RELEASE-READINESS) |
| F4 | Stock SimpleX interop: наш клиент ↔ официальный сервер | ПОСЛАНИЕ, 2026-11-26 лог | ❌ hello отклонён, нужен byte-level diff |
| F5 | X3DH dual-mode (ADR D1(a)): реальный handoff + X448-ratchet wire-parity | ADR-OPEN-DECISIONS, POSLANIE | 🟡 примитив есть, интеграции нет |
| F6 | Agent-mode CLI (invitation → join → E2E chat) — ADR D2 решил (b): «позже»; статус не определён | ADR D2 | ⏸ решение владельца |
| F7 | Внешний аудит (G7) | AUDITOR-LETTER, ROADMAP #6 | ❌ не заказан |
| F8 | CI: fuzz/interop/live-nightly против Docker smp-server | ADR D5 (b), audit#3 | ⏸ ждёт раннеры/Docker |
| F9 | Релиз v1.0: cargo-deny, SHA-pin CI, reproducible/SBOM, attestation, release notes | ROADMAP W7, ADR D7 | ❌ |
| F10 | Публикация и верификация (`cargo info smp-rs`) | RELEASE-READINESS §5 | ❌ (0.99.3 — последний) |

## 2. Фазы

### Фаза 0 — Гигиена и релизный блокер (≈ 2–4 чд)
0.1. **RUSTSEC-2026-0620**: поднять dalek-стек до curve25519-dalek ≥ 5.1 (ed25519-dalek/x25519-dalek совместимых версий); прогнать полный сьют; если апгрейд ломает API — оформить осознанное исключение в `audit.toml` с обоснованием и датой пересмотра (владельцу на подпись). Проверка: `cargo audit` exit 0.
0.2. **`cargo package --list`**: разобрать, почему 92 файла (ожидались ~55); исключить лишнее (`tests/`, `docs/` по решению), вернуть размер к ~120 KiB compressed.
0.3. **Docs-sync**: README (версии/тесты/бейджи, RU/EN/ES одинаково), RELEASE-READINESS → ревизия 14 (audit#3 + stock-interop + этот план), CHANGELOG (секция 0.99.4 Unreleased), заметка про `simplexmq/` (пустой клон 14 МБ — решение владельца D4 де-факто не исполнено: директория на месте; либо удалить, либо задокументировать осознанное оставление).
0.4. **Тег v0.99.4** + release pipeline (проверить release.yml на этом теге; подтвердить `cargo info smp-rs` = 0.99.4).
Выход: зелёный CI, опубликованный патч, документы не врут.

### Фаза 1 — Stock interop и X3DH (самое рискованное; ≈ 10–18 чд + внешняя зависимость)
1.1. **Byte-level diff нашего client hello vs stock** (Haskell `simplexmq`, `SMP/Client.hs`, `SMP/Transport.hs`): разбор «all-padding block» ответа. Инструменты и проверенный пайплайн — скилл `protocol-reverse-engineering` (tcpdump → scapy; RX/TX подтверждено 2026-12-03: наш клиент шлёт один 16385-байтовый TLS-record (SMP-блок 16384 + тег), сервер отвечает `close_notify` сразу после — подтверждено на живом docker-инстансе `simplexchat/smp-server` v7.1.0.18, pcap `~/.hermes/cache/scratch/smp-hello-stock-2026-12-03.pcap`). Дальше: (a) чтение encode-пути в simplexmq от hello до байтов; (b) rustls `KeyLog` под env-флагом для расшифровки СВОЕЙ сессии в tshark (потребует `apt install tshark`, sudo); (c) при наличии захвата эталонного stock-клиента — side-by-side diff. Критерий: official smp-server принимает наш hello → handshake → `PING→PONG` против **stock** сервера (не нашего). Time-box: 3 дня, иначе эскалация владельцу.
1.2. **X3DH wire-parity** (завершение D1(a)):
   - подключить `x3dh` в agent-flow: prekey bundle в `agent_link` e2e-параметрах, `x3dh_initiate` при `join_contact`, `x3dh_respond` при `accept`;
   - X448-ratchet как альтернатива PQDR по конфигурации (dual-mode, PQDR остаётся default);
   - AEAD-заголовок/`ad` parity (заложено в SX448-работу, довести до wire-тестов);
   - тест: golden-векторы из Haskell-референса (сгенерировать через simplexmq, если лицензия позволяет — MIT, ок).
1.3. **Внешний аудит (F7)**: отправить `docs/AUDIT-LETTER` (обновить под ревизию 14) 1–2 аудиторам; заложить календарь 2–6 недель. Параллельно с 1.2, не после.
1.4. **NTF live**: повторить попытку `SNEW→IDSUB` против публичного NTF с реальным device token (если у владельца есть APNS/FCM тестовый токен — иначе фаза закрывается локально и остаётся «infra-blocked», честно).
Выход: live-лог `docs/live/` против stock-сервера; X3DH e2e тест (свой↔свой + cross-impl векторы); аудит заказан.

### Фаза 2 — Продуктовый слой (≈ 5–10 чд; можно параллельно фазе 1)
2.1. **FFI/Kotlin e2e**: smoke-тест из `ffi-smoke/` гоняется в CI (джоб `ffi-smoke` уже добавлен — довести до required) или отдельный репо-потребитель; задокументировать контракт `uniffi` (версии JNA).
2.2. **Agent-mode CLI** (если владелец подтвердит D2 → (a)): `smp-chat` bin: `create` (guest link) / `join <link>` / `send` / `recv` (REPL поверх `Agent`+`ReconnectingClient`). ~300–400 строк + тесты. Если D2 остаётся (b) — фаза выпадает.
2.3. **async auto-reconnect доводка**: `AsyncSmpClient` получил reconnect? Сейчас backoff живёт в sync `ReconnectingClient`; для async — отдельный цикл или честный doc-комментарий «use sync client for reconnect». Решить и задокументировать.
2.4. **`cargo llvm-cov`**: первое измеренное покрытие; порог в CI (например ≥ 70% lines) — либо объяснить расхождение с чек-листной оценкой (~85–90%).

### Фаза 3 — v1.0 release engineering (≈ 3–5 чд + ожидания)
3.1. CI: `cargo-deny` (лицензии/дубликаты), SHA-pin actions в `release.yml`, MSRV job (1.87) уже есть — закрепить; fuzz nightly (если появятся раннеры) или документированный локальный прогон.
3.2. Воспроизводимый релиз: `cargo package --locked`, SBOM (есть, CycloneDX), attestation/provenance (GitHub artifact attestations), changelog из git log (release.yml уже умеет — проверить на v0.99.4).
3.3. Финальный проход: `cargo audit` = 0, `cargo deny check`, live-interop полный прогон с логом, RELEASE-READINESS ред. 15 (все строки 100% или явный waiver), release notes v1.0.0, тег `v1.0.0`, GitHub Release, `cargo info smp-rs`.

## 3. Критический путь и масштаб

```
Ф0 (полдня–день) → Ф1.1 (stock interop, 2–5 чд, риск: неизвестный)
                 → Ф1.2 (X3DH, 5–10 чд) → Ф3 (2–3 чд)
Ф1.3 (аудит, 2–6 нед календарных, параллельно) — финальный гейт v1.0
Ф2 (опционально, 5–10 чд) — не блокирует v1.0 при D2=(b)
```

**Итого до v1.0: ~18–37 чд работы + календарное ожидание аудита.** До 0.99.4: < 1 день.
Самый рискованный пункт — Ф1.1: если stock-hello не заведётся за ~3 чд, эскалировать владельцу
с опциями (захват трафика стокового клиента / отложить stock-interop из v1.0 scope).

## 4. Риски

| Риск | Митигация |
|---|---|
| RUSTSEC-2026-0620: апгрейд dalek ломает ed25519 API | feature-gate / pin + документированный waiver; не молчать в audit.toml |
| Stock server не принимает наш hello (неизвестный формат) | time-box 3 чд; fallback: v1.0 scope = library+own-server interop, stock — follow-up |
| Внешний аудит найдёт критичную дыру на поздней стадии | заказать аудит в фазе 1, до заморозки API |
| Публичный NTF не выдаёт токены → G1 остаётся «локально» | честно в release notes; не блокировать v1.0 |
| `simplexmq/` расхождение док↔репо | решение владельца (см. Q3) |

## 5. Открытые вопросы владельцу

1. **Scope v1.0**: включать ли stock-client interop как блокер? (Если stock hello не заводится за 3 дня — выкинуть из v1.0 в 1.1?)
2. **D2**: agent-mode CLI — делаем в этом цикле (тогда +5–8 чд) или остаётся «позже»?
3. **`simplexmq/`**: удалить (ADR D4-a) или осознанно оставить с пометкой в доках?
4. **Внешний аудитор**: есть кандидат / бюджет? Иначе v1.0 сдвигается на срок поиска.
5. **xsalsa20poly1305** → `crypto_secretbox`: мигрировать сейчас (wire-format тот же, переименование) или отложить?
6. **Пакет**: что исключить из crates.io-пакета (tests/? docs/?) — порог размера?
7. **Версия после 0.99.3**: 0.99.4 сейчас, v1.0.0 только после Фазы 3 — ок?

## 6. Definition of Done (v1.0)

- `cargo audit` / `cargo deny` — 0 unfixed advisories; CI зелёный целиком (все джобы, включая ffi-smoke и docs-sync).
- Все строки RELEASE-READINESS = 100% или waiver с подписью владельца; ни одного "unbuilt reported as defect".
- Live-лог против stock smp-server (или явный waiver с решением владельца).
- X3DH dual-mode: interop-векторы зелёные; PQDR default не сломан (209+ тестов).
- Внешний аудит: отчёт получен, критики закрыты или приняты waiver'ом.
- crates.io: v1.0.0 опубликован, `cargo info smp-rs` подтверждает; GitHub Release + attestation; README/SECURITY/CHANGELOG синхронны.
- Негативные контроли живы: MITM-пин, corrupt keyHash, strict-mode fail-closed — в CI.

## 7. Что НЕ делаем в этой эволюции (YAGNI)

- Переписывание на async полностью (sync-стек остаётся primary; async — facade+reconnect).
- Мобильные приложения / Android UI (это Paranoid, другой проект).
- Поддержка публичного NTF сверх текущего (инфраструктурный потолок).
- Миграция PQDR → X3DH по умолчанию (dual-mode, PQDR default — по ADR D1(a)).

## 8. Директива владельца (2026-12-03) и SuperDuperHyperSimplex

Владелец делегировал все открытые вопросы («доверяю решение тебе») и поставил цель:
**100% совместимая с оригинальным стеком Rust-реализация + расширения**, качество уровня «чемпиона».
Ниже — принятые решения и программа расширений. Все расширения — строго opt-in; default-сборка
остаётся байт-в-байт совместимой со стоковым simplex-стеком.

### 8.1. Решения по открытым вопросам §5 (делегировано владельцем)

| Вопрос | Решение |
|---|---|
| Q1 stock interop в scope v1.0 | Да, с time-box 3 дня; при провале — v1.0 без него, follow-up в 1.1 |
| Q2 agent-mode CLI | Делаем в этом цикле (E7) |
| Q3 simplexmq/ | Остаётся в git (референс), исключается из crates.io-пакета через `exclude` |
| Q4 внешний аудитор | Внешняя зависимость владельца; код ждём параллельно; v1.0 не тегируем без него (или явный waiver) |
| Q5 xsalsa20poly1305 → crypto_secretbox | Мигрируем сейчас (wire-format идентичен) |
| Q6 crates.io пакет | exclude: `simplexmq/`, `tests/`, `docs/` (кроме README/LICENSE/CHANGELOG) |
| Q7 версии | 0.99.4 сейчас; v1.0.0 после Фазы 3 |
| Скиллы | Новый скилл `protocol-reverse-engineering` (capture→dissect→replay→fuzz; tcpdump/wireshark/scapy/Zeek/Arkime/Suricata/REA) создан и применен — см. §Ф1.1 |

### 8.2. Правила расширений (инварианты)

- **R1.** Default build = байт-идентичный wire (SMP v23/v47, SMP23 framing, XDR, PQDR-default). Любое расширение — cargo-feature + явная негоциация; стоковый пир обязан работать с нами без флагов.
- **R2.** Расширение может только усиливать стойкость, никогда не ослаблять (никаких downgrade ниже stock-параметров).
- **R3.** Незнакомые/неподдержанные параметры → fail-closed (как strict-mode PinVerifier).
- **R4.** Расширения не меняют дефолтный wire без обоюдной негоциации; если в стоковом протоколе нет точки негоциации — расширение помечается как "extension profile" (только наш↔наш), честно документируется, в общий wire не проталкивается.
- **R5.** Имя crate остаётся `smp-rs` (crates.io continuity); «SuperDuperHyperSimplex» — кодовое имя программы расширений, не переименование.

### 8.3. Дорожная карта расширений (после v1.0, либо параллельно где не мешает)

| # | Расширение | Суть | Оценка | Риск/примечание |
|---|---|---|---|---|
| E1 | **Tor-транспорт** (`tor` feature) | arti (чистый Rust Tor) как встроенный транспорт SMP/XFTP; onion-адреса в `simplex://` ссылках; obfs4/webtunnel мостовые транспорты через arti-config | 8–12 чд | Зависит от зрелости arti; fallback — внешний tor через SOCKS5 уже почти готов (есть в конфиге proxy) |
| E2 | **Автоконфигурация бриджа** ("bridge bootstrap") | Транспорт-селектор: direct → Tor direct → Tor+bridges из встроенного/загружаемого списка; health-probe, выбор лучшего, failover mid-session, кэш "последнего рабочего"; UX: `smp-chat --bridge auto` | 4–6 чд | Требует E1; probe-эндпоинты = наш docker-стенд или community; конфиг-документ |
| E3 | **VPN-туннели** | WireGuard как встроенный туннель через `boringtun` (feature `wireguard`) для фиксированных эндпоинтов; OpenVPN/IPsec — документированная интеграция через внешний демон (не встраиваем, не наша кодовая база) | 8–12 чд | WG — чистый Rust, реально; OpenVPN/IPsec — только external, честно |
| E4 | **PQ-апгрейд пути** | ML-KEM-768 (FIPS 203) как hybrid поверх X25519 рядом с SNTRUP761-PQDR; если в stock wire нет точки негоциации — extension profile (наш↔наш), чётко задокументирован | 5–10 чд (+исследование негоциации) | Может упереться в отсутствие negotiation hook в стоке → честный scope-cut |
| E5 | **Альтернативный AEAD** | XChaCha20-Poly1305 как option к XSalsa20-Poly1305 (тот же 24-байтный nonce, та же конструкция) | 2 чд | Тривиально, feature-gate |
| E6 | **crypto_secretbox миграция** (Q5) | Переименование xsalsa20poly1305 → crypto_secretbox::ChaCha20Poly1305; wire один в один | 0.5 чд | Только механика + тесты |
| E7 | **smp-chat CLI** (D2) | `smp-chat create/join/send/recv` поверх Agent + ReconnectingClient; agent-link e2e | 5–8 чд | Уже в Фазе 2 |
| E8 | **Fuzzing + KATs** | cargo-fuzz targets для block/XDR/TLS-handshake парсеров; golden-векторы из simplexmq; cargo-fuzz в CI nightly | 4–6 чд | Нужен nightly toolchain |
| E9 | **Release engineering** | cargo-deny, SHA-pin CI, reproducible build, SBOM, attestations | в Фазе 3 | — |

**Порядок:** v1.0 (Фазы 0–3) → E6 → E5 → E1 → E2 → E7 (если не сделан раньше) → E4 (после аудита) → E3 → E8.
**Оценка трека расширений: ~32–47 чд** поверх v1.0. Каждое расширение — отдельный feature-флаг, отдельная секция в CHANGELOG и SECURITY.md; default build не меняется.

### 8.4. Что НЕ делаем даже тут
- Собственный «улучшенный» crypto beyond negotiated params (никакого «своего» шифра).
- Форк wire-формата без негоциации (сломает совместимость — прямое нарушение цели).
- Встраивание OpenVPN/IPsec (неподдерживаемая чужая кодовая база; только documented external integration).
- Переименование crate / ломка публичного API без major-версии.
