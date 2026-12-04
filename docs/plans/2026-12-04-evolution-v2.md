# simplex-rs — Evolution Plan v2 (supersedes 2026-12-03-final-evolution.md)

Date: 2026-12-04 · Supersedes: `docs/plans/2026-12-03-final-evolution.md` (its central
assumption — «наш sb_chain не может расшифровать стоковый блок, tag mismatch» — is **resolved**:
настоящая причина была в том, что simplexmq xSalsa20 = двойной HSalsa20, а не криптопримитив
libsodium; см. ниже). Статус прежнего плана: не «выполнен», а **обезврежен по построению**.

База: `~/Projects/InkLing/RustSimplex` @ `main` (= inkling/main, HEAD после 2026-12-04).

## 0. Что уже сделано 2026-12-04 (проверено, не на словах)

| Артефакт | Состояние | Доказательство |
|---|---|---|
| simplexmq xSalsa20 = `HSalsa20(HSalsa20(key,0ᴵ⁶), n[:16])`, поток `Salsa20(subkey, n[16:24])` | ✅ исправлено в `src/crypto.rs` / `src/sb_chain.rs` | PALADIN live round-trip vs `simplexchat/smp-server:latest` (локальный docker `smp-re-test`, 127.0.0.1:5223): PING→PONG, NEW→IDS, SUB→SOK, SEND→MSG (тело `hello over rust smp engine` расшифровано), ACK→OK, DEL→OK |
| Золотой вектор (KAT) | ✅ `crypto::tests::simplex_secretbox_kat` | тест зелёный; ассертит, что libsodium-вариант НЕ совпадает |
| `reconnect_after_server_restart` | ✅ починен | парсер server-hello теперь двуформатный (legacy `'0'/'1'`+short SPKI — наш plain-engine; stock v15–23 chain layout) |
| Тесты | ✅ 220 passed / 0 failed (rev.19: +3 `reconnect_policy`) | `cargo test --offline` |
| clippy | ✅ 0 warnings (3 старых warning в sb_chain убраны) | `cargo clippy --all-targets` |
| `cargo audit` | ✅ 0 vulnerabilities; 4 allowlisted warnings (как и раньше) | cargo-audit 0.23.0 |
| CI на GitHub | ✅ зелёный (run 47299106001, 17/17) | был красным на 4 джобах → починен |
| MSRV | 1.87 → **1.88** (rcgen 0.14.10, sha2 0.11.3, time 0.3.55 требуют 1.88) | `cargo +1.88 check --locked` зелёный |
| v71-probes | rand 0.10 API drift (`SysRng` fallible) — исправлено | `cargo check --features v71-probes` |
| no-unwrap (U-23) | мой собственный `expect()` в crypto.rs — убран | `scripts/check_no_unwrap.sh` OK |
| Docs sync | README/SECURITY → 210 тестов | `scripts/sync_docs.sh` ✓ |

### Хвосты CI — закрыты в пуше `127cf7d` (2026-12-04)
Четыре джобы были красными на v0.99.4 и на предыдущем пуше: `test (v71-probes)`,
`msrv`, `no-unwrap`, `docs-sync`. Все четыре — регрессии от dalek/rand-миграции и
моего же `expect`. Исправлены, CI зелёный (run 47299106001).

## 1. Состояние стока-интеропа после фикса

Блокер «стоковый сервер отклоняет нас» снят **на уровне криптопримитива**: живой прогон
против офицального docker-образа завершился полным циклом. Оговорки (честно):

- Прогон был против **локального** docker-образа (`simplexchat/smp-server:latest`), не против
  публичных relay'ев `*.simplex.im`. Для публичных нужны сетевые условия LIVE (ранее ~80% pass,
  2026-11-22) — перегон обязателен (R2.1).
- Прогон с `SMP_STRICT=1` + pinned CA, но без публичной CA-цепочки — PinVerifier для стока не
  перепроверен сегодня.
- XFTP и NTF сегодня не трогались (последняя живая проверка — 2026-11-22, в логе).

## 2. Фазы

### R1 — «Правда в доках» (0.5–1 день) — DONE 2026-12-04
- [x] Этот план; суперсидит план 2026-12-03
- [x] `README.md`/`docs/SECURITY.md`: 210 тестов (sync_docs.sh)
- [x] `RELEASE-READINESS.md`: ревизия 15 добавлена (не переписана)
- [x] `ROADMAP.md`: шапка обновлена, план 2026-12-03 помечен SUPERSEDED
- [x] `CHANGELOG`: запись о double-HSalsa20 фиксе и wire-codec fix — закрыто rev.16 (CHANGELOG.md Unreleased)
- [x] `cargo audit` локально: 0 vulnerabilities, 4 allowlisted warnings

### R1.5 — Регресс-щит (S–M) — DONE 2026-12-04
- [x] CI зелёный на `main` (run 47299106001, 17/17 jobs): MSRV 1.88, v71-probes (rand 0.10),
      no-unwrap, docs-sync — всё починено и проверено на GitHub
- [x] `test (default|v71-probes|ffi)`, `strict transport`, `fuzz smoke`, `package`,
      `ffi smoke`, `tree hygiene`, `security audit` — все зелёные
- [ ] Required checks на `main` (настройка в GitHub UI — нужно решение владельца)
- [ ] (Опц.) `cargo deny` — лицензии/дубликаты (из плана 12-03 §3.1)

### R2 — Stock interop до упора (1–2 недели) — частично DONE 2026-12-04
1. **R2.1 ✅** Live-матрица против публичных relay'ев — **SMP v17..v23 7/7 OK**
   (`docs/live/live-interop-2026-12-04.log`); локальный docker тоже green.
2. **R2.2 ✅** XFTP live: **chunked 1 MiB FPUT→FGET, sha256 match — OK**.
   (64 KiB FNEW→FGET→FDEL — **закрыт локально** rev.17: byte-exact против стокового `xftp-server` v7.1.0; «partial» на публичном реле = серверный `/srv/xftp missing`, не клиент.)
3. **R2.3 ✅** NTF `PING→PONG` через библиотечный `NtfClient`, CA-pinned — OK.
   NTF signed commands (SNEW/TNEW) — **реализованы и протестированы локально** (Ed25519 auth-keys, `sign_ntf_command`, wire `TNEW`/`SNEW` → `IDTKN`/`IDSUB`; `tests/ntf_server_e2e.rs`, `tests/ntf_wire.rs`, `tests/ntf_client_e2e.rs`). Live-проверка против публичного NTF невозможна: сервис не выдаёт токены сторонним клиентам (лимитация на стороне сервера, не кода).
4. **R2.4 ✅** Негативные тесты PinVerifier добавлены: `tls_expired_leaf_rejected`,
   `tls_clientauth_only_leaf_rejected` (всего 212 тестов green).
5. **R2.5 ✅ (rev.16)** Вопрос SNI/hostname verification — закрыт документом: `docs/SECURITY.md` §«SNI и hostname verification» (2026-12-04). Pin по keyHash — намеренный дизайн, DNS-имя не проверяется; `with_sni=false` для egress-фильтров. Ограничение: смена ключа роутера = новый pin (by design).
6. **R2.6 ✅ (rev.16)** 64 KiB XFTP sub-check — закрыт: полный цикл против **локального** стокового `simplexchat/xftp-server` v7.1.0 (docker, 127.0.0.1:8443) — FNEW→FPUT→FGET→FDEL, byte-exact, и 64 KiB, и 1 MiB (`docs/live/live-xftp-local-2026-12-04.log`). Причина «partial» на публичном реле: серверный сбой `receiveFile … /srv/xftp/…: does not exist` (storage relay), не клиент. Пробо-фикса: `xftp-h2-v71` больше не паникует на FILE-подобных error-пейлоадах (bounds-checked parse, `FILE ` literal). Graбли: образ не создаёт `/srv/xftp` — нужен `mkdir -p /srv/xftp && chmod 777` в контейнере.
8. **R2.7 ✅ (rev.16, NEW)** Wire-codec `Maybe` fix: property-тесты (2000 кейсов/Command, BrokerMsg) поймали асимметрию энкодера/декодера (`w_maybe` писал raw, `read_maybe_vec` читал shortString) + неверные форматы `queueReqData`/`ntfCreds`/`queueMode`. Исправлено по ABNF `protocol/simplex-messaging.md`; golden-векторы `new_command_wire_layout_matches_abnf` / `ids_wire_layout_matches_abnf`; `Command`/`BrokerMsg` получили `PartialEq`.
9. **R2.7 PRXY ✅ (rev.18)** `Command::Proxy` переписан строго по ABNF: `PRXY SP <u8 hosts-count> (short host)+ short port short fingerprint basicAuth` (раньше: 1 хост без счётчика, без fingerprint вообще). API change (pre-1.0): `Command::Proxy{hosts, port, fingerprint, auth}`; `Client::proxy_open` принимает `dest_fingerprint: &[u8]`; engine-side `server.rs` прокидывает fingerprint в `open_proxy_session` → при 32-байтном non-zero fp — TLS 1.3 пиннинг к дестинации (закрывает MITM до места назначения, раньше там были нули/plain). onion: fingerprint для non-первых хопов = `hop.key_hash`, для dest неизвестен → пустой shortString. **Живой перезамер на smp11.simplex.im:5223 (rev.18):** spec-корректный PRXY → `PROXY BROKER NETWORK` (раньше `ERR CMD SYNTAX` = наш баг). Вывод: «публичные релеи отключили proxy» — неверная интерпретация; релей парсит команду и отказывает на брокере (egress-политика). Forward ссылки на «proxy disabled» в ROADMAP/AUDITOR-LETTER/AUDIT-REPORT исправлены. Сквозной live-прогон proxy по-прежнему невозможен (серверная политика), coverage — локальный.

### R3 — Релиз 1.0 (1 неделя после R2)
- R3.1 ✅ (rev.19) State-machine — `docs/state-machine.md` + `tests/reconnect_policy.rs`: bounded/monotone/saturating backoff (20k randomized triples), retry-once semantics, cap at u32::MAX, без паник. (Полная FSM-proptest «любая последовательность событий» потребовала бы явного FSM в коде — его нет; контракт зафиксирован по существующей реализации.)
- R3.2 частично (rev.20): license-аудит 167 зависимостей через `cargo metadata` — все permissive (у `r-efi` LGPL только как одна из OR-опций; copyleft в силу не вступает). SBOM-проверка tag-пути: `scripts/sbom.py` прогнан — CycloneDX 1.5, 226 components, OK (в release.yml уже вызывается). `cargo deny` бинарь локально не установлен; advisory-слой уже покрыт CI job `security audit`.
- R3.3 v1.0.0: tag, changelog, crates.io publish (нужен `CARGO_REGISTRY_TOKEN` + подтверждение
  владельца — **не публиковать без явного "да"**).
- R3.4 ✅ (rev.19–20) README RU/EN/ES fact-pass выполнен 2026-12-04 (даты, phone-level interop — нет, SBOM 226, live-таблицы честные). Полный литературный рерайт не делался — ради правды достаточно fact-pass'а.

### R4 — Hardening (2–4 недели)
- R4.1 (rev.21) Fuzz-smoke расширен: assert-ы вместо проглатывания ошибок в random-секции, покрытие pad/unpad/sb_chain/ntf unpad (2000 буферов). Полный cargo-fuzz + nightly — за владельцем (нужен nightly toolchain). CI `fuzz smoke` уже гоняет `tests/fuzz_parse.rs` в release.
- R4.2 ✅ (rev.20) `simplex_secretbox_open` — тег сравнивается XOR-аккумуляцией без early-exit ✔; PinVerifier — `!=` на `[u8;32]` заменён на CT-сравнение (`crate::crypto::ct_eq32`) в обеих точках; тесты 220/0.
- R4.3 ✅ (rev.20) sb_chain ревью: **найден и устранён бэкдор отладки** — env-gated `SMP_DUMP` в `sb_chain.rs`/`client.rs` писал chain key / nonce / DH-секрет / `eph_priv` по жёстко прошитому dev-пути (`target/smp_debug/`) и в `/tmp`. Оставлен только feature-gated (`debug-dump`) и 0600 `SMP_DUMP_RAW`; `SMP_DEBUG` (metadata-only stderr) оставлен. Секреты больше не пишутся на диск ни при каких env. `SECURITY.md` дополнен разделом «Отладочные выводы и окружение».
- R4.4 (rev.21) Добавлен experimental job `test-os` в CI (macos-latest + windows-latest, continue-on-error: true). Зелень не гарантирована (openssl-sys), не блокирует main; включать в required checks — после стабилизации.

### R5 — После 1.0 (parked)
- PQDK/ML-KEM hybrid (когда upstream simplexmq включит в stable),
- Полная v2 wire-совместимость,
- Kotlin/Swift bindings из ffi.rs,
- Публикация пакетов.

## 3. Чего сознательно не делаем
- GUI/мобильный клиент в этом репо (это другой проект).
- publish на crates.io до R3 и без явного согласия владельца.
- "Догнать Haskell полностью" — только то, что нужно libsimplex.
- Переписывание docs/ с нуля: правим фактологию, структуру сохраняем.

## 4. Риски

| Риск | Митигация |
|---|---|
| R2.1 покажет деградацию на публичных relay'ах | сохранить лог live_interop, завести issue на каждый fail; не заявлять 1.0 до стабилизации |
| sb_chain фикс меняет wire-поведение для тех, кто "работал" на libsodium-совместимом пути | в CHANGELOG: BREAKING note; но фактически прежний путь был сломан (0 рабочих сессий), так что ломать нечего |
| crates.io token отсутствует | R3.3 невыполним без владельца — запросить |
| Публичные relay'ы могут отличаться по конфигу от docker-образа | отдельный прогон R2.1b, не считать docker-верификацию полной |
