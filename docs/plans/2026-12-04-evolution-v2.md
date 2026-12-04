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
| Тесты | ✅ 210 passed / 0 failed (было 209, +1 KAT) | `cargo test --offline` |
| clippy | ✅ 0 warnings (3 старых warning в sb_chain убраны) | `cargo clippy --all-targets` |
| `cargo audit` | ✅ 0 vulnerabilities; 4 allowlisted warnings (как и раньше) | cargo-audit 0.23.0 |
| CI на GitHub | 🔴→🟢 чинится в этом же коммите | см. ниже |
| MSRV | 1.87 → **1.88** (rcgen 0.14.10, sha2 0.11.3, time 0.3.55 требуют 1.88) | `cargo +1.88 check --locked` зелёный |
| v71-probes | rand 0.10 API drift (`SysRng` fallible) — исправлено | `cargo check --features v71-probes` |
| no-unwrap (U-23) | мой собственный `expect()` в crypto.rs — убран | `scripts/check_no_unwrap.sh` OK |
| Docs sync | README/SECURITY → 210 тестов | `scripts/sync_docs.sh` ✓ |

### Незакрытые хвосты CI (чинятся в этом же пуше)
Четыре джобы были красными на v0.99.4 и на предыдущем пуше: `test (v71-probes)`,
`msrv`, `no-unwrap`, `docs-sync`. Все четыре — регрессии от да Dalek/rand-миграции и
моего же `expect`. Доковый долг (`RELEASE-READINESS`, `ROADMAP`, план 12-03) — отдельно (R1).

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

### R1 — «Правда в доках» (0.5–1 день) — В РАБОТЕ
- [x] Этот план; суперсидит план 2026-12-03
- [x] `README.md`/`docs/SECURITY.md`: 210 тестов (sync_docs.sh)
- [ ] `RELEASE-READINESS.md`: ревизия 15 (этот прогон) — добавить, не переписывать историю
- [ ] `ROADMAP.md`: пометить фазу stock-interop как «разблокирована 2026-12-04», обновить даты
- [ ] `RELEASE-NOTES`/CHANGELOG: запись о double-HSalsa20 фиксе (BREAKING для той, кто
      полагался на прежнее поведение крипто — фактически наоборот: теперь wire-compatible)
- [ ] `cargo audit` в CI — уже есть (`rustsec/audit-check`); локально 0 vulns — зафиксировать

### R1.5 — Регресс-щит (S–M)
- [x] CI: MSRV 1.88, v71-probes, no-unwrap, docs-sync — чинятся в пуше 2026-12-04
- [ ] Дождаться зелёного CI на `main` после пуша; включить required checks на `main`
- [ ] (Опц.) `cargo deny` — лицензии/дубликаты (из плана 12-03 §3.1)

### R2 — Stock interop до упора (1–2 недели)
1. **R2.1** Перезапуск live-матрицы v17–v23 (`scripts/live_interop.sh`?) против:
   (a) локального docker, (b) публичных relay'ев. Цель: задокументированный процент pass
   после крипто-фикса (ожидаем ≥ 2026-11-22, а не деградацию).
2. **R2.2** XFTP live повторно (FNEW/FPUT/FGET/FDEL, 1 MiB byte-exact) — подтвердить, что
   double-HSalsa20 фикс не сломал XFTP (он использует тот же sb_chain? — проверить и прогнать).
3. **R2.3** NTF `PING→PONG` против живого сервера (библиотечный `NtfClient`) — smoke.
4. **R2.4** Негативные тесты PinVerifier: RSA-цепочка, протухший cert, чужой CA, wrong-KU —
   автоматические юнит-тесты, не live.
5. **R2.5** Закрыть вопрос с `SNI`/hostname verification (rustls `ServerName` vs pinned IP) —
   задокументировать осознанное решение.

### R3 — Релиз 1.0 (1 неделя после R2)
- R3.1 State-machine proptest по `docs/state-machine.md` (каждая последовательность → валидный
  переход или чистый отказ; ни одной паники).
- R3.2 `cargo-deny` (лицензии), SBOM-проверка tag-пути в release.yml.
- R3.3 v1.0.0: tag, changelog, crates.io publish (нужен `CARGO_REGISTRY_TOKEN` + подтверждение
  владельца — **не публиковать без явного "да"**).
- R3.4 README переписать под правду: что работает, с датами; "phone-level interop — нет".

### R4 — Hardening (2–4 недели)
- R4.1 cargo-fuzz на парсерах (frame, exp_pad, hello, chain) — хотя бы seed-корпус + nightly job.
- R4.2 Constant-time review `simplex_secretbox_open` (тег-сравнение) и PinVerifier.
- R4.3 Side-channel ревью sb_chain (ветвления по данным).
- R4.4 Windows/macOS CI runners (сейчас ubuntu-only).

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
