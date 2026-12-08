# smp-rs v1.0.0 — первая стабильная версия

Статус: **подготовлено, не опубликовано.** Публикация (tag `v1.0.0` + crates.io) — только по
явной команде владельца; `release.yml` триггерится только тегом. `cargo publish --dry-run`
пройден (`Packaged 45 files, 611.9 KiB; verify OK`).

## Что изменилось с 0.99.4

### Security

- **Удалён env-gated отладочный дамп секретов на диск.** `SMP_DUMP` в `sb_chain.rs`/`client.rs`
  писал chain key, nonce, DH-секрет и `eph_priv` по жёстко прошитому dev-пути
  (`target/smp_debug/`) и в `/tmp`. Оставлен только feature-gated (`debug-dump`) и 0600 `SMP_DUMP_RAW`;
  `SMP_DEBUG` (metadata-only stderr) оставлен. Секреты больше не пишутся на диск ни при каких env.
- `PinVerifier`: сверка pin выполняется внутри `verify_pinned_chain` (src/transport.rs): SHA-256 DER-скип сертификата в цепочке, якорь — pinned CA (или self-pinned leaf); путь от leaf к якорю проверяет OpenSSL (`X509StoreContext::verify_cert`: валидность, подписи, CA-констрейнты, назначение). Сравнения секретов нет — pin публичен (хэш публичного CA), поэтому constant-time здесь не нужен; бывший `ct_eq32` удалён как мёртвый код;
  раньше — `!=` над массивами (ранний выход).
- `simplex_secretbox_open` проверен: тег сравнивается XOR-аккумуляцией без early-exit.
- License audit всех 167 зависимостей (`cargo metadata`): permissive only;
  `r-efi` — LGPL только как одна из OR-опций; copyleft в силу не вступает.

### Исправлено (корректность wire-формата)

- **`Maybe`-кодек** был асимметричен и не соответствовал ABNF: `optQueueReqData` (NEW),
  `optNtfCreds` (NEW/IDS), `queueMode` (IDS), `optBasicAuth`/`optServiceId` (SOK) —
  энкодер и декодер расходились с протоколом; живой interop был зелёным лишь потому, что
  эти опционалы в прогонах были `None`. Исправлено по `protocol/simplex-messaging.md`;
  golden-векторы + 2000 property-кейсов (`tests/wire_roundtrip.rs`).
- **`PRXY` переписан по ABNF**: добавлены счётчик хостов (`<u8 n>`, 1..=16) и обязательный
  `fingerprint` (SHA-256 SPKI дестинации). API change (pre-1.0):
  `Command::Proxy{hosts, port, fingerprint, auth}`; `Client::proxy_open(..., dest_fingerprint)`;
  движок пиннит TLS 1.3 к fingerprint'у дестинации (раньше — plain/нули).
  Следствие: live-замер 2026-12-04 на smp11.simplex.im:5223 — `PROXY BROKER NETWORK`
  (релей парсит команду и отказывает на брокере по egress-политике; прежнее
  `ERR CMD SYNTAX` было нашим wire-багом).

### Новое

- `docs/state-machine.md` + `tests/reconnect_policy.rs`: контракт жизненного цикла соединения
  (dial → TLS 1.3 pin → SMP handshake → session, retry-once, bounded/saturating backoff),
  20 000 randomized triples.
- `tests/reconnect_policy.rs`, `tests/wire_roundtrip.rs`, property-тесты codec.
- XFTP: полный цикл против локального стокового `xftp-server` v7.1.0 byte-exact (64 KiB и 1 MiB);
  пробник `xftp-h2-v71` больше не паникует на FILE-подобных error-пейлоадах.
- License audit + SBOM подтверждён: `scripts/sbom.py` — CycloneDX 1.5, **226 components**.
- `SECURITY.md`: новый раздел «Отладочные выводы и окружение».

### Известные ограничения (честно)

- **Phone-level / device interop с официальным приложением SimpleX не проверялось.**
  Всё, что заявлено "working", проверено против: локальных стоковых docker-серверов
  (`simplexchat/smp-server`, `xftp-server` v7.1.0) и публичных релеев SMP v17–v23 (7/7),
  XFTP 1 MiB byte-exact, NTF PING→PONG. NTF signed commands (SNEW/TNEW) реализованы и
  протестированы локально; live невозможен — публичный NTF не выдаёт токены.
- Proxy end-to-end невозможен: брокер отказывает (`PROXY BROKER NETWORK`). Покрытие — только локальное.
- crates.io publish и тег `v1.0.0` — не выполнены; ждут явной команды владельца.

### Метрики

220 тестов, 0 failed; clippy clean; MSRV 1.88; edition 2021.

## Проверка релиза (что запущено при подготовке)

```
cargo test                     # 220 passed, 0 failed
cargo clippy --all-targets     # clean
cargo package --list           # 45 files, 611.9 KiB (161.6 KiB сжато)
cargo publish --dry-run        # verify OK (upload aborted by dry-run)
python3 scripts/sbom.py        # CycloneDX 1.5, 226 components
```

Живой прогон: `docs/live/live-interop-2026-12-04.log`, `docs/live/live-xftp-local-2026-12-04.log`.
