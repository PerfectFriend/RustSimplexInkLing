# Semver policy — smp-rs (DRAFT, 2026-12-08)

> Статус: **черновик, ожидает утверждения владельцем**. Не является обещанием до принятия (v1.0.0).

## Гарантируется (при вхождении в 1.0)

- **Pub API крейта `smp-rs`** (`src/lib.rs`: `agent`, `client`, `transport`, `protocol`, `store`, `encoding`, `crypto`, `pqdr`, `ntf`, `reconnect`, …): ломающие изменения — только в major.
- **Wire format** SMP/XFTP/NTF команд (v17–v23): байтовая совместимость с официальной реализацией — цель проекта, не зависящая от версии крейта.
- **MSRV** 1.88: повышение MSRV — minor-релиз с пометкой в CHANGELOG (не silent).
- **Имена бинарников** (`smp-server`, `smp-client`, …) внутри major.
- **store format**: `save_with_key`/`load_with_key` и миграции (`migrate_store`) — миграции forward-compatible; downgrade не гарантируется.

## Не гарантируется

- Крейт `smp-rs-ffi` (uniffi) и `kotlin/` — experimental до отдельного решения.
- feature `v71-probes`, бинарники `smp-v71`/`xftp-h2-v71`/`ntf-probe` — отладка, не API.
- `SMP_DEBUG`-логи и их формат — не API, могут меняться в любом релизе.
- Инварианты `unsafe`-кода и внутренняя структура `#[doc(hidden)]`-элементов.
- Бинарные артефакты для платформ, не входящих в CI (experimental-джобы не являются гарантией).

## MSRV-политика

Минимально поддерживаемая версия (1.88) проверяется джобой `MSRV check`. Повышение — только в minor, с записью в CHANGELOG и обновлением бейджей.

## Deprecation

- API помечается `#[deprecated]` ≥ 1 релиз до удаления; в CHANGELOG — миграционная заметка.
- Удаление в major только для того, что было deprecated минимум один minor-цикл.

## Что считается breaking

- Удаление/изменение публичного типа/функции/константы; сужение generic-границ;
  изменение семантики verify/pinning; изменение формата store без миграции.
Не breaking: добавление вариантов enum `#[non_exhaustive]`, новые функции, новые бинарники.

## Pre-1.0 напоминание

До выхода 1.0.0 КАЖДЫЙ minor может содержать breaking changes — читайте CHANGELOG.
