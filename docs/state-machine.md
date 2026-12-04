# State machine: SMP client connection lifecycle

This document describes the connection lifecycle as implemented (not aspirational).
There is **no explicit FSM enum** in the codebase — the state is implicit in blocking calls
(call stack) and in `ReconnectingClient`'s fields. This document is the contract that
`tests/reconnect_policy.rs` and `tests/reconnect_e2e.rs` verify. If the implementation
diverges, fix one of them.

## Layers

1. **Transport/TLS** (`src/transport.rs`) — TCP, TLS 1.3 (rustls) or plain TCP, optional SOCKS5.
   Pinning: `PinVerifier` against the relay's SHA-256 of the SPKI DER (`key_hash`). No SNI
   verification by design (see docs/SECURITY.md §SNI). Finished binding: rustls exporter
   (RFC 8446, local label); the openssl probe path can expose the raw Finished
   (`SessionIdBinding::Finished`). Binding mismatch ⇒ connection aborts. Never silently falls
   back to `Exporter`.
2. **SMP handshake** (`Client::connect_tls_sni` / `connect_plain`) — serverHello parsed
   (vRange, sessionId, cert chain), clientHello sent (`v>=7`: `authPubKey`, `proxyServer`,
   `clientService`), block encryption established, session id derived per the binding above.
   Any failure ⇒ connect error, no retry at this layer.
3. **Session** (`Client`) — encrypted blocks, SMP command/response, strict v23 mode available
   (`enable_strict`), re-enabled on reconnect via `strict_secret`.
4. **Policy** (`ReconnectingClient`, `src/reconnect.rs`) — the only piece with actual
   retry/backoff state.

## States (logical)

```
 DISCONNECTED ──connect()──► HANDSHAKING ──ok──► ESTABLISHED
      ▲                         │ fail                │ I/O error (request|recv|send)
      │                         ▼                     ▼
      │                      DISCONNECTED ◄──── DROP conn, retry once
      │                         │                  (same call, one retry)
      └────── budget exhausted ─┘                       │
         (ensure(3) gives up)                           ▼
                                        DEGRADED → still one retry inside this call
```

Per call (`request` / `send_only` / `recv_block`):

1. `ensure(3)`: up to 3 dialing attempts; between attempts sleeps `backoff_for(attempt)`
   (`base * 2^n`, capped at `max_backoff`, saturating — never panics, never unbounded).
2. Attempt the operation. On error: drop the broken connection, `ensure(3)` again,
   retry **exactly once**, then return the error.
3. On reconnect, `connect()` re-dials, re-handshakes, re-enables strict block encryption
   (`strict_secret`), and re-sends recorded `SUB` registrations (`send_only`, not
   `request` — the server answers SUB with SOK + pushed MSG in the same block, and
   `request()` would swallow the MSG). Subscriptions are restored from `subs`.

## Invariants (tested)

- **Bounded backoff** — `backoff_for` is total: any `u32` attempt yields ≤ `max_backoff`;
  `base == 0` ⇒ zero; monotone non-decreasing; saturates instead of overflowing.
  (`tests/reconnect_policy.rs`, 20 000 randomized triples + boundary cases.)
- **Retry-once per call** — a single user-visible call performs at most 2 dials of the
  operation (one initial, one retry after reconnect). No unbounded retry loops.
- **Bounded bookkeeping** — `applied` backoff history is capped
  (`MAX_RECORDED_BACKOFFS = 1024`); counters saturate (`saturating_add`).
- **Session-id binding is fail-closed** — mismatch or unavailable Finished ⇒ connection
  aborted; never a silent downgrade to a weaker binding.
- **Fail-closed pin** — TLS verification failure ⇒ no session, no SMP traffic.
- **Resubscribe on reconnect** — every recorded `SUB` is resent on the new connection
  (`U-18`), restoring server-side per-connection state.

## Known non-goals / limitations

- No explicit enum — states above are reconstructed from call flow. A formal FSM with
  exhaustive transition tests is possible future work; the contract above is what the
  tests enforce.
- The retry happens *inside* one call; the caller sees either success or one error after
  at most 6 dials (3 + 3). Callers that need different budgets use `connect_with_retry`.
- `send_only` fire-and-forget semantics: after reconnect the command is resent; SMP commands
  are idempotent at the server (dedup by `corrId`/queue semantics), so no exactly-once
  guarantee is claimed.
- NTF FSM (notification server side, `ntf_server.rs`) and onion multi-hop circuit state are
  out of scope here.
