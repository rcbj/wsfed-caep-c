---
title: What the library caches, and how
---

<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: MIT
-->

# What the library caches, and how

This library holds no token: a WS-Federation session is the application's. Two things are kept in memory by the library itself, and both are protected by default with nothing beyond OpenSSL:

- the **replay cache** of the `RelyingParty`: the assertions it has accepted, until they expire;
- the **session index** of the `SignalsReceiver` (what `Track` records): which of the application's sessions belong to which person, email address and IdP session, so a Shared Signals event can end exactly those.

| What | Default |
|---|---|
| Replay cache keys | **HMAC-SHA-256** of the assertion id under a random 32-byte key made with the cache and held only in memory; the ids themselves are not kept. |
| Session index rows | **Encrypted**: each row (local id, person, email, IdP session) is an AES-256-GCM envelope (OpenSSL EVP, a fresh random 12-byte nonce per write; additional data the length-prefixed `iya-token-cache/v1`, the namespace `wsfed-session`, the hashed id and the key id) under a random 32-byte key held only in memory. |
| Session index lookups | **By HMAC-SHA-256** of the local id, person, email (lower-cased) and IdP session, compared in constant time, under a second random in-memory key. |
| Idle timeout | **Off** (`Options::idle_timeout_sec`, `SetSessionLifetimes`, `iya_wsfed_receiver_set_session_lifetimes`; 0 is off). `IsTracked` finding a session counts as use, written at most once a minute. |
| Absolute lifetime | **30 days** (`Options::absolute_lifetime_sec` and the same calls; 0 is off), counted from `Track`. The time given to `Track` (`expires_at_ms`) still applies. Both are checked when the index is read; no timer runs. |
| Events that end sessions | **`session-revoked`** (by IdP session, else the whole subject), **`sessions-revoked`**, **`account-disabled`**, **`account-purged`**, **`credential-compromise`**, as before; only once the application starts a receiver. |
| More ending events | **None.** `Options::also_end_on`, `SignalsReceiver::EndOn(type, true)` or `iya_wsfed_receiver_end_on` add one, for example `credential-change`, `token-claims-change` or `identifier-changed`. |
| Redaction | **On**: `operator<<` of `KeyPairPem` prints `<redacted>` for the private key. No error names a session or a person. |
| Wiping | **On**: keys and every decrypted row are wiped with `OPENSSL_cleanse` when released. |
| Process hardening | **Off**; the library never calls it. |

What this library does **not** do, because it caches no tokens: key providers for a shared store and compare-and-set refresh. WS-Federation issues no refresh token, and the index lives in one process (README, *Thread safety*). An event ends only the sessions tracked at or before the earliest of its `iat`, its first failed delivery and this arrival, plus `Options::retry_clock_tolerance_sec` (60 seconds; from 0 to 3600, anything else fails configuration) of clock tolerance, on every delivery and retry (a SET with no `iat` whose first failure was pushed out of the 10,000 remembered cuts off at this arrival), so a SET that arrives late does not end a sign-in made after it; a session with no known start time counts as covered. A session an event ends is removed from the index first (one that cannot be removed is logged and the rest still go), and then `onEndSessions` is called, where the application removes it from its own store. If `onEndSessions` throws (or returns an error from C), that is logged and the SET is still acknowledged. A tracked session that cannot be removed (it was re-tracked under another subject each time the receiver tried) is left in place and is a removal failure: the SET is neither acknowledged nor refused, so it is delivered again, for `SignalsReceiver::Options::removal_retry_sec` (900) from its first failure or its `iat`; then the SET is refused and the removal is retried on every poll (at most 100 at a time, 10,000 kept), with the same cut-off, until the bound plus the absolute lifetime (30 days when off) plus 60 seconds from the first failure, when it is dropped with one log line. `onEndSessions` hears only of the sessions actually removed.

After an upgrade nothing persists to change: both caches live only in memory and start empty.

## Upgrading from 0.3

- **The C++ ABI changed**: `SignalsReceiver::Options` gained `also_end_on`, `idle_timeout_sec` and `absolute_lifetime_sec`, and `SignalsReceiver` gained `EndOn` and `SetSessionLifetimes`. Rebuild everything that includes `iya/wsfed.hpp`. The C API only gained functions.
- Nothing persisted changes: both caches live in memory and start empty.

## The opt-in hardening

`iya::wsfed::HardenProcess(flags)` (`iya_wsfed_harden_process`) is for the application to call, once, at start:

| Flag | Effect |
|---|---|
| `kHardenNoDumps` (`IYA_WSFED_HARDEN_NO_DUMPS`) | `prctl(PR_SET_DUMPABLE, 0)`: no core dump, and no `ptrace` attach by the same user. Linux only; elsewhere it reports "not supported on this platform" |
| `kHardenNoCoreFiles` (`IYA_WSFED_HARDEN_NO_CORE_FILES`) | `setrlimit(RLIMIT_CORE, 0)` |
| `kHardenLockKeys` (`IYA_WSFED_HARDEN_LOCK_KEYS`) | makes OpenSSL's secure heap (`CRYPTO_secure_malloc_init`, 64 KiB) unless the application already has: one arena with guard pages, locked into memory and on Linux excluded from core dumps (`MADV_DONTDUMP`); every cache key made afterwards is held there . If the arena fills up, later keys go in ordinary memory and a warning is printed once. **Call it before starting any thread**: setting up the secure heap is not safe while other threads use OpenSSL |

A step that fails is reported (``failure` "config"`, or `-1` with `err` set) and the others still apply.

## Tests

`tests/concurrency.cpp`: `tc_envelope`, `tc_lifetimes` (including that the defaults track), `tc_redaction`, `tc_hardening` (the C++ and C helpers) and `tc_concurrency_sealed_index` (eight threads started together over ten rounds); the existing `concurrency_one_response_signs_in_once` covers the hashed replay cache; `TestEndOnAddsAnEndingEvent` in `tests/cases.c` covers the C calls, including that `credential-change` ends nothing until it is opted in, and a clamped lifetime. The test stage runs them under ThreadSanitizer.
