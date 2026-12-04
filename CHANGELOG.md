# Changelog — `armature-audit`

All notable changes to this crate will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this crate adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Earlier changes are recorded in the workspace [`CHANGELOG.md`](../CHANGELOG.md).

## [Unreleased]

## [0.7.0] - 2026-12-04

### Changed

- Requires `armature-auth` 0.7, `armature-core` 0.14.
- **Breaking:** replaced `chrono` with `time` 0.3 (`chrono` is unmaintained, RUSTSEC-2026-0543). Changed public API:
  - `AuditEvent::timestamp`: `chrono::DateTime<Utc>` → `time::OffsetDateTime` (always UTC).
  - `AuditBackend::delete_before(timestamp)`: `chrono::DateTime<Utc>` → `time::OffsetDateTime` (custom backends must update their impl signature).
  - `RetentionPolicy::max_age` and `RetentionPolicy::new(max_age)`: `chrono::Duration` → `std::time::Duration`.
  - `RetentionPolicy::days`/`hours`/`minutes`: `i64` → `u64` (saturating at `u64::MAX` seconds). A `max_age` that reaches before the earliest representable timestamp makes `RetentionManager::cleanup` delete nothing instead of panicking.
  - The serde wire format of `AuditEvent` is unchanged: `timestamp` is still written byte-for-byte as chrono wrote it (RFC 3339, UTC, `Z`, 0/3/6/9 fractional digits), and records stored by earlier versions still load.
  - Migration: replace `chrono::Utc::now()` with `time::OffsetDateTime::now_utc()` and `chrono::Duration::days(n)` with `std::time::Duration::from_secs(n * 86_400)` (or `RetentionPolicy::days(n)`).

- Raised the MSRV to Rust 1.100 (`rust-version = "1.100"`); the CI MSRV job now checks on 1.100.0.

## [0.6.0] - 2026-10-29

### Changed

- Requires `armature-core` 0.12 (was `0.11`).
- Requires `armature-auth` 0.6 (was `0.5`).

## [0.5.0] - 2026-10-17

### Security

- **Breaking:** `AuditMiddleware` no longer logs request or response bodies by default (`log_request_body`/`log_response_body` now default to `false`). Migration: call `.log_request_body(true)` / `.log_response_body(true)` explicitly if you need them.
- Enabled bodies are masked with the logger's `MaskingConfig` *before* truncation to `max_body_size`, so a large JSON body no longer falls back to pattern-only masking that left keyed secrets in the clear.
- `mask_body` masks `application/x-www-form-urlencoded` bodies by key (new `mask_form`), redacts `key: value` / `key=value` occurrences of masked fields in free text (including `Authorization: Bearer …`), and replaces a body that looks like JSON but does not parse with `UNPARSEABLE_BODY_PLACEHOLDER`.
- **Breaking:** `MaskingConfig::show_last_chars` defaults to `0` (was `4`), and credential fields (password, secret, token, API key, authorization, cookie, session, private key) are always masked completely regardless of it. `cookie` and `session` were added to `DEFAULT_MASKED_FIELDS`.
- `FileBackend` creates audit files with mode `0o600` on Unix (the retention rewrite too) instead of inheriting the umask.
- The audit event's `path` (forwarded to SIEMs as `SiemEvent.url`) is now the path only; the query string, which commonly carries tokens and personal data, is no longer recorded.
- **Breaking:** the client address is resolved with `HttpRequest::client_address(trusted_proxy_depth)`: the socket peer at the default depth `0`, otherwise the depth-th `X-Forwarded-For` hop from the right across every field line. `X-Real-IP` is never consulted. `AuditMiddleware::record_unverified_ip` is removed. Migration: delete the call; configure `trusted_proxy_depth` to match your proxies.

### Added

- `AuditLogger::masking_config()` accessor.

## [0.4.0] - 2026-09-15

### Changed

- **Breaking:** requires `armature-auth` 0.4 (was `0.3`); its types appear in this crate's API, so the requirement change is breaking here and the minor moves. Part of the `armature-core` 0.10 release train.
- **Breaking:** requires `armature-core` 0.10 (was `0.9`); its types appear in this crate's API, so the requirement change is breaking here and the minor moves. Part of the `armature-core` 0.10 release train.
- Dependencies bumped to their latest releases: `base64` 0.22 → 0.23, `regex` 1.12 → 1.13, `tokio` 1.52 → 1.53, `uuid` 1.23 → 1.26.

## [0.3.0] - 2026-08-05

### Changed

- **Requires `armature-core` 0.9 (breaking).** The requirement moved `0.8` →
  `0.9`. `armature-core 0.9.0` itself moves `armature-h1` across a breaking
  0.x boundary; because `armature-core` types appear in this crate's own
  public API, the requirement change is breaking here too and the minor moves
  with it. Under Cargo's 0.x caret rules the 0.8 and 0.9 types are distinct
  and do not unify, so a consumer holding an `armature-core 0.8` type cannot
  pass it to this crate. Part of the `armature-core 0.9.0` release train; see
  `armature-core`'s CHANGELOG for the publish order.
- Requires `armature-auth` 0.3 (was `0.2`); it moved its minor in the same train for the same reason.

## [0.2.1] - 2026-08-04

### Fixed

- Requirements on sibling armature crates name a minor instead of `0`. Under
  Cargo's 0.x rules `version = "0"` matches any release ever made, and edition
  2024 selects the MSRV-aware resolver, so a consumer declaring an older
  `rust-version` was handed the oldest version satisfying it — resolving
  `armature-core = "0"` on Rust 1.89 produced `armature-core 0.2.3` while an
  explicit `armature-core = "0.8"` elsewhere in the same graph pulled 0.8.2.
  Two copies of core, and a build failing on symbols the older one lacks. Each
  0.x minor in this family is a breaking change, so the requirement now names
  one. No API change.
