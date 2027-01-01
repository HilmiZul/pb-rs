# Plan

Milestones are gated: a milestone is done only when its gate passes against the
oracle. No milestone is skipped, and no gate is "mostly passing".

## M0 — Spec extraction + harness foundation  ✅ done

Deliverables:
- `spec/routes-full.tsv` — 55 API routes with handler + middleware, extracted from the
  source tree at the binary's `vcs.revision`.
- `spec/routes-verified.tsv` — the same table probed live (51/55 answer; the 4 remaining
  404 at the resource level and are recorded as such, not as missing routes).
- `spec/schema.sql` — exact DDL of a fresh `data.db`.
- `spec/system/` — settings seed, system collections (fields/indexes/rules/options incl.
  all auth token secrets + durations), migration chain, field types, validation keys,
  JSVM typings.
- `ui/` — the embedded admin UI mirrored 1:1 (95/95 files verified present for
  v0.43.0; v0.42.3 had 97 and the v0.40.6 baseline had 94).
- `harness/` — `record` + `diff` with explicit normalization.

**Gate (passed):** the harness records the oracle and self-diffs with 0 mismatches
(9 responses), proving the recorder and normalizer are deterministic.

## M1 — Bootstrap, schema, migration parity  ✅ done

Scope: CLI skeleton (`serve`, `version`), config/flag parsing identical to cobra's,
SQLite open with the same pragmas, `_migrations` chain replay, `_params` seeding,
`_collections` seeding for `_superusers` + `users`, installer superuser bootstrap.

Deliverables:
- `crates/pb-core` — `db` (pragma set from `core/db_connect.go`), `migrations`
  (8-entry chain), `seed` (settings + 6 system collections), `superusers`
  (`__pbinstaller@example.com`), `ids` (id/secret generation).
- `crates/pb-api` — `/api/health`, JSON 404 envelope, `/_/` static serving.
- `crates/pb-cli` — cobra-compatible flags, `serve`, `--version`.
- `tools/gate_m1.sh` + `tools/gate_m1_compare.py` — the automated gate.

**Gate (passed):** `tools/gate_m1.sh`, 24 checks in three phases:

1. *Fresh install*: `data.db` schema identical modulo `sqlite_stat*`; `_migrations`
   set identical (8); `_params.settings` **byte-identical**; `_collections` rows
   identical modulo the per-install token secrets; secrets regenerated (50 chars);
   installer superuser row matches (`email`/`verified`/`emailVisibility`, bcrypt
   `$2a$10$` hash); JSON columns share SQLite storage classes (BLOB vs TEXT);
   `auxiliary.db` schema identical; both write `types.d.ts`.
2. *Drop-in*: the port opens an oracle-created install and changes no schema and no
   row in either database.
3. *Reverse drop-in*: the **oracle** opens a port-created install, starts, answers
   `/api/health`, and does not re-run migrations or touch `data.db`.

## M2 — Collections, settings, superuser login

Split in two: **M2a** is done and gated; **M2b** is next.

### M2a — superuser auth + read endpoints  ✅ done

Scope: superuser auth (`auth-with-password`, `auth-refresh`, `auth-methods`),
`GET /api/settings`, `GET /api/collections`, `GET /api/collections/{id|name}`,
`GET /api/collections/meta/scaffolds`, `GET /api/collections/meta/oauth2-providers`,
list pagination/sorting (`page`, `perPage`, `skipTotal`, `sort`), `superuser`
CLI, `/_/` static serving of the mirrored UI.

**Gate (passed):** `tools/gate_m2.sh`, three phases:

1. *Response parity* — 19 recorded requests replayed against both binaries,
   compared semantically: 0 mismatches. Covers bad/unknown identity, missing
   body fields, unknown collection, login, refresh, anonymous/bad-token/valid
   settings reads, collections list (default, paged, `skipTotal`), collection
   view (id/name/missing), auth-methods and both `meta` payloads.
2. *Cross-implementation auth* — a token minted by the oracle is accepted by the
   port and a port-minted token is accepted by the oracle, on the same database.
3. *Admin UI login* — the real embedded admin UI, driven in headless Chrome,
   loads the login form, authenticates, stores the session, and lands on
   `#/collections`. Record-list 404s are explicitly listed as M3 scope.

### M2b — settings writes  ✅ done

Scope: `PATCH /api/settings` with oracle-identical recursive merge and
validation. Gate: `tools/gate_m2.sh` phase 1 (settings row byte-identical).

### M2c — collection create/delete/truncate  ✅ done

Scope: `POST /api/collections`, `DELETE /api/collections/{c}`,
`DELETE /api/collections/{c}/truncate`, field builder validation, auth option
binding, per-index error trees, SQLite error translation. Gate:
`tools/gate_m2.sh` (m2c scenario, 81 requests, DB rows + schema identical).

### M2d — collection update  ✅ done

Scope: `PATCH /api/collections/{c}` — table rename, column add/drop/rename,
single↔multiple normalization, index sync, auth option merge, system-field and
rule guards. Gate: `tools/gate_m2.sh` (m2d scenario, 27 requests, DB rows +
schema identical).

### M2e — collections import  ✅ done (partial)

Scope: `PUT /api/collections/import` (upsert by id/name, deleteMissing). Gate:
`m2e-import` (5 requests, DB rows + schema identical).

Remaining in M2e: collections list `filter`, `dry-run-view`, `CreateViewFields`
(identifier parser, `_clone_` ids) — pending M3 (they share the filter/SQL
introspection subsystem).

### M3 — Records CRUD, filter/sort/expand, rules  ✅ done

Scope: record list/view/create/update/delete, `filter`/`sort`/`expand`/`fields`,
collection rules (`@request.auth`, `@collection.*`), rate limits, plus the
collection-level `filter` and `dry-run-view` deferred from M2e.

## M4 — Auth, files, tokens  ✅ done (core auth, files, tokens, impersonate, OAuth2 redirect broker):

Scope: password, OTP, OAuth2, MFA, email change/verification/password reset,
`_externalAuths`, `_authOrigins`, file tokens, thumbnails incl.
`PB_THUMBS_MAX_SOURCE_PIXELS`.

**Gate:** cross-implementation token acceptance in both directions; bcrypt
verification of hashes produced by the oracle.

## M5 — Realtime, batch, backups, logs, crons  ✅ done

**Gate:** an official SDK client connects over SSE and receives identical events;
batch transaction semantics match under partial failure.

v0.42.3 realtime fix: events are emitted under the **raw subscription string**
(the SDK registers its listener under `collection/*?options=…`), so the broker
must not strip the options suffix. Subscription options are parsed like
`DefaultClient.Subscribe` (`query`/`headers`, snakecased headers) and applied to
the rule check, the per-subscription `filter`, `fields` projection and `expand`.
Covered by `crates/pb-api` tests and streaming probes for
create/update/delete with authenticated subscribers.

## M6a — JSVM hook subset  ✅ done

**Engine:** rquickjs 0.14 (QuickJS, bundled C build) in workspace crate
`crates/pb-js`. One persistent worker thread, mpsc command channel, serialized
calls. Installed from `pb-cli serve` via `OnceLock<Arc<pb_js::HookEngine>>`
in `pb-api`; handlers no-op when no engine is installed.

**Scope (documented hook surface, not full goja parity):**
- Load `pb_hooks/*.pb.js` / `*.pb.ts` (sorted by filename).
- 11 record hooks: create/view/update/delete request + after-success + after-error
  (request + after-success for list).
- Tags filter handlers (`CanTriggerOn` → `e.Next()` for non-matching tags).
- `console`, JS error constructors, `$os`/`$security`/`$filepath` subset,
  `$app.logger`/`$app.dataDir`, `__hooks`, `sleep`, `toString`.
- `$os.writeFile` honors optional third `perm`; default is Go's `0`
  (creates mode `000`).
- Request-hook record mutations apply before submit; after-success mutations
  apply to the response only.
- Plain JS errors map to generic 400; explicit `ApiError` keeps status/message/data;
  after-success plain errors map to operation-specific 400.

**Gate:** `tools/gate_m6.sh` — 20 hook responses, 0 mismatches; 8 collections /
21 schema objects; record rows and all four traces (create/update/delete/error)
match; drop-in 7 responses, 0 mismatches.

**Known divergences (see `docs/COMPATIBILITY.md`):**
- Port treats `e.next()` as a no-op: the chain always runs to completion unless a
  hook throws. Oracle stops the chain and can roll back the transaction / return
  an empty 200.
- Oracle `$app` is re-bound per handler to `e.app`; port's `$app` is fixed at
  load (no per-handler rebinding), which does not matter for the supported subset
  (`logger`, `dataDir`).
- Oracle `e.error` in after-error hooks is a Go error object: `String(e.error)`
  gives the raw message, while `.message`/`.data` are `undefined`. Port passes
  `{message, data}`.
- Oracle `onRecordsListRequest` mutations to `e.records` are not applied by the
  port; port returns only `event.record`.
- Oracle `--hooksWatch` defaults true and restarts on hooks-dir changes; port
  accepts the flag but has no watcher. Gates always pass `--hooksWatch=false`.
- Hook dirs are absolutized like `jsvm.go`; `$app.dataDir()` returns the CLI
  `--dir` value unchanged (oracle `config.DataDir`).

## M6b — deferred

Full goja parity, hook watcher, `e.next()` transaction rollback, list-record
mutations, per-handler `$app` rebinding. Not required for v1.

## M7 — Hardening  ✅ done

Fuzz the filter parser, load test, audit the rules engine, document every remaining
unknown in `docs/UNKNOWNS.md`.

Deliverables:
- `tools/filter_fuzz.py` — deterministic differential filter corpus: 407 generated
  and hand-written expressions plus 13 guest (`@request.auth.id` = NULL) cases.
  Covers NULL/empty operands, relation-path traversal, `@collection`, LIKE
  escaping, date/number functions, malformed syntax, the 3500-byte filter limit
  and the 200-expression limit.
- `tools/sort_fuzz.py` — 165 sort expressions: ordinary fields, relation
  traversal, `@rowid`/`@random`, empty entries, `+`/`-` prefixes, the
  8-expression and 255-byte limits, invalid identifiers.
- `tools/rules_audit.py` — 26 rule cases across guests, owners, team members,
  unrelated users, relation traversal (`team.members ?= @request.auth.id`),
  `@collection` macros, `@request.auth.<field>`, date macros, superuser bypass
  and invalid-rule validation.
- `tools/load_wal.py` — 8 workers × N mirrored list/create/update/delete
  operations against both binaries, a second SQLite connection per install doing
  write transactions and `wal_checkpoint`, plus `journal_mode` and
  `integrity_check` verification.
- `tools/gate_m7.sh` — wraps all four tools and the full `tools/gate_m3.sh`.

Fixes found by the M7 tools:
- `geoDistance(...)` failed on the bundled SQLite (no math functions) and bound
  its four arguments once instead of the six references in the expression.
- Whitespace-only filters returned 200 instead of the oracle's 400.
- The filter-length (3500 bytes), expression-count (200), sort-count (8) and
  sort-field-length (255) limits were missing.
- `LIKE`/`~` operands were not cast to strings before `%...%` wrapping, changing
  matches for numeric/boolean operands.
- A missing `@request.auth.*` resolved to a bound NULL parameter instead of the
  `NULL` identifier; combined with the synthetic left joins used for relation
  traversal, this made `team.members ?= @request.auth.id` reject records whose
  relation target was empty.
- `null`/`''` operands on either side of `=`/`!=` now follow the oracle's
  `resolveEqualExpr` fallback branches, including parameter duplication for
  positional placeholders.
- Restoring a backup whose default `users` collection had been renamed failed
  with `UNIQUE constraint failed: _collections.id`: the seed step matched system
  collections by `name` only and re-inserted `users` with the retained
  `_pb_users_auth_` id. Seeding now treats the id as the identity (and still
  skips an existing name), and `harness/scenarios/m5b-restore-renamed-users.json`
  covers rename → backup → restore end-to-end.

**Gate (passed):** `tools/gate_m7.sh` — filter fuzz 420/420, sort fuzz 165/165,
rules audit 26/26, load/WAL test (606 requests, 0 errors, identical final state,
`wal` + `integrity_check=ok`), full `gate_m3.sh`, and `cargo test`.

## M8 — v0.40.6 → v0.42.3 upgrade  ✅ done

Baseline moved from the last GitHub release (v0.40.6, commit `9d281cca`) to the
current release on the new host (v0.42.3, commit `c5003ce6`). The upgrade is a
behaviour delta port, not a rewrite: 54 routes, 8 migrations, the fresh
`data.db` schema, the `_params.settings` seed and the system collections are
unchanged, so existing `pb_data` directories remain drop-in compatible.

Ported production changes:

1. **Global unknown-token rejection** (`apis/middlewares.go`, `apis/base.go`).
   A non-empty `Authorization` header that does not resolve to an auth record now
   returns `401 {"data":{},"message":"Missing or invalid authentication.","status":401}`
   on every route, including `/api/health`, record CRUD, batch, realtime,
   `oauth2-redirect`, `/` and `/_/`. Routes that bind their own auth middleware
   (`settings`, `collections` management, `backups` except `GET /api/backups/{key}`,
   `logs`, `crons`, `sql`, `files/token`, and the record-auth
   `auth-refresh`/`request-email-change`/`impersonate` handlers) keep their specific
   `"The request requires valid record authorization token."` message, because the
   oracle's `rejectUnknownToken` runs at priority `9999` (after route middleware).
   CORS preflight and the `/_` → `/_/` redirect are exempt. The activity log
   records `details: "unknown authorization token"`.
2. **Realtime OAuth2 IP fallback** (`apis/realtime.go`,
   `apis/record_auth_with_oauth2_redirect.go`). The subscription-time IP equality
   check was removed. The first `@oauth2` subscription stores its IP; the redirect
   handler accepts either the connection IP or that subscription IP.
3. **Logs cleanup** (`core/base.go`, `core/log_query.go`). `__pbLogsCleanup__`
   counts rows before/after the delete, accumulates deletions, runs `VACUUM` on
   `auxiliary.db` once 50 000 rows have been deleted, then forces
   `PRAGMA wal_checkpoint(TRUNCATE)`.
4. **Activity logger** (`apis/middlewares.go`). `SkipSuccessActivityLog` now
   applies to `2xx`/`3xx` states (not only `is_success()`), and the benign
   disconnect errors (`broken pipe`, `client disconnected`, HTTP/2 stream closed)
   are documented as INFO-level signals.
5. **File serving** (`apis/file.go`, `tools/filesystem/filesystem.go`).
   `image/jxl` and the other inline types are served with
   `Content-Disposition: inline`; `?download=<truthy>` forces `attachment`.
   Thumbnails refuse source images above `PB_THUMBS_MAX_SOURCE_PIXELS`
   (default `100 << 20`, was `250 << 20`).
6. **Admin UI and typings**. `ui/` regenerated from the v0.42.3 `ui/dist`
   (94 → 97 files) and `crates/pb-core/assets/types.d.ts` replaced with the
   v0.42.3 fresh-install file (803 467 bytes).

Verification also caught a pre-existing regression from the collection-cache
optimization: `@collection.<name>.<field>` rules failed for base collections
without a relation field (`unknown collection`). Filter building now always
loads the (per-connection cached) collection metadata, with a regression test.
The live unknown-token probe additionally aligned three responses that the
scenario harness did not cover: `POST /api/files/token` now uses the route's
`RequireAuth` message, an empty bad-request message falls back to
`Something went wrong while processing your request.`, and `GET /_` returns
Go's `http.Redirect` HTML body instead of an empty 307 body.

A live realtime probe then caught that the broker stripped the `?options=…`
suffix from event names. The official SDK registers its SSE listener under the
raw subscription string (it sends `?options={}` whenever the caller passes an
options object), so no record event ever reached the app. Events now use the
raw topic, and subscription options drive the rule check, `filter`, `fields`
and `expand` exactly like v0.42.3.

The S3 multipart check, SMTP/sendmail fixes, `Event.Extra` and
`StartBannerFunc` remained out of scope at M8 (`docs/UNKNOWNS.md`); the new
`update` host is implemented in M9.

## M9 — v0.42.3 → v0.43.0 upgrade  ✅ done

Baseline moved to v0.43.0 (commit `928fa9bc`). The port's own version is now
`0.2.0` (`PB_RS_VERSION`), while `pocketbase --version` continues to report the
PocketBase compatibility version `0.43.0`.

Ported production changes:

1. **OAuth2 redirect refactor** (`apis/record_auth_with_oauth2_redirect.go`,
   `apis/internal/systemui`). Failure/success/confirmation responses are now
   server-rendered HTML instead of SPA redirects. When the IP that started the
   OAuth2 flow differs from the IP that completed it, the user gets a
   confirmation page instead of an error. The page posts to the new
   `POST /api/oauth2-redirect/confirm`, which supports cancel, confirmation,
   Apple display-name storage and an internal `3 requests / 180 seconds`
   limiter keyed by `@pb_oauth2_confirm_<state>`.
2. **Realtime client store** (`apis/realtime.go`). The v0.42.3
   `@oauth2` subscription-IP fallback was replaced by a client-scoped store;
   pending redirect data and its confirmation key live on the realtime client.
   `set_subscriptions` no longer needs the request IP.
3. **Admin UI and typings**. `ui/` regenerated from v0.43.0 `ui/dist`
   (97 → 95 files; the standalone OAuth2 failure/success pages were removed).
   `crates/pb-core/assets/types.d.ts` and `spec/system/jsvm-types.d.ts` were
   replaced with the v0.43.0 fresh-install file (807,096 bytes).
4. **Spec regeneration**. `spec/routes-full.tsv` and
   `spec/routes-verified.tsv` now contain 55 routes (the new confirm route) and
   `spec/raw/ui-manifest.txt` contains 95 paths. The schema, migration chain,
   settings seed and system collections are unchanged from v0.42.3.
5. **`update` command**. `pocketbase update [--backup=true|false]` now fetches
   `pocketbase-rs_<version>_<os>_<arch>.zip` from `HilmiZul/pb-rs`, compares
   `PB_RS_VERSION` with the latest release tag, safely extracts the archive,
   replaces the executable (with a revert on failure), warns in Docker/NixOS,
   and creates `pb_data/backups/@update_<tag>.zip` by default.
6. **Release plumbing**. The release workflow passes the computed version as
   `PB_RS_VERSION`; `compute-version.sh` treats the workspace version as a
   release floor so a deliberate `0.2.0` bump is not downgraded to `0.1.4`.

The v0.43.0 JOIN-alias delimiter change does not require a port change: this
port already uses numeric alias offsets (`__pb_rel<n>`, `__pb_je<n>`) rather
than concatenated collection/field names, so the collision the upstream change
addresses cannot occur.

The new JSVM `TimeoutContext` / `$app.withContext(ctx)` APIs and the
`Unwrap()` builder helper remain unimplemented (documented gap). The OAuth2
provider/auth-methods metadata gap from D19 is unchanged.

**Verification:** `cargo test --workspace`; `harness/scenarios/m5-oauth2-redirect.json`
now covers the confirm route and diffs 6/6 responses against v0.43.0; a manual
SSE probe verified the confirmation page bytes, success/cancel SSE payloads and
the 3/180 rate-limit boundary against both binaries.

## M10 — v0.43.0 → v0.43.1 upgrade  ✅ done

Baseline moved to v0.43.1 (commit `8e44a213`, fetched from the new
`ganigeorgiev.com/git/pocketbase/pocketbase` host; the GitHub mirror stopped at
v0.40.6). The port's own version is now `0.2.1`, while
`pocketbase --version` reports the PocketBase compatibility version `0.43.1`.

Ported production changes:

1. **Hidden relation expand restriction** (`apis/record_helpers.go`,
   `core/record_query_expand.go`). Since v0.43.1 the oracle's `expandFetch`
   aborts an expand path when the relation field is `hidden` and the request is
   not from a superuser. The port now mirrors that in
   `crates/pb-api/src/records.rs::expand_records`: hidden paths are skipped,
   nested failures abort the whole parent path, and the `expand` key is only
   emitted when at least one path succeeded. A successful path with no relation
   values still emits `expand: {}`, matching the oracle. This also fixed the
   pre-existing `expand=<unknown field>` divergence (the port used to emit
   `expand: {}`, the oracle omits the key).
2. **Admin UI**. `ui/` regenerated from v0.43.1 `ui/dist`: only
   `index.html` and five hashed chunks changed (the logs “Load more” overlap and
   chart axis width fixes, plus the rehashed confirm/installer pages). The UI
   tree is still 95 files and `spec/raw/ui-manifest.txt` was regenerated.
3. **No schema/output delta**. Fresh v0.43.0 and v0.43.1 installs produce an
   identical schema, migration chain, settings seed, system collections and
   `types.d.ts` (807,096 bytes), so `crates/pb-core/assets` and the migration
   seeds need no changes. Route tables are unchanged.
4. **Dependency bumps**. Upstream bumped `modernc.org/sqlite` and
   `golang.org/x/*`; these are Go-only and have no Rust counterpart in this
   port.

The v0.43.1 change to back-relation (`_via_`) hidden inheritance does not affect
the port because indirect/back-relation expand remains unimplemented (a
pre-existing gap, tracked in `docs/UNKNOWNS.md`). Direct and nested direct
relation expands are covered by the new `m3k-expand-hidden` scenario.

**Verification:** `cargo test --workspace --locked`; `tools/gate_m1.sh`,
`tools/gate_m2.sh`, `tools/gate_m3.sh`, `tools/gate_m6.sh` and
`tools/gate_m7.sh` against the v0.43.1 oracle; `m3k-expand-hidden` diffs
14/14 responses (guest/superuser direct, mixed and nested hidden expands); the
admin UI mirror was byte-compared against the v0.43.1 oracle. The `update`
subcommand was exercised end-to-end on darwin/arm64: a temporary `0.1.4` build
downloaded pb-rs `v0.2.0`, replaced the executable with executable permissions
intact, created the `@update_v0.2.0.zip` backup, and reported “already latest”
on the next run.

## M11 — v0.43.1 → v0.43.3 upgrade  ✅ done

Baseline moved through v0.43.2 to v0.43.3 (commit `4149fda8`), skipping the
v0.43.2 multi-file-field regression fixed in v0.43.3. The port's own version is
now `0.2.2`, while `pocketbase --version` reports the PocketBase compatibility
version `0.43.3`.

Ported production changes:

1. **File upload hardening (`#8384`, v0.43.2/v0.43.3)**. New shared
   `validate_new_record_id_for_files` (`pb-core::record_upsert`) mirrors
   `FileField.validateRecordForFilesOP`: non-empty text id, plain-text
   validation and an existence check that returns
   `validation_invalid_or_existing_id` / `The model id is invalid or already
   exists.` before any file write. Multipart create validates the submitted (or
   generated) id before storing uploads; update/create writes go through an RAII
   `UploadedFilesGuard` that removes files (and the now-empty record directory
   on create) when a later rule, hook or validation step fails. Old-file cleanup
   skips empty/path-like names and removes the matching `thumbs_<name>/`
   directory; empty-dir cleanup only treats a successful empty listing as
   empty. The v0.43.3 regression fix is preserved: a new record may upload
   multiple file fields (and multiple files per field) in one request.
2. **`__pbDBOptimize__` cron**. Schedule is now `0 */12 * * *`; the job runs
   `wal_checkpoint(TRUNCATE)` and `PRAGMA optimize=0x1fffe` on both the main and
   auxiliary databases, logging a warning on optimize failure.
3. **Realtime hidden-field filter for superusers**. Superuser subscriptions may
   target hidden fields in their `filter` option (the filter context is built
   with hidden fields included for superusers); non-superuser filters still
   cannot resolve hidden columns.
4. **`Record.GetUnsavedFiles` typings/JSVM behavior**. Upstream now always
   returns an initialized slice. The regenerated `types.d.ts` is shipped
   verbatim, but `getUnsavedFiles` remains outside the port's rquickjs hook
   surface (D23); there is no Rust return value to normalize.
5. **Admin UI and typings**. `ui/` regenerated from v0.43.3 `ui/dist`: 95 files,
   `index.html` plus the `index` and `pageConfirm*`/`pageInstaller` hashed chunks
   changed; `spec/raw/ui-manifest.txt` was regenerated.
   `crates/pb-core/assets/types.d.ts` and `spec/system/jsvm-types.d.ts` are
   the v0.43.3 generated typings (807,171 bytes).
6. **No schema/route/settings delta**. Fresh installs still produce the same
   schema, migration chain, collections and settings seed. Upstream dependency
   bumps are Go-only.

**Verification:** `cargo test --workspace --locked`; new unit tests in
`crates/pb-api/src/records.rs` (hidden-field realtime filter, upload guard,
path/thumbs deletion guards, new-id validation) and `crates/pb-api/src/crons.rs`
(schedule and optimize mask); integration test
`crates/pb-api/tests/uploads.rs` (multi-file-field create, duplicate-id and
traversal rejection, failed create/update cleanup, old-file/thumbs deletion);
`tools/gate_m1.sh`, `tools/gate_m2.sh`, `tools/gate_m3.sh`, `tools/gate_m6.sh`
and `tools/gate_m7.sh` against the v0.43.3 oracle; admin UI tree and generated
`types.d.ts` byte-compared against the v0.43.3 oracle.

## M12 — v0.43.3 → v0.44.0 upgrade  ✅ done

Baseline moved to v0.44.0 (commit `150266e5`). The port's own version is now
`0.2.4`, while `pocketbase --version` reports the PocketBase compatibility
version `0.44.0`.

Ported production changes:

1. **`tokenKeyChanged` auth record prop**. `FieldNameTokenKeyChanged` is added
   to the reserved auth keys and the auth collection minimum-field check now
   validates `tokenKey` before `password`. `PublicExport` on auth records emits
   `tokenKeyChanged: true` when the record is not new and its token key differs
   from `originalData.tokenKey`, honoring a custom field visibility override
   (hidden only when explicitly hidden). `RecordModel` keeps
   `original_token_key` across saves so subsequent updates keep detecting the
   change.
2. **Auth record password/verified-upgrade semantics**. `SetRandomPassword`
   now returns the generated plain value and `validate_password` compares
   against the current hash (Go `GetRaw` parity). Upgrading a record to verified
   deletes its `_externalAuths` links and refreshes the token key only when such
   links existed, before token-key/cross-id checks.
3. **Inflector + JSVM `$inflector`**. Added Go-compatible `Slugify` (delimiter
   aware) and `Singularize` to the port's inflector module. The JSVM registers
   `$inflector.ucFirst`, `sentenize`, `snakecase`, `camelize`, `slugify` and
   `singularize` in both migration and hook runtimes.
4. **OAuth2 v0.44.0 flow**. Providers without an explicit username mapping now
   slugify the display name (`toUsername`) and fall back to empty on invalid or
   duplicate usernames. The full generic flow is implemented in
   `auth_with_oauth2`: provider/config validation, token + userinfo fetch,
   `meta`/expiry formatting (milliseconds), create/update/link in a transaction
   with `createData`, email/verified handling, pre-hijack password reset and
   external-auth cleanup, Apple redirect-name consumption and deferred
   after-create/update hooks + realtime broadcasts (error hooks on rollback or
   failed commit). `Sec-Fetch-Site` marks `@oauth2` realtime clients to require
   confirmation; `oauth2-redirect` also confirms on connection-IP mismatch. The
   confirm/failure/success system UI pages were updated to the v0.44.0
   templates byte-for-byte. File-field avatar download and non-implemented
   OAuth2 hooks/providers are documented gaps (D24, UNKNOWNS #3/#14).
5. **Admin UI and typings**. `ui/` was replaced from v0.44.0 `ui/dist` (95
   files; `index.html`, `index`/CSS, `docs*` and confirm/installer chunks
   changed) and `spec/raw/ui-manifest.txt` regenerated. `types.d.ts` (port
   assets and `spec/system`) is the v0.44.0 generated file (807,663 bytes).
6. **No schema/route/settings delta**. Fresh installs still produce the same
   schema, migration chain, collections and settings seed.

**Verification:** `cargo test --workspace --locked`; unit tests for collection
validation/order, `tokenKeyChanged`, inflector Go parity, JSVM `$inflector`,
OAuth2 confirm/system UI byte output, realtime marker and password semantics;
integration test `crates/pb-api/tests/oauth2.rs` with a mock token/userinfo
server (username normalization/fallback, createData precedence, 403/400 errors,
file-avatar skip, pre-hijack/verified-upgrade cleanup, rollback, broadcasts,
`Sec-Fetch-Site` marker and host/IP confirmation branches);
`tools/gate_m1.sh`, `tools/gate_m2.sh`, `tools/gate_m3.sh`, `tools/gate_m6.sh`
and `tools/gate_m7.sh` against the v0.44.0 oracle; admin UI tree and generated
`types.d.ts` byte-compared against the v0.44.0 oracle. The M7 load/WAL gate
retains the stock-SQLite external concurrent writer on both installs.
