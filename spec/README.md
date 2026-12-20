# spec/

Machine-readable facts recovered from the oracle binary
(`ece57681…4b60`, v0.43.3, commit `4149fda8…`). Regenerate with the scripts in
`tools/`; do not hand-edit.

| File | Contents | Producer |
|---|---|---|
| `routes-full.tsv` | 55 API routes: method, path, handler, middleware chain, bind function, source file | `tools/extract_routes_from_source.py` |
| `routes-verified.tsv` | same routes probed live against the oracle; `exists=NO` means resource-level 404, not a missing route | `tools/verify_routes.py` |
| `schema.sql` | exact DDL of a freshly bootstrapped `data.db` | `sqlite3 .schema` |
| `system/settings.json` | the `_params.settings` seed row (smtp, s3, backups, rate limits, batch, logs, meta) | oracle `data.db` |
| `system/collections.json` | system collections with fields, indexes, rules and options — includes every auth token secret and duration | oracle `data.db` |
| `system/migrations.txt` | the `_migrations` chain a port must replay identically | oracle `data.db` |
| `system/field-types.tsv` | the 14 collection field types | upstream `core/field_*.go` |
| `system/validation-keys.txt` | 104 `validation_*` error keys | upstream `core`, `apis`, `forms` |
| `system/jsvm-types.d.ts` | generated JSVM typings (hook API surface, M6 reference) | oracle `pb_data/types.d.ts` |
| `raw/ui-manifest.txt` | 95 embedded UI paths recovered from the binary's rodata | `tools/extract_ui_manifest.py` |

## Notes

- Route paths use the router's `{param}` / `{path...}` syntax, not OpenAPI braces.
- `ui/` is the mirror of these 95 files fetched from the running oracle; every
  manifest entry is verified present. The v0.43.0 UI dropped the standalone
  OAuth2 redirect failure/success pages (the server now renders them). v0.43.1
  changed only the logs bundle and its hashed chunks: `index` plus the four
  `pageConfirm*`/`pageInstaller` chunks were renamed. v0.43.3 changed only
  `index.html` plus the `index` and `pageConfirm*`/`pageInstaller` chunks (the
  header version label and rehashed installer/confirm pages); the tree is still
  95 files and `spec/raw/ui-manifest.txt` was regenerated.
- `routes-full.tsv` gained `POST /api/oauth2-redirect/confirm` in v0.43.0 and
  is unchanged in v0.43.3. `schema.sql`, `system/settings.json`,
  `system/collections.json` and `system/migrations.txt` are unchanged from
  v0.42.3; they were re-verified against v0.43.3.
- `system/jsvm-types.d.ts` was regenerated from the v0.43.3 fresh install
  (807,171 bytes); the v0.43.3 diff from v0.43.1 is the generated timestamp,
  Go type-alias renaming churn, and an updated `filepath` namespace.
- Token secrets in `system/collections.json` are the **defaults generated for a fresh
  install**, not secrets of any deployed instance.
