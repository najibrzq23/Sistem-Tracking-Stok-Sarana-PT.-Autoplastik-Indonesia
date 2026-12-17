# AGENTS.md

FastAPI + single-page HTML app for tracking returnable sarana (boxes/trolleys) between PT Autoplastik Indonesia, L2 vendors, and customers. PostgreSQL is the production store; SQLite is only a local fallback. User-facing text, API messages, and docs are Indonesian.

## Layout
- `main.py` — all routes, session/auth middleware, scan state machine, unloading, Sheets endpoints.
- `database.py` — engine/session, SQLAlchemy models, `init_db()` bootstrap + additive migrations, `lock_writes()`, WIB `now()`.
- `sync_sheets.py` — optional Apps Script snapshot import and persistent `SyncJob` mirror queue (`SHEETS_MODE=off|mirror`).
- `migrate_to_supabase.py` — one-time CSV importer/verifier for the Supabase cutover; reads `SUPABASE_DATABASE_URL` or `.env.migration`.
- `index.html` — entire UI and inline JS; no bundler/build step. Tailwind, QR, and PDF libraries load from CDNs.
- `static/` — PWA manifest/icons, mounted at `/static`.

## Run and verify
- Python 3.12 is required (`.python-version`). On this machine `python` is 3.14; use `py -3.12`.
- `py -3.12 -m pip install -r requirements.txt`
- Copy `.env.example` to `.env`. Set `INITIAL_ADMIN_USERNAME` (`[A-Za-z0-9_.-]{3,50}`), `INITIAL_ADMIN_PASSWORD` (8–256 chars), and `SESSION_SECRET` (≥32 chars). The admin is created only when `users` is empty; changing these env values later does not reset an existing account.
- `py -3.12 -m uvicorn main:app --reload` → UI `/`, health `/api/health`. Swagger/ReDoc are disabled.
- Offline/trial: `$env:LOCAL_TRIAL='1'; py -3.12 -m uvicorn main:app --reload` after creating `.env.local`. This uses `trial_local.db` and blanks all Sheets settings. `LOCAL_TRIAL` is read before dotenv, so putting it in `.env` has no effect.
- `PANDUAN_UPDATE.md` now uses `py -3.12 -m uvicorn main:app --reload`; `run_local.py` does not exist.
- Regression tests: `py -3.12 -m unittest discover -s tests -v`. CI in `.github/workflows/ci.yml` runs `compileall` plus those tests. There is no linter or formatter config; `HASIL_UJI.md` is historical. Minimum check also includes a manual `/api/health` + login + scan smoke test.
- `index.html` is read from disk on every `/` request, so frontend edits need only a browser reload; backend edits need a server restart.
- Deployment: follow `PANDUAN_VERCEL.md`; `MIGRASI_SUPABASE.md` is only for legacy CSV import. Keep `main.py` at the repo root, Vercel preset FastAPI, Python 3.12. Env changes require a redeploy.
- Supabase is the production store. For a fresh setup, `init_db()` creates every table and the initial admin automatically; CSV migration is not required. Use the direct connection for a one-time legacy import when available, and the transaction pooler for Vercel runtime.

## Runtime facts
- Empty `DATABASE_URL` → local SQLite `tracking_stok.db`. On Vercel (`VERCEL` set), startup raises unless `DATABASE_URL` is PostgreSQL and `SESSION_SECRET` is ≥32 chars. `postgres://` is rewritten to `postgresql+psycopg://`. Production uses Supabase; Vercel should use the transaction pooler URL.
- `SHEETS_MODE` defaults to `off`. `SHEETS_MODE=mirror` plus `APPS_SCRIPT_URL`/`SYNC_API_KEY` enables optional Sheets mirroring. `/api/sync` requires `ALLOW_SHEETS_IMPORT=1` and is not the migration path.
- Most env vars are read at import/startup; restart after editing `.env`. If `SESSION_SECRET` is omitted locally, a random secret is generated each restart, invalidating sessions and unloading-preview tokens.
- Startup runs `init_db()`: `create_all`, `migrate_tracking_v2()`, then admin bootstrap. There is no Alembic. If you add/change a column on an existing table, also add it to `migrate_tracking_v2()` or deployed databases will not get it.
- All writes call `lock_writes()` inside `with SessionLocal()` before read-modify-write (`pg_advisory_xact_lock(530051)` on Postgres, `BEGIN IMMEDIATE` on SQLite). Follow this for new write endpoints.
- `now()` returns naive Asia/Jakarta (WIB) time. Use it instead of `datetime.utcnow()`.

## Domain rules
- Statuses: `AT_API`, `IN_TRANSIT_OUT`, `AT_VENDOR`, `IN_TRANSIT_IN`, `AT_CUSTOMER`, `LOST_IN_TRANSIT`, plus soft-delete `DELETED_NG (reason)`.
- Scan flows: `1 AT_API→IN_TRANSIT_OUT`, `2 IN_TRANSIT_OUT→AT_VENDOR`, `3 AT_VENDOR→IN_TRANSIT_IN`, `4 IN_TRANSIT_IN→AT_API`, `5 AT_API→AT_CUSTOMER`, `6 AT_CUSTOMER→AT_API`. Scan 1 needs an existing vendor; scan 5 needs an active customer. Admin may recover `LOST_IN_TRANSIT` via scan 2/4 for vendor-side units (`Vendor` set) and scan 6 for customer-side units (`Customer` set). Customer-lost units are rejected for scan 4.
- `API_Received_At` diisi saat unit masuk `AT_API` (scan 4/6) dan saat add-batch. Startup `init_db()` juga membackfill nilai null dari log `TAMBAH STOK`, `In Truck → PT API In`, atau `Customer → PT API In`.
- Active stock and dashboard exclude `DELETED_NG`; NG is a soft delete, never a row delete. Adding a new status means updating scan targets, dashboard mapping, the `sync_sheets` allowlist, and frontend labels.
- `record_status_change()` is the canonical helper for a status transition: it writes `LogScan` and calls `enqueue()` in the same transaction. `enqueue()` is a no-op when Sheets is off; call it before commit and never split stock/log writes.
- Unloading: the first scan 2 opens a `kind='vendor'` `UnloadingGroup` snapshot for that actor + vendor + part; finishing marks snapshot units still in `IN_TRANSIT_OUT` as `LOST_IN_TRANSIT`. The first scan 4 opens a separate `kind='api'` group and finishing marks snapshot units still in `IN_TRANSIT_IN` as `LOST_IN_TRANSIT`. The first scan 6 opens a `kind='customer'` group for that actor + customer + part and finishing marks snapshot units still in `AT_CUSTOMER` as `LOST_IN_TRANSIT`. `UnloadingGroup` stores the partner in `vendor` for vendor/API groups and in `customer` for customer groups. All three finish requests are bound to an HMAC preview token.
- UI station tabs are ordered **PT API ↔ Vendor**, **Station Vendor**, **PT API ↔ Customer**; the customer unloading button appears only on `customer_in`. Account actions use `btn btn-sm btn-outline` / `btn-danger-outline`.
- `add-batch` creates `PREFIX-001` IDs, continues from the highest numeric suffix, max 500 per call; prefix is uppercase `[A-Z0-9][A-Z0-9_-]{0,49}`.

## API and auth
- Request bodies are form-encoded (`Form(...)`), not JSON. Every non-GET `/api/*` request must send `X-Requested-With: XMLHttpRequest` (including login).
- Session auth is required for every `/api/*` except `/api/login` and `/api/health`. Roles: `admin`, `member`, `guest`. Admin-only prefixes: `/api/admin/users`, `/api/admin/sarana/`, `/api/sync`. Operator-only: `/api/scan`, `/api/finish-vendor-unloading`, `/api/finish-api-unloading`, `/api/finish-customer-unloading`, `/api/unloading/preview`, `/api/sheets/drain`.
- `member` scan permissions are a subset of flows 1–6 and may not mix vendor flows (2,3) with PT API flows (1,4,5,6). `vendor_scope` is stored but currently unused.
- Passwords use `hash_password()` for login and an additional `User.password_view` encrypted copy for the admin-only account list. The view key is derived from `SESSION_SECRET`; never expose it in `public_user()` or non-admin endpoints. Existing accounts show “Belum tersedia” until reset because the old hash cannot be reversed. Minimum password length is 8.
- `index.html` wraps `window.fetch` globally to add the CSRF header, `credentials`, `cache: no-store`, and 401 login handling. Use `fetch`/`trackingRequest` for new API calls so this applies; do not add a second HTTP client.
- Inline `onclick` handlers call global functions (`toggleSidebar()`, `openAddStokModal()`, etc.); keep them global rather than moving the script into a module/IIFE.
- Login locks a username after 5 failed attempts for 15 minutes (HTTP 429); a successful login resets it, and password reset clears it.
- `GET /api/admin/sarana/export.xlsx` is admin-only and streams the Master Data workbook built with `openpyxl`; keep `openpyxl` in `requirements.txt`.
- Application errors are `{status:'error', message:'...'}` in Indonesian. FastAPI validation failures use the default 422 `detail` shape instead.
- Server responses escape text with `escaped()` because the frontend renders with `innerHTML`; escape new user-controlled fields and keep user-facing strings Indonesian.

## Sheets integration (optional)
- Sheets is a backup/export mirror, not the source of truth. `PATCH_APPS_SCRIPT.md` is the contract: `/exec` URL, `SYNC_API_KEY` ≥32 in Script Properties, GET `action=snapshot&sync_key=...`, POST JSON with `_sync_key`.
- `SHEETS_MODE=off` (default) makes `configured()` false, `enqueue()` a no-op, hides the frontend sync banner, and prevents polling. Scan, add-batch, delete-NG, and finish-unloading must never require Sheets.
- `SHEETS_MODE=mirror` plus credentials enables the optional mirror. The app expects schema v3: snapshot `tracking_snapshot_v3`; mirror jobs `tracking_v3`; ack `tracking_ack_v3` with matching `request_id` and `confirmed: true`. Anything else leaves the job in `review`.
- `SyncJob` states are `pending` → `sending` → `done`/`review`. `flush_one()` sends one job at a time and refuses to skip a non-pending job. There is no worker/cron; `index.html` polls `/api/sheets/drain` every 3 s while a non-guest is logged in and Sheets is configured.
- `import_data()` is a full replacement of `Sarana` and `LogScan` from the Sheets snapshot. `/api/sync` is disabled unless `ALLOW_SHEETS_IMPORT=1`; use `migrate_to_supabase.py` for the cutover. `AT_CUSTOMER` rows require an existing `CustomerRecord` or sync fails. Logs use the snapshot `Log_ID` when present; otherwise IDs restart at 1 in snapshot order, and the PostgreSQL sequence is advanced past the new maximum.

## Known traps
- `index.html` previously declared `handleAddStokSubmit` and `closeAddStokModal` twice; the stale pair read `#add_vendor` and broke Add Stok. The duplicate is removed and `tests/test_regressions.py` guards against it. The backend accepts only `prefix_id`, `nama_sarana`, `qty`.
- `import_data()` is still a full replacement and `/api/sync` is guarded by `ALLOW_SHEETS_IMPORT=1`. Do not use it for the Supabase cutover; use `migrate_to_supabase.py`.
- `migrate_to_supabase.py --replace --force` must only run on a confirmed empty/fresh Supabase target or after a backup. It deletes only tables whose CSVs are included.
- Keep `main.py` at the repo root; Vercel's FastAPI preset and `vercel.json` depend on it.
