# EDL Publisher — release 2.6.0

**Version 2.6.0** (extends 2.5.0; nothing was removed): STIX 2.1 IP indicators from TAXII 2.1 collections. See
*STIX / TAXII sources* and *Release notes 2.6.0*.

**Version 2.5.0** (extends 2.4.0; nothing was removed): DNSBL / RBL providers for IP threat intelligence, with
health checks and withdrawal protection. New providers are disabled until you enable them. See *DNSBL / RBL
providers* and *Release notes 2.5.0*.

**Version 2.4.0** (extends 2.3.1): IP threat intelligence aggregation. Downloadable TXT, CSV and
JSON feeds are collected, de-duplicated and published as IP External Dynamic Lists under `/edl/ip/<list>`. See
*IP threat intelligence* and *Release notes 2.4.0*.

**Version 2.3.1** adds one optional safety field, `max_removals` (see *Release notes 2.3.1*).

**Version 2.3.0** (extends 2.2.0; nothing was removed): chunked, resumable sync sessions for very large data sets
(`/v1/lists/{name}/sync/sessions`), an optional `reclassify` flag on the sync API with persisted, resumable
reclassification jobs, a background engine that keeps taking batches while classification work remains, and
backlog / progress information in the admin interface. See *Chunked sync*, *Reclassification through sync*,
*Background engine* and *Release notes 2.3.0*.

**Version 2.2.0** (extends 2.1.1; nothing was removed): wildcard entries can be approved by classifying their
apex domain (`apex-classification`, labelled *Classify Apex Domain*); importers can reconcile a whole data set
with `POST /v1/lists/{name}/sync` (idempotent, multi-source ownership, dry run); approved wildcards suppress the
subdomain entries they cover without deleting them; domain roots are stored and published with a trailing slash
(`example.com/`); and the admin interface shows wildcard outcomes, sync history and entry details. See
*Release notes 2.2.0* and *Upgrading from v2.1.1*.

Earlier: 2.1.1 enforced wildcard exclusion independently of Panorama, rejected over-long URLs/sources with 422 and
bounded the rate-limiter memory.

FastAPI + Postgres service that accepts URLs from approved hosts, de-duplicates them, drops
entries shadowed by a wildcard, excludes anything Panorama categorises as high risk, and
publishes a Palo Alto External Dynamic List (type: URL List). Everything operational is
managed from an admin Settings interface, with a matching admin API.

## Run

    cp .env.example .env     # set POSTGRES_PASSWORD, API_KEY, SECRET_KEY, ENCRYPTION_KEY, ADMIN_PASSWORD
    docker compose up -d --build

Put TLS in front (e.g. Caddy). If you reverse proxy, set `FORWARDED_ALLOW_IPS` to the proxy
address, otherwise every request appears to come from the proxy and host IP checks and rate
limits cannot work.

### Initial configuration

1. Open `https://<host>/admin` and sign in with `ADMIN_USER` / `ADMIN_PASSWORD`.
2. **Panorama Integration**: enter host, port, API key; press **Test connection**. The status
   indicator (top of the sidebar and on the page) shows connected / failed / not configured.
   No Panorama yet? Choose mode `mock` (see below).
3. **URL Classification**: review the high-risk categories (the available list is editable
   to match your Panorama) and the failure / unknown-category behaviour.
4. **EDL Configuration**: name, optional extra endpoint, entry limit, empty-list behaviour.
5. **Allowed hosts** (sidebar): add each submitting system; copy its token (shown once).
6. On PAN-OS: Objects > External Dynamic Lists > *URL List*, source
   `https://<host>/edl/<name>` (or your extra endpoint).

## Admin Settings interface (`/admin/settings`)

Six sections, each saved independently (Save / Cancel), with inline validation, success and
error notices, and a confirmation step for changes that could disrupt firewalls (disabling
publishing, lowering the entry limit, switching off classification, fail-open, changing the
EDL name/endpoint, changing high-risk categories, turning off host authentication ...).

| Section | Settings |
|---|---|
| General | app name, description, timezone, log level, audit logging, audit retention |
| Panorama Integration | mode (live/mock), host, port (443), API key (encrypted, masked, replace/clear), verify TLS, connection timeout, retry count, target, URL lookup command, Test connection |
| URL Classification | enable, cache TTL, failure behaviour (fail-open/closed), available + high-risk categories, reclassification interval, unknown-category behaviour (publish/exclude), **wildcard policy** (*Exclude* / *Classify Apex Domain*; stored values `exclude` / `apex-classification`) |
| EDL Configuration | enable publishing, name, description, additional endpoint (conflict-checked), max entries, empty behaviour (publish-empty / keep-previous / return-error), optional feed basic auth |
| Processing | enable background processing, interval, batch size, concurrency (1-5, default 5), HTTP timeout, retries, retry delay, **sync classification budget**; "Run now" / "Reclassify now" |
| Security and API | host authentication, IP restrictions, token expiry, max submission size, **max sync size**, rate limit, audit API submissions |

Three pages under **Lists** in the sidebar (v2.2.0): **Entries** (search; ownership, classification method/target/categories/time, suppression and the suppressing wildcard, last sync), **Wildcards** (policy, per-wildcard outcome, *Recheck wildcard classifications* button) and **Sync** (each source's last sync time, id, status and counts of added / removed / unchanged / blocked / suppressed / pending / errors, plus previous reports with per-entry detail). None of them shows host tokens or encrypted secrets.

Behaviour notes:

- Settings live in the database (`app_settings`, key/value with type, description, default),
  are cached in memory and the cache is refreshed on every change, no restart needed.
- **Precedence**: database > nothing else. Environment variables only *seed* settings that
  are missing when the app starts; they never overwrite saved values (so upgrades are safe).
- Secrets (Panorama API key, feed password) are encrypted with `ENCRYPTION_KEY`, shown as
  `********`, never logged, never returned by the API, and never written to the audit log.
- Bootstrap values (`DATABASE_URL`, `API_KEY`, `SECRET_KEY`, `ENCRYPTION_KEY`, `ADMIN_*`)
  are environment-only; the page cannot edit its own credentials.
- Changing a Panorama connection setting clears the classification cache; changing
  classification / EDL settings rebuilds the feed; changing high-risk categories re-evaluates
  stored entries.
- **The feed is served from the last good snapshot.** If a rebuild fails, the previous list
  keeps being served. Feed format is plain text, one entry per line.
- With publishing disabled the feed answers `503`, which PAN-OS treats as "keep the list I
  already have".

## Admin API (`/v1/admin`, header `X-API-Key`)

The existing convention is `/v1`, so the admin API is `/v1/admin` rather than `/api/v1/admin`.
Host tokens are **not** accepted here.

| Method | Path | Purpose |
|---|---|---|
| GET | `/v1/admin/settings` | all sections with values, defaults, descriptions (secrets masked) |
| PUT | `/v1/admin/settings` | update any settings: `{"values": {...}, "clear_secrets": [], "confirm": false}` |
| GET / PUT | `/v1/admin/settings/{section}` | one section (`general`, `panorama`, `classification`, `edl`, `processing`, `security`) |
| POST | `/v1/admin/panorama/test-connection` | test saved settings, or unsaved overrides `{"host","port","api_key","verify_tls","connect_timeout","mode"}`; 200 ok / 502 failed |
| GET | `/v1/admin/audit?kind=admin\|api&limit=&offset=` | audit records |
| GET | `/v1/admin/edl` | per list: published vs currently eligible entries, retained / failed-rebuild state |
| GET | `/v1/admin/wildcards?list=&limit=&offset=` | stored wildcards with apex target, result, categories, time, status and how many entries each suppresses; the active policy |
| POST | `/v1/admin/wildcards/recheck` | re-classify wildcards: `{"list": null, "refresh": true}` (apex domains de-duplicated, at most 5 requests in flight, nothing deleted) |
| GET | `/v1/admin/sync/sources` | each importer (list, host, source) and its latest sync outcome and counts |
| GET | `/v1/admin/sync/runs?list=&source=&limit=&offset=` | sync history |
| GET | `/v1/admin/sync/runs/{id}` | one stored sync report, with per-entry detail (capped) |
| GET | `/v1/admin/entries?list=&status=&q=&suppressed=&wildcard=` | entries with owners, classification and suppression details |
| POST | `/v1/admin/entries/enabled` | `{"list","values":[...],"enabled":false}`: keep an entry but never publish it |

`PUT` returns `422 {"detail":{"errors":[...]}}` for invalid values and `409` with
`requires_confirmation` for disruptive changes; repeat with `"confirm": true` to apply.

    curl -X PUT -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \
      -d '{"values":{"max_batch_size":50}}' https://edl.example.net/v1/admin/settings/processing

## Allowed hosts and authentication

Each host has addresses (IPv4/IPv6/CIDR; `0.0.0.0/0` refused), a token (shown once, stored as
a SHA-256 hash, regenerable), permitted lists, an optional expiry, and an enabled switch.
A POST is accepted only with the host's bearer token **and** (if IP restrictions are on) from
one of its addresses. Per-host rate limiting returns `429` with `Retry-After`; oversize
submissions return `413`.

## API

Populate a list (per-host credentials):

    curl -H "Authorization: Bearer $HOST_TOKEN" -H 'Content-Type: application/json' \
      -d '{"urls":["example.com","*.example.com","1.example.com"],"source":"ticket-123"}' \
      https://edl.example.net/v1/lists/default/entries

Per-URL status: `added`, `duplicate`, `blocked`, `pending`, `invalid` (plus `published` /
`shadowed_by`). Errors: `401` bad/expired token, `403` wrong address or list, `413`, `429`.

Reconcile a whole data set from one source (see *Source sync* below):

    curl -H "Authorization: Bearer $HOST_TOKEN" -H 'Content-Type: application/json' \
      -d '{"source":"yaml-import","sync_id":"2026-11-06-001","delete_missing":true,"dry_run":false,
           "entries":["example.com","*.example.com",{"url":"tools.example.net/login","yaml_list":"tools"}]}' \
      https://edl.example.net/v1/lists/default/sync

Management calls (`X-API-Key`): `GET/DELETE /v1/lists/{name}/entries`,
`POST /v1/lists/{name}/recheck`. Feed: `GET /edl/{name}` (ETag / 304 supported). Health:
`GET /healthz`. `GET /v1/lists/{name}/entries` now also returns `enabled`, `suppressed_by`, `classification`
(method, target, result, categories, status, reason, time) and `owners` for each entry (`shadowed_by` is kept).

## Behaviour

- **Normalisation** (server side, authoritative, applied before validation, de-duplication, storage,
  classification, shadowing, sync comparison and feed generation): lowercased; scheme, credentials, port,
  query and fragment removed; domain roots end in a slash (see *URL normalisation*). Only a leading `*.`
  wildcard is accepted, and it must not target a public suffix (see *Public Suffix List* below).
- **De-duplication** on the normalised value, per list.
- **Shadowing / suppression**: an *approved* wildcard suppresses the entries it covers (see *Wildcard
  suppression*); `example.com/` and `*.example.com/` never shadow each other.
- **Classification**: entries are looked up on Panorama, cached for the TTL, and compared with
  the high-risk set. Wildcards are governed by the wildcard policy (see *Wildcard entries*). Statuses: `active`, `blocked`, `pending`
  (fail-closed, held back), `unverified` (fail-open, published, re-checked later). A re-check
  that cannot reach Panorama **never demotes** an entry that was classified earlier: its status
  is kept and a warning is logged, so an outage cannot empty the feed.
- **Background processing** retries pending/unverified entries in batches, runs scheduled
  reclassification, and purges old audit records. With it disabled, nothing runs
  automatically; the "Run now" buttons still work.

## Database migrations

No Alembic. At startup `migrations.run_migrations` runs `create_all` (adds missing tables) and
applies additive `ALTER TABLE ... ADD COLUMN` steps: `allowed_hosts.expires_at` (v2.0.0),
`edl_snapshots.retained`, `edl_snapshots.note` (v2.1.0) and, in v2.2.0, `entries.enabled`, `entries.suppressed_by`,
`entries.class_method`, `entries.class_target`, `entries.class_result`, `entries.class_categories`,
`entries.class_status`, all nullable. v2.2.0 also creates the tables `entry_sources`, `sync_sources` and `sync_runs`
and runs one idempotent data upgrade in a single transaction (see *Upgrading from v2.1.1*). Existing data and existing settings are
preserved; only missing settings are seeded. Secrets stored by v1 (encrypted with a key derived
from `SECRET_KEY`) are still readable and are re-encrypted with `ENCRYPTION_KEY` on first start.
Back up the database before upgrading anyway.

Release 2.4.0 creates eight `intel_*` tables with their indexes and constraints, and changes no
existing table. Three columns (`intel_sources.min_prefix_v4`, `min_prefix_v6`,
`intel_source_runs.indicators_too_broad`) are also listed as additive steps, with a backfill, for databases created
by an earlier build of this feature.

## Environment variables

Required: `API_KEY`, `SECRET_KEY`, `ENCRYPTION_KEY` (at least 16 characters), `ADMIN_PASSWORD`, `DATABASE_URL`
(set by compose). Optional: `ADMIN_USER`, `ADMIN_COOKIE_SECURE`, `FORWARDED_ALLOW_IPS`, `ENCRYPTION_KEY_PREVIOUS` (rotation only).
First-start seed values for editable settings are listed in `.env.example`
(old names such as `BLOCKED_CATEGORIES` and `CATEGORY_CHECK_ENABLED` still work as seeds).

### Docker secrets

Any of `API_KEY`, `SECRET_KEY`, `ENCRYPTION_KEY`, `ENCRYPTION_KEY_PREVIOUS`, `ADMIN_PASSWORD`, `DATABASE_URL`,
`PANORAMA_API_KEY`, `EDL_PASSWORD` may be given as `<NAME>_FILE=/run/secrets/<file>`:

    services:
      app:
        environment:
          ENCRYPTION_KEY_FILE: /run/secrets/edl_encryption_key
        secrets: [edl_encryption_key]
    secrets:
      edl_encryption_key:
        file: ./secrets/encryption_key

## Public Suffix List

Wildcards are validated against the [Public Suffix List](https://publicsuffix.org) using the
maintained `publicsuffixlist` package, which ships a dated snapshot (nothing is downloaded at
runtime). A wildcard whose base is itself a public suffix is rejected with status `invalid`:

| Rejected | Accepted |
|---|---|
| `*.com`, `*.net`, `*.co.uk`, `*.com.au`, `*.github.io`, `*.internal` | `*.example.com`, `*.example.com.au`, `*.sub.example.com` |

Both the ICANN and the private sections of the list count (a wildcard over `github.io` or
`blogspot.com` would cover thousands of unrelated owners), and unlisted top-level names are
treated as suffixes, as the PSL specifies. Non-wildcard entries are not restricted. The list is
refreshed by upgrading the package (`pip install -U publicsuffixlist` / rebuild the image);
`app.psl.version()` reports the snapshot in use.

Shadowing is unchanged: `1.example.com` and `*.sub.example.com` are shadowed by
`*.example.com`; `example.com` is not; `a.example.com` and `b.example.com` do not shadow each
other. Entries already stored by an older version that wildcard a public suffix (e.g. `*.com`)
are kept in the database but set to `blocked` at startup, so they are never published and cannot
shadow other entries.

## Wildcard entries and classification: limitations

Panorama categorises **individual URLs**. It cannot answer "is everything under
`*.example.com` safe?". The category of `example.com` says nothing reliable about
`a.example.com`, `mail.example.com`, or a subdomain created tomorrow. The app therefore never
treats an apex classification as proof about subdomains.

Setting *URL Classification > Wildcard entries* (`wildcard_classification_policy`):

| Policy (UI label) | Stored value | Behaviour |
|---|---|---|
| **Exclude** (**default for new installs**) | `exclude` | Wildcard entries are kept but never published. They are stored as `blocked` with the reason "wildcard excluded by policy" (classification status `excluded`); no Panorama lookup is made for them. |
| **Classify Apex Domain** | `apex-classification` | The wildcard is reduced to its apex (`*.example.com/` -> `example.com`, `*.sub.example.com/` -> `sub.example.com`), which is submitted to Panorama. **The literal wildcard is never submitted.** Clean and not high-risk -> approved (published, and it then suppresses the subdomains it covers). High-risk category -> blocked. Panorama unavailable, timing out, returning an unparseable answer or an *unknown* category -> **pending** (not published) whatever the failure and unknown-category settings say: an inconclusive result is never approval. |

An existing installation keeps the policy it has stored; only a missing setting is seeded with `exclude`.

**Apex classification is an explicit policy decision, not evidence.** Classifying `example.com` does **not**
prove that every subdomain is safe: Panorama categorises individual URLs, and `example.com` can be clean
while `a.example.com` hosts malware, or while a subdomain created tomorrow does. Choose *Classify Apex
Domain* only if you accept that risk; every place that shows such a wildcard says its subdomains are not
verified. A wildcard approved on its apex also suppresses (see below) a subdomain entry that was individually
blocked, so the individually blocked subdomain disappears from the feed only because the wildcard already
covers it - it is **not** being protected by that block. Keep that in mind before approving a wildcard whose
subdomains you have reason to distrust.

**Metadata stored on every classified entry** (admin *Entries* page, `GET /v1/lists/{name}/entries`,
`GET /v1/admin/entries`): the original entry (for a wildcard, the wildcard itself), `class_target` (what was
actually submitted - the apex), `class_method` (`url` or `wildcard_apex`), `class_result`
(`clean` / `blocked` / `unknown` / `error` / `excluded` / `not_classified`), `class_categories`, `class_status`
(`approved` / `blocked` / `pending` / `excluded` / `unverified`), the reason (`detail`) and the time of the last
attempt (`checked_at`). Wildcards stored by v2.1.1 have no metadata until they are next classified (run
*Recheck wildcard classifications*).

**Efficiency.** Identical apex domains are looked up once (a thousand `*.example.com/...` entries cost one
request), cached answers are reused for the cache TTL (including answers cached for the same host by an
ordinary `example.com/` entry), and every lookup goes through the process-wide limit of 5 concurrent
Panorama requests.

**Changing the policy** takes effect immediately for stored entries and requires confirmation. Nothing is
deleted: `exclude` -> `apex-classification` releases excluded wildcards to *pending* and the background engine
classifies their apex domains; `apex-classification` -> `exclude` re-statuses published and pending wildcards to
`blocked`/`excluded` and the subdomains they suppressed return to the feed. Wildcards blocked on a high-risk
apex stay blocked until the next recheck. *Wildcards > Recheck wildcard classifications* (or
`POST /v1/admin/wildcards/recheck`) re-evaluates every wildcard, including blocked ones, ignoring the cache. If
Panorama is unreachable during a recheck, wildcards that were already classified keep their status.

**Wildcards and Panorama availability.** Under `apex-classification`, a wildcard needs a successful apex
classification to be published. With classification **disabled**, a wildcard stays *pending* (a warning is
shown on the Overview page); v2.1.1 published it. With policy `exclude` a wildcard is never published, with
classification enabled or not.

## Wildcard suppression

Matching is on whole domain labels: for each entry the matcher looks up its own label suffixes
(`a.b.example.com/` -> `*.b.example.com/`, `*.example.com/`, ...) in the set of approved wildcards, so it is
exact and costs O(entries x labels) - no pairwise comparison, which matters at 60,000 entries.

| Approved wildcard | Suppresses | Does not suppress |
|---|---|---|
| `*.example.com/` | `www.example.com/`, `mail.example.com/`, `a.b.example.com/`, `www.example.com/anything` | `example.com/`, `example.com.au/`, `example.com.evil.net/`, `notexample.com/` |
| `*.sub.example.com/` | `www.sub.example.com/` | `www.example.com/`, `sub.example.com/` |
| `*.example.com/login` | `a.example.com/login` | `a.example.com/other`, `a.example.com/login/` |

- Only **approved** wildcards suppress. A pending, failed, excluded, blocked or disabled wildcard does not.
- Suppression is within one list.
- A suppressed row is **never deleted**. It keeps its owners and records the wildcard in `suppressed_by`
  (shown in the admin UI and API). When the wildcard is removed, blocked, disabled or goes back to pending, the
  row is released automatically and published again **subject to its own classification**.

## URL normalisation

| Input | Canonical value |
|---|---|
| `example.com`, `https://example.com`, `http://example.com`, `example.com/` | `example.com/` |
| `www.example.com` | `www.example.com/` |
| `*.example.com` | `*.example.com/` |
| `example.com/login` | `example.com/login` |
| `example.com/login/` | `example.com/login/` |
| `https://Example.com/login?next=/x#top` | `example.com/login` |

Domain roots always get the slash; path-specific entries are **not** given one, and an existing trailing slash
on a path is kept, so `example.com/login` and `example.com/login/` are different entries (they are not treated
as identical automatically). Query strings and fragments are still stripped, as before, so
`example.com/a?x=1` and `example.com/a` are the same entry. Panorama is asked about the host
(`example.com`) or the path (`example.com/login/`), never about the slash-only form of a root.

## Source sync (`POST /v1/lists/{name}/sync`)

The importer describes the **desired state** of one *source*; the server computes the changes. A source is the
pair (authenticated host, `source` string); ownership, removals and history are per source.

    {"source": "yaml-import", "sync_id": "2026-11-06-001", "delete_missing": true, "dry_run": false,
     "entries": ["example.com", {"url": "*.example.com", "yaml_list": "partners"}]}

| Field | Meaning |
|---|---|
| `source` | 1-100 characters; `host:source` must fit 128 characters. |
| `sync_id` | 1-128 characters `[A-Za-z0-9._:@/+=-]`, unique per run. A repeated, already-applied `sync_id` returns the stored report (`"duplicate": true`) and does nothing; the same id with different content is `409`. |
| `entries` | strings, or `{"url", "yaml_list"}` (the importer's list name, tracked per entry). At most `max_sync_size`. |
| `delete_missing` | remove entries this source owns that are no longer listed. Default `false`: nothing is ever removed. |
| `confirm_empty` | required, with `delete_missing`, when `entries` is empty. |
| `max_removals` | optional integer >= 0 (2.3.1). A server-side ceiling on how many entries this commit may remove from this source. See *Removal limit* below. Ignored without `delete_missing`; not part of the `sync_id` fingerprint. |
| `dry_run` | validate and report; **no** database, feed, audit or Panorama activity. |
| `verbose` | include unchanged entries in the per-entry detail. |

Authentication is the host's bearer token plus its list permission and IP restriction, exactly as for
`/entries` (the management API key is not accepted). Pipeline: authenticate -> authorise list -> validate and
normalise -> identify owned entries -> compute add / remove / unchanged -> find entries needing
(re)classification -> classify (cache first, bounded live lookups) -> apex classification of wildcards ->
suppression -> one transaction that writes entries and ownership, recomputes suppression, replaces the feed
snapshot, records the run and the audit trail -> report. A failure at any stage rolls the whole thing back;
the database and the published feed are exactly as before.

**Safety rules (enforced, tested):**

- Only entries owned by *this host and source* are ever removed, and only with `delete_missing=true`. Entries
  of other sources or hosts and entries from `POST .../entries` (owners of kind `api`) are never removed by a
  sync; a sync adds itself as an additional owner, and an entry is deleted only when its **last** owner lets go.
- `delete_missing` with any **invalid** entry in the request is refused (`422`, nothing changed): a damaged
  import never deletes. Without `delete_missing`, invalid entries are reported and the valid ones applied.
- An empty `entries` with `delete_missing` needs `confirm_empty=true`.
- **Removal limit (`max_removals`, 2.3.1).** The limit is checked twice by the server: once on the plan made before
  classification (a cheap early refusal) and once, authoritatively, on a plan re-read inside the apply transaction
  while holding the list lock and the snapshot lock. If more entries would be removed than `max_removals`, the
  request is refused with `409` and `{"removal_limit_exceeded": true, "would_remove": N, "max_removals": M}`;
  nothing is written. The limit therefore applies to the state of the list at commit time, not to an earlier
  dry run: a stale preview cannot authorise a larger deletion, and two racing syncs of one source are serialised so
  each is measured against the list as the other left it. A refused `sync_id` is not consumed and may be retried with a higher
  limit. A `dry_run` never refuses: it reports `max_removals` and `would_exceed_max_removals`. The count is the number
  of ownerships this source gives up (`counts.removed`), which is what the importer shows. Not covered: a limit
  does not bound removals made by a *different* source or host, and it is not a rate limit across successive syncs.
- If classification **fails** during a run (Panorama errors), removals are *deferred*: new entries are stored
  as `pending` (never published), the report says `removals_deferred`, and repeating the sync once Panorama is
  back applies them.
- A Panorama outage, timeout or inconclusive answer is never approval. Unclassified wildcards are never
  published when the policy requires classification.
- Classification budget: one request makes at most `sync_classification_budget` (default 2000) distinct live
  Panorama lookups, for entries **new** to the list. The rest are stored `pending` and the background engine
  classifies them (reported as `queued_for_background`), so a first import of tens of thousands of entries
  cannot hold a request open for hours. Existing pending entries are only completed from the cache by a sync;
  retrying them is the engine's job, which is also why repeating an identical sync sends nothing to Panorama.
- Syncs of one list (and legacy submissions to it) are serialised by a per-list lock.

**Idempotency.** Repeating an identical sync with a new `sync_id` changes no entry, ownership or snapshot row,
sends nothing to Panorama and does not regenerate the feed (status `no_change`); only the run record,
source status and audit record are written. The per-entry `last_seen_at` / `last_sync_id` on an ownership row
are updated when that row is created or changed, not on every confirming sync; the source-level last sync is in
`sync_sources`.

**Report** (also stored, see the *Sync* page): `counts` with `total_desired`, `existing`, `new`, `unchanged`,
`ownership_added`, `yaml_list_changed`, `removed`, `entries_deleted`, `kept_other_owners`, `missing_not_removed`,
`blocked_by_policy`, `blocked_by_classification`, `pending_classification`, `queued_for_background`,
`approved_by_apex_classification`, `suppressed_by_shadowing`, `requiring_reclassification`, `invalid`,
`processing_errors`, `live_lookups`, `published_of_desired`; `feed` (entries before / after, added, removed);
`entries` (per entry: action, status, published, suppressed_by, reason, classification and its source - capped
at 2000, with `entries_truncated`); `invalid`; `warning`. HTTP: `200`, `401/403`, `409` (sync_id reuse with
different content, or a conflicting concurrent change - retry), `413`, `422`, `429`, `500` (rolled back,
retry with the same `sync_id`), `503` (another sync of the list is still running).

**Dry run.** `dry_run=true` computes additions, removals, duplicates, suppression, classification changes and
the proposed effective feed (`feed.entries_after` ...) without writing. It never contacts Panorama: each entry
that needs classification is reported as `cached` (projected from the cache), `requires_live` (would be
looked up; projected as pending) or `not_required`; `classification_needed` totals them.

**Rollback** is a sync of the previous desired state with a new `sync_id`
(`delete_missing=true`): the importer's data set is the source of truth, so keep it in version control.
Entries removed in error are recreated and re-classified (from the cache when still fresh).

Example workflow:

    # 1. preview
    curl ... -d '{"source":"yaml-import","sync_id":"2026-11-06-001","entries":[...],"delete_missing":true,"dry_run":true}'
    # 2. apply (same body, dry_run false; the same sync_id is fine for the real run)
    curl ... -d '{"source":"yaml-import","sync_id":"2026-11-06-001","entries":[...],"delete_missing":true}'
    # 3. a lost response? repeat step 2 verbatim: you get the stored report, nothing is applied twice
    # 4. roll back: send the previous entries with sync_id "2026-11-06-002-rollback"

## Chunked sync (`/v1/lists/{name}/sync/sessions`)

`POST .../sync` takes the whole desired state in one request, up to `max_sync_size` entries (default 250,000).
For large data sets, and for clients that must survive interruptions, the same operation is available as a
**session**. A session stages the desired state chunk by chunk; **nothing** in the list, ownership, feed or
audit trail changes until an explicit **commit**, which runs the ordinary sync pipeline (validation, planning,
classification, one atomic transaction, report, `sync_id` idempotency, all safety rules above).

| Call | Purpose |
|---|---|
| `POST /v1/lists/{name}/sync/sessions` | Start or resume. Body: `source`, `sync_id`, `delete_missing`, `confirm_empty`, `reclassify` (all optional except the first two). Returns `session_id`, `received_ranges`, `received_invalid`, `max_chunk_size`, `recommended_chunk_size`, `resumed`. If the `sync_id` was already applied: `{"status": "already_applied", "run_id": ...}` and nothing to upload. Repeating the call with the same `sync_id` and options returns the open session (`resumed: true`); other options for the same `sync_id` are `409`. |
| `GET .../sessions/{id}` | Progress: which chunk ranges arrived, entry and invalid counts, status (`receiving`, `committed`, `aborted`, `expired`). |
| `PUT .../sessions/{id}/chunks/{index}` | Stage one chunk, body `{"entries": [...]}` (strings or `{url, yaml_list}`), at most `sync_max_chunk_size` entries (`413` above). **Idempotent**: re-sending an identical chunk returns `already_received: true`; a *different* chunk with the same index is `409`. Each entry is validated and canonicalised on arrival; the reply gives `invalid_in_chunk` and the session total `received_invalid`. Chunks may arrive in any order and in parallel. |
| `GET .../sessions/{id}/invalid?offset=&limit=` | Every rejected entry of the session with its `chunk`, `position` in that chunk and `reason` (the commit reply itself lists only the first 100, with `invalid_total`). |
| `POST .../sessions/{id}/commit` | Body: `total_chunks`, `total_entries`, `dry_run`, `verbose`, `max_removals` (optional, 2.3.1; a refusal keeps the session open so the commit can be retried with a different limit). Refused with `409` and `nothing_applied: true` unless chunks `0..total_chunks-1` all arrived and their entry count equals `total_entries`. Otherwise returns the normal sync report (plus `session`). Repeating a successful commit returns the stored report. `dry_run` leaves the session open. |
| `DELETE .../sessions/{id}` | Abandon: staged data is discarded; the list is untouched. |

**Safety properties (tested):**

- A partial upload is never a desired state: no commit, no change. Deletions happen only inside the commit
  transaction, only for entries owned by this host and source, and only with `delete_missing`.
- Sessions and staged entries live in the database, so an interrupted upload (importer crash, network failure,
  **server restart**) resumes exactly where it stopped; a session idle for `sync_session_ttl_minutes` (default 24 h)
  expires and its staged data is discarded without touching the list.
- A lost reply is harmless: repeat the request. A crash between the server applying the commit and the client
  hearing about it is recovered by repeating the commit (or the session start): the stored result is returned,
  never a second application.
- One open session per (list, host, source); a second `sync_id` for the same source is `409` until the first is
  finished or deleted. A session belongs to the host that created it (other hosts get `404`).
- Concurrency: commits of one list are serialised by the per-list lock; `sync_max_concurrent_commits` (default 2)
  bounds simultaneous commit stages across lists (`503` when the wait exceeds five minutes: retry); two
  simultaneous commits of one session apply it once.
- Memory: a request carries one chunk. The commit stage holds the canonical desired state (values only) in memory.
- With `delete_missing`, any invalid entry makes the commit `422` (nothing changed); without it the valid entries
  are applied and the invalid ones reported.

Settings: *Maximum sync size*, *Largest accepted chunk* (`sync_max_chunk_size`, 25,000), *Sync chunk size*
(`sync_chunk_size`, 10,000), *Chunked sync idle timeout* (`sync_session_ttl_minutes`), *Concurrent sync commits*.

## Reclassification through sync (`reclassify`)

`reclassify` (default `false`) is accepted by `POST .../sync` and by session start. It applies to the entries of
**this desired state that already exist** in the list (including entries also owned by other sources; ownership
is never touched). Without it, existing valid classifications are preserved and an identical sync sends nothing
to Panorama.

When `true`:

1. Panorama is asked again for each distinct classification target (identical apex domains once). The cache is
   **bypassed and refreshed** with the new answers.
2. At most `sync_classification_budget` distinct targets are looked up inside the request (entries new to the list
   first); the lookups obey the process-wide limit of **5** concurrent Panorama requests.
3. The remaining entries, and entries whose lookup failed, are flagged with a **reclassification job** stored in the
   database (`reclass_jobs`, `entries.reclass_job_id`). They keep their current status and stay published or
   unpublished exactly as before until the background engine obtains a conclusive answer. A restart or crash
   resumes the job; `GET /v1/lists/{name}/sync/reclassifications/{job_id}` (host token) returns `status`
   (`running` / `done`), `in_scope`, `remaining`, `changed`, `failed_attempts`.
4. Outcomes are applied with the normal status rules, so a previously **blocked** entry whose category is no longer
   high risk is released, an approved entry that is now high risk is blocked, wildcards follow the wildcard policy,
   and **suppression and the published snapshot are recomputed** in the same transaction (inline part) or by the
   engine after each batch.
5. **Fail closed.** A timeout, error or unparsable answer changes nothing about the entry (no approval, no
   demotion) and leaves the flag set for a retry. An `unknown` answer never releases an entry that was blocked by a
   category. If any lookup fails, removals of that run are deferred, as for new entries.

The report gains `reclassification`: `requested`, `job_id`, `in_scope`, `reclassified_inline`, `changed_inline`,
`kept_after_error`, `inconclusive_kept`, `queued_for_engine`, `remaining`, `status`. A dry run reports
`in_scope` and `panorama_lookups_needed` and contacts nothing. `reclassify` is part of the request fingerprint:
the same `sync_id` with another value is `409`.

## Background engine

Every *processing interval* the engine (1) retries pending / unverified entries, (2) works on reclassification jobs
and (3) runs the scheduled full reclassification. **A cycle no longer stops after one batch**: while eligible work
remains it takes the next batch of *Maximum batch size* entries after *Delay between batches*
(`processing_batch_delay_seconds`, default 1 s), and only then waits for the next interval. Eligible means not
yet attempted in this cycle, so each entry is tried once per cycle (the existing retry rounds and backoff within a
batch are unchanged) and an outage cannot spin the loop; a batch in which every lookup fails ends the cycle ("Panorama
appears unavailable") and is retried at the next interval. Batch size, delay and the on/off switch are read before
every batch. Panorama concurrency stays capped at 5 inside the classifier whatever the batch size. On shutdown no new
batch starts, the batch in progress finishes and is committed, then the engine stops. Admin > Processing shows the
pending backlog, entries awaiting reclassification, the engine state and batch counters, the last cycle and the
latest reclassification jobs; the Overview shows the backlog too. Manual *Run processing now* is still a single batch.

**Failure behaviour (reviewed and tested in 2.3.1).** Within one lookup the Panorama client retries network errors and
HTTP 5xx with exponential backoff (0.5 s, 1 s, 2 s, ... capped at 5 s, *Panorama retry count* times, default 2);
API errors and unparsable replies are never retried. A batch then makes `retry_attempts` extra rounds (default 2,
`retry_delay_seconds` apart, default 10 s) for the entries that failed. An entry that still fails stays *pending*
(never approved on an error, timeout or inconclusive answer) and is tried again **at most once per cycle**, i.e. once
per processing interval (default 60 s, minimum 5 s); a batch in which every lookup failed ends the cycle. The loop is
woken early only by saving settings, never by failures or syncs. There is no escalating per-entry back-off across
cycles: an entry Panorama can never answer is re-tried every interval (one request per cycle, plus the rounds above)
until it is removed or answered.

## Entry states in the admin interface

Admin > Overview (*Entries by state*), Admin > Processing and `GET /v1/admin/edl` (keys `entries`, `processing`)
report, per list: **Uploaded** (every stored entry), **Approved** (status active), **Blocked**, **Pending** (the
classification backlog, never published), **Unverified** (fail-open, published and re-checked), **Suppressed**
(approved entries hidden by an approved wildcard; a subset of Approved), **Disabled** (switched off by an
administrator) and **Published** (lines in the feed being served). Uploaded = Approved + Blocked + Pending +
Unverified. The *Entries* page filters by the same states.
## Stored entries versus the effective published EDL

The database stores **source entries** (everything every source and `POST .../entries` asked for, with ownership,
classification and suppression). The feed firewalls fetch contains only the **effective** entries: validated,
approved (`active`, or `unverified` under fail-open), `enabled`, **not suppressed** by an approved wildcard,
within `edl_max_entries` (oldest kept), de-duplicated and sorted, one per line, with canonical slashes. Identical
data always produces identical bytes and the same ETag; the stored snapshot is only replaced when the effective
output changes (`Last-Modified` and ETag do not move otherwise).

## Panorama concurrency

Palo Alto Networks recommends limiting concurrent XML API requests to about five. *Maximum
concurrent requests* defaults to **5** and cannot be set higher (the API and UI reject larger
values; an older stored or environment value above 5 is clamped to 5 on upgrade). The limit is
enforced inside the Panorama client, process-wide, so it holds across API submissions, background
processing, rechecks and connection tests running at the same time. Lower values (1-4) work too.

**There is no request-rate limit towards Panorama** - only this concurrency cap. The "120 requests per minute"
default (*Rate limit*, `rate_limit_requests` / `rate_limit_interval_seconds`) is an **inbound** limit: how many
requests one *host* may send to this application (a sliding window per host name, shared by every host endpoint -
entries, sync, session start/chunk/status/invalid/commit/abort, reclassification status; `0` disables it). It is
unrelated to Panorama's load and does not slow classification. It does bound an importer: each chunk upload is one
request, so a 64,000-entry import in chunks of 10,000 needs about 15 requests, but 100,000 entries in chunks of 500
needs over 200 and the importer will be answered `429` and wait for `Retry-After` (it retries `429`). Raise the limit
or the chunk size for bulk imports. Not covered: the public feed endpoints and the admin API are not counted, and
the window is per process (one worker).

**Estimated classification time (an estimate, not a measurement).** Nothing here was measured against a real
Panorama; the tests use a mock that answers instantly. If every entry needs its own Panorama lookup (nothing cached,
no duplicates), the background time is about `entries x lookup latency / 5` plus `batches x delay between batches`
(batches = entries / *Maximum batch size*; with the defaults 500 and 1 s that is about 2 s per 1,000 entries). The
first *Sync classification budget* (2,000) entries are done inside the sync request. Cached answers (24 h by default)
and repeated entries cost nothing; failures add the retry rounds described above.

| Entries to look up | latency 0.2 s | 0.5 s | 1 s | 2 s |
|---|---|---|---|---|
| 62,000 (a 64,000-entry first import) | about 43 min | about 1.8 h | about 3.5 h | about 6.9 h |
| 98,000 (a 100,000-entry first import) | about 1.1 h | about 2.8 h | about 5.5 h | about 10.9 h |

Measure the latency of your Panorama (Admin > Panorama > Test connection shows one) before planning a bulk load;
until a list is classified its pending entries are not published. *Reclassify all entries* costs the same per entry.
Repeat imports of unchanged lists make no lookups.

## Panorama response parsing

Lookup replies are parsed, not text-searched: the XML envelope must be a well-formed
`<response>` with `status="success"` and a `<result>`; API errors, malformed XML, DTD/entity
declarations and unexpected structures raise an error and the entry is treated as a failed
lookup (held back or kept as-is per the failure policy), never as "no categories". Categories are
taken only from lines of the form `<queried url> <category> [<category> ...] (<database>)` that
begin with the URL actually asked about, lower-cased and compared exactly, so a hostname such as
`malware.example.com`, or an error message that mentions a category, cannot create a match.
Structured `<category>`/`<member>` elements are accepted too.

The lookup command stays configurable (*URL lookup command*, default `<test><url>{url}</url></test>`).
**The default and the response format have not been verified against a real Panorama/PAN-OS**; the
parser is tested against representative replies and mocked HTTP only. Test on your own Panorama
(Panorama page > Test connection, then submit a known URL) before relying on it.

## Encryption key (`ENCRYPTION_KEY`)

Secrets saved in the admin interface (Panorama API key, feed password, and each threat feed source's URL,
authentication secret and custom headers) are encrypted with a key
derived from `ENCRYPTION_KEY` (Fernet, SHA-256 of the value).

- **It must be identical on every start.** Keep it in a Docker secret or your password manager and
  **back it up separately from the database backup**: a database backup is useless for secrets
  without it.
- It must be at least 16 characters. The app refuses to start, with instructions, if it is missing or
  too short. Generate one: `python -c "import secrets; print(secrets.token_urlsafe(48))"`.
- A secret that cannot be decrypted is **never overwritten, re-encrypted or removed**. It is treated
  as unset, logged by name only, shown as "unreadable" in the API/UI, flagged on every admin page and
  by `/healthz` (`"secrets": "unreadable"`). Environment values do not silently stand in for it.
- Secrets never appear in logs, API responses, the audit log or HTML, in encrypted or decrypted form.

Check status at any time: `docker compose exec app python -m app.keytool status`.

### Lost key: recovery

If the key is truly lost the secrets cannot be recovered (by design). Procedure:

1. Set a **new** `ENCRYPTION_KEY` and restart. The app starts; unreadable secrets are flagged.
2. Re-enter the Panorama API key (Panorama page), any feed password (EDL page) and the secrets of threat feed
   sources (Feed sources pages). Entering a value is
   the only action that replaces an unreadable secret; the audit log records the settings change
   (never the value).
3. Verify with `python -m app.keytool status` and `/healthz`. Take a fresh backup of the new key.

If you only *suspect* the wrong key was loaded, restore the original and restart: nothing was changed,
so everything works again.

### Key rotation

Rotation keeps existing credentials usable throughout:

1. Generate the new key. Set `ENCRYPTION_KEY=<new>` and `ENCRYPTION_KEY_PREVIOUS=<old>` (or the
   `_FILE` variants). Restart.
2. On startup every secret readable with the previous key is re-encrypted with the new one.
   Until then secrets stay readable (the previous key is tried automatically).
3. Verify: `docker compose exec app python -m app.keytool status` shows `current-key` for every secret,
   including every `intel source '…'` line, and exits 0. If any show `older-key`, run
   `python -m app.keytool reencrypt`. It is safe to repeat, prints how many feed source secrets were
   re-encrypted and how many failed, and leaves a source untouched if any of its values cannot be decrypted.
   The admin pages show a notice while `ENCRYPTION_KEY_PREVIOUS` is set.
4. Only when `status` exits 0: remove `ENCRYPTION_KEY_PREVIOUS`, restart, and back up the new key.

Do **not** just replace `ENCRYPTION_KEY`: that makes existing secrets unreadable until the old key is
supplied as `ENCRYPTION_KEY_PREVIOUS`. (Secrets stored by v1, encrypted from `SECRET_KEY`, are also
still readable and are migrated the same way.)

## EDL snapshots and empty-list behaviour

Feeds are served from the **last good snapshot** (table `edl_snapshots`), not computed per request.
A snapshot is built completely in memory and then replaced in a single database transaction; if
anything fails (including a failed commit), the previous snapshot is untouched and keeps being served,
and the failure is shown to administrators. Rebuilds are serialised. A Panorama outage during
processing cannot shrink the list (see *Behaviour*).

When no eligible entries remain (*EDL > Empty list behaviour*):

| Setting | Feed |
|---|---|
| `publish-empty` (default) | HTTP 200 with an empty body. **PAN-OS 11.1 does not apply an empty list: firewalls keep the entries they last downloaded** (see *Empty lists* below). |
| `keep-previous` | The previous non-empty list keeps being served. **This is flagged**: the snapshot is marked "retained" with a note, a warning appears on the Overview and EDL pages, and `GET /v1/admin/edl` reports `retained: true`. It clears automatically when valid entries return. |
| `return-error` | HTTP 503 ("no valid entries"); PAN-OS keeps the list it already has. |

Publishing disabled also returns 503. The EDL page and `GET /v1/admin/edl` show, per list, the number
published vs currently eligible, which entries differ, whether the previous list is retained, and
whether the last rebuild failed.

On PAN-OS, neither an empty feed nor `return-error` removes entries the firewall already holds: see *Empty lists*
under *IP threat intelligence*.

## Production authentication recommendations

- Keep **host authentication enabled** (default). Disabling it shows a red warning on every admin
  page; use it only on a closed test network.
- Keep **IP restrictions on** and give each host the narrowest addresses/CIDRs; issue one token per
  submitting system, set expiry (*Token expiry*), and rotate tokens when staff or systems change.
- Management (`API_KEY`), host tokens and the admin password are separate: a host token cannot call
  `/v1/admin` or the management endpoints, and `API_KEY` is not accepted as a host token.
- Put TLS in front (Caddy etc.). Set `FORWARDED_ALLOW_IPS` to **only** the reverse proxy's address.
  Source addresses come from the TCP peer, or from `X-Forwarded-For` only when the peer is listed
  there; the app never reads forwarding headers itself. **Never use `*`**: any client could then claim
  any address and bypass IP restrictions (the admin pages and logs warn if you do).
- Run a **single worker** (the default image). Rate limits, confirmations and the processing engine are
  per process; more workers (`WEB_CONCURRENCY` > 1) make them incorrect, and the app warns.
- Repeated failed host authentication from one address (20/minute) is answered with 429.
- Use Docker secrets (`*_FILE`) for `API_KEY`, `SECRET_KEY`, `ENCRYPTION_KEY`, `ADMIN_PASSWORD`.

## Input limits (2.1.1)

| Field | Limit | Behaviour |
|---|---|---|
| Entry (after normalisation) | 2048 characters | HTTP 422 for the **whole request**, `{"detail": {"errors": ["urls[1]: entry is 2049 characters after normalisation; the maximum is 2048"]}}`. Nothing is stored and Panorama is not queried; every offending index is listed. Never truncated. |
| Raw URL string in a request | 65,536 characters | HTTP 422 (schema). |
| Source (`<host name>:<source>`) | 128 characters | HTTP 422 if the final combined string is longer (host names are up to 64 characters, the supplied `source` up to 100). Never truncated; nothing stored. |
| URLs per request | `max_submission_size` setting | HTTP 413. |
| Entries per sync request | `max_sync_size` setting (default 100,000) | HTTP 413. Invalid sync entries are reported per entry; over-long ones (>2048 after normalisation) are `invalid`, never truncated. |

The length is measured on the normalised value, so a long query string or fragment that normalisation
strips does not count. Other invalid entries (malformed host, wildcard over a public suffix ...) are still
reported per URL as `invalid` in a normal 200 response, as before. The same length check applies to
`DELETE /v1/lists/{name}/entries`.

## Rate-limit and login-failure tracking (2.1.1)

Host rate limits, failed host authentication (20 per minute per source) and failed admin logins (5 per
5 minutes per source) share one in-memory sliding-window tracker. A source's entry is deleted as soon as
its window expires (empty entries are never kept), a sweep of all entries runs opportunistically inside
normal calls (at most every 30 seconds, no background task), and all of this happens under the same lock
as enforcement, so cleanup can neither race with a decision nor shorten an active window. The table is
bounded at 50,000 live sources (least recently active are dropped beyond that), and an IPv6 client is
tracked per /64 so one subscriber cannot create unlimited identities. Remaining limits: state is per
process and lost on restart (run one worker), and it only sees the address uvicorn reports (see
*Production authentication recommendations*).

## IP threat intelligence

A separate subsystem that collects IP addresses and CIDRs from downloadable HTTP feeds and publishes them as
Palo Alto External Dynamic Lists of type **IP List**. It has its own tables (`intel_*`), worker, API and admin
pages; the URL lists, the Panorama worker and the importer are unaffected. New in 2.4.0.

### Quick start

    H='X-API-Key: <API_KEY>'; J='Content-Type: application/json'; B=https://edl.example.net
    curl -X POST $B/v1/intel/lists -H "$H" -H "$J" -d '{"name":"TI-Malware-v4","category":"Malware","address_family":"ipv4"}'
    curl -X POST $B/v1/intel/sources -H "$H" -H "$J" -d '{"name":"example","feed_url":"https://feeds.example.net/ips.txt",
         "feed_format":"txt","list_ids":[1],"max_change_percent":50}'
    curl $B/edl/ip/TI-Malware-v4

The same can be done under **Threat Intelligence** in `/admin`. IPv4 and IPv6 are always separate lists.

### How a refresh works

fetch → parse → normalise → de-duplicate → threshold checks → stage a new generation → activate it in one
transaction → rebuild only the affected lists. **Until activation nothing changes**: a network, TLS, parse or
internal error records a `failed` run, a feed that breaks a threshold records a `rejected` run, and in both
cases the previous generation stays active and published. HTTP 304 records `not_modified` and keeps the
generation. A successful download always creates a new generation, even if the content is the same.

A list publishes the **union**: an address is listed while at least one enabled source of that list has it in its
active generation. Disabling a source removes its contribution and keeps its data; enabling it restores it.
Deleting a source removes its data and history.

### Source settings

| Setting | Default | Notes |
|---|---|---|
| `feed_url` | | HTTPS unless `allow_http`. Stored encrypted; query values are shown as `***` |
| `feed_format` | | `txt`, `csv`, `json` |
| `format_config` | `{}` | CSV: `column` (name or 0-based index), `has_header` (true), `delimiter`. JSON: `path` (dot separated, to the array), `field` (inside each object) |
| `refresh_interval_seconds` | 3600 | minimum 60; random jitter is added |
| `auth_type` | `none` | `basic` (`auth_username`), `bearer`, `header` (`auth_header_name`); secret in `auth_secret` |
| `headers` | | custom request headers; secret, only the names are shown |
| `verify_tls` | true | |
| `allow_http`, `allow_private` | false | see below |
| `connect_timeout`, `read_timeout` | 10, 60 | seconds |
| `max_response_bytes` | 20 MiB | after decompression; up to 200 MiB |
| `min_indicators`, `max_indicators` | none | unique valid addresses |
| `max_change_percent` | `null` | **change protection**: (added + removed) ÷ current count. `null` = **disabled** (reported as `change_protection: "disabled"`, "off" in the admin pages). Per source only; there is no global value |
| `min_prefix_v4`, `min_prefix_v6` | 16, 32 | broadest network accepted, see below. 0 = no limit |
| `allow_empty` | false | accept a feed with nothing in it (see *Empty lists*). A feed with records that yield no address is rejected either way |
| `list_ids` | `[]` | destination lists |

Authentication secrets, headers and the URL are encrypted with `ENCRYPTION_KEY` and are never returned, shown or
logged. A key rotation covers them: see **Key rotation** below. Changing a source's server requires entering them
again.

### What is accepted as an indicator

Addresses and CIDRs, IPv4 and IPv6, written canonically (`x/32` is stored as `x`). Rejected and counted:
host names, URLs, ranges (`a-b`), netmask notation, CIDRs with host bits set, and anything overlapping
special-purpose space (private, loopback, link-local, CGNAT, multicast, documentation, benchmarking, reserved;
for IPv6 everything outside global unicast `2000::/3`). Overlapping CIDRs are not collapsed.

**Broad networks.** One line such as `20.0.0.0/8` would block 16 million addresses, so each source has a minimum
prefix length: by default `/16` for IPv4 and `/32` for IPv6, anything shorter being rejected. Single addresses are
never affected, nothing is rewritten, and rejections are counted per run (`indicators_too_broad`, "Too broad" in
Processing history). To accept a broader feed, lower the value **on that source** (the change and its value are
audited); this never admits special-purpose space. Some published block lists contain prefixes shorter than the
defaults, so check that column after adding a source. The limit is per entry: many adjacent `/16`s are still
accepted.

### Feed retrieval security

Every address a feed host resolves to is checked, the connection is made to the checked address (TLS still
verifies the host name), and each redirect is checked again (at most `INTEL_MAX_REDIRECTS`; no HTTPS → HTTP;
credentials are not sent to another origin). Loopback, link-local and cloud metadata addresses are always
refused; private addresses need `allow_private` on that source. **Proxy environment variables are ignored**, so
the server needs a direct route to the feeds.

### The feeds: `GET /edl/ip/<list>`

`text/plain`, one address per line in numeric order, with `ETag`, `Last-Modified` and `304` support. It uses the
same basic authentication, publishing switch and empty-list behaviour as the URL feeds. `404` unknown list;
`503` when publishing is disabled, the list is disabled, or nothing has ever been published for it.

**PAN-OS 11.1 capacity** is a firewall-wide total over all external IP lists: 150,000 addresses on PA-3200,
PA-5200 and PA-7000, 50,000 on other models; a subnet counts once, and entries over the limit are ignored by the
firewall (the documentation does not say which ones). **This application never truncates a list.** Set
`INTEL_FIREWALL_IP_CAPACITY` to your model's figure: the Overview and Lists pages warn when a list, or all lists
together, exceed it, and the API reports `exceeds_firewall_capacity`.
See [IP address list format](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/policy/use-an-external-dynamic-list-in-policy/formatting-guidelines-for-an-external-dynamic-list/ip-address-list).
This has not been tested against a real firewall.

**An empty list does not withdraw anything on the firewall** (see *Empty lists* below). Also note that PAN-OS stops
enforcing a list when authentication to it fails.

### Empty lists

**Firewall behaviour (PAN-OS 11.1 documentation).** An external dynamic list must contain entries. If a list has
none, the firewall fails to refresh it **and keeps using what it last retrieved**; to stop using a list, Palo Alto
says to remove the policy reference rather than leave the list blank
([External Dynamic List](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/policy/use-an-external-dynamic-list-in-policy/external-dynamic-list)).
**So withdrawn addresses can stay blocked (or allowed) on the firewall indefinitely, while this application shows the
list as empty.** The same applies to the URL lists. This has not been tested on a real firewall.

| What the application serves | When | Firewall keeps old entries? |
|---|---|---|
| `200`, empty body | nothing is eligible, behaviour `publish-empty` (default) | yes (documented) |
| `200`, previous entries | nothing is eligible, behaviour `keep-previous`; the list shows as *retained* | the application keeps publishing them |
| `503` | behaviour `return-error`, list or publishing disabled, or nothing published yet | expected (the documentation covers an unreachable server, not HTTP error codes) |

**What can empty a list**

- Administrator changes: disabling or deleting its sources, removing them from the list.
- Pointing the list at a new source **before that source has succeeded once**, while removing the old one. The list is
  published empty even if the new source's refresh is failing.
- A **successful** refresh in which all addresses of one family disappear (for example every IPv4 line), or are all
  refused while another family remains. Empty-feed protection works per source, not per list: set
  `max_change_percent` or `min_indicators`.
- A source with `allow_empty` receiving a feed with nothing in it.

**What cannot:** a failed, rejected or not-modified refresh, a failed rebuild, or a restart. The source keeps its
previous generation and the list its previous snapshot.

**Intentionally empty or failed?** A network, TLS, HTTP or parse error is always a failure. An empty or entirely
refused feed is rejected. With `allow_empty` on, however, a `200` response with no records (zero bytes, only
comments, a CSV header, `[]`) **is taken as intentional: the application cannot tell it from a broken upstream**, and
`min_indicators` and change protection do not apply to it. (CSV or JSON records without an address value are not
"nothing" and are rejected.) Leave `allow_empty` off unless the provider really publishes empty feeds.

**When a list is empty or retained**

1. See which: the Overview and Lists pages, or `published_empty` / `retained` in `GET /v1/intel/lists`.
2. Find why in Processing history and the audit log: source changes, or a successful run with many removals.
3. **Unintended:** re-enable or restore the source, or fix the feed or thresholds and *Fetch now*. Confirm the feed has
   entries. There is no rollback to an earlier generation or snapshot.
4. **Intended:** remove the list from the security policy rules that use it and commit on the firewall or Panorama.
   Then check on the firewall that nothing still references it. Emptying, disabling or `return-error` is not enough.
5. **Replacing a source:** add the new one to the list, wait for its first successful run, then remove the old one.

### API (`/v1/intel`, header `X-API-Key`)

| Method | Path |
|---|---|
| GET, POST | `/v1/intel/sources` |
| GET, PATCH, DELETE | `/v1/intel/sources/{id}` |
| POST | `/v1/intel/sources/{id}/fetch` (queues a refresh, 202) |
| GET | `/v1/intel/sources/{id}/runs`, `/v1/intel/sources/{id}/generations` |
| GET, POST | `/v1/intel/lists` |
| GET, PATCH | `/v1/intel/lists/{id}` |
| GET | `/v1/intel/indicators` (`family`, `list_id`, `source_id`, `q` prefix, `limit`, `offset`) |
| GET | `/v1/intel/indicators/{address or CIDR}` (all reporting sources and lists) |

A list's name and address family cannot be changed, and lists cannot be deleted (disable them).

### Worker settings (environment only)

| Variable | Default | |
|---|---|---|
| `INTEL_ENABLED` | true | run the worker in this process |
| `INTEL_FETCH_CONCURRENCY` | 5 | sources refreshed at once |
| `INTEL_POLL_SECONDS` | 10 | how often due sources are looked for |
| `INTEL_SCHEDULE_JITTER` | 0.1 | fraction of the interval added at random |
| `INTEL_FETCH_DEADLINE_SECONDS` | 600 | whole-download limit |
| `INTEL_MAX_REDIRECTS` | 3 | |
| `INTEL_LEASE_SECONDS` | 120 | how soon a dead worker's source is taken over (renewed while the worker lives) |
| `INTEL_FIREWALL_IP_CAPACITY` | 50000 | capacity warning threshold; nothing is cut |
| `INTEL_GENERATION_RETENTION` | 3 | generations kept per source, including the active one |
| `INTEL_RUN_RETENTION_DAYS` | 30 | run history |
| `INTEL_SNAPSHOT_RETENTION` | 5 | published versions kept per list |

Sources are coordinated by a lease in the database, so two workers never refresh one source at once. A live
refresh renews its lease; after a crash or kill the lease expires within `INTEL_LEASE_SECONDS`, the run is recorded
as failed, its staged data is discarded and the source is refreshed again. The previous data stays published
throughout. A manual fetch requested while a source is running starts when that run ends.

### Installing and upgrading

Fresh install: follow **Run** above; the tables are created at first start. Upgrade from 2.3.1:

1. Back up the database: `docker compose exec db pg_dump -U edl edl > edl-backup.sql`
2. Replace the application files, then `docker compose up -d --build`.
3. `docker compose logs app` shows eight `schema: created table intel_…` lines; `/edl/<name>` is unchanged.

There is nothing to run by hand: schema changes are applied by the startup step in `app/migrations.py` (see
**Database migrations**), which is safe to repeat. The change is additive (no existing table is altered), so going back to 2.3.1 only leaves the `intel_*` tables unused.

### Not included

STIX/TAXII, commercial APIs, scoring or quorum, manual allow/deny, CIDR collapsing, expiry policies,
rollback to an earlier generation, alerting. Feeds are reached directly (no proxy support). Addresses no source
reports any more remain in `intel_indicators` as history and are not purged.

### Tests

    pytest tests                                                     # SQLite, mocked feeds
    EDL_PG_URL=postgresql://user:pw@host:5432/postgres pytest tests  # also PostgreSQL
    EDL_PG_URL=... EDL_INTEL_SCALE=1 pytest tests/test_intel_postgres.py -s   # benchmarks, several minutes

## DNSBL / RBL providers

DNSBLs answer questions about one address at a time; they cannot be downloaded. A provider is therefore a source
that is asked about **the single public addresses your enabled feed sources already report**. The ones it confirms
become its indicators and join its lists through the same union as feed addresses. CIDRs are never expanded or
queried, and one DNSBL's results are never candidates for itself or another DNSBL.

A provider's lists normally do **not** contain the candidate feed itself. A list with only providers holds "feed
addresses that a DNSBL confirms"; in a list that also has the feed, a provider adds provenance but no new address.
A feed source needs no list to supply candidates.

### Setting one up

1. Check the provider's terms. Many DNSBLs limit volume and **refuse public resolvers**; set
   `INTEL_DNSBL_RESOLVERS` to your own recursive resolver if needed.
2. **Threat Intelligence → DNSBL providers → Add** (or `POST /v1/intel/dnsbl`). New providers are **disabled**:
   an enabled one is sent every candidate address.
3. Use **Test query** with `127.0.0.2` (should be positive) and `127.0.0.1` (negative), then enable it.

| Setting | Default | |
|---|---|---|
| `zone` | | stored encrypted; long key labels are shown as `***` and never logged |
| `ipv4`, `ipv6` | true, false | |
| `refresh_interval_seconds` | 3600 | how often a scan starts (plus jitter) |
| `query_timeout`, `max_concurrency`, `queries_per_second` | 5, 5, 10 | the rate limit is per provider |
| `positive_codes` | | required: A records meaning "listed" (addresses or CIDRs in `127.0.0.0/8`) |
| `negative_codes` | none | codes that mean "not listed", if the provider uses them |
| `nodata_is_negative` | false | treat an empty answer as "not listed" |
| `query_txt` | false | fetch and store the TXT explanation (it never changes the result) |
| `positive_ttl`, `negative_ttl`, `error_retry` | 6 h, 24 h, 15 min | how long results are reused |
| `test_point_v4`, `test_point_v6` | true, false | health check, below |
| `test_codes` | the positive codes | what the `127.0.0.2` test entry answers |
| `health_check` | `authoritative` | or `resolver`, below |
| `max_withdrawal_percent` | 20 | withdrawal protection, below; `null` (blank on the page) is no limit |
| `list_ids` | | destination lists |

### Results: positive, negative, unknown

| Answer | Result |
|---|---|
| A record matching `positive_codes` | **positive**: listed |
| NXDOMAIN, or a configured negative code | **negative**: this provider's contribution is withdrawn |
| timeout, SERVFAIL, REFUSED, malformed, `127.255.255.x`, any other code, outside `127.0.0.0/8`, empty answer | **unknown** |

**Unknown is never clean.** An address that was positive stays published, and the failure is retried after
`error_retry`. Only an explicit negative withdraws.

**Health check.** A dead or mistyped zone answers NXDOMAIN to everything, which looks like "nothing is listed". So
before a scan, and after every batch:

1. The [RFC 5782](https://www.rfc-editor.org/rfc/rfc5782#section-5) test entries: `127.0.0.2` must answer with a
   positive code (or one of `test_codes`), and `127.0.0.1` must be NXDOMAIN or a negative code.
2. With `health_check: authoritative`, the same entries are also asked of the **zone's own name servers**, without
   recursion, so no cache can answer. This needs outbound DNS (port 53) to those servers. Use `resolver` for a private
   mirror or where only your resolver may be reached. In that mode a resolver that still caches the test entry can
   hide a zone which has started answering NXDOMAIN (a lapsed domain).
3. A random name, never asked before, must be "not listed" through the resolver.

If any fails, the run **fails**, that batch's answers are thrown away and what is published does not change.
`test_point_v4` and `test_point_v6` are independent; a queried family without one is reported as a warning. Turn a
test point off only if the provider lacks it. For an IPv6-only provider, set `test_point_v4` off and `test_point_v6`
on.

Every DNS lookup, TXT and health checks and **Test query** included, takes a slot of `queries_per_second`. A lookup
that the DNS library retries against a second server still counts once.

### Withdrawal protection

A provider can be wrong while passing its health check. Before a finished scan is applied, the addresses it would
remove from the provider's **currently published** set are counted, whether they now answer "not listed" or have left
the feeds. If they are more than `max_withdrawal_percent` of that set, the run is **rejected**. The default for a new
provider is **20%**; it is a setting of each provider (there is no global one), and `null`, or a blank field on the
page, turns the protection off for that provider.

While a scan is rejected:

- the previous addresses stay published, and **new listings found by that scan are held back too**;
- every later scan is compared with the same published set, so cached "not listed" answers are caught again;
- each rejected run keeps its counts and a SHA-256 of its withdrawal set; the latest also keeps the addresses;
- the cache is left as it is.

**Reviewing and accepting.** The provider's page shows the pending run, with a link to the addresses and why each
would go, and an **Accept** button. By API: `GET /{id}/runs/{run_id}/withdrawals`, then
`POST /{id}/runs/{run_id}/accept`.

**Exactly what an acceptance covers:**

- the latest rejected scan only, and exactly its set of addresses;
- it queues a run that sends **no DNS queries**: it applies the cached answers, and only if that withdraws precisely
  the reviewed set. If the set is now different (for example a feed changed), the acceptance is discarded, nothing
  changes, and a normal scan follows for you to review. Negative answers that arrive later are never included;
- it is void if any provider setting other than name or description changes, including disabling it, or if the
  provider's published generation changes;
- it can be given once. A failed or interrupted apply run keeps it and tries again;
- it applies the answers as reviewed, even if they have since expired or the provider is now unreachable. The next
  normal scan asks again.

Acceptances are audited **even when audit logging is switched off**: administrator, time, provider, run, counts, hash
and every address (over as many `intel.dnsbl.accept_withdrawal_set` entries as needed), subject to the audit
retention period.

**Who is recorded.** Each entry holds the time, actor, client IP address, provider name, action and detail, under the
`admin` audit kind. Neither actor value proves which person acted:

| Route | Actor | What it identifies |
|---|---|---|
| API | `api-key` | the single shared `API_KEY` credential, **not an individual** |
| Admin page | `admin:<ADMIN_USERNAME>` | the single configured admin account, shared by whoever has its password |

No name or identity sent with a request (header, body or query) is recorded, because none can be verified. The IP
address is the connecting address as the application sees it: behind a reverse proxy that is the proxy, unless it is
listed in uvicorn's `FORWARDED_ALLOW_IPS`. To attribute an acceptance to a person, keep the reverse proxy's access
log and match the time and request path, or restrict who holds the credentials.

**Cached answers.** A wrong "not listed" stays cached for `negative_ttl` (24 h), so a held provider may stay held for
that long after it recovers. Changing that setting asks everything again.

**Limits of the protection.**

- It applies to each scan, not over time: a provider that drops a little less than the limit on every scan **is not
  stopped**.
- Small providers are sensitive: with 4 listings one removal is 25% and is held; with 1, any removal is. Set a higher
  limit, or none, if that is normal for the provider.
- A provider's first scan has nothing to compare with.
- Disabling or deleting a provider removes its addresses at once; that is your action and is not limited.

### Disabling, deleting and feed changes

| Action | Effect on the provider's addresses |
|---|---|
| Disable the provider | removed from its lists at once; data kept; enabling restores them |
| Delete the provider | removed at once, with its configuration, cache and run history |
| An address leaves every feed, or a feed is disabled or deleted | removed at the provider's next successful scan, subject to the limit |
| A feed refresh fails or is rejected | none: the feed keeps its previous addresses |

The feed's own contribution follows the feed's rules immediately; only the DNSBL's contribution waits for a scan.

### Scans and publication

A scan asks only about addresses with no current cached result: new, expired, returned, or all of them after a
change to the zone, codes, TTLs, TXT option or families. Answers are saved batch by batch, but the provider's
contribution changes **only when the whole scan has finished**. An interrupted scan (restart, stop, lease lost,
provider unhealthy) publishes nothing new and the next one continues from the cache.

A scan takes at least *candidates ÷ queries per second*: 100,000 addresses at 10/s is nearly three hours. New
positives appear when it ends.

**When an address leaves every feed**, the provider's contribution for it ends at its next successful scan, because
it can no longer be re-checked; this counts towards the withdrawal limit, and also happens when you disable or delete
the feed source. A failed feed refresh keeps the feed's addresses and so has no such effect. While a provider is
failing or a scan is held, nothing of its contribution is removed. The cached answer of an address that is no longer a
candidate is deleted only after a successful scan, once it has been away for `INTEL_DNSBL_CACHE_RETENTION_DAYS`; if it
returns before that, its last positive applies at the next successful scan while it is asked again.

**Disabling** a provider stops its contribution and keeps its data; enabling restores it. A disabled provider is
never scanned (a running scan stops after its current batch); only **Test query** still contacts it. Lists that empty out are
subject to the firewall behaviour described under *Empty lists*.

### API

All under `/v1/intel/dnsbl` with `X-API-Key`: `GET`, `POST`; `GET`, `PATCH`, `DELETE /{id}`;
`POST /{id}/enable | disable | refresh | test` (`{"address": "..."}`);
`GET /{id}/runs | cache | health`; `GET /{id}/runs/{run_id}/withdrawals`; `POST /{id}/runs/{run_id}/accept`. The `/v1/intel/sources` endpoints remain for feed sources only.

### Settings (environment only)

| Variable | Default | |
|---|---|---|
| `INTEL_DNSBL_CONCURRENCY` | 2 | providers scanned at once, separate from feed refreshes |
| `INTEL_DNSBL_BATCH_SIZE` | 500 | queries between health checks and saves |
| `INTEL_DNSBL_MAX_CANDIDATES` | 200000 | above this a scan is rejected and nothing changes |
| `INTEL_DNSBL_MAX_SCAN_SECONDS` | 86400 | a longer scan stops and continues next time |
| `INTEL_DNSBL_CACHE_RETENTION_DAYS` | 7 | for addresses that are no longer candidates |
| `INTEL_DNSBL_RESOLVERS` | system | comma separated resolver IPs |

`INTEL_ENABLED=false` stops feeds and scans alike.

### Network requirements

The server needs DNS to its resolver and, for the default `health_check: authoritative`, outbound **UDP port 53 to the
name servers of each DNSBL zone** (IPv4 or IPv6 as published). Without it every scan of that provider fails and nothing
changes; open the port or use `health_check: resolver`, accepting the limitation described under *Health check*.

### Upgrading from 2.4.0

1. Back up the database: `docker compose exec db pg_dump -U edl edl > edl-backup.sql`
2. Replace the application files, then `docker compose up -d --build` (one new dependency, `dnspython`).
3. The log shows `schema: created table intel_dnsbl_providers` and `intel_dnsbl_results`, and thirteen nullable
   columns added to `intel_source_runs`. No existing data is changed. There are no new required variables.

**Rolling back to 2.4.0.** Delete every DNSBL provider first (its addresses leave the lists), then restore 2.4.0; the
new tables and columns are unused. 2.4.0 does not know what a provider is: any left behind appear as feed sources that
fail to refresh, while the addresses they last published **stay in the lists**.

## STIX / TAXII sources

A TAXII source reads one **TAXII 2.1** collection of **STIX 2.1** objects and contributes the IP addresses of its
currently valid `indicator` objects. It is an ordinary source: it has its own generations and provenance, and its
addresses join the same IP lists as feed and DNSBL sources. STIX 1.x is not supported, and nothing is served over TAXII.

### Setting one up

1. **Admin → TAXII sources → Add**. Enter a name, the server's discovery URL and its authentication. Save it disabled.
2. **Test connection**, then **Discover collections**. Copy the API Root URL and collection id into the source.
3. **Test retrieval** shows how one small page would be read. Nothing is stored.
4. Choose destination lists and enable the source.

### What is published

| Pattern | |
|---|---|
| `[ipv4-addr:value = '93.184.216.34']` (or a CIDR) | published |
| `[ipv6-addr:value = '2606:4700::/32']` (or one address) | published |
| Several of these joined by `OR` | only with **STIX patterns: also OR** |
| `AND`, `FOLLOWEDBY`, `WITHIN`, `!=`, `ISSUBSET`, `NOT`, ... | unsupported |
| Domain, URL, file, email and other objects | unsupported |

A pattern is accepted whole or not at all. Addresses pass the same checks as feed lines: private, documentation and
special-purpose ranges are refused, and so are prefixes broader than the source's minimum (/16, IPv6 /32 by default).
Object types other than `indicator` are counted and ignored.

An indicator is published only while all of these hold: it is not revoked, `valid_from` has passed, and
`valid_until` is absent or in the future.

| Field | Handling (times must be RFC 3339 in UTC, ending `Z`) |
|---|---|
| `id` missing or malformed | counted as invalid; cannot be tracked |
| `modified` or `valid_from` missing or unreadable | invalid, not published |
| `valid_until` absent | no expiry |
| `valid_until` unreadable, or not after `valid_from` | invalid, not published |
| `spec_version` other than `2.1`, `pattern_type` other than `stix` | unsupported |

`confidence`, `labels`, `name`, `created` and external references are kept for diagnosis
(`/v1/intel/indicators/<address>`, `/v1/intel/taxii/<id>/objects`). Confidence does not affect publication.

**Versions.** The newest `modified` of each object wins, and an older version never replaces a newer one. A newer
version that cannot be read withdraws the older one's addresses. The **same** version is judged again only when the
source's *STIX patterns*, minimum prefix or *maximum addresses per object* has changed, so a server cannot withdraw an
address by re-sending a version in an unreadable form. Revocation is final: no later or replayed version brings a revoked
object back. Objects are kept after they expire or are revoked, so an old page replayed by a server changes nothing.
Times are held between 1900 and 9000 (a `valid_until` of year 9999 means, in effect, no expiry); an object whose
`modified` is outside that range is invalid.

### Expiry

`valid_until` and `valid_from` are applied by the worker from stored objects, without contacting the server, also for
disabled sources and while the server is down. Times are compared in UTC with the server's clock: keep it synchronised.
A change takes effect up to about a minute (plus `INTEL_POLL_SECONDS`) after the stated time. It appears in the
history as a run of mode `expiry`. With `INTEL_ENABLED=false` nothing is retrieved, expired or published.

### Synchronisation

- Retrieval is **incremental** (`added_after`, from the server's `X-TAXII-Date-Added-Last` header, re-reading
  `INTEL_TAXII_OVERLAP_SECONDS` before it). Without a plausible value of that header every retrieval is full. A value
  before 1970 or more than a day ahead of this clock is ignored; one slightly ahead is held at the present.
- A **full** retrieval happens first, then every *Full resynchronisation every* hours (24 by default), on request, and
  after the server, API Root, collection, pattern handling, minimum prefix or per-object limit changes.
- **TAXII has no deletions.** An object removed from a collection without being revoked stays published until the next
  full retrieval.
- Every page must be reached through the server's `next`. If it says there is more and gives no usable `next`, the
  retrieval fails: asking again by date could silently skip objects that share a date.
- Objects, generation and position are committed **together** after every page has arrived. A failed, interrupted,
  oversized or held retrieval changes nothing. Nothing is ever cut short.
- A periodic full retrieval that fails or is held does not stop the source: incremental retrieval carries on, and the
  full one is tried again after an hour.

### Limits

| Per source | Default | |
|---|---|---|
| Maximum objects | 200,000 | objects in one retrieval |
| Maximum addresses per object | 100 | an `OR` pattern naming more is unsupported; parsing stops at the limit |
| Maximum addresses per retrieval | 500,000 | also the most the source may publish |
| Maximum response size | 20 MiB | each page |
| Maximum size of a whole retrieval | 256 MiB | all responses together, after decompression |
| Maximum indicators | none | published addresses |

`INTEL_TAXII_MAX_RETRIEVAL_SECONDS` limits the whole retrieval, all pages together: a request still waiting when it
runs out is abandoned. Reaching a limit fails the retrieval; raise the limit to continue.

### Withdrawal protection

A retrieval that would withdraw more than **20%** of what a source publishes is held (*Withdrawal limit (%)*; empty
switches it off). It counts published addresses that would go because of revocation, a new `valid_until` that is past or
less than 24 hours away, a later `valid_from`, an unreadable or unsupported newer version, the address checks, or an
object missing from a full retrieval. It does **not** count expiry that an accepted version had already announced: that
happens on time, also while something is held.

While held, the source's run is `rejected`, everything it published stays, and **nothing else from that retrieval is
applied**, additions and revocations included. After an incremental retrieval is held, later ones start from the same
position and are held too until the withdrawal is accepted (or stops being large).

To review: **Admin → TAXII sources → the source**, or `GET /v1/intel/taxii/{id}/health` (`pending_withdrawal`) and
`GET /{id}/runs/{run_id}/withdrawals`. **Accept** (`POST /{id}/runs/{run_id}/accept`) applies exactly the retrieval that
was reviewed, from a stored copy, with no request to the server. The acceptance is bound to the source, that run, the
published generation, the settings, the retrieval position, the stored objects and the set of addresses (SHA-256); the
addresses, their number and the actor are written to the audit log, even with general audit logging off.

**Stale reviews.** A held retrieval becomes stale, and can no longer be accepted or applied, after any of: a settings or
credential change; a full resynchronisation request; a synchronisation that stores anything new, moves the retrieval
position or changes what is published (one that finds nothing new does not count); a later retrieval with changes that
a hard limit refused; validity times that change what is published, whether or not the worker has applied them yet; or a
newer, different held retrieval. A repeat of the same retrieval keeps its run number while the review is still current.
Stale reviews show as `stale_review` (with the reason) in the health and source API, as `stale` with the address list,
and on the admin pages. Accepting one returns `409`; that refusal, and an acceptance that became stale before it was
applied, are audited as `intel.taxii.accept_stale`. Retrieve again (**Full resync** for a full retrieval, **Sync now**
otherwise) and review the new result. A source with frequent expiries or a busy collection may need reviewing promptly.
A held **full** retrieval stays reported (`held_full_resync`) until a full one succeeds, or a newer held retrieval
replaces it (only the latest is kept).

**Limitations of a review.**

- Acceptance does not contact the server, so a revocation that no synchronisation has retrieved yet is not seen. A
  review that stays current has no maximum age; check its time before accepting.
- If an accepted review becomes stale before the worker applies it, the next run retrieves again. That result is judged
  like any other: within the limits it is applied without a review. The accept request has already answered `202`, so
  look at the health or the audit log to see that the reviewed copy was not used.
- Going stale is audited only when it refuses or withdraws an acceptance.

**Other protections** are reviewed and accepted the same way. On full retrievals: a result that would empty the source
through objects that disappeared (unless *Accept an empty collection*), *minimum indicators* and *change protection*.
*Maximum indicators* and *maximum addresses* are hard limits and cannot be accepted. A DNSBL provider's own withdrawal
protection can hold back its share of a large TAXII withdrawal.

### Security

Retrieval uses the feed fetcher: the same address checks on every request and redirect, TLS verification by default,
size and time limits, and no proxy. Credentials are encrypted, never returned or logged, sent only to the origin of
the configured request. If the API Root moves to another server (another scheme, host or port), every stored secret must be entered again or
removed (`"auth_type": "none"`, `"headers": {}`). The same applies when the discovery URL moves, and new secrets are then
refused while the API Root still points at another server. Discovery sends nothing to an API Root on a server
you have not configured. URLs may not contain a query or user name; use the authentication settings.

### API (`/v1/intel/taxii`, header `X-API-Key`)

`GET` and `POST /`; `GET`, `PATCH`, `DELETE /{id}`; `POST /{id}/enable|disable|test|discover|test-retrieval|sync|resync`;
`GET /{id}/runs|objects|health`; `GET /{id}/runs/{run_id}/withdrawals`; `POST /{id}/runs/{run_id}/accept`.

### Settings (environment only)

| Variable | Default | |
|---|---|---|
| `INTEL_TAXII_CONCURRENCY` | 2 | collections synchronised at once |
| `INTEL_TAXII_MAX_RETRIEVAL_SECONDS` | 3600 | longest retrieval |
| `INTEL_TAXII_OVERLAP_SECONDS` | 300 | re-read before the last position |
| `INTEL_TAXII_TOMBSTONE_DAYS` | 90 | keep objects a full retrieval stopped returning (revoked ones are kept) |

### Upgrading from 2.5.0

Replace the application files and `docker compose up -d --build`. No new dependency or required variable. The log
shows four `intel_taxii_*` tables created and the column `intel_source_runs.taxii_stats` added.

**Rolling back to 2.5.0.** Delete every TAXII source first (its addresses leave the lists). Any left behind appear to
2.5.0 as feed sources that fail to refresh, while their last published addresses **stay in the lists**, past
`valid_until` included.

## Release notes 2.6.0

- **New:** TAXII 2.1 / STIX 2.1 sources: admin pages, `/v1/intel/taxii`, incremental and full synchronisation,
  revocation and expiry, per-source withdrawal protection with audited approval (a review that has gone stale is refused), and retrieval limits.
- **Changed:** `/v1/intel/indicators` adds STIX objects to provenance; run records gain `taxii_stats`.
  `/v1/intel/sources` still handles feed sources only.
- **Schema:** four new tables; one nullable column on `intel_source_runs`.
- **Dependencies:** none new.
- **Unchanged:** feed and DNSBL sources, URL lists and their APIs, Panorama classification and importer 2.1.1.

## Release notes 2.5.0

- **New:** DNSBL / RBL providers: admin pages, `/v1/intel/dnsbl`, per-provider rate limits and caching, health checks
  (test entries, the zone's own servers, a random name) and withdrawal protection with audited acceptance.
- **Changed:** `/v1/intel/indicators` adds DNSBL details to provenance; run records gain DNSBL fields. The
  `/v1/intel/sources` endpoints still handle feed sources only.
- **Schema:** two new tables; thirteen nullable columns on `intel_source_runs`.
- **Dependency:** `dnspython`.
- **Settings:** optional `INTEL_DNSBL_*` environment variables.
- **Unchanged:** feed sources, URL lists and their APIs, Panorama classification and importer 2.1.1.

## Release notes 2.4.0

- **New:** the *IP threat intelligence* subsystem: HTTP feed sources (TXT, CSV, JSON), source generations with
  provenance, union aggregation into IPv4 and IPv6 lists, `GET /edl/ip/<list>`, the `/v1/intel` API and the
  **Threat Intelligence** admin pages. See *IP threat intelligence* for its settings, safeguards and limits.
- **Changed:** `python -m app.keytool status | reencrypt`, the startup re-encryption and the admin warnings also
  cover feed source secrets.
- **Changed:** the URL list settings and EDL page now warn that PAN-OS keeps its old entries when a list is empty
  (warning text only; publication is unchanged).
- **Schema:** eight new `intel_*` tables, created at startup; no existing table is altered.
- **Settings:** optional `INTEL_*` environment variables. No new required variables and no dependency changes.
- **Unchanged:** URL lists, their feeds and APIs, Panorama classification and importer 2.1.1.
- **Upgrade and roll back:** see *Installing and upgrading* under *IP threat intelligence*.

## Release notes 2.3.1

- **New (optional):** `max_removals` on the sync API and on the session commit: a server-enforced removal limit,
  evaluated inside the commit transaction (`409 removal_limit_exceeded`, nothing applied). Importer 2.1.1 sends it
  when `--max-removals` is given and the server's schema defines it.
- **Tests:** `tests/test_v231_removal_safety.py` (limit, stale preview, rollback, racing syncs, dry runs change no row),
  `tests/test_v231_throughput.py` (inbound rate limit, cache use, backoff, engine retries, admin breakdown) and the
  opt-in PostgreSQL 16 suite `tests/test_postgres.py`.
- **New (admin):** *Entries by state* (uploaded, approved, blocked, pending, unverified, suppressed, disabled,
  published) on the Overview and Processing pages and in `GET /v1/admin/edl` (additive keys `entries`, `processing`).
- **Documentation:** the 120 requests/minute default is the inbound per-host limit, not a Panorama limit; estimated
  classification times and the failure/back-off behaviour are documented under *Panorama concurrency* and *Background engine*.
- No schema change, no new settings, no dependency changes. Roll back by restoring 2.3.0; its API ignores the field and the importer then falls back to its own preview check.

## Release notes 2.3.0

- **New:** chunked sync sessions (staging, idempotent chunks, explicit commit, persistent and restart-safe);
  chunk-level validation with `invalid_in_chunk` and `GET .../invalid`.
- **New:** `reclassify` on the sync API and session start, with persisted reclassification jobs and
  `GET /v1/lists/{name}/sync/reclassifications/{job_id}`.
- **Changed:** the background engine drains the backlog batch after batch instead of one batch per interval.
- **New settings:** `processing_batch_delay_seconds`, `sync_chunk_size`, `sync_max_chunk_size`,
  `sync_session_ttl_minutes`, `sync_max_concurrent_commits`.
- **Schema (additive, automatic):** tables `sync_sessions`, `sync_chunks`, `sync_staged`, `reclass_jobs`; column
  `entries.reclass_job_id` (indexed). No dependency or environment variable changes. Upgrade from 2.2.0: replace the
  image/files and restart; roll back by restoring the previous version (the new tables and column are ignored by 2.2.0).

## Release notes 2.2.0

- **New:** wildcard classification through the apex domain (policy *Classify Apex Domain*), with metadata, caching,
  de-duplicated lookups under the 5-request limit, fail-closed handling and an admin recheck.
- **New:** `POST /v1/lists/{name}/sync` - idempotent, multi-source reconciliation with dry run, `sync_id` recovery,
  atomic apply, audit and reports; tables `entry_sources`, `sync_sources`, `sync_runs`.
- **New:** persistent wildcard suppression (`entries.suppressed_by`); only approved wildcards suppress; nothing deleted.
- **Changed:** canonical entries for domain roots end in `/` (`example.com/`). The **published feed changes**
  (every root line gains a slash) and the ETag changes once at the first start. Path entries keep their form.
- **Changed (behaviour):** under `apex-classification` with classification disabled, wildcards are *pending*
  (v2.1.1 published them); under `apex-classification`, a wildcard whose apex lookup fails or is inconclusive is
  *pending* even in fail-open mode (previously `unverified`, i.e. published).
- **Changed:** wildcard apex lookups submit the apex host only (v2.1.1 also appended a path for `*.example.com/path`).
- **Fixed:** Panorama answers for URLs with a trailing slash on the path were not recognised.
- **New settings:** `max_sync_size`, `sync_classification_budget`. New admin pages and endpoints (see above).
- No new dependencies or environment variables.

## Upgrading from v2.1.1

1. Back up the database (and keep your `ENCRYPTION_KEY`). No new environment variables or dependencies.
2. `docker compose up -d --build`. At first start the app, in one transaction: adds the new `entries` columns and the
   three new tables; sets `entries.enabled`; appends `/` to every **domain-root** entry (`example.com` ->
   `example.com/`, `*.example.com` -> `*.example.com/`; path entries such as `example.com/login` are not rewritten;
   a root that already has a slashed twin is merged keeping the more restrictive status and all owners); records an
   `api` owner for each existing entry (host and note taken from its source string, `legacy` when none); writes a
   `schema-upgrade` audit record; then recomputes suppression and rebuilds every feed. Statuses, reasons, cached
   classifications, hosts, tokens, settings, audit history and list configuration are untouched.
3. **Expect the feed to change once:** every root line gains a slash, and the ETag changes. This is the form
   v2.2.0 is specified to publish; it has not been tested against a firewall here, so confirm on a test firewall
   how your PAN-OS version matches `example.com/` before production. The previous snapshots are replaced by the
   rebuilt ones.
4. The wildcard policy you had stored is kept. If it is `apex-classification` with classification disabled,
   wildcards become *pending* and leave the feed (a warning explains it). Wildcards stored by v2.1.1 have no
   classification metadata until *Recheck wildcard classifications* is run.
5. Check `docker compose logs app` (`schema:` lines), `/healthz` (`"version":"2.2.0"`), the Overview page, then
   *Wildcards*, *Sync* and *Entries*. Run a `dry_run` sync from your importer before the first real one.
6. Rollback: restore the backup. (v2.1.1 would otherwise read the new database, but it would not understand the
   trailing slashes in `entries.value` or the new columns/tables, so do not run it on a migrated database.)

## Release notes 2.1.1

- **Fixed (security):** with policy `exclude` and Panorama classification disabled, wildcard entries were
  marked active and published, and rechecks revived blocked wildcards.
- **Fixed:** entries over 2048 characters and source strings over 128 characters were not validated
  (database error or silent loss on PostgreSQL); they are now rejected with 422 before any write.
- **Fixed:** rate-limiter and admin-login tracking leaked memory (empty entries were never removed).
- Version reported by OpenAPI, `/healthz` and this document is 2.1.1. No schema or dependency changes.

## Upgrading from v2.1.0

1. Back up the database (and keep your `ENCRYPTION_KEY`).
2. Pull the new code and `docker compose up -d --build`. There are no new dependencies, environment
   variables or schema changes; volumes are untouched.
3. At startup, stored wildcard entries that the `exclude` policy forbids but that v2.1.0 published
   (only possible with classification disabled) are set to `blocked` and leave the feed; rows are kept.
   Check the Overview page. To publish wildcards deliberately, choose `apex-classification`.
4. Clients that sent entries over 2048 characters or source strings over 128 characters will now get
   422 where they previously (on SQLite) stored them or (on PostgreSQL) got a server error.
5. Rollback: re-deploy the v2.1.0 image; nothing in the database needs reverting (re-run a recheck if you
   want blocked wildcards re-evaluated).

## Upgrading from v2.0.0

1. Back up the database **and** your `ENCRYPTION_KEY`.
2. Pull the new code and `docker compose up -d --build` (new dependency `publicsuffixlist` is installed
   in the image build). No manual migration: at startup the app adds `edl_snapshots.retained` and
   `edl_snapshots.note`, seeds the new `wildcard_classification_policy` setting, clamps a stored
   `max_concurrent_requests` above 5 to 5, and sets any stored wildcard that targets a public suffix to
   `blocked`. No rows are deleted and existing setting values are untouched.
3. **Behaviour change to expect:** the default wildcard policy is `exclude`, so stored wildcard entries
   (`*.example.com`) are set to `blocked` and **drop out of the published feed** at first start. If you
   rely on them, review the risk (above) and choose `apex-classification` under URL Classification; they
   are re-queued and re-published after their base domain is classified. Check the Overview page first.
4. Check `docker compose logs app` for `upgrade:` / `wildcard reconciliation` lines, `/healthz`, and the
   admin Overview (EDL status, warnings).
5. Rolling back: the new columns are nullable and ignored by v2.0.0; entries re-statused to `blocked` can
   be set back to `active` by switching the wildcard policy and rechecking, or by restoring the backup.

## Develop without Panorama

Choose mode `mock` on the Panorama page (or `PANORAMA_MODE=mock` for the first start).
A host label `cat-<category>` assigns that category (`cat-malware.example.com` is blocked);
`cat-error` simulates Panorama being down; an optional JSON rules file can map hosts to
categories. Run locally with SQLite:

    pip install -r requirements.txt
    API_KEY=dev SECRET_KEY=dev-secret-key ENCRYPTION_KEY=dev-encryption-key-123 ADMIN_PASSWORD=dev ADMIN_COOKIE_SECURE=false \
      PANORAMA_MODE=mock uvicorn app.main:app --reload

## Verify before production

**Panorama integration has not been tested against a real Panorama.** The URL lookup op command
(*URL lookup command*, default `<test><url>{url}</url></test>`) and the reply format are unverified and
vary by PAN-OS version; the connection test uses `show system info`. Verify both on your Panorama.

## Known limits

- Run a **single worker**: the rate limiter, pending-confirmation store, settings cache and
  background loop are per process.
- Host checks are by IP/CIDR, not DNS name.
- Disruptive-change confirmations are held in memory for a few minutes (lost on restart).
- Wildcard subdomains cannot be classified (see above); `apex-classification` is an accepted-risk option, and an approved wildcard also covers an individually blocked subdomain in the same list.
- A sync request is synchronous: live classification per request is bounded by `sync_classification_budget`; large first imports and reclassifications finish through background processing (a 100,000-entry backlog needs roughly `entries / batch size x (batch time + delay)`, dominated by Panorama latency at 5 concurrent requests).
- Staged chunks of an open session are kept for `sync_session_ttl_minutes`; very many abandoned sessions of huge size consume database space until they expire.
- `last_seen_at` on an ownership row is not touched by identical syncs (to keep them write-free); use the source-level last sync.
- Verified on SQLite and PostgreSQL 16, with a Docker image build and Compose runtime (mock Panorama); **not verified**:
  a real Panorama, firewall or TAXII server.
- Environment variables above 5 for concurrency are clamped, not rejected, on first start.
- Rate-limit and login-failure state is per process and lost on restart.

## Tests

    pip install -r requirements.txt pytest && pytest

**PostgreSQL 16 (repeatable, optional).** `tests/test_postgres.py` starts a real `uvicorn` process against a real
PostgreSQL 16 database and drives the HTTP API: upgrade from a 2.2.0 database, a 64,000-entry chunked sync, an
identical repeat, deletion and ownership reconciliation with the removal limit, duplicate handling, an interrupted
session across `kill -9` of the server, reclassification-job persistence across `kill -9`, and concurrent syncs. It
is skipped, with the reason, unless PostgreSQL 16 is available; the SQLite suite is unaffected and always runs.

    EDL_PG_BIN=/usr/lib/postgresql/16/bin EDL_LEGACY_ARCHIVE=/path/to/edl-service-2.2.0.tar.gz \
        pytest tests/test_postgres.py -v -s          # a throw-away cluster is created and removed
    EDL_PG_URL=postgresql://user:pw@host/postgres pytest tests/test_postgres.py    # or an existing server (CREATEDB)
    EDL_SERVER_DIR=/path/to/extracted/edl-service pytest tests/test_postgres.py     # test an extracted archive

It is run once per release by hand or in CI (it needs about two minutes and a PostgreSQL installation); it is not part
of the default `pytest` run in the Docker image. Not covered: more than one application process per database
(see *Known limits*), and PostgreSQL versions other than 16.

The v2.3.0 suites are `tests/test_v220_chunked.py` (sessions) and `tests/test_v230_reclassify.py` (reclassify, jobs, chunk validation, draining engine). The v2.2.0 suites are `tests/test_v220_*.py` (normalisation and upgrade, wildcard classification and
suppression, sync, admin pages/API, integration with a mocked Panorama and a real FastAPI client asserting
the published feed, and a 60,000-entry scale test). Existing tests were kept; where they asserted feed lines
or stored values for domain roots, the expected value now carries the trailing slash, and three tests that
asserted the v2.1.1 behaviour "apex policy with classification disabled publishes wildcards" now assert the
v2.2.0 behaviour (pending).
