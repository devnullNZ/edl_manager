# Release verification - EDL Publisher 2.6.0 + YAML importer 2.1.1

Final run, 29 December 2026, on the 2.6.0 working tree on top of `e4f234e` (release 2.5.0), before it was committed.
No file that goes into either artifact changed after the final artifacts were built.

## Artifacts

| File | SHA-256 |
|---|---|
| `edl-service.tar.gz` (server 2.6.0, 343,468 bytes) | `32a7b6c7fdee2649a5fa53654919efe3857623b76f9c667dbf2d4e08a24a013c` |
| `edl_yaml_importer.zip` (importer 2.1.1, 57,613 bytes) | `f89a7f74e1ecb0eb2d68ced7603e4e12a6f668a6a150edca3a052399f016d458` |

Built from the files git tracks or would add, so `.env` and caches are not included, and neither is the old duplicate
tree `edl-service/edl-service/`. The build is deterministic (fixed times and owners): a rebuild after the run gave the
same hashes. There is no packaging script in the repository.

## Results

Every suite ran from fresh extractions of the two artifacts, in a new virtualenv (Python 3.12.3, pytest 9.2.0,
FastAPI 0.170.1, SQLAlchemy 2.1.10, psycopg 3.3.11, uvicorn 0.58.0), against a throw-away `postgres:16` container.
Panorama was a mock. No module was imported from the development tree.

| Check | Result | Time |
|---|---|---|
| Service suite, PostgreSQL 16 | 1288 passed, 6 skipped, 0 failed | 289 s |
| Importer suite, against the extracted server | 109 passed, 13 skipped, 0 failed | 42 s |
| Importer packaged pair, against `edl-service.tar.gz` | 12 passed, 1 skipped | 122 s |
| Phase 1 scale tests | 2 passed | 489 s |
| DNSBL scale tests (10,000 and 100,000) | 2 passed | 267 s |
| TAXII scale test (100,000 objects) | 1 passed | 135 s |
| Docker build, upgrade from 2.5.0 and smoke test | passed, no tracebacks | |
| Admin pages in headless Chrome | 36 checks passed | |
| Rollback to 2.5.0 after deleting TAXII sources | HTTP feed unchanged, former TAXII lists empty | |

**Documentation-only rebuild.** After the first final run (server artifact `1b75598c...`), three corrections were
made to the service README, which changed no other file in either artifact. The service, importer and packaged-pair
suites, the Docker test, the admin pages and the rollback were run on the final artifacts. The three scale tests were
not repeated: their results are from the earlier artifact, with identical code.

**Skipped.** In the service suite: the five scale tests (run separately, above) and the 2.2.0 upgrade test. In the
importer suite: the packaged pair (run separately). In the pair: the 2.2.0 server check. **The two 2.2.0 checks have
not been run for 2.6.0**: the delivered v2.2.0 archive was not available (`EDL_LEGACY_ARCHIVE`).

**Failed runs, explained.** One service-suite run failed `test_log_level_and_timezone_applied` because the
verification command added `-o log_file_level=INFO`, which overrides the log level the test asserts; no file in the
repository or the artifacts sets that option. Another failed `test_readme_is_honest_about_what_was_not_verified` when a
README correction dropped a phrase the test requires; the README was corrected, not the test.

## Concurrency (PostgreSQL, `tests/test_taxii_postgres.py`)

Each order is forced by pausing one transaction while it holds its locks and waiting until the other is blocked.

| Race | Outcome |
|---|---|
| Sync, then approval | approval refused while the sync runs, and as stale afterwards |
| Approval, then sync | the worker's claim waits; the reviewed copy is applied without a request, then the sync follows |
| Expiry, then approval | approval waits, then is refused as stale |
| Approval, then expiry | the acceptance is withdrawn and audited; nothing from the copy is applied |
| Expiry between the start and commit of an accepted run | run rejected, nothing applied, retrieval queued |
| Full resync, then approval | refused as stale |
| Approval, then full resync | the acceptance is withdrawn; a fresh retrieval is held for a new review |
| Four simultaneous approvals | exactly one succeeds, one audit entry |

The active generation and published feed were checked after the ordered races with sync, expiry and resync; the
retrieval position after those with sync and expiry.
The file passed six times in a row in the working tree.

**Defect found and fixed.** Enabling, disabling or editing a source-level setting while a sync or expiry was applying,
and deleting a source during expiry, **deadlocked** on PostgreSQL: the two sides locked the source row and the TAXII
settings row in opposite orders. PostgreSQL aborted one of them, so nothing stale or partial was applied, but the
operator got an error or the run failed. TAXII update and delete now lock the source row first.

## Scale timings

TAXII, 100,000 objects, one list, default 20% withdrawal limit (peak process memory 398 MB; 340 MB before the held
retrieval):

| Step | Time |
|---|---|
| Initial full synchronisation and publication | 41.9 s |
| Full resynchronisation, nothing changed | 26.4 s |
| Incremental retrieval with 1,000 revocations | 12.5 s |
| Expiry of 1,000 and publication | 9.6 s |
| Retrieval with 40,000 revocations, held | 24.0 s |
| The accepted retrieval applied (no requests) | 18.1 s |

| Phase 1 | Time |
|---|---|
| 100,000-address initial refresh and 3 lists | 291.0 s |
| Identical refresh | 6.5 s |
| Replacement, 50,000 in and 50,000 out | 8.9 s |
| 50 sources x 40,000, first load and publication | 163.2 s |
| One 40,000 refresh with 1,000,000 stored | 2.9 s |
| 40,000 replaced entirely | 11.4 s |

| DNSBL, 100,000 candidates, 2 providers | Time |
|---|---|
| First scan | 98.5 s |
| Fully cached rescan | 6.1 s |
| Full requery, 1 provider | 47.4 s |
| Every listing withdrawn, held | 49.2 s |
| Accepted and applied from the cache | 3.3 s |

Peak memory: DNSBL 258 MB, Phase 1 346 MB, importer 77 MB for 100,000 entries. The Phase 1 log ends with a
`psycopg AdminShutdown` traceback after both tests passed: the fixture drops its database while a pooled connection is
still open.

## Docker

Image built from the extracted artifact, run with its `docker-compose.yml` (port and a stand-in TAXII and text-feed
server added by an override). Started as 2.5.0 from `e4f234e`, then upgraded to 2.6.0 on the same volume: the HTTP
feed list was unchanged and still refreshed. Then: synchronisation with a bearer token, publication, expiry without
new content, a full retrieval held, an incremental sync, stale approval refused with `409`, a fresh review that
survived an application restart, approval applied with the TAXII server stopped, a second approval refused, and both
TAXII admin pages.

No generated password, key or token appeared in any container log or in the API and admin responses checked. The
known test credentials did not appear in the test or server logs.

## Admin pages

Scripted in headless Chrome against the Docker stack and a stand-in server, with screenshots reviewed: create,
configure, edit settings, credentials and custom headers; test connection, discover, test retrieval; review a held
retrieval and its addresses; accept it; stale review after a later synchronisation and after a settings change (banner
shown, no accept button); refused approval from an old tab (stale, repeated, disabled source); failed retrieval;
history, audit and delete. No page errors. The only console error was the expected `422` for a deliberately invalid
setting. A failed probe or refused approval returns to the source list, not the source page.

## Changes to existing tests

Version assertions, the count of `intel_*` tables, and three calls to `IntelEngine.claim_due`, whose argument changed
from `dnsbl=True` to the source type. TAXII tests written for this release were changed where reviewed behaviour
changed: fallback paging by date expects a failure, expiry after a hold makes the review stale, and tests of
synchronisation mechanics switch the withdrawal limit off.

## Remaining risks and limits

* Not verified: any real TAXII server or STIX producer, a real Panorama or firewall, browsers other than headless
  Chrome, and the 2.2.0 upgrade path. TAXII client certificates are not supported.
* **Found in 2.5.0, not changed here.** The first publication after a large first load into PostgreSQL can take
  minutes (291 s above; 9 s to 517 s seen before; unmodified 2.5.0 took 501 s in a like-for-like run).
* Stale-review limitations are listed in the service README (*Withdrawal protection*).
* Lock ordering was examined for TAXII only. DNSBL and HTTP feed operator writes were not examined.
* `requirements.txt` gives version ranges, so a later image build can resolve different dependency versions.

---

# Release verification - EDL Publisher 2.5.0 + YAML importer 2.1.1

Run on the 2.5.0 working tree on top of `7d0690c` (release 2.4.0), before it was committed. No application or test
file changed between these runs and the commit preparation.

## Results
| Check | Result |
|---|---|
| Service suite, PostgreSQL 16, with `EDL_LEGACY_ARCHIVE` (2.2.0 upgrade) | 1060 passed, 4 skipped (scale), 0 failed |
| Importer suite in one run, with `EDL_SERVER_ARCHIVE` and `EDL_LEGACY_ARCHIVE` | 122 passed, 0 skipped |
| Packaged-pair tests alone | 13 passed |
| DNSBL scale tests (`tests/test_dnsbl_postgres.py`, `EDL_INTEL_SCALE=1`) | 2 passed |
| Phase 1 scale tests (`tests/test_intel_postgres.py`, `EDL_INTEL_SCALE=1`) | 2 passed |
| `docker compose up --build` from the packaged archive | healthy, version 2.5.0, no tracebacks |
| Importer peak memory, 100,000 entries (limit 400 MB) | 76 MB |

The one `ERROR` line in the Docker log was "Panorama is not usable yet" (none was configured).

An earlier end-to-end run of the packaged image (real PostgreSQL and HTTP feed, a stand-in DNS server) upgraded from
2.4.0 with the feed list byte-identical, restarted between a rejected scan and its acceptance, and rolled back to
2.4.0 with and without a DNSBL provider. Only tests and documentation changed afterwards.

## Scale (DNSBL answers mocked, so no network latency)
| 100,000 addresses | |
|---|---|
| DNSBL first scan, 2 providers | 155 s |
| DNSBL cached rescan, 2 providers | 8 s |
| DNSBL accepted withdrawal applied (no DNS queries) | 4 s |
| DNSBL peak process memory | 255 MB |
| Feed refreshes (initial, identical, replacement) | 24-27 s |
| 50 sources x 40,000, first load and publication | 407 s (355 s on the run before; difference not investigated) |

## Not verified
- No real DNSBL, name server or firewall. Panorama was a mock or unconfigured.
- Admin pages were exercised by requests, not viewed in a browser.
- The URL-sync racing tests (`test_v231_removal_safety.py`, `test_v230_reclassify.py`) passed in the final run but
  have failed intermittently before; that code is unchanged in 2.5.0.

---

# Release verification - EDL Publisher 2.3.1 + YAML importer 2.1.1

## Final artifacts
```
abcd8779702e37976f2027fd0e91e68c436165b0f8746ddaf69aa8b99b33b7d4  edl-service.tar.gz
eb63ffba1e387c519dc75cfba824bcda116ca2225345c364262eb620b64cb37a  edl_yaml_importer.zip
```
Hashes were taken before and after the verification run and are identical. Every result below is from fresh
extractions of exactly these two files, run with the development trees moved out of the way.

## What the evidence shows, and does not show
* "No development-workspace modules were imported": the in-process runs (1, 2, 4) load a plugin that fails the session
  if any entry of `sys.modules` has a file under the development trees; it reported `none` and printed that `app` and
  `import_edl` came from the extracted copies. The packaged-pair run (3) uses separate processes, so that plugin sees
  nothing there; for it the proof is that the server is started with its working directory in the extracted archive
  and the importer file is the extracted one, while the development trees did not exist at their normal paths (they were
  renamed for the run and restored afterwards). It is not an audit of every file the subprocesses read.
* PostgreSQL results are from a throw-away PostgreSQL 16.15 (Ubuntu package) cluster. Panorama was a mock in every run.
* Docker image build/compose were not tested. A real Panorama was not tested.

## Run log (script: final_verify.sh)
```
== artifact hashes (before)
abcd8779702e37976f2027fd0e91e68c436165b0f8746ddaf69aa8b99b33b7d4  <scratch>/dist/edl-service.tar.gz
eb63ffba1e387c519dc75cfba824bcda116ca2225345c364262eb620b64cb37a  <scratch>/dist/edl_yaml_importer.zip

== [PACKAGED] 1. server suite from the extracted archive
cd <scratch>/finalrun/srv/edl-service && python -m pytest tests -p devguard -p no:cacheprovider -q
..........                                                               [100%]
DEVGUARD imported-from: {'app': '<scratch>/finalrun/srv/edl-service/app/__init__.py'}
DEVGUARD modules from the development workspace: none
=============================== warnings summary ===============================
../../../venv/lib/python3.13/site-packages/fastapi/testclient.py:1
650 passed, 8 skipped, 1 warning in 45.28s

== [PACKAGED] 2. importer suite from the extracted ZIP, in-process against the extracted server tree
cd <scratch>/finalrun/imp/edl_yaml_importer && EDL_SERVER_SRC=<scratch>/finalrun/srv/edl-service python -m pytest tests -p devguard -p no:cacheprovider -q
.................................................                        [100%]
DEVGUARD imported-from: {'app': '<scratch>/finalrun/srv/edl-service/app/__init__.py', 'import_edl': '<scratch>/finalrun/imp/edl_yaml_importer/import_edl.py'}
DEVGUARD modules from the development workspace: none
=============================== warnings summary ===============================
tests/test_integration.py::test_initial_import_of_multiple_yaml_lists
109 passed, 12 skipped, 1 warning in 30.94s

== [PACKAGED PAIR] 3. extracted importer as a subprocess vs the server TAR started as a real uvicorn process
cd <scratch>/finalrun/imp/edl_yaml_importer && EDL_SERVER_ARCHIVE=<scratch>/dist/edl-service.tar.gz EDL_LEGACY_ARCHIVE=<scratch>/edl-service-2.2.0-delivered.tar.gz python -m pytest tests/test_packaged_pair.py -p devguard -p no:cacheprovider -v -s
============================= test session starts ==============================
platform linux -- Python 3.13.18, pytest-9.2.0, pluggy-1.7.0 -- <scratch>/venv/bin/python
rootdir: <scratch>/finalrun/imp/edl_yaml_importer
configfile: pytest.ini
plugins: anyio-4.16.0
collecting ... collected 12 items
tests/test_packaged_pair.py::test_packaged_server_is_the_expected_release_and_has_every_endpoint_the_importer_uses 
PACKAGED PAIR: server archive edl-service.tar.gz sha256 abcd8779702e3797 (app 2.3.1); importer <scratch>/finalrun/imp/edl_yaml_importer/import_edl.py sha256 33051b60ea80198a
PASSED
tests/test_packaged_pair.py::test_01_initial_64000_entry_import 01: importer peak RSS 60 MB
PASSED
tests/test_packaged_pair.py::test_02_identical_repeat_import_changes_nothing PASSED
tests/test_packaged_pair.py::test_03_duplicates_reach_the_server_with_no_deduplicate_and_it_prevents_duplicate_rows PASSED
tests/test_packaged_pair.py::test_04_delete_missing_removes_only_this_sources_entries_and_shows_the_count_first PASSED
tests/test_packaged_pair.py::test_05_without_delete_missing_nothing_is_removed PASSED
tests/test_packaged_pair.py::test_06_interrupted_chunk_upload_resumes_without_a_new_session_and_never_applies_early PASSED
tests/test_packaged_pair.py::test_07_reclassification_of_blocked_and_pending_entries PASSED
tests/test_packaged_pair.py::test_08_100000_entry_chunked_import 08: importer peak RSS 77 MB for 100,000 entries
PASSED
tests/test_packaged_pair.py::test_09_server_restart_during_an_incomplete_sync PASSED
tests/test_packaged_pair.py::test_11_the_packaged_server_enforces_max_removals_itself_and_the_importer_passes_it_on PASSED
tests/test_packaged_pair.py::test_10_against_the_previous_v220_archive_single_mode_works_and_unsupported_features_are_refused PASSED
DEVGUARD imported-from: {}
DEVGUARD modules from the development workspace: none
======================== 12 passed in 92.28s (0:01:32) =========================

== [PACKAGED, PostgreSQL 16] 4. PostgreSQL suite from the extracted archive
cd <scratch>/finalrun/srv/edl-service && EDL_PG_BIN=/usr/lib/postgresql/16/bin EDL_LEGACY_ARCHIVE=<scratch>/edl-service-2.2.0-delivered.tar.gz EDL_SERVER_DIR=<scratch>/finalrun/srv/edl-service python -m pytest tests/test_postgres.py -p devguard -p no:cacheprovider -v -s
rootdir: <scratch>/finalrun/srv/edl-service
plugins: anyio-4.16.0
collecting ... collected 8 items
tests/test_postgres.py::test_01_upgrade_from_2_2_0_keeps_data_ownership_and_resumes_the_backlog 
POSTGRESQL server_version 16.15 (Ubuntu 16.15-0ubuntu0.24.04.1)
PASSED
tests/test_postgres.py::test_02_chunked_sync_of_64000_entries 
SERVER TREE <scratch>/finalrun/srv/edl-service version 2.3.1 on PostgreSQL 16.15 (Ubuntu 16.15-0ubuntu0.24.04.1)
PASSED
tests/test_postgres.py::test_03_identical_repeat_changes_nothing PASSED
tests/test_postgres.py::test_04_deletion_ownership_and_the_removal_limit PASSED
tests/test_postgres.py::test_05_duplicates_inside_and_across_chunks PASSED
tests/test_postgres.py::test_06_interrupted_session_survives_a_hard_server_kill_and_resumes PASSED
tests/test_postgres.py::test_07_reclassification_job_is_persisted_and_finished_after_a_hard_restart PASSED
tests/test_postgres.py::test_08_concurrent_syncs_are_serialised_and_idempotent PASSED
DEVGUARD imported-from: {'app': '<scratch>/finalrun/srv/edl-service/app/__init__.py'}
DEVGUARD modules from the development workspace: none
=============================== warnings summary ===============================
../../../venv/lib/python3.13/site-packages/fastapi/testclient.py:1
======================== 8 passed, 1 warning in 58.84s =========================

== artifact hashes (after)
abcd8779702e37976f2027fd0e91e68c436165b0f8746ddaf69aa8b99b33b7d4  <scratch>/dist/edl-service.tar.gz
eb63ffba1e387c519dc75cfba824bcda116ca2225345c364262eb620b64cb37a  <scratch>/dist/edl_yaml_importer.zip
== done

```
