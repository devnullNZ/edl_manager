"""The intelligence worker: its own task and thread pool, separate from the Panorama processing engine.

Coordination is the per-source database lease (``generations.claim``), so several processes can run this
without refreshing a source twice. One failing or slow source never blocks the others."""
import asyncio
import logging
import random
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from sqlalchemy import or_, select, update

from .. import db as dbmod
from ..config import get_bootstrap
from ..db import utcnow
from . import generations, publication
from .dnsbl import SOURCE_TYPE as DNSBL
from .dnsbl import scan
from .models import IntelSource

log = logging.getLogger("edl.intel")


def due_sources(db, limit: int, dnsbl: bool = False) -> list[int]:
    """HTTP feeds and DNSBL providers are queued separately so neither can starve the other. A disabled
    feed can still be fetched by hand; a disabled DNSBL never scans, because scanning sends it addresses."""
    now = utcnow()
    return list(db.scalars(select(IntelSource.id).where(
        IntelSource.source_type == DNSBL if dnsbl else IntelSource.source_type != DNSBL,
        or_(IntelSource.fetch_requested.is_(True),
            (IntelSource.enabled.is_(True)) & (or_(IntelSource.next_run_at.is_(None), IntelSource.next_run_at <= now))),
        or_(IntelSource.lease_owner.is_(None), IntelSource.lease_expires_at < now),
        *([IntelSource.enabled.is_(True)] if dnsbl else []),
    ).order_by(IntelSource.fetch_requested.desc(), IntelSource.next_run_at, IntelSource.id).limit(limit)))


class IntelEngine:
    def __init__(self) -> None:
        self._stop = threading.Event()
        self._task: asyncio.Task | None = None
        self._wake: asyncio.Event | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._pool: ThreadPoolExecutor | None = None
        self._running: set = set()
        self._scans: set = set()
        self._scan_pool: ThreadPoolExecutor | None = None
        self.status: dict = {"last_pass": None, "last_error": None, "active": 0}

    def claim_due(self, limit: int, dnsbl: bool = False) -> list[tuple[int, str]]:
        with dbmod.SessionLocal() as db:
            claims = [(i, generations.claim(db, i)) for i in due_sources(db, limit, dnsbl)]
        return [(i, token) for i, token in claims if token]

    def run_once(self) -> dict[int, str]:
        """One synchronous pass (used by tests and tools): recover, refresh everything due, publish."""
        generations.recover_interrupted(dbmod.SessionLocal)
        results = {i: generations.run_source(dbmod.SessionLocal, i, token, self._stop)
                   for i, token in self.claim_due(1000)}
        # after the feeds, so scans see the candidates they just brought in
        results.update({i: scan.run_scan(dbmod.SessionLocal, i, token, self._stop)
                        for i, token in self.claim_due(1000, dnsbl=True)})
        publication.publish_dirty(dbmod.SessionLocal)
        return results

    # ---- background loop
    def start(self) -> None:
        if not get_bootstrap().intel_enabled:
            log.info("the threat intelligence worker is disabled (INTEL_ENABLED=false)")
            return
        self._stop.clear()
        self._loop = asyncio.get_running_loop()
        self._wake = asyncio.Event()
        self._pool = ThreadPoolExecutor(get_bootstrap().intel_fetch_concurrency, thread_name_prefix="intel-fetch")
        self._scan_pool = ThreadPoolExecutor(get_bootstrap().intel_dnsbl_concurrency, thread_name_prefix="intel-dnsbl")
        self._task = self._loop.create_task(self._run())

    async def stop(self) -> None:
        self._stop.set()     # downloads in progress abort and keep the previous generation
        if self._task is None:
            return
        self._task.cancel()
        try:
            await self._task
        except asyncio.CancelledError:
            pass
        if self._running or self._scans:
            await asyncio.wait(self._running | self._scans, timeout=60)
        self._pool.shutdown(wait=False, cancel_futures=True)
        self._scan_pool.shutdown(wait=False, cancel_futures=True)
        self._task = self._wake = self._loop = self._pool = self._scan_pool = None

    def wake(self) -> None:
        if self._loop and self._wake:
            self._loop.call_soon_threadsafe(self._wake.set)

    async def _run(self) -> None:
        b = get_bootstrap()
        # spread start-up work after a long stop, so sources do not all refresh in the same second
        await asyncio.to_thread(self._spread)
        while True:
            try:
                self._wake.clear()
                await asyncio.to_thread(generations.recover_interrupted, dbmod.SessionLocal)
                free = b.intel_fetch_concurrency - len(self._running)
                if free > 0:
                    for source_id, token in await asyncio.to_thread(self.claim_due, free):
                        job = self._loop.run_in_executor(self._pool, generations.run_source, dbmod.SessionLocal,
                                                         source_id, token, self._stop)
                        self._running.add(job)
                        job.add_done_callback(self._done)
                free = b.intel_dnsbl_concurrency - len(self._scans)
                if free > 0:
                    for source_id, token in await asyncio.to_thread(self.claim_due, free, True):
                        job = self._loop.run_in_executor(self._scan_pool, scan.run_scan, dbmod.SessionLocal,
                                                         source_id, token, self._stop)
                        self._scans.add(job)
                        job.add_done_callback(self._done)
                await asyncio.to_thread(publication.publish_dirty, dbmod.SessionLocal)
                self.status.update(last_pass=utcnow(), last_error=None, active=len(self._running) + len(self._scans))
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - keep the worker alive
                log.exception("intelligence worker pass failed")
                self.status.update(last_pass=utcnow(), last_error=type(exc).__name__)
            try:
                await asyncio.wait_for(self._wake.wait(), timeout=b.intel_poll_seconds)
            except asyncio.TimeoutError:
                pass

    def _done(self, job) -> None:
        self._running.discard(job)
        self._scans.discard(job)
        if self._wake:
            self._wake.set()

    def _spread(self) -> None:
        try:
            now = utcnow()
            with dbmod.SessionLocal() as db:
                for source_id in db.scalars(select(IntelSource.id).where(IntelSource.next_run_at < now)).all():
                    db.execute(update(IntelSource).where(IntelSource.id == source_id)
                               .values(next_run_at=now + timedelta(seconds=random.uniform(0, 60))))
                db.commit()
        except Exception:  # noqa: BLE001
            log.exception("could not spread overdue intelligence refreshes")


intel_engine = IntelEngine()
