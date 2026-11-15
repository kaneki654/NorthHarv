import asyncio
import time
from contextlib import closing
from engine import core as engine
APAC = set(
    "AU BD BN BT CN FJ HK ID IN JP KH KR LA LK MM MN MO "
    "MV MY NP NZ PG PH PK SG TH TL TW VN".split()
)
def _ensure_schema():
    with closing(engine.db()) as conn, conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS web_probe_due (
                ip TEXT NOT NULL,
                port INTEGER NOT NULL,
                next_due REAL NOT NULL DEFAULT 0,
                PRIMARY KEY (ip, port)
            );
            CREATE INDEX IF NOT EXISTS idx_web_probe_due
                ON web_probe_due(next_due);
        """)
def _due(prefer_apac):
    ports = sorted(engine.WEB_PORTS)
    countries = sorted(APAC)
    pp = ",".join("?" for _ in ports)
    cp = ",".join("?" for _ in countries)
    country = (
        "UPPER(COALESCE("
        "json_extract(h.geo_json, '$.country_code'), ''))"
    )
    sql = f"""
        SELECT h.ip, h.port, {country}
        FROM hosts h
        LEFT JOIN web_probe_due w
            ON w.ip=h.ip AND w.port=h.port
        WHERE (
            h.port IN ({pp})
            OR h.http_status>0
            OR h.service_name IN ('http','https')
        )
        AND COALESCE(w.next_due,0)<=?
        ORDER BY
            CASE WHEN {country} IN ({cp}) THEN ? ELSE ? END,
            COALESCE(w.next_due,0),
            h.ip_int, h.port
        LIMIT 16
    """
    params = [*ports, time.time(), *countries, 0 if prefer_apac else 1, 1 if prefer_apac else 0]
    with closing(engine.db()) as conn:
        return conn.execute(sql, params).fetchall()
def _mark(ip, port, country, ok):
    delay = (21600 if country in APAC else 86400) if ok else 3600
    with closing(engine.db()) as conn, conn:
        conn.execute("""
            INSERT INTO web_probe_due (ip,port,next_due)
            VALUES (?,?,?)
            ON CONFLICT(ip,port) DO UPDATE SET
                next_due=excluded.next_due
        """, (ip, port, time.time() + delay))
async def run():
    await asyncio.to_thread(_ensure_schema)
    semaphore = asyncio.Semaphore(4)
    turn = 0
    while True:
        try:
            batch = await asyncio.to_thread(_due, turn % 4 != 3)
            turn += 1
            if not batch:
                await asyncio.sleep(30)
                continue
            rid = await asyncio.to_thread(engine.start_round, "Web/APAC enrichment", sorted(engine.WEB_PORTS),)
            async def refresh(row):
                ip, port, country = row
                async with semaphore:
                    ok =  False
                    try:
                        svc = await engine.enrich_and_store(ip, port, rid, require_http=True)
                        ok = bool(svc and svc.http_status)
                    except Exception as exc:
                        engine.log.warning("web refresh %s:%s:%s", ip, port, exc)
                    await asyncio.to_thread(_mark, ip, port, country, ok)
                    return int(ok)
            results = []
            try:
                results = await asyncio.gather(*(refresh(row) for row in batch), return_exceptions=True,)
                for result in results:
                    if isinstance(result, Exception):
                        engine.log.warning("Web refresh scheduling failed: %s", result)
            finally:
                await asyncio.to_thread(engine.finish_round, rid, sum(r for r in results if isinstance(r, int)),)
                await asyncio.sleep(1)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            engine.log.exception("Web crawler failed: %s", exc)
            await asyncio.sleep(30)