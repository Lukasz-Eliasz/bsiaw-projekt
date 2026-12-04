"""Prosty test wydajnosciowy srodowiska deweloperskiego.

Wysyla rownolegle zadania do kilku stron i liczy czasy odpowiedzi. Test nie przechodzi,
gdy ktores zadanie skonczy sie bledem albo 95. percentyl czasu przekroczy prog.

    python ci/perf_test.py http://localhost [liczba_zadan] [rownoleglosc]

Wyniki trafiaja tez do pliku perf-wyniki.json (artefakt pipeline'u).
"""
import json
import statistics
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

BASE = sys.argv[1].rstrip("/") if len(sys.argv) > 1 else "http://localhost"
TOTAL = int(sys.argv[2]) if len(sys.argv) > 2 else 600
CONCURRENCY = int(sys.argv[3]) if len(sys.argv) > 3 else 20
PATHS = ["/", "/health", "/login"]
P95_LIMIT_MS = 1000


def hit(i: int) -> tuple[str, int, float]:
    path = PATHS[i % len(PATHS)]
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(BASE + path, timeout=15) as resp:
            resp.read()
            status = resp.status
    except urllib.error.HTTPError as err:
        status = err.code
    except Exception:
        status = 0
    return path, status, (time.perf_counter() - start) * 1000


def percentile(values: list[float], p: float) -> float:
    values = sorted(values)
    return values[min(len(values) - 1, int(round(p / 100 * (len(values) - 1))))]


started = time.perf_counter()
with ThreadPoolExecutor(max_workers=CONCURRENCY) as pool:
    results = list(pool.map(hit, range(TOTAL)))
elapsed = time.perf_counter() - started

times = [ms for _, _, ms in results]
errors = [r for r in results if r[1] != 200]
summary = {
    "zadania": TOTAL,
    "rownoleglosc": CONCURRENCY,
    "czas_s": round(elapsed, 2),
    "zadania_na_s": round(TOTAL / elapsed, 1),
    "bledy": len(errors),
    "sredni_ms": round(statistics.mean(times), 1),
    "p50_ms": round(percentile(times, 50), 1),
    "p95_ms": round(percentile(times, 95), 1),
    "max_ms": round(max(times), 1),
    "strony": {
        path: {
            "p95_ms": round(percentile([ms for p, _, ms in results if p == path], 95), 1),
        }
        for path in PATHS
    },
}
print(json.dumps(summary, indent=2, ensure_ascii=False))
with open("perf-wyniki.json", "w", encoding="utf-8") as f:
    json.dump(summary, f, indent=2, ensure_ascii=False)

ok = not errors and summary["p95_ms"] <= P95_LIMIT_MS
print(f"\nWynik: {'zaliczony' if ok else 'NIEZALICZONY'} "
      f"(bledy: {len(errors)}, p95: {summary['p95_ms']} ms, prog: {P95_LIMIT_MS} ms)")
sys.exit(0 if ok else 1)
