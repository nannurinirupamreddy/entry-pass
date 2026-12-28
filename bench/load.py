"""Load test against a real uvicorn server.

Issues N passes, then scans them from `concurrency` gates at once. A quarter of
the scans replay an already-used pass and a tenth are forged, so the run also
checks that every decision is correct under load. Prints p50/p95/p99 latency
of /verify and throughput.
"""
import argparse
import asyncio
import random
import statistics
import time

import httpx


async def main(url: str, n: int, concurrency: int, devices: int) -> None:
    async with httpx.AsyncClient(base_url=url, timeout=10) as c:
        toks = []
        for i in range(n):
            r = await c.post("/passes", json={"holder_id": f"h{i}"})
            toks.append(r.json()["token"])

        random.seed(7)
        jobs = []
        for i, t in enumerate(toks):
            jobs.append((t, 200))
            if i % 4 == 0:
                jobs.append((t, 409))                     # replay of the same pass
            if i % 10 == 0:
                body, mac = t.split(".")
                jobs.append((body + "." + mac[::-1], 401))  # forged signature
        random.shuffle(jobs)
        # Phase 1: first scans and forgeries. Phase 2 (after phase 1 finishes): replays.
        phase1 = [j for j in jobs if j[1] != 409]
        phase2 = [j for j in jobs if j[1] == 409]

        sem, lat, wrong = asyncio.Semaphore(concurrency), [], []

        async def scan(i, t, want):
            async with sem:
                t0 = time.perf_counter()
                r = await c.post("/verify", json={"token": t, "device_id": f"gate-{i % devices}"})
                lat.append((time.perf_counter() - t0) * 1000)
                if r.status_code != want:
                    wrong.append((want, r.status_code, r.json().get("reason")))

        t0 = time.perf_counter()
        await asyncio.gather(*(scan(i, t, w) for i, (t, w) in enumerate(phase1)))
        await asyncio.gather(*(scan(i, t, w) for i, (t, w) in enumerate(phase2)))
        wall = time.perf_counter() - t0
        jobs = phase1 + phase2
        q = statistics.quantiles(lat, n=100)
        print(f"scans={len(jobs)} concurrency={concurrency} devices={devices} wrong_decisions={len(wrong)} {wrong[:5]}")
        print(f"p50={q[49]:.1f}ms p95={q[94]:.1f}ms p99={q[98]:.1f}ms throughput={len(jobs)/wall:.0f}/s")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8000")
    ap.add_argument("-n", type=int, default=2000)
    ap.add_argument("-c", "--concurrency", type=int, default=50)
    ap.add_argument("--devices", type=int, default=1000)
    a = ap.parse_args()
    asyncio.run(main(a.url, a.n, a.concurrency, a.devices))
