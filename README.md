# Verified Entry Pass Service

A small FastAPI service in the shape of a venue or airport entry lane: a holder gets a **signed pass that lives 60 seconds**, shows it as a QR code, and a gate scanner checks it. A pass gets someone in **exactly once**, and forged, expired, replayed or revoked passes are turned away with a reason.

```
POST /passes                 {"holder_id": "h1"}                 -> 201 {"token", "expires_at"}
POST /verify                 {"token": "...", "device_id": "g1"} -> 200 {"admit": true, "holder_id": "h1"}
                                                                   401 malformed | bad_signature | expired | not_yet_valid
                                                                   403 revoked   409 already_used   429 rate_limited
POST /holders/{id}/revoke                                        -> 204
```

## How it works

- **Token** = `base64url(JSON payload) . base64url(HMAC-SHA256)`. The payload has a random 128-bit pass id, the holder, and issue/expiry seconds. The signature is checked with `hmac.compare_digest` (constant time) **before** anything in the payload is trusted. 2 s of clock leeway on both ends.
- **Exactly-once entry**: `GateStore.claim()` marks a pass id used under a lock, so two gates scanning the same QR at the same moment can't both admit it. Used ids are dropped once they're past expiry, so memory stays bounded.
- **Per-device rate limit**: token bucket, burst 10, refilled at 5/s, so one misbehaving scanner can't brute-force tokens or starve other gates.
- **Revocation**: a revoked holder can't get new passes and their outstanding passes stop working.
- The signing key comes from `PASS_SIGNING_KEY` (keep it in a secret store; never commit it).

**Limit:** state is in memory, so this is correct for **one process**. Running several workers or instances needs a shared store; with Redis, `claim` becomes `SET pass:<id> 1 NX EX <ttl>` and the bucket becomes a small Lua script.

## Results

16 PyTest tests, including:
- 50 threads scanning the same pass at once → **exactly 1 admitted, 49 rejected** (`already_used`)
- the same race at the store level, repeated **200 rounds** → one winner every round
- tampered payload, wrong key, malformed tokens, expired, not-yet-valid, revoked, rate limit, input limits

Load test (`bench/load.py`) against a real uvicorn server, single worker, client and server sharing a 2-core machine. Each run mixes first scans, replays (25% of passes) and forgeries (10%): 1,000 passes → 1,350 scans at 1 and 10 scanners; 2,000 passes → 2,700 scans at 50.

| Concurrent scanners | p50 | p99 | Throughput | Wrong decisions |
|---|---|---|---|---|
| 1 | 1.1 ms | 2.3–3.3 ms | 780–870 /s | 0 |
| 10 | 8.0–8.8 ms | 62–104 ms | 810–910 /s | 0 |
| 50 | 41–50 ms | 262–338 ms | 660–800 /s | 0 |

A scan costs about 1 ms of work; above ~850/s on one worker, extra concurrency just queues. Five runs at 50 scanners: **0 wrong admit/deny decisions in 13,500 scans.**

An earlier version of the load test reported 2–4 "wrong" decisions per run. The cause was the test, not the service: it could fire a replay before the first scan of that pass had finished, so the service correctly admitted whichever request arrived first. Replays now run after first scans.

## Run

```bash
pip install -r requirements.txt
pytest -q
PASS_SIGNING_KEY=$(python -c "import secrets;print(secrets.token_hex(32))") uvicorn entrypass.app:app --port 8000
python bench/load.py -n 2000 -c 50
```
