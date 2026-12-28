import threading

import pytest
from fastapi.testclient import TestClient

from entrypass import tokens
from entrypass.app import create_app
from entrypass.store import GateStore

KEY = b"k" * 32


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


@pytest.fixture
def env():
    clock = Clock()
    store = GateStore(rate_per_sec=5, burst=10)
    return TestClient(create_app(KEY, clock, store)), clock, store


def issue(client, holder="h1"):
    r = client.post("/passes", json={"holder_id": holder})
    assert r.status_code == 201
    return r.json()["token"]


def test_valid_pass_admits(env):
    client, _, _ = env
    r = client.post("/verify", json={"token": issue(client), "device_id": "gate-1"})
    assert r.status_code == 200 and r.json() == {"admit": True, "holder_id": "h1"}


def test_replay_rejected(env):
    client, _, _ = env
    t = issue(client)
    assert client.post("/verify", json={"token": t, "device_id": "gate-1"}).status_code == 200
    r = client.post("/verify", json={"token": t, "device_id": "gate-2"})
    assert r.status_code == 409 and r.json()["reason"] == "already_used"


def test_expired_rejected(env):
    client, clock, _ = env
    t = issue(client)
    clock.t += 63
    r = client.post("/verify", json={"token": t, "device_id": "gate-1"})
    assert r.status_code == 401 and r.json()["reason"] == "expired"


def test_within_leeway_still_valid(env):
    client, clock, _ = env
    t = issue(client)
    clock.t += 61
    assert client.post("/verify", json={"token": t, "device_id": "gate-1"}).status_code == 200


def test_tampered_payload_rejected(env):
    client, _, _ = env
    body, mac = issue(client).split(".")
    forged = tokens._b64e(tokens._b64d(body).replace(b'"h1"', b'"h2"')) + "." + mac
    r = client.post("/verify", json={"token": forged, "device_id": "gate-1"})
    assert r.json()["reason"] == "bad_signature"


def test_wrong_key_rejected(env):
    client, clock, _ = env
    other = tokens.sign(tokens.new_pass("h1", int(clock.t), 60), b"x" * 32)
    assert client.post("/verify", json={"token": other, "device_id": "g"}).json()["reason"] == "bad_signature"


@pytest.mark.parametrize("bad", ["", "abc", "a.b.c", "!!!.???"])
def test_malformed_rejected(env, bad):
    client, _, _ = env
    r = client.post("/verify", json={"token": bad or "x", "device_id": "g"})
    assert r.status_code in (401, 422)


def test_future_pass_rejected(env):
    client, clock, _ = env
    future = tokens.sign(tokens.new_pass("h1", int(clock.t) + 30, 60), KEY)
    assert client.post("/verify", json={"token": future, "device_id": "g"}).json()["reason"] == "not_yet_valid"


def test_revoked_holder_cannot_issue_or_enter(env):
    client, _, _ = env
    t = issue(client, "h9")
    assert client.post("/holders/h9/revoke").status_code == 204
    assert client.post("/verify", json={"token": t, "device_id": "g"}).json()["reason"] == "revoked"
    assert client.post("/passes", json={"holder_id": "h9"}).status_code == 403


def test_rate_limit_per_device(env):
    client, clock, _ = env
    codes = [client.post("/verify", json={"token": "x.y", "device_id": "spam"}).status_code for _ in range(12)]
    assert codes[:10] == [401] * 10 and codes[10:] == [429, 429]
    other = client.post("/verify", json={"token": "x.y", "device_id": "other"})
    assert other.status_code == 401          # one device's limit does not block another
    clock.t += 1                             # 5 tokens refill per second
    assert client.post("/verify", json={"token": "x.y", "device_id": "spam"}).status_code == 401


def test_input_validation(env):
    client, _, _ = env
    assert client.post("/passes", json={"holder_id": ""}).status_code == 422
    assert client.post("/passes", json={"holder_id": "x" * 65}).status_code == 422


def test_exactly_one_of_50_concurrent_scans_admitted():
    store = GateStore(rate_per_sec=1000, burst=1000)
    client = TestClient(create_app(KEY, Clock(), store))
    t = issue(client)
    results, start = [], threading.Barrier(50)

    def scan(i):
        start.wait()
        results.append(client.post("/verify", json={"token": t, "device_id": f"g{i}"}).status_code)

    threads = [threading.Thread(target=scan, args=(i,)) for i in range(50)]
    for th in threads: th.start()
    for th in threads: th.join()
    assert results.count(200) == 1 and results.count(409) == 49


def test_store_claim_race_200_rounds():
    """Repeat the double-scan race at the store level: one winner every round."""
    store = GateStore()
    for r in range(200):
        wins, start = [], threading.Barrier(16)

        def go():
            start.wait()
            wins.append(store.claim(f"p{r}", 10**9, 0))

        ts = [threading.Thread(target=go) for _ in range(16)]
        for t in ts: t.start()
        for t in ts: t.join()
        assert wins.count(True) == 1
