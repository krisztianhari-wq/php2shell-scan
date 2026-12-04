"""Regressziós tesztek: törzs-limit, kliens-kulcs (IPv6 /64), kliensenkénti egyidejűség.
Futtatás: .venv/bin/python -m pytest tests"""
import asyncio

from fastapi.testclient import TestClient

from app import main, scanner


def test_client_key():
    k = main._client_key
    assert k("1.2.3.4") == "1.2.3.4"
    assert k("2001:db8:1:2:aaaa::1") == k("2001:db8:1:2:bbbb::9") == "2001:db8:1:2::/64"
    assert k("2001:db8:1:3::1") != k("2001:db8:1:2::1")
    assert k("::ffff:1.2.3.4") == "1.2.3.4"
    assert k("nem-ip") == "nem-ip"


def _client():
    main._hits.clear()
    main._running.clear()
    return TestClient(main.app)


def test_body_too_large():
    c = _client()
    assert c.post("/api/scan", content=b"x" * 5000).status_code == 413
    def gen():  # chunked, Content-Length nélkül
        for _ in range(10):
            yield b"y" * 1000
    assert c.post("/api/scan", content=gen()).status_code == 413
    assert c.post("/api/scan", json={"target": "1.2.3.4"}).status_code == 400  # normál kérés átmegy


def test_rate_ipv6_slash64():
    main._hits.clear()
    async def go():
        return [await main._rate_ok(f"2001:db8:1:2::{i:x}") for i in range(main.RATE_PER_MIN + 1)]
    ok = asyncio.run(go())
    assert all(ok[:-1]) and ok[-1] is False


def test_per_client_concurrency(monkeypatch):
    c = _client()
    monkeypatch.setattr(scanner, "normalize_target", lambda t: "example.com")
    main._running.add(main._client_key("testclient"))
    r = c.post("/api/scan", json={"target": "example.com"})
    assert r.status_code == 429 and r.json()["error"] == "busy"


def test_running_released(monkeypatch):
    c = _client()
    monkeypatch.setattr(scanner, "normalize_target", lambda t: "example.com")
    async def fake(host, extended=False):
        return {"findings": [], "resolved": True}
    monkeypatch.setattr(scanner, "scan", fake)
    assert c.post("/api/scan", json={"target": "example.com"}).status_code == 200
    assert not main._running
