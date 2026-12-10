"""API tests using the inline worker and a stubbed scanner (no network)."""
import os

os.environ.setdefault("CERTAINLY_USE_INLINE_WORKER", "true")
os.environ.setdefault("CERTAINLY_MAX_TARGETS_PER_REQUEST", "3")

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from certainly import jobs  # noqa: E402
from certainly.config import get_settings  # noqa: E402
from certainly.models import HostResult  # noqa: E402
from certainly.version import format_build_line, get_build_info  # noqa: E402


@pytest.fixture(autouse=True)
def _stub_scanner(monkeypatch):
    """Replace the real network scanner with a deterministic stub."""
    def fake_analyze_targets(raws, **kwargs):
        results = []
        for raw in raws:
            results.append(HostResult(
                target=raw, hostname=raw, port=443, reachable=True,
                score=95, grade="A+",
            ))
        return results

    monkeypatch.setattr(jobs, "analyze_targets", fake_analyze_targets)
    yield


@pytest.fixture
def client():
    get_settings.cache_clear()
    from certainly.main import app
    return TestClient(app)


def test_health(client):
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"


def test_version_endpoint(client):
    res = client.get("/api/version")
    assert res.status_code == 200
    body = res.json()
    # Every field resolves to a non-empty string so the footer never blanks.
    assert body["version"]
    assert body["commit"]
    assert body["build_date"]


def test_version_uses_injected_env(client, monkeypatch):
    from certainly import version as version_mod

    version_mod.get_build_info.cache_clear()
    monkeypatch.setenv("CERTAINLY_VERSION", "9.9.9")
    # CI passes the full sha; the footer shows the short form.
    monkeypatch.setenv("CERTAINLY_GIT_COMMIT", "abc1234" + "0" * 33)
    monkeypatch.setenv("CERTAINLY_BUILD_DATE", "2026-01-01T00:00:00Z")
    try:
        body = client.get("/api/version").json()
        assert body == {
            "version": "9.9.9",
            "commit": "abc1234",
            "build_date": "2026-01-01T00:00:00Z",
        }
    finally:
        version_mod.get_build_info.cache_clear()


def test_index_renders_build_line_in_footer(client):
    # The build line is rendered into the HTML server-side, so it is present
    # (and visible) without relying on client JS or the /api/version fetch.
    body = client.get("/").text
    line = format_build_line(get_build_info())
    assert line  # always at least "v<version>"
    assert line in body
    assert "<!--BUILD_INFO-->" not in body


def test_share_page_renders_build_line(client):
    body = client.get("/s/whatever").text
    assert format_build_line(get_build_info()) in body


def test_format_build_line_variants():
    assert format_build_line(
        {"version": "1.4.0", "commit": "abc1234", "build_date": "2026-01-01T00:00:00Z"}
    ) == "v1.4.0 · abc1234 · built 2026-01-01T00:00:00Z"
    # Local dev: unknown commit is omitted, dev build date is labelled.
    assert format_build_line(
        {"version": "1.0.0", "commit": "unknown", "build_date": "dev"}
    ) == "v1.0.0 · dev build"


def test_config_exposes_limit(client):
    res = client.get("/api/config")
    assert res.status_code == 200
    assert res.json()["max_targets_per_request"] == 3


def test_default_target_limit_is_300(monkeypatch):
    # The shipped default (no env override) lets a single request carry 300 hosts.
    from certainly.config import Settings

    monkeypatch.delenv("CERTAINLY_MAX_TARGETS_PER_REQUEST", raising=False)
    assert Settings().max_targets_per_request == 300


def test_openapi_docs_served(client):
    # Interactive API docs are discoverable: Swagger UI, ReDoc and the schema.
    assert client.get("/docs").status_code == 200
    assert client.get("/redoc").status_code == 200
    assert client.get("/openapi.json").status_code == 200


def test_scan_end_to_end_inline(client):
    res = client.post("/api/scan", json={"targets": ["example.com", "test.com"]})
    assert res.status_code == 200
    body = res.json()
    job_id = body["job_id"]
    assert body["status"] in {"queued", "finished"}

    # Inline worker runs synchronously, so results are ready immediately.
    result = client.get(f"/api/jobs/{job_id}")
    assert result.status_code == 200
    job = result.json()
    assert job["status"] == "finished"
    assert len(job["results"]) == 2
    assert job["results"][0]["grade"] == "A+"
    # Client simulation is opt-in: absent by default.
    assert job["results"][0]["client_sim_checked"] is False
    assert job["results"][0]["client_simulations"] == []


def test_scan_with_client_simulation(client, monkeypatch):
    """simulate_clients=true populates per-host client simulations end to end."""
    from certainly.models import CipherResult, KeyExchangeGroup, ProtocolResult

    def fake(raws, **kwargs):
        protos = [
            ProtocolResult(name=n, supported=n in {"TLSv1.2", "TLSv1.3"},
                           secure=n in {"TLSv1.2", "TLSv1.3"})
            for n in ("SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3")
        ]
        return [
            HostResult(
                target=raw, hostname=raw, port=443, reachable=True, grade="A+",
                supports_tls13=True, protocols=protos,
                ciphers=[CipherResult(name="TLS_AES_128_GCM_SHA256",
                                      protocol="TLSv1.3", bits=128,
                                      forward_secrecy=True, strong=True, aead=True)],
                key_exchange_groups=[KeyExchangeGroup(name="x25519", code=0x001D,
                                                      kind="classical", preferred=True)],
                kex_groups_checked=True, preferred_kex_group="x25519",
                forward_secrecy=True,
            )
            for raw in raws
        ]

    monkeypatch.setattr(jobs, "analyze_targets", fake)
    body = client.post("/api/scan",
                       json={"targets": ["example.com"], "simulate_clients": True}).json()
    job = client.get(f"/api/jobs/{body['job_id']}").json()
    host = job["results"][0]
    assert host["client_sim_checked"] is True
    sims = {s["client_id"]: s for s in host["client_simulations"]}
    assert len(sims) >= 10
    # IE 6 can't speak TLS 1.2+; a modern browser negotiates TLS 1.3.
    assert sims["ie6-xp"]["connects"] is False
    assert sims["chrome-131-win10"]["connects"] is True
    assert sims["chrome-131-win10"]["protocol"] == "TLSv1.3"


def test_scan_rejects_too_many_targets(client):
    res = client.post("/api/scan", json={"targets": ["a.com", "b.com", "c.com", "d.com"]})
    assert res.status_code == 422


def test_scan_rejects_empty(client):
    res = client.post("/api/scan", json={"targets": ["  "]})
    assert res.status_code == 422


def test_unknown_job_404(client):
    res = client.get("/api/jobs/does-not-exist")
    assert res.status_code == 404


def test_status_endpoint(client):
    res = client.post("/api/scan", json={"targets": ["example.com"]})
    job_id = res.json()["job_id"]
    status = client.get(f"/api/jobs/{job_id}/status")
    assert status.status_code == 200
    assert status.json()["status"] == "finished"
    assert status.json()["total"] == 1


# --- Public sharing --------------------------------------------------------
def test_config_exposes_sharing(client):
    cfg = client.get("/api/config").json()
    assert cfg["enable_sharing"] is True
    assert cfg["share_ttl_seconds"] > 0


def test_scan_not_shared_by_default(client):
    res = client.post("/api/scan", json={"targets": ["example.com"]})
    body = res.json()
    assert body["share_id"] is None
    assert body["share_url"] is None
    job = client.get(f"/api/jobs/{body['job_id']}").json()
    assert job["share_id"] is None


def test_scan_with_share_creates_public_share(client):
    res = client.post(
        "/api/scan", json={"targets": ["example.com", "test.com"], "share": True}
    )
    body = res.json()
    assert body["share_id"]
    assert body["share_url"].endswith(f"/s/{body['share_id']}")

    # The shared result is publicly retrievable and carries the full results.
    shared = client.get(f"/api/shares/{body['share_id']}")
    assert shared.status_code == 200
    payload = shared.json()
    assert payload["status"] == "finished"
    assert len(payload["results"]) == 2
    assert payload["share_expires_at"] is not None


def test_unknown_share_404(client):
    res = client.get("/api/shares/nonexistent-token")
    assert res.status_code == 404


def test_share_page_is_served(client):
    res = client.get("/s/whatever")
    assert res.status_code == 200
    assert "text/html" in res.headers["content-type"]
