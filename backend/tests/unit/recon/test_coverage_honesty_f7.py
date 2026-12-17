"""F7-F / REAL-VAL-20 — honest coverage: login rate-limit probe and robots/sitemap.

The scan must not invent coverage: a rate-limit finding is only emitted on a
*confirmed* login form (HTTP 200 + password input, not a WAF/bot-challenge page),
and robots.txt / sitemap.xml / security.txt count as "found" only on a real HTTP 200
response of the right content type, never on a challenge page.
"""

from __future__ import annotations

import asyncio

import src.recon.robots_sitemap_analyzer as rsa
import src.recon.vulnerability_analysis.active_scan.web_vuln_heuristics as wvh

_VERCEL_CHALLENGE = (
    "<!DOCTYPE html><html><head><title>Vercel Security Checkpoint</title></head>"
    "<body>Checking your browser…</body></html>"
)
_REAL_LOGIN = (
    "<!DOCTYPE html><html><body><form method='post'>"
    "<input name='email' type='text'><input name='password' type='password'>"
    "<button>Sign in</button></form></body></html>"
)


class _Resp:
    def __init__(self, status_code: int, text: str = "", headers: dict | None = None):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}


class _FakeClient:
    """Minimal async httpx stand-in: canned GET bodies per path, scripted POST codes."""

    def __init__(self, *, get_map: dict[str, _Resp], post_codes: list[int]):
        self._get_map = get_map
        self._post_codes = list(post_codes)
        self.posts: list[str] = []

    async def get(self, url: str, *args, **kwargs):
        for key, resp in self._get_map.items():
            if url.endswith(key):
                return resp
        return _Resp(404)

    async def post(self, url: str, *args, **kwargs):
        self.posts.append(url)
        code = self._post_codes.pop(0) if self._post_codes else 200
        return _Resp(code)


def _run_rate_limit(get_map, post_codes):
    client = _FakeClient(get_map=get_map, post_codes=post_codes)
    out = asyncio.run(wvh._baseline_rate_limit_signal(client, "https://svalbard.ca", [44]))
    return out, client


# --------------------------------------------------------------------------- #
# Login rate-limit probe (REAL-VAL-20 part 2)
# --------------------------------------------------------------------------- #


def test_rate_limit_skips_waf_challenge_login():
    """A guessed /login that serves a Vercel challenge is NOT a login endpoint."""
    out, client = _run_rate_limit({"/login": _Resp(200, _VERCEL_CHALLENGE)}, [200] * 5)
    assert out == []
    assert client.posts == []  # never POSTed — nothing confirmed


def test_rate_limit_skips_non_200_login():
    out, _ = _run_rate_limit({"/login": _Resp(302, "")}, [200] * 5)
    assert out == []


def test_rate_limit_skips_page_without_password_input():
    out, _ = _run_rate_limit(
        {"/login": _Resp(200, "<html><body>SPA shell</body></html>")}, [200] * 5
    )
    assert out == []


def test_rate_limit_emits_on_confirmed_form_without_429():
    out, client = _run_rate_limit({"/login": _Resp(200, _REAL_LOGIN)}, [200, 401, 401, 401, 401])
    assert len(out) == 1
    f = out[0]
    assert f["type"] == "rate_limit"
    assert len(client.posts) == 5  # POST-based test, not GET burst
    assert "POST" in f["data"]["evidence"]
    assert "429" not in f["data"]["name"] or "No HTTP 429" in f["data"]["name"]


def test_rate_limit_suppressed_when_429_seen():
    out, _ = _run_rate_limit({"/login": _Resp(200, _REAL_LOGIN)}, [401, 401, 429, 401, 401])
    assert out == []


# --------------------------------------------------------------------------- #
# robots / sitemap honesty (REAL-VAL-20 part 3)
# --------------------------------------------------------------------------- #


def test_challenge_and_classification_helpers():
    assert rsa._looks_like_challenge(_VERCEL_CHALLENGE) is True
    assert rsa._looks_like_challenge("User-agent: *\nDisallow: /admin") is False
    assert rsa._is_textual("text/plain; charset=utf-8") is True
    assert rsa._is_textual("text/html") is False
    assert rsa._is_textual("text/html", allow_html=True) is True
    assert rsa._is_textual("application/xml", allow_xml=True) is True
    assert rsa._looks_like_xml("<?xml version='1.0'?><urlset></urlset>") is True
    assert rsa._looks_like_xml(_VERCEL_CHALLENGE) is False
    assert rsa._is_security_txt("Contact: mailto:security@x.ca\nExpires: 2027-01-01") is True
    assert rsa._is_security_txt("<html>nope</html>") is False


def _patch_fetch(monkeypatch, responses: dict[str, tuple[int, str, str]]):
    async def fake_fetch(client, url):
        for key, triple in responses.items():
            if url.endswith(key):
                return triple
        return (404, "", "")

    monkeypatch.setattr(rsa, "_fetch_text", fake_fetch)
    monkeypatch.setattr(rsa, "sink_raw_text", lambda **kw: None)
    monkeypatch.setattr(rsa, "sink_raw_json", lambda **kw: None)


def test_robots_waf_challenge_is_not_found(monkeypatch):
    """A challenge page at robots.txt/sitemap.xml must NOT read as 'found'."""
    _patch_fetch(
        monkeypatch,
        {
            "robots.txt": (200, "text/html", _VERCEL_CHALLENGE),
            "sitemap.xml": (200, "text/html", _VERCEL_CHALLENGE),
            "sitemap_index.xml": (403, "text/html", ""),
            "security.txt": (404, "", ""),
        },
    )
    out = asyncio.run(
        rsa.analyze_robots_sitemap_and_sink("https://svalbard.ca", tenant_id="t-1", scan_id="s-1")
    )
    assert out["robots_found"] is False
    assert out["sitemap_found"] is False
    assert out["security_txt_found"] is False
    assert out["blocked_by_waf"] is True
    assert out["limitation"]


def test_robots_real_files_are_found(monkeypatch):
    _patch_fetch(
        monkeypatch,
        {
            "robots.txt": (
                200,
                "text/plain",
                "User-agent: *\nDisallow: /admin\nSitemap: /sitemap.xml",
            ),
            "sitemap.xml": (
                200,
                "application/xml",
                "<?xml version='1.0'?><urlset><url><loc>https://svalbard.ca/</loc></url></urlset>",
            ),
            "sitemap_index.xml": (404, "", ""),
            "security.txt": (
                200,
                "text/plain",
                "Contact: mailto:security@svalbard.ca\nExpires: 2027-01-01T00:00:00Z",
            ),
        },
    )
    out = asyncio.run(
        rsa.analyze_robots_sitemap_and_sink("https://svalbard.ca", tenant_id="t-1", scan_id="s-1")
    )
    assert out["robots_found"] is True
    assert out["sitemap_found"] is True
    assert out["security_txt_found"] is True
    assert out["blocked_by_waf"] is False
    assert out["limitation"] == ""
