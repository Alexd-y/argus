"""BKL-005: nginx configuration validation (parse test).

Tests:
- api.conf exists and is parseable
- Contains required security headers
- SSE location has correct proxy settings
- Rate limiting is configured
- Auth endpoints have stricter rate limit zone
- Health check endpoint proxies to backend
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ARGUS_ROOT = Path(__file__).resolve().parent.parent.parent
# api.conf is generated at container start from api.conf.template by
# docker-entrypoint.sh (envsubst); the template is the committed source of
# truth (1a146e83 untracked the generated file).
NGINX_API_CONF_TEMPLATE = ARGUS_ROOT / "infra" / "nginx" / "conf.d" / "api.conf.template"

# Stand-in values for the three envsubst placeholders, mirroring what
# docker-entrypoint.sh exports (values only need to be syntactically
# plausible — assertions check structure, not rendered CORS origins).
_TEMPLATE_SUBSTITUTIONS = {
    "${ARGUS_CORS_MAP_ENTRIES}": '    "https://app.example.com" $scheme://$host;',
    "${ARGUS_PROXY_API_KEY_HEADER}": '        proxy_set_header   X-API-Key "test";',
    "${ARGUS_RESOLVER}": "127.0.0.11",
}


@pytest.fixture(scope="module")
def nginx_content() -> str:
    """Render api.conf.template the way docker-entrypoint.sh does."""
    assert NGINX_API_CONF_TEMPLATE.exists(), f"Not found: {NGINX_API_CONF_TEMPLATE}"
    content = NGINX_API_CONF_TEMPLATE.read_text(encoding="utf-8")
    for placeholder, value in _TEMPLATE_SUBSTITUTIONS.items():
        content = content.replace(placeholder, value)
    return content


class TestNginxApiConfStructure:
    """BKL-005: api.conf must have well-formed nginx directives."""

    def test_file_exists(self) -> None:
        assert NGINX_API_CONF_TEMPLATE.exists()
        assert NGINX_API_CONF_TEMPLATE.is_file()

    def test_has_per_request_upstream_resolution(self, nginx_content: str) -> None:
        # 568e3512: no static upstream{} blocks — upstreams resolve per
        # request via the runtime DNS resolver so recreated backends are
        # picked up without an nginx reload.
        assert re.search(r'set\s+\$upstream_backend\s+"backend:8000"', nginx_content)
        assert re.search(r"resolver\s+\S+\s+valid=", nginx_content)

    def test_proxy_pass_uses_upstream_variable(self, nginx_content: str) -> None:
        assert re.search(r"proxy_pass\s+http://\$upstream_backend", nginx_content)

    def test_has_server_block(self, nginx_content: str) -> None:
        assert re.search(r"server\s*\{", nginx_content)

    def test_listen_directive_present(self, nginx_content: str) -> None:
        assert "listen" in nginx_content
        assert re.search(r"listen\s+80", nginx_content)


class TestNginxSecurityHeaders:
    """BKL-005: api.conf must set security headers."""

    def test_x_frame_options(self, nginx_content: str) -> None:
        assert "X-Frame-Options" in nginx_content

    def test_x_content_type_options(self, nginx_content: str) -> None:
        assert "X-Content-Type-Options" in nginx_content
        assert "nosniff" in nginx_content

    def test_referrer_policy(self, nginx_content: str) -> None:
        assert "Referrer-Policy" in nginx_content

    def test_permissions_policy(self, nginx_content: str) -> None:
        assert "Permissions-Policy" in nginx_content


class TestNginxRateLimiting:
    """BKL-005: api.conf must configure rate limiting."""

    def test_has_limit_req_zone(self, nginx_content: str) -> None:
        zones = re.findall(r"limit_req_zone\s+\S+\s+zone=(\w+)", nginx_content)
        assert len(zones) >= 2, "Must have at least 2 rate limit zones (api + auth)"

    def test_api_zone_exists(self, nginx_content: str) -> None:
        assert re.search(r"zone=api:", nginx_content)

    def test_auth_zone_exists(self, nginx_content: str) -> None:
        assert re.search(r"zone=auth:", nginx_content)

    def test_auth_rate_is_stricter(self, nginx_content: str) -> None:
        api_rate = re.search(r"zone=api:\S+\s+rate=(\d+)r/s", nginx_content)
        auth_rate = re.search(r"zone=auth:\S+\s+rate=(\d+)r/s", nginx_content)
        assert api_rate and auth_rate
        assert int(auth_rate.group(1)) < int(api_rate.group(1)), (
            "Auth rate limit must be stricter than API rate limit"
        )


class TestNginxSSESupport:
    """BKL-005: SSE location for scan events must have correct proxy settings."""

    def test_scans_location_exists(self, nginx_content: str) -> None:
        # The SSE endpoint is a regex location (the prefix form caused
        # redirect loops behind Vercel/Cloudflare — see template comment).
        assert re.search(r"location\s+~\s+\^/api/v1/scans/", nginx_content)

    def test_sse_proxy_buffering_off(self, nginx_content: str) -> None:
        assert "proxy_buffering" in nginx_content
        scan_block = _extract_location_block(nginx_content, "/api/v1/scans/")
        if scan_block:
            assert "proxy_buffering" in scan_block
            assert "off" in scan_block

    def test_sse_chunked_off(self, nginx_content: str) -> None:
        scan_block = _extract_location_block(nginx_content, "/api/v1/scans/")
        if scan_block:
            assert "chunked_transfer_encoding" in scan_block

    def test_sse_long_read_timeout(self, nginx_content: str) -> None:
        scan_block = _extract_location_block(nginx_content, "/api/v1/scans/")
        if scan_block:
            timeout_match = re.search(r"proxy_read_timeout\s+(\d+)s", scan_block)
            assert timeout_match, "SSE location must have proxy_read_timeout"
            assert int(timeout_match.group(1)) >= 600, (
                "SSE proxy_read_timeout must be >= 600s for long-lived connections"
            )


class TestNginxCORSHeaders:
    """BKL-005: api.conf must include CORS headers for API routes."""

    def test_cors_origin_header(self, nginx_content: str) -> None:
        assert "Access-Control-Allow-Origin" in nginx_content

    def test_cors_methods_header(self, nginx_content: str) -> None:
        assert "Access-Control-Allow-Methods" in nginx_content

    def test_cors_headers_header(self, nginx_content: str) -> None:
        assert "Access-Control-Allow-Headers" in nginx_content

    def test_cors_options_handling(self, nginx_content: str) -> None:
        assert "OPTIONS" in nginx_content
        assert "return 204" in nginx_content


class TestNginxHealthCheck:
    """BKL-005: health endpoint must proxy to backend."""

    def test_health_location_exists(self, nginx_content: str) -> None:
        assert re.search(r"location\s+/health", nginx_content)

    def test_health_proxies_to_backend(self, nginx_content: str) -> None:
        health_block = _extract_location_block(nginx_content, "/health")
        if health_block:
            assert "proxy_pass" in health_block
            assert "/health" in health_block


def _extract_location_block(content: str, location_regex: str) -> str | None:
    """Extract the body of the first location block whose header matches.

    ``location_regex`` is matched against the location header text, so both
    prefix (``/health``) and regex (``\\^/api/v1/scans/``) forms resolve.
    """
    match = None
    for m in re.finditer(r"location\s+([^\{]+)\{", content):
        if re.search(location_regex, m.group(1)):
            match = m
            break
    if not match:
        return None
    start = match.end()
    depth = 1
    for i in range(start, len(content)):
        if content[i] == "{":
            depth += 1
        elif content[i] == "}":
            depth -= 1
            if depth == 0:
                return content[start:i]
    return None
