"""VHQ-008 — Technology version extractor from JS bundles, HTTP headers, and HTML fingerprints.

Parses response HTML and headers to extract concrete technology versions
for enrichment of outdated components and tech stack tables.
"""

from __future__ import annotations

import re

logger_for_module = __import__("logging").getLogger(__name__)

_NEXT_BUILD_ID_RE = re.compile(r"/_next/static/([a-zA-Z0-9_-]+)/", re.IGNORECASE)
_NEXT_DATA_VERSION_RE = re.compile(r'"buildId"\s*:\s*"([^"]+)"', re.IGNORECASE)
_REACT_VERSION_RE = re.compile(r"react(?:\.production\.min)?\.js/([\d.]+)", re.IGNORECASE)
_VUE_VERSION_RE = re.compile(r"vue(?:\.runtime)?\.js/([\d.]+)", re.IGNORECASE)
_ANGULAR_VERSION_RE = re.compile(r"angular(?:\.min)?\.js/([\d.]+)", re.IGNORECASE)
_WP_VERSION_RE = re.compile(r"wp-includes/js/wp-embed\.min\.js\?ver=([\d.]+)", re.IGNORECASE)
_BOOTSTRAP_VERSION_RE = re.compile(r"bootstrap(?:\.min)?\.css/([\d.]+)", re.IGNORECASE)
_JQUERY_VERSION_RE = re.compile(r"jquery(?:\.min)?\.js[\?ver=]([\d.]+)", re.IGNORECASE)
_GENERAL_VERSION_RE = re.compile(r"([\w.-]+)/([\d]+\.[\d]+(?:\.[\d]+)?)", re.IGNORECASE)
