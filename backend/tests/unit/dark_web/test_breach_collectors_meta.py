"""F3-E3: breach collectors emit a report-safe masked identity + secret FORM.

HIBP / LeakCheck never expose a password (identity only). DeHashed knows the
secret form (plaintext vs hashed + algorithm) and emits it — never the value.
"""

from __future__ import annotations

import asyncio

from src.intel.dark_web.collectors.breach_hibp import HibpBreachCollector
from src.intel.dark_web.collectors.breach_leak_apis import (
    DehashedCollector,
    LeakCheckCollector,
)
from src.intel.dark_web.contracts import DarkWebSelector, SelectorKind


class _FakeClient:
    def __init__(self, available: bool, data: object) -> None:
        self._available = available
        self._data = data

    def is_available(self) -> bool:
        return self._available

    async def query(self, **_: object) -> dict:
        return {"data": self._data}


def _email_sel() -> DarkWebSelector:
    return DarkWebSelector(id="s1", kind=SelectorKind.EMAIL, value="victim@corp.test")


def test_hibp_sets_masked_identity_no_secret() -> None:
    c = HibpBreachCollector(client=_FakeClient(True, [{"Name": "BigBreach"}]))
    out = asyncio.run(c.collect(_email_sel()))
    assert out, "expected a breach record"
    r = out[0]
    assert r.extra["masked_identity"] == "v***@corp.test"
    assert "victim@corp.test" not in r.extra["masked_identity"]
    # HIBP never returns a password form.
    assert "secret_kind" not in r.extra or not r.extra.get("secret_kind")


def test_leakcheck_sets_masked_identity_only() -> None:
    c = LeakCheckCollector(client=_FakeClient(True, [{"source": {"name": "DumpX"}}]))
    out = asyncio.run(c.collect(_email_sel()))
    assert out
    assert out[0].extra["masked_identity"] == "v***@corp.test"


def test_dehashed_plaintext_secret_form() -> None:
    c = DehashedCollector(
        client=_FakeClient(True, [{"database_name": "LeakA", "password": "hunter2"}])
    )
    r = asyncio.run(c.collect(_email_sel()))[0]
    assert r.extra["masked_identity"] == "v***@corp.test"
    assert r.extra["secret_kind"] == "plaintext"
    assert r.extra["algorithm"] == ""
    # The plaintext value must never appear anywhere in the record.
    assert "hunter2" not in r.content
    assert "hunter2" not in "".join(str(v) for v in r.extra.values())


def test_dehashed_hashed_secret_infers_algorithm() -> None:
    c = DehashedCollector(
        client=_FakeClient(
            True,
            [{"database_name": "LeakB", "hashed_password": "5f4dcc3b5aa765d61d8327deb882cf99"}],
        )
    )
    r = asyncio.run(c.collect(_email_sel()))[0]
    assert r.extra["secret_kind"] == "hashed"
    assert r.extra["algorithm"] == "md5"
    assert "5f4dcc3b5aa765d61d8327deb882cf99" not in r.content


def test_dehashed_explicit_hash_type_wins() -> None:
    c = DehashedCollector(
        client=_FakeClient(
            True,
            [{"database_name": "LeakC", "hashed_password": "whatever", "hash_type": "bcrypt"}],
        )
    )
    r = asyncio.run(c.collect(_email_sel()))[0]
    assert r.extra["secret_kind"] == "hashed"
    assert r.extra["algorithm"] == "bcrypt"


def test_dehashed_no_secret() -> None:
    c = DehashedCollector(client=_FakeClient(True, [{"database_name": "LeakD"}]))
    r = asyncio.run(c.collect(_email_sel()))[0]
    assert r.extra["secret_kind"] == ""
    assert r.extra["algorithm"] == ""
    assert r.extra["password_present"] is False
