"""Handwritten bank requests should verify the server like the generated client, with ``ssl_ca_cert``.

``fixtures/tls`` holds a test CA and a certificate it signed for 127.0.0.1/localhost, valid
for 100 years. The CA's private key was discarded, so nothing else can be signed with it.
"""

import ssl
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from hindsight_client import Hindsight
from hindsight_client_api.models.bank_profile_response import BankProfileResponse
from hindsight_client_api.models.disposition_traits import DispositionTraits

METHODS = ["acreate_bank", "aget_bank_config", "aupdate_bank_config", "areset_bank_config"]
TLS = Path(__file__).parent / "fixtures" / "tls"
CA = str(TLS / "ca.pem")


PROFILE = BankProfileResponse(
    bank_id="test",
    name="test",
    mission="test",
    disposition=DispositionTraits(skepticism=3, literalism=3, empathy=3),
)


@dataclass
class TLSServer:
    """A running stand-in, and the paths of the requests it received."""

    url: str
    seen: list[str]


@pytest.fixture
async def server(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[TLSServer]:
    """A Hindsight stand-in served over TLS, with a certificate the test CA signed."""
    # The routes follow HTTPS_PROXY (trust_env); one set on the machine would intercept the call.
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    seen: list[str] = []

    async def handler(request: web.Request) -> web.Response:
        seen.append(request.path)
        return web.json_response(PROFILE.to_dict())

    app = web.Application()
    app.router.add_route("*", "/{path:.*}", handler)
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(TLS / "server.pem", TLS / "server-key.pem")
    test_server = TestServer(app)
    await test_server.start_server(ssl=context)
    try:
        yield TLSServer(url=str(test_server.make_url("")), seen=seen)
    finally:
        await test_server.close()


@pytest.mark.parametrize("method", METHODS)
async def test_bank_routes_trust_the_configured_ca(server: TLSServer, method: str) -> None:
    client = Hindsight(base_url=server.url, ssl_ca_cert=CA, timeout=5)
    try:
        await getattr(client, method)("test")
    finally:
        await client.aclose()

    suffix = "" if method == "acreate_bank" else "/config"
    assert server.seen == [f"/v1/default/banks/test{suffix}"]


@pytest.mark.parametrize("method", METHODS)
async def test_bank_routes_reject_a_server_the_system_trust_store_does_not_know(server: TLSServer, method: str) -> None:
    client = Hindsight(base_url=server.url, timeout=5)
    try:
        with pytest.raises(aiohttp.ClientConnectorCertificateError):
            await getattr(client, method)("test")
    finally:
        await client.aclose()

    assert server.seen == []


async def test_generated_routes_trust_the_configured_ca(server: TLSServer) -> None:
    client = Hindsight(base_url=server.url, ssl_ca_cert=CA, timeout=5)
    try:
        # Unparsed: only the TLS handshake matters, not the stand-in's response body.
        await client.banks.list_banks_without_preload_content()
    finally:
        await client.aclose()

    assert server.seen == ["/v1/default/banks"]
