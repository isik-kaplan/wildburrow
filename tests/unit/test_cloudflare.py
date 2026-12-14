import json
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
import requests
from requests.adapters import BaseAdapter

from wildburrow.config import ConfigError
from wildburrow.dns.base import DNSError
from wildburrow.dns.cloudflare import CloudflareDNS, CloudflareSettings

TOKEN = "cf-token"


class FakeCloudflare:
    def __init__(self, zones: dict[str, str]) -> None:
        self.zones = zones
        self.records: dict[str, dict] = {}
        self.requests: list[tuple[str, str]] = []
        self.queried: list[str] = []
        self.failures: dict[int, requests.Response | Exception] = {}
        self.timeouts: list[object] = []

    def __call__(self, request: requests.PreparedRequest) -> requests.Response:
        assert request.headers["Authorization"] == f"Bearer {TOKEN}"
        url = urlsplit(request.url)
        params = {key: values[0] for key, values in parse_qs(url.query).items()}
        # A response that isn't ok is falsy, so it's checked against None.
        if (failure := self.failures.get(len(self.requests))) is not None:
            self.requests.append((request.method, url.path))
            if isinstance(failure, Exception):
                raise failure
            return failure
        self.requests.append((request.method, url.path))
        path = url.path.removeprefix("/client/v4")
        if path == "/zones":
            assert request.method == "GET"
            name = params["name"]
            self.queried.append(name)
            result = [{"id": self.zones[name], "name": name}] if name in self.zones else []
            return self.ok(result)
        zone, _, rest = path.removeprefix("/zones/").partition("/")
        assert zone in self.zones.values()
        if request.method == "POST":
            record = {"id": f"r{len(self.records)}", **json.loads(request.body)}  # type: ignore[arg-type]
            self.records[record["id"]] = record
            return self.ok(record)
        if request.method == "DELETE":
            del self.records[rest.removeprefix("dns_records/")]
            return self.ok({})
        assert request.method == "GET"
        name = params["name"]
        return self.ok([r for r in self.records.values() if r["name"] == name])

    @staticmethod
    def ok(result: object) -> requests.Response:
        return answer(200, json.dumps({"success": True, "errors": [], "result": result}))


def answer(status: int, text: str) -> requests.Response:
    found = requests.Response()
    found.status_code, found._content = status, text.encode()
    return found


class Adapter(BaseAdapter):
    """Hands every request to the fake, as Cloudflare would answer it."""

    def __init__(self, fake: FakeCloudflare) -> None:
        super().__init__()
        self.fake = fake

    def send(self, request: requests.PreparedRequest, **options: Any) -> requests.Response:  # type: ignore[override]
        self.fake.timeouts.append(options["timeout"])
        return self.fake(request)

    def close(self) -> None:
        pass


def provider(fake: FakeCloudflare, **settings: str) -> CloudflareDNS:
    session = requests.Session()
    session.mount("https://", Adapter(fake))
    return CloudflareDNS(CloudflareSettings(**({"api_token": TOKEN} | settings)), session)


async def test_txt_records_land_in_the_closest_zone() -> None:
    fake = FakeCloudflare({"example.com": "z1", "sub.example.com": "z2"})
    dns = provider(fake)
    record = await dns.create_txt("_acme-challenge.a.sub.example.com", "value")
    assert record == ("z2", "r0")
    assert fake.records["r0"] == {
        "id": "r0", "type": "TXT", "name": "_acme-challenge.a.sub.example.com", "content": "value", "ttl": 60,
    }  # fmt: skip
    await dns.create_txt("_acme-challenge.b.sub.example.com", "other")
    assert [p for m, p in fake.requests if p.endswith("/zones")] == ["/client/v4/zones"] * 3
    await dns.delete_txt(record)
    assert "r0" not in fake.records
    await dns.aclose()


async def test_cname_is_created_once() -> None:
    fake = FakeCloudflare({"example.com": "z1"})
    dns = provider(fake)
    await dns.ensure_cname("*.foo.tunnel.example.com", "tunnel.example.com")
    await dns.ensure_cname("*.foo.tunnel.example.com", "tunnel.example.com")
    assert fake.queried == ["foo.tunnel.example.com", "tunnel.example.com", "example.com"]
    assert list(fake.records.values()) == [
        {"id": "r0", "type": "CNAME", "name": "*.foo.tunnel.example.com", "content": "tunnel.example.com",
         "ttl": 1, "proxied": False},
    ]  # fmt: skip


OPERATIONS = {
    "create_txt": lambda dns: dns.create_txt("_acme-challenge.example.com", "v"),
    "delete_txt": lambda dns: dns.delete_txt(("z1", "r0")),
    "ensure_cname": lambda dns: dns.ensure_cname("app.example.com", "example.com"),
}


@pytest.mark.parametrize(
    ("failure", "message"),
    [
        (answer(200, json.dumps({"success": False, "errors": [{"code": 9109}]})), "[{'code': 9109}]"),
        (answer(502, "<html>bad gateway</html>"), "Expecting value: line 1 column 1 (char 0)"),
        (requests.ConnectionError("refused"), "refused"),
    ],
)
@pytest.mark.parametrize(
    ("operation", "request_number", "call"),
    [
        ("create_txt", 0, "GET /zones"),
        ("create_txt", 2, "POST /zones/z1/dns_records"),
        ("delete_txt", 0, "DELETE /zones/z1/dns_records/r0"),
        ("ensure_cname", 2, "GET /zones/z1/dns_records"),
        ("ensure_cname", 3, "POST /zones/z1/dns_records"),
    ],
)
async def test_api_failures_raise_dns_errors(
    failure: requests.Response | Exception, message: str, operation: str, request_number: int, call: str
) -> None:
    fake = FakeCloudflare({"example.com": "z1"})
    fake.failures[request_number] = failure
    with pytest.raises(DNSError) as error:
        await OPERATIONS[operation](provider(fake))
    assert str(error.value) == f"Cloudflare {call}: {message}"


async def test_missing_zone() -> None:
    fake = FakeCloudflare({})
    with pytest.raises(DNSError) as error:
        await provider(fake).create_txt("x.example.org", "v")
    assert str(error.value) == "no Cloudflare zone found for x.example.org"
    assert fake.queried == ["x.example.org", "example.org"]


async def test_requests_are_bounded_in_time() -> None:
    fake = FakeCloudflare({"example.com": "z1"})
    await provider(fake).ensure_cname("app.example.com", "example.com")
    assert fake.timeouts == [30] * 4


def test_a_session_of_its_own_is_made_unless_given() -> None:
    dns = CloudflareDNS(CloudflareSettings(api_token=TOKEN))
    assert isinstance(dns._session, requests.Session)
    assert dns._session.headers["Authorization"] == f"Bearer {TOKEN}"


def test_token_is_required() -> None:
    with pytest.raises(ConfigError) as error:
        provider(FakeCloudflare({}), api_token="")
    assert str(error.value) == "api_token is empty"
