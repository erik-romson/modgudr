"""The strict HTTP subset of `docker.sock`: what is parsed, what is refused, what is built."""

from __future__ import annotations

import asyncio

import pytest

from modgudr.broker.docker.http import (
    MAX_BODY,
    MAX_HEAD,
    MAX_HEADERS,
    HttpError,
    Request,
    encode_chunk,
    encode_request,
    encode_request_head,
    iter_body,
    read_body,
    read_request,
    read_response,
)


def stream(data: bytes, *, eof: bool = True) -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    reader.feed_data(data)
    if eof:
        reader.feed_eof()
    return reader


async def parse(data: bytes) -> Request:
    request = await read_request(stream(data))
    assert request is not None
    return request


def get(target: str, *headers: str) -> bytes:
    return "\r\n".join([f"GET {target} HTTP/1.1", *headers, "", ""]).encode("latin-1")


async def test_a_request_is_parsed() -> None:
    request = await parse(get("/v1.47/info?a=1&b=x%20y+z&c=", "Host: d", "X-Y:  spaced\t"))
    assert (request.method, request.path) == ("GET", "/v1.47/info")
    assert request.query == (("a", "1"), ("b", "x y z"), ("c", ""))
    assert request.headers == (("Host", "d"), ("X-Y", "spaced"))
    assert request.framing is None
    assert request.keep_alive
    assert not request.expects_continue


async def test_a_closed_connection_is_no_request() -> None:
    assert await read_request(stream(b"")) is None
    assert await read_request(stream(b"GET / HTTP/1.1\r\nHost:")) is None


async def test_keep_alive() -> None:
    assert not (await parse(b"GET /_ping HTTP/1.0\r\n\r\n")).keep_alive
    assert not (await parse(b"GET /_ping HTTP/1.0\r\nConnection: keep-alive\r\n\r\n")).keep_alive
    assert not (await parse(get("/_ping", "Connection: Upgrade, Close"))).keep_alive


async def test_expect_needs_a_body_and_http_1_1() -> None:
    expect = "Expect: 100-Continue"
    assert (await parse(get("/x", expect, "Content-Length: 1"))).expects_continue
    assert not (await parse(get("/x", expect))).expects_continue
    old = b"POST /x HTTP/1.0\r\nExpect: 100-continue\r\nContent-Length: 1\r\n\r\n"
    assert not (await parse(old)).expects_continue


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(get("/x", "Content-Length: 1", "Transfer-Encoding: chunked"), id="cl-and-te"),
        pytest.param(get("/x", "Content-Length: 1", "Content-Length: 1"), id="two-cl"),
        pytest.param(get("/x", "Content-Length: -1"), id="negative-cl"),
        pytest.param(get("/x", "Content-Length: +1"), id="signed-cl"),
        pytest.param(get("/x", "Content-Length: 1, 1"), id="cl-list"),
        pytest.param(get("/x", "Content-Length:"), id="empty-cl"),
        pytest.param(get("/x", "Content-Length: " + "9" * 5000), id="huge-cl"),
        pytest.param(get("/x", "Content-Length: \xb2"), id="superscript-cl"),
        pytest.param(get("/x", "Transfer-Encoding: chunked, identity"), id="te-list"),
        pytest.param(get("/x", "Transfer-Encoding: Chunked"), id="te-case"),
        pytest.param(get("/x", *["Transfer-Encoding: chunked"] * 2), id="two-te"),
        pytest.param(get("/x", "A: b", " folded"), id="folded"),
        pytest.param(get("/x", "A: b", "\tfolded: x"), id="folded-tab"),
        pytest.param(get("/x", "A : b"), id="space-before-colon"),
        pytest.param(get("/x", "no colon"), id="no-colon"),
        pytest.param(get("/x", "A: b\nContent-Length: 1"), id="bare-lf"),
        pytest.param(get("/x", "A: b\rc"), id="bare-cr"),
        pytest.param(get("/x", "A: b\0"), id="nul-in-value"),
        pytest.param(get("/x", "Expect: something"), id="expect"),
        pytest.param(get("/x", *["A: b"] * (MAX_HEADERS + 1)), id="101-headers"),
        pytest.param(get("/x", "A: " + "b" * MAX_HEAD), id="long-head"),
        pytest.param(get("/v1.47/containers/../images/json"), id="dot-dot"),
        pytest.param(get("/v1.47/%2e%2e/info"), id="escaped-dot-dot"),
        pytest.param(get("/v1%2E47/info"), id="escaped-dot"),
        pytest.param(get("/v1.47/%252e%252e/info"), id="twice-escaped-dot-dot"),
        pytest.param(get("//info"), id="double-slash"),
        pytest.param(get("/a%2F/info"), id="escaped-double-slash"),
        pytest.param(get("/a%00"), id="escaped-nul"),
        pytest.param(get("/a%0d%0ab"), id="escaped-crlf"),
        pytest.param(get("/a%7f"), id="escaped-del"),
        pytest.param(get("/a%c3%b8"), id="escaped-utf8"),
        pytest.param(get("/a%zz"), id="bad-escape"),
        pytest.param(get("/a?b=%zz"), id="bad-query-escape"),
        pytest.param(get("/a?b=%ff"), id="query-not-utf8"),
        pytest.param(get("/a?b"), id="query-without-value"),
        pytest.param(get("/a#b"), id="fragment"),
        pytest.param(get("/\xf8"), id="not-ascii"),
        pytest.param(get("http://d/info"), id="absolute-form"),
        pytest.param(get("*"), id="asterisk-form"),
        pytest.param(b"get /x HTTP/1.1\r\n\r\n", id="lowercase-method"),
        pytest.param(b"GET  /x HTTP/1.1\r\n\r\n", id="two-spaces"),
        pytest.param(b"GET /x HTTP/2.0\r\n\r\n", id="http-2"),
        pytest.param(b"GET /x\r\n\r\n", id="http-0.9"),
        pytest.param(b"\r\nGET /x HTTP/1.1\r\n\r\n", id="leading-empty-line"),
    ],
)
async def test_a_head_outside_the_subset_is_refused(data: bytes) -> None:
    with pytest.raises(HttpError) as info:
        await read_request(stream(data))
    assert info.value.status == 400


async def test_a_head_at_the_limits_is_accepted() -> None:
    assert len((await parse(get("/x", *["A: b"] * MAX_HEADERS))).headers) == MAX_HEADERS
    padding = MAX_HEAD - len(get("/x", "A: "))
    await parse(get("/x", "A: " + "b" * padding))
    with pytest.raises(HttpError, match="the head is larger than"):
        await parse(get("/x", "A: " + "b" * (padding + 1)))


# --- bodies --------------------------------------------------------------------------------------


async def test_bodies_are_read_without_their_framing() -> None:
    rest = b"GET /next"
    for framing, data in ((5, b"hello"), ("chunked", b"2\r\nhe\r\n3\r\nllo\r\n0\r\n\r\n")):
        reader = stream(data + rest)
        assert await read_body(reader, framing, MAX_BODY) == b"hello"  # pyright: ignore[reportArgumentType]
        assert await reader.read() == rest
    assert await read_body(stream(b"hello"), "close", MAX_BODY) == b"hello"


@pytest.mark.parametrize(
    "data",
    [
        b"5;a=b\r\nhello\r\n0\r\n\r\n",
        b"0\r\nTrailer: x\r\n\r\n",
        b"5\r\nhelloX\r\n0\r\n\r\n",
        b"-5\r\nhello\r\n0\r\n\r\n",
        b"0x5\r\nhello\r\n0\r\n\r\n",
        b" 5\r\nhello\r\n0\r\n\r\n",
        b"\r\n",
        b"5\nhello\r\n0\r\n\r\n",
        b"000000005\r\nhello\r\n0\r\n\r\n",
    ],
    ids=["extension", "trailer", "long", "negative", "0x", "space", "empty", "bare-lf", "digits"],
)
async def test_malformed_chunks_are_refused(data: bytes) -> None:
    with pytest.raises(HttpError) as info:
        await read_body(stream(data), "chunked", MAX_BODY)
    assert info.value.status == 400


async def test_a_body_over_the_limit_is_refused() -> None:
    assert len(await read_body(stream(b"x" * 10), 10, 10)) == 10
    # The length alone is enough: nothing of the body has arrived.
    with pytest.raises(HttpError) as info:
        await read_body(stream(b"", eof=False), 11, 10)
    assert info.value.status == 413
    with pytest.raises(HttpError) as info:
        await read_body(stream(encode_chunk(b"x" * 6) * 2, eof=False), "chunked", 10)
    assert info.value.status == 413


@pytest.mark.parametrize("framing", [5, "chunked"])
async def test_a_body_that_stops_early_is_an_error(framing: int | str) -> None:
    data = b"hel" if framing == 5 else b"5\r\nhel"
    with pytest.raises(asyncio.IncompleteReadError):
        async for _ in iter_body(stream(data), framing):  # pyright: ignore[reportArgumentType]
            pass


# --- responses and what the proxy builds ---------------------------------------------------------


@pytest.mark.parametrize(
    ("method", "head", "framing"),
    [
        ("GET", "200 OK\r\nContent-Length: 3", 3),
        ("GET", "200 OK\r\nTransfer-Encoding: chunked", "chunked"),
        ("GET", "200 OK\r\nX: y", "close"),
        ("GET", "200\r\nX: y", "close"),
        ("HEAD", "200 OK\r\nContent-Length: 3", 0),
        ("POST", "204 No Content\r\nX: y", 0),
        ("GET", "304 Not Modified\r\nX: y", 0),
    ],
)
async def test_how_an_answer_ends(method: str, head: str, framing: object) -> None:
    response = await read_response(stream(f"HTTP/1.1 {head}\r\n\r\n".encode()), method)
    assert response is not None
    assert response.framing == framing


async def test_a_malformed_answer_is_an_error() -> None:
    for data in (b"hello\r\n\r\n", b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n"):
        with pytest.raises(HttpError):
            await read_response(stream(data), "GET")


async def test_a_request_is_built_from_its_parts() -> None:
    built = encode_request("POST", "/v1.47/a b%?#:@/c", [("q", "x&y=ø"), ("e", "")], (), b"body")
    assert built == (
        b"POST /v1.47/a%20b%25%3F%23:@/c?q=x%26y%3D%C3%B8&e= HTTP/1.1\r\n"
        b"Host: docker\r\nConnection: close\r\nContent-Length: 4\r\n\r\nbody"
    )
    parsed = await parse(built)
    assert parsed.path == "/v1.47/a b%?#:@/c"
    assert parsed.query == (("q", "x&y=ø"), ("e", ""))
    assert b"Content-Length" not in encode_request("GET", "/_ping")


async def test_a_head_is_built_for_a_body_that_follows() -> None:
    headers = [("Content-Type", "application/x-tar")]
    built = encode_request_head("POST", "/v1.44/build", [("version", "1")], headers, 1024**3)
    assert built == (
        b"POST /v1.44/build?version=1 HTTP/1.1\r\nHost: docker\r\n"
        b"Content-Type: application/x-tar\r\nConnection: close\r\n"
        b"Content-Length: 1073741824\r\n\r\n"
    )
    parsed = await parse(built)
    assert parsed.framing == 1024**3
    assert encode_request_head("GET", "/_ping") == encode_request("GET", "/_ping")
