"""The outbound client every adapter must use (design §6)."""

from __future__ import annotations

import httpx
import pytest

from bosworth.actors.egress import (
    MAX_RESPONSE_BYTES,
    EgressClient,
    EgressFailed,
    EgressRefused,
    TokenBucket,
)

HOST = "api.todoist.com"


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0
        self.slept: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


def client(handler, clock=None, *, deadline=25.0, bucket=None) -> EgressClient:
    clock = clock or Clock()
    return EgressClient(
        tenant_id="tn_a",
        actor_id="todoist",
        hosts=frozenset({HOST}),
        bucket=bucket or TokenBucket(clock=clock),
        deadline=clock() + deadline,
        transport=httpx.MockTransport(handler),
        clock=clock,
        wall=lambda: 0.0,
        sleep=clock.sleep,
    )


def ok(_request):
    return httpx.Response(200, json={"ok": True})


@pytest.mark.parametrize(
    "url",
    [
        "http://api.todoist.com/x",
        "https://evil.example/x",
        "https://api.todoist.com.evil.example/x",
        "https://user@api.todoist.com/x",
        "https://api.todoist.com:8443/x",
        "https://api.todoist.com/x\n",
        "file:///etc/passwd",
    ],
)
def test_refuses_anything_but_https_to_manifest_hosts(url):
    seen = []
    with client(lambda r: seen.append(r) or ok(r)) as http, pytest.raises(EgressRefused):
        http.get(url)
    assert seen == []


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_refuses_write_methods(method):
    with client(ok) as http, pytest.raises(EgressRefused, match="read methods"):
        http.request(method, f"https://{HOST}/tasks")


def test_does_not_follow_redirects():
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(302, headers={"location": "https://evil.example/steal"})

    with client(handler) as http:
        response = http.get(f"https://{HOST}/tasks")
    assert response.status_code == 302
    assert [str(r.url) for r in seen] == [f"https://{HOST}/tasks"]


def test_retries_twice_on_5xx_then_returns_the_last_answer():
    clock = Clock()
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(503)

    with client(handler, clock) as http:
        response = http.get(f"https://{HOST}/tasks")
    assert response.status_code == 503
    assert len(calls) == 3 and len(clock.slept) == 2


def test_honours_retry_after_on_429():
    clock = Clock()
    answers = iter([httpx.Response(429, headers={"retry-after": "3"}), httpx.Response(200)])
    with client(lambda r: next(answers), clock) as http:
        assert http.get(f"https://{HOST}/tasks").status_code == 200
    assert clock.slept == [3.0]


def test_does_not_retry_other_client_errors():
    calls = []
    with client(lambda r: calls.append(r) or httpx.Response(401)) as http:
        assert http.get(f"https://{HOST}/me").status_code == 401
    assert len(calls) == 1


def test_never_waits_past_the_deadline():
    clock = Clock()
    handler = lambda r: httpx.Response(429, headers={"retry-after": "8"})  # noqa: E731
    with client(handler, clock, deadline=5.0) as http, pytest.raises(EgressFailed) as exc:
        http.get(f"https://{HOST}/tasks")
    assert exc.value.reason == "rate_limited"
    assert clock.slept == []


def test_response_cap():
    big = b"x" * (MAX_RESPONSE_BYTES + 1)
    with (
        client(lambda r: httpx.Response(200, content=big)) as http,
        pytest.raises(EgressFailed, match="too_large"),
    ):
        http.get(f"https://{HOST}/tasks")


def test_timeout_is_a_failure_not_a_crash():
    def handler(request):
        raise httpx.ReadTimeout("slow", request=request)

    with client(handler) as http, pytest.raises(EgressFailed, match="timeout"):
        http.get(f"https://{HOST}/tasks")


def test_token_bucket_limits_each_tenant_and_actor_separately():
    clock = Clock()
    bucket = TokenBucket(rate=1.0, burst=2, clock=clock)
    assert [bucket.take(("a", "todoist")) for _ in range(3)] == [True, True, False]
    assert bucket.take(("b", "todoist")) and bucket.take(("a", "github"))
    clock.now += 1.0
    assert bucket.take(("a", "todoist"))


def test_rate_limited_requests_are_not_sent():
    clock = Clock()
    bucket = TokenBucket(rate=0.001, burst=1, clock=clock)
    calls = []
    with client(lambda r: calls.append(r) or ok(r), clock, bucket=bucket) as http:
        http.get(f"https://{HOST}/a")
        with pytest.raises(EgressFailed, match="rate_limited"):
            http.get(f"https://{HOST}/b")
    assert len(calls) == 1


def test_an_empty_bucket_is_waited_for_briefly_rather_than_failing():
    clock = Clock()
    bucket = TokenBucket(rate=2.0, burst=1, clock=clock)
    calls = []
    with client(lambda r: calls.append(r) or ok(r), clock, bucket=bucket) as http:
        http.get(f"https://{HOST}/a")
        http.get(f"https://{HOST}/b")  # the bucket refills in half a second
    assert len(calls) == 2
    assert clock.slept == [pytest.approx(0.5)]


def test_a_bucket_wait_that_would_pass_the_deadline_fails_at_once():
    clock = Clock()
    bucket = TokenBucket(rate=2.0, burst=1, clock=clock)
    calls = []
    with client(lambda r: calls.append(r) or ok(r), clock, deadline=0.3, bucket=bucket) as http:
        http.get(f"https://{HOST}/a")
        with pytest.raises(EgressFailed, match="rate_limited"):
            http.get(f"https://{HOST}/b")
    assert len(calls) == 1 and clock.slept == []


def test_retry_after_longer_than_our_backoff_is_honoured():
    clock = Clock()
    answers = iter([httpx.Response(429, headers={"retry-after": "12"}), httpx.Response(200)])
    with client(lambda r: next(answers), clock) as http:
        assert http.get(f"https://{HOST}/tasks").status_code == 200
    assert clock.slept == [12.0]  # not cut to our own eight-second backoff cap


def test_retry_after_past_the_deadline_is_not_retried_early():
    clock = Clock()
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(429, headers={"retry-after": "60"})

    with client(handler, clock) as http, pytest.raises(EgressFailed) as exc:
        http.get(f"https://{HOST}/tasks")
    assert exc.value.reason == "rate_limited"
    assert len(calls) == 1 and clock.slept == []


def test_deadline_holds_while_a_body_trickles_in():
    clock = Clock()

    class Trickle(httpx.SyncByteStream):
        def __iter__(self):
            for _ in range(10):
                clock.now += 9.0  # each chunk arrives inside the read timeout
                yield b"x"

    def handler(request):
        return httpx.Response(200, stream=Trickle())

    with client(handler, clock) as http, pytest.raises(EgressFailed) as exc:
        http.get(f"https://{HOST}/tasks")
    assert exc.value.reason == "deadline"
    assert clock.now - 1000.0 < 25.0 + 9.0  # stopped at the first chunk past the deadline
