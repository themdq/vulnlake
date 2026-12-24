"""Retries against a real server on localhost."""

from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

import pytest

from vulnlake import http


class ScriptedServer(HTTPServer):
    """Answers each request with the next status in `script`."""

    script: list[int]
    requests: int = 0


class Handler(BaseHTTPRequestHandler):
    server: ScriptedServer

    def do_GET(self) -> None:
        self.server.requests += 1
        self.send_response(self.server.script.pop(0))
        self.send_header("Content-Length", "4")
        self.end_headers()
        self.wfile.write(b"body")

    def do_POST(self) -> None:
        self.server.requests += 1
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(self.server.script.pop(0))
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass


@pytest.fixture
def server() -> Iterator[ScriptedServer]:
    with ScriptedServer(("127.0.0.1", 0), Handler) as server:
        Thread(target=server.serve_forever, daemon=True).start()
        yield server
        server.shutdown()


def get(server: ScriptedServer) -> bytes | None:
    return http.get(f"http://127.0.0.1:{server.server_port}/", attempts=3, first_wait=0)


def test_temporary_errors_are_retried(server: ScriptedServer) -> None:
    server.script = [503, 429, 200]

    assert get(server) == b"body"


def test_gives_up_after_the_last_attempt(server: ScriptedServer) -> None:
    server.script = [503, 503, 503]

    with pytest.raises(OSError, match="503"):
        get(server)


@pytest.mark.parametrize("status", [403, 404])
def test_missing_file_returns_none_without_a_retry(server: ScriptedServer, status: int) -> None:
    server.script = [status]

    assert get(server) is None
    assert server.requests == 1


def test_other_client_errors_fail_without_a_retry(server: ScriptedServer) -> None:
    server.script = [400]

    with pytest.raises(OSError, match="400"):
        get(server)
    assert server.requests == 1


def test_post_sends_the_body_again_on_a_retry(server: ScriptedServer) -> None:
    server.script = [503, 200]
    url = f"http://127.0.0.1:{server.server_port}/"

    assert http.post(url, b"question", attempts=3, first_wait=0) == b"question"
    assert server.requests == 2
