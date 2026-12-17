"""Exercise the local gateway, API and compiled UI without payment infrastructure."""
import json
from contextlib import ExitStack
from http.client import HTTPConnection
from subprocess import Popen
from time import sleep


def request(port, path, expected, method="GET"):
    connection = HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        connection.request(method, path)
        response = connection.getresponse()
        assert response.status == expected, (path, response.status)
        return response.read()
    finally:
        connection.close()


def start(stack, command, port, path, expected):
    process = Popen(command)
    stack.callback(process.wait, timeout=5)
    stack.callback(process.terminate)
    for _ in range(100):
        assert process.poll() is None, command
        try:
            request(port, path, expected)
            return
        except ConnectionRefusedError:
            sleep(0.05)
    raise TimeoutError(command)


with ExitStack() as stack:
    start(stack, ["node", "apps/fraud-api/dist/main.js"], 13000, "/", 200)
    request(13000, "/api/replay", 503)
    start(stack, ["./bin/gateway"], 18080, "/healthz", 204)
    request(18080, "/transfer", 404, "POST")
    request(13000, "/transfer", 404, "POST")
    batch = json.loads(request(13000, "/api/replay", 200))
    rows = batch["rows"]
    assert batch["mode"] == "SYNTHETIC"
    assert len(rows) == len({row["reference"] for row in rows}) == 74
    assert {row["action"] for row in rows} == {"ALLOW", "MONITOR", "BLOCK"}
    assert rows[-1]["score"] == 100 and rows[-1]["action"] == "BLOCK"
    print("Replay smoke test passed")
