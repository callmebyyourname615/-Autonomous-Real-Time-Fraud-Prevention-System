"""Exercise the local gateway and API without a UI or payment infrastructure."""
import json
import os
import socket
from contextlib import ExitStack
from http.client import HTTPConnection, HTTPSConnection
from pathlib import Path
from subprocess import Popen
from time import sleep


def request(port, path, expected, method="GET", context=None):
    connection = (HTTPSConnection("127.0.0.1", port, timeout=3, context=context) if context
                  else HTTPConnection("127.0.0.1", port, timeout=3))
    try:
        connection.request(method, path)
        response = connection.getresponse()
        assert response.status == expected, (path, response.status)
        return response.read()
    finally:
        connection.close()


def start(stack, command, port, path, expected, context=None, env=None):
    with socket.create_server(("127.0.0.1", port)):
        pass
    process = Popen(command, env=env)
    stack.callback(process.wait, timeout=5)
    stack.callback(process.terminate)
    for _ in range(100):
        assert process.poll() is None, command
        try:
            request(port, path, expected, context=context)
            return process
        except ConnectionRefusedError:
            sleep(0.05)
    raise TimeoutError(command)


def main():
    env = {key: value for key, value in os.environ.items()
           if key not in ("LMPS_API_TLS_CONFIG", "LMPS_GATEWAY_TLS_CONFIG")}
    with ExitStack() as stack:
        start(stack, ["node", "apps/fraud-api/dist/main.js"], 13000, "/api/healthz", 204, env=env)
        request(13000, "/api/replay", 503)
        request(13000, "/api/readyz", 503)
        gateway = Path("bin") / ("gateway.exe" if os.name == "nt" else "gateway")
        start(stack, [str(gateway.resolve())], 18080, "/healthz", 204, env=env)
        request(18080, "/readyz", 204)
        request(13000, "/api/readyz", 204)
        request(18080, "/transfer", 404, "POST")
        request(13000, "/transfer", 404, "POST")
        batch = json.loads(request(13000, "/api/replay", 200))
        rows = batch["rows"]
        assert batch["mode"] == "SYNTHETIC"
        assert len(rows) == len({row["reference"] for row in rows}) == 74
        assert {row["action"] for row in rows} == {"ALLOW", "MONITOR", "BLOCK"}
        assert {action: sum(row["action"] == action for row in rows)
                for action in ("ALLOW", "MONITOR", "BLOCK")} == {"ALLOW": 61, "MONITOR": 10, "BLOCK": 3}
        assert rows[-1]["score"] == 100 and rows[-1]["action"] == "BLOCK"
        metrics = request(18080, "/metrics", 200)
        assert b"lmps_http_request_duration_seconds" in metrics
        print("Replay smoke test passed")


if __name__ == "__main__":
    main()
