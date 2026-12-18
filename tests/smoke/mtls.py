"""Exercise the real API-to-gateway mTLS path with ephemeral synthetic certificates."""
import json
import os
import ssl
import subprocess
import tempfile
from contextlib import ExitStack
from http.client import RemoteDisconnected
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from tests.smoke.replay import request, start


def main():
    root = Path(__file__).resolve().parents[2]
    with tempfile.TemporaryDirectory(dir=root / "artifacts") as directory, ExitStack() as stack:
        pki = Path(directory)
        subprocess.run(["go", "run", "./tools/testpki", "--out", str(pki)], cwd=root, check=True)

        def context(name=None):
            tls = ssl.create_default_context(cafile=pki / "ca.crt")
            tls.minimum_version = ssl.TLSVersion.TLSv1_3
            if name:
                tls.load_cert_chain(pki / f"{name}.crt", pki / f"{name}.key")
            return tls

        env = {**os.environ, "LMPS_ENV": "ci", "LMPS_GATEWAY_TLS_CONFIG": str(pki / "server-config.json"),
               "LMPS_API_TLS_CONFIG": str(pki / "client-config.json")}
        gateway = root / "bin" / ("gateway.exe" if os.name == "nt" else "gateway")
        gateway_process = start(stack, [str(gateway)], 18080, "/readyz", 204, context=context("client"), env=env)
        api = start(stack, ["node", "apps/fraud-api/dist/main.js"], 13000, "/api/healthz", 204, env=env)
        batch = json.loads(request(13000, "/api/replay", 200))
        request(13000, "/api/readyz", 204)
        assert batch["mode"] == "SYNTHETIC" and len(batch["rows"]) == 74
        assert batch["rows"] == json.loads(request(18080, "/v1/replay", 200, context=context("client")))
        request(18080, "/v1/replay", 200, context=context("rotated"))
        request(18080, "/v1/replay", 403, context=context("unknown"))
        for name in (None, "expired"):
            try:
                request(18080, "/v1/replay", 200, context=context(name))
            except (ssl.SSLError, RemoteDisconnected, ConnectionResetError):
                pass
            else:
                raise AssertionError("TLS accepted a missing or expired client certificate")
        api.terminate()
        api.wait(timeout=5)
        env["LMPS_API_TLS_CONFIG"] = str(pki / "unknown-config.json")
        denied_api = start(stack, ["node", "apps/fraud-api/dist/main.js"], 13000, "/api/healthz", 204, env=env)
        request(13000, "/api/replay", 503)
        request(13000, "/api/readyz", 503)
        denied_api.terminate()
        denied_api.wait(timeout=5)
        gateway_process.terminate()
        gateway_process.wait(timeout=5)

        class InvalidGateway(BaseHTTPRequestHandler):
            def do_GET(self):
                # A TLS-valid peer still must obey status and response-size limits.
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                body = b"{}" if self.path == "/readyz" else b"[]" + b" " * (1024 * 1024)
                try:
                    self.wfile.write(body)
                except OSError:
                    pass

            def log_message(self, *_):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 18080), InvalidGateway)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(pki / "server.crt", pki / "server.key")
        tls.load_verify_locations(pki / "ca.crt")
        tls.verify_mode = ssl.CERT_REQUIRED
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        stack.callback(server.server_close)
        stack.callback(thread.join, 5)
        stack.callback(server.shutdown)
        env["LMPS_API_TLS_CONFIG"] = str(pki / "client-config.json")
        start(stack, ["node", "apps/fraud-api/dist/main.js"], 13000, "/api/healthz", 204, env=env)
        request(13000, "/api/readyz", 503)
        request(13000, "/api/replay", 503)
        print("API-to-gateway mTLS, rotation, unknown identity and expiry smoke checks passed")


if __name__ == "__main__":
    main()
