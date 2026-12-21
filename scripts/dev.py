"""Build, check and run the synthetic sandbox on Windows, macOS and Linux."""
import argparse
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from time import monotonic, sleep

ROOT = Path(__file__).resolve().parents[1]
GATEWAY = ROOT / "bin" / ("gateway.exe" if os.name == "nt" else "gateway")


def run(*command, **kwargs):
    print("+", *map(str, command), flush=True)
    return subprocess.run(command, cwd=ROOT, check=True, **kwargs)


def check_tools():
    if sys.version_info < (3, 11):
        raise RuntimeError("Python 3.11 or newer is required")
    for tool in ("go", "node", "npm.cmd" if os.name == "nt" else "npm"):
        if not shutil.which(tool):
            raise RuntimeError(f"Required tool is missing from PATH: {tool}")
    expected = "v" + (ROOT / ".nvmrc").read_text().strip()
    actual = run("node", "--version", capture_output=True, text=True).stdout.strip()
    if actual != expected:
        raise RuntimeError(f"Use Node {expected}, found {actual}. See .nvmrc.")
    run("go", "version")


def check_observation_build_inputs():
    # go:embed hashes physical bytes; Git cleanliness does not prove LF checkout.
    for path in sorted((ROOT / "packages/observations").glob("*.sql")):
        if b"\r" in path.read_bytes():
            raise RuntimeError(
                f"Observation SQL must use canonical LF: {path.relative_to(ROOT)}. "
                "Build from a fresh clone; preserve applied SQL and digest guards."
            )


def build(output_root=ROOT):
    check_observation_build_inputs()
    check_tools()
    (output_root / "artifacts").mkdir(parents=True, exist_ok=True)
    gateway = output_root / GATEWAY.relative_to(ROOT)
    gateway.parent.mkdir(parents=True, exist_ok=True)
    replay = run(sys.executable, "apps/fraud-ai/baseline.py", stdout=subprocess.PIPE).stdout
    features = run("go", "run", "./apps/fraud-worker", input=replay, stdout=subprocess.PIPE).stdout
    for name, data in (("replay", replay), ("features", features)):
        path = output_root / "artifacts" / f"{name}.tmp"
        path.write_bytes(data)
        path.replace(path.with_suffix(".json"))
    build_env = {**os.environ, "CGO_ENABLED": "0"}
    run("go", "build", "-trimpath", "-o", str(gateway), "./apps/fraud-gateway", env=build_env)
    worker = gateway.with_name("worker.exe" if os.name == "nt" else "worker")
    run("go", "build", "-trimpath", "-o", str(worker), "./apps/fraud-worker", env=build_env)
    signer = gateway.with_name("sign.exe" if os.name == "nt" else "sign")
    run("go", "build", "-trimpath", "-o", str(signer), "./tools/sign", env=build_env)
    command = ["npm.cmd" if os.name == "nt" else "npm", "run", "build", "--workspace", "@lmps/fraud-api"]
    if output_root != ROOT:
        command.extend(["--", "--outDir", str(output_root / "apps/fraud-api/dist")])
    run(*command)


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def serve():
    # Fail before launching either child if a required port is occupied.
    for port in (13000, 18080):
        with socket.create_server(("127.0.0.1", port)):
            pass
    gateway = subprocess.Popen([str(GATEWAY)], cwd=ROOT)
    api = None
    try:
        deadline = monotonic() + 10
        while True:
            if gateway.poll() is not None:
                raise RuntimeError("Gateway exited during startup")
            try:
                with socket.create_connection(("127.0.0.1", 18080), timeout=0.2):
                    break
            except OSError:
                if monotonic() >= deadline:
                    raise RuntimeError("Gateway startup timed out")
                sleep(0.05)
        api = subprocess.Popen(["node", "apps/fraud-api/dist/main.js"], cwd=ROOT)
        print("Sandbox: http://127.0.0.1:13000 (Ctrl+C to stop)", flush=True)
        while api.poll() is None:
            if gateway.poll() is not None:
                raise RuntimeError("Gateway exited while the sandbox was running")
            sleep(0.2)
        if api.returncode:
            raise RuntimeError(f"API exited with code {api.returncode}")
    finally:
        if api is not None:
            stop(api)
        stop(gateway)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("build", "test", "run"))
    command = parser.parse_args().command
    build()
    if command == "test":
        unformatted = run("gofmt", "-l", "apps", "packages", "tools", "internal", "tests", capture_output=True, text=True).stdout
        if unformatted.strip():
            raise RuntimeError("Run gofmt on:\n" + unformatted)
        run("go", "test", "./...")
        run("go", "vet", "./...")
        run("node", "--test", "tests/contracts/cases.cjs")
        run(sys.executable, "-m", "unittest", "discover", "-s", "apps/fraud-ai")
        run(sys.executable, "-m", "unittest", "discover", "-s", "tests/unit", "-t", ".", "-p", "test_*.py")
        run(sys.executable, "-m", "tests.smoke.replay")
        run(sys.executable, "-m", "tests.smoke.mtls")
        run(sys.executable, "Plan/progress.py")
    elif command == "run":
        serve()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except (RuntimeError, OSError, subprocess.CalledProcessError) as error:
        print(f"Sandbox failed: {error}", file=sys.stderr)
        sys.exit(1)
