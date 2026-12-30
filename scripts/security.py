"""Run pinned local security tools without printing detected secrets."""
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    for command in ("gitleaks", "govulncheck"):
        if not shutil.which(command):
            raise RuntimeError(f"Missing {command}; see docs/development/guide.md")
    version = subprocess.check_output(["gitleaks", "version"], text=True).strip()
    if version != "8.30.1":
        raise RuntimeError("Use Gitleaks 8.30.1")
    config = ["--config", str(ROOT / ".gitleaks.toml")]
    # Verify that the scanner rejects a synthetic canary, with output redacted.
    canary = (b"-----BEGIN " + b"PRIVATE KEY-----\n" + b"synthetic" * 10
              + b"\n-----END " + b"PRIVATE KEY-----\n")
    check = subprocess.run(
        ["gitleaks", "stdin", *config, "--redact=100", "--no-banner"], input=canary,
        capture_output=True, check=False,
    )
    if check.returncode != 1:
        raise RuntimeError("Secret scanner canary was not detected")
    # Include uncommitted source while respecting ignored credentials and builds.
    names = subprocess.check_output(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"], cwd=ROOT,
    ).decode("utf-8").split("\0")
    report = ROOT / "artifacts" / "gitleaks-working-tree.json"
    report.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="lmps-secret-scan-") as directory:
        for name in filter(None, names):
            source = ROOT / name
            if source.is_symlink():
                raise RuntimeError("Refusing to scan a source symlink")
            if not source.is_file():
                continue
            target = Path(directory) / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
        subprocess.run(
            ["gitleaks", "dir", ".", *config, "--redact=100", "--no-banner",
             "--report-format=json", "--report-path", str(report)],
            cwd=directory, check=True,
        )
    subprocess.run(["gitleaks", "git", *config, "--redact=100", "--no-banner"], cwd=ROOT, check=True)
    # Package loaders must use the selected toolchain, not an older Go launcher.
    go_root = subprocess.check_output(["go", "env", "GOROOT"], cwd=ROOT, text=True).strip()
    env = {**os.environ, "PATH": str(Path(go_root) / "bin") + os.pathsep + os.environ["PATH"]}
    subprocess.run(["govulncheck", "./..."], cwd=ROOT, env=env, check=True)
    print("Secret scanner canary, working tree, history and Go vulnerability checks passed")


if __name__ == "__main__":
    main()
