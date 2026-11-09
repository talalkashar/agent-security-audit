"""Smoke test an installed agent-security-audit (a wheel in a clean venv), not the source tree.

Run it with the venv's Python, from any folder:

    <venv>/bin/python scripts/smoke_installed.py

It runs the installed console scripts as a user would: `asa --version`, `asa list` (every catalog check is there, so
no catalog .toml was left out of the wheel), `asa show AUTH-01`, `asa-mcp` on empty stdin, an `asa install` dry run
(reads the packaged SKILL.md) and an `asa scan` of the local lab in both modes. Nothing leaves 127.0.0.1.
"""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import sys
import sysconfig
import tempfile
import time
import tomllib
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = Path(sysconfig.get_path("scripts"))
EXE = ".exe" if os.name == "nt" else ""


def run(args, **kw):
    cmd = [str(BIN / (args[0] + EXE))] + args[1:]
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", timeout=600, **kw)
    if proc.returncode != 0:
        raise SystemExit(f"{' '.join(args)} exited {proc.returncode}\n{proc.stdout}\n{proc.stderr}")
    return proc.stdout


def check(ok, message):
    if not ok:
        raise SystemExit("FAIL: " + message)
    print("ok:", message)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def scan_lab(mode, work):
    port = free_port()
    lab = subprocess.Popen([str(BIN / ("asa" + EXE)), "lab", "--mode", mode, "--port", str(port)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        url = f"http://127.0.0.1:{port}"
        for _ in range(100):
            try:
                urllib.request.urlopen(url + "/", timeout=1).close()
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise SystemExit(f"FAIL: the {mode} lab did not answer on {url}")
        out = Path(work) / f"{mode}.json"
        run(["asa", "scan", url, "--authorized", "--auto-only", "--quiet", "--format", "json", "--out", str(out),
             "--rate-limit-path", "/api/login", "--fail-on", "none"], cwd=work)
        return {r["check_id"]: r["status"] for r in json.loads(out.read_text(encoding="utf-8"))["results"]}
    finally:
        lab.terminate()
        lab.wait(timeout=10)


def main():
    sys.path.insert(0, str(ROOT / "scripts"))
    from release_version import versions

    want = versions(ROOT)["src/agent_security_audit/__init__.py"]
    with tempfile.TemporaryDirectory() as work:
        where = subprocess.run([sys.executable, "-c", "import agent_security_audit as m; print(m.__file__)"],
                               capture_output=True, text=True, cwd=work, check=True).stdout.strip()
        check(ROOT not in Path(where).resolve().parents, f"package imports from the install ({where})")

        check(run(["asa", "--version"], cwd=work).strip() == f"agent-security-audit {want}", f"asa --version is {want}")

        ids = set()
        for toml in (ROOT / "src" / "agent_security_audit" / "catalog").glob("*.toml"):
            ids |= {c["id"] for c in tomllib.loads(toml.read_text(encoding="utf-8")).get("check", [])}
        listed = set(re.findall(r"^([A-Z]+-\d+)\s", run(["asa", "list"], cwd=work), re.M))
        check(listed == ids, f"asa list shows all {len(ids)} catalog checks")

        check(run(["asa", "show", "AUTH-01"], cwd=work).startswith("# AUTH-01 "), "asa show AUTH-01")

        run(["asa-mcp"], cwd=work, stdin=subprocess.DEVNULL)
        check(True, "asa-mcp starts and exits 0 on empty stdin")

        env = dict(os.environ, HOME=work, USERPROFILE=work)
        dry = run(["asa", "install", "claude-code"], cwd=work, env=env)
        check("would create" in dry and "SKILL.md" in dry, "asa install dry run plans the MCP config and the skill")
        skill = subprocess.run([sys.executable, "-c", "from agent_security_audit import install; "
                                "import sys; sys.stdout.write(install.skill_text())"],
                               capture_output=True, text=True, encoding="utf-8", cwd=work, check=True).stdout
        same = skill == (ROOT / "src" / "agent_security_audit" / "skill" / "SKILL.md").read_text(encoding="utf-8")
        check(same, "packaged SKILL.md matches the source")

        vuln, fixed = scan_lab("vulnerable", work), scan_lab("fixed", work)
        check(set(vuln) == set(fixed) and vuln, f"lab scan ran {len(vuln)} auto checks in both modes")
        check("error" not in vuln.values() and "error" not in fixed.values(), "no lab check errored")
        check(list(vuln.values()).count("fail") > 0, f"vulnerable lab: {list(vuln.values()).count('fail')} fail")
        check("fail" not in fixed.values(), "fixed lab: 0 fail")
    print("installed package OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
