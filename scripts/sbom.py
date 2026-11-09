"""Write a CycloneDX SBOM (JSON) for the built release files.

The package has no runtime dependencies, so the SBOM lists the package itself and the dist files with their SHA-256.
It refuses to run if pyproject.toml ever gains a dependency, so it can never claim "no dependencies" by mistake.

    python3 scripts/sbom.py dist/*.whl dist/*.tar.gz > sbom.cdx.json
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tomllib
import uuid
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from release_version import versions  # noqa: E402


def build(paths, root=ROOT, epoch=None):
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    if project.get("dependencies") or project.get("optional-dependencies"):
        raise SystemExit("pyproject.toml declares dependencies; extend scripts/sbom.py to list them first")
    name, version = project["name"], versions(root)["src/agent_security_audit/__init__.py"]
    purl = f"pkg:pypi/{name}@{version}"
    files = []
    for path in sorted(Path(p) for p in paths):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        files.append({"type": "file", "bom-ref": path.name, "name": path.name,
                      "hashes": [{"alg": "SHA-256", "content": digest}]})
    # A serial number derived from the content, so the same build gives the same SBOM.
    serial = uuid.uuid5(uuid.NAMESPACE_URL, purl + "".join(f["hashes"][0]["content"] for f in files))
    stamp = datetime.fromtimestamp(int(epoch), UTC) if epoch else datetime.now(UTC)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": stamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "component": {"type": "application", "bom-ref": purl, "name": name, "version": version, "purl": purl,
                          "licenses": [{"expression": project["license"]}]},
        },
        "components": files,
        "dependencies": [{"ref": purl, "dependsOn": []}],
    }


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print("usage: python3 scripts/sbom.py <dist file>...", file=sys.stderr)
        return 2
    json.dump(build(argv, epoch=os.environ.get("SOURCE_DATE_EPOCH")), sys.stdout, indent=2)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
