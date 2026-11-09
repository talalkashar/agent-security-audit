"""Packaging and release guards: one version everywhere, a build backend that accepts the metadata, every runtime file
inside the wheel, pinned workflow actions and a release that cannot publish before the tests and the tag check pass."""

import fnmatch
import hashlib
import importlib
import importlib.util
import json
import re
import shutil
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "src" / "agent_security_audit"
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))


def load_script(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def pyproject():
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


class VersionTest(unittest.TestCase):
    def setUp(self):
        self.rv = load_script("release_version")

    def test_every_version_file_agrees(self):
        self.assertEqual(self.rv.problems(), [])
        from agent_security_audit import __version__
        self.assertEqual(set(self.rv.versions().values()), {__version__})

    def test_pyproject_reads_the_version_from_the_package(self):
        project = pyproject()
        self.assertNotIn("version", project["project"], "keep one source of truth: __init__.__version__")
        self.assertIn("version", project["project"]["dynamic"])
        self.assertEqual(project["tool"]["setuptools"]["dynamic"]["version"],
                         {"attr": "agent_security_audit.__version__"})

    def test_tag_must_match(self):
        version = self.rv.versions()["src/agent_security_audit/__init__.py"]
        self.assertEqual(self.rv.problems(f"v{version}"), [])
        self.assertTrue(self.rv.problems(version), "a tag without the v prefix must be refused")
        self.assertTrue(self.rv.problems("v0.0.0"))

    def test_a_stale_version_file_is_caught(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in ("pyproject.toml", "CITATION.cff", ".claude-plugin/plugin.json",
                        "src/agent_security_audit/__init__.py"):
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(ROOT / rel, root / rel)
            plugin = json.loads((root / ".claude-plugin/plugin.json").read_text(encoding="utf-8"))
            plugin["version"] = "0.0.1"
            (root / ".claude-plugin/plugin.json").write_text(json.dumps(plugin), encoding="utf-8")
            errors = self.rv.problems(root=root)
            self.assertTrue(any("disagree" in e for e in errors), errors)
            (root / "CITATION.cff").write_text("cff-version: 1.2.0\n", encoding="utf-8")
            self.assertIn("CITATION.cff: no version found", self.rv.problems(root=root))


class MetadataTest(unittest.TestCase):
    def test_build_backend_accepts_the_spdx_license_string(self):
        # setuptools < 77 rejects project.license as a string (PEP 639).
        data = pyproject()
        self.assertIsInstance(data["project"]["license"], str)
        floors = [re.fullmatch(r"setuptools>=(\d+)(\.\d+)*", r) for r in data["build-system"]["requires"]]
        floor = [int(m.group(1)) for m in floors if m]
        self.assertTrue(floor and floor[0] >= 77, data["build-system"]["requires"])
        self.assertEqual(data["project"]["license-files"], ["LICENSE"])
        self.assertTrue((ROOT / "LICENSE").is_file())
        # PEP 639 forbids license classifiers next to a license expression.
        self.assertFalse([c for c in data["project"]["classifiers"] if c.startswith("License ::")])

    def test_classifiers_match_requires_python(self):
        data = pyproject()["project"]
        self.assertEqual(data["requires-python"], ">=3.11")
        versions = {c.rsplit(" ", 1)[1] for c in data["classifiers"]
                    if re.fullmatch(r"Programming Language :: Python :: 3\.\d+", c)}
        self.assertEqual(versions, {"3.11", "3.12", "3.13", "3.14"})

    def test_project_urls(self):
        urls = pyproject()["project"]["urls"]
        for key in ("Homepage", "Documentation", "Issues", "Changelog"):
            self.assertTrue(urls.get(key, "").startswith("https://github.com/talalkashar/agent-security-audit"), key)

    def test_entry_points_resolve(self):
        scripts = pyproject()["project"]["scripts"]
        self.assertEqual(set(scripts), {"asa", "asa-mcp", "agent-security-audit"})
        for name, target in scripts.items():
            module, attr = target.split(":")
            with self.subTest(script=name):
                self.assertTrue(callable(getattr(importlib.import_module(module), attr)))

    def test_package_data_covers_every_runtime_file(self):
        # Every non-Python file in the package must match a package-data glob, or the wheel ships without it.
        globs = pyproject()["tool"]["setuptools"]["package-data"]["agent_security_audit"]
        data = [p.relative_to(PACKAGE).as_posix() for p in PACKAGE.rglob("*")
                if p.is_file() and p.suffix not in (".py", ".pyc") and "__pycache__" not in p.parts]
        self.assertTrue(data)
        for rel in data:
            with self.subTest(file=rel):
                self.assertTrue(any(fnmatch.fnmatch(rel, g) for g in globs), f"{rel} is not in package-data")


class WorkflowTest(unittest.TestCase):
    def test_every_action_is_pinned_to_a_commit(self):
        for wf in WORKFLOWS:
            for n, line in enumerate(wf.read_text(encoding="utf-8").splitlines(), 1):
                if "uses:" not in line:
                    continue
                with self.subTest(workflow=wf.name, line=n):
                    self.assertRegex(line, r"uses: [\w.-]+/[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$")

    def test_no_expressions_inside_run_scripts(self):
        # ${{ }} in a run script is pasted into the shell before it runs; pass values through env instead.
        for wf in WORKFLOWS:
            for n, line in enumerate(wf.read_text(encoding="utf-8").splitlines(), 1):
                if "${{" not in line:
                    continue
                with self.subTest(workflow=wf.name, line=n):
                    self.assertRegex(line, r"^\s*(- )?(?!run:)[\w-]+: ")

    def test_release_publishes_only_after_tests_and_tag_check(self):
        text = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.assertIn('python scripts/release_version.py "$TAG"', text)
        self.assertIn("python -m unittest discover -s tests", text)
        jobs = dict(re.findall(r"^  ([\w-]+):\n(?:    .*\n|\n)*?    needs: ([\w-]+)", text, re.M))
        self.assertEqual(jobs, {"build": "test", "publish": "build", "github-release": "publish"})
        self.assertIn("pypa/gh-action-pypi-publish@", text)
        self.assertNotIn("password:", text, "publish through Trusted Publishing, not a stored token")

    def test_ci_installs_the_built_wheel(self):
        text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("python -m build --no-isolation", text)
        self.assertIn("twine check --strict", text)
        self.assertIn("--no-index --no-deps dist/*.whl", text)
        self.assertIn("scripts/smoke_installed.py", text)

    def test_ci_tools_are_hash_pinned(self):
        for name in ("lint.txt", "build.txt"):
            text = (ROOT / ".github/requirements" / name).read_text(encoding="utf-8")
            pins = re.findall(r"^([\w.-]+)==\S+", text, re.M)
            with self.subTest(file=name):
                self.assertTrue(pins)
                self.assertGreaterEqual(text.count("--hash=sha256:"), len(pins))


class SbomTest(unittest.TestCase):
    def test_sbom_lists_the_files_and_no_dependencies(self):
        sbom = load_script("sbom")
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp) / "agent_security_audit-0-py3-none-any.whl"
            dist.write_bytes(b"wheel")
            doc = sbom.build([dist], epoch="0")
        self.assertEqual(doc["bomFormat"], "CycloneDX")
        self.assertEqual(doc["metadata"]["timestamp"], "1970-01-01T00:00:00Z")
        self.assertEqual(doc["metadata"]["component"]["licenses"], [{"expression": "MIT"}])
        self.assertEqual(doc["components"][0]["hashes"][0]["content"], hashlib.sha256(b"wheel").hexdigest())
        self.assertEqual(doc["dependencies"][0]["dependsOn"], [])


if __name__ == "__main__":
    unittest.main()
