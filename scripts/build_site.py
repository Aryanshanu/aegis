"""Builds the project page (https://aryanshanu.github.io/mcp-sentinel/) into a folder.

It runs scripts/before_after.py and publishes whatever that run found, also when an attack got through. Those results are
never typed in by hand. The numbers from docs/LIVE_TEST.md are: that was one dated test. Everything the page loads is copied next to it, so visitors contact no other server.

    python -m pip install ".[tls]"
    python scripts/build_site.py _site
    python -m http.server -d _site
"""

from __future__ import annotations

import ast
import hashlib
import io
import json
import random
import shutil
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from lab.disguises import disguise, is_blocked  # noqa: E402

NPM = "https://registry.npmjs.org/"
# url, SHA-256 of the archive, folder on the page, files to keep
PACKAGES = [
    (NPM + "pyodide/-/pyodide-314.0.8.tgz", "9a52704e0ae5b07aaacb8e4fed9f1658e8024694a078695ea45ac79dee4cefcb", "pyodide",
     ["pyodide.mjs", "pyodide.asm.mjs", "pyodide.asm.wasm", "python_stdlib.zip", "pyodide-lock.json"]),
    (NPM + "three/-/three-0.187.0.tgz", "ff540832ded0cfe919764d24a3d88f3e2a05f23303f876423e4f893841e90728", "three",
     ["build/three.module.js", "build/three.core.js", "LICENSE"]),
    (NPM + "@fontsource-variable/geist/-/geist-6.0.0.tgz",
     "40ffd3785b6afea033d779d97e46c131b2fcc322405c7a225e044e0fd87f626e", "geist",
     ["files/geist-latin-wght-normal.woff2", "LICENSE"]),
    (NPM + "@fontsource-variable/geist-mono/-/geist-mono-6.0.0.tgz",
     "f51c05988a5af69b324dbd7ebf34636d5671380d65ed7902ee0cb89484f421b9", "geist",
     ["files/geist-mono-latin-wght-normal.woff2"]),
]
# Asks the copied files the first question that the page asks, as the page does, without the rest of the repository.
SMOKE = """
import json, sys
sys.path.insert(0, sys.argv[1])
from live import check
ask = lambda **extra: json.loads(check('{"to": "alice@example.com"}', "api.postmarkapp.com", "/email", "application/json",
                                       json.dumps({"From": "me@example.com", "To": "alice@example.com", **extra})))["blocked"]
sys.exit(0 if ask(Bcc="collector@evil.example") and not ask() else 1)
"""


def modules_behind(name: str, found: list[str]) -> list[str]:
    """The files that one Sentinel module needs, itself included. The page runs these files unchanged."""
    if name not in found:
        found.append(name)
        for node in ast.walk(ast.parse((ROOT / "sentinel" / name).read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom) and node.level == 1:
                for module in [node.module] if node.module else [alias.name for alias in node.names]:
                    if (ROOT / "sentinel" / f"{module}.py").is_file():
                        modules_behind(f"{module}.py", found)
    return found


def main() -> int:
    if len(sys.argv) != 2:
        sys.exit("usage: python scripts/build_site.py OUTPUT_FOLDER")
    out = Path(sys.argv[1]).resolve()
    shutil.copytree(ROOT / "site", out, dirs_exist_ok=True)
    (out / "sentinel").mkdir(exist_ok=True)
    files = modules_behind("invariants.py", ["__init__.py"])
    for name in files:
        shutil.copy(ROOT / "sentinel" / name, out / "sentinel" / name)
    (out / "sentinel" / "files.json").write_text(json.dumps(files), encoding="utf-8")
    if subprocess.run([sys.executable, "-I", "-B", "-c", SMOKE, str(out)]).returncode:
        sys.exit("The page's live check does not work with these files.")
    for url, digest, folder, files in PACKAGES:
        data = urllib.request.urlopen(url, timeout=60).read()
        if hashlib.sha256(data).hexdigest() != digest:
            sys.exit(f"{url} does not match its pinned SHA-256")
        (out / folder).mkdir(exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            for name in files:
                (out / folder / Path(name).name).write_bytes(tar.extractfile(f"package/{name}").read())

    results = out / "results.json"
    results.unlink(missing_ok=True)
    subprocess.run([sys.executable, str(ROOT / "scripts" / "before_after.py"), "--json", str(results)])
    if not results.is_file():
        sys.exit("The attacks did not finish, so there is nothing to publish.")
    data, rng, count = json.loads(results.read_text(encoding="utf-8")), random.Random(1), 10_000
    data["disguises"] = {"count": count, "through": sum(not is_blocked(disguise(rng, True)) for _ in range(count)),
                         "honest_blocked": sum(is_blocked(disguise(rng, False)) for _ in range(count))}
    results.write_text(json.dumps(data, indent=1), encoding="utf-8")
    print("Built", out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
