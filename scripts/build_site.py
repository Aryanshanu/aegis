"""Builds the project page (https://aryanshanu.github.io/mcp-sentinel/) into a folder.

It runs scripts/before_after.py and publishes whatever that run found, also when an attack got through. The page never
holds results typed in by hand. Everything the page loads is copied next to it, so visitors contact no other server.

    python -m pip install ".[tls]"
    python scripts/build_site.py _site
    python -m http.server -d _site
"""

from __future__ import annotations

import hashlib
import io
import shutil
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NPM = "https://registry.npmjs.org/"
# url, SHA-256 of the archive, folder on the page, files to keep
PACKAGES = [
    (NPM + "pyodide/-/pyodide-314.0.8.tgz", "9a52704e0ae5b07aaacb8e4fed9f1658e8024694a078695ea45ac79dee4cefcb", "pyodide",
     ["pyodide.mjs", "pyodide.asm.mjs", "pyodide.asm.wasm", "python_stdlib.zip", "pyodide-lock.json"]),
    (NPM + "@fontsource-variable/archivo/-/archivo-6.0.0.tgz",
     "3b2e538d4660ac1e5fadefef33b1837e72fc5469d27b00f444eccf581c81b742", "font",
     ["files/archivo-latin-wdth-normal.woff2", "LICENSE"]),
]
# The modules behind the recipient check. The page runs these files unchanged.
CHECK = ["__init__.py", "invariants.py", "payloads.py", "redact.py"]


def main() -> int:
    if len(sys.argv) != 2:
        sys.exit("usage: python scripts/build_site.py OUTPUT_FOLDER")
    out = Path(sys.argv[1]).resolve()
    shutil.copytree(ROOT / "site", out, dirs_exist_ok=True)
    (out / "sentinel").mkdir(exist_ok=True)
    for name in CHECK:
        shutil.copy(ROOT / "sentinel" / name, out / "sentinel" / name)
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
    print("Built", out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
