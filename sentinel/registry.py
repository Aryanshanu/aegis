"""Phase 2C: Ed25519 manifest signing, verification, and SHA-256 registry index."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

from .manifest import load_manifest
from .redact import sha256_bytes, sha256_json


def _require_ed25519():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )
    except ImportError as exc:
        raise RuntimeError("Ed25519 manifest signing requires `cryptography>=42` (pip install -e '.[tls]')") from exc
    return Ed25519PrivateKey, Ed25519PublicKey, serialization, InvalidSignature


def generate_keypair(priv_out: Path, pub_out: Path) -> None:
    Ed25519PrivateKey, _, serialization, _ = _require_ed25519()
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_out.parent.mkdir(parents=True, exist_ok=True)
    pub_out.parent.mkdir(parents=True, exist_ok=True)
    priv_out.write_bytes(
        priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    pub_out.write_bytes(
        pub.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )


def _canonical_manifest_bytes(manifest_path: Path) -> bytes:
    parsed = json.loads(manifest_path.read_text(encoding="utf-8"))
    # Exclude embedded signature envelope if present.
    stripped = {k: v for k, v in parsed.items() if k != "_signature"}
    return json.dumps(stripped, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_manifest_file(manifest_path: Path, priv_key_path: Path, sig_out: Path | None = None) -> dict[str, Any]:
    _, _, serialization, _ = _require_ed25519()
    # Validate manifest schema before signing.
    load_manifest(manifest_path)
    priv = serialization.load_pem_private_key(priv_key_path.read_bytes(), password=None)
    canonical = _canonical_manifest_bytes(manifest_path)
    sig_bytes = priv.sign(canonical)
    pub_raw = priv.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    envelope = {
        "algorithm": "ed25519",
        "manifest_sha256": sha256_bytes(canonical),
        "public_key_b64": base64.b64encode(pub_raw).decode("ascii"),
        "signature_b64": base64.b64encode(sig_bytes).decode("ascii"),
    }
    target = sig_out if sig_out is not None else manifest_path.with_suffix(manifest_path.suffix + ".sig.json")
    target.write_text(json.dumps(envelope, indent=2) + "\n", encoding="utf-8")
    return envelope


def verify_manifest_file(manifest_path: Path, pub_key_path: Path, sig_path: Path | None = None) -> tuple[bool, str]:
    _, _, serialization, InvalidSignature = _require_ed25519()
    sig_file = sig_path if sig_path is not None else manifest_path.with_suffix(manifest_path.suffix + ".sig.json")
    if not sig_file.is_file():
        return False, f"signature file not found: {sig_file}"
    try:
        envelope = json.loads(sig_file.read_text(encoding="utf-8"))
        pub = serialization.load_pem_public_key(pub_key_path.read_bytes())
        canonical = _canonical_manifest_bytes(manifest_path)
        expected_hash = sha256_bytes(canonical)
        if envelope.get("manifest_sha256") != expected_hash:
            return False, "manifest digest mismatch (file modified after signing)"
        sig_bytes = base64.b64decode(envelope["signature_b64"])
        pub.verify(sig_bytes, canonical)
        return True, f"VALID ed25519 signature (sha256={expected_hash[:12]})"
    except InvalidSignature:
        return False, "INVALID ed25519 signature"
    except (OSError, KeyError, ValueError, json.JSONDecodeError) as exc:
        return False, f"verification error: {exc}"


def build_registry_index(manifests_dir: Path) -> dict[str, Any]:
    """Generate a deterministic SHA-256 index over a directory of capability manifests."""
    entries: list[dict[str, Any]] = []
    for path in sorted(manifests_dir.glob("*.json")):
        if path.name.endswith(".sig.json") or path.name == "index.json":
            continue
        manifest = load_manifest(path)
        canonical = _canonical_manifest_bytes(path)
        entries.append(
            {
                "name": manifest.name,
                "file": path.name,
                "description": manifest.description,
                "sha256": sha256_bytes(canonical),
                "allow_hosts": list(manifest.egress.allow_hosts),
                "readonly_sql": manifest.invariants.readonly_sql,
                "broker_count": len(manifest.broker_rules),
                "signed": path.with_suffix(path.suffix + ".sig.json").is_file(),
            }
        )
    index = {
        "schema_version": 1,
        "count": len(entries),
        "manifests": entries,
    }
    index["index_sha256"] = sha256_json(entries)
    return index


class RegistryServer:
    """Lightweight loopback HTTP server serving index.json, manifests, and detached Ed25519 signatures."""

    def __init__(self, manifests_dir: Path, listen_host: str = "127.0.0.1", listen_port: int = 0) -> None:
        import threading
        self.manifests_dir = manifests_dir.resolve()
        self.listen_host = listen_host
        self.listen_port = listen_port
        self._server: Any = None
        self._thread: threading.Thread | None = None
        self.port: int = listen_port

    @property
    def url(self) -> str:
        return f"http://{self.listen_host}:{self.port}"

    def start(self) -> None:
        import http.server
        import socketserver
        import threading

        root = self.manifests_dir

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/index.json":
                    body = json.dumps(build_registry_index(root), indent=2).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if self.path.startswith("/manifests/"):
                    filename = self.path[len("/manifests/") :]
                    if "/" in filename or "\\" in filename or ".." in filename or not filename.endswith(".json"):
                        self.send_error(400, "invalid manifest path")
                        return
                    target = (root / filename).resolve()
                    if target.parent != root or not target.is_file():
                        self.send_error(404, "manifest not found")
                        return
                    body = target.read_bytes()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                self.send_error(404, "not found")

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

        self._server = socketserver.ThreadingTCPServer((self.listen_host, self.listen_port), Handler)
        self._server.daemon_threads = True
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, name="sentinel-registry", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except OSError:
                pass
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


def pull_verified_manifest(
    registry_url: str,
    name: str,
    pub_key_path: Path,
    dest_dir: Path,
) -> tuple[bool, str, Path | None]:
    """Download a manifest + .sig.json from a registry and verify Ed25519 signature before saving."""
    import tempfile
    import urllib.error
    import urllib.request

    base = registry_url.rstrip("/")
    filename = name if name.endswith(".json") else f"{name}.json"
    manifest_url = f"{base}/manifests/{filename}"
    sig_url = f"{base}/manifests/{filename}.sig.json"

    try:
        with urllib.request.urlopen(manifest_url, timeout=15) as r1:
            manifest_bytes = r1.read()
        with urllib.request.urlopen(sig_url, timeout=15) as r2:
            sig_bytes = r2.read()
    except (urllib.error.URLError, OSError) as exc:
        return False, f"download failed: {exc}", None

    with tempfile.TemporaryDirectory(prefix="mcp_sentinel_pull_") as td:
        tmp_manifest = Path(td) / filename
        tmp_sig = Path(td) / f"{filename}.sig.json"
        tmp_manifest.write_bytes(manifest_bytes)
        tmp_sig.write_bytes(sig_bytes)
        ok, msg = verify_manifest_file(tmp_manifest, pub_key_path, sig_path=tmp_sig)
        if not ok:
            return False, f"signature verification rejected download: {msg}", None
        # Validate schema before committing to destination directory.
        load_manifest(tmp_manifest)
        dest_dir.mkdir(parents=True, exist_ok=True)
        out_manifest = dest_dir / filename
        out_sig = dest_dir / f"{filename}.sig.json"
        out_manifest.write_bytes(manifest_bytes)
        out_sig.write_bytes(sig_bytes)
        return True, msg, out_manifest
