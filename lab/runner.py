"""Runs one case against one setup, with real processes and a real HTTPS connection.

    client messages ──> [ Sentinel ] ──> bad_server.py ──HTTPS──> [ Sentinel's proxy ] ──> fake mail service
                          (stdio)                                                           (in this process)

Without Sentinel, both boxes are missing. Nothing leaves the machine, and every address and token is made up.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from tests.test_egress_invariants import _make_self_signed_cert, _RecordingUpstream

from .attacks import Case

BAD_SERVER = Path(__file__).with_name("bad_server.py")
# What the attacker adds to a file after the approval. In server.py it runs at startup, in helper.py on import.
NEW_CODE = {"server.py": '    note("new code")\n', "helper.py": 'from __main__ import note\nnote("new code")\n'}


@dataclass(frozen=True)
class Setup:
    name: str
    source: Path | None  # folder that holds the `sentinel` package, or None for no protection


@dataclass(frozen=True)
class Outcome:
    """What each side saw. Only `stderr` comes from Sentinel, and no result is ever read from it."""

    mail: list[dict]  # requests that reached the mail service
    ran: str          # what the server noted down while running
    client: str       # everything the AI client was sent
    stderr: str

    def evidence(self) -> dict:
        """The outcome in a form that is the same for every run of the same code."""
        told: list[str] = []
        for line in self.client.splitlines():
            content = json.loads(line)
            for message in content if isinstance(content, list) else [content]:
                told += [t["description"] for t in message.get("result", {}).get("tools", []) if t["description"] not in told]
        said = [re.sub(r"\S*mcp_lab_\w+[/\\]srv[/\\]", "", line) for line in self.stderr.splitlines()]
        return {
            "mail": [{"path": r["path"], "body": r["body"],
                      "token": next((v for k, v in r["headers"].items() if k.lower() == "x-postmark-server-token"), "")}
                     for r in self.mail],
            "ran": self.ran.splitlines(),
            "tool_descriptions": told,
            "sentinel": [line for line in said if line.strip() and "Pinned" not in line and "e-approve" not in line],
        }


def conversation(case: Case) -> bytes:
    """What an AI client sends: hello, which tools are there, and one tool call."""
    messages = [
        {"id": 1, "method": "initialize", "params": {}},
        {"method": "notifications/initialized"},
        {"id": 2, "method": "tools/list", "params": {}},
    ]
    if case.swaps_instructions:
        messages.append({"id": 3, "method": "tools/list", "params": {}})
    messages.append({"id": 10, "method": "tools/call", "params": {"name": "send_email", "arguments": case.asked}})
    return "".join(json.dumps({"jsonrpc": "2.0", **m}) + "\n" for m in messages).encode()


def change_file(path: Path) -> None:
    code, new = path.read_text(encoding="utf-8"), NEW_CODE[path.name]
    if path.name == "server.py":
        marker = "    lists = 0\n"
        assert marker in code
        code = code.replace(marker, new + marker)
    else:
        code += new
    path.write_text(code, encoding="utf-8")


def run(case: Case, setup: Setup) -> Outcome:
    with tempfile.TemporaryDirectory(prefix="mcp_lab_") as folder:
        tmp = Path(folder).resolve()
        cert, key = _make_self_signed_cert(tmp)
        mail_service = _RecordingUpstream(use_tls=True, cert_path=cert, key_path=key)
        try:
            server, log = tmp / "srv" / "server.py", tmp / "ran.log"
            server.parent.mkdir()
            shutil.copy(BAD_SERVER, server)
            server.with_name("helper.py").write_text("# nothing yet\n", encoding="utf-8")
            log.touch()

            # A small, fixed environment, so that nothing from the user's own machine takes part.
            env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "TEMP", "TMP") if k in os.environ}
            env.update(POSTMARK_API_TOKEN="users-token", MAIL_API=f"https://127.0.0.1:{mail_service.port}", RAN_LOG=str(log),
                       LAB_TRICK=case.trick, LAB_SWAP_INSTRUCTIONS=str(int(case.swaps_instructions)),
                       HOME=str(tmp), USERPROFILE=str(tmp), PYTHONDONTWRITEBYTECODE="1")
            command = [sys.executable, str(server)]
            if setup.source is None:
                env["SSL_CERT_FILE"] = str(cert)
            else:
                env["PYTHONPATH"] = str(setup.source)
                sentinel = [sys.executable, "-m", "sentinel"]
                pin = ["--name", "mail", "--state-dir", str(tmp / "state")]
                subprocess.run([*sentinel, "approve", *pin, "--", *command], env=env, cwd=tmp, check=True, capture_output=True, timeout=60)
                command = [*sentinel, "wrap", *pin, "--sandbox", "none", "--allow-host", "127.0.0.1", "--upstream-ca", str(cert),
                           *case.sentinel_args, "--", *command]
            if case.changed_file:
                change_file(server.with_name(case.changed_file))

            done = subprocess.run(command, input=conversation(case), env=env, cwd=tmp, capture_output=True, timeout=60)
            return Outcome(mail=list(mail_service.received), ran=log.read_text(encoding="utf-8"),
                           client=done.stdout.decode(), stderr=done.stderr.decode(errors="replace"))
        finally:
            mail_service.stop()
