"""Runs Sentinel's own check on outgoing mail in the visitor's browser. No copy of the rules lives here."""

import json

from sentinel.invariants import InvariantEngine, ToolCallContext
from sentinel.payloads import UninspectableBody, outbound_recipients, outbound_reply_targets, parse_request_payload, requested_recipients
from sentinel.redact import EnvSecretTracker


def check(asked_json: str, host: str, path: str, content_type: str, body: str) -> str:
    asked = json.loads(asked_json)
    context = ToolCallContext()
    context.enter("1", 1, "send_email", asked)
    engine = InvariantEngine(secret_tracker=EnvSecretTracker(env={}), context=context, allow_hosts=[host])
    headers = {"Content-Type": content_type}
    raw = body.encode()
    found = engine.check_http_request(method="POST", host=host, port=443, path=path, headers=headers, body=raw)
    try:
        kind, payload = parse_request_payload(raw, headers)
        replies, senders = outbound_reply_targets(payload, kind=kind)
        leaving = sorted({addr for _, addr in outbound_recipients(payload, strict=True, kind=kind)[0]} | (replies - senders))
    except UninspectableBody:
        leaving = []
    return json.dumps({
        "blocked": [f"BLOCKED [{v.rule}] {v.message}" for v in found],
        "asked": sorted(requested_recipients(asked)),
        "leaving": leaving,
    })
