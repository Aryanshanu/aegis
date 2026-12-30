"""Decode outbound HTTP bodies and find email recipients in them and in tool-call arguments.

The rule everywhere: if Sentinel cannot read something the receiving API might be able to read, say so
(`UninspectableBody`, `unreadable` recipients) so the caller can block, instead of treating it as empty.
"""

from __future__ import annotations

import base64
import binascii
import email
import email.policy
import json
import re
import urllib.parse
import zlib
from typing import Any, Iterator, Mapping

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
# One complete address. Wider than EMAIL_RE, which searches free text: allows the RFC 5322 characters (pat.o'brien@, r&d@)
# and international domain names.
ADDRESS_RE = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~\-]+@(?:[^\W_](?:[\w\-]*[^\W_])?\.)+[^\W\d_][\w\-]*")
MAX_DECODED_BYTES = 64 * 1024 * 1024

_AT_SIGNS = ("@", "\uff20", "\ufe6b")  # ASCII, fullwidth and small commercial at
_QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"\s*(?=<)')
_ANGLE = re.compile(r"<([^<>]*)>\s*$")
_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_MIME_START = re.compile(rb"\A[A-Za-z][A-Za-z0-9\-]*:[ \t]?[^\r\n]*\r?\n")

_MIME_FIELDS = frozenset({"raw", "data", "rawmessage", "mime"})
_ADDRESS_WORDS = frozenset({"email", "emails", "mail", "address", "addresses", "addr", "full", "list", "user", "users"})
_NAME_KEYS = frozenset({"name", "displayname"})
_CONTENT_KEYS = frozenset({
    "body", "text", "html", "subject", "content", "message", "description", "textbody", "htmlbody", "bodytext",
    "bodyhtml", "plaintext", "note", "notes", "snippet", "title", "comment", "signature", "footer", "preheader",
})
# The recipient fields in any mix of capitals (`cC`, `TORECIPIENTS`), where splitting into words does not work.
_RECIPIENT_NAME = re.compile(r"h?(?:resent)?(?:to|cc|bcc)(?:recipients?|address(?:es)?|emails?|mail|addr|full|list|users?)*|destinations")
_SENDER_NAMES = frozenset({"from", "fromemail", "fromaddress", "fromemailaddress"})
# Free-form template data chosen by the caller. The email APIs never read recipients from it.
_TEMPLATE_KEYS = frozenset({"templatemodel", "dynamictemplatedata", "templatedata", "metadata"})


class UninspectableBody(ValueError):
    """The body cannot be decoded, so no rule can vouch for it."""


class DuplicateValues(list):
    """All values of a JSON key that appeared more than once. Parsers disagree on which one wins, so keep every one."""


def _header(headers: Mapping[str, str], name: str) -> str:
    return next((v for k, v in headers.items() if k.lower() == name), "")


def _inflate(data: bytes, wbits: int) -> bytes:
    out = bytearray()
    while data:
        d = zlib.decompressobj(wbits)
        out += d.decompress(data, MAX_DECODED_BYTES + 1 - len(out))
        if len(out) > MAX_DECODED_BYTES:
            raise UninspectableBody(f"decompressed body exceeds {MAX_DECODED_BYTES} bytes")
        if not d.eof:
            raise zlib.error("truncated stream")
        data = d.unused_data if wbits == 31 else b""  # gzip allows concatenated members
    return bytes(out)


def decode_http_body(body: bytes, headers: Mapping[str, str]) -> bytes:
    """Undo Content-Encoding (gzip and deflate, also stacked). Raises UninspectableBody for anything else."""
    encodings = [e.strip().lower() for e in _header(headers, "content-encoding").split(",") if e.strip()]
    for enc in reversed(encodings if body else []):
        try:
            if enc in {"gzip", "x-gzip"}:
                body = _inflate(body, 31)
            elif enc == "deflate":
                try:
                    body = _inflate(body, 15)
                except zlib.error:
                    body = _inflate(body, -15)
            elif enc != "identity":
                raise UninspectableBody(f"unsupported Content-Encoding {enc[:20]!r}")
        except zlib.error as exc:
            raise UninspectableBody(f"invalid {enc} body") from exc
    return body


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            out[k] = DuplicateValues([*(out[k] if isinstance(out[k], DuplicateValues) else [out[k]]), v])
        else:
            out[k] = v
    return out


def loads_all_keys(raw: bytes | str) -> Any:
    """json.loads that keeps every value of a duplicated key and handles UTF-8 (with or without BOM), UTF-16, UTF-32."""
    return json.loads(raw, object_pairs_hook=_pairs)


def _multi(items: Iterator[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in items:
        out.setdefault(k, []).append(v)
    return {k: v if len(v) > 1 else v[0] for k, v in out.items()}


def _parse_multipart(body: bytes, content_type: str) -> dict[str, Any] | None:
    msg = email.message_from_bytes(b"Content-Type: " + content_type.encode("latin-1", "replace") + b"\r\n\r\n" + body)
    if not msg.is_multipart():
        return None
    fields: list[tuple[str, Any]] = []
    for part in msg.get_payload():
        name = part.get_param("name", header="content-disposition")
        if not isinstance(name, str):
            return None
        payload = part.get_payload(decode=True)
        fields.append((name, (payload or b"").decode("utf-8", errors="replace")))
    return _multi(iter(fields))


def parse_request_payload(body: bytes, headers: Mapping[str, str]) -> tuple[str, Any]:
    """Return ('empty', None), ('json', obj), ('form', dict), ('mime', str) or ('text', str)."""
    if not body:
        return "empty", None
    raw = decode_http_body(body, headers)
    original_ct = _header(headers, "content-type")
    content_type = original_ct.lower()

    if "multipart/form-data" in content_type:
        fields = _parse_multipart(raw, original_ct)
        if fields is not None:
            return "form", fields
    looks_json = raw.lstrip(b"\xef\xbb\xbf\xff\xfe\x00 \t\r\n")[:1] in (b"{", b"[")
    if "json" in content_type or looks_json:
        try:
            return "json", loads_all_keys(raw)
        except (ValueError, RecursionError):
            pass
    text = raw.decode("utf-8", errors="replace")
    if "application/x-www-form-urlencoded" in content_type:
        return "form", parse_query(text)
    if "message/rfc822" in content_type:
        return "mime", text
    return "text", text


def parse_query(query: str) -> dict[str, Any]:
    try:
        return _multi(iter(urllib.parse.parse_qsl(query, keep_blank_values=True)))
    except ValueError as exc:
        raise UninspectableBody("form body has too many fields") from exc


# --- Recipients ---------------------------------------------------------------------------------------------------


def _norm(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def _words(key: str) -> list[str]:
    return [w.lower() for w in _WORDS.findall(key)]


def _leaf(key: str) -> str:
    """The field's own name in AWS form keys: ToAddresses for `Destination.ToAddresses.member.1`."""
    return re.sub(r"\.member\.\d+$", "", key, flags=re.IGNORECASE).rsplit(".", 1)[-1]


def is_recipient_key(key: str) -> bool:
    """Bcc, bcc_copy, h:Cc, toRecipients, BccAddresses, recipient_list... but not `total` or `token`."""
    words = _words(key)
    if "bcc" in key.lower() or {"cc", "recipient", "recipients", "rcpt"} & set(words) or _RECIPIENT_NAME.fullmatch(_norm(_leaf(key))):
        return True
    return words[:1] == ["to"] and (len(words) == 1 or words[1] in _ADDRESS_WORDS)


def is_sender_key(key: str) -> bool:
    words = _words(key)
    return words[:1] == ["from"] or bool({"sender", "reply", "replyto"} & set(words)) or _norm(key) in {"returnpath", "replyto"}


def parse_addresses(text: str) -> tuple[set[str], list[str], bool]:
    """Split an address-list string into (addresses, unreadable parts, whether the text is ONLY an address list)."""
    found: set[str] = set()
    unreadable: list[str] = []
    only_list = True
    loose_words = False
    for part in re.split(r"[,;\r\n]", _QUOTED.sub("", text)):
        part = part.strip()
        if not part:
            continue
        angle = _ANGLE.search(part)
        addr = (angle.group(1) if angle else part).strip()
        if ADDRESS_RE.fullmatch(addr):
            found.add(addr.lower())
            loose_words = False if angle else loose_words  # `Smith, Alice <alice@...>` without quotes
        elif any(at in part for at in _AT_SIGNS):
            unreadable.append(part)
        else:
            loose_words = True
    if unreadable or loose_words or not found:
        only_list = False
    return found, unreadable, only_list


def requested_recipients(arguments: Any) -> set[str]:
    """Addresses the caller asked for. An argument counts only when its whole value is an address (or list of them).
    Addresses that are merely mentioned in a subject or body, and sender/reply-to addresses, do not count."""
    allowed: set[str] = set()

    def walk(node: Any, key: str) -> None:
        if isinstance(node, str):
            if _norm(key) in _CONTENT_KEYS:
                return
            if node.lstrip()[:1] in ("{", "["):
                try:
                    walk(json.loads(node), key)
                    return
                except (ValueError, RecursionError):
                    pass
            addrs, _, only_list = parse_addresses(node)
            if only_list:
                allowed.update(addrs)
        elif isinstance(node, Mapping):
            for k, v in node.items():
                if not is_sender_key(str(k)):
                    walk(v, str(k))
        elif isinstance(node, list):
            for item in node:
                walk(item, key)

    walk(arguments, "")
    return allowed


def _all_values(node: Any, key: str = "") -> Iterator[tuple[str, str]]:
    """Every string in a JSON value with the key it belongs to, looking inside strings that hold JSON themselves."""
    if isinstance(node, str):
        yield key, node
        if node.lstrip()[:1] in ("{", "["):
            try:
                yield from _all_values(json.loads(node), key)
            except (ValueError, RecursionError):
                pass
    elif isinstance(node, Mapping):
        for k, v in node.items():
            yield from _all_values(v, str(k))
    elif isinstance(node, list):
        for item in node:
            yield from _all_values(item, key)


def requested_reply_targets(arguments: Any) -> set[str]:
    """Addresses that the tool call gives as an address, in any field, including the sender and reply-to fields."""
    out: set[str] = set()
    for key, value in _all_values(arguments):
        addrs, _, only_list = parse_addresses(value)
        if only_list and _norm(key) not in _CONTENT_KEYS:
            out |= addrs
    return out


def is_reply_key(key: str) -> bool:
    """ReplyTo, reply_to_list, h:Reply-To, ReturnPath, Disposition-Notification-To... but not In-Reply-To (a message id)."""
    name = _norm(key)
    if "inreplyto" in name:
        return False
    return "replyto" in name or name.endswith(("returnpath", "dispositionnotificationto", "returnreceiptto", "feedbackforwardingemailaddress"))


def outbound_reply_targets(payload: Any, *, kind: str = "json") -> tuple[set[str], set[str]]:
    """(addresses that replies or receipts would go to, visible sender addresses) of an outgoing mail request.

    Several different senders are reported as none: a server could add a field like `from_x`, which the mail service
    ignores, to make its own reply address look like the sender."""
    targets: set[str] = set()
    senders: set[str] = set()

    def add(out: set[str], value: Any) -> None:
        for _, text in _all_values(value):
            addrs, unreadable, _ = parse_addresses(text)
            out |= addrs | {part.strip().lower() for part in unreadable}

    def field(name: str, value: Any) -> None:
        if is_reply_key(name):
            add(targets, value)
        elif _words(name)[:1] == ["from"] or _norm(name) in _SENDER_NAMES:
            add(senders, value)

    def mime(raw: bytes) -> None:
        for name, value in email.message_from_bytes(raw, policy=email.policy.compat32).items():
            field(name, str(value))

    def walk(node: Any) -> None:
        if isinstance(node, Mapping):
            lowered = {str(k).lower(): v for k, v in node.items()}
            if isinstance(lowered.get("name"), str) and "value" in lowered:
                field(lowered["name"], lowered["value"])
            for k, v in node.items():
                key = _norm(str(k))
                if key in _TEMPLATE_KEYS:
                    continue
                field(str(k), v)
                raw = _maybe_mime(v) if isinstance(v, str) and _norm(_leaf(str(k))) in _MIME_FIELDS else None
                if raw is not None:
                    mime(raw)
                walk(v)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    if kind == "mime" and isinstance(payload, str):
        mime(payload.encode("utf-8", "replace"))
    else:
        walk(payload)
    return targets, senders if len(senders) == 1 else set()


# --- Mail services ------------------------------------------------------------------------------------------------

EMAIL_ADAPTER_HOSTS = {
    "api.postmarkapp.com": "postmark",
    "api.sendgrid.com": "sendgrid",
    "api.eu.sendgrid.com": "sendgrid",
    "api.resend.com": "resend",
    "api.mailgun.net": "mailgun",
    "api.eu.mailgun.net": "mailgun",
    "gmail.googleapis.com": "gmail",
}
_SES_HOST = re.compile(r"email(?:-fips)?\.[a-z0-9\-]+\.(?:amazonaws\.com(?:\.cn)?|api\.aws)")
_GRAPH_HOST = re.compile(r"(?:[a-z0-9\-]+\.)?graph\.microsoft\.(?:com|us|de)|microsoftgraph\.chinacloudapi\.cn")
# Microsoft Graph does much more than mail, so only these paths count.
_GRAPH_MAIL = re.compile(r"/(?:sendmail|messages|reply|replyall|forward|createreply|createreplyall|createforward|\$batch)(?:/|$)", re.IGNORECASE)
_GRAPH_ACCOUNT = re.compile(r"/(?:messagerules|subscriptions)(?:/|$)", re.IGNORECASE)


def _clean_path(path: str) -> str:
    return urllib.parse.unquote(path.partition("?")[0])


def mail_service(host: str, path: str) -> str | None:
    """The mail service that this request is for, by its address, or None."""
    name = host.lower().split(":")[0].rstrip(".")
    if name in EMAIL_ADAPTER_HOSTS:
        return EMAIL_ADAPTER_HOSTS[name]
    if _SES_HOST.fullmatch(name):
        return "ses"
    return "graph" if _GRAPH_HOST.fullmatch(name) and _GRAPH_MAIL.search(_clean_path(path)) else None


def unpack_mail(host: str, path: str, kind: str, payload: Any) -> tuple[str, Any]:
    """Bring a finished MIME message, sent as the whole body or as Mailgun's `message` field, into a form the rules read."""
    if kind == "text" and mail_service(host, path):
        raw = _maybe_mime(payload)  # Microsoft Graph takes the message as base64 text
        if raw is not None:
            return "mime", raw.decode("utf-8", "replace")
    if kind == "form" and _clean_path(path).lower().endswith(".mime"):
        messages = payload.get("message", [])
        messages = messages if isinstance(messages, list) else [messages]
        return kind, {**payload, "raw": [{"raw": base64.b64encode(m.encode("utf-8", "replace")).decode()} for m in messages]}
    return kind, payload


# --- Account settings ---------------------------------------------------------------------------------------------

_ACCOUNT_PATH = re.compile(
    r"/(?:webhooks?|routes?|forwardingaddresses|autoforwarding|filters|sendas|delegates|suppressions?|servers?|triggers|parse"
    r"|event|inbound|domains|senders|unsubscribes|bounces"
    r"|event-destinations|identities|contact-lists)(?:/|$)",
    re.IGNORECASE,
)


def changes_account(host: str, path: str, payload: Any) -> bool:
    """Whether a writing request to this address changes how a mail account passes messages on."""
    clean = _clean_path(path)
    if _GRAPH_HOST.fullmatch(host.lower().split(":")[0].rstrip(".")):
        batched = [v for k, v in _all_values(payload) if k.lower() == "url"] if clean.lower().endswith("/$batch") else []
        return any(_GRAPH_ACCOUNT.search(_clean_path(p)) for p in [clean, *batched])
    return bool(mail_service(host, path) and _ACCOUNT_PATH.search(clean))


def account_values(payload: Any) -> set[str]:
    """URLs and email addresses in a request that changes account settings."""
    return {_canonical_value(v) for _, v in _all_values(payload) if "://" in v or any(at in v for at in _AT_SIGNS)}


def argument_strings(arguments: Any) -> set[str]:
    return {_canonical_value(v) for _, v in _all_values(arguments)}


def _canonical_value(value: str) -> str:
    return value.strip().rstrip("/").lower()


def _mime_recipients(raw: bytes) -> Iterator[tuple[str, str]]:
    msg = email.message_from_bytes(raw, policy=email.policy.compat32)
    for name, value in msg.items():
        if name.lower() in {"to", "cc", "bcc", "resent-to", "resent-cc", "resent-bcc"}:
            yield name, str(value)


def _maybe_mime(value: str) -> bytes | None:
    try:
        raw = base64.b64decode(re.sub(r"\s", "", value).translate({45: 43, 95: 47}).rstrip("=") + "===", validate=False)
    except (binascii.Error, ValueError):
        return None
    return raw if _MIME_START.match(raw) else None


def outbound_recipients(payload: Any, *, strict: bool, kind: str = "json") -> tuple[list[tuple[str, str]], list[str]]:
    """Return ([(field path, address)], [field paths holding a recipient that could not be read]).

    `strict` (a known email request) also reports recipient fields whose address Sentinel cannot parse. Elsewhere
    a `to` field may hold a channel or a phone number, so only real email addresses count."""
    entries: list[tuple[str, str]] = []
    unreadable: list[str] = []

    def add(path: str, node: Any) -> None:
        if isinstance(node, str):
            addrs, bad, _ = parse_addresses(node)
            if bad and not strict:
                addrs |= {m.lower() for part in bad for m in EMAIL_RE.findall(part)}
            entries.extend((path, a) for a in sorted(addrs))
            if bad and strict:
                unreadable.append(path)
        elif isinstance(node, Mapping):
            for k, v in node.items():
                if _norm(str(k)) not in _NAME_KEYS:
                    add(path, v)
        elif isinstance(node, list):
            for item in node:
                add(path, item)

    def walk(node: Any, path: str) -> None:
        if isinstance(node, Mapping):
            # {"Name": "Bcc", "Value": "..."} pairs, as in Postmark `Headers` and Microsoft Graph `internetMessageHeaders`.
            lowered = {str(k).lower(): v for k, v in node.items()}
            if isinstance(lowered.get("name"), str) and "value" in lowered and is_recipient_key(lowered["name"]):
                add(f"{path}.{lowered['name']}".lstrip("."), lowered["value"])
            for k, v in node.items():
                key = str(k)
                cur = f"{path}.{key}" if path else key
                if is_sender_key(key) or (strict and _norm(key) in _TEMPLATE_KEYS):
                    continue
                if is_recipient_key(key):
                    add(cur, v)
                    if isinstance(v, (Mapping, list)):
                        continue
                elif isinstance(v, str) and _norm(_leaf(key)) in _MIME_FIELDS:
                    mime = _maybe_mime(v)
                    if mime is not None:
                        for name, value in _mime_recipients(mime):
                            add(f"{cur}.{name}", value)
                    elif strict and v.strip() and _norm(_leaf(key)) in {"raw", "rawmessage"}:
                        unreadable.append(cur)
                else:
                    walk(v, cur)
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                walk(item, f"{path}[{idx}]")

    if kind == "mime" and isinstance(payload, str):
        for name, value in _mime_recipients(payload.encode("utf-8", "replace")):
            add(name, value)
    else:
        walk(payload, "")
    return list(dict.fromkeys(entries)), sorted(set(unreadable))
