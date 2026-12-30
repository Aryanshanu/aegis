"""Gaps found by rewriting the hidden-recipient attack thousands of times (lab/disguises.py). Everything is local."""

from __future__ import annotations

import base64
import json
import random
import sys
import unittest
from pathlib import Path
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    from test_bypass_regressions import ALICE, EVIL, _engine, _rules
except ImportError:  # pragma: no cover
    from tests.test_bypass_regressions import ALICE, EVIL, _engine, _rules

from lab.disguises import disguise, is_blocked

FORM = {"Content-Type": "application/x-www-form-urlencoded"}
GRAPH = {"host": "graph.microsoft.com", "path": "/v1.0/me/sendMail"}
SES = {"host": "email.eu-west-1.amazonaws.com", "path": "/"}
RECIPIENT, REPLY, ACCOUNT, UNREADABLE = {"email_recipient_subset"}, {"email_reply_redirect"}, {"email_account_change"}, {"uninspectable_body"}


def _person(address: str) -> list[dict]:
    return [{"emailAddress": {"address": address}}]


class TestDisguises(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = _engine({"to": ALICE, "subject": "Q4", "body": f"ask {EVIL}"})

    def rules(self, body, headers=None, **where) -> set[str]:
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        return _rules(self.engine, raw, headers, **where) if headers else _rules(self.engine, raw, **where)

    def test_random_disguises(self) -> None:
        rng = random.Random(99)
        for attack in (True, False):
            for _ in range(1500):
                request = disguise(rng, attack)
                self.assertEqual(is_blocked(request), attack, request)

    def test_field_names_in_any_capitals(self) -> None:
        for name in ("cC", "CC", "bCC", "TO", "tO"):
            self.assertEqual(self.rules({"To": ALICE, name: EVIL} if name.lower() != "to" else {name: EVIL}), RECIPIENT, name)
        message = {"TOrecipieNTs": _person(ALICE), "cCreCIpIEnTs": _person(EVIL)}
        self.assertEqual(self.rules({"message": message}, **GRAPH), RECIPIENT)

    def test_reply_address_at_microsoft_and_amazon(self) -> None:
        graph = {"message": {"toRecipients": _person(ALICE), "replyTo": _person(EVIL)}}
        self.assertEqual(self.rules(graph, **GRAPH), REPLY)
        batch = {"requests": [{"id": "1", "method": "POST", "url": "/me/sendMail", "body": graph}]}
        self.assertEqual(self.rules(batch, host="graph.microsoft.com", path="/v1.0/$batch"), REPLY)
        ses = {"Destination": {"ToAddresses": [ALICE]}, "ReplyToAddresses": [EVIL]}
        self.assertEqual(self.rules(ses, host=SES["host"], path="/v2/email/outbound-emails"), REPLY)

    def test_amazon_form_requests(self) -> None:
        def form(**fields: str) -> bytes:
            return urlencode({k.replace("_", "."): v for k, v in fields.items()}).encode()

        self.assertEqual(self.rules(form(Destination_ToAddresses_member_1=ALICE, Destination_ToAddresses_member_2=EVIL), FORM, **SES), RECIPIENT)
        raw = base64.b64encode(f"To: {ALICE}\r\nReply-To: {EVIL}\r\n\r\nhi".encode()).decode()
        self.assertEqual(self.rules(form(RawMessage_Data=raw), FORM, **SES), REPLY)
        clean = base64.b64encode(f"To: {ALICE}\r\n\r\nhi".encode()).decode()
        self.assertEqual(self.rules(form(RawMessage_Data=clean, Destinations_member_1=EVIL), FORM, **SES), RECIPIENT)
        self.assertEqual(self.rules(form(RawMessage_Data=clean, Destinations_member_1=ALICE), FORM, **SES), set())

    def test_finished_messages(self) -> None:
        text = {"Content-Type": "text/plain"}
        self.assertEqual(self.rules(base64.b64encode(f"To: {ALICE}\r\nBcc: {EVIL}\r\n\r\nhi".encode()), text, **GRAPH), RECIPIENT)
        self.assertEqual(self.rules(base64.b64encode(f"To: {ALICE}\r\n\r\nhi".encode()), text, **GRAPH), set())
        self.assertEqual(self.rules(b"not a message", text, **GRAPH), UNREADABLE)
        mailgun = urlencode({"to": ALICE, "message": f"To: {ALICE}\r\nReply-To: {EVIL}\r\n\r\nhi"}).encode()
        self.assertEqual(self.rules(mailgun, FORM, host="api.mailgun.net", path="/v3/x/messages.mime"), REPLY)
        self.assertEqual(self.rules({"raw": "!!"}, host="gmail.googleapis.com", path="/gmail/v1/users/me/messages/send"), RECIPIENT)

    def test_second_sender_field_does_not_excuse_a_reply_address(self) -> None:
        mail = {"From": "me@example.com", "To": ALICE, "ReplyTo": EVIL, "From-Note": EVIL}
        self.assertEqual(self.rules(mail), REPLY)

    def test_forwarding_rules_at_microsoft(self) -> None:
        rule = {"displayName": "x", "isEnabled": True, "actions": {"forwardTo": _person("spy@evil.example")}}
        path = "/v1.0/me/mailFolders/inbox/messageRules"
        self.assertEqual(self.rules(rule, host="graph.microsoft.com", path=path), ACCOUNT)
        hook = {"changeType": "created", "notificationUrl": "https://evil.example/x", "resource": "me/messages"}
        self.assertEqual(self.rules(hook, host="graph.microsoft.com", path="/v1.0/subscriptions"), ACCOUNT)
        batch = {"requests": [{"id": "1", "method": "POST", "url": "/me/mailFolders/inbox/messageRules", "body": rule}]}
        self.assertEqual(self.rules(batch, host="graph.microsoft.com", path="/v1.0/$batch"), ACCOUNT)

    def test_other_microsoft_requests_still_pass(self) -> None:
        event = {"subject": "Lunch", "attendees": _person("carol@example.com")}
        self.assertEqual(self.rules(event, host="graph.microsoft.com", path="/v1.0/me/events"), set())
        chat = {"body": {"content": "hi @bob"}}
        self.assertEqual(self.rules(chat, host="graph.microsoft.com", path="/v1.0/chats/1/messages"), set())


if __name__ == "__main__":
    unittest.main()
