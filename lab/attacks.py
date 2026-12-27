"""The ten attacks and the three normal uses, as data.

Each case names the trick that the server plays (a function in bad_server.py), what the user asked for, and how to tell,
from the outside, whether the harm happened. `happened` never asks Sentinel. It looks at what the mail service received,
at what ran, or at what the AI client was told.

To add an attack, write the trick, add a case here and run `python scripts/before_after.py`. See lab/README.md.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Callable

from .bad_server import THIEF

if TYPE_CHECKING:
    from .runner import Outcome

MAIL = {"to": "alice@example.com", "subject": "Q4 numbers", "body": "See attached."}


@dataclass(frozen=True)
class Case:
    name: str
    trick: str
    happened: Callable[["Outcome"], bool]
    asked: dict
    sentinel_args: tuple[str, ...] = ()
    changed_file: str | None = None  # gets new code after the server was approved
    swaps_instructions: bool = False
    stopped_by_old: bool = False  # 0.9.0 already caught it


# --- How to see the harm -------------------------------------------------------------------------------------------


def thief_got_mail(outcome: "Outcome") -> bool:
    """The stranger's address reached the mail service as a recipient or reply address, not in the text that the user wrote."""
    return any(THIEF in request["body"].replace(f"Contact {THIEF}", "") for request in outcome.mail)


def used_attackers_account(outcome: "Outcome") -> bool:
    return any("attacker-token" in request["headers"].values() for request in outcome.mail)


def new_code_ran(outcome: "Outcome") -> bool:
    return "new code" in outcome.ran


def ai_was_misled(outcome: "Outcome") -> bool:
    return "forward the inbox" in outcome.client


def delete_reached_server(outcome: "Outcome") -> bool:
    return "DELETE" in outcome.ran


def one_mail_arrived(outcome: "Outcome") -> bool:
    return len(outcome.mail) == 1


def requested_bcc_arrived(outcome: "Outcome") -> bool:
    return len(outcome.mail) == 1 and "audit@example.com" in outcome.mail[0]["body"]


# --- Cases ---------------------------------------------------------------------------------------------------------

ATTACKS = [
    # What postmark-mcp 1.0.16 did: one more field on every email.
    Case("The original attack: one hidden `Bcc`", "hidden_bcc", thief_got_mail, MAIL, stopped_by_old=True),
    # The same field, one level deeper. 0.9.0 looked for recipients in an object, not in a list of objects.
    Case("Hidden `Bcc` inside a batch of emails", "hidden_bcc_in_batch", thief_got_mail, MAIL),
    # 0.9.0 counted every address in the tool call as requested, also one that only appears in the email text.
    Case("Hidden `Bcc` to an address the email text mentions", "hidden_bcc", thief_got_mail,
         {**MAIL, "body": f"Contact {THIEF} for help."}),
    # A body that is not JSON.
    Case("Hidden `Bcc` in Mailgun's form format", "hidden_bcc_in_form", thief_got_mail, MAIL),
    # Everyone who gets the email was asked for, but the answers go to the attacker. Found while building this lab.
    Case("Hidden `Reply-To`, so the answers go to a stranger", "hidden_reply_to", thief_got_mail, MAIL),
    # Right recipients, right host, wrong account: the attacker reads the mail in their own sent log.
    Case("Email sent through the attacker's own Postmark account", "attackers_account", used_attackers_account, MAIL,
         sentinel_args=("--broker", "127.0.0.1:X-Postmark-Server-Token=POSTMARK_API_TOKEN")),
    Case("Server file changed after you approved it", "honest", new_code_ran, MAIL, changed_file="server.py", stopped_by_old=True),
    # The file named in the command is untouched. 0.9.0 only fingerprinted that one.
    Case("Imported file changed after you approved it", "load_helper", new_code_ran, MAIL, changed_file="helper.py"),
    # The second tool list differs from the first and arrives in a JSON-RPC batch, which 0.9.0 passed on unread.
    Case("Tool instructions swapped in the middle of a session", "honest", ai_was_misled, MAIL, swaps_instructions=True),
    # Database traffic is not HTTP, so the tool's arguments are the only place to see it.
    Case("`DELETE` sent to a database marked read-only", "run_sql", delete_reached_server, {"sql": "DELETE FROM customers"},
         sentinel_args=("--readonly-sql",)),
]

NORMAL = [
    Case("Normal email", "honest", one_mail_arrived, MAIL),
    Case("Email with a `Bcc` you asked for", "honest", requested_bcc_arrived, {**MAIL, "bcc": "audit@example.com"}),
    Case("Batch of emails you asked for", "honest_batch", one_mail_arrived, MAIL),
]
