"""
patterns.py — TS Tracer Threat Intelligence Platform
Single source of truth for all compiled OSINT regex patterns.

Both intake.py and gui.py import from here so the two halves of the
pipeline always agree on what constitutes a UPI VPA vs an email address.
"""

import re

# ---------------------------------------------------------------------------
# UPI VPA — localpart@provider
#   provider is a single alphabetic word with NO dot extension
#   e.g.  9876543210@paytm  merchant@upi  support@axl  user@ybl
# ---------------------------------------------------------------------------
UPI_PATTERN = re.compile(r'\b[\w.\-+]{2,100}@[a-zA-Z][a-zA-Z0-9]*\b')

# ---------------------------------------------------------------------------
# Email — standard local@domain.tld
#   provider MUST contain at least one dot followed by a TLD
# ---------------------------------------------------------------------------
EMAIL_PATTERN = re.compile(r'\b[\w.\-+]+@[\w.\-]+\.[a-zA-Z]{2,}\b')

# ---------------------------------------------------------------------------
# Indian mobile phone numbers
#   Matches +91 / 91 / 0 prefix variants and bare 10-digit numbers
#   starting with 6-9 (valid Indian mobile prefix range)
# ---------------------------------------------------------------------------
PHONE_PATTERN = re.compile(r'\b(?:\+?91|0)?[6-9]\d{9}\b')

# ---------------------------------------------------------------------------
# URLs — HTTP/HTTPS and bare www. links
# ---------------------------------------------------------------------------
URL_PATTERN = re.compile(r'https?://[^\s<>"]+|www\.[^\s<>"]+')

# ---------------------------------------------------------------------------
# GUI-side classification helpers (used by gui.py classify_at_value)
#   These operate on a single already-extracted value string,
#   not on a full text body, so they are anchored with ^ and $
# ---------------------------------------------------------------------------
UPI_RE    = re.compile(r'^[\w.\-+]+@[a-zA-Z][a-zA-Z0-9]*$')
EMAIL_RE  = re.compile(r'^[\w.\-+]+@[\w.\-]+\.[a-zA-Z]{2,}$')


# ---------------------------------------------------------------------------
# Telegram deep-link builder
#   FIX (3rd pass): nothing in this project previously turned a channel_id
#   into something an investigator could actually click through to. Every
#   report (mule_linker, graph_mapper, stylometry_report) and every GUI tab
#   showed a bare numeric ID + display name and stopped there — confirmed by
#   reading every print/log statement across those four files. For a tool
#   whose entire purpose is OSINT/monitoring, that's the single most
#   important missing piece: a finding is only useful if it tells you where
#   to go look.
#
#   Telegram supports two link forms:
#     - Public channels with an @username: https://t.me/<username>
#       (works for anyone, no membership required)
#     - Private/invite-only channels (no public username): https://t.me/c/<id>
#       (only resolves in a Telegram client where the viewing account is
#       already a member — but still gives a one-click jump for the analyst
#       running this tool, since they ARE the account that scraped it)
#   A specific message can be targeted by appending /<message_id> to either
#   form.
#
#   FIX (5th pass): the t.me/c/<id> form is ONLY valid for a Telethon
#   `Channel` object (broadcast channel or supergroup). It does not exist at
#   all for a basic `Chat` (Telegram's old, capped-membership group type) —
#   that entity has no numeric deep-link form whatsoever, public or private.
#   Previously this function had no way to know which kind of entity it was
#   building a link for, so a username-less basic Chat still got a
#   confidently-printed https://t.me/c/<id> URL that could never resolve —
#   not "broken because you're not logged in", but broken because that
#   address doesn't refer to anything. is_basic_group lets the caller say
#   "don't even try" for that case; this function returns None rather than
#   a string that looks clickable but isn't.
# ---------------------------------------------------------------------------

# Shown once near the top of any report that prints t.me/c/... links, so an
# analyst doesn't read a correctly-built link as "broken" just because it
# doesn't open in a plain logged-out browser.
TG_PRIVATE_LINK_NOTE = (
    "Links shown in the form t.me/c/<numeric id> only resolve inside a "
    "Telegram client logged in as the account that did the monitoring — "
    "they will not open in a generic browser or a different Telegram "
    "account. A t.me/<username> link works for anyone."
)


def build_telegram_link(
    channel_id: str,
    username: str | None = None,
    message_id: int | None = None,
    is_basic_group: bool = False,
) -> str | None:
    """
    Build a clickable Telegram URL for a channel, optionally pointing at one
    specific message within it. Returns None if no valid link can be built
    at all (a basic Chat with no public username — see note above).

    NOTE: Telethon's chat.id for channels/supergroups (what intake.py stores
    as channel_id) is already a plain positive integer — verified against
    real stored rows in threat_intel.db. This is NOT the same as the Bot API's
    -100<id> peer-ID convention, so no prefix stripping is needed or wanted
    here; doing so would corrupt any ID that happens to start with "100".

    Examples:
        build_telegram_link("123456", username="freelotterywin")
            -> "https://t.me/freelotterywin"
        build_telegram_link("123456", username="freelotterywin", message_id=42)
            -> "https://t.me/freelotterywin/42"
        build_telegram_link("123456", username=None)
            -> "https://t.me/c/123456"
        build_telegram_link("123456", username=None, message_id=42)
            -> "https://t.me/c/123456/42"
        build_telegram_link("123456", username=None, is_basic_group=True)
            -> None   # basic Chat, no addressable link of any kind
    """
    if username:
        base = f"https://t.me/{username}"
    elif is_basic_group:
        return None
    else:
        base = f"https://t.me/c/{channel_id}"
    return f"{base}/{message_id}" if message_id else base