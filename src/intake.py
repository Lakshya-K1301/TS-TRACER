"""
intake.py — TS Tracer  ·  Autonomous OSINT Spider
====================================================
Authenticates with Telegram via Telethon, searches public channels using
rotating keyword batches, scrapes messages, extracts financial/contact/URL
entities, runs OCR on images, and persists everything to SQLite.

Fixes applied
-------------
- CRITICAL: asyncio.Semaphore() moved inside main() — creating it at module
  level before any event loop exists raises RuntimeError in Python 3.10+.
- CRITICAL: All ThreatDatabase calls inside coroutines are now wrapped in
  asyncio.to_thread() so blocking SQLite I/O never stalls the event loop.
- CRITICAL (2nd pass): the actual repo layout is src/intake.py + src/storage.py
  (flat) but src/core/stylometry.py and src/utils/patterns.py (sub-packages).
  A bare `from stylometry import ...` / `from patterns import ...` raises
  ModuleNotFoundError every time — verified by running this file directly.
  Fix: explicitly add src/core and src/utils to sys.path before importing,
  so the script works regardless of the caller's cwd (gui.py launches it via
  asyncio.create_subprocess_exec with no cwd= override).
- CRITICAL: `visited_chats.add(chat_id)` moved to AFTER successful scrape so
  channels are not permanently blacklisted on transient errors.
- ALL_THREATS is now built programmatically from the sub-profiles so keyword
  additions to any profile are automatically reflected in the wildcard scan.
- `run_ocr` helper moved to module level (was re-defined on every loop iter).
- `_parse_args()` is no longer called at module import time; it is only called
  inside main() so importing this module in tests never parses sys.argv.
- Patterns imported from patterns.py (single source of truth shared with GUI).
- functools imported at top level (was imported inside SpiderController.start).
"""

import asyncio
import json
import logging
import os
import random
import sys
import tempfile
from datetime import date as _date
from typing import Set

from dotenv import load_dotenv

import pytesseract
from PIL import Image, UnidentifiedImageError
from telethon import TelegramClient, errors, functions
from telethon.tl.types import Channel, Chat

# ---------------------------------------------------------------------------
# Directory structure & environment
# ---------------------------------------------------------------------------
BASE_DIR     = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC_DIR      = os.path.dirname(os.path.abspath(__file__))
ENV_PATH     = os.path.join(BASE_DIR, "config", ".env")
SESSION_FILE = os.path.join(BASE_DIR, "config", "spider.session")
DB_PATH      = os.path.join(BASE_DIR, "data", "threat_intel.db")

# FIX: real layout is src/{storage.py,intake.py} but src/core/stylometry.py
# and src/utils/patterns.py. Make both importable regardless of cwd, before
# any `from stylometry import ...` / `from patterns import ...` runs below.
for _sub in ("core", "utils"):
    _p = os.path.join(SRC_DIR, _sub)
    if _p not in sys.path:
        sys.path.insert(0, _p)

load_dotenv(dotenv_path=ENV_PATH)

API_ID       = int(os.environ.get("API_ID", 0))
API_HASH     = os.environ.get("API_HASH")
PHONE_NUMBER = os.environ.get("PHONE_NUMBER")

# Apply Tesseract binary path if set in .env (required on Windows)
_tess_path = os.environ.get("TESSERACT_PATH")
if _tess_path:
    pytesseract.pytesseract.tesseract_cmd = _tess_path

# ---------------------------------------------------------------------------
# Logging — configured BEFORE any logger is obtained
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("TS Tracer")

# ---------------------------------------------------------------------------
# Imports that depend on the package (after logging is configured)
# ---------------------------------------------------------------------------
from storage import ThreatDatabase          # noqa: E402  (src/storage.py — flat)
from stylometry import StylometryEngine     # noqa: E402  (src/core/, on sys.path above)
from patterns import (                       # noqa: E402  (src/utils/, on sys.path above)
    UPI_PATTERN,
    EMAIL_PATTERN,
    PHONE_PATTERN,
    URL_PATTERN,
)

# ---------------------------------------------------------------------------
# Initialise DB and stylometry engine
# ---------------------------------------------------------------------------
db           = ThreatDatabase(db_path=DB_PATH)
stylo_engine = StylometryEngine()

# ---------------------------------------------------------------------------
# Threat taxonomy
# ---------------------------------------------------------------------------
# Each profile is self-contained.  ALL_THREATS is built programmatically
# from the union of every other profile so keyword additions are never missed.
# ---------------------------------------------------------------------------

_BASE_TAXONOMY: dict[str, dict[str, list[str]]] = {

    # ── 1. FINANCIAL FRAUD ──────────────────────────────────────────────
    "FINANCIAL_FRAUD": {
        "discovery": [
            "sebi registered", "crypto loot", "stock premium", "daily profit",
            "binance signals", "nifty banknifty sure call", "sure shot jackpot",
            "multibagger stock tip", "loss recovery channel", "option trading premium",
            "intraday hero zero", "crypto pump signal", "usdt mining free", "forex vip signal",
            "color prediction", "tc lottery hack", "mantrimalls prediction",
            "91 club trick", "fastwin hack", "daman games official",
            "big daddy game hack", "ok win prediction", "bdg game trick",
            "tiranga games cheat", "yoswin mod apk", "fiewin loot", "aviator hack",
            "aviator predictor hack", "bomb game trick", "mines game predictor",
            "mahadev book id", "reddy anna official", "laser book id",
            "cricket id provider", "online betting id instant", "diamond exchange id",
            "lotus 365 customer care", "winbuzz official", "satta matka leak",
            "kalyan fix game", "gali desawar leak", "ipl fixing report",
        ],
        "scam": [
            "guaranteed profit", "sure shot", "100% accurate", "zero risk", "risk free",
            "double money", "investment plan", "fixed returns", "daily payout", "weekly profit",
            "paisa double", "loss recovery", "insider tips", "premium calls", "jackpot call",
            "roi 5% daily", "hero zero call", "rocket call", "matrix plan", "level income",
            "sebi registered", "rbi approved", "govt certified", "verified manager",
            "match fix", "fixed report", "aviator predictor", "color prediction cheat",
            "91club hack", "sure shot open", "paid group", "vip channel membership",
            "only 2 slots left", "offer expires", "hurry up", "dm me fast",
            "contact admin", "private inbox", "secret link", "dont share publicly",
        ],
    },

    # ── 2. JOB / TASK SCAMS ─────────────────────────────────────────────
    "JOB_TASK_SCAMS": {
        "discovery": [
            "part time job", "work from home", "task earning", "youtube like task",
            "amazon review job", "flipkart rating task", "google map review earning",
            "prepaid task combo", "vip merchant task", "daily wage online",
            "freelance data entry scam", "salary 5000 daily", "ghar baithe paise kamaye",
            "earn 5000 daily", "earn from home", "google task job", "data entry job online",
            "typing job from home", "simple online work", "part time income",
        ],
        "scam": [
            "youtube like job", "telegram task", "amazon review job", "daily salary",
            "earn 5000 daily", "part-time work", "simple tasks", "deposit security fee",
            "pay the security deposit", "merchant upgrade", "vip task requirement",
            "guaranteed profit", "fixed returns", "daily payout",
            "only 2 slots left", "offer expires", "hurry up", "dm me fast", "msg on whatsapp",
            "contact admin", "private inbox", "secret link", "dont share publicly",
            "send screenshot of payment", "share utr number", "send payment proof to admin",
            "dm for bank details", "check new scanner", "qr code updated",
        ],
    },

    # ── 3. EXTORTION / BLACKMAIL ─────────────────────────────────────────
    "EXTORTION_BLACKMAIL": {
        "discovery": [
            "fedex parcel custom", "trai sim block", "cbi digital arrest",
            "police clearance certificate", "carding bin india", "cc dumps telegram",
            "earning app script", "hni database sale", "loan app agent", "chini loan app",
            "data base selling", "leads provide", "demat account opening offer",
            "viral mms leak", "college mms leak", "dating club register", "video call service",
            "escort service advance", "sextortion blackmail", "pay to delete video",
            "premium leak group", "desi leak channel", "honey trap bot", "deepfake bot",
            "dating registration fee", "meetup advance fee", "spa service scam",
            "rent bank account", "current account rent", "paytm kyc account",
            "buy sell bank account", "hawala transfer", "angadia channel",
            "sell your upi", "upi mule", "rent your account", "rent upi daily",
        ],
        "scam": [
            "official helpline", "customer care number", "refund department", "nodal officer",
            "customs holding parcel", "trai official notice", "cbi enquiry", "digital arrest",
            "video viral kar dunga", "pay to delete video", "sextortion", "unmute video pay",
            "whatsapp video call recording", "youtube video delete charge", "cyber police delete fee",
            "send screenshot of payment", "share utr number", "upi transaction id",
            "send payment proof to admin", "dm for bank details", "do not pay on old upi",
            "check new scanner", "qr code updated", "rent your account",
            "only 2 slots left", "offer expires", "hurry up", "dm me fast",
            "contact admin", "private inbox", "secret link", "dont share publicly",
        ],
    },

    # ── 4. EXAM PAPER LEAKS ──────────────────────────────────────────────
    "EXAM_PAPER_LEAKS": {
        "discovery": [
            "real paper leak", "board exam viral paper", "neet paper leak telegram",
            "jee main answer key leak", "upsc prelims leaked question", "ssc cgl leaked paper",
            "state police exam leak", "genuine leakage paper", "100% real board paper",
            "cbse real paper leak", "paper out group", "original question paper leaks",
            "12th board paper leak", "10th board paper leak", "railway exam paper",
            "constable paper leak", "teacher exam paper leak", "tet paper leak",
            "net paper leak", "cat paper leak", "nda paper leak",
        ],
        "scam": [
            "leak question booking", "advance payment for paper", "original answer key booking",
            "paper morning shift leaked", "bribe center head", "direct selection shortcut",
            "guaranteed profit", "100% accurate", "only 2 slots left", "offer expires",
            "hurry up", "dm me fast", "contact admin", "private inbox",
            "secret link", "dont share publicly", "send screenshot of payment",
            "share utr number", "send payment proof to admin", "dm for bank details",
        ],
    },
}


def _build_all_threats(base: dict[str, dict[str, list[str]]]) -> dict[str, list[str]]:
    """
    Programmatically union every sub-profile into ALL_THREATS, preserving
    insertion order and deduplicating.  Adding a keyword to any sub-profile
    automatically includes it in the wildcard scan — no manual sync needed.
    """
    discovery: list[str] = []
    scam: list[str] = []
    for profile in base.values():
        discovery.extend(profile["discovery"])
        scam.extend(profile["scam"])
    return {
        "discovery": list(dict.fromkeys(discovery)),
        "scam":      list(dict.fromkeys(scam)),
    }


THREAT_TAXONOMY: dict[str, dict[str, list[str]]] = {
    "ALL_THREATS": _build_all_threats(_BASE_TAXONOMY),
    **_BASE_TAXONOMY,
}


# ---------------------------------------------------------------------------
# OCR helper — module-level so it is not re-created on every message loop
# ---------------------------------------------------------------------------

def _run_ocr(path: str) -> str:
    """Open *path*, extract text with Tesseract, return stripped string."""
    with Image.open(path) as img:
        return pytesseract.image_to_string(img).strip()


# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------

def _parse_args() -> str:
    """
    Parse --crime-type and return the resolved taxonomy key.
    NOTE: called only inside main(), never at module import time,
    so test runners that pass their own argv flags are unaffected.
    """
    import argparse
    parser = argparse.ArgumentParser(
        prog="intake.py",
        description="TS Tracer — Targeted OSINT Spider",
    )
    parser.add_argument(
        "--crime-type",
        dest="crime_type",
        default="ALL_THREATS",
        choices=list(THREAT_TAXONOMY.keys()),
        metavar="CRIME_TYPE",
        help=(
            f"Target a specific threat profile. "
            f"Available: {', '.join(THREAT_TAXONOMY.keys())}. "
            "Default: ALL_THREATS"
        ),
    )
    args, _unknown = parser.parse_known_args()
    key = args.crime_type.upper().replace(" ", "_")
    if key not in THREAT_TAXONOMY:
        logger.warning("Unknown crime type '%s'. Falling back to ALL_THREATS.", key)
        key = "ALL_THREATS"
    logger.info("[🎯] Threat Profile Loaded: %s", key)
    return key


# ---------------------------------------------------------------------------
# Pipeline — metadata extraction
# ---------------------------------------------------------------------------

async def process_message_payload(
    text: str,
    channel_id: str,
    scam_keywords: list[str],
    semaphore: asyncio.Semaphore,
) -> None:
    """
    Extract UPI/email/phone/URL entities from *text* and persist to DB.

    All DB writes are dispatched via asyncio.to_thread() so blocking SQLite
    I/O never stalls the Telegram client's event loop.
    """
    if not text:
        return

    text_lower = text.lower()
    flagged = [kw for kw in scam_keywords if kw in text_lower]
    if not flagged:
        return

    # 1. UPI / Email
    raw_at_values = UPI_PATTERN.findall(text)
    email_values  = {e.lower() for e in EMAIL_PATTERN.findall(text)}

    for val in set(raw_at_values):
        clean = val.strip().lower()
        if clean in email_values:
            # FIX (3rd pass): was logged-only — "Emails are not financial
            # nodes" is still true, but that's not a reason to never store
            # them anywhere. Nothing persisted these before, so the GUI's
            # Entity Vault "Emails" sub-tab could never show historical
            # data, only whatever showed up during the current live
            # session. storage.py now has a dedicated email_nodes table.
            logger.info("  [📧 EMAIL] %s | %s", channel_id, clean)
            await asyncio.to_thread(
                db.insert_email_node,
                channel_id=channel_id,
                email=clean,
            )
        else:
            logger.info("  [💸 UPI] %s | %s", channel_id, clean)
            await asyncio.to_thread(
                db.insert_financial_node,
                channel_id=channel_id,
                entity_type="UPI",
                entity_value=clean,
            )

    # 2. Phone numbers
    for phone in set(PHONE_PATTERN.findall(text)):
        clean = phone.strip()
        logger.info("  [📱 PHONE] %s | %s", channel_id, clean)
        await asyncio.to_thread(
            db.insert_communication_node,
            channel_id=channel_id,
            phone_number=clean,
        )

    # 3. URLs
    for url in set(URL_PATTERN.findall(text)):
        clean = url.strip()
        lower = clean.lower()
        if "drive.google.com" in lower:
            provider = "DRIVE"
            logger.info("  [📁 DRIVE] %s | %s", channel_id, clean)
        elif "mega.nz" in lower or "mega.co.nz" in lower:
            provider = "MEGA"
            logger.info("  [📁 MEGA] %s | %s", channel_id, clean)
        elif any(h in lower for h in ("terabox", "nebox", "4shared")):
            provider = "TERABOX"
            logger.info("  [📁 TERABOX] %s | %s", channel_id, clean)
        elif "t.me/" in lower or "telegram.me/" in lower:
            logger.info("  [🔗 TG LINK] %s | %s", channel_id, clean)
            continue   # inter-channel links are handled in topology section
        else:
            provider = "OTHER"
            logger.info("  [🌐 URL] %s | %s", channel_id, clean)

        await asyncio.to_thread(
            db.insert_payload_link,
            channel_id=channel_id,
            link_url=clean,
            provider=provider,
        )

    # 4. Stylometry fingerprint
    # FIX (2nd pass): was insert_stylometry_fingerprint() (full overwrite per
    # message — only ever stored the LAST message's vector, not a channel
    # profile). upsert_stylometry_fingerprint() merges this sample into a
    # running average instead, so the stored fingerprint actually represents
    # the channel's behaviour across all its messages, not just one.
    try:
        vector      = stylo_engine.extract_fingerprint(text)
        vector_json = json.dumps([round(float(x), 6) for x in vector.tolist()])
        await asyncio.to_thread(
            db.upsert_stylometry_fingerprint,
            channel_id=channel_id,
            vector_data=vector_json,
        )
        logger.debug("  [🧠 STYLOMETRY] Updated fingerprint for %s", channel_id)
    except Exception as exc:
        logger.error("  [-] Stylometry failed for %s: %s", channel_id, exc)


# ---------------------------------------------------------------------------
# Discovery engine
# ---------------------------------------------------------------------------

async def discover_channels_by_keywords(
    client: TelegramClient,
    queue: asyncio.Queue,
    daily_keywords: list[str],
    visited_chats: Set[str],
    semaphore: asyncio.Semaphore,
    profile_key: str,
) -> None:
    """
    Search Telegram global directory for each keyword in today's batch and
    stage newly-discovered channels into the async processing queue.
    """
    logger.info(
        "[*] Discovery Engine | Profile: %s | Batch: %d keywords",
        profile_key, len(daily_keywords),
    )

    for keyword in daily_keywords:
        logger.info("[*] Querying: '%s'", keyword)
        try:
            async with semaphore:
                result = await client(
                    functions.contacts.SearchRequest(q=keyword, limit=10)
                )

            for chat in result.chats:
                if isinstance(chat, (Channel, Chat)):
                    chat_id = str(chat.id)
                    if chat_id not in visited_chats:
                        title = getattr(chat, "title", "Unknown")
                        logger.info(
                            "[+] Discovery Hit: '%s' (%s) via '%s'",
                            title, chat_id, keyword,
                        )
                        await queue.put(chat)

            delay = random.uniform(8.0, 15.0)
            logger.debug("[*] Inter-keyword cooldown: %.1fs", delay)
            await asyncio.sleep(delay)

        except errors.FloodWaitError as exc:
            wait = exc.seconds + random.randint(10, 30)
            logger.warning("[!] FloodWait in discovery — sleeping %ds", wait)
            await asyncio.sleep(wait)
        except Exception as exc:
            logger.error("[-] Error searching '%s': %s", keyword, exc)


# ---------------------------------------------------------------------------
# Spider worker loop
# ---------------------------------------------------------------------------

async def worker_loop(
    client: TelegramClient,
    queue: asyncio.Queue,
    visited_chats: Set[str],
    semaphore: asyncio.Semaphore,
    scam_keywords: list[str],
) -> None:
    """
    Consume channels from the queue, scrape messages, extract entities,
    and follow forward-topology links recursively.

    FIX: visited_chats.add() is now called only after a successful scrape
    so transient errors (non-FloodWait) do not permanently blacklist a channel.
    """
    while True:
        chat = await queue.get()
        chat_id    = str(chat.id)
        chat_title = getattr(chat, "title", "Unknown")
        # FIX (3rd pass): chat.username was available on every Telethon
        # Channel/Chat object this whole time but was never captured —
        # confirmed by grepping every `chat.` access in this file before
        # this fix. Without it, no report or GUI tab could ever build a
        # clickable https://t.me/<username> link; private/no-username
        # channels still get a usable https://t.me/c/<id> link as a fallback
        # (see patterns.build_telegram_link).
        chat_username = getattr(chat, "username", None)
        # FIX (5th pass): a t.me/c/<id> link only exists for a Channel
        # (broadcast channel / supergroup) — a basic Chat has no numeric
        # deep-link form at all, public or private. Without recording which
        # one this is, build_telegram_link() had no way to tell the two
        # apart and would print a guaranteed-dead link for any username-less
        # basic Chat. isinstance(chat, Chat) is reliable here: Telethon's
        # Channel and Chat are sibling types, never both true for the same
        # object.
        chat_is_basic_group = isinstance(chat, Chat)

        if chat_id in visited_chats:
            queue.task_done()
            continue

        logger.info(
            "[*] Spidering: %s (%s)%s",
            chat_title, chat_id,
            f" @{chat_username}" if chat_username else "",
        )

        await asyncio.to_thread(
            db.insert_channel,
            channel_id=chat_id,
            channel_name=chat_title,
            username=chat_username,
            is_basic_group=chat_is_basic_group,
            active_status=1,
        )

        try:
            await asyncio.sleep(random.uniform(5.0, 12.0))

            async with semaphore:
                messages = await client.get_messages(chat, limit=25)

            for message in messages:
                # Text extraction
                if message.text:
                    # FIX (3rd pass): the raw text itself was passed to entity
                    # extraction but never logged or persisted anywhere — see
                    # storage.py's `messages` table docstring. This is the
                    # direct cause of gui.py's Message Feed tab always being
                    # empty (it listens for a "[MSG]" log tag that was simply
                    # never emitted), and it's also why migrate_stylometry.py
                    # could only recover 25/29 channels from OCR text alone.
                    preview = " ".join(message.text.split())[:300]
                    logger.info("[MSG] %s | %s", chat_id, preview)
                    await asyncio.to_thread(
                        db.insert_message,
                        channel_id=chat_id,
                        text=message.text,
                        message_id=message.id,
                    )
                    await process_message_payload(
                        message.text, chat_id, scam_keywords, semaphore
                    )

                # OCR pipeline
                if message.photo:
                    temp_path = os.path.join(
                        tempfile.gettempdir(),
                        f"ocr_{chat_id}_{message.id}.jpg",
                    )
                    try:
                        downloaded = await client.download_media(
                            message.photo, file=temp_path
                        )
                        if downloaded:
                            extracted = await asyncio.to_thread(_run_ocr, downloaded)
                            if extracted:
                                # FIX (2nd pass): previously only logged the
                                # character COUNT, never the text itself — the
                                # GUI's OCR parser branch expected a preview of
                                # the actual extracted text on this line and
                                # could never have populated, regardless of how
                                # its regex was written, since the data simply
                                # wasn't in the log stream. Log a single-line,
                                # length-capped preview using the same
                                # "channel_id | value" convention as the UPI/
                                # phone log lines above, so gui.py can parse it
                                # the same way. Full text still goes to
                                # ocr_logs via db.insert_ocr_content() below.
                                preview = " ".join(extracted.split())[:200]
                                logger.info(
                                    "  [👁️ OCR HIT] %s | %s",
                                    chat_id, preview,
                                )
                                await process_message_payload(
                                    extracted, chat_id, scam_keywords, semaphore
                                )
                                await asyncio.to_thread(
                                    db.insert_ocr_content,
                                    channel_id=chat_id,
                                    extracted_text=extracted,
                                )
                    except UnidentifiedImageError:
                        logger.warning("[!] OCR: unreadable image in %s", chat_id)
                    except pytesseract.TesseractNotFoundError:
                        logger.error(
                            "[!] Tesseract not found — OCR offline. "
                            "Install Tesseract or set TESSERACT_PATH in config/.env"
                        )
                    except Exception as exc:
                        logger.warning("[!] OCR error in %s: %s", chat_id, exc)
                    finally:
                        if os.path.exists(temp_path):
                            try:
                                os.remove(temp_path)
                            except Exception as rm_err:
                                logger.error(
                                    "[!] Failed to purge temp file %s: %s",
                                    temp_path, rm_err,
                                )

                # Asset fingerprinting
                if message.media:
                    file_id = asset_type = None
                    if message.sticker:
                        file_id, asset_type = str(message.sticker.id), "sticker"
                    elif message.gif:
                        file_id, asset_type = str(message.gif.id), "gif"
                    elif message.photo:
                        file_id, asset_type = str(message.photo.id), "photo"
                    elif message.document:
                        file_id, asset_type = str(message.document.id), "document"
                    elif message.video or getattr(message, "video_note", None):
                        obj = message.video or message.video_note
                        file_id, asset_type = str(obj.id), "video"

                    if file_id and asset_type:
                        await asyncio.to_thread(
                            db.insert_asset_fingerprint,
                            channel_id=chat_id,
                            file_hash=file_id,
                            asset_type=asset_type,
                        )

                # Forward topology
                if message.forward and message.forward.chat:
                    origin = message.forward.chat
                    if isinstance(origin, (Channel, Chat)):
                        origin_id       = str(origin.id)
                        origin_title    = getattr(origin, "title", "Unknown")
                        origin_username = getattr(origin, "username", None)
                        origin_is_basic_group = isinstance(origin, Chat)
                        # FIX (3rd pass): this line previously logged ONLY
                        # titles, never IDs — so even a correct GUI parser
                        # could never build a t.me link for a topology hit,
                        # since the IDs simply weren't in the log stream.
                        # Verified by grepping this exact logger.info call.
                        logger.info(
                            "[🔗] Topology: %s (%s) → %s (%s)",
                            chat_title, chat_id, origin_title, origin_id,
                        )
                        await asyncio.to_thread(
                            db.insert_channel,
                            channel_id=origin_id,
                            channel_name=origin_title,
                            username=origin_username,
                            is_basic_group=origin_is_basic_group,
                            active_status=1,
                        )
                        await asyncio.to_thread(
                            db.insert_network_edge,
                            target_channel=chat_id,
                            source_channel=origin_id,
                            edge_type="FORWARD",
                        )
                        if origin_id not in visited_chats:
                            logger.info(
                                "[+] Queuing origin: %s (%s)", origin_title, origin_id
                            )
                            await queue.put(origin)

            # FIX: mark visited only after a successful scrape
            visited_chats.add(chat_id)

        except errors.FloodWaitError as exc:
            wait = exc.seconds + random.randint(10, 30)
            logger.warning(
                "[!] FloodWait on %s — sleeping %ds, re-queuing", chat_id, wait
            )
            await asyncio.sleep(wait)
            await queue.put(chat)   # re-queue; NOT added to visited_chats

        except errors.ChannelPrivateError:
            logger.warning("[-] Private channel — cannot access %s", chat_title)
            visited_chats.add(chat_id)   # don't retry private channels

        except errors.UsernameInvalidError:
            logger.warning("[-] Invalid username for %s", chat_title)
            visited_chats.add(chat_id)

        except Exception as exc:
            logger.error("[-] Unexpected error on %s: %s", chat_title, exc)
            # Do NOT add to visited_chats — allows retry on next discovery pass

        finally:
            queue.task_done()


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

async def main() -> None:
    # FIX: parse args inside main(), not at module level
    profile_key = _parse_args()
    profile     = THREAT_TAXONOMY[profile_key]

    discovery_keywords: list[str] = profile["discovery"]
    scam_keywords:      list[str] = profile["scam"]

    # FIX: Semaphore created inside the running event loop
    semaphore = asyncio.Semaphore(1)

    # Daily keyword batch — rotate through the list across calendar days
    batch_size  = 15
    day_index   = int(_date.today().strftime("%j"))
    batch_start = (day_index * batch_size) % max(len(discovery_keywords), 1)
    batch_end   = batch_start + batch_size
    # Wrap-around slice
    daily_kws   = (discovery_keywords * 2)[batch_start:batch_end]

    logger.info(
        "[*] Batch: %d keywords (slot %d–%d of %d total in profile)",
        len(daily_kws), batch_start,
        min(batch_end, len(discovery_keywords)),
        len(discovery_keywords),
    )

    # Restore previously visited channels into memory
    visited_chats: Set[str] = set()
    try:
        for row in db.get_all_channels():
            visited_chats.add(row["channel_id"])
        logger.info(
            "[*] Restored %d previously visited channels.", len(visited_chats)
        )
    except Exception as exc:
        logger.warning("[!] Could not restore visited channels: %s", exc)

    logger.info("=" * 50)
    logger.info("  TS Tracer — Spider Initialising")
    logger.info("=" * 50)

    os.makedirs(os.path.dirname(SESSION_FILE), exist_ok=True)

    client = TelegramClient(SESSION_FILE, API_ID, API_HASH)
    await client.start(phone=PHONE_NUMBER)
    logger.info("[+] Authenticated with Telegram.")

    # 60 s warm-up — prevents fresh sessions from being flagged as bots
    logger.info("[*] Session warm-up: idling 60s…")
    await asyncio.sleep(60)
    logger.info("[*] Warm-up complete. Launching spider.")

    spider_queue = asyncio.Queue()

    num_workers = 2
    worker_tasks = [
        asyncio.create_task(
            worker_loop(
                client, spider_queue, visited_chats, semaphore, scam_keywords
            )
        )
        for _ in range(num_workers)
    ]
    logger.info("[*] Spawned %d worker coroutines.", num_workers)

    await discover_channels_by_keywords(
        client, spider_queue, daily_kws, visited_chats, semaphore, profile_key
    )

    logger.info("[*] Discovery complete — draining queue…")
    await spider_queue.join()

    for task in worker_tasks:
        task.cancel()
    await asyncio.gather(*worker_tasks, return_exceptions=True)
    await client.disconnect()
    logger.info("[+] Queue drained. TS Tracer shutdown gracefully.")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info("\n[!] Interrupted by user.")