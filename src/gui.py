"""
TS Tracer — Threat Intelligence Platform
GUI Shell  |  PyQt6 + qasync

Architecture
------------
- MainWindow          : Top-level window, stylesheet, tab wiring
- LiveInterceptTab    : Real-time data intercept table with filter + export
- EntityVaultTab      : Deduplicated views of Phone / UPI / Email / Links / OCR
- MessageFeedTab      : Raw message viewer from the spider
- ForensicsTab        : Analysis engine controls + result viewer
- ConfigTab           : API credentials + keyword configuration
- SpiderController    : Owns the async spider task & PyQt signals

Fixes (v0.3):
  - MessageFeedTab: replaced broken .append(html) with insertHtml() via QTextCursor
    so colour spans actually render instead of being shown as raw tags.
  - Added html.escape() on raw message text before injecting into HTML template,
    preventing tag corruption from messages that contain < > & characters.
  - EntityVaultTab: split UPI IDs from Email addresses using strict regex:
      UPI  = localpart@provider  (provider has NO dot extension, e.g. @paytm @upi @axl)
      Email = localpart@domain.tld (has dot extension)
    Added a dedicated "📧 Emails" sub-tab and matching stat card on LiveInterceptTab.
  - ANSI escape regex now compiled once at module level (was per-line in the loop).
  - ConfigTab save-button feedback now resets back to normal after 2 s via QTimer.
  - ForensicsTab display_results() now uses insertHtml() correctly for coloured output.
  - Minor: _apply_filter on LiveInterceptTab now re-inserts rows correctly after clear.

Fixes (v0.4):
  - Export actions (FilterableTable, LiveInterceptTab, MessageFeedTab) now show
    QMessageBox.critical() on failure instead of silently printing to stdout.
  - FilterableTable._all_rows now stores (cells, colors) tuples, so
    _apply_filter() re-applies each row's original colours instead of
    resetting them to the default foreground on every keystroke.
  - MessageFeedTab._raw_messages is now a collections.deque(maxlen=2000),
    replacing the O(n) list.pop(0) rolling-buffer trim with an O(1) auto-evict.
  - ForensicsTab._execute() wraps proc.communicate() in
    asyncio.wait_for(timeout=30.0); a hung analysis script is killed and
    reported instead of leaving the result viewer waiting forever.
"""

import asyncio
import csv
import html as _html_mod
import os
import re
import sys
from collections import deque
from datetime import datetime

from PyQt6.QtCore import (
    QObject,
    Qt,
    QTimer,
    QUrl,
    pyqtSignal,
)
from PyQt6.QtGui import QColor, QDesktopServices, QFont, QTextCursor
from PyQt6.QtWidgets import (
    QApplication,
    QComboBox,
    QFrame,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QFileDialog,
    QMenu,
    QMessageBox,
    QPushButton,
    QSplitter,
    QStatusBar,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

try:
    import qasync
except ImportError as exc:
    raise SystemExit("qasync is required: pip install qasync") from exc

# FIX (2nd pass): this module previously hand-duplicated UPI_RE/EMAIL_RE
# instead of importing them from patterns.py, even though patterns.py's own
# docstring claims "Both intake.py and gui.py import from here so the two
# halves of the pipeline always agree" — that was aspirational, not actual.
# Verified by grepping gui.py: it never imported patterns at all. Two
# hand-copied regexes is a silent-drift risk (one gets tightened/fixed and
# the other doesn't); import the real shared definitions instead.
_SRC_DIR = os.path.dirname(os.path.abspath(__file__))
_UTILS_DIR = os.path.join(_SRC_DIR, "utils")
if _UTILS_DIR not in sys.path:
    sys.path.insert(0, _UTILS_DIR)
from patterns import UPI_RE, EMAIL_RE, build_telegram_link  # noqa: E402  single source of truth

# storage.py is a sibling of gui.py in src/, so this resolves without any
# sys.path manipulation — both files share the same directory.
from storage import ThreatDatabase  # noqa: E402


# ──────────────────────────────────────────────────────────────
# MODULE-LEVEL CONSTANTS
# ──────────────────────────────────────────────────────────────

# Compiled once — strips ANSI escape codes from subprocess output
ANSI_ESCAPE = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')


# Human-readable label → SNAKE_CASE taxonomy key (mirrors intake.py THREAT_TAXONOMY)
# Order here is the order items appear in the QComboBox dropdown.
CRIME_TYPE_MAP: dict[str, str] = {
    "🌐  All Threats":          "ALL_THREATS",
    "💸  Financial Fraud":      "FINANCIAL_FRAUD",
    "💼  Job / Task Scams":     "JOB_TASK_SCAMS",
    "🔒  Extortion / Blackmail": "EXTORTION_BLACKMAIL",
    "📄  Exam Paper Leaks":     "EXAM_PAPER_LEAKS",
}


def classify_at_value(value: str) -> str:
    """
    Given a string that contains '@', decide if it is a UPI VPA or an email.
    Returns 'UPI ID', 'Email', or the original entity_type if neither matches.
    """
    v = value.strip()
    if EMAIL_RE.match(v):
        return "Email"
    if UPI_RE.match(v):
        return "UPI ID"
    return "UPI ID"  # default: treat ambiguous @ values as UPI


# ──────────────────────────────────────────────────────────────
# STYLESHEET — Tactical dark theme
# ──────────────────────────────────────────────────────────────

DARK_STYLESHEET = """
/* ── Global ─────────────────────────────────────────────── */
* {
    font-family: "Consolas", "Courier New", monospace;
    color: #C9D1D9;
}

QApplication, QMainWindow, QDialog {
    background-color: #0D1117;
}

QWidget {
    background-color: #0D1117;
    border: none;
    font-size: 13px;
}

/* ── Tab Bar ─────────────────────────────────────────────── */
QTabWidget::pane {
    border: 1px solid #21262D;
    background-color: #161B22;
    border-radius: 4px;
}

QTabBar::tab {
    background-color: #0D1117;
    color: #8B949E;
    padding: 10px 20px;
    border: 1px solid transparent;
    border-bottom: none;
    border-top-left-radius: 4px;
    border-top-right-radius: 4px;
    font-size: 11px;
    letter-spacing: 1px;
    text-transform: uppercase;
}

QTabBar::tab:selected {
    background-color: #161B22;
    color: #58A6FF;
    border: 1px solid #21262D;
    border-bottom: 2px solid #58A6FF;
}

QTabBar::tab:hover:!selected {
    color: #C9D1D9;
    background-color: #21262D;
}

/* ── Inner sub-tabs (EntityVault) ────────────────────────── */
QTabWidget#entity_tabs::pane {
    border: 1px solid #21262D;
    background-color: #0D1117;
}

QTabWidget#entity_tabs QTabBar::tab {
    padding: 7px 16px;
    font-size: 11px;
    letter-spacing: 0.5px;
    background-color: #161B22;
    color: #8B949E;
    border: 1px solid #21262D;
    border-bottom: none;
}

QTabWidget#entity_tabs QTabBar::tab:selected {
    background-color: #0D1117;
    color: #E3B341;
    border-bottom: 2px solid #E3B341;
}

/* ── Buttons ─────────────────────────────────────────────── */
QPushButton {
    background-color: #21262D;
    color: #C9D1D9;
    border: 1px solid #30363D;
    border-radius: 4px;
    padding: 8px 20px;
    font-size: 12px;
    letter-spacing: 1px;
}

QPushButton:hover {
    background-color: #30363D;
    border-color: #58A6FF;
    color: #58A6FF;
}

QPushButton:pressed {
    background-color: #1F6FEB;
    border-color: #1F6FEB;
    color: #FFFFFF;
}

QPushButton:disabled {
    background-color: #161B22;
    color: #484F58;
    border-color: #21262D;
}

QPushButton#btn_start {
    background-color: #0D4429;
    border-color: #238636;
    color: #3FB950;
    font-weight: bold;
    letter-spacing: 2px;
}

QPushButton#btn_start:hover {
    background-color: #238636;
    color: #FFFFFF;
}

QPushButton#btn_stop {
    background-color: #3D1F1F;
    border-color: #8C1919;
    color: #F85149;
    font-weight: bold;
    letter-spacing: 2px;
}

QPushButton#btn_stop:hover {
    background-color: #8C1919;
    color: #FFFFFF;
}

QPushButton#btn_forensic {
    background-color: #1A1F35;
    border-color: #3D4FF5;
    color: #818CF8;
    min-width: 180px;
}

QPushButton#btn_forensic:hover {
    background-color: #3D4FF5;
    color: #FFFFFF;
}

QPushButton#btn_export {
    background-color: #1B1F35;
    border-color: #553C9A;
    color: #B794F4;
    letter-spacing: 1px;
}

QPushButton#btn_export:hover {
    background-color: #553C9A;
    color: #FFFFFF;
}

/* ── Crime-type selector combo ───────────────────────────── */
QComboBox {
    background-color: #161B22;
    color: #C9D1D9;
    border: 1px solid #30363D;
    border-radius: 4px;
    padding: 4px 10px;
    font-size: 12px;
    letter-spacing: 0.5px;
    min-width: 190px;
}

QComboBox:hover {
    border-color: #58A6FF;
    color: #58A6FF;
}

QComboBox:focus {
    border-color: #58A6FF;
}

QComboBox::drop-down {
    border: none;
    width: 24px;
}

QComboBox::down-arrow {
    image: none;
    border-left: 4px solid transparent;
    border-right: 4px solid transparent;
    border-top: 6px solid #8B949E;
    margin-right: 6px;
}

QComboBox QAbstractItemView {
    background-color: #161B22;
    border: 1px solid #30363D;
    selection-background-color: #1F3A5F;
    selection-color: #58A6FF;
    color: #C9D1D9;
    outline: none;
}

/* ── Table ───────────────────────────────────────────────── */
QTableWidget {
    background-color: #0D1117;
    gridline-color: #21262D;
    border: 1px solid #21262D;
    border-radius: 4px;
    selection-background-color: #1F3A5F;
    selection-color: #C9D1D9;
    alternate-background-color: #111820;
}

QTableWidget::item {
    padding: 6px 10px;
    border-bottom: 1px solid #21262D;
}

QHeaderView::section {
    background-color: #161B22;
    color: #8B949E;
    padding: 8px 10px;
    border: none;
    border-right: 1px solid #21262D;
    border-bottom: 2px solid #21262D;
    font-size: 11px;
    letter-spacing: 1.5px;
    text-transform: uppercase;
}

QHeaderView::section:first {
    border-top-left-radius: 4px;
}

/* ── Text Inputs ─────────────────────────────────────────── */
QLineEdit, QTextEdit {
    background-color: #0D1117;
    border: 1px solid #30363D;
    border-radius: 4px;
    padding: 8px 12px;
    color: #C9D1D9;
    selection-background-color: #1F6FEB;
}

QLineEdit:focus, QTextEdit:focus {
    border-color: #58A6FF;
}

QLineEdit::placeholder {
    color: #484F58;
}

/* ── Search bar ──────────────────────────────────────────── */
QLineEdit#search_bar {
    border-color: #30363D;
    background-color: #161B22;
    padding: 6px 10px;
    font-size: 12px;
}

QLineEdit#search_bar:focus {
    border-color: #58A6FF;
}

/* ── Group Boxes ─────────────────────────────────────────── */
QGroupBox {
    border: 1px solid #21262D;
    border-radius: 6px;
    margin-top: 16px;
    padding-top: 12px;
    font-size: 11px;
    letter-spacing: 1.5px;
    color: #8B949E;
}

QGroupBox::title {
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 6px;
    background-color: #161B22;
    color: #58A6FF;
    text-transform: uppercase;
}

/* ── Splitter ────────────────────────────────────────────── */
QSplitter::handle {
    background-color: #21262D;
}

QSplitter::handle:horizontal {
    width: 2px;
}

QSplitter::handle:vertical {
    height: 2px;
}

/* ── Status Bar ──────────────────────────────────────────── */
QStatusBar {
    background-color: #161B22;
    color: #484F58;
    border-top: 1px solid #21262D;
    font-size: 11px;
    letter-spacing: 0.5px;
}

QStatusBar QLabel {
    color: #484F58;
    padding: 0 8px;
}

/* ── Scrollbars ──────────────────────────────────────────── */
QScrollBar:vertical {
    background: #0D1117;
    width: 10px;
    border-radius: 5px;
}

QScrollBar::handle:vertical {
    background: #30363D;
    border-radius: 5px;
    min-height: 30px;
}

QScrollBar::handle:vertical:hover {
    background: #58A6FF;
}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0;
}

QScrollBar:horizontal {
    background: #0D1117;
    height: 10px;
    border-radius: 5px;
}

QScrollBar::handle:horizontal {
    background: #30363D;
    border-radius: 5px;
    min-width: 30px;
}

QScrollBar::handle:horizontal:hover {
    background: #58A6FF;
}

QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
    width: 0;
}

/* ── Labels ──────────────────────────────────────────────── */
QLabel#label_header {
    color: #F0F6FC;
    font-size: 15px;
    font-weight: bold;
    letter-spacing: 2px;
}

QLabel#label_status_dot {
    font-size: 16px;
}

QLabel#label_section {
    color: #58A6FF;
    font-size: 11px;
    letter-spacing: 2px;
    text-transform: uppercase;
    padding: 4px 0;
}

/* ── Stat cards ──────────────────────────────────────────── */
QLabel#stat_value {
    color: #58A6FF;
    font-size: 22px;
    font-weight: bold;
}

QLabel#stat_label {
    color: #484F58;
    font-size: 10px;
    letter-spacing: 1.5px;
}

QFrame#stat_card {
    background-color: #161B22;
    border: 1px solid #21262D;
    border-radius: 6px;
}

/* ── Message feed ────────────────────────────────────────── */
QTextEdit#msg_feed {
    background-color: #0A0E13;
    border: 1px solid #21262D;
    font-size: 12px;
    line-height: 1.6;
}
"""


# ──────────────────────────────────────────────────────────────
# HELPER — link label widget
# ──────────────────────────────────────────────────────────────

def _make_link_label(url: str, display: str, color: str = "#58A6FF") -> QLabel:
    lbl = QLabel(
        f'<a href="{url}" style="color:{color}; text-decoration:underline;">{display}</a>'
    )
    lbl.setOpenExternalLinks(True)
    lbl.setStyleSheet("padding-left: 6px; background: transparent;")
    return lbl


def _telegram_url(identifier: str) -> str:
    """Build a t.me URL from a channel name or ID."""
    clean = identifier.strip().lstrip("@")
    return f"https://t.me/{clean}"


def _insert_html_at_end(text_edit: QTextEdit | QTextBrowser, html_fragment: str) -> None:
    """
    Correctly append an HTML fragment to a QTextEdit/QTextBrowser without
    corrupting paragraph structure. Using .append() in PyQt6 wraps content
    in <p> tags and often fails to parse inline HTML — insertHtml() at
    cursor end is correct.
    """
    cursor = text_edit.textCursor()
    cursor.movePosition(QTextCursor.MoveOperation.End)
    text_edit.setTextCursor(cursor)
    text_edit.insertHtml(html_fragment)


# Matches an already-HTML-escaped https:// URL (so &amp; etc. inside a query
# string are preserved as part of the match, not treated as a boundary).
_PLAIN_URL_RE = re.compile(r'https://[^\s<>"]+')


def _linkify(escaped_text: str) -> str:
    """
    Convert plain-text https:// URLs in already-HTML-escaped text into
    clickable <a> anchors.

    FIX (3rd pass): infra_linker.py and graph_mapper.py now print real t.me
    links in their stdout (see those files' "link-building" fixes), but
    ForensicsTab piped that stdout through html.escape() and dropped it
    straight into the result view as plain text — so the links were
    visible but not clickable. MUST be called AFTER html.escape() and
    BEFORE the "\\n" -> "<br>" substitution, since the URL regex doesn't
    need to special-case newlines and escaping an already-built <a> tag
    would corrupt it.
    """
    return _PLAIN_URL_RE.sub(
        lambda m: f'<a href="{m.group(0)}" style="color:#58A6FF">{m.group(0)}</a>',
        escaped_text,
    )


# ──────────────────────────────────────────────────────────────
# REAL SPIDER — Subprocess executing intake.py
# ──────────────────────────────────────────────────────────────

async def real_spider_loop(
    controller: "SpiderController",
    crime_type: str = "ALL_THREATS",
) -> None:
    """
    Spawns intake.py in the background, reads its terminal output line-by-line,
    and streams the intercepted entities into the PyQt UI.

    Parameters
    ----------
    controller : SpiderController
        The owning controller whose signals this coroutine emits into.
    crime_type : str
        SNAKE_CASE key from intake.THREAT_TAXONOMY — passed to the subprocess
        via ``--crime-type`` so intake.py loads the correct keyword profile.
    """
    controller.status_update.emit(
        f"Launching TS Tracer Intake Engine  [profile: {crime_type}]..."
    )

    script_path = os.path.join(os.path.dirname(__file__), "intake.py")

    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"

    process = await asyncio.create_subprocess_exec(
        sys.executable, "-X", "utf8", script_path,
        "--crime-type", crime_type,          # ← Targeted Strike injection
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
        env=env,
    )

    controller.status_update.emit("Spider running. Hunting...")

    identity_map: dict[str, str] = {}

    try:
        while controller.running and process.stdout:
            line_bytes = await process.stdout.readline()
            if not line_bytes:
                break

            line = ANSI_ESCAPE.sub("", line_bytes.decode("utf-8", errors="replace").strip())
            ts = datetime.now().strftime("%H:%M:%S")

            # ── 1. RAW message capture ──────────────────────
            # FIX (3rd pass): intake.py now actually emits this tag — see
            # storage.py's `messages` table docstring for why it didn't
            # before. Format is "[MSG] <channel_id> | <text preview>",
            # matching the same "tag <channel_id> | <value>" convention used
            # by every other entity-extraction line in intake.py.
            if "[MSG]" in line:
                try:
                    payload = line.split("[MSG]", 1)[1].strip()
                    msg_channel_id, msg_text = (p.strip() for p in payload.split("|", 1))
                    resolved_name = identity_map.get(msg_channel_id, msg_channel_id)
                    controller.message_received.emit({
                        "timestamp": ts,
                        "channel": resolved_name,
                        "channel_id": msg_channel_id,
                        "text": msg_text,
                    })
                except (IndexError, ValueError):
                    pass
                continue

            # ── 2. Identity learning ────────────────────────
            # FIX (2nd pass): intake.py actually logs:
            #   "[+] Discovery Hit: '%s' (%s) via '%s'" % (title, chat_id, keyword)
            #   e.g.  [+] Discovery Hit: 'Free Lottery' (123456) via 'lottery hack'
            # The old parser looked for "(ID: ...)" and "Hit: '...' (ID:" which
            # never appears — verified by running intake.py and diffing its
            # real stdout against this parser's expected substrings.
            if "[+] Discovery Hit:" in line:
                try:
                    ch_name = line.split("Discovery Hit: '")[1].split("' (")[0]
                    ch_id   = line.split("' (")[1].split(") via '")[0]
                    keyword = line.split(") via '")[1].rstrip("'")
                    identity_map[ch_id] = ch_name
                    controller.data_received.emit({
                        "timestamp": ts, "channel": ch_name, "channel_id": ch_id,
                        "entity_type": "Discovered Target", "value": f"Keyword: {keyword}",
                    })
                    continue
                except IndexError:
                    pass

            # FIX (2nd pass): intake.py logs "[*] Spidering: %s (%s)" (chat_title,
            # chat_id) — not "[*] Spidering Channel: ... (...)". Confirmed by
            # grepping intake.py's worker_loop().
            elif "[*] Spidering:" in line:
                try:
                    ch_name = line.split("Spidering: ")[1].rsplit(" (", 1)[0]
                    ch_id   = line.rsplit(" (", 1)[1].rstrip(")")
                    identity_map[ch_id] = ch_name
                    controller.data_received.emit({
                        "timestamp": ts, "channel": ch_name, "channel_id": ch_id,
                        "entity_type": "Active Scan", "value": "Downloading last 25 msgs…",
                    })
                    continue
                except IndexError:
                    pass

            # ── 3. Entity extraction ────────────────────────
            # FIX (2nd pass): every branch below previously looked for
            # human-readable labels ("Extracted Handle:", "Target:",
            # "Communication Line:", "image in ...", "forwards from -> ...")
            # that intake.py never produces. The actual format throughout
            # intake.py is consistently "<tag> <channel_id> | <value>"
            # (see process_message_payload() and worker_loop()). Rewritten
            # to match, and verified against intake.py's real stdout.
            target_raw = entity_type = value = None

            if "[💸 UPI]" in line:
                try:
                    payload     = line.split("[💸 UPI]", 1)[1].strip()
                    target_raw, raw_value = (p.strip() for p in payload.split("|", 1))
                    # FIX (3rd pass): was re-classifying with classify_at_value()
                    # here, even though intake.py's own [💸 UPI] tag is only ever
                    # emitted for values it has ALREADY confirmed are not emails
                    # — true emails are logged separately under a distinct
                    # "[📧 EMAIL]" tag (see process_message_payload() in
                    # intake.py). Re-classifying here duplicated that decision
                    # with a slightly different regex path and risked disagreeing
                    # with it for edge-case handles. Trust the tag.
                    entity_type = "UPI ID"
                    value = raw_value
                except (IndexError, ValueError):
                    pass
            elif "[📧 EMAIL]" in line:
                # FIX (3rd pass): this branch didn't exist before — live
                # emails were logged by intake.py but had nowhere to go in
                # the GUI, so the Entity Vault's "Emails" sub-tab stayed
                # empty even during an active spider run.
                try:
                    payload = line.split("[📧 EMAIL]", 1)[1].strip()
                    target_raw, value = (p.strip() for p in payload.split("|", 1))
                    entity_type = "Email"
                except (IndexError, ValueError):
                    pass
            elif "[📱 PHONE]" in line:
                try:
                    payload = line.split("[📱 PHONE]", 1)[1].strip()
                    target_raw, value = (p.strip() for p in payload.split("|", 1))
                    entity_type = "Phone"
                except (IndexError, ValueError):
                    pass
            elif "[👁️ OCR HIT]" in line:
                try:
                    payload = line.split("[👁️ OCR HIT]", 1)[1].strip()
                    target_raw, value = (p.strip() for p in payload.split("|", 1))
                    entity_type = "OCR Payload"
                except (IndexError, ValueError):
                    target_raw, entity_type, value = "Unknown", "OCR Payload", "Image processed"
            elif "[🔗] Topology:" in line:
                # intake.py logs "[🔗] Topology: %s → %s" (chat_title, origin_title)
                # — titles, not IDs, and no channel_id is present on this line at
                # all. We can still show it (titles resolve via identity_map on
                # a best-effort basis), but channel_id is left as the title text
                # since intake.py doesn't expose the IDs here.
                parts = line.split("Topology:", 1)
                if len(parts) > 1 and "→" in parts[1]:
                    from_title, to_title = (p.strip() for p in parts[1].split("→", 1))
                    target_raw  = from_title
                    entity_type = "Network Link"
                    value       = f"forwarded from {to_title}"

            if entity_type and target_raw:
                resolved = identity_map.get(target_raw, target_raw)
                controller.data_received.emit({
                    "timestamp": ts, "channel": resolved, "channel_id": target_raw,
                    "entity_type": entity_type, "value": value,
                })

            if "[*]" in line or "[+]" in line or "[!]" in line:
                controller.status_update.emit(line)

    finally:
        if process.returncode is None:
            process.terminate()
        controller.status_update.emit("Spider halted.")


# ──────────────────────────────────────────────────────────────
# SPIDER CONTROLLER
# ──────────────────────────────────────────────────────────────

class SpiderController(QObject):
    data_received    = pyqtSignal(dict)
    # FIX (3rd pass): was pyqtSignal(str) — carried raw text only, with no
    # channel context at all, so the Message Feed could never say which
    # channel a message came from or link to it. Now carries the same shape
    # as data_received (timestamp/channel/channel_id/text).
    message_received = pyqtSignal(dict)
    status_update    = pyqtSignal(str)
    spider_stopped   = pyqtSignal()

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.running: bool = False
        self._task: asyncio.Task | None = None
        # Expose the active crime type so other tabs can query it if needed
        self.active_crime_type: str = "ALL_THREATS"

    def start(
        self,
        crime_type: str = "ALL_THREATS",
        spider_coroutine=None,
    ) -> None:
        if self.running:
            return
        if spider_coroutine is None:
            spider_coroutine = real_spider_loop
        self.running = True
        self.active_crime_type = crime_type
        # Curry crime_type into the coroutine so real_spider_loop receives it
        import functools
        bound = functools.partial(spider_coroutine, crime_type=crime_type)
        self._task = asyncio.ensure_future(bound(self))
        self._task.add_done_callback(self._on_task_done)

    def stop(self) -> None:
        self.running = False
        if self._task and not self._task.done():
            self._task.cancel()

    def _on_task_done(self, task: asyncio.Task) -> None:
        self.running = False
        self.spider_stopped.emit()


# ──────────────────────────────────────────────────────────────
# STAT CARD helper
# ──────────────────────────────────────────────────────────────

def _stat_card(label: str, value_start: str = "0", accent: str = "#58A6FF") -> tuple[QFrame, QLabel]:
    card = QFrame()
    card.setObjectName("stat_card")
    card.setFixedHeight(70)
    layout = QVBoxLayout(card)
    layout.setContentsMargins(14, 8, 14, 8)
    layout.setSpacing(2)

    val_lbl = QLabel(value_start)
    val_lbl.setObjectName("stat_value")
    val_lbl.setStyleSheet(f"color: {accent}; font-size: 22px; font-weight: bold;")
    val_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)

    key_lbl = QLabel(label.upper())
    key_lbl.setObjectName("stat_label")
    key_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)

    layout.addWidget(val_lbl)
    layout.addWidget(key_lbl)
    return card, val_lbl


# ──────────────────────────────────────────────────────────────
# FILTERABLE TABLE helper
# ──────────────────────────────────────────────────────────────

class FilterableTable(QWidget):
    """
    A QTableWidget with a live search bar and CSV export button.

    FIX (3rd pass): added optional per-row "link" data so the table can open
    the source Telegram channel on double-click or via a right-click context
    menu. This was the core complaint across every tab and report in this
    project — findings showed a channel name/ID and nothing else, with no
    way to actually go look at the channel. QTableWidgetItem doesn't render
    HTML, so rather than rebuild this widget around rich-text cells, each
    row's link is stored as Qt.ItemDataRole.UserRole on the row's first
    cell and surfaced via double-click + right-click, which is the standard
    QTableWidget pattern for "this row points somewhere."
    """

    def __init__(self, columns: tuple, stretch_col: int = -1, parent=None):
        super().__init__(parent)
        self._columns = columns
        self._stretch_col = stretch_col if stretch_col >= 0 else len(columns) - 1
        self._all_rows: list[tuple[list[str], list[str | None] | None, str | None]] = []
        self._build()

    def _build(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)

        # ── Top bar ───────────────────────────────────────────
        bar = QHBoxLayout()
        self._search = QLineEdit()
        self._search.setObjectName("search_bar")
        self._search.setPlaceholderText("  🔍  Filter…")
        self._search.setFixedHeight(32)
        self._search.textChanged.connect(self._apply_filter)

        self._btn_export = QPushButton("⬇  EXPORT CSV")
        self._btn_export.setObjectName("btn_export")
        self._btn_export.setFixedHeight(32)
        self._btn_export.clicked.connect(self._export_csv)

        bar.addWidget(self._search)
        bar.addWidget(self._btn_export)
        layout.addLayout(bar)

        # ── Table ─────────────────────────────────────────────
        self._table = QTableWidget(0, len(self._columns))
        self._table.setHorizontalHeaderLabels(self._columns)
        self._table.setAlternatingRowColors(True)
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._table.verticalHeader().setVisible(False)
        self._table.horizontalHeader().setHighlightSections(False)
        self._table.horizontalHeader().setSectionResizeMode(
            self._stretch_col, QHeaderView.ResizeMode.Stretch
        )
        self._table.setShowGrid(True)
        self._table.setWordWrap(False)
        self._table.setToolTip("Double-click a row, or right-click for options, to open the channel on Telegram")
        self._table.cellDoubleClicked.connect(self._open_row_link)
        self._table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._table.customContextMenuRequested.connect(self._show_context_menu)
        layout.addWidget(self._table)

    def add_row(
        self,
        cells: list[str],
        colors: list[str | None] = None,
        link: str | None = None,
    ) -> None:
        """
        Append a row; cells and colors must be the same length as columns.
        *link*, if given, is a Telegram URL opened on double-click / via the
        right-click menu for this row.
        """
        self._all_rows.append((cells, colors, link))
        query = self._search.text().lower()
        if query and not any(query in c.lower() for c in cells):
            return
        self._insert_display_row(cells, colors, link)

    def _insert_display_row(
        self, cells: list[str], colors: list[str | None] | None, link: str | None = None
    ):
        r = self._table.rowCount()
        self._table.insertRow(r)
        self._table.setRowHeight(r, 30)
        for col, text in enumerate(cells):
            item = QTableWidgetItem(text)
            color = colors[col] if (colors and col < len(colors) and colors[col]) else "#C9D1D9"
            item.setForeground(QColor(color))
            if col == 0 and link:
                item.setData(Qt.ItemDataRole.UserRole, link)
                item.setToolTip(f"Double-click to open: {link}")
            self._table.setItem(r, col, item)
        self._table.scrollToBottom()

    def _row_link(self, row: int) -> str | None:
        item = self._table.item(row, 0)
        return item.data(Qt.ItemDataRole.UserRole) if item else None

    def _open_row_link(self, row: int, _col: int) -> None:
        link = self._row_link(row)
        if link:
            QDesktopServices.openUrl(QUrl(link))

    def _show_context_menu(self, pos) -> None:
        row = self._table.rowAt(pos.y())
        if row < 0:
            return
        link = self._row_link(row)
        if not link:
            return
        menu = QMenu(self)
        act_open = menu.addAction("🔗  Open Channel on Telegram")
        act_copy = menu.addAction("📋  Copy Link")
        chosen = menu.exec(self._table.viewport().mapToGlobal(pos))
        if chosen == act_open:
            QDesktopServices.openUrl(QUrl(link))
        elif chosen == act_copy:
            QApplication.clipboard().setText(link)

    def _apply_filter(self, query: str):
        query = query.lower()
        self._table.setRowCount(0)
        for cells, colors, link in self._all_rows:
            if not query or any(query in c.lower() for c in cells):
                self._insert_display_row(cells, colors, link)

    def _export_csv(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export CSV", "", "CSV Files (*.csv)")
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(self._columns)
                for cells, _colors, _link in self._all_rows:
                    writer.writerow(cells)
        except Exception as e:
            QMessageBox.critical(self, "Export Failed", str(e))

    def clear_data(self):
        self._all_rows.clear()
        self._table.setRowCount(0)

    def row_count(self) -> int:
        return len(self._all_rows)


# ──────────────────────────────────────────────────────────────
# TAB 1 — Live Intercept
# ──────────────────────────────────────────────────────────────

class LiveInterceptTab(QWidget):
    COLUMNS = ("TIME", "CHANNEL", "TYPE", "VALUE")
    ENTITY_COLORS = {
        "UPI ID":           "#3FB950",
        "Email":            "#F97583",
        "Phone":            "#E3B341",
        "Network Link":     "#58A6FF",
        "OCR Payload":      "#BC8CFF",
        "Discovered Target": "#8B949E",
        "Active Scan":      "#58A6FF",
    }

    def __init__(self, controller: SpiderController, parent=None):
        super().__init__(parent)
        self._controller = controller
        self._counts = {
            "UPI ID": 0, "Email": 0, "Phone": 0,
            "Network Link": 0, "OCR Payload": 0, "total": 0,
        }
        self._build_ui()
        self._wire_signals()

    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(10)

        # Header row
        hdr = QHBoxLayout()
        title = QLabel("// LIVE INTERCEPT FEED")
        title.setObjectName("label_header")
        hdr.addWidget(title)
        hdr.addStretch()

        self._status_dot = QLabel("●")
        self._status_dot.setObjectName("label_status_dot")
        self._status_dot.setStyleSheet("color: #484F58;")
        hdr.addWidget(self._status_dot)
        root.addLayout(hdr)

        root.addWidget(self._divider())

        # ── Stat strip ────────────────────────────────────────
        stat_row = QHBoxLayout()
        stat_row.setSpacing(8)

        self._stat_total_lbl  = self._add_stat(stat_row, "Total",    "#F0F6FC")
        self._stat_upi_lbl    = self._add_stat(stat_row, "UPI IDs",  "#3FB950")
        self._stat_email_lbl  = self._add_stat(stat_row, "Emails",   "#F97583")
        self._stat_phone_lbl  = self._add_stat(stat_row, "Phones",   "#E3B341")
        self._stat_link_lbl   = self._add_stat(stat_row, "Links",    "#58A6FF")
        self._stat_ocr_lbl    = self._add_stat(stat_row, "OCR Hits", "#BC8CFF")
        root.addLayout(stat_row)

        # ── Control bar ───────────────────────────────────────
        ctrl = QHBoxLayout()
        ctrl.setSpacing(8)

        self.btn_start = QPushButton("▶  START SPIDER")
        self.btn_start.setObjectName("btn_start")
        self.btn_start.setFixedHeight(36)

        # ── Crime-type selector ───────────────────────────────
        self._crime_combo = QComboBox()
        self._crime_combo.setFixedHeight(36)
        self._crime_combo.setToolTip("Select threat profile to target")
        for label in CRIME_TYPE_MAP:
            self._crime_combo.addItem(label)
        # Default: first entry ("🌐  All Threats")
        self._crime_combo.setCurrentIndex(0)

        self.btn_stop = QPushButton("■  STOP")
        self.btn_stop.setObjectName("btn_stop")
        self.btn_stop.setFixedHeight(36)
        self.btn_stop.setEnabled(False)

        self.btn_clear = QPushButton("CLR")
        self.btn_clear.setFixedHeight(36)
        self.btn_clear.setFixedWidth(52)
        self.btn_clear.setToolTip("Clear intercept table")

        self._search_bar = QLineEdit()
        self._search_bar.setObjectName("search_bar")
        self._search_bar.setPlaceholderText("  🔍  Filter intercept feed…")
        self._search_bar.setFixedHeight(36)
        self._search_bar.textChanged.connect(self._apply_filter)

        self._btn_export = QPushButton("⬇  CSV")
        self._btn_export.setObjectName("btn_export")
        self._btn_export.setFixedHeight(36)
        self._btn_export.clicked.connect(self._export_csv)

        ctrl.addWidget(self.btn_start)
        ctrl.addWidget(self._crime_combo)   # dropdown sits right of START
        ctrl.addWidget(self.btn_stop)
        ctrl.addWidget(self.btn_clear)
        ctrl.addStretch()
        ctrl.addWidget(self._search_bar)
        ctrl.addWidget(self._btn_export)
        root.addLayout(ctrl)

        # ── Intercept table ───────────────────────────────────
        self._table = QTableWidget(0, len(self.COLUMNS))
        self._table.setHorizontalHeaderLabels(self.COLUMNS)
        self._table.setAlternatingRowColors(True)
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._table.verticalHeader().setVisible(False)
        self._table.horizontalHeader().setHighlightSections(False)
        self._table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self._table.setColumnWidth(0, 90)
        self._table.setColumnWidth(1, 220)
        self._table.setColumnWidth(2, 140)
        self._table.setShowGrid(True)
        self._table.setWordWrap(False)
        root.addWidget(self._table)

        self._all_rows: list[dict] = []

    def _add_stat(self, layout, label: str, accent: str) -> QLabel:
        card, val_lbl = _stat_card(label, "0", accent)
        layout.addWidget(card)
        return val_lbl

    @staticmethod
    def _divider() -> QFrame:
        f = QFrame()
        f.setFrameShape(QFrame.Shape.HLine)
        f.setStyleSheet("background: #21262D; max-height: 1px;")
        return f

    def _wire_signals(self):
        self.btn_start.clicked.connect(self._on_start)
        self.btn_stop.clicked.connect(self._on_stop)
        self.btn_clear.clicked.connect(self._clear_table)
        self._controller.data_received.connect(self._on_data)
        self._controller.spider_stopped.connect(self._on_spider_stopped)

    def _on_start(self):
        # Resolve the human-readable combo label → SNAKE_CASE taxonomy key
        selected_label = self._crime_combo.currentText()
        crime_type_key = CRIME_TYPE_MAP.get(selected_label, "ALL_THREATS")

        # Lock the combo while the spider is running so the profile can't drift
        self._crime_combo.setEnabled(False)

        self._controller.start(crime_type=crime_type_key)
        self.btn_start.setEnabled(False)
        self.btn_stop.setEnabled(True)
        self._status_dot.setStyleSheet("color: #3FB950;")

    def _on_stop(self):
        self._controller.stop()
        self._crime_combo.setEnabled(True)
        self.btn_start.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self._status_dot.setStyleSheet("color: #E3B341;")

    def _on_spider_stopped(self):
        self._crime_combo.setEnabled(True)
        self.btn_start.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self._status_dot.setStyleSheet("color: #484F58;")

    def _on_data(self, row: dict):
        self._all_rows.append(row)
        self._update_counts(row.get("entity_type", ""))

        query = self._search_bar.text().lower()
        if not query or any(query in str(v).lower() for v in row.values()):
            self._insert_table_row(row)

    def _update_counts(self, etype: str):
        self._counts["total"] += 1
        self._stat_total_lbl.setText(str(self._counts["total"]))
        stat_map = {
            "UPI ID":       self._stat_upi_lbl,
            "Email":        self._stat_email_lbl,
            "Phone":        self._stat_phone_lbl,
            "Network Link": self._stat_link_lbl,
            "OCR Payload":  self._stat_ocr_lbl,
        }
        if etype in stat_map:
            self._counts[etype] += 1
            stat_map[etype].setText(str(self._counts[etype]))

    def _insert_table_row(self, row: dict):
        r = self._table.rowCount()
        self._table.insertRow(r)
        self._table.setRowHeight(r, 30)

        entity_color = self.ENTITY_COLORS.get(row.get("entity_type", ""), "#C9D1D9")
        channel      = row.get("channel", "")

        ts_item = QTableWidgetItem(row.get("timestamp", ""))
        ts_item.setForeground(QColor("#8B949E"))
        self._table.setItem(r, 0, ts_item)

        url  = _telegram_url(channel)
        disp = f"@{channel.lstrip('@')}" if channel and not channel.lstrip("@").isdigit() else channel
        lbl  = _make_link_label(url, disp, "#58A6FF")
        self._table.setCellWidget(r, 1, lbl)

        type_item = QTableWidgetItem(row.get("entity_type", ""))
        type_item.setForeground(QColor(entity_color))
        self._table.setItem(r, 2, type_item)

        val_item = QTableWidgetItem(row.get("value", ""))
        val_item.setForeground(QColor("#F0F6FC"))
        val_item.setFont(QFont("Consolas", 12))
        self._table.setItem(r, 3, val_item)

        self._table.scrollToBottom()

    def _apply_filter(self, query: str):
        self._table.setRowCount(0)
        q = query.lower()
        for row in self._all_rows:
            if not q or any(q in str(v).lower() for v in row.values()):
                self._insert_table_row(row)

    def _export_csv(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export Intercept Feed", "intercept.csv", "CSV Files (*.csv)")
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["Timestamp", "Channel", "Channel ID", "Entity Type", "Value"])
                for row in self._all_rows:
                    writer.writerow([
                        row.get("timestamp",""), row.get("channel",""),
                        row.get("channel_id",""), row.get("entity_type",""),
                        row.get("value",""),
                    ])
        except Exception as e:
            QMessageBox.critical(self, "Export Failed", str(e))

    def _clear_table(self):
        self._table.setRowCount(0)
        self._all_rows.clear()
        for k in self._counts:
            self._counts[k] = 0
        for lbl in (self._stat_total_lbl, self._stat_upi_lbl, self._stat_email_lbl,
                    self._stat_phone_lbl, self._stat_link_lbl, self._stat_ocr_lbl):
            lbl.setText("0")


# ──────────────────────────────────────────────────────────────
# TAB 2 — Entity Vault
# ──────────────────────────────────────────────────────────────

class EntityVaultTab(QWidget):
    """
    Deduplicated entity storage.
    Sub-tabs: UPI IDs | Emails | Phones | Network Links | OCR

    UPI and Email are now separated by regex:
      UPI  = localpart@provider  (single-word provider, no dot extension)
      Email = localpart@domain.tld
    """

    def __init__(self, controller: SpiderController, parent=None):
        super().__init__(parent)
        self._controller = controller
        self._seen: dict[str, set] = {
            "UPI ID": set(), "Email": set(),
            "Phone": set(), "Network Link": set(), "OCR Payload": set(),
        }
        self._username_cache: dict[str, str | None] = {}
        self._build_ui()
        self._controller.data_received.connect(self._on_data)

    def _link_for(self, channel_id: str) -> str | None:
        if not channel_id:
            return None
        username = self._username_cache.get(channel_id)
        return build_telegram_link(channel_id, username=username)

    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(10)

        title = QLabel("// ENTITY VAULT")
        title.setObjectName("label_header")
        root.addWidget(title)

        f = QFrame()
        f.setFrameShape(QFrame.Shape.HLine)
        f.setStyleSheet("background: #21262D; max-height: 1px;")
        root.addWidget(f)

        inner = QTabWidget()
        inner.setObjectName("entity_tabs")

        # UPI IDs
        self._upi_table = FilterableTable(
            ("FIRST SEEN", "CHANNEL", "UPI HANDLE"), stretch_col=2
        )
        inner.addTab(self._upi_table, "💸  UPI IDs")

        # Emails — NEW dedicated tab
        self._email_table = FilterableTable(
            ("FIRST SEEN", "CHANNEL", "EMAIL ADDRESS"), stretch_col=2
        )
        inner.addTab(self._email_table, "📧  Emails")

        # Phone numbers
        self._phone_table = FilterableTable(
            ("FIRST SEEN", "CHANNEL", "PHONE NUMBER"), stretch_col=2
        )
        inner.addTab(self._phone_table, "📱  Phones")

        # Network links
        self._link_table = FilterableTable(
            ("FIRST SEEN", "FROM", "FORWARDS TO"), stretch_col=2
        )
        inner.addTab(self._link_table, "🔗  Links")

        # OCR text
        self._ocr_table = FilterableTable(
            ("FIRST SEEN", "CHANNEL", "EXTRACTED TEXT"), stretch_col=2
        )
        inner.addTab(self._ocr_table, "👁️  OCR")

        root.addWidget(inner)

    def _on_data(self, row: dict):
        etype      = row.get("entity_type", "")
        value      = row.get("value", "").strip()
        channel    = row.get("channel", "")
        channel_id = row.get("channel_id", "")
        ts         = row.get("timestamp", "")
        link       = self._link_for(channel_id)

        if etype == "UPI ID":
            if value not in self._seen["UPI ID"]:
                self._seen["UPI ID"].add(value)
                self._upi_table.add_row(
                    [ts, channel, value],
                    [None, "#58A6FF", "#3FB950"],
                    link=link,
                )
        elif etype == "Email":
            if value not in self._seen["Email"]:
                self._seen["Email"].add(value)
                self._email_table.add_row(
                    [ts, channel, value],
                    [None, "#58A6FF", "#F97583"],
                    link=link,
                )
        elif etype == "Phone":
            if value not in self._seen["Phone"]:
                self._seen["Phone"].add(value)
                self._phone_table.add_row(
                    [ts, channel, value],
                    [None, "#58A6FF", "#E3B341"],
                    link=link,
                )
        elif etype == "Network Link":
            key = f"{channel}→{value}"
            if key not in self._seen["Network Link"]:
                self._seen["Network Link"].add(key)
                self._link_table.add_row(
                    [ts, channel, value],
                    [None, "#58A6FF", "#58A6FF"],
                    link=link,
                )
        elif etype == "OCR Payload":
            if value not in self._seen["OCR Payload"]:
                self._seen["OCR Payload"].add(value)
                self._ocr_table.add_row(
                    [ts, channel, value],
                    [None, "#58A6FF", "#BC8CFF"],
                    link=link,
                )

    def load_from_database(self, db: ThreatDatabase) -> int:
        """
        Populate every sub-tab from threat_intel.db's existing rows.

        FIX (2nd pass): EntityVaultTab previously only ever populated from
        the live controller.data_received signal, which only fires while a
        spider subprocess is actively running and successfully parsed.
        There was no path to show entities already sitting in the database
        from a previous run — verified the real DB had 149 financial nodes
        and 813 topology edges that were completely invisible in this tab
        on a fresh GUI launch. This reuses _on_data() per historical row so
        dedup/colouring stays defined in exactly one place.

        FIX (3rd pass): financial_nodes rows were being run back through
        classify_at_value() — re-guessing UPI-vs-Email on data pulled from a
        table whose own insert_financial_node() guard already restricts
        entity_type to {"UPI","BANK"} (see storage.py's _VALID_ENTITY_TYPES).
        That's both redundant and a latent misclassification risk: a UPI
        handle that happens to match the email pattern's shape (rare, but
        possible — e.g. a provider name containing a dot) would silently be
        filed under "Email" purely because of the table's stored handle
        string, contradicting the schema's own guarantee about what type it
        is. Trust the column the database already enforces instead of
        re-deriving it heuristically.

        Returns the number of rows loaded (for a status-bar message).
        """
        loaded = 0

        for row in db.get_all_financial_nodes():
            self._username_cache[row["channel_id"]] = row["username"]
            # entity_type is already authoritative — 'UPI' (the only value
            # currently produced by intake.py) or 'BANK'. Map directly to
            # the vault's display label instead of re-classifying the value.
            etype = "UPI ID" if row["entity_type"] == "UPI" else row["entity_type"]
            self._on_data({
                "timestamp": (row["first_seen"] or "")[:19],
                "channel": row["channel_name"],
                "channel_id": row["channel_id"],
                "entity_type": etype,
                "value": row["entity_value"],
            })
            loaded += 1

        for row in db.get_all_email_nodes():
            self._username_cache[row["channel_id"]] = row["username"]
            self._on_data({
                "timestamp": (row["first_seen"] or "")[:19],
                "channel": row["channel_name"],
                "channel_id": row["channel_id"],
                "entity_type": "Email",
                "value": row["email"],
            })
            loaded += 1

        for row in db.get_all_communication_nodes():
            self._username_cache[row["channel_id"]] = row["username"]
            self._on_data({
                "timestamp": (row["first_seen"] or "")[:19],
                "channel": row["channel_name"],
                "channel_id": row["channel_id"],
                "entity_type": "Phone",
                "value": row["phone_number"],
            })
            loaded += 1

        for row in db.get_all_payload_links():
            self._username_cache[row["channel_id"]] = row["username"]
            self._on_data({
                "timestamp": (row["first_seen"] or "")[:19],
                "channel": row["channel_name"],
                "channel_id": row["channel_id"],
                "entity_type": "Network Link",
                "value": f"{row['provider']}: {row['link_url']}",
            })
            loaded += 1

        for row in db.get_all_ocr_logs(limit=500):
            self._username_cache[row["channel_id"]] = row["username"]
            self._on_data({
                "timestamp": (row["timestamp"] or "")[:19],
                "channel": row["channel_name"],
                "channel_id": row["channel_id"],
                "entity_type": "OCR Payload",
                "value": row["extracted_text"][:200],
            })
            loaded += 1

        return loaded


# ──────────────────────────────────────────────────────────────
# TAB 3 — Message Feed
# ──────────────────────────────────────────────────────────────

class MessageFeedTab(QWidget):
    """
    Scrolling raw message viewer with syntax-aware keyword colouring.

    FIX: Previously used QTextEdit.append(html_string) which in PyQt6 treats
    the argument as plain text when the document is in AutoText mode, causing
    raw HTML tags to appear verbatim. Fixed by:
      1. html.escape() the raw message text so < > & in messages don't break
         the surrounding HTML template.
      2. _insert_html_at_end() moves QTextCursor to document end then calls
         insertHtml(), which correctly parses the fragment.
    """

    MAX_MESSAGES = 2000  # rolling buffer

    def __init__(self, controller: SpiderController, parent=None):
        super().__init__(parent)
        self._controller = controller
        self._count = 0
        self._username_cache: dict[str, str | None] = {}
        self._build_ui()
        self._controller.message_received.connect(self._on_message)

    def _link_for(self, channel_id: str) -> str:
        """Best-effort t.me link for a channel_id, using a cached username lookup."""
        username = self._username_cache.get(channel_id)
        return build_telegram_link(channel_id, username=username)

    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(10)

        hdr = QHBoxLayout()
        title = QLabel("// MESSAGE FEED")
        title.setObjectName("label_header")
        hdr.addWidget(title)
        hdr.addStretch()

        self._count_lbl = QLabel("0 messages")
        self._count_lbl.setStyleSheet("color: #484F58; font-size: 11px;")
        hdr.addWidget(self._count_lbl)

        btn_clr = QPushButton("CLR")
        btn_clr.setFixedSize(52, 32)
        btn_clr.clicked.connect(self._clear)
        hdr.addWidget(btn_clr)

        btn_exp = QPushButton("⬇  EXPORT TXT")
        btn_exp.setObjectName("btn_export")
        btn_exp.setFixedHeight(32)
        btn_exp.clicked.connect(self._export)
        hdr.addWidget(btn_exp)

        root.addLayout(hdr)

        f = QFrame()
        f.setFrameShape(QFrame.Shape.HLine)
        f.setStyleSheet("background: #21262D; max-height: 1px;")
        root.addWidget(f)

        self._search = QLineEdit()
        self._search.setObjectName("search_bar")
        self._search.setPlaceholderText("  🔍  Search messages…")
        self._search.setFixedHeight(32)
        self._search.setToolTip("Type to highlight (Ctrl+A to select all for manual Ctrl+F)")
        root.addWidget(self._search)

        # FIX (3rd pass): QTextEdit doesn't have setOpenExternalLinks() at
        # all (verified — AttributeError on construction). QTextBrowser is
        # a drop-in superset that adds exactly that, so <a href="https://t.me/...">
        # anchors become real clickable links instead of dead underlined text.
        self._feed = QTextBrowser()
        self._feed.setObjectName("msg_feed")
        self._feed.setReadOnly(True)
        self._feed.setFont(QFont("Consolas", 12))
        # Set to RichText mode explicitly so insertHtml() renders correctly
        self._feed.setAcceptRichText(True)
        self._feed.setOpenExternalLinks(True)
        root.addWidget(self._feed)

        self._raw_messages: deque[str] = deque(maxlen=self.MAX_MESSAGES)

    # keyword → highlight colour mapping (applied to safe-escaped text)
    _KW_COLORS: list[tuple[str, str]] = [
        ("UPI",    "#3FB950"),
        ("upi",    "#3FB950"),
        ("pay",    "#3FB950"),
        ("Pay",    "#3FB950"),
        ("rupee",  "#3FB950"),
        ("Rupee",  "#3FB950"),
        ("http",   "#58A6FF"),
        ("t.me",   "#58A6FF"),
    ]

    def _on_message(self, row: dict):
        ts          = row.get("timestamp", datetime.now().strftime("%H:%M:%S"))
        channel     = row.get("channel", "Unknown")
        channel_id  = row.get("channel_id", "")
        text        = row.get("text", "")

        # deque(maxlen=MAX_MESSAGES) automatically drops the oldest entry in
        # O(1) once full, avoiding the O(n) cost of list.pop(0).
        self._raw_messages.append(f"[{ts}] [{channel}] {text}")

        # IMPORTANT: escape HTML entities FIRST so < > & in messages don't
        # break the surrounding span tags. Then apply keyword colouring.
        safe = _html_mod.escape(text)
        coloured = safe
        for kw, colour in self._KW_COLORS:
            # Replace the escaped keyword (html.escape won't change plain words)
            coloured = coloured.replace(
                kw, f'<span style="color:{colour};font-weight:bold">{kw}</span>'
            )

        # FIX (3rd pass): channel name is now a clickable t.me link instead
        # of plain text — this was the core complaint: every tab showed
        # "this and that" with no way to actually go look at the channel.
        link = self._link_for(channel_id)
        channel_html = (
            f'<a href="{_html_mod.escape(link)}" '
            f'style="color:#58A6FF;text-decoration:none;font-weight:bold">'
            f'{_html_mod.escape(channel)}</a>'
        )

        html_fragment = (
            f'<span style="color:#484F58">[{ts}]</span>&nbsp;'
            f'<span style="color:#7D8590">[{channel_html}]</span>&nbsp;'
            f'<span style="color:#C9D1D9">{coloured}</span><br>'
        )

        # Use insertHtml via cursor — the only reliable way in PyQt6
        _insert_html_at_end(self._feed, html_fragment)

        self._count += 1
        self._count_lbl.setText(f"{self._count} messages")

    def load_from_database(self, db: ThreatDatabase, limit: int = 500) -> int:
        """
        Populate the feed from threat_intel.db's `messages` table on
        startup, same fix as EntityVaultTab.load_from_database() — without
        this, the feed is empty until a fresh live spider run produces new
        [MSG] lines, even though prior runs may have collected plenty.
        Rows are inserted oldest-first so the feed reads top-to-bottom in
        chronological order, matching how live messages would have arrived.
        """
        rows = list(reversed(db.get_all_messages(limit=limit)))
        for row in rows:
            self._username_cache[row["channel_id"]] = row["username"]
            self._on_message({
                "timestamp": (row["timestamp"] or "")[:19],
                "channel": row["channel_name"],
                "channel_id": row["channel_id"],
                "text": row["text"],
            })
        return len(rows)

    def _clear(self):
        self._feed.clear()
        self._raw_messages.clear()
        self._count = 0
        self._count_lbl.setText("0 messages")

    def _export(self):
        path, _ = QFileDialog.getSaveFileName(
            self, "Export Messages", "messages.txt", "Text Files (*.txt)"
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n".join(self._raw_messages))
        except Exception as e:
            QMessageBox.critical(self, "Export Failed", str(e))


# ──────────────────────────────────────────────────────────────
# TAB 4 — Forensics Engine
# ──────────────────────────────────────────────────────────────

class ForensicsTab(QWidget):
    def __init__(self, controller: SpiderController, parent=None):
        super().__init__(parent)
        self._controller = controller
        self._build_ui()
        self._wire_signals()

    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(12)

        title = QLabel("// FORENSICS ENGINE")
        title.setObjectName("label_header")
        root.addWidget(title)

        f = QFrame()
        f.setFrameShape(QFrame.Shape.HLine)
        f.setStyleSheet("background: #21262D; max-height: 1px;")
        root.addWidget(f)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setChildrenCollapsible(False)

        # Left — engine controls
        left = QWidget()
        left.setFixedWidth(240)
        ll = QVBoxLayout(left)
        ll.setContentsMargins(0, 0, 8, 0)
        ll.setSpacing(10)

        for group_name, btn_text, info, attr in [
            ("INFRA LINKER",  "Run Infra Linker",
             "Finds UPI / phone / payload-link\nentities shared by more than one channel.", "btn_infra"),
            ("GRAPH MAPPER", "Run Graph Mapper",
             "Builds NetworkX graph of\nchannel–entity relationships.",   "btn_graph"),
            ("STYLOMETRY",   "Analyse Writing Style", "",                 "btn_stylometry"),
            ("REINCARNATION", "Find Reincarnations",
             "Matches dormant channels against\nfresh ones via style + shared entities.",
             "btn_reincarnation"),
        ]:
            grp = QGroupBox(group_name)
            gl  = QVBoxLayout(grp)
            btn = QPushButton(btn_text)
            btn.setObjectName("btn_forensic")
            btn.setFixedHeight(36)
            setattr(self, attr, btn)
            gl.addWidget(btn)
            if info:
                lbl = QLabel(info)
                lbl.setStyleSheet("color: #484F58; font-size: 11px; padding: 4px 0;")
                lbl.setWordWrap(True)
                gl.addWidget(lbl)
            ll.addWidget(grp)

        ll.addStretch()
        splitter.addWidget(left)

        # Right — result viewer
        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(8, 0, 0, 0)
        rl.setSpacing(6)

        lbl_out = QLabel("ANALYSIS OUTPUT")
        lbl_out.setObjectName("label_section")
        rl.addWidget(lbl_out)

        # FIX (3rd pass): switched from QTextEdit to QTextBrowser — infra_linker.py
        # and graph_mapper.py now print real t.me links in their stdout, and
        # QTextEdit has no setOpenExternalLinks() at all (confirmed via
        # AttributeError), so those links would render as plain text with no
        # way to click through. See _execute()'s _linkify() step below for how
        # plain-text URLs in the subprocess output become real <a> tags.
        self._result_view = QTextBrowser()
        self._result_view.setOpenExternalLinks(True)
        self._result_view.setReadOnly(True)
        self._result_view.setPlaceholderText("Run an analysis module to see results here…")
        self._result_view.setFont(QFont("Consolas", 12))
        self._result_view.setStyleSheet("background-color: #0A0E13; border: 1px solid #21262D;")
        self._result_view.setAcceptRichText(True)
        rl.addWidget(self._result_view)
        splitter.addWidget(right)
        splitter.setSizes([240, 600])
        root.addWidget(splitter)

    def _wire_signals(self):
        self.btn_infra.clicked.connect(lambda: self._run_module("Infra Linker"))
        self.btn_graph.clicked.connect(lambda: self._run_module("Graph Mapper"))
        self.btn_stylometry.clicked.connect(lambda: self._run_module("Stylometry NLP"))
        self.btn_reincarnation.clicked.connect(lambda: self._run_module("Reincarnation Detector"))

    def _run_module(self, name: str):
        ts = datetime.now().strftime("%H:%M:%S")
        self.display_results(
            f'<span style="color:#8B949E">[{ts}] ── Launching {name} ─────────────────</span><br>'
        )
        asyncio.ensure_future(self._execute(name))

    async def _execute(self, name: str):
        base = os.path.dirname(__file__)
        script_map = {
            "Infra Linker":           os.path.join(base, "core", "infra_linker.py"),
            "Graph Mapper":           os.path.join(base, "core", "graph_mapper.py"),
            "Stylometry NLP":         os.path.join(base, "core", "stylometry_report.py"),
            "Reincarnation Detector": os.path.join(base, "core", "reincarnation_detector.py"),
        }
        path = script_map.get(name)
        if not path or not os.path.exists(path):
            self.display_results(
                f'<span style="color:#F85149">[-] Script not found: {_html_mod.escape(str(path))}</span><br>'
            )
            return

        proc = await asyncio.create_subprocess_exec(
            sys.executable, "-X", "utf8", path,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            env=dict(os.environ, PYTHONUTF8="1"),
        )
        try:
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=30.0)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            self.display_results(
                f'<span style="color:#F85149">[-] {_html_mod.escape(name)} timed out '
                f'after 30s and was killed.</span><br>'
            )
            return

        text  = stdout.decode("utf-8", errors="replace")
        clean = ANSI_ESCAPE.sub("", text)
        # Escape FIRST (so raw & in a URL doesn't get double-escaped by a
        # later pass), THEN linkify the now-safe text, THEN convert newlines.
        safe   = _html_mod.escape(clean)
        linked = _linkify(safe)
        html   = linked.replace("\n", "<br>")
        self.display_results(f'<span style="color:#C9D1D9">{html}</span><br>')

    def display_results(self, html_fragment: str):
        """Append HTML to the result viewer via cursor (not .append())."""
        _insert_html_at_end(self._result_view, html_fragment)

    def clear_results(self):
        self._result_view.clear()


# ──────────────────────────────────────────────────────────────
# TAB 5 — Configuration
# ──────────────────────────────────────────────────────────────

class ConfigTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.env_file = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "config", ".env")
        )
        self._build_ui()
        self._load_env()

    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(12)

        title = QLabel("// CONFIGURATION")
        title.setObjectName("label_header")
        root.addWidget(title)

        f = QFrame()
        f.setFrameShape(QFrame.Shape.HLine)
        f.setStyleSheet("background: #21262D; max-height: 1px;")
        root.addWidget(f)

        group_api = QGroupBox("TELEGRAM API CREDENTIALS")
        al = QVBoxLayout(group_api)
        al.setSpacing(10)

        self.inp_api_id   = QLineEdit()
        self.inp_api_hash = QLineEdit()
        self.inp_api_hash.setEchoMode(QLineEdit.EchoMode.Password)
        self.inp_phone    = QLineEdit()

        al.addWidget(self._field("API ID",       self.inp_api_id))
        al.addWidget(self._field("API Hash",     self.inp_api_hash))
        al.addWidget(self._field("Phone Number", self.inp_phone))

        root.addWidget(group_api)

        btn_row = QHBoxLayout()
        btn_row.addStretch()
        self.btn_save = QPushButton("SAVE CONFIGURATION")
        self.btn_save.setFixedHeight(36)
        self.btn_save.setFixedWidth(200)
        btn_row.addWidget(self.btn_save)
        root.addLayout(btn_row)

        root.addStretch()

        # Timer to reset button label after feedback (was missing in original)
        self._reset_timer = QTimer(self)
        self._reset_timer.setSingleShot(True)
        self._reset_timer.setInterval(2000)
        self._reset_timer.timeout.connect(self._reset_save_button)

        self.btn_save.clicked.connect(self._save_env)

    def _field(self, label_text: str, line_edit: QLineEdit) -> QWidget:
        container = QWidget()
        layout = QHBoxLayout(container)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        lbl = QLabel(f"{label_text}:")
        lbl.setFixedWidth(140)
        lbl.setStyleSheet("color: #8B949E; font-size: 12px;")
        lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        line_edit.setFixedHeight(34)

        layout.addWidget(lbl)
        layout.addWidget(line_edit)
        return container

    def _load_env(self):
        if not os.path.exists(self.env_file):
            return
        try:
            with open(self.env_file, "r", encoding="utf-8") as f:
                for line in f:
                    if "=" in line and not line.strip().startswith("#"):
                        key, val = line.strip().split("=", 1)
                        if key == "API_ID":       self.inp_api_id.setText(val)
                        if key == "API_HASH":     self.inp_api_hash.setText(val)
                        if key == "PHONE_NUMBER": self.inp_phone.setText(val)
        except Exception:
            pass

    def _save_env(self):
        os.makedirs(os.path.dirname(self.env_file), exist_ok=True)
        try:
            with open(self.env_file, "w", encoding="utf-8") as f:
                f.write(f"API_ID={self.inp_api_id.text().strip()}\n")
                f.write(f"API_HASH={self.inp_api_hash.text().strip()}\n")
                f.write(f"PHONE_NUMBER={self.inp_phone.text().strip()}\n")

            self.btn_save.setText("✓  SAVED")
            self.btn_save.setStyleSheet(
                "background-color: #0D4429; color: #3FB950; border-color: #238636;"
            )
            self._reset_timer.start()
        except Exception:
            self.btn_save.setText("✖  ERROR")
            self.btn_save.setStyleSheet(
                "background-color: #3D1F1F; color: #F85149; border-color: #8C1919;"
            )
            self._reset_timer.start()

    def _reset_save_button(self):
        self.btn_save.setText("SAVE CONFIGURATION")
        self.btn_save.setStyleSheet("")


# ──────────────────────────────────────────────────────────────
# MAIN WINDOW
# ──────────────────────────────────────────────────────────────

class MainWindow(QWidget):
    APP_TITLE = "TS Tracer  //  Threat Intelligence Platform"

    def __init__(self):
        super().__init__()
        self._controller = SpiderController(self)
        self._build_ui()
        self._wire_signals()
        self.setWindowTitle(self.APP_TITLE)
        self.resize(1360, 880)
        self.setMinimumSize(960, 640)

    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # ── Brand bar ─────────────────────────────────────────
        brand_bar = QWidget()
        brand_bar.setFixedHeight(48)
        brand_bar.setStyleSheet("background-color: #161B22; border-bottom: 1px solid #21262D;")
        bl = QHBoxLayout(brand_bar)
        bl.setContentsMargins(16, 0, 16, 0)

        # FIX: this label was still hardcoded to the old "GHOSTTRACER" brand —
        # every other reference in the app (window title, log lines, module
        # docstrings) already said "TS Tracer". This QLabel is the only thing
        # actually visible in the GUI's own header bar, so it was the one
        # place the rename never reached.
        brand_lbl = QLabel("🛰️  TS<span style='color:#58A6FF'>TRACER</span>")
        brand_lbl.setTextFormat(Qt.TextFormat.RichText)
        brand_lbl.setStyleSheet("color: #F0F6FC; font-size: 15px; font-weight: bold; letter-spacing: 3px;")
        bl.addWidget(brand_lbl)
        bl.addStretch()

        version_lbl = QLabel("v0.4-alpha  //  Real-time Threat Intelligence")
        version_lbl.setStyleSheet("color: #484F58; font-size: 10px; letter-spacing: 1px;")
        bl.addWidget(version_lbl)
        root.addWidget(brand_bar)

        # ── Tabs ──────────────────────────────────────────────
        self._tabs = QTabWidget()
        self._tabs.setDocumentMode(True)

        self._intercept_tab = LiveInterceptTab(self._controller)
        self._vault_tab     = EntityVaultTab(self._controller)
        self._msg_tab       = MessageFeedTab(self._controller)
        self._forensics_tab = ForensicsTab(self._controller)
        self._config_tab    = ConfigTab()

        self._tabs.addTab(self._intercept_tab, "  ⚡ Live Intercept  ")
        self._tabs.addTab(self._vault_tab,     "  🗄️ Entity Vault  ")
        self._tabs.addTab(self._msg_tab,       "  💬 Messages  ")
        self._tabs.addTab(self._forensics_tab, "  🔬 Forensics  ")
        self._tabs.addTab(self._config_tab,    "  ⚙  Settings  ")

        root.addWidget(self._tabs)

        # FIX (2nd pass): EntityVaultTab previously had no way to show data
        # already collected in threat_intel.db from a previous run — it only
        # ever populated from live spider output. Load existing history into
        # it once at startup so prior intel isn't invisible just because the
        # spider isn't currently running. Deliberately NOT done for
        # LiveInterceptTab, which is meant to show what's happening in THIS
        # session, not the full historical backlog — loading hundreds of
        # rows into a "live feed" the moment the app opens would defeat its
        # purpose and bury genuinely new hits under old ones.
        try:
            db_path = os.path.join(
                os.path.dirname(os.path.abspath(__file__)), "..", "data", "threat_intel.db"
            )
            if os.path.exists(db_path):
                history_db = ThreatDatabase(db_path=db_path)
                n_loaded = self._vault_tab.load_from_database(history_db)
                n_msgs   = self._msg_tab.load_from_database(history_db)
                parts = []
                if n_loaded:
                    parts.append(f"{n_loaded} entities")
                if n_msgs:
                    parts.append(f"{n_msgs} messages")
                self._status_lbl_pending_msg = (
                    f"Loaded {' + '.join(parts)} from threat_intel.db" if parts else None
                )
            else:
                self._status_lbl_pending_msg = None
        except Exception as exc:
            # Never let a startup data-load failure prevent the GUI from
            # opening — surface it in the status bar instead once it exists.
            self._status_lbl_pending_msg = f"Could not load historical data: {exc}"

        # ── Status bar ────────────────────────────────────────
        self._status_bar = QStatusBar()
        self._status_bar.setFixedHeight(24)
        self._status_lbl = QLabel(self._status_lbl_pending_msg or "Ready.")
        self._status_bar.addWidget(self._status_lbl)

        self._status_right = QLabel("SQLite: threat_intel.db  //  NetworkX 3.x")
        self._status_bar.addPermanentWidget(self._status_right)
        root.addWidget(self._status_bar)

    def _wire_signals(self):
        self._controller.status_update.connect(self._update_status)

    def _update_status(self, message: str):
        self._status_lbl.setText(message)


# ──────────────────────────────────────────────────────────────
# ENTRY POINT
# ──────────────────────────────────────────────────────────────

def main() -> None:
    app = QApplication(sys.argv)
    app.setStyleSheet(DARK_STYLESHEET)

    loop = qasync.QEventLoop(app)
    asyncio.set_event_loop(loop)

    window = MainWindow()
    window.show()

    with loop:
        loop.run_forever()


if __name__ == "__main__":
    main()