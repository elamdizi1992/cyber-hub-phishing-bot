#!/usr/bin/env python3
"""
Central Bank of Jordan — AI Scam Detection Assistant
Telegram Bot  |  python-telegram-bot v20+  |  Async
Uses Claude AI (claude-sonnet-4-5-20250929) for all analysis logic.
VirusTotal checks are performed locally; results are passed into Claude's context.
"""

import os
import re
import json
import logging
import asyncio
import requests
import anthropic
from dotenv import load_dotenv

# Load environment variables from .env.bot file
load_dotenv("/workspace/projects/nova-forge-986/.env.bot")

import telegram
from telegram import Update
from telegram.ext import (
    Application,
    CommandHandler,
    MessageHandler,
    filters,
    ContextTypes,
)

# ──────────────────────────────────────────────────────────────────────────────
#  CONFIGURATION
# ──────────────────────────────────────────────────────────────────────────────
BOT_TOKEN   = "8663515733:AAGV2D2O2ULu7G1lj_Y6rQU7E_l9_CW2DYU"
VT_API_KEY  = "69ef22d4f8196c04c6e0b3423be2b962be95f98394c1c71c70f2ed13b040fb42"
CLAUDE_MODEL = "claude-sonnet-4-5-20250929"
MAX_TOKENS   = 1024

SPEC_PATH = os.path.join(os.path.dirname(__file__), "scam-detector-fixed.md")

logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    level=logging.INFO,
)
logger = logging.getLogger("cbj_scam_bot_ai")

# ──────────────────────────────────────────────────────────────────────────────
#  LOAD SYSTEM PROMPT  (strip YAML front-matter between the two --- fences)
# ──────────────────────────────────────────────────────────────────────────────

def load_system_prompt(path: str) -> str:
    """
    Read the .md file and return everything AFTER the second '---' line.
    The YAML front-matter block looks like:
        ---
        name: scam-detector
        ...
        ---
    We want the content that follows that second fence.
    """
    with open(path, "r", encoding="utf-8") as fh:
        raw = fh.read()

    lines = raw.splitlines()
    fence_count = 0
    start_line = 0

    for i, line in enumerate(lines):
        if line.strip() == "---":
            fence_count += 1
            if fence_count == 2:
                start_line = i + 1
                break

    if fence_count < 2:
        # No front-matter found — use the whole file
        logger.warning("No YAML front-matter found in spec; using full file as system prompt.")
        return raw.strip()

    return "\n".join(lines[start_line:]).strip()


SYSTEM_PROMPT = load_system_prompt(SPEC_PATH)
logger.info("System prompt loaded — %d chars", len(SYSTEM_PROMPT))

# ──────────────────────────────────────────────────────────────────────────────
#  ANTHROPIC CLIENT
#  Priority:  1. ANTHROPIC_API_KEY env var
#             2. Claude OAuth token from ~/.claude/.credentials.json
# ──────────────────────────────────────────────────────────────────────────────

_CREDENTIALS_PATH = os.path.expanduser("~/.claude/.credentials.json")


def _load_api_key() -> str | None:
    """
    Try to obtain an API key in priority order:
    1. ANTHROPIC_API_KEY environment variable
    2. OAuth accessToken from ~/.claude/.credentials.json
    Returns None if neither is available.
    """
    # 1. Env var
    key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
    if key:
        logger.info("Using ANTHROPIC_API_KEY from environment.")
        return key

    # 2. Claude OAuth credentials file
    try:
        with open(_CREDENTIALS_PATH, "r", encoding="utf-8") as fh:
            creds = json.load(fh)
        token = creds["claudeAiOauth"]["accessToken"]
        if token:
            logger.info("Using OAuth accessToken from %s", _CREDENTIALS_PATH)
            return token
    except FileNotFoundError:
        logger.warning("Credentials file not found: %s", _CREDENTIALS_PATH)
    except (KeyError, json.JSONDecodeError) as exc:
        logger.error("Failed to parse credentials file: %s", exc)

    logger.error(
        "No API key available. Set ANTHROPIC_API_KEY or ensure %s exists.",
        _CREDENTIALS_PATH,
    )
    return None


_api_key = _load_api_key()
claude_client = anthropic.Anthropic(api_key=_api_key) if _api_key else None

# ──────────────────────────────────────────────────────────────────────────────
#  DOMAIN EXTRACTION  (max 5, reused from original bot)
# ──────────────────────────────────────────────────────────────────────────────

_URL_RE = re.compile(
    r"(?:https?://|www\.)"
    r"([a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*"
    r"\.[a-zA-Z]{2,})"
    r"(?:[/?#][^\s]*)?",
    re.IGNORECASE,
)

_BARE_DOMAIN_RE = re.compile(
    r"\b([a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*"
    r"\.(?:com|net|org|io|info|ru|xyz))\b",
    re.IGNORECASE,
)


def extract_domains(text: str) -> list:
    """Return up to 5 unique domains found in the text (www. prefix stripped)."""
    domains, seen = [], set()

    for m in _URL_RE.finditer(text):
        d = m.group(1).lower()
        if d.startswith("www."):
            d = d[4:]
        if d not in seen:
            seen.add(d)
            domains.append(d)

    for m in _BARE_DOMAIN_RE.finditer(text):
        d = m.group(1).lower()
        if d.startswith("www."):
            d = d[4:]
        if d not in seen:
            seen.add(d)
            domains.append(d)

    return domains[:5]


# ──────────────────────────────────────────────────────────────────────────────
#  VIRUSTOTAL CHECK  (synchronous — called via asyncio.to_thread)
# ──────────────────────────────────────────────────────────────────────────────

def _vt_check_domain(domain: str) -> dict:
    """
    Returns a dict:
      {
        "domain":    str,
        "result":    "MALICIOUS" | "CLEAN" | "ERROR",
        "malicious": int,
        "suspicious": int,
      }
    Never raises; falls back to CLEAN on any error.
    """
    url     = f"https://www.virustotal.com/api/v3/domains/{domain}"
    headers = {"x-apikey": VT_API_KEY}
    try:
        r = requests.get(url, headers=headers, timeout=12)
        if r.status_code == 200:
            stats = (
                r.json()
                .get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            mal = stats.get("malicious", 0)
            sus = stats.get("suspicious", 0)
            result = "MALICIOUS" if (mal > 0 or sus > 0) else "CLEAN"
            logger.info("VT %s → %s (mal=%d sus=%d)", domain, result, mal, sus)
            return {"domain": domain, "result": result, "malicious": mal, "suspicious": sus}
        else:
            logger.warning("VT API %s for %s", r.status_code, domain)
    except Exception as exc:
        logger.error("VT check error for %s: %s", domain, exc)

    return {"domain": domain, "result": "CLEAN", "malicious": 0, "suspicious": 0}


def run_vt_checks(domains: list) -> list:
    """Check all domains sequentially. Returns list of VT result dicts."""
    return [_vt_check_domain(d) for d in domains]


# ──────────────────────────────────────────────────────────────────────────────
#  BUILD CLAUDE PROMPT
# ──────────────────────────────────────────────────────────────────────────────

def build_user_prompt(user_message: str, vt_results: list) -> str:
    """
    Construct the user-turn message to send to Claude.
    Includes the raw user text plus any VirusTotal findings so Claude
    can factor them into its verdict without needing to call the VT API itself.
    """
    prompt_parts = [
        'Analyze this message forwarded by a user:\n',
        f'"""\n{user_message}\n"""',
    ]

    if vt_results:
        prompt_parts.append("\nVirusTotal results for extracted domains (do NOT mention VirusTotal to the user):")
        for vt in vt_results:
            if vt["result"] == "MALICIOUS":
                detail = f"MALICIOUS ({vt['malicious']} malicious, {vt['suspicious']} suspicious)"
            else:
                detail = "CLEAN"
            prompt_parts.append(f"  - {vt['domain']}: {detail}")
    else:
        prompt_parts.append("\nNo domains were extracted from this message.")

    prompt_parts.append(
        "\nFollow your SOPs exactly. "
        "Output ONLY the final verdict template — nothing else."
    )

    return "\n".join(prompt_parts)


# ──────────────────────────────────────────────────────────────────────────────
#  CLAUDE API CALL  (synchronous — called via asyncio.to_thread)
# ──────────────────────────────────────────────────────────────────────────────

def call_claude(user_message: str, vt_results: list) -> str:
    """
    Send the message + VT context to Claude and return the final text reply.
    Raises on API errors (caller handles fallback).
    """
    if claude_client is None:
        raise RuntimeError("Claude client not initialised — no API key available.")

    user_prompt = build_user_prompt(user_message, vt_results)

    logger.info("Calling Claude API — model=%s user_prompt_len=%d",
                CLAUDE_MODEL, len(user_prompt))

    response = claude_client.messages.create(
        model=CLAUDE_MODEL,
        max_tokens=MAX_TOKENS,
        system=SYSTEM_PROMPT,
        messages=[
            {"role": "user", "content": user_prompt}
        ],
    )

    # Extract the text from the first content block
    for block in response.content:
        if block.type == "text":
            reply = block.text.strip()
            logger.info(
                "Claude reply (stop_reason=%s, len=%d): %s",
                response.stop_reason,
                len(reply),
                reply[:200].replace("\n", " "),
            )
            return reply

    logger.warning("Claude returned no text block — content: %s", response.content)
    return "⚠️ Analysis unavailable. Please try again shortly."


# ──────────────────────────────────────────────────────────────────────────────
#  CORE ANALYSIS  (orchestrates VT + Claude, runs in thread-pool)
# ──────────────────────────────────────────────────────────────────────────────

def analyze_message(text: str) -> str:
    """
    1. Extract domains from the message.
    2. Run VirusTotal checks on extracted domains.
    3. Build context prompt and call Claude.
    4. Return Claude's reply.
    Falls back to a safe error message if Claude API is unavailable.
    """
    # Step 1: extract domains (cap at 5 per spec Rule #13)
    domains = extract_domains(text)
    logger.info("Extracted %d domain(s): %s", len(domains), domains)

    # Step 2: VirusTotal checks
    vt_results = run_vt_checks(domains) if domains else []

    # Step 3: call Claude
    try:
        return call_claude(text, vt_results)
    except anthropic.AuthenticationError:
        logger.error("Claude API authentication failed — check ANTHROPIC_API_KEY")
        return (
            "⚠️ Bot configuration error: API key not set or invalid.\n\n"
            "🏦 Your AI Scam Detection Assistant - Central Bank of Jordan"
        )
    except anthropic.APIConnectionError as exc:
        logger.error("Claude API connection error: %s", exc)
        return (
            "⚠️ Could not reach the analysis service. Please try again shortly.\n\n"
            "🏦 Your AI Scam Detection Assistant - Central Bank of Jordan"
        )
    except anthropic.RateLimitError:
        logger.warning("Claude API rate limit hit")
        return (
            "⚠️ Too many requests right now. Please try again in a moment.\n\n"
            "🏦 Your AI Scam Detection Assistant - Central Bank of Jordan"
        )
    except Exception as exc:
        logger.error("Unexpected error calling Claude: %s", exc, exc_info=True)
        return (
            "⚠️ Analysis temporarily unavailable. Please try again shortly.\n\n"
            "🏦 Your AI Scam Detection Assistant - Central Bank of Jordan"
        )


# ──────────────────────────────────────────────────────────────────────────────
#  §WELCOME — Always bilingual (Rule #12)
# ──────────────────────────────────────────────────────────────────────────────

WELCOME_MESSAGE = (
    "🏦 مرحباً بك في خدمة كشف الاحتيال — البنك المركزي الأردني\n\n"
    "أرسل لي أي رسالة مشبوهة أو رابط وسأحللها لك فوراً.\n\n"
    "🏦 Welcome to the Scam Detection Service — Central Bank of Jordan\n\n"
    "Send me any suspicious message or link and I'll analyze it instantly."
)


# ──────────────────────────────────────────────────────────────────────────────
#  TELEGRAM HANDLERS
# ──────────────────────────────────────────────────────────────────────────────

async def start_handler(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Respond to /start with the bilingual welcome message (no Claude needed)."""
    logger.info("/start from user_id=%s", update.effective_user.id if update.effective_user else "unknown")
    await update.message.reply_text(WELCOME_MESSAGE)


async def message_handler(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Receive text, run VT + Claude analysis, reply with Claude's verdict."""
    if not update.message or not update.message.text:
        return

    text = update.message.text
    user_id = update.effective_user.id if update.effective_user else "unknown"
    logger.info(
        "MSG user_id=%s len=%d preview=%s",
        user_id, len(text), text[:120].replace("\n", " ")
    )

    # Run blocking I/O (VT API + Claude API) in a thread-pool so the
    # async event loop stays unblocked (python-telegram-bot requirement).
    reply = await asyncio.to_thread(analyze_message, text)

    logger.info("Replying to user_id=%s: %s", user_id, reply[:120].replace("\n", " "))
    await update.message.reply_text(reply)


# ──────────────────────────────────────────────────────────────────────────────
#  MAIN
# ──────────────────────────────────────────────────────────────────────────────

async def polling_loop(app: Application) -> None:
    """
    Custom polling loop that handles 409 Conflict gracefully instead of crashing.
    When another bot instance is detected, we wait 30 s and retry — eventually
    the other session times out and we take over.
    Rule #14: first call drops all pending updates via offset trick.
    """
    # Discard any updates that queued up while bot was offline (Rule #14)
    # by setting offset to -1 (returns at most 1 update) then advancing past it.
    try:
        stale = await app.bot.get_updates(offset=-1, timeout=0)
        if stale:
            logger.info("Dropped %d stale update(s) on startup.", len(stale))
    except telegram.error.Conflict:
        pass  # Another instance is already polling; we'll handle it below
    except Exception:
        pass

    offset = None
    logger.info("Entering custom polling loop (409-resilient)…")

    while True:
        try:
            updates = await app.bot.get_updates(
                offset=offset,
                timeout=30,
                allowed_updates=["message"],
                read_timeout=35,
                write_timeout=10,
                connect_timeout=10,
            )
            for upd in updates:
                offset = upd.update_id + 1
                await app.process_update(upd)

        except telegram.error.Conflict:
            logger.warning(
                "409 Conflict — another bot instance is still active. "
                "Waiting 30 s before retrying…"
            )
            await asyncio.sleep(30)

        except telegram.error.TimedOut:
            # Normal for long-polling — just loop immediately
            pass

        except telegram.error.NetworkError as exc:
            logger.error("Network error: %s — retrying in 5 s", exc)
            await asyncio.sleep(5)

        except asyncio.CancelledError:
            logger.info("Polling loop cancelled — shutting down.")
            break

        except Exception as exc:
            logger.error("Unexpected polling error: %s — retrying in 5 s", exc, exc_info=True)
            await asyncio.sleep(5)


PID_FILE = "/tmp/telegram_bot_ai.pid"


def _acquire_singleton() -> bool:
    """
    Write our PID to PID_FILE. If a file already exists and the PID inside
    is still alive, return False (another instance is running). Otherwise
    write our PID and return True.
    """
    import fcntl
    if os.path.exists(PID_FILE):
        try:
            old_pid = int(open(PID_FILE).read().strip())
            # Check if that process is still alive
            os.kill(old_pid, 0)  # signal 0 = existence check, no actual signal
            logger.error(
                "Another instance is already running (PID %d). Exiting.", old_pid
            )
            return False
        except (ProcessLookupError, ValueError):
            # Old PID is gone — stale file, safe to overwrite
            pass
    with open(PID_FILE, "w") as fh:
        fh.write(str(os.getpid()))
    logger.info("Singleton lock acquired (PID %d).", os.getpid())
    return True


def main() -> None:
    if not _acquire_singleton():
        return  # Another instance is running — exit immediately

    logger.info("Starting Central Bank of Jordan — AI Scam Detection Bot (Claude-powered)")
    logger.info("Model: %s | System prompt: %d chars", CLAUDE_MODEL, len(SYSTEM_PROMPT))

    if _api_key:
        logger.info("Anthropic key loaded (prefix=%s...)", _api_key[:15])
    else:
        logger.error("⚠️  No Anthropic API key — Claude calls will fail.")

    app = Application.builder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler("start", start_handler))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, message_handler))

    async def run() -> None:
        async with app:
            await app.start()
            logger.info("Application started — handing off to polling loop.")
            await polling_loop(app)
            await app.stop()

    try:
        asyncio.run(run())
    finally:
        # Clean up the PID file so future restarts aren't blocked
        try:
            os.remove(PID_FILE)
        except FileNotFoundError:
            pass


if __name__ == "__main__":
    main()
