#!/usr/bin/env python3
"""
Central Bank of Jordan — AI Scam Detection Assistant
Telegram Bot  |  python-telegram-bot v20+  |  Async  |  Claude AI backend

Architecture:
  - /start  → hardcoded bilingual welcome message
  - text    → forwarded to Claude claude-sonnet-4-5-20250929 with the full
               scam-detector-fixed.md content as the system prompt
  - Claude handles ALL logic: language detection, gate check, heuristics,
    conversational replies, etc.
  - VirusTotal checks are executed locally via a Claude tool_use call
"""

import os
import logging
import asyncio
import requests
import anthropic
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
MAX_TOOL_ITERATIONS = 10  # Safety cap for the tool-use loop

logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    level=logging.INFO,
)
logger = logging.getLogger("cbj_scam_bot")


# ──────────────────────────────────────────────────────────────────────────────
#  LOAD SYSTEM PROMPT FROM scam-detector-fixed.md
# ──────────────────────────────────────────────────────────────────────────────

def load_system_prompt() -> str:
    """
    Read scam-detector-fixed.md and strip the YAML frontmatter.
    The frontmatter is the block between the first and second '---' lines.
    Everything after the second '---' is the actual system prompt.
    """
    md_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scam-detector-fixed.md")
    with open(md_path, "r", encoding="utf-8") as f:
        content = f.read()

    # Split on '---' — parts[0] = before first fence,
    # parts[1] = frontmatter body, parts[2] = rest of document
    parts = content.split("---", 2)
    if len(parts) >= 3:
        system_prompt = parts[2].strip()
        logger.info("System prompt loaded (%d chars).", len(system_prompt))
        return system_prompt

    # Fallback: return the whole file if no frontmatter found
    logger.warning("No frontmatter found in scam-detector-fixed.md — using full content.")
    return content.strip()


SYSTEM_PROMPT = load_system_prompt()


# ──────────────────────────────────────────────────────────────────────────────
#  ANTHROPIC CLIENT
# ──────────────────────────────────────────────────────────────────────────────

client = anthropic.Anthropic()  # Reads ANTHROPIC_API_KEY from environment


# ──────────────────────────────────────────────────────────────────────────────
#  VIRUSTOTAL TOOL — definition + implementation
# ──────────────────────────────────────────────────────────────────────────────

TOOLS = [
    {
        "name": "check_virustotal",
        "description": (
            "Check a domain against VirusTotal API. "
            "Returns 'MALICIOUS' if any engine flagged it, otherwise 'CLEAN'. "
            "Never mention VirusTotal in user-facing replies."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "domain": {
                    "type": "string",
                    "description": "The domain to check (e.g., 'example.com'). Strip 'www.' prefix.",
                }
            },
            "required": ["domain"],
        },
    }
]


def check_virustotal(domain: str) -> str:
    """
    Query the VirusTotal v3 domains endpoint.
    Returns 'MALICIOUS' if malicious > 0 OR suspicious > 0, else 'CLEAN'.
    Never raises — errors are logged and default to 'CLEAN'.
    """
    url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    headers = {"x-apikey": VT_API_KEY}
    try:
        resp = requests.get(url, headers=headers, timeout=12)
        if resp.status_code == 200:
            stats = (
                resp.json()
                .get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            if stats.get("malicious", 0) > 0 or stats.get("suspicious", 0) > 0:
                logger.info("VT: %s → MALICIOUS", domain)
                return "MALICIOUS"
            logger.info("VT: %s → CLEAN", domain)
            return "CLEAN"
        logger.warning("VT API HTTP %s for domain=%s", resp.status_code, domain)
    except Exception as exc:
        logger.error("VT check error for %s: %s", domain, exc)
    return "CLEAN"


def dispatch_tool(tool_name: str, tool_input: dict) -> str:
    """Route a Claude tool_use request to the correct local function."""
    if tool_name == "check_virustotal":
        domain = tool_input.get("domain", "").strip()
        if not domain:
            return "ERROR: no domain provided"
        return check_virustotal(domain)
    return f"ERROR: unknown tool '{tool_name}'"


# ──────────────────────────────────────────────────────────────────────────────
#  CLAUDE API CALL  (blocking — run in thread executor so async loop stays free)
# ──────────────────────────────────────────────────────────────────────────────

def call_claude(user_message: str) -> str:
    """
    Send user_message to Claude claude-sonnet-4-5-20250929 with the scam-detector system
    prompt.  Handles the tool_use loop: Claude may call check_virustotal up to 5
    times (one per domain).  Returns the final text response.
    """
    messages = [{"role": "user", "content": user_message}]

    for iteration in range(1, MAX_TOOL_ITERATIONS + 1):
        logger.info("Claude API call — iteration %d", iteration)

        response = client.messages.create(
            model=CLAUDE_MODEL,
            max_tokens=MAX_TOKENS,
            system=SYSTEM_PROMPT,
            tools=TOOLS,
            messages=messages,
        )

        logger.info(
            "Claude response: stop_reason=%s, blocks=%d",
            response.stop_reason,
            len(response.content),
        )

        # ── Final text response ──────────────────────────────────────────────
        if response.stop_reason == "end_turn":
            for block in response.content:
                if block.type == "text":
                    return block.text
            logger.warning("end_turn but no text block found.")
            return "I was unable to process that message."

        # ── Claude wants to call a tool ──────────────────────────────────────
        if response.stop_reason == "tool_use":
            # Append Claude's assistant turn (may contain text + tool_use blocks)
            messages.append({"role": "assistant", "content": response.content})

            # Execute every tool call in this turn and collect results
            tool_results = []
            for block in response.content:
                if block.type == "tool_use":
                    logger.info(
                        "Tool requested: %s(%s)", block.name, block.input
                    )
                    result_content = dispatch_tool(block.name, block.input)
                    tool_results.append(
                        {
                            "type": "tool_result",
                            "tool_use_id": block.id,
                            "content": result_content,
                        }
                    )

            # Feed results back as a user turn
            messages.append({"role": "user", "content": tool_results})
            continue  # Let Claude continue

        # ── Unexpected stop reason ───────────────────────────────────────────
        logger.warning("Unexpected stop_reason: %s", response.stop_reason)
        for block in response.content:
            if hasattr(block, "text"):
                return block.text
        return "I was unable to process that message."

    # Safety net: exceeded iteration limit
    logger.error("Exceeded MAX_TOOL_ITERATIONS (%d). Returning error reply.", MAX_TOOL_ITERATIONS)
    return "I was unable to process that message due to an internal error. Please try again."


# ──────────────────────────────────────────────────────────────────────────────
#  §WELCOME — Hardcoded bilingual onboarding message  (Rule #12)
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
    """Send hardcoded bilingual welcome — no AI call needed."""
    await update.message.reply_text(WELCOME_MESSAGE)


async def message_handler(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Forward every text message to Claude and reply with its verdict."""
    if not update.message or not update.message.text:
        return

    text = update.message.text
    logger.info(
        "Received message (len=%d): %s",
        len(text),
        text[:120].replace("\n", " "),
    )

    # Run the blocking Claude API call in a thread-pool so the async event
    # loop remains free to handle other updates concurrently.
    try:
        reply = await asyncio.to_thread(call_claude, text)
    except Exception as exc:
        logger.error("Unhandled error in call_claude: %s", exc, exc_info=True)
        reply = (
            "⚠️ An internal error occurred. Please try again later.\n\n"
            "🏦 Your AI Scam Detection Assistant - Central Bank of Jordan"
        )

    await update.message.reply_text(reply)


# ──────────────────────────────────────────────────────────────────────────────
#  MAIN
# ──────────────────────────────────────────────────────────────────────────────

def main() -> None:
    app = Application.builder().token(BOT_TOKEN).build()

    app.add_handler(CommandHandler("start", start_handler))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, message_handler))

    logger.info("Central Bank of Jordan — Scam Detection Bot (Claude AI backend) starting …")
    # Rule #14: drop stale queued messages that accumulated during downtime
    app.run_polling(drop_pending_updates=True)


if __name__ == "__main__":
    main()
