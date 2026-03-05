#!/usr/bin/env python3
"""
Direct unit-test of the bot's scam detection logic.
Imports analyze_message() directly — no Telegram API needed.
"""

import sys
import os

# Add the bot's directory to the path so we can import it
sys.path.insert(0, "/workspace/projects/nova-forge-986")

# Suppress INFO logging from the bot module during import
import logging
logging.disable(logging.CRITICAL)

# Import the core analysis function directly
from telegram_bot import analyze_message

# Re-enable logging for our own output
logging.disable(logging.NOTSET)

SEPARATOR = "=" * 70

TEST_MESSAGES = [
    (
        "TEST 1 — English scam with link",
        "Congratulations! You've won $5,000 in the International Lottery. "
        "Click here to claim your prize: http://free-lottery-winner.xyz/claim. "
        "Verify your bank account to receive funds within 24 hours."
    ),
    (
        "TEST 2 — Arabic scam with link",
        "مبروك! فزت بجائزة 10,000 دينار من البنك المركزي. "
        "أدخل بياناتك البنكية فوراً عبر الرابط: http://jordan-bank-prize.ru/claim "
        "خلال 24 ساعة"
    ),
    (
        "TEST 3 — English greeting",
        "hello"
    ),
]

print(SEPARATOR)
print("  CBJ SCAM DETECTION BOT — DIRECT FUNCTION TEST")
print(SEPARATOR)

for label, msg in TEST_MESSAGES:
    print(f"\n{'─' * 70}")
    print(f"  {label}")
    print(f"{'─' * 70}")
    print(f"INPUT  : {msg[:120]}{'...' if len(msg) > 120 else ''}")
    print(f"{'─' * 70}")
    print("BOT RESPONSE (exactly as Telegram user would see it):")
    print()

    try:
        response = analyze_message(msg)
        print(response)
    except Exception as e:
        print(f"[ERROR] {type(e).__name__}: {e}")

    print()

print(SEPARATOR)
print("  ALL TESTS COMPLETE")
print(SEPARATOR)
