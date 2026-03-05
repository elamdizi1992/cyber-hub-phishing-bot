# Scam Detection Service — Standard Operating Procedures
## Central Bank of Jordan | Fraud Prevention System

---

## TABLE OF CONTENTS

1. [Configuration](#1-configuration)
2. [Language Detection](#2-language-detection)
3. [OCR Image Analysis Flow](#3-ocr-image-analysis-flow)
4. [Core Decision Tree](#4-core-decision-tree)
5. [Gate Check Rules (§5.1)](#5-gate-check-rules-51)
6. [Long-Message Safe Verdict (§5.2)](#6-long-message-safe-verdict-52)
7. [Conversational Reply System (§5.3)](#7-conversational-reply-system-53)
8. [PATH A: Link Analysis (§5.4)](#8-path-a-link-analysis-54)
9. [PATH B: No Link (§5.5)](#9-path-b-no-link-55)
10. [Heuristic Scoring System (Step 6)](#10-heuristic-scoring-system-step-6)
11. [Complete Keyword Lists](#11-complete-keyword-lists)
12. [Safe Context Deduction (Step 7)](#12-safe-context-deduction-step-7)
13. [Reply Format & Signature (Step 8)](#13-reply-format--signature-step-8)
14. [Critical Rules](#14-critical-rules)

---

## 1. Configuration

| Parameter | Value |
|-----------|-------|
| VirusTotal API Key | `YOUR_VT_API_KEY_HERE` |
| VT Endpoint | `https://www.virustotal.com/api/v3/domains/{domain}` |
| Language | Bilingual — Arabic (ar) + English (en), Jordan-focused |
| OCR Engine | EasyOCR (deep learning, Arabic + English) |
| Image Processing | Pillow (PIL) with contrast enhancement |

---

## 2. Language Detection

Every incoming message is classified as Arabic or English before any further processing.

**Algorithm:**
1. Count all characters in the Unicode Arabic range (U+0600 to U+06FF)
2. If Arabic characters exceed **15% of total message length** → language = `ar`
3. Otherwise → language = `en`

**Design rationale:**
- A 15% threshold accommodates mixed messages (e.g., Arabic text with embedded URLs or English brand names)
- The detected language value is threaded through all downstream functions to control reply language

---

## 3. OCR Image Analysis Flow

The service can analyze photos and screenshots by extracting text via OCR and running the same scam detection pipeline on the extracted text.

### Processing Steps

1. User submits a photo or screenshot
2. Service shows "🔍 Analyzing image..." status
3. **Preprocessing pipeline:**
   - Convert to RGB if needed (handle RGBA, palette modes)
   - Upscale small images: if width < 1200px, scale up with LANCZOS resampling
   - Boost contrast by 1.5× using PIL ImageEnhance
   - Convert to PNG bytes for EasyOCR
4. **EasyOCR extraction** with paragraph mode (groups text blocks rather than word-by-word)
5. **Post-processing:** remove noise lines with fewer than 2 meaningful characters
6. Run extracted text through the same gate check → heuristic scoring → reply builder pipeline
7. Reply includes the extracted text snippet (up to 300 chars) for transparency
8. If the user submitted a caption alongside the image, caption text is prepended to the OCR text

### Image Analysis Decision Flow

```
Image received
      │
      ▼
OCR available?
      │
      ├── NO  ──► "Sorry, image analysis unavailable. Copy-paste the text instead."
      │
      └── YES
            │
            ▼
      Extract text from image
            │
            ├── No text found ──► "Couldn't extract text. Try a clearer image."
            │
            └── Text found
                  │
                  ▼
            is_phishing_related(text)?
                  │
                  ├── NO  ──► "✅ Safe — extracted text looks clean" + show text
                  │
                  └── YES ──► Run full analysis (domains + heuristics) + show text
```

### Key Design Decisions

- **EasyOCR over Tesseract:** Deep learning handles chat screenshots, colored backgrounds, mixed RTL/LTR, and phone fonts much better than Tesseract
- **Paragraph mode:** Groups related text blocks instead of word-by-word extraction
- **Image upscaling:** OCR accuracy improves significantly on larger text
- **Graceful degradation:** If EasyOCR is not installed, the service instructs the user to copy-paste text instead of failing silently
- **Caption support:** If a user submits an image with a caption, caption text is prepended to OCR text before analysis

---

## 4. Core Decision Tree

The message handler follows a strict decision tree for all incoming text:

```
Incoming TEXT message
      │
      ▼
is_phishing_related(text)?
      │
      ├── NO
      │     │
      │     ├── len(text) > 60 chars AND not a greeting? ──► "✅ Safe" verdict [§5.2]
      │     │
      │     └── Short/casual message ──► get_conversational_reply() [§5.3]
      │
      └── YES
            │
            ▼
      extract_domains(text)
            │
            ├── Domains found  ──► PATH A: VT check + heuristics [§5.4]
            │
            └── No domains     ──► PATH B: heuristics only [§5.5]
```

---

## 5. Gate Check Rules (§5.1)

The gate check (`is_phishing_related`) determines whether a message is worth analyzing at all.

**Returns TRUE (proceed to analysis) if the message contains ANY of:**
- A URL or domain-like pattern: `https://`, `www.`, `.com`, `.net`, `.org`, `.io`, `.info`, `.ru`, `.xyz`
- Any keyword from the Arabic lists: URGENCY, PRIZE, DATA, SOCIAL_ENGINEERING
- Any keyword from the English lists: SCAM, URGENCY, PRIZE, DATA, SOCIAL_ENGINEERING

**Returns FALSE for:**
- Greetings
- Thanks and acknowledgments
- Random chatter
- Clean emails with no suspicious patterns

---

## 6. Long-Message Safe Verdict (§5.2)

When the gate check returns FALSE but the message is substantial, the service issues a proper Safe verdict rather than a casual conversational reply.

**Rationale:** Users forward legitimate emails (meeting confirmations, receipts, etc.) for checking. These should receive a "Safe" verdict, not a reply like "Hey! What's up?"

**Conditions — ALL three must be met:**
1. Gate check returned FALSE
2. Message length (stripped) is greater than 60 characters
3. Message does NOT start with: `hi`, `hello`, `hey`, `merhaba`, or `salam`

**Safe verdict template (English):**
```
✅ Safe
The message looks clean. No scam indicators detected.

🏦 Your AI Scam Detection Assistant - Central Bank of Jordan
```

**Safe verdict template (Arabic):**
```
✅ آمن
الرسالة تبدو سليمة. لم يتم اكتشاف مؤشرات احتيال.

🏦 مساعدك الذكي لكشف الاحتيال - البنك المركزي الأردني
```

---

## 7. Conversational Reply System (§5.3)

When the gate check returns FALSE AND the message is short or casual, the service provides natural, varied conversational responses using intent detection.

### Intent Detection Table

Intents are checked top-to-bottom. First match wins.

| Priority | Intent | Arabic Triggers | English Triggers |
|----------|--------|----------------|-----------------|
| 1 | **Language switch** | بالعربي، عربي، كلمني عربي، حكي عربي، رد عربي، جاوبني عربي، حكيلي عربي، بدي عربي | respond in arabic, speak arabic, arabic please, reply in arabic, switch to arabic, use arabic, can you speak arabic, do you speak arabic |
| 2 | **Thanks / appreciation** | شكراً، شكرا، مشكور، ممنون، يسلمو، تسلم، الله يعطيك، يعطيك العافية | thank, thanks, thx, ty, appreciate, great job, good job, awesome, nice |
| 3 | **Greeting** | مرحبا، هلا، هلو، اهلا، أهلا، السلام، صباح، مساء | hi, hello, hey, good morning, good evening, good afternoon, howdy, greetings, yo, sup |
| 4 | **How are you** | كيف حالك، كيفك، شلونك، شخبارك، شو اخبارك، شو أخبارك، عامل ايه، ازيك | how are you, how's it going, what's up, whats up, how do you do, how you doing, wassup |
| 5 | **Help request** | مساعدة، ساعدني، كيف، كيفية، ماذا تفعل، شو بتعمل، شو بتسوي | help, how do i, how to, what can you, what do you do, explain, guide, how does this work |
| 6 | **Who are you** | من أنت، من انت، عن البوت، عنك، تعريف، شو انت | who are you, what are you, about you, about this bot, tell me about, who made you |
| 7 | **Goodbye** | مع السلامة، باي، يلا باي، الله معك، بالسلامة، وداعاً | bye, goodbye, see you, see ya, later, take care, gotta go, cya |
| 8 | **Joke / fun** | نكتة، ضحكني، مزح، فله | joke, funny, make me laugh, lol, haha |
| 9 | **Acknowledgment** | تمام، اوكي، حلو، ماشي، طيب، يلا، زين، خلاص، 👍 | ok, okay, alright, cool, nice, great, good, yes, no, yeah, sure, got it |
| 10 | **Fallback** | _(anything not matched)_ | _(anything not matched)_ |

### Key Design Rules

- **Thanks is checked BEFORE greeting** — prevents "thank you" matching "yo" in the greeting keyword list
- **Greeting keywords use word-boundary matching** — prevents substring collisions (e.g., "yo" inside "thank you")
- Each intent has 4–5 reply options selected randomly — never robotic
- **Jordanian dialect** is used in Arabic replies (هلا والله, شخبارك, شلونك, etc.)
- **Signature footer** is appended to ALL conversational replies
- Language switch intent forces the footer language to match the requested language

---

## 8. PATH A: Link Analysis (§5.4)

When domains are found in the message, VirusTotal is the **source of truth**. Heuristics add pattern context.

### Steps

1. Extract all domains using regex-based extraction, capped at 5 domains per message
2. For each domain, query VirusTotal → returns `(is_malicious: bool, count: int)`
3. Run heuristic scoring on the full message text → returns `(score, reason_ar, reason_en)`
4. Apply the verdict matrix below

### Verdict Matrix

| VT Result | Heuristic Score | Verdict | Reason Shown to User |
|-----------|----------------|---------|---------------------|
| Any domain malicious | score ≥ 5 | 🔴 SCAM | "Domain is malicious AND message contains {patterns}" |
| Any domain malicious | score < 5 | 🔴 SCAM | "Domain is flagged as malicious" |
| All domains clean | score ≥ 5 | 🔴 SCAM | "Domain is safe BUT message contains {patterns}" |
| All domains clean | score < 5 | ✅ SAFE | "Message and link look clean" |

---

## 9. PATH B: No Link (§5.5)

When no domain is found in the message, the verdict is based purely on heuristic scoring.

| Score | Verdict |
|-------|---------|
| Score ≥ 5 | 🔴 SCAM |
| Score < 5 | ✅ SAFE |

---

## 10. Heuristic Scoring System (Step 6)

### Scoring Weights

| Signal | Points per Match |
|--------|-----------------|
| Arabic urgency keyword | +2 each |
| Arabic prize/money keyword | +3 each |
| Arabic personal-data keyword | +3 each |
| English urgency keyword | +2 each |
| English prize keyword | +3 each |
| English data-request keyword | +3 each |
| Generic English scam keyword | +2 each |
| English social engineering phrase | +3 each |
| Arabic social engineering phrase | +3 each |
| Specific monetary amount (e.g., $500, 500 دينار) | +3 (once) |
| Financial + urgency combo bonus | +5 (once, if both categories match) |
| **Safe context deduction** | **−3 per safe context keyword found** |

**Threshold:** Score ≥ **5** → SCAM. Score < **5** → SAFE.

---

## 11. Complete Keyword Lists

### ARABIC_URGENCY (48 keywords)

فورًا، فورا، عاجل، الآن، الان، محدود، ينتهي، آخر فرصة، اخر فرصة، سارع، حصري، مهم جدا، مهم جدًا، بسرعة، بأسرع، حالا، ضروري، مستعجل، خلال 24 ساعة، خلال ٢٤ ساعة، خلال 48 ساعة، خلال ٤٨ ساعة، آخر تنبيه، اخر تنبيه، إشعار نهائي، اشعار نهائي، تنبيه أخير، تنبيه اخير، آخر مهلة، اخر مهلة، قبل فوات الأوان، قبل الإيقاف، قبل الايقاف، لتجنب، لتفادي، وإلا سيتم، والا سيتم، في أقرب وقت، قبل انتهاء، المهلة

### ARABIC_PRIZE (21 keywords)

فائز، فايز، جائزة، جايزة، مبلغ، دولار، ربح، مبروك، فزت، هدية، مجاني، مكافأة، مكافاة، ريال، ريالات، دينار، دنانير، درهم، دراهم، جنيه

### ARABIC_DATA (19 keywords)

بيانات، حساب، بنك، رقم، هوية، كلمة مرور، كلمة السر، تسجيل دخول، تحقق، رصيد، إيقاف حسابك، ايقاف حسابك، إيقاف حساباتك، ايقاف حساباتك، تعليق حسابك، حظر حسابك، قفل حسابك، تحديث بياناتك، تأكيد بياناتك، تأكيد هويتك، تحقق من هويتك، بياناتك الشخصية، معلوماتك الشخصية

### ARABIC_FINANCIAL (5 keywords)

بنك، رصيد، حساب بنكي، بيانات بنكية، تحويل

### ARABIC_SOCIAL_ENGINEERING (60+ keywords)

رقمي الجديد، رقم جديد، ضاع تلفوني، غيرت رقمي، عالق في الخارج، عالق في، محتاج مساعدة، محتاج مساعدتك، أرسل لي، أرسلي لي، حول لي، حولي لي، ارسل لي، ارسلي لي، ارسل مبلغ، حول مبلغ، لا تخبر، لا تقول، بيننا، ما اقدر اتصل، ما أقدر أتصل، مقدر اتصل، هذا رقمي الجديد، أنا عالق، انا عالق، ويسترن يونيون، بطاقة هدية، بتكوين، أرسلت المال، ارسلت المال، أرسلت مبلغ، ارسلت مبلغ، عن طريق الخطأ، بالخطأ، بالغلط، غلط، إعادته، اعادته، ارجعه، أرجعه، رجعه، رده، رد لي، الحساب الخطأ، حساب خاطئ، حساب غلط، أرسل لي مال، ارسل لي مال، حول لي مال، حول لي مبلغ، هل يمكنك إعادة، هل يمكنك اعادة، يمكنك إرسال، يمكنك ارسال، أحتاج مساعدة مالية، احتاج مساعدة مالية، تم حظر حسابي، حسابي محظور، حسابي مقفل، ادفع لي، سدد لي، ادفع مبلغ، حوالة، تحويل مالي، تحويل بنكي، طردك، شحنة، توصيل، إعادة جدولة، تأكيد هويتك، تحقق من هويتك، نشاط مشبوه، نشاط غير عادي، دخول غير مصرح، اضغط هنا، انقر هنا، افتح الرابط، طلبك، تأكيد الطلب، تحديث الشحن، استرداد ضريبي، إقرار ضريبي، الدعم الفني، اشتراكك، انتهى اشتراكك، تجديد اشتراكك، يرجى دفع، يرجى تحويل، يرجى إرسال، يرجى ارسال، ادفع مبلغ، سدد مبلغ، دفع غرامة، دفع مخالفة، مخالفات مالية، مخالفات على، غرامة مالية، غرامات مالية، عبر الرابط، من خلال الرابط، افتح الرابط أدناه، تم إيقاف، تم ايقاف، سيتم إيقاف، سيتم ايقاف، تم تعليق، سيتم تعليق، تم حظر، سيتم حظر، جهة حكومية، وزارة، الشرطة، المحكمة، النيابة، مخالفة مرورية، مخالفة مرور، ضريبة، ضرائب، البنك المركزي، أمن المعلومات، الأمن السيبراني

### ENGLISH_URGENCY (18 keywords)

immediately, right now, limited time, expires, last chance, hurry, act now, don't miss, dont miss, urgently, urgent, asap, right away, as soon as possible, time sensitive, emergency, desperate

### ENGLISH_PRIZE (18 keywords)

winner, won, prize, reward, congratulations, selected, lucky, gift, bonus, money, cash, dollars, funds, payment, lottery, jackpot, inheritance

### ENGLISH_DATA (18 keywords)

bank account, credit card, password, ssn, social security, verify your, confirm your, personal information, billing, send money, wire money, wire transfer, bank transfer, western union, moneygram, pin code, pin number, otp, one time password, verification code, security code

### ENGLISH_SCAM (12 keywords)

prize, claim, win, free, verify, login, account, update, secure, urgent, congratulations, winner

### ENGLISH_SOCIAL_ENGINEERING (50+ keywords)

new number, new phone, lost my phone, changed my number, stuck abroad, stranded, stuck overseas, stuck in, need you to send, need you to transfer, send me money, send me $, send $, transfer $, transfer me, i need help, please help me, help me out, don't tell, dont tell, keep this between, can't call, cant call, can't talk, cant talk, this is my new, it's me, its me, western union, gift card, gift cards, bitcoin, crypto, cryptocurrency, wrong account, send it back, sent money to the wrong, sent money to wrong, accidentally sent, by mistake, refund me, send it back to me, return the money, my account is locked, my account is blocked, account suspended, pay me, pay me back, your package, delivery failed, reschedule delivery, verify your identity, confirm your identity, unusual activity, suspicious activity, unauthorized access, click here to, click the link, tap here, your order, order confirmation, shipping update, irs, tax refund, tax return, tech support, microsoft, apple support, your subscription, subscription expired, renew your, final notice, last warning, legal action, pending fines, legal fines, account suspension, will be suspended, will be blocked, will be locked, will be terminated, government, police, court order, law enforcement, pay immediately, pay within, pay via, pay through, avoid suspension, avoid termination, avoid legal, traffic violation, traffic fine, outstanding balance

### Money Amount Patterns

- **English:** $500, 500$, USD 500, 500 USD, 500 dollars
- **Arabic:** 500 دولار، 500 دينار، 500 ريال، 500 درهم، 500 جنيه

---

## 12. Safe Context Deduction (Step 7)

To reduce false positives (legitimate emails being flagged as scams), the scoring system applies a safe context deduction. Each safe context keyword found in the message **deducts 3 points** from the heuristic score. Score cannot go below 0.

### ENGLISH_SAFE_CONTEXT (34+ phrases)

payment confirmation, payment receipt, payment has been, successfully received, successfully processed, successfully completed, transaction reference, transaction id, transaction confirmed, no further action, no action required, no action is required, for your records, for your reference, kind regards, best regards, warm regards, sincerely, customer service team, customer support team, support team, confirming our meeting, meeting tomorrow, meeting today, conference room, conference call, zoom meeting, teams meeting, let me know if anything changes, see you there, looking forward, attached for your, please find attached, copy of the, receipt attached, invoice attached, thank you for your prompt, thank you for your payment, paid invoice, payment processed, order confirmed, shipping confirmation, delivery confirmed, delivered successfully, appointment confirmed, booking confirmed, reservation confirmed, welcome aboard, welcome to the team, onboarding, happy birthday, congratulations on your, well done, monthly statement, account summary, balance update, scheduled maintenance, system update notification

### ARABIC_SAFE_CONTEXT (18+ phrases)

تأكيد الدفع، إيصال الدفع، تم استلام، تمت المعالجة بنجاح، تم بنجاح، اكتمل بنجاح، رقم المعاملة، مرجع المعاملة، لا يتطلب أي إجراء، لا حاجة لأي إجراء، لسجلاتك، للرجوع إليه، مع تحياتي، مع أطيب التحيات، تحياتي، فريق خدمة العملاء، فريق الدعم، تأكيد الاجتماع، اجتماع غداً، اجتماع اليوم، قاعة الاجتماعات، غرفة الاجتماعات، نراك هناك، نتطلع، مرفق لك، نسخة من، شكراً لدفعك، تم دفع الفاتورة، تأكيد الطلب، تم تأكيد الحجز، كشف حساب شهري، ملخص الحساب

### Worked Example — HSBC Payment Confirmation

A legitimate HSBC payment confirmation email might trigger these positive signals:
- "payment" → +3
- "$250" (money amount) → +3
- "confirm" → +2
- "account" → +2
- **Raw score: 10**

But the same email contains safe context phrases that deduct points:
- "payment has been" → −3
- "successfully received" → −3
- "no further action" → −3
- "kind regards" → −3
- "customer service team" → −3
- "for your records" → −3
- **Total deduction: −18**

**Final score: max(0, 10 − 18) = 0 → ✅ SAFE**

---

## 13. Reply Format & Signature (Step 8)

### SCAM Reply Template (English)

```
🔴 SCAM
{reason}
{domain} — Malicious 🔴  /  {domain} — Safe ✅
🚫 Do not click this link  /  🚫 Do not share your personal or banking information

🏦 Your AI Scam Detection Assistant - Central Bank of Jordan
```

### SCAM Reply Template (Arabic)

```
🔴 سكام
{reason}
{domain} — ضار 🔴  /  {domain} — آمن ✅
🚫 لا تضغط على الرابط  /  🚫 لا تشارك بياناتك الشخصية أو البنكية

🏦 مساعدك الذكي لكشف الاحتيال - البنك المركزي الأردني
```

### SAFE Reply Template (English)

```
✅ Safe
{reason}
{domain} — Safe ✅

🏦 Your AI Scam Detection Assistant - Central Bank of Jordan
```

### SAFE Reply Template (Arabic)

```
✅ آمن
{reason}
{domain} — آمن ✅

🏦 مساعدك الذكي لكشف الاحتيال - البنك المركزي الأردني
```

### Smart "Do Not Click" Logic

The warning line changes based on whether a domain was actually flagged as malicious by VirusTotal. This prevents contradictory messages (e.g., showing "google.com — Safe ✅" alongside "Do not click this link").

| Condition | Warning Line Shown |
|-----------|-------------------|
| SCAM + domain is malicious (VT flagged) | 🚫 **Do not click this link** |
| SCAM + domain is safe (or no domains found) | 🚫 **Do not share your personal or banking information** |

### Signature Footer

Every reply the service sends includes a signature footer, in the language matching the detected message language.

| Language | Footer |
|----------|--------|
| Arabic | `🏦 مساعدك الذكي لكشف الاحتيال - البنك المركزي الأردني` |
| English | `🏦 Your AI Scam Detection Assistant - Central Bank of Jordan` |

---

## 14. Critical Rules

1. **VirusTotal is the source of truth for links.** If VT flags a domain as malicious, the verdict is SCAM — regardless of heuristic score. VT clean + dangerous patterns = still SCAM. VT clean + safe patterns = SAFE.

2. **Heuristics are the sole signal when there is no link.** The scoring threshold is 5. Do not apply VT checks to messages without extractable domains.

3. **Safe context deduction prevents false positives.** Legitimate emails (payment confirmations, meeting invites, receipts) contain safe context keywords that reduce the heuristic score. Each safe keyword deducts 3 points.

4. **Never mention VirusTotal in user-facing replies.** No engine names, no engine counts, no "VirusTotal" wording anywhere the user can see. All VT references stay in server logs only.

5. **Language detection must run on every message before any reply is built.** All reason strings, labels, and warnings must switch on the detected language value (`ar` or `en`).

6. **Be natural and conversational for non-phishing messages.** Use intent detection with 10 intent categories and random selection for varied replies. Jordanian dialect for Arabic. Never robotic.

7. **Intent order matters: Thanks before Greeting.** The "thank you" intent must be checked BEFORE the greeting intent to prevent substring collisions (e.g., "yo" in "thank you" matching the greeting keyword "yo").

8. **Greeting keywords use word-boundary matching.** Short words like "hi", "yo", "sup" use word-boundary regex to prevent matching inside other words.

9. **Long messages (>60 chars) that aren't phishing get a Safe verdict, not a conversational reply.** Users forward clean emails for checking — they expect an analysis verdict, not "Hey! What's up?"

10. **Smart "Do not click" logic.** Only say "Do not click this link" when the domain is ACTUALLY malicious per VT. If domain is safe but content is scammy, say "Do not share your personal or banking information" instead.

11. **Signature footer on ALL replies.** Every reply (scam verdicts, safe verdicts, conversational replies) includes the Central Bank of Jordan signature in the detected language.

12. **Welcome/onboarding messages are always bilingual.** The initial welcome message is sent in both Arabic and English regardless of detected language.

13. **Cap domain checks at 5 per message** to avoid VirusTotal rate limit exhaustion.

14. **Do not process stale or queued messages on service restart.** The service must discard any pending messages that accumulated during downtime to prevent replaying outdated input.

15. **OCR graceful degradation.** If EasyOCR is not installed, the service instructs users to copy-paste text instead of failing silently or crashing.

16. **Jordan-focused context.** The service is designed for Jordan — Jordanian Dinar (دينار/دنانير), Jordanian dialect (هلا والله, شخبارك), Central Bank of Jordan branding.
