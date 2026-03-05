# Dockerfile for Central Bank of Jordan - AI Scam Detection Telegram Bot
FROM python:3.11-slim

# Set working directory
WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements first for better caching
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy application files
COPY telegram_bot.py .
COPY telegram_bot_ai.py .
COPY test_bot.py .
COPY scam-detector-fixed.md .
COPY .env.bot .

# Create directory for PID file
RUN mkdir -p /tmp

# Set environment variables
ENV PYTHONUNBUFFERED=1

# Run the bot (using the AI version)
CMD ["python", "telegram_bot_ai.py"]
