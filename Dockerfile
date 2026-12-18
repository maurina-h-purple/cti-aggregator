FROM python:3.12-slim

# Run as non-root.
RUN useradd --create-home --shell /usr/sbin/nologin app
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY aggregator.py template.html sources.yaml ./
RUN chown -R app:app /app
USER app

# FETCH_INTERVAL in seconds (default 30 min). Writes output/ to the mounted volume.
ENV FETCH_INTERVAL=1800
CMD ["sh", "-c", "while true; do python aggregator.py; sleep \"$FETCH_INTERVAL\"; done"]
