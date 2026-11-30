FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

# libpcap gives Scapy raw packet capture on Linux.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpcap0.8 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY scanner.py .

# --json / --csv exports are written here; mount a host folder to keep them.
WORKDIR /results

# Needs: --network host --cap-add NET_RAW (see docker-compose.yml)
ENTRYPOINT ["python", "/app/scanner.py"]
CMD []
