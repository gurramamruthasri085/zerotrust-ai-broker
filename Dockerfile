FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV SENTINEL_BROKER_HOST=0.0.0.0
ENV SENTINEL_BROKER_PORT=8200

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY audit ./audit
COPY broker ./broker
COPY detection ./detection
COPY identity ./identity
COPY policy ./policy
COPY sentinel_sandbox ./sentinel_sandbox

EXPOSE 8200

CMD ["python", "-m", "broker.start"]
