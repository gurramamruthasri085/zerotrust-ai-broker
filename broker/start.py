import asyncio
import os
import sys

from sentinel_sandbox.broker_kit import build_broker, serve_broker

from broker.main import decide, inspect
from audit.logger import record


def main():
    upstream_url = os.environ.get("SENTINEL_UPSTREAM_URL")
    broker_token = os.environ.get("SENTINEL_BROKER_TOKEN")

    if not upstream_url:
        print("ERROR: SENTINEL_UPSTREAM_URL is required.", file=sys.stderr)
        sys.exit(1)

    if not broker_token:
        print("ERROR: SENTINEL_BROKER_TOKEN is required.", file=sys.stderr)
        sys.exit(1)

    approver_url = os.environ.get("SENTINEL_APPROVER_URL") or None
    host = os.environ.get("SENTINEL_BROKER_HOST", "0.0.0.0")
    port = int(os.environ.get("SENTINEL_BROKER_PORT", "8200"))

    broker = build_broker(
        upstream_url=upstream_url,
        upstream_token=broker_token,
        decide=decide,
        inspect=inspect,
        approver_url=approver_url,
        record=record,
    )

    print(
        f"ZeroTrust AI broker listening on http://{host}:{port}/mcp",
        flush=True,
    )

    asyncio.run(serve_broker(broker, host=host, port=port))


if __name__ == "__main__":
    main()
