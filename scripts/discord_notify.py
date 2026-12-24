import argparse
import json
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from app.services.notification_service import (  # noqa: E402
    build_discord_payload as build_payload,
    deliver_webhook,
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--result", default="sentinelci-result.json")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    result = json.loads(Path(args.result).read_text(encoding="utf-8"))
    payload = build_payload(result)
    webhook_url = os.getenv("DISCORD_WEBHOOK_URL")
    if args.dry_run or not webhook_url:
        print(json.dumps(payload, indent=2))
        if not webhook_url:
            print("DISCORD_WEBHOOK_URL is not set; notification skipped.")
        return 0
    deliver_webhook(webhook_url, payload)
    print("Discord notification delivered.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
