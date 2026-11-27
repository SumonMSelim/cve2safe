"""Show the confirmation code for a proposal. For humans only.

The agent never receives the code. It is written to the pending table when a
proposal is made. The human reads it from here, or from the approval box in the
chat UI, and types it back into the chat.

Run: .venv/bin/python scripts/show_code.py --session <sessionId> [--since <unix ts>]
"""
import argparse
import json

import boto3

REGION = "us-east-1"


def newest_pending(items, since_ts):
    """The newest pending proposal created after since_ts, or None."""
    fresh = [i for i in items
             if i.get("status") == "PENDING" and int(i.get("created_ts", 0)) > int(since_ts)]
    return max(fresh, key=lambda i: int(i.get("created_ts", 0)), default=None)


def latest_pending_code(session_id, table_name, since_ts=0):
    """The code a human needs for the newest pending proposal in their session.

    A consistent read, because the proposal may have been written a moment ago.
    """
    table = boto3.Session(region_name=REGION).resource("dynamodb").Table(table_name)
    response = table.scan(FilterExpression="session_id = :s",
                          ExpressionAttributeValues={":s": session_id},
                          ConsistentRead=True)
    return newest_pending(response.get("Items", []), since_ts)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--session", required=True,
                        help="the session id your client sends with each turn")
    parser.add_argument("--table", default="cve2safe-pending")
    parser.add_argument("--since", type=int, default=0,
                        help="only proposals created after this unix time")
    args = parser.parse_args()

    item = latest_pending_code(args.session, args.table, args.since)
    if not item:
        raise SystemExit("No pending proposal for this session.")
    plan = json.loads(item["plan"])
    print(f"Proposal {item['proposal_id']}: {plan['playbook_id']} on {plan['target']['asset_id']}")
    print(f"Confirmation code: {item['token']}")


if __name__ == "__main__":
    main()
