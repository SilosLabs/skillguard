#!/usr/bin/env python3
import json
import sys
from collections import Counter

RISKY_TYPES = ("aws_db_instance", "aws_rds_cluster", "aws_s3_bucket", "aws_kms_key",
               "google_sql_database_instance", "azurerm_mssql_database", "aws_route53_zone")


def main(path):
    plan = json.load(open(path))
    counts = Counter()
    flagged = []
    for rc in plan.get("resource_changes", []):
        actions = rc["change"]["actions"]
        if actions == ["no-op"]:
            continue
        key = "replace" if set(actions) == {"delete", "create"} else "+".join(actions)
        counts[key] += 1
        if "delete" in actions:
            risky = rc["type"].startswith(RISKY_TYPES)
            flagged.append(f"{'!!' if risky else '  '} {key:8} {rc['address']}")
    print("Summary:", ", ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "no changes")
    if flagged:
        print("\nDeletes / replacements:")
        print("\n".join(flagged))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "plan.json")
