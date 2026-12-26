"""Small common result format for guest checks and host observations."""

import json
import platform
from datetime import datetime, timezone


def result(check_id, expected, observed, passed):
    return {
        "id": check_id,
        "expected": expected,
        "observed": observed,
        "status": "PASS" if passed else "FAIL",
    }


def unresolved(check_id, expected, observed, status="NOT_TESTED"):
    return {"id": check_id, "expected": expected, "observed": observed, "status": status}


def emit(phase, results):
    print(json.dumps({
        "schema": 1,
        "phase": phase,
        "utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "python": platform.python_version(),
        "results": results,
    }, indent=2))
    statuses = {record["status"] for record in results}
    if "ERROR" in statuses:
        return 2
    if "FAIL" in statuses:
        return 1
    if "NOT_TESTED" in statuses:
        return 3
    return 0
