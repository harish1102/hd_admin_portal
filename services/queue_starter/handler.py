"""Queue starter - SQS to Step Functions.

Thin by design. It exists only because SQS cannot start an execution directly
with the shaping the state machine expects.

The action label is built here so the audit entry reads like a sentence rather
than an enum value.
"""

from __future__ import annotations

import json
import os
from typing import Any

import boto3

_sfn = boto3.client("stepfunctions")
STATE_MACHINE_ARN = os.environ["STATE_MACHINE_ARN"]

ACTION_LABELS = {
    "lock": "Lock account",
    "unlock": "Unlock account",
    "reset_password": "Reset password",
    "status": "Read account status",
}


def lambda_handler(event: dict, context: Any = None) -> dict:
    started = 0

    for record in event.get("Records", []):
        message = json.loads(record["body"])
        operation = message["operation"]

        if operation in ("grant_role", "revoke_role"):
            verb = "Grant" if operation == "grant_role" else "Revoke"
            action_label = f"{verb} role {message.get('catalogue_role')}"
        else:
            action_label = ACTION_LABELS.get(operation, operation)

        message["action_label"] = action_label
        # Present but null when not a reset, so the state machine's JSONPath
        # references resolve instead of failing the execution.
        message.setdefault("password", None)
        message.setdefault("catalogue_role", None)
        message.setdefault("must_change", True)

        _sfn.start_execution(
            stateMachineArn=STATE_MACHINE_ARN,
            # Deterministic name: a redelivered SQS message cannot start a
            # second execution for the same request.
            name=f"req-{message['request_id']}"[:80],
            input=json.dumps(message),
        )
        started += 1

    print(json.dumps({"message": "executions started", "count": started}))
    return {"started": started}
