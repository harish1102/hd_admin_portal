"""Catalogue service - serves the role catalogue and target inventory to the UI.

Read-only by design. There is no write path, not even for a DBA, because the
catalogue is authored in Git and deployed by the pipeline. If it were editable
here, the helpdesk could define a role granting db_owner and the portal would
become a privilege-escalation tool.

The YAML is bundled into the deployment package rather than fetched at runtime,
so the catalogue in force is always the one the pipeline validated.
"""

from __future__ import annotations

import json
import os
from functools import lru_cache
from typing import Any

import yaml

CATALOGUE_DIR = os.path.join(os.path.dirname(__file__), "catalogue")


@lru_cache(maxsize=1)
def _roles() -> list[dict]:
    with open(os.path.join(CATALOGUE_DIR, "roles.yaml"), encoding="utf-8") as fh:
        return (yaml.safe_load(fh) or {}).get("roles", [])


@lru_cache(maxsize=1)
def _targets() -> list[dict]:
    with open(os.path.join(CATALOGUE_DIR, "targets.yaml"), encoding="utf-8") as fh:
        return (yaml.safe_load(fh) or {}).get("targets", [])


def lambda_handler(event: dict, context: Any = None) -> dict:
    path = (event.get("rawPath") or event.get("path") or "").rstrip("/")

    if path.endswith("/catalogue/targets"):
        body: dict = {"targets": _targets()}
    elif path.endswith("/catalogue/roles"):
        body = {"roles": _roles()}
    else:
        # The UI needs both to render the Role catalogue tab, grouped by
        # platform then environment, so one call serves the whole page.
        body = {"roles": _roles(), "targets": _targets()}

    return {
        "statusCode": 200,
        "headers": {
            "content-type": "application/json",
            # Short cache: the catalogue only changes on deploy.
            "cache-control": "private, max-age=300",
        },
        "body": json.dumps(body, default=str),
    }
