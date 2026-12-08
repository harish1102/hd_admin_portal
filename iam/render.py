"""Render the IAM policy templates for one environment.

    python iam/render.py --env dev --account 111111111111 --region us-east-1

Writes iam/rendered/<env>/*.json with placeholders substituted. The rendered
files are gitignored: they contain account ids and resource ids, and there is no
reason to track generated output.

Any placeholder left unresolved is reported and the exit code is non-zero. A
policy applied with a literal "<ACCOUNT_ID>" in an ARN does not error at apply
time - it silently matches nothing, which is the worst possible outcome for a
security control.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).parent
PLACEHOLDER = re.compile(r"<([A-Z0-9_]+)>")

# Everything the templates reference. Values for the <ENV>-specific resource
# ids come from cdk-outputs-<env>.json after the first deploy.
RESOURCE_ID_KEYS = [
    "SECRETS_KMS_KEY_ID",
    "QUEUE_KMS_KEY_ID",
    "APG_CLUSTER_RESOURCE_ID",
    "AMYSQL_CLUSTER_RESOURCE_ID",
    "WORKGROUP_ID",
    "DISTRIBUTION_ID",
    "API_ID",
    "TUNNEL_INSTANCE_ID",
]


def load_outputs(env: str) -> dict[str, str]:
    """Pull resource ids out of cdk-outputs-<env>.json if it exists."""
    path = HERE.parent / f"cdk-outputs-{env}.json"
    if not path.exists():
        return {}

    outputs = json.loads(path.read_text(encoding="utf-8"))
    flat: dict[str, str] = {}
    for stack_outputs in outputs.values():
        if isinstance(stack_outputs, dict):
            flat.update({k.upper(): str(v) for k, v in stack_outputs.items()})

    mapped: dict[str, str] = {}
    if "DISTRIBUTIONID" in flat:
        mapped["DISTRIBUTION_ID"] = flat["DISTRIBUTIONID"]
    if "APIURL" in flat:
        # https://<api-id>.execute-api.<region>.amazonaws.com
        match = re.search(r"https://([^.]+)\.", flat["APIURL"])
        if match:
            mapped["API_ID"] = match.group(1)
    return mapped


def main() -> int:
    parser = argparse.ArgumentParser(description="Render IAM policy templates")
    parser.add_argument("--env", required=True, choices=["dev", "prod"])
    parser.add_argument("--account", required=True)
    parser.add_argument("--region", required=True)
    parser.add_argument("--app", default="db-portal")
    parser.add_argument(
        "--set",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="supply a resource id, e.g. --set WORKGROUP_ID=abc123",
    )
    args = parser.parse_args()

    values: dict[str, str] = {
        "ENV": args.env,
        "ACCOUNT_ID": args.account,
        "REGION": args.region,
        "APP": args.app,
    }
    values.update(load_outputs(args.env))
    for pair in args.set:
        key, _, value = pair.partition("=")
        values[key.strip().upper()] = value.strip()

    out_dir = HERE / "rendered" / args.env
    out_dir.mkdir(parents=True, exist_ok=True)

    unresolved: dict[str, set[str]] = {}
    rendered = 0

    for template in sorted(HERE.glob("*.json")):
        text = template.read_text(encoding="utf-8")

        def substitute(match: re.Match[str]) -> str:
            key = match.group(1)
            return values.get(key, match.group(0))

        result = PLACEHOLDER.sub(substitute, text)

        missing = {m.group(1) for m in PLACEHOLDER.finditer(result)}
        if missing:
            unresolved[template.name] = missing

        # Fail loudly if substitution produced invalid JSON.
        try:
            json.loads(result)
        except json.JSONDecodeError as exc:
            print(f"FAIL  {template.name}: rendered output is not valid JSON: {exc}")
            return 1

        (out_dir / template.name).write_text(result, encoding="utf-8")
        rendered += 1

    print(f"rendered {rendered} file(s) to {out_dir}")

    if unresolved:
        print("\nUNRESOLVED PLACEHOLDERS â€” do not apply these policies yet:")
        for name, keys in sorted(unresolved.items()):
            print(f"  {name}: {', '.join(sorted(keys))}")
        print(
            "\nSupply them with --set KEY=VALUE, or deploy once and re-run so "
            "cdk-outputs can be read.\n"
            "An ARN containing a literal placeholder does not error on apply â€” "
            "it matches nothing, which is worse."
        )
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
