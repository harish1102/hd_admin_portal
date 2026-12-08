# iam2 — one consolidated document

`all-permissions.json` holds every IAM permission in the project in a single
file: identity policies, trust policies, resource policies, the permissions
boundary, the SCP, the role inventory, and the verification checks.

Same content as `../iam/` (19 files), different shape.

## Which one to use

| Use | Folder |
|---|---|
| Review the whole permission model in one sitting | **iam2** |
| Diff a single policy in a pull request | `../iam/` |
| Apply a policy with the AWS CLI | `../iam/` |
| Feed a compliance questionnaire or an audit request | **iam2** |
| Machine-read the role inventory | **iam2** |

The split version is better for change review: a one-line edit to the Redshift
adapter policy shows as a one-line diff, not as a change buried in a
2,000-line file. Keep both in step — if they diverge, `../iam/` is what the
pipeline and `SETUP.md` reference.

## Structure

```
metadata                        project, cross-references, the core invariant
placeholders                    every <TOKEN> and what it means
principals_summary              9 principals and what each holds
identity_policies               17 policy documents, keyed by policy name
trust_policies                  6 assume-role documents
resource_policies               7 resource-based policies
service_control_policy          the OU guardrails
role_inventory                  16 roles: trust + policies + boundary + creator
never_grant                     13 actions and why each breaks the model
wildcards_that_are_unavoidable  4 AWS limitations, documented so they are not
                                mistaken for carelessness
database_side_privileges        what the service account holds in each engine
verification                    8 checks with expected results
```

## Extracting a single policy

```bash
# One identity policy, ready for aws iam create-policy
jq '.identity_policies.DbPortalAuditWriter.document' iam2/all-permissions.json

# One trust policy
jq '.trust_policies.AllLambdaRoles' iam2/all-permissions.json

# Every policy name
jq -r '.identity_policies | keys[]' iam2/all-permissions.json

# The role inventory as a table
jq -r '.role_inventory[] | [.role, (.policies|join(",")), .created_by] | @tsv' \
  iam2/all-permissions.json | column -t

# Find every statement that uses Resource "*"
jq '[.identity_policies | to_entries[] |
     {policy: .key,
      wildcards: [.value.document.Statement[]
                  | select(.Resource == "*" and .Effect == "Allow") | .Sid]}
    | select(.wildcards | length > 0)]' iam2/all-permissions.json
```

That last one is worth running after any policy change. It lists every
`Allow` on `Resource: "*"`, which should only ever match the four entries in
`wildcards_that_are_unavoidable`. Anything else is a scoping mistake.

## Rendering

`../iam/render.py` substitutes placeholders for the split files. For this file:

```bash
python - <<'PY'
import json, pathlib
text = pathlib.Path("iam2/all-permissions.json").read_text(encoding="utf-8")
for token, value in {
    "<ACCOUNT_ID>": "111111111111",
    "<REGION>": "eu-west-2",
    "<ENV>": "dev",
    "<APP>": "db-portal",
}.items():
    text = text.replace(token, value)
pathlib.Path("iam2/rendered-dev.json").write_text(text, encoding="utf-8")
print("written")
PY
```

Resource ids (`<WORKGROUP_ID>`, `<DISTRIBUTION_ID>`, `<API_ID>`, the cluster
resource ids and the KMS key ids) come from `cdk-outputs-<env>.json` after the
first deploy. An ARN containing a literal placeholder does not error on apply —
it silently matches nothing, which for a security control is worse than failing.
