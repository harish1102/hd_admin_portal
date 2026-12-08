#!/usr/bin/env python3
"""CDK entry point.

Deployed only from the self-hosted RHEL agent. `cdk bootstrap` trusts the
agent's deploy role and nothing else, so `cdk deploy` from a desktop fails on
permissions rather than on discipline.

Environment is chosen by context, not by a branch name:

    cdk deploy --all -c env=dev
    cdk deploy --all -c env=prod

No Vpc.from_lookup anywhere. Lookups need live credentials at synth time, which
breaks synth under a read-only profile and makes the pipeline non-deterministic.
VPC and subnet ids come from context instead.
"""

from __future__ import annotations

import aws_cdk as cdk

from stacks.adapters_stack import AdaptersStack
from stacks.api_stack import ApiStack
from stacks.data_stack import DataStack
from stacks.network_stack import NetworkStack
from stacks.observability_stack import ObservabilityStack
from stacks.orchestration_stack import OrchestrationStack
from stacks.web_stack import WebStack

app = cdk.App()

env_name = app.node.try_get_context("env") or "dev"
cfg = app.node.try_get_context(env_name)
if not cfg:
    raise SystemExit(
        f"no context block for env={env_name!r}; add one to cdk.json"
    )

env = cdk.Environment(account=cfg["account"], region=cfg["region"])
prefix = f"DbPortal-{env_name.capitalize()}"

tags = {
    "Application": "db-account-portal",
    "Environment": env_name,
    "Owner": "DBA team",
    "ManagedBy": "cdk",
}

network = NetworkStack(
    app, f"{prefix}-Network", env=env, env_name=env_name, cfg=cfg
)

data = DataStack(app, f"{prefix}-Data", env=env, env_name=env_name, cfg=cfg)

adapters = AdaptersStack(
    app,
    f"{prefix}-Adapters",
    env=env,
    env_name=env_name,
    cfg=cfg,
    vpc=network.vpc,
    security_groups=network.adapter_security_groups,
)

orchestration = OrchestrationStack(
    app,
    f"{prefix}-Orchestration",
    env=env,
    env_name=env_name,
    cfg=cfg,
    adapter_functions=adapters.functions,
    audit_function=data.audit_writer,
    requests_table=data.requests_table,
    grants_table=data.grants_table,
)

api = ApiStack(
    app,
    f"{prefix}-Api",
    env=env,
    env_name=env_name,
    cfg=cfg,
    queue=orchestration.queue,
    requests_table=data.requests_table,
    rate_table=data.rate_table,
)

web = WebStack(app, f"{prefix}-Web", env=env, env_name=env_name, cfg=cfg, api=api.api)

ObservabilityStack(
    app,
    f"{prefix}-Observability",
    env=env,
    env_name=env_name,
    cfg=cfg,
    adapter_functions=adapters.functions,
    api_function=api.api_handler,
    state_machine=orchestration.state_machine,
    queue=orchestration.queue,
    dlq=orchestration.dlq,
    audit_table=data.audit_table,
    ttl_function=orchestration.ttl_function,
)

for stack in app.node.children:
    if isinstance(stack, cdk.Stack):
        for key, value in tags.items():
            cdk.Tags.of(stack).add(key, value)

app.synth()
