"""Alarms and dashboard.

Three alarms here are not obvious and matter more than the usual error-rate
ones:

  1. SilentAuditFailure - operations succeeding while zero audit rows are
     written. That combination means the audit path has broken, and it is the
     one failure nobody notices because the portal still appears to work.

  2. AuthorizationFailureSpike - a burst of 403s is what misuse of the portal
     looks like from the outside.

  3. TtlSweepFailure - with no approval gate on production grants, auto-expiry
     is a primary control. If the sweep stops, grants accumulate silently.
"""

from __future__ import annotations

import aws_cdk as cdk
from aws_cdk import aws_cloudwatch as cloudwatch
from aws_cdk import aws_cloudwatch_actions as cw_actions
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_sns as sns
from aws_cdk import aws_sns_subscriptions as subscriptions
from aws_cdk import aws_sqs as sqs
from aws_cdk import aws_stepfunctions as sfn
from constructs import Construct


class ObservabilityStack(cdk.Stack):
    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        env_name: str,
        cfg: dict,
        adapter_functions: dict[str, lambda_.Function],
        api_function: lambda_.Function,
        state_machine: sfn.StateMachine,
        queue: sqs.Queue,
        dlq: sqs.Queue,
        audit_table: dynamodb.Table,
        ttl_function: lambda_.Function,
        **kwargs,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)

        topic = sns.Topic(self, "Alarms", display_name=f"db-portal {env_name} alarms")
        if cfg.get("alarm_email"):
            topic.add_subscription(
                subscriptions.EmailSubscription(cfg["alarm_email"])
            )
        action = cw_actions.SnsAction(topic)

        def alarm(
            name: str,
            metric: cloudwatch.IMetric,
            threshold: float,
            *,
            evaluation_periods: int = 1,
            description: str = "",
            comparison: cloudwatch.ComparisonOperator = (
                cloudwatch.ComparisonOperator.GREATER_THAN_THRESHOLD
            ),
            treat_missing: cloudwatch.TreatMissingData = (
                cloudwatch.TreatMissingData.NOT_BREACHING
            ),
        ) -> cloudwatch.Alarm:
            a = cloudwatch.Alarm(
                self,
                name,
                metric=metric,
                threshold=threshold,
                evaluation_periods=evaluation_periods,
                alarm_description=description,
                comparison_operator=comparison,
                treat_missing_data=treat_missing,
            )
            a.add_alarm_action(action)
            return a

        # --------------------------------------------------- dead letter queue
        alarm(
            "DlqNotEmpty",
            dlq.metric_approximate_number_of_messages_visible(
                period=cdk.Duration.minutes(5), statistic="Maximum"
            ),
            0,
            description="A request could not be processed after 3 attempts.",
        )

        # ----------------------------------------------------- state machine
        alarm(
            "StateMachineFailures",
            state_machine.metric_failed(period=cdk.Duration.minutes(5)),
            0,
            description="A request workflow failed outright.",
        )

        # --------------------------------------------------------- adapters
        for platform, function in adapter_functions.items():
            alarm(
                f"AdapterErrors{_pascal(platform)}",
                function.metric_errors(period=cdk.Duration.minutes(5)),
                2,
                description=f"{platform} adapter is raising unhandled errors.",
            )
            alarm(
                f"AdapterThrottles{_pascal(platform)}",
                function.metric_throttles(period=cdk.Duration.minutes(5)),
                0,
                description=(
                    f"{platform} adapter is hitting its reserved concurrency."
                ),
            )
            alarm(
                f"AdapterLatency{_pascal(platform)}",
                function.metric_duration(
                    period=cdk.Duration.minutes(5), statistic="p99"
                ),
                20_000,
                description=f"{platform} adapter p99 latency above 20s.",
            )

        # ------------------------------------------- authorization failures
        api_403 = cloudwatch.Metric(
            namespace="AWS/ApiGateway",
            metric_name="4xx",
            dimensions_map={"ApiId": cfg.get("api_id", "unknown")},
            period=cdk.Duration.minutes(5),
            statistic="Sum",
        )
        alarm(
            "AuthorizationFailureSpike",
            api_403,
            20,
            description=(
                "A burst of rejected requests. This is what misuse of the "
                "portal looks like from outside."
            ),
        )

        # ------------------------------------------------- silent audit loss
        # The alarm nobody writes and everybody needs. Operations completing
        # while nothing is written to the audit table means the audit path has
        # broken, and the portal still looks healthy.
        audit_writes = audit_table.metric_consumed_write_capacity_units(
            period=cdk.Duration.hours(1), statistic="Sum"
        )
        executions = state_machine.metric_succeeded(
            period=cdk.Duration.hours(1), statistic="Sum"
        )
        silent = cloudwatch.MathExpression(
            expression="IF(execs > 0 AND writes < 1, 1, 0)",
            using_metrics={"execs": executions, "writes": audit_writes},
            period=cdk.Duration.hours(1),
            label="operations succeeding with no audit writes",
        )
        alarm(
            "SilentAuditFailure",
            silent,
            0,
            description=(
                "Operations are succeeding but nothing is reaching the audit "
                "table. Treat as an incident: the portal is acting without a "
                "record."
            ),
        )

        # ------------------------------------------------------- TTL sweep
        alarm(
            "TtlSweepFailure",
            ttl_function.metric_errors(period=cdk.Duration.hours(1)),
            0,
            evaluation_periods=2,
            description=(
                "Grant expiry has stopped. With no approval gate on production "
                "grants, this is a primary control."
            ),
        )
        alarm(
            "TtlSweepNotRunning",
            ttl_function.metric_invocations(period=cdk.Duration.hours(3)),
            1,
            comparison=cloudwatch.ComparisonOperator.LESS_THAN_THRESHOLD,
            treat_missing=cloudwatch.TreatMissingData.BREACHING,
            description="The hourly grant-expiry sweep has not run for 3 hours.",
        )

        # --------------------------------------------------------- dashboard
        dashboard = cloudwatch.Dashboard(
            self, "Dashboard", dashboard_name=f"db-portal-{env_name}"
        )
        dashboard.add_widgets(
            cloudwatch.GraphWidget(
                title="Requests and outcomes",
                left=[
                    state_machine.metric_started(),
                    state_machine.metric_succeeded(),
                    state_machine.metric_failed(),
                ],
                width=12,
            ),
            cloudwatch.GraphWidget(
                title="Adapter p99 latency",
                left=[
                    f.metric_duration(statistic="p99")
                    for f in adapter_functions.values()
                ],
                width=12,
            ),
        )
        dashboard.add_widgets(
            cloudwatch.GraphWidget(
                title="API", left=[api_function.metric_invocations(), api_function.metric_errors()], width=8
            ),
            cloudwatch.GraphWidget(
                title="Queue depth",
                left=[
                    queue.metric_approximate_number_of_messages_visible(),
                    dlq.metric_approximate_number_of_messages_visible(),
                ],
                width=8,
            ),
            cloudwatch.GraphWidget(
                title="Audit writes",
                left=[audit_table.metric_consumed_write_capacity_units()],
                width=8,
            ),
        )

        cdk.CfnOutput(self, "AlarmTopicArn", value=topic.topic_arn)


def _pascal(value: str) -> str:
    return "".join(p.capitalize() for p in value.replace("_", "-").split("-"))
