"""Orchestration: SQS, the Step Functions state machine, and the TTL sweep.

The state machine is where the "one person, fifteen targets" reality is handled.
A Map state fans out one branch per target, and each branch records its own
result and its own audit row.

Two retry rules that matter:

  * Retry `failed` only, with backoff. Those are unreachable targets and
    timeouts, where a retry can legitimately succeed.
  * NEVER retry `refused`. A refusal means a guardrail fired. Replaying it
    changes nothing and fills the audit log with what looks like an attack.

A Map branch that fails does not abort the others. A request across 15 targets
returning "14 succeeded, 1 failed" is the correct answer, not an error.
"""

from __future__ import annotations

import json

import aws_cdk as cdk
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_events as events
from aws_cdk import aws_events_targets as events_targets
from aws_cdk import aws_iam as iam
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from aws_cdk import aws_sns as sns
from aws_cdk import aws_sqs as sqs
from aws_cdk import aws_stepfunctions as sfn
from aws_cdk import aws_stepfunctions_tasks as tasks
from constructs import Construct


class OrchestrationStack(cdk.Stack):
    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        env_name: str,
        cfg: dict,
        adapter_functions: dict[str, lambda_.Function],
        audit_function: lambda_.Function,
        requests_table: dynamodb.Table,
        grants_table: dynamodb.Table,
        **kwargs,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # ------------------------------------------------------------- queue
        self.dlq = sqs.Queue(
            self,
            "RequestsDlq",
            retention_period=cdk.Duration.days(14),
            enforce_ssl=True,
        )
        self.queue = sqs.Queue(
            self,
            "Requests",
            visibility_timeout=cdk.Duration.minutes(5),
            enforce_ssl=True,
            # Passwords transit this queue, so encryption is managed with a KMS
            # key rather than SQS-owned encryption.
            encryption=sqs.QueueEncryption.KMS_MANAGED,
            dead_letter_queue=sqs.DeadLetterQueue(
                max_receive_count=3, queue=self.dlq
            ),
        )

        self.notifications = sns.Topic(
            self, "Notifications", display_name="DB portal notifications"
        )

        # --------------------------------------------------- per-target branch
        # A Choice routes each target to its platform's adapter. Explicit, so an
        # unknown platform fails loudly instead of being silently skipped.
        route = sfn.Choice(self, "RouteToPlatform")

        audit_task = tasks.LambdaInvoke(
            self,
            "WriteAudit",
            lambda_function=audit_function,
            payload=sfn.TaskInput.from_object(
                {
                    "action.$": "$.action_label",
                    "account.$": "$.account",
                    "target_id.$": "$.target_id",
                    "environment.$": "$.environment",
                    "platform.$": "$.platform",
                    "before.$": "$.result.before",
                    "after.$": "$.result.after",
                    "outcome.$": "$.result.outcome",
                    "detail.$": "$.result.message",
                    "requested_by.$": "$.requested_by",
                    "correlation_id.$": "$.correlation_id",
                    "request_id.$": "$.request_id",
                }
            ),
            result_path="$.audit",
            payload_response_only=True,
        )

        for platform, function in adapter_functions.items():
            invoke = tasks.LambdaInvoke(
                self,
                f"Invoke{_pascal(platform)}",
                lambda_function=function,
                payload=sfn.TaskInput.from_object(
                    {
                        "operation.$": "$.operation",
                        "account.$": "$.account",
                        "target_id.$": "$.target_id",
                        "environment.$": "$.environment",
                        "catalogue_role.$": "$.catalogue_role",
                        "password.$": "$.password",
                        "must_change.$": "$.must_change",
                        "idempotency_key.$": "$.idempotency_key",
                        "correlation_id.$": "$.correlation_id",
                        "requested_by.$": "$.requested_by",
                    }
                ),
                result_path="$.result",
                payload_response_only=True,
            )

            # Retries cover transport-level problems only. A business refusal
            # comes back as a normal 200 response with outcome=refused and is
            # never retried.
            invoke.add_retry(
                errors=[
                    "Lambda.ServiceException",
                    "Lambda.AWSLambdaException",
                    "Lambda.SdkClientException",
                    "Lambda.TooManyRequestsException",
                ],
                interval=cdk.Duration.seconds(2),
                max_attempts=3,
                backoff_rate=2.0,
            )
            # An unexpected crash must still produce an audit row. Silence is
            # the one outcome the design does not allow.
            invoke.add_catch(
                audit_task,
                errors=["States.ALL"],
                result_path="$.result",
            )

            route.when(
                sfn.Condition.string_equals("$.platform", platform),
                invoke.next(audit_task),
            )

        route.otherwise(
            sfn.Fail(
                self,
                "UnknownPlatform",
                error="UnknownPlatform",
                cause="No adapter is configured for this platform",
            )
        )

        # ------------------------------------------------------------- the map
        fan_out = sfn.Map(
            self,
            "PerTarget",
            items_path="$.targets",
            # Bounded: 15 targets at once is fine, but a bulk request should not
            # open 20 database connections simultaneously.
            max_concurrency=5,
            parameters={
                "target_id.$": "$$.Map.Item.Value.target_id",
                "platform.$": "$$.Map.Item.Value.platform",
                "environment.$": "$$.Map.Item.Value.environment",
                "operation.$": "$.operation",
                "account.$": "$.account",
                "catalogue_role.$": "$.catalogue_role",
                "password.$": "$.password",
                "must_change.$": "$.must_change",
                "idempotency_key.$": "$.idempotency_key",
                "correlation_id.$": "$.correlation_id",
                "request_id.$": "$.request_id",
                "requested_by.$": "$.requested_by",
                "action_label.$": "$.action_label",
            },
            result_path="$.results",
        )
        fan_out.iterator(route)
        # One branch failing must not abort the rest. Partial success is the
        # expected outcome, not an error condition.
        fan_out.add_catch(
            sfn.Pass(self, "PartialFailure", result_path="$.map_error"),
            errors=["States.ALL"],
            result_path="$.map_error",
        )

        record = tasks.DynamoUpdateItem(
            self,
            "RecordResults",
            table=requests_table,
            key={
                "request_id": tasks.DynamoAttributeValue.from_string(
                    sfn.JsonPath.string_at("$.request_id")
                )
            },
            update_expression="SET #s = :complete, results = :results",
            expression_attribute_names={"#s": "status"},
            expression_attribute_values={
                ":complete": tasks.DynamoAttributeValue.from_string("complete"),
                ":results": tasks.DynamoAttributeValue.from_string(
                    sfn.JsonPath.json_to_string(sfn.JsonPath.object_at("$.results"))
                ),
            },
            result_path=sfn.JsonPath.DISCARD,
        )

        notify = tasks.SnsPublish(
            self,
            "NotifyOwners",
            topic=self.notifications,
            subject=sfn.JsonPath.format(
                "DB portal: {} on {}",
                sfn.JsonPath.string_at("$.operation"),
                sfn.JsonPath.string_at("$.account"),
            ),
            message=sfn.TaskInput.from_json_path_at("$"),
            result_path=sfn.JsonPath.DISCARD,
        )

        definition = fan_out.next(record).next(notify)

        self.state_machine = sfn.StateMachine(
            self,
            "RequestProcessor",
            definition_body=sfn.DefinitionBody.from_chainable(definition),
            timeout=cdk.Duration.minutes(15),
            tracing_enabled=True,
            logs=sfn.LogOptions(
                destination=logs.LogGroup(
                    self,
                    "StateMachineLogs",
                    retention=logs.RetentionDays.THREE_MONTHS,
                ),
                level=sfn.LogLevel.ALL,
                # The payload carries a password on a reset, so execution data
                # is deliberately excluded from the log.
                include_execution_data=False,
            ),
        )

        # ----------------------------------------------------- queue consumer
        self.starter = lambda_.Function(
            self,
            "QueueStarter",
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="handler.lambda_handler",
            code=lambda_.Code.from_asset("../build/queue_starter"),
            timeout=cdk.Duration.seconds(30),
            environment={"STATE_MACHINE_ARN": self.state_machine.state_machine_arn},
        )
        self.state_machine.grant_start_execution(self.starter)
        self.starter.add_event_source(
            __import__(
                "aws_cdk.aws_lambda_event_sources", fromlist=["SqsEventSource"]
            ).SqsEventSource(self.queue, batch_size=1)
        )
        self.queue.grant_consume_messages(self.starter)

        # ------------------------------------------------------------- TTL
        self.ttl_function = lambda_.Function(
            self,
            "TtlExpiry",
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="handler.lambda_handler",
            code=lambda_.Code.from_asset("../build/ttl_expiry"),
            timeout=cdk.Duration.minutes(5),
            environment={
                "GRANTS_TABLE": grants_table.table_name,
                "AUDIT_FUNCTION": audit_function.function_name,
                "ADAPTER_FUNCTION_MAP": json.dumps(
                    {p: f.function_name for p, f in adapter_functions.items()}
                ),
            },
        )
        grants_table.grant_read_write_data(self.ttl_function)
        audit_function.grant_invoke(self.ttl_function)
        for function in adapter_functions.values():
            function.grant_invoke(self.ttl_function)

        # Hourly. With no approval gate on prod grants, auto-expiry is a primary
        # control, so this schedule is not optional.
        events.Rule(
            self,
            "TtlSchedule",
            schedule=events.Schedule.rate(cdk.Duration.hours(1)),
            targets=[events_targets.LambdaFunction(self.ttl_function)],
        )

        requests_table.grant_read_write_data(self.state_machine)
        audit_function.grant_invoke(self.state_machine)
        for function in adapter_functions.values():
            function.grant_invoke(self.state_machine)

        self.state_machine.add_to_role_policy(
            iam.PolicyStatement(
                actions=["sns:Publish"], resources=[self.notifications.topic_arn]
            )
        )

        cdk.CfnOutput(
            self, "StateMachineArn", value=self.state_machine.state_machine_arn
        )
        cdk.CfnOutput(self, "QueueUrl", value=self.queue.queue_url)


def _pascal(value: str) -> str:
    return "".join(p.capitalize() for p in value.replace("_", "-").split("-"))
