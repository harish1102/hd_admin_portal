"""Data and audit.

The audit design is the part worth reading. Rows go to DynamoDB for a queryable
window, then a stream exports them to S3 with Object Lock in compliance mode.

Two deliberate consequences:

  * The audit writer holds PutItem and nothing else - no UpdateItem, no
    DeleteItem. An audit row cannot be amended by the thing that wrote it.
  * The S3 bucket grants s3:PutObject only. Nothing in this application can
    delete an audit object, and in compliance mode neither can an administrator
    until the retention period expires.
"""

from __future__ import annotations

import aws_cdk as cdk
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_iam as iam
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_lambda_event_sources as sources
from aws_cdk import aws_logs as logs
from aws_cdk import aws_s3 as s3
from constructs import Construct


class DataStack(cdk.Stack):
    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        env_name: str,
        cfg: dict,
        **kwargs,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)

        is_prod = env_name == "prod"
        removal = (
            cdk.RemovalPolicy.RETAIN if is_prod else cdk.RemovalPolicy.DESTROY
        )

        # ------------------------------------------------------------ tables
        self.requests_table = dynamodb.Table(
            self,
            "Requests",
            partition_key=dynamodb.Attribute(
                name="request_id", type=dynamodb.AttributeType.STRING
            ),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            point_in_time_recovery=True,
            encryption=dynamodb.TableEncryption.AWS_MANAGED,
            removal_policy=removal,
        )
        # Lets the API return the original result for a replayed request
        # instead of re-applying it.
        self.requests_table.add_global_secondary_index(
            index_name="idempotency-index",
            partition_key=dynamodb.Attribute(
                name="idempotency_key", type=dynamodb.AttributeType.STRING
            ),
        )

        self.audit_table = dynamodb.Table(
            self,
            "Audit",
            partition_key=dynamodb.Attribute(
                name="day", type=dynamodb.AttributeType.STRING
            ),
            sort_key=dynamodb.Attribute(
                name="at", type=dynamodb.AttributeType.STRING
            ),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            point_in_time_recovery=True,
            encryption=dynamodb.TableEncryption.AWS_MANAGED,
            # Expiry applies to the queryable copy only. The S3 copy is the
            # record of truth and is not affected.
            time_to_live_attribute="expires_at",
            stream=dynamodb.StreamViewType.NEW_IMAGE,
            removal_policy=cdk.RemovalPolicy.RETAIN,
        )
        self.audit_table.add_global_secondary_index(
            index_name="account-index",
            partition_key=dynamodb.Attribute(
                name="account", type=dynamodb.AttributeType.STRING
            ),
            sort_key=dynamodb.Attribute(
                name="at", type=dynamodb.AttributeType.STRING
            ),
        )

        self.grants_table = dynamodb.Table(
            self,
            "Grants",
            partition_key=dynamodb.Attribute(
                name="grant_id", type=dynamodb.AttributeType.STRING
            ),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            point_in_time_recovery=True,
            removal_policy=removal,
        )
        # Drives the hourly TTL sweep: active grants whose expiry has passed.
        self.grants_table.add_global_secondary_index(
            index_name="status-expiry-index",
            partition_key=dynamodb.Attribute(
                name="status", type=dynamodb.AttributeType.STRING
            ),
            sort_key=dynamodb.Attribute(
                name="expires_at", type=dynamodb.AttributeType.NUMBER
            ),
        )

        self.rate_table = dynamodb.Table(
            self,
            "RateLimit",
            partition_key=dynamodb.Attribute(
                name="pk", type=dynamodb.AttributeType.STRING
            ),
            sort_key=dynamodb.Attribute(
                name="sk", type=dynamodb.AttributeType.STRING
            ),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            time_to_live_attribute="expires_at",
            removal_policy=cdk.RemovalPolicy.DESTROY,
        )

        # ------------------------------------------------- immutable audit log
        self.audit_bucket = s3.Bucket(
            self,
            "AuditArchive",
            # Compliance mode: no one, including the account root, can shorten
            # or remove the retention on an object once written.
            object_lock_enabled=True,
            object_lock_default_retention=s3.ObjectLockRetention.compliance(
                duration=cdk.Duration.days(365 * int(cfg["audit_object_lock_years"]))
            ),
            versioned=True,
            encryption=s3.BucketEncryption.S3_MANAGED,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            enforce_ssl=True,
            removal_policy=cdk.RemovalPolicy.RETAIN,
            lifecycle_rules=[
                s3.LifecycleRule(
                    id="to-glacier",
                    transitions=[
                        s3.Transition(
                            storage_class=s3.StorageClass.GLACIER_INSTANT_RETRIEVAL,
                            transition_after=cdk.Duration.days(90),
                        )
                    ],
                )
            ],
        )

        # ------------------------------------------------------------ writers
        self.audit_writer = lambda_.Function(
            self,
            "AuditWriter",
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="handler.lambda_handler",
            code=lambda_.Code.from_asset("../build/audit_writer"),
            timeout=cdk.Duration.seconds(15),
            memory_size=256,
            log_retention=logs.RetentionDays.of(f"{cfg['log_retention_days']}_DAYS")
            if cfg["log_retention_days"] in (30, 90, 365)
            else logs.RetentionDays.THREE_MONTHS,
            environment={
                "AUDIT_TABLE": self.audit_table.table_name,
                "AUDIT_QUERY_RETENTION_DAYS": "90",
            },
        )
        # PutItem only. Not grant_read_write_data: the writer must not be able
        # to amend or delete what it has written.
        self.audit_table.grant(self.audit_writer, "dynamodb:PutItem")

        self.audit_exporter = lambda_.Function(
            self,
            "AuditExporter",
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="handler.lambda_handler",
            code=lambda_.Code.from_asset("../build/audit_exporter"),
            timeout=cdk.Duration.minutes(1),
            memory_size=256,
            environment={"AUDIT_BUCKET": self.audit_bucket.bucket_name},
        )
        self.audit_exporter.add_event_source(
            sources.DynamoEventSource(
                self.audit_table,
                starting_position=lambda_.StartingPosition.TRIM_HORIZON,
                batch_size=25,
                retry_attempts=5,
                # A failed export must not silently drop audit rows.
                bisect_batch_on_error=True,
            )
        )
        # PutObject only. No DeleteObject, no PutObjectRetention.
        self.audit_exporter.add_to_role_policy(
            iam.PolicyStatement(
                actions=["s3:PutObject"],
                resources=[self.audit_bucket.arn_for_objects("*")],
            )
        )

        cdk.CfnOutput(self, "AuditBucketName", value=self.audit_bucket.bucket_name)
        cdk.CfnOutput(self, "AuditTableName", value=self.audit_table.table_name)
