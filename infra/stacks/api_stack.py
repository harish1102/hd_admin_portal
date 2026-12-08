"""API Gateway HTTP API with an Entra JWT authorizer.

The authorizer validates issuer, audience, signature and expiry against Entra
before the handler runs, so an unauthenticated request never reaches any code we
wrote.

One deliberate detail: CORS for http://localhost:5173 is behind a context flag
that is true only in the dev block of cdk.json. Structurally impossible in prod,
rather than a comment asking someone to remember.
"""

from __future__ import annotations

import aws_cdk as cdk
from aws_cdk import aws_apigatewayv2 as apigw
from aws_cdk import aws_apigatewayv2_authorizers as authorizers
from aws_cdk import aws_apigatewayv2_integrations as integrations
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from aws_cdk import aws_sqs as sqs
from constructs import Construct


class ApiStack(cdk.Stack):
    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        env_name: str,
        cfg: dict,
        queue: sqs.Queue,
        requests_table: dynamodb.Table,
        rate_table: dynamodb.Table,
        **kwargs,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # ------------------------------------------------------------ handlers
        self.api_handler = lambda_.Function(
            self,
            "ApiHandler",
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="handler.lambda_handler",
            code=lambda_.Code.from_asset("../build/api_handler"),
            timeout=cdk.Duration.seconds(15),
            memory_size=512,
            log_retention=logs.RetentionDays.THREE_MONTHS,
            environment={
                "REQUESTS_TABLE": requests_table.table_name,
                "RATE_TABLE": rate_table.table_name,
                "QUEUE_URL": queue.queue_url,
                "RATE_PER_USER_PER_MIN": "20",
                "MAX_TARGETS_PER_REQUEST": "20",
            },
        )
        # Not in a VPC: it never touches a database. Everything that does runs
        # in an adapter.
        requests_table.grant_read_write_data(self.api_handler)
        rate_table.grant_read_write_data(self.api_handler)
        queue.grant_send_messages(self.api_handler)
        if queue.encryption_master_key:
            queue.encryption_master_key.grant_encrypt_decrypt(self.api_handler)

        self.catalogue_handler = lambda_.Function(
            self,
            "CatalogueService",
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="handler.lambda_handler",
            code=lambda_.Code.from_asset("../build/catalogue_service"),
            timeout=cdk.Duration.seconds(10),
            memory_size=256,
        )

        self.status_handler = lambda_.Function(
            self,
            "StatusService",
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="handler.lambda_handler",
            code=lambda_.Code.from_asset("../build/status_service"),
            timeout=cdk.Duration.seconds(10),
            memory_size=256,
            environment={
                "REQUESTS_TABLE": requests_table.table_name,
            },
        )
        requests_table.grant_read_data(self.status_handler)

        # ---------------------------------------------------------- authorizer
        authorizer = authorizers.HttpJwtAuthorizer(
            "EntraAuthorizer",
            jwt_issuer=cfg["entra_issuer"],
            jwt_audience=[cfg["entra_audience"]],
            identity_source=["$request.header.Authorization"],
        )

        allowed_origins = [cfg["web_origin"]] if cfg.get("web_origin") else []
        if cfg.get("allow_localhost_cors"):
            # Dev only. The prod context block sets this false.
            allowed_origins.append("http://localhost:5173")

        self.api = apigw.HttpApi(
            self,
            "HttpApi",
            api_name=f"db-portal-{env_name}",
            cors_preflight=apigw.CorsPreflightOptions(
                allow_origins=allowed_origins or ["https://localhost"],
                allow_methods=[
                    apigw.CorsHttpMethod.GET,
                    apigw.CorsHttpMethod.POST,
                    apigw.CorsHttpMethod.OPTIONS,
                ],
                allow_headers=[
                    "authorization",
                    "content-type",
                    "idempotency-key",
                ],
                max_age=cdk.Duration.hours(1),
            ),
            default_authorizer=authorizer,
        )

        self.api.add_routes(
            path="/requests",
            methods=[apigw.HttpMethod.POST],
            integration=integrations.HttpLambdaIntegration(
                "SubmitRequest", self.api_handler
            ),
        )
        self.api.add_routes(
            path="/requests/{request_id}",
            methods=[apigw.HttpMethod.GET],
            integration=integrations.HttpLambdaIntegration(
                "GetRequest", self.status_handler
            ),
        )
        self.api.add_routes(
            path="/catalogue",
            methods=[apigw.HttpMethod.GET],
            integration=integrations.HttpLambdaIntegration(
                "GetCatalogue", self.catalogue_handler
            ),
        )
        self.api.add_routes(
            path="/accounts",
            methods=[apigw.HttpMethod.GET],
            integration=integrations.HttpLambdaIntegration(
                "ListAccounts", self.status_handler
            ),
        )
        self.api.add_routes(
            path="/audit",
            methods=[apigw.HttpMethod.GET],
            integration=integrations.HttpLambdaIntegration(
                "GetAudit", self.status_handler
            ),
        )

        cdk.CfnOutput(self, "ApiUrl", value=self.api.api_endpoint)
