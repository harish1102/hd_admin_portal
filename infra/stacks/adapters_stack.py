"""The five adapter Lambdas, one per database platform.

The IAM here is the whole point. Each function gets a separate role that can
reach exactly one platform:

  Oracle, SQL Server   secretsmanager:GetSecretValue on ITS OWN secret ARN
  Aurora PG / MySQL    rds-db:connect on ONE dbuser resource
  Redshift             redshift-serverless:GetCredentials on ONE workgroup

No wildcards, no rds:*, no shared role. If the Redshift adapter were ever
compromised it still could not read the Oracle secret.

Reserved concurrency is set per function so one platform's outage cannot consume
account concurrency and take the other four down with it.
"""

from __future__ import annotations

import aws_cdk as cdk
from aws_cdk import aws_ec2 as ec2
from aws_cdk import aws_iam as iam
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_secretsmanager as secretsmanager
from constructs import Construct

PLATFORMS = [
    "oracle",
    "mssql",
    "aurora-postgresql",
    "aurora-mysql",
    "redshift",
]

# Oracle and SQL Server handshakes are slow, so these carry more headroom.
TIMEOUTS = {
    "oracle": 45,
    "mssql": 45,
    "aurora-postgresql": 30,
    "aurora-mysql": 30,
    "redshift": 60,  # Serverless may need to resume
}


class AdaptersStack(cdk.Stack):
    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        env_name: str,
        cfg: dict,
        vpc: ec2.IVpc,
        security_groups: dict[str, ec2.SecurityGroup],
        **kwargs,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # RDS CA bundle, mounted at /opt/rds-ca-bundle.pem. Aurora connections
        # use sslmode=verify-full against it; 'require' would encrypt without
        # authenticating the server.
        ca_layer = lambda_.LayerVersion(
            self,
            "RdsCaBundle",
            code=lambda_.Code.from_asset("../build/layers/rds-ca"),
            compatible_runtimes=[lambda_.Runtime.PYTHON_3_12],
            description="RDS CA bundle for TLS verification",
        )

        self.functions: dict[str, lambda_.Function] = {}

        for platform in PLATFORMS:
            target = cfg["targets"][platform]
            name = _pascal(platform)

            role = iam.Role(
                self,
                f"Role{name}",
                assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"),
                description=f"db-portal {env_name} adapter: {platform}",
                managed_policies=[
                    iam.ManagedPolicy.from_aws_managed_policy_name(
                        "service-role/AWSLambdaVPCAccessExecutionRole"
                    )
                ],
            )

            environment = {
                "TARGET_ID": f"{_short(platform)}-{env_name}-01",
                "LOG_LEVEL": "INFO",
                "DB_HOST": target["host"],
                "DB_PORT": str(target["port"]),
                "DB_CONNECT_TIMEOUT": "5",
                "DB_QUERY_TIMEOUT": "15",
            }

            # ------------------------------------------------ credentials
            if platform in ("oracle", "mssql"):
                secret = secretsmanager.Secret.from_secret_name_v2(
                    self, f"Secret{name}", target["secret_name"]
                )
                # Scoped to this one secret. Not secretsmanager:* and not a
                # wildcard ARN.
                secret.grant_read(role)
                environment["DB_SECRET_ARN"] = secret.secret_arn
                if platform == "oracle":
                    environment["DB_SERVICE_NAME"] = target["service_name"]
                else:
                    environment["DB_NAME"] = target["db_name"]

            elif platform in ("aurora-postgresql", "aurora-mysql"):
                environment["DB_USER"] = target["db_user"]
                environment["DB_NAME"] = target["db_name"]
                environment["DB_SSLROOTCERT"] = "/opt/rds-ca-bundle.pem"
                if platform == "aurora-postgresql":
                    environment["TEMP_PASSWORD_VALID_HOURS"] = "24"
                # One dbuser resource. This cannot be used to connect as the
                # master user or as any other account.
                role.add_to_policy(
                    iam.PolicyStatement(
                        actions=["rds-db:connect"],
                        resources=[
                            f"arn:aws:rds-db:{self.region}:{self.account}:dbuser:"
                            f"{target['db_resource_id']}/{target['db_user']}"
                        ],
                    )
                )

            else:  # redshift
                environment["DB_NAME"] = target["db_name"]
                environment["REDSHIFT_WORKGROUP"] = target["workgroup"]
                role.add_to_policy(
                    iam.PolicyStatement(
                        actions=["redshift-serverless:GetCredentials"],
                        resources=[
                            f"arn:aws:redshift-serverless:{self.region}:"
                            f"{self.account}:workgroup/{target['workgroup']}"
                        ],
                    )
                )

            function = lambda_.Function(
                self,
                f"Adapter{name}",
                function_name=f"db-portal-{env_name}-adapter-{platform}",
                runtime=lambda_.Runtime.PYTHON_3_12,
                handler="handler.lambda_handler",
                code=lambda_.Code.from_asset(
                    f"../build/adapters/{platform.replace('-', '_')}"
                ),
                role=role,
                vpc=vpc,
                vpc_subnets=ec2.SubnetSelection(subnets=vpc.private_subnets),
                security_groups=[security_groups[platform]],
                layers=[ca_layer],
                timeout=cdk.Duration.seconds(TIMEOUTS[platform]),
                memory_size=512,
                environment=environment,
                # Caps the blast radius of a runaway loop and stops one
                # platform exhausting account concurrency.
                reserved_concurrent_executions=5,
                retry_attempts=0,  # the state machine owns retry policy
            )

            self.functions[platform] = function
            cdk.CfnOutput(
                self, f"Adapter{name}Arn", value=function.function_arn
            )


def _pascal(value: str) -> str:
    return "".join(p.capitalize() for p in value.replace("_", "-").split("-"))


def _short(platform: str) -> str:
    return {
        "oracle": "ora",
        "mssql": "mssql",
        "aurora-postgresql": "apg",
        "aurora-mysql": "amysql",
        "redshift": "rs",
    }[platform]
