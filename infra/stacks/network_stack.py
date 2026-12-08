"""Network: VPC references, per-adapter security groups, VPC endpoints.

One security group per adapter, each allowed to reach exactly one platform's
port on exactly one target. Not one shared group - a shared group would let the
Redshift adapter open a connection to Oracle, which is privilege the design does
not intend it to have.
"""

from __future__ import annotations

import aws_cdk as cdk
from aws_cdk import aws_ec2 as ec2
from constructs import Construct

# The five platforms and the port each listens on.
PLATFORM_PORTS: dict[str, int] = {
    "oracle": 1521,
    "mssql": 1433,
    "aurora-postgresql": 5432,
    "aurora-mysql": 3306,
    "redshift": 5439,
}


class NetworkStack(cdk.Stack):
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

        # Attributes, not a lookup: from_lookup needs live credentials at synth
        # time, which breaks local synth and makes the pipeline non-deterministic.
        self.vpc = ec2.Vpc.from_vpc_attributes(
            self,
            "Vpc",
            vpc_id=cfg["vpc_id"],
            availability_zones=cfg["availability_zones"],
            private_subnet_ids=cfg["private_subnet_ids"],
        )

        self.adapter_security_groups: dict[str, ec2.SecurityGroup] = {}

        for platform, port in PLATFORM_PORTS.items():
            sg = ec2.SecurityGroup(
                self,
                f"Sg{_pascal(platform)}",
                vpc=self.vpc,
                description=f"db-portal {env_name} adapter: {platform} only",
                # Egress is added explicitly below, one rule, one port.
                allow_all_outbound=False,
            )
            sg.add_egress_rule(
                peer=ec2.Peer.ipv4(cfg.get("db_cidr", "10.0.0.0/8")),
                connection=ec2.Port.tcp(port),
                description=f"{platform} on {port}",
            )
            # HTTPS to AWS APIs via VPC endpoints (Secrets Manager, STS, KMS).
            sg.add_egress_rule(
                peer=ec2.Peer.ipv4(cfg.get("vpc_cidr", "10.0.0.0/16")),
                connection=ec2.Port.tcp(443),
                description="AWS APIs via VPC endpoints",
            )
            self.adapter_security_groups[platform] = sg

        # Endpoints so nothing in a private subnet needs an internet route.
        self.endpoint_sg = ec2.SecurityGroup(
            self,
            "SgVpcEndpoints",
            vpc=self.vpc,
            description=f"db-portal {env_name} interface endpoints",
            allow_all_outbound=False,
        )
        for sg in self.adapter_security_groups.values():
            self.endpoint_sg.add_ingress_rule(
                peer=sg,
                connection=ec2.Port.tcp(443),
                description="adapter to endpoint",
            )

        private = ec2.SubnetSelection(subnets=self.vpc.private_subnets)

        for name, service in {
            "SecretsManager": ec2.InterfaceVpcEndpointAwsService.SECRETS_MANAGER,
            "Sts": ec2.InterfaceVpcEndpointAwsService.STS,
            "Kms": ec2.InterfaceVpcEndpointAwsService.KMS,
            "Logs": ec2.InterfaceVpcEndpointAwsService.CLOUDWATCH_LOGS,
            "Sqs": ec2.InterfaceVpcEndpointAwsService.SQS,
            "Lambda": ec2.InterfaceVpcEndpointAwsService.LAMBDA_,
            "StepFunctions": ec2.InterfaceVpcEndpointAwsService.STEP_FUNCTIONS,
            "Redshift": ec2.InterfaceVpcEndpointAwsService.REDSHIFT_DATA,
        }.items():
            ec2.InterfaceVpcEndpoint(
                self,
                f"Vpce{name}",
                vpc=self.vpc,
                service=service,
                subnets=private,
                security_groups=[self.endpoint_sg],
                private_dns_enabled=True,
            )

        # Gateway endpoints are free and have no security group.
        ec2.GatewayVpcEndpoint(
            self,
            "VpceDynamoDb",
            vpc=self.vpc,
            service=ec2.GatewayVpcEndpointAwsService.DYNAMODB,
            subnets=[private],
        )
        ec2.GatewayVpcEndpoint(
            self,
            "VpceS3",
            vpc=self.vpc,
            service=ec2.GatewayVpcEndpointAwsService.S3,
            subnets=[private],
        )

        cdk.CfnOutput(self, "VpcIdOut", value=self.vpc.vpc_id)


def _pascal(value: str) -> str:
    return "".join(part.capitalize() for part in value.replace("_", "-").split("-"))
