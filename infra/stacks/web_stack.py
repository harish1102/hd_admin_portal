"""Frontend hosting: private S3 bucket behind CloudFront, with WAF.

The bucket is never public. CloudFront reaches it through Origin Access Control,
and the bucket policy allows only that distribution.
"""

from __future__ import annotations

import aws_cdk as cdk
from aws_cdk import aws_apigatewayv2 as apigw
from aws_cdk import aws_certificatemanager as acm
from aws_cdk import aws_cloudfront as cloudfront
from aws_cdk import aws_cloudfront_origins as origins
from aws_cdk import aws_s3 as s3
from aws_cdk import aws_wafv2 as wafv2
from constructs import Construct


class WebStack(cdk.Stack):
    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        env_name: str,
        cfg: dict,
        api: apigw.HttpApi,
        **kwargs,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)

        bucket = s3.Bucket(
            self,
            "WebBucket",
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            encryption=s3.BucketEncryption.S3_MANAGED,
            enforce_ssl=True,
            versioned=True,
            removal_policy=(
                cdk.RemovalPolicy.RETAIN
                if env_name == "prod"
                else cdk.RemovalPolicy.DESTROY
            ),
            auto_delete_objects=env_name != "prod",
        )

        # CloudFront requires its WAF in us-east-1. Because us-east-1 is also
        # the primary region for this deployment, the WAF lives in this stack
        # directly. If the primary region ever moves, this must be split into a
        # separate us-east-1 stack and referenced cross-region.
        web_acl = wafv2.CfnWebACL(
            self,
            "WebAcl",
            scope="CLOUDFRONT",
            default_action=wafv2.CfnWebACL.DefaultActionProperty(allow={}),
            visibility_config=wafv2.CfnWebACL.VisibilityConfigProperty(
                cloud_watch_metrics_enabled=True,
                metric_name=f"db-portal-{env_name}",
                sampled_requests_enabled=True,
            ),
            rules=[
                wafv2.CfnWebACL.RuleProperty(
                    name="AWSManagedRulesCommonRuleSet",
                    priority=1,
                    statement=wafv2.CfnWebACL.StatementProperty(
                        managed_rule_group_statement=(
                            wafv2.CfnWebACL.ManagedRuleGroupStatementProperty(
                                vendor_name="AWS", name="AWSManagedRulesCommonRuleSet"
                            )
                        )
                    ),
                    override_action=wafv2.CfnWebACL.OverrideActionProperty(none={}),
                    visibility_config=wafv2.CfnWebACL.VisibilityConfigProperty(
                        cloud_watch_metrics_enabled=True,
                        metric_name="common",
                        sampled_requests_enabled=True,
                    ),
                ),
                wafv2.CfnWebACL.RuleProperty(
                    name="RateLimit",
                    priority=2,
                    statement=wafv2.CfnWebACL.StatementProperty(
                        rate_based_statement=(
                            wafv2.CfnWebACL.RateBasedStatementProperty(
                                limit=1000, aggregate_key_type="IP"
                            )
                        )
                    ),
                    action=wafv2.CfnWebACL.RuleActionProperty(block={}),
                    visibility_config=wafv2.CfnWebACL.VisibilityConfigProperty(
                        cloud_watch_metrics_enabled=True,
                        metric_name="rate",
                        sampled_requests_enabled=True,
                    ),
                ),
            ],
        )

        certificate = (
            acm.Certificate.from_certificate_arn(
                self, "Cert", cfg["certificate_arn"]
            )
            if cfg.get("certificate_arn")
            else None
        )

        self.distribution = cloudfront.Distribution(
            self,
            "Distribution",
            default_root_object="index.html",
            default_behavior=cloudfront.BehaviorOptions(
                origin=origins.S3BucketOrigin.with_origin_access_control(bucket),
                viewer_protocol_policy=cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
                cache_policy=cloudfront.CachePolicy.CACHING_OPTIMIZED,
                response_headers_policy=cloudfront.ResponseHeadersPolicy(
                    self,
                    "SecurityHeaders",
                    security_headers_behavior=cloudfront.ResponseSecurityHeadersBehavior(
                        content_security_policy=cloudfront.ResponseHeadersContentSecurityPolicy(
                            # Tight by default. login.microsoftonline.com is
                            # required for the Entra redirect; the API origin
                            # for fetches.
                            content_security_policy=(
                                "default-src 'self'; "
                                "script-src 'self'; "
                                "style-src 'self' 'unsafe-inline'; "
                                "img-src 'self' data:; "
                                f"connect-src 'self' {api.api_endpoint} "
                                "https://login.microsoftonline.com; "
                                "frame-ancestors 'none'; "
                                "form-action 'self' https://login.microsoftonline.com"
                            ),
                            override=True,
                        ),
                        strict_transport_security=cloudfront.ResponseHeadersStrictTransportSecurity(
                            access_control_max_age=cdk.Duration.days(365),
                            include_subdomains=True,
                            override=True,
                        ),
                        content_type_options=cloudfront.ResponseHeadersContentTypeOptions(
                            override=True
                        ),
                        frame_options=cloudfront.ResponseHeadersFrameOptions(
                            frame_option=cloudfront.HeadersFrameOption.DENY,
                            override=True,
                        ),
                        referrer_policy=cloudfront.ResponseHeadersReferrerPolicy(
                            referrer_policy=cloudfront.HeadersReferrerPolicy.SAME_ORIGIN,
                            override=True,
                        ),
                    ),
                ),
            ),
            # A single-page app: unknown paths must return index.html, not 403.
            error_responses=[
                cloudfront.ErrorResponse(
                    http_status=403,
                    response_http_status=200,
                    response_page_path="/index.html",
                    ttl=cdk.Duration.minutes(5),
                ),
                cloudfront.ErrorResponse(
                    http_status=404,
                    response_http_status=200,
                    response_page_path="/index.html",
                    ttl=cdk.Duration.minutes(5),
                ),
            ],
            web_acl_id=web_acl.attr_arn,
            certificate=certificate,
            domain_names=[cfg["web_domain"]] if cfg.get("web_domain") else None,
            minimum_protocol_version=cloudfront.SecurityPolicyProtocol.TLS_V1_2_2021,
            enable_logging=True,
            log_includes_cookies=False,
        )

        self.bucket = bucket

        cdk.CfnOutput(self, "WebBucketName", value=bucket.bucket_name)
        cdk.CfnOutput(
            self, "DistributionDomain", value=self.distribution.distribution_domain_name
        )
        cdk.CfnOutput(
            self, "DistributionId", value=self.distribution.distribution_id
        )
