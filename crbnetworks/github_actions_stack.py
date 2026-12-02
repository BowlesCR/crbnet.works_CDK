from aws_cdk import (
    CfnOutput,
    Duration,
    Stack,
    aws_iam as iam,
)
from constructs import Construct

GITHUB_OIDC_URL = "https://token.actions.githubusercontent.com"


class GitHubActionsStack(Stack):
    """GitHub Actions OIDC provider and the role CI uses to run `cdk deploy`/`cdk diff`.

    Deployed by hand only (CI deploys the site stacks by name), so CI can't widen its own trust policy.
    """

    def __init__(self, scope: Construct, construct_id: str, repo: str, environment: str, role_name: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        provider = iam.OidcProviderNative(
            self,
            "github_oidc",
            url=GITHUB_OIDC_URL,
            client_ids=["sts.amazonaws.com"],
        )

        role = iam.Role(
            self,
            "github_actions_role",
            role_name=role_name,
            description=f"GitHub Actions ({repo}, environment {environment}) runs CDK",
            max_session_duration=Duration.hours(1),
            assumed_by=iam.WebIdentityPrincipal(
                provider.oidc_provider_arn,
                conditions={
                    "StringEquals": {
                        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                        "token.actions.githubusercontent.com:sub": f"repo:{repo}:environment:{environment}",
                    },
                },
            ),
        )

        # The CDK CLI does its work by assuming the bootstrap roles; this role needs nothing else.
        role.add_to_policy(
            iam.PolicyStatement(
                actions=["sts:AssumeRole"],
                resources=[f"arn:{self.partition}:iam::{self.account}:role/cdk-hnb659fds-*-role-{self.account}-*"],
            )
        )

        CfnOutput(self, "RoleArn", value=role.role_arn)
