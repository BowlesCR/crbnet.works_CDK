import aws_cdk as cdk
import pytest
from aws_cdk.assertions import Template

from crbnetworks.github_actions_stack import GitHubActionsStack

ACCOUNT = "123456789012"


@pytest.fixture(scope="module")
def template() -> Template:
    app = cdk.App()
    stack = GitHubActionsStack(
        app,
        "GitHubActionsStack",
        env=cdk.Environment(account=ACCOUNT, region="us-east-2"),
        repo="BowlesCR/crbnet.works_CDK",
        environment="production",
        role_name="github-actions-crbnet-works-cdk",
    )
    return Template.from_stack(stack)


def test_oidc_provider(template: Template):
    template.has_resource_properties(
        "AWS::IAM::OIDCProvider",
        {"Url": "https://token.actions.githubusercontent.com", "ClientIdList": ["sts.amazonaws.com"]},
    )


def test_role_trusts_only_the_production_environment(template: Template):
    role = next(iter(template.find_resources("AWS::IAM::Role").values()))
    statements = role["Properties"]["AssumeRolePolicyDocument"]["Statement"]
    assert len(statements) == 1
    assert statements[0]["Action"] == "sts:AssumeRoleWithWebIdentity"
    assert statements[0]["Condition"] == {
        "StringEquals": {
            "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
            "token.actions.githubusercontent.com:sub": "repo:BowlesCR/crbnet.works_CDK:environment:production",
        }
    }


def test_role_can_only_assume_cdk_bootstrap_roles(template: Template):
    role = next(iter(template.find_resources("AWS::IAM::Role").values()))
    assert "ManagedPolicyArns" not in role["Properties"]
    policies = template.find_resources("AWS::IAM::Policy")
    statements = [s for p in policies.values() for s in p["Properties"]["PolicyDocument"]["Statement"]]
    assert len(statements) == 1
    assert statements[0]["Action"] == "sts:AssumeRole"
    resource = statements[0]["Resource"]
    assert f":iam::{ACCOUNT}:role/cdk-hnb659fds-*-role-{ACCOUNT}-*" in str(resource)


def test_no_custom_resources_or_lambdas(template: Template):
    types = {r["Type"] for r in template.to_json()["Resources"].values()}
    assert "AWS::Lambda::Function" not in types
    assert not any(t.startswith("Custom::") for t in types)
