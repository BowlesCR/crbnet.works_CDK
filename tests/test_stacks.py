import json
from pathlib import Path

import aws_cdk as cdk
import pytest
from aws_cdk.assertions import Match, Template

from crbnetworks.cert_stack import CertStack
from crbnetworks.crbnetworks_stack import CRBNetworksStack

DOMAINS = ["crbnet.works", "www.crbnet.works"]
ACCOUNT = "123456789012"
# Use the same feature flags as a real synth, which cdk.App() does not read on its own.
CDK_CONTEXT = json.loads((Path(__file__).parent.parent / "cdk.json").read_text())["context"]


@pytest.fixture(scope="module")
def templates() -> tuple[Template, Template]:
    app = cdk.App(context=CDK_CONTEXT)
    cert_stack = CertStack(app, "CertStack", env=cdk.Environment(account=ACCOUNT, region="us-east-1"), domains=DOMAINS)
    site_stack = CRBNetworksStack(
        app,
        "CRBNetworksStack",
        env=cdk.Environment(account=ACCOUNT, region="us-east-2"),
        cert=cert_stack.cert,
        domains=DOMAINS,
    )
    return Template.from_stack(cert_stack), Template.from_stack(site_stack)


@pytest.fixture(scope="module")
def cert_template(templates) -> Template:
    return templates[0]


@pytest.fixture(scope="module")
def site_template(templates) -> Template:
    return templates[1]


def test_certificate(cert_template: Template):
    cert_template.has_resource_properties(
        "AWS::CertificateManager::Certificate",
        {
            "DomainName": "crbnet.works",
            "SubjectAlternativeNames": ["www.crbnet.works"],
            "KeyAlgorithm": "EC_prime256v1",
            "ValidationMethod": "DNS",
        },
    )


@pytest.mark.parametrize("template_name", ["cert_template", "site_template"])
def test_no_custom_resources_or_lambdas(template_name: str, request):
    # Guards against regressing to strong cross-region references (ExportWriter/ExportReader).
    resources = request.getfixturevalue(template_name).to_json()["Resources"]
    types = {r["Type"] for r in resources.values()}
    assert "AWS::Lambda::Function" not in types
    assert not any(t.startswith("Custom::") or t == "AWS::CloudFormation::CustomResource" for t in types)


def test_distribution_reads_cert_via_weak_reference(site_template: Template):
    site_template.has_resource_properties(
        "AWS::CloudFront::Distribution",
        {
            "DistributionConfig": Match.object_like(
                {
                    "ViewerCertificate": {
                        "AcmCertificateArn": {"Fn::GetStackOutput": Match.object_like({"StackName": "CertStack", "Region": "us-east-1"})},
                        "MinimumProtocolVersion": "TLSv1.3_2025",
                        "SslSupportMethod": "sni-only",
                    }
                }
            )
        },
    )


def test_distribution_settings(site_template: Template):
    site_template.has_resource_properties(
        "AWS::CloudFront::Distribution",
        {
            "DistributionConfig": Match.object_like(
                {
                    "Aliases": DOMAINS,
                    "HttpVersion": "http2and3",
                    "DefaultRootObject": "index.html",
                    "DefaultCacheBehavior": Match.object_like(
                        {
                            "ViewerProtocolPolicy": "redirect-to-https",
                            "FunctionAssociations": [Match.object_like({"EventType": "viewer-request"})],
                        }
                    ),
                    "Origins": [Match.object_like({"OriginPath": "/html"})],
                }
            )
        },
    )


def test_security_headers(site_template: Template):
    site_template.has_resource_properties(
        "AWS::CloudFront::ResponseHeadersPolicy",
        {
            "ResponseHeadersPolicyConfig": Match.object_like(
                {
                    "SecurityHeadersConfig": Match.object_like(
                        {
                            "StrictTransportSecurity": {
                                "AccessControlMaxAgeSec": 63072000,
                                "IncludeSubdomains": True,
                                "Preload": False,
                                "Override": True,
                            },
                            "FrameOptions": Match.object_like({"FrameOption": "DENY"}),
                            "ContentSecurityPolicy": Match.object_like({"ContentSecurityPolicy": Match.string_like_regexp("default-src 'none'")}),
                        }
                    )
                }
            )
        },
    )


def test_bucket_is_private_and_requires_tls(site_template: Template):
    site_template.has_resource_properties(
        "AWS::S3::Bucket",
        {
            "BucketName": "crbnet.works",
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "BlockPublicPolicy": True,
                "IgnorePublicAcls": True,
                "RestrictPublicBuckets": True,
            },
        },
    )
    site_template.has_resource_properties(
        "AWS::S3::BucketPolicy",
        {
            "PolicyDocument": Match.object_like(
                {
                    "Statement": Match.array_with(
                        [Match.object_like({"Effect": "Deny", "Condition": {"Bool": {"aws:SecureTransport": "false"}}})],
                    )
                }
            )
        },
    )


def test_site_bucket_is_versioned_with_old_version_cleanup(site_template: Template):
    site_template.has_resource_properties(
        "AWS::S3::Bucket",
        {
            "BucketName": "crbnet.works",
            "VersioningConfiguration": {"Status": "Enabled"},
            "LifecycleConfiguration": {
                "Rules": Match.array_with([Match.object_like({"NoncurrentVersionExpiration": {"NoncurrentDays": 30}})]),
            },
        },
    )


def test_buckets_require_tls_1_2(site_template: Template):
    policies = site_template.find_resources("AWS::S3::BucketPolicy")
    assert len(policies) == 2
    for policy in policies.values():
        statements = policy["Properties"]["PolicyDocument"]["Statement"]
        assert any(s.get("Condition", {}).get("NumericLessThan", {}).get("s3:TlsVersion") == 1.2 for s in statements)


def test_logs_go_to_separate_bucket(site_template: Template):
    buckets = site_template.find_resources("AWS::S3::Bucket")
    site_bucket_id = next(k for k, v in buckets.items() if v["Properties"].get("BucketName") == "crbnet.works")
    distribution = next(iter(site_template.find_resources("AWS::CloudFront::Distribution").values()))
    log_bucket_ref = distribution["Properties"]["DistributionConfig"]["Logging"]["Bucket"]
    assert site_bucket_id not in str(log_bucket_ref)
    assert any(k in str(log_bucket_ref) for k in buckets)
