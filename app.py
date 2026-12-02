#!/usr/bin/env python3
import os

import aws_cdk as cdk

from crbnetworks.crbnetworks_stack import CRBNetworksStack
from crbnetworks.cert_stack import CertStack

app = cdk.App()

DOMAINS = ["crbnet.works", "www.crbnet.works"]
ACCOUNT = os.getenv("CDK_DEFAULT_ACCOUNT")
SITE_REGION = "us-east-2"
CERT_REGION = "us-east-1"  # CloudFront only accepts ACM certificates from us-east-1

cert_stack = CertStack(
    app,
    "CertStack",
    env=cdk.Environment(account=ACCOUNT, region=CERT_REGION),
    domains=DOMAINS,
)

CRBNetworksStack(
    app,
    "CRBNetworksStack",
    env=cdk.Environment(account=ACCOUNT, region=SITE_REGION),
    cert=cert_stack.cert,
    domains=DOMAINS,
)

cdk.Tags.of(app).add("App", "CRBNet.works")

app.synth()
