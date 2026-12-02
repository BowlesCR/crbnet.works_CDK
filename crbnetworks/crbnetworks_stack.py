from aws_cdk import (
    Duration,
    Stack,
    aws_s3 as s3,
    aws_cloudfront as cloudfront,
    aws_cloudfront_origins as origins,
    aws_certificatemanager as acm,
)
from constructs import Construct


class CRBNetworksStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, cert: acm.Certificate, domains: list[str], **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        bucket = s3.Bucket(
            self,
            id="bucket_crbnetworks",
            bucket_name="crbnet.works",
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            encryption=s3.BucketEncryption.S3_MANAGED,
            enforce_ssl=True,
            minimum_tls_version=1.2,
            # Site content isn't managed in this repo, so versioning is the undo for a bad upload.
            versioned=True,
            # TODO: switch to BUCKET_OWNER_ENFORCED once the legacy cf-logs/ objects have expired. The bucket ACL still
            # grants the CloudFront log-delivery account FULL_CONTROL; reset it first (put-bucket-acl --acl private),
            # otherwise the ownership change fails.
            object_ownership=s3.ObjectOwnership.BUCKET_OWNER_PREFERRED,
            lifecycle_rules=[
                s3.LifecycleRule(
                    id="Expire old versions",
                    noncurrent_version_expiration=Duration.days(30),
                    abort_incomplete_multipart_upload_after=Duration.days(7),
                ),
                s3.LifecycleRule(
                    id="Remove expired delete markers",
                    expired_object_delete_marker=True,
                ),
                # Logs used to be written to this bucket; this rule clears out the remainder. Remove with the TODO above.
                s3.LifecycleRule(
                    id="Delete old logs",
                    expiration=Duration.days(30),
                    prefix="cf-logs/",
                ),
            ],
        )

        log_bucket = s3.Bucket(
            self,
            id="bucket_logs",
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            encryption=s3.BucketEncryption.S3_MANAGED,
            enforce_ssl=True,
            minimum_tls_version=1.2,
            # CloudFront standard logging (legacy) delivers via ACLs. Logging v2 doesn't need ACLs, but its delivery
            # source has to live in us-east-1 and this stack is in us-east-2.
            object_ownership=s3.ObjectOwnership.BUCKET_OWNER_PREFERRED,
            lifecycle_rules=[
                s3.LifecycleRule(
                    id="Delete old logs",
                    expiration=Duration.days(30),
                ),
            ],
        )

        oac = cloudfront.S3OriginAccessControl(
            self,
            "crbnetworks_OAC",
            origin_access_control_name="crbnetworks_OAC",
            signing=cloudfront.Signing.SIGV4_ALWAYS,
        )

        cloudfront.Distribution(
            self,
            id="distribution",
            default_behavior=cloudfront.BehaviorOptions(
                origin=origins.S3BucketOrigin.with_origin_access_control(bucket, origin_path="/html", origin_access_control=oac),
                compress=True,
                function_associations=[
                    cloudfront.FunctionAssociation(
                        event_type=cloudfront.FunctionEventType.VIEWER_REQUEST,
                        function=cloudfront.Function(
                            self,
                            id="spam_function",
                            comment="Block obvious spam",
                            code=cloudfront.FunctionCode.from_file(file_path="crbnetworks/SpamFunction.js"),
                            runtime=cloudfront.FunctionRuntime.JS_2_0,
                        ),
                    )
                ],
                response_headers_policy=cloudfront.ResponseHeadersPolicy(
                    self,
                    id="crbnetworks_response_headers",
                    security_headers_behavior=cloudfront.ResponseSecurityHeadersBehavior(
                        strict_transport_security=cloudfront.ResponseHeadersStrictTransportSecurity(
                            access_control_max_age=Duration.days(730),
                            include_subdomains=True,
                            preload=False,
                            override=True,
                        ),
                        content_type_options=cloudfront.ResponseHeadersContentTypeOptions(override=False),
                        frame_options=cloudfront.ResponseHeadersFrameOptions(
                            frame_option=cloudfront.HeadersFrameOption.DENY,
                            override=False,
                        ),
                        referrer_policy=cloudfront.ResponseHeadersReferrerPolicy(
                            referrer_policy=cloudfront.HeadersReferrerPolicy.SAME_ORIGIN,
                            override=False,
                        ),
                        content_security_policy=cloudfront.ResponseHeadersContentSecurityPolicy(
                            content_security_policy="default-src 'none'; script-src 'self' https://code.jquery.com/ https://cdnjs.cloudflare.com/ https://stackpath.bootstrapcdn.com/; style-src 'self' https://cdn.jsdelivr.net/ https://fonts.googleapis.com/ https://use.fontawesome.com/; img-src 'self' data:; font-src https://use.fontawesome.com/ https://cdn.jsdelivr.net/ https://fonts.gstatic.com/; object-src 'none'; frame-ancestors 'none'; form-action 'none'; upgrade-insecure-requests; base-uri 'self'; manifest-src 'self'",
                            override=False,
                        ),
                    ),
                    custom_headers_behavior=cloudfront.ResponseCustomHeadersBehavior(
                        custom_headers=[
                            cloudfront.ResponseCustomHeader(
                                header="cross-origin-embedder-policy",
                                value="require-corp",
                                override=False,
                            ),
                            cloudfront.ResponseCustomHeader(
                                header="cross-origin-opener-policy",
                                value="same-origin",
                                override=False,
                            ),
                            cloudfront.ResponseCustomHeader(
                                header="cross-origin-resource-policy",
                                value="same-origin",
                                override=False,
                            ),
                            cloudfront.ResponseCustomHeader(
                                header="permissions-policy",
                                value="accelerometer=(), autoplay=(), camera=(), display-capture=(), encrypted-media=(), fullscreen=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), midi=(), payment=(), picture-in-picture=(), publickey-credentials-get=(), screen-wake-lock=(), sync-xhr=(), usb=(), web-share=(), xr-spatial-tracking=()",
                                override=False,
                            ),
                        ]
                    ),
                ),
                viewer_protocol_policy=cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
            ),
            certificate=cert,
            default_root_object="index.html",
            domain_names=domains,
            enable_ipv6=True,
            enable_logging=True,
            http_version=cloudfront.HttpVersion.HTTP2_AND_3,
            log_bucket=log_bucket,
            minimum_protocol_version=cloudfront.SecurityPolicyProtocol.TLS_V1_3_2025,
            price_class=cloudfront.PriceClass.PRICE_CLASS_100,
            error_responses=[
                cloudfront.ErrorResponse(
                    http_status=code,
                    response_http_status=code,
                    response_page_path="/error.html",
                    ttl=Duration.seconds(60),
                )
                for code in [400, 403, 404, 405, 414, 416]
            ],
        )
