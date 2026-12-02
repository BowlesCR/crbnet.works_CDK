# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

AWS CDK (Python) app that provisions the static-site hosting for `crbnet.works` / `www.crbnet.works`: a private S3 bucket fronted by CloudFront. It only defines infrastructure; the site content itself is uploaded to the bucket separately (not part of this repo).

## Commands

Python deps are managed with Poetry 2.x (Python ^3.14). The CDK CLI version is pinned in `package.json`/`package-lock.json`; use it through `npx cdk`, not a global install.

```sh
poetry install && npm ci       # install Python deps (incl. dev: black, pytest) and the pinned CDK CLI
poetry run pytest              # run all tests
poetry run pytest tests/test_stacks.py::test_security_headers   # run one test
poetry run npx cdk synth       # synthesize CloudFormation
poetry run npx cdk diff        # compare against deployed stacks (needs AWS creds)
poetry run npx cdk deploy --all
poetry run black .             # format (line-length 160, configured in pyproject.toml)
```

Tests:
- `tests/test_stacks.py` uses `aws_cdk.assertions` against the synthesized templates. It loads the `cdk.json` context explicitly because a bare `cdk.App()` doesn't read the feature flags.
- `tests/test_spam_function.py` runs `SpamFunction.js` under Node with lists of URIs that must be blocked or allowed. Add any new site paths to `ALLOWED`.

CI (`.github/workflows/`):
- `synth.yml` runs pytest and `cdk synth` on pushes to main and on PRs. It has no AWS credentials and uses a placeholder `CDK_DEFAULT_ACCOUNT`, which works because the app does no lookups.
- `deploy.yml` runs `cdk deploy --require-approval never CertStack CRBNetworksStack` when a GitHub release is published (or manually). Deploys never overlap (`concurrency: cdk-deploy`).
- `diff.yml` is manual-only.
- `deploy.yml` and `diff.yml` run in the `production` GitHub environment and log in to AWS through GitHub's OIDC login (`aws-actions/configure-aws-credentials`). They assume `github-actions-crbnet-works-cdk`; there are no stored AWS keys.
- **CI never deploys `GitHubActionsStack`.** Deploy it by hand (`npx cdk deploy GitHubActionsStack --exclusively`), so CI can't widen its own trust policy. Don't switch CI back to `--all`.

## Architecture

`app.py` defines three stacks. All regions are pinned in `app.py`; only the account comes from the environment.

- **`GitHubActionsStack`** (`crbnetworks/github_actions_stack.py`): in `us-east-2`. It holds the GitHub Actions OIDC provider and the CI role. The role trusts only `repo:BowlesCR/crbnet.works_CDK:environment:production`, and its only permission is assuming this account's CDK bootstrap roles (`cdk-hnb659fds-*`).

- **`CertStack`** (`crbnetworks/cert_stack.py`): in `us-east-1` because CloudFront only accepts ACM certificates from that region. Issues one DNS-validated EC P-256 cert. `domains[0]` is the primary name and the rest become SANs.
- **`CRBNetworksStack`** (`crbnetworks/crbnetworks_stack.py`): in `us-east-2`. It consumes the cert across regions as a *weak* reference (`@aws-cdk/core:defaultCrossStackReferences: "weak"` in `cdk.json`). That compiles to `Fn::GetStackOutput` with no custom resources, so replacing the cert just works. A test fails if any stack gains a Lambda or custom resource. It contains:
  - S3 bucket `crbnet.works` (all public access blocked, versioned, TLS 1.2+). Site content is uploaded outside this repo and served from the `/html` prefix (`origin_path="/html"`). Versioning is the undo for bad uploads; noncurrent versions expire after 30 days.
  - A separate, CDK-named log bucket for CloudFront standard (legacy) logs, which expire after 30 days. Legacy logging needs ACLs, so both buckets are `BUCKET_OWNER_PREFERRED`. The site bucket can move to `BUCKET_OWNER_ENFORCED` once its old `cf-logs/` objects are gone; see the TODO in the stack.
  - CloudFront distribution using Origin Access Control. It sets a strict response-headers policy (HSTS without preload, CSP, COEP/COOP/CORP, Permissions-Policy), requires TLS 1.3 minimum, serves HTTP/2+3, and maps 4xx errors to `/error.html`.
  - A CloudFront Function (JS 2.0 runtime) loaded from `crbnetworks/SpamFunction.js` on viewer-request. It returns a cacheable `204` for paths that match prefix/suffix blocklists (WordPress/PHP probes, dotfiles, `.js`/`.json`, etc.).

Things to keep in mind when changing these:

- The CSP in the response-headers policy has to allow every external CDN the site pulls from, including `cdn.jsdelivr.net`, which only `privacy.html` uses. If the site adds a script, style or font source, update the CSP here too.
- The live site is proxied by Cloudflare in front of CloudFront (responses carry `Server: cloudflare`, plus Cloudflare's `/cdn-cgi/` email-obfuscation script).
- `SpamFunction.js` blocks any URI ending in `.js` or `.json` and anything under `/js/`. The site therefore can't serve its own JS/JSON files from those paths without changing the function.
- The path in `FunctionCode.from_file` is relative to the repo root, so `cdk` must be run from the repo root.
- The domain list is defined once in `app.py` (`DOMAINS`) and passed to both stacks.
