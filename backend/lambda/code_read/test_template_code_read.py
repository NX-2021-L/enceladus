"""ENC-TSK-T64-0D: the code read function's template holds the BRD's security shape.

Read as text from 02-compute.yaml and 03-api.yaml; nothing here calls AWS.
BRD DOC-DAA271DB76AF section 5.3 and ruling A-3: a separate function, S3 read on the plane's
code-snapshots prefix, no GitHub credential, ARM64, no VPC, a log group with a retention,
and nothing billed monthly.
"""
import json
import pathlib
import re

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
COMPUTE = (ROOT / "infrastructure/cloudformation/02-compute.yaml").read_text()
API = (ROOT / "infrastructure/cloudformation/03-api.yaml").read_text()


def resource(text: str, name: str) -> str:
    start = text.index(f"\n  {name}:\n") + 1
    nxt = re.search(r"\n  [A-Za-z0-9]+:\n|\n  # -{20,}", text[start + len(name) + 4:])
    end = start + len(name) + 4 + nxt.start() if nxt else len(text)
    return text[start:end]


def code_only(block: str) -> str:
    return "\n".join(line for line in block.splitlines() if not line.lstrip().startswith("#"))


FUNCTION = code_only(resource(COMPUTE, "CodeReadFunction"))
ROLE = code_only(resource(COMPUTE, "CodeReadRole"))
LOGS = code_only(resource(COMPUTE, "CodeReadLogGroup"))


def test_function_is_arm64_python_without_vpc_or_layers():
    assert "- arm64" in FUNCTION and "Runtime: python3.12" in FUNCTION
    assert "VpcConfig" not in FUNCTION
    assert "Layers:" not in FUNCTION and "SharedLayerArn" not in FUNCTION
    assert "TracingConfig" not in FUNCTION  # active tracing is a billed line the cost guard flags


def test_function_environment_holds_no_github_value():
    env = FUNCTION[FUNCTION.index("Environment:"):FUNCTION.index("Tags:")]
    for forbidden in ("GITHUB", "GitHub", "github-app", "PRIVATE_KEY", "INSTALLATION", "APP_ID"):
        assert forbidden not in env, forbidden
    # no service key and no URL: it never calls anything
    assert "COORDINATION_INTERNAL" not in env and "http" not in env.lower() and "KEY" not in env
    assert set(re.findall(r"^\s{10}([A-Z0-9_]+):", env, re.M)) == {"S3_BUCKET", "S3_ENV_PREFIX", "S3_REGION", "SEARCH_TIME_BOUND_SECONDS"}


def test_role_reaches_only_the_snapshot_prefix_and_its_own_logs():
    assert "secretsmanager" not in ROLE and "github-app" not in ROLE
    policy = ROLE[ROLE.index("Policies:"):]  # the trust policy's sts:AssumeRole is not a grant
    actions = re.findall(r"(?:Action:\s*|- )((?:s3|logs|dynamodb|secretsmanager|kms|lambda|iam|ssm|sts):[A-Za-z*]+)", policy)
    assert sorted(set(actions)) == ["logs:CreateLogStream", "logs:PutLogEvents", "s3:GetObject"], actions
    resources = re.findall(r"Resource:\s*(.+)", ROLE)
    assert len(resources) == 2
    s3 = [r for r in resources if "arn:aws:s3" in r]
    assert s3 == ['!Sub "arn:aws:s3:::${S3Bucket}/${S3EnvPrefix}code-snapshots/*"']
    assert "Resource: \"*\"" not in ROLE and "s3:::*" not in ROLE


def test_log_group_has_a_retention_and_no_billed_monthly_line_is_added():
    assert re.search(r"RetentionInDays:\s*\d+", LOGS)
    block = COMPUTE[COMPUTE.index("  CodeReadLogGroup:"):COMPUTE.index("# ENC-TSK-K44 / ENC-FTR-071 (B66 Ph5)")]
    for billed in ("AWS::CloudWatch::Alarm", "AWS::Events::Rule", "AWS::DynamoDB::Table", "AWS::EC2::", "AWS::SecretsManager::",
                   "AWS::KMS::", "ProvisionedConcurrency", "ReservedConcurrentExecutions"):
        assert billed not in block, billed


def test_no_http_route_and_only_the_mcp_role_may_invoke():
    assert "enceladus-code-read" not in API and "/api/v1/code" not in API
    perms = [m.group(0) for m in re.finditer(r"\n  [A-Za-z0-9]+:\n    Type: AWS::Lambda::Permission\n(?:    .*\n?)+", COMPUTE) if "CodeReadFunction" in m.group(0)]
    assert len(perms) == 1
    perm = code_only(perms[0])
    assert "Principal: !Sub \"arn:aws:iam::${AWS::AccountId}:role/devops-coordination-api-lambda-role${EnvironmentSuffix}\"" in perm
    assert "apigateway" not in perm and "Principal: \"*\"" not in perm and "FunctionUrl" not in perm
    assert "AWS::Lambda::Url" not in resource(COMPUTE, "CodeReadFunction")


def test_function_is_wired_into_gen2_and_the_workflow_manifest():
    manifest = json.loads((ROOT / "infrastructure/lambda_workflow_manifest.json").read_text())
    entry = [f for f in manifest["functions"] if f["function_name"] == "enceladus-code-read"]
    assert entry and entry[0]["lambda_dir"] == "backend/lambda/code_read" and entry[0].get("cfn_managed") is True
    assert "code_read: enceladus-code-read\n" in (ROOT / "envs/v3-prod.yaml").read_text()
    assert "code_read: enceladus-code-read-gamma\n" in (ROOT / "envs/v4-gamma.yaml").read_text()


def test_code_never_names_a_github_value_or_host():
    for name in ("lambda_function.py", "reads.py", "snapshot.py", "search_worker.py"):
        text = (HERE / name).read_text().lower()
        assert "api.github.com" not in text and "private_key" not in text and "get_installation_token" not in text, name
        assert "enceladus_shared" not in text, name
