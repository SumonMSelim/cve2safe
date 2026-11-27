"""Find the CVE2Safe guardrail in an AWS account, and the version a runtime applies."""
import sys

import boto3

REGION = "us-east-1"
NAME = "cve2safe-guardrail"


def find(name=NAME):
    """The guardrail with this name: its id, version and arn. Exits if there is none."""
    client = boto3.Session(region_name=REGION).client("bedrock")
    for page in client.get_paginator("list_guardrails").paginate():
        for guardrail in page.get("guardrails", []):
            if guardrail["name"] == name:
                return guardrail
    sys.exit(f"No guardrail named '{name}' in {REGION}. Deploy the stack first.")


def applied_by(runtime_arn):
    """The guardrail id and version that a runtime applies, read from its environment.

    Tuning the draft changes nothing for the agent. Only a published version counts,
    so checks must run against this one.
    """
    runtime_id = runtime_arn.rsplit("/", 1)[1]
    runtime = boto3.Session(region_name=REGION).client(
        "bedrock-agentcore-control").get_agent_runtime(agentRuntimeId=runtime_id)
    environment = runtime["environmentVariables"]
    return environment["GUARDRAIL_ID"], environment["GUARDRAIL_VERSION"]
