from pathlib import Path

import pytest
from aws_cdk import App, Environment, Fn
from aws_cdk.assertions import Template


@pytest.mark.parametrize("hardened,suffix", [(True, ""), (False, "v1")])
def test_runtime_can_start_only_its_mock_documents(monkeypatch, hardened, suffix):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "cdk"))
    from cve2safe_stack import Cve2SafeStack

    stack = Cve2SafeStack(App(), "TestStack", hardened=hardened,
                          env=Environment(account="111122223333", region="us-east-1"))
    template = Template.from_stack(stack)
    documents = template.find_resources("AWS::SSM::Document")
    assert {doc["Properties"]["Name"] for doc in documents.values()} == {
        f"cve2safe-PatchPackages{suffix}", f"cve2safe-RestartService{suffix}",
    }
    policies = template.find_resources("AWS::IAM::Policy")
    start_grants = []
    for policy in policies.values():
        for statement in policy["Properties"]["PolicyDocument"]["Statement"]:
            actions = statement["Action"]
            if isinstance(actions, str):
                actions = [actions]
            if "ssm:StartAutomationExecution" in actions:
                start_grants.append(statement)

    prefix = f"arn:{stack.partition}:ssm:us-east-1:111122223333"
    grant, = start_grants
    assert grant["Action"] == "ssm:StartAutomationExecution"
    assert grant["Effect"] == "Allow"
    expected_resources = stack.resolve([
        *(f"{prefix}:document/{Fn.ref(doc_id)}" for doc_id in documents),
        f"{prefix}:automation-execution/*",
    ])
    assert len(grant["Resource"]) == len(expected_resources)
    assert all(resource in grant["Resource"] for resource in expected_resources)
