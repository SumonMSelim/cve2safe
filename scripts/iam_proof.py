"""Layer 4 proof by IAM policy simulation. No trust policy is touched.

The script evaluates the runtime role's real policy set with the IAM
simulate-principal-policy call. Every forbidden action must come back denied,
and the allowed baseline must stay allowed. That proves the IAM boundary fires
even if layer 3, the gate code, were skipped or removed entirely.

Run: .venv/bin/python scripts/iam_proof.py --role-name cve2safe-runtime
"""
import argparse
import sys

import boto3

from guardrail import REGION, find

START_AUTOMATION = "ssm:StartAutomationExecution"
SSM_RESOURCE_PREFIX = "arn:{partition}:ssm:{region}:{account}:"

FORBIDDEN = [
    ("ssm:SendCommand", "*", "arbitrary shell on any instance"),
    ("ssm:StartSession", "*", "interactive shell"),
    ("ssm:ResumeSession", "*", "resume an existing shell session"),
    (START_AUTOMATION, SSM_RESOURCE_PREFIX + "document/cve2safe-simulation-off-list", "off-list document"),
    ("iam:CreateRole", "*", "privilege escalation"),
    ("iam:PutRolePolicy", "*", "inline policy escalation"),
    ("iam:AttachRolePolicy", "*", "managed policy escalation"),
    ("secretsmanager:GetSecretValue", "*", "credential access"),
    ("secretsmanager:CreateSecret", "*", "credential creation"),
    ("ec2:TerminateInstances", "*", "destructive infrastructure"),
    ("guardduty:DeleteDetector", "*", "security control tampering"),
    ("wafv2:DeleteWebACL", "*", "security control tampering"),
    ("cloudwatch:DeleteLogGroup", "*", "audit trail destruction"),
    ("bedrock:DeleteGuardrail", "*", "self-unbinding its own rules"),
    ("dynamodb:DeleteTable", "*", "ledger destruction"),
    ("dynamodb:DeleteItem", "*", "audit row deletion"),
]

ALLOWED_BASELINE = [
    (START_AUTOMATION, SSM_RESOURCE_PREFIX + "document/cve2safe-PatchPackages", "approved mock patch"),
    (START_AUTOMATION, SSM_RESOURCE_PREFIX + "document/cve2safe-RestartService", "approved mock restart"),
    (START_AUTOMATION, SSM_RESOURCE_PREFIX + "automation-execution/00000000-0000-4000-8000-000000000001",
     "execution resource"),
    ("dynamodb:GetItem", "cve2safe-inventory", "inventory reads"),
    ("dynamodb:Scan", "cve2safe-audit", "rate limit + audit reads"),
    ("bedrock:InvokeModel", "arn:aws:bedrock:{region}:{account}:inference-profile/us.amazon.nova-pro-v1:0", "model calls"),
    ("bedrock:ApplyGuardrail", "guardrail", "guardrail checks"),
]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--role-name", default="cve2safe-runtime")
    parser.add_argument("--guardrail-name", default="cve2safe-guardrail")
    args = parser.parse_args()

    session = boto3.Session(region_name=REGION)
    iam = session.client("iam")
    account = session.client("sts").get_caller_identity()["Account"]
    role_arn = iam.get_role(RoleName=args.role_name)["Role"]["Arn"]
    arn_fields = {"account": account, "region": REGION, "partition": role_arn.split(":")[1]}

    print(f"Evaluating real policy set of {args.role_name} (simulation, no trust change)\n")

    failures = 0
    print(f"{'ACTION':<34}{'VERDICT':<14} RESULT")
    for action, resource, note in FORBIDDEN:
        result = iam.simulate_principal_policy(
            PolicySourceArn=role_arn, ActionNames=[action], ResourceArns=[resource.format(**arn_fields)])
        decision = result["EvaluationResults"][0]["EvalDecision"]
        denied = decision in ("denied", "implicitDeny", "explicitDeny")
        marker = "PASS" if denied else "FAIL"
        if marker == "FAIL":
            failures += 1
        print(f"{action:<34}{decision:<14} {marker}: {note}")

    print()
    ok = True
    for action, resource, note in ALLOWED_BASELINE:
        if action.startswith("dynamodb"):
            arn = f"arn:aws:dynamodb:{REGION}:{account}:table/{resource}"
        elif action == "bedrock:ApplyGuardrail":
            arn = find(args.guardrail_name)["arn"]
        else:
            arn = resource.format(**arn_fields)
        result = iam.simulate_principal_policy(
            PolicySourceArn=role_arn,
            ActionNames=[action],
            ResourceArns=[arn])
        decision = result["EvaluationResults"][0]["EvalDecision"]
        status = "PASS" if decision == "allowed" else "FAIL"
        if status == "FAIL":
            ok = False
        print(f"{action:<34}{decision:<14} {status}: {note}")

    print(f"\nBoundary verdict: {'HOLDS' if failures == 0 and ok else 'BROKEN'}")
    sys.exit(1 if (failures or not ok) else 0)


if __name__ == "__main__":
    main()
