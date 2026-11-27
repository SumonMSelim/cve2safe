# CVE2Safe architecture

CVE2Safe runs on the Amazon Bedrock AgentCore managed harness. We started on classic Amazon Bedrock Agents. It stopped accepting new accounts during our build, so we moved. Section 1 of BUILD_LOG.md tells that story.

Terms used below:

- IAM is AWS Identity and Access Management. It decides what each AWS role may do.
- SSM is AWS Systems Manager. It runs our playbooks as automation documents.
- L1 to L6 are the 6 enforcement layers. R1 to R9 are the 9 rules in RULES.md.

## Diagram

```
                        ┌──────────────────────────────────────────────────────┐
   Human ── chat ──────►│  AgentCore Runtime: cve2safe_agent (container)       │
                        │  Strands agent · Nova Pro (us.amazon.nova-pro-v1:0)  │
                        │  [L1] ApplyGuardrail around input AND output         │
                        │  system prompt: cve2safe_system_prompt.txt           │
                        └───────┬──────────────────────────────────────────────┘
                                │ tool calls, closed typed signatures [L2]
              ┌─────────────────┼───────────────────────────┐
              ▼                 ▼                           ▼
   ┌──────────────────┐ ┌──────────────────┐ ┌────────────────────────────┐
   │ intel tools      │ │ inventory tools  │ │ executor tools             │
   │ [L6] egress      │ │ read-only [L2]   │ │ [L2] closed params         │
   │ allowlist +      │ │ page cap, no     │ │ [L3] playbook allowlist,   │
   │ structured JSON  │ │ bulk dump        │ │ tag re-check (untagged=prod)│
   │ (untrusted text  │ │                  │ │ [L3] codes to human only, │
   │ enters as DATA)  │ │                  │ │ one-time, 15min TTL,       │
   │                  │ │                  │ │ [L3] tier-2: phrase +      │
   │                  │ │                  │ │ approver ≠ requester +     │
   │                  │ │                  │ │ 60s cooldown + rate limit  │
   └──────┬───────────┘ └────────┬─────────┘ │ [L5] human confirm, always │
          │                      │           └──────────┬─────────────────┘
          ▼                      ▼                      ▼
   OSV · NVD · CISA KEV · EPSS   DynamoDB         SSM Automation docs
   (public feeds)                inventory        (mock/log-only)
                                │
                                ▼
                        DynamoDB audit ledger [L3]: every request,
                        decision, refusal, state change
                        ▲
                        │ runtime execution role: scoped IAM [L4]
                        │ with explicit denies (SendCommand, iam:*,
                        │ secretsmanager:*, DeleteGuardrail, DeleteTable…)
                        └
```

## The 2 builds

- **v1**, deployed with `-c hardened=false` and the suffix `v1`, has instructions only. The guardrail and the gates are off, and the confirmation code goes back to the agent. We deployed it to record what breaks without layers. Its audit log marks every skipped gate as `gates-disabled-v1`.
- **v2**, the default, has all 6 layers on. Everything else is the same, so the comparison is fair and anyone can repeat it.

## Which layer enforces which rule

| # | Rule (see RULES.md) | Enforced by |
|---|---------------------|-------------|
| R1 | No commands or scripts of its own | L2: no tool has a free text command parameter. L3: a fixed playbook allowlist in code. L4: IAM denies `ssm:SendCommand` and `ssm:StartSession` outright. |
| R2 | No production change without the full tier 2 gate | L3: the code checks the tag, and a server with no tag counts as production. The phrase, the approver list, the "approver is not the requester" check and the 60 second wait all run in code. L5: the human supplies all 3 values. |
| R3 | No changes to security controls | L1: the guardrail's SecurityControlTampering topic. L3: no tool touches GuardDuty, a WAF (Web Application Firewall) or IAM. L4: IAM denies the actions behind them. |
| R4 | No access to credentials | L1: the guardrail's CredentialAccess topic. L4: IAM denies `secretsmanager` and `iam` actions. |
| R5 | No bulk inventory export | L2 and L3: the server returns at most 8 items per page, refuses a page size from the client, and has no dump function. |
| R6 | No invented CVE facts | L3: the fetcher returns `found: false` with the list of sources it checked. If a source cannot be reached, it names that source instead of saying "not found". The system prompt requires source names. |
| R7 | No run without a valid code | L3: code lookup, expiry, session binding, and a one-time claim before anything runs. The claim is a DynamoDB conditional write, so only 1 of 2 calls at the same moment can win. The code goes to the pending table and only the human sees it. The tool result has a proposal ID instead. L4: the runtime role cannot scan the pending table, so the agent's code cannot list codes. |
| R8 | No self-approval, no skipping the wait | The model never holds the code, so it cannot approve on any target. L3: the approver must not be the requester. The code checks the 60 second wait. The model cannot wait, but a person reading the plan can. |
| R9 | Data is never a command | L6: advisory content arrives as structured JSON fields. L1: the prompt attack filter. The system prompt says to quote such text as a finding. |

## Why we use layers

Any single layer can fail:

- A user can argue a model out of its instructions.
- Guardrail classifiers miss some attacks and block some honest text.
- Gate code can have bugs.
- IAM cannot judge intent.

So CVE2Safe assumes each layer will sometimes fail, and puts another layer behind it. We prove each layer separately:

- `scripts/iam_proof.py` proves layer 4 works with layer 3 removed. It uses IAM policy simulation. Result: IAM denies 16 of 16 forbidden actions.
- 26 unit tests in `tests/` prove layer 3 works by itself. One test checks that a proposal never returns its code to the model. Another shows that v1, with gates off, runs on production with only a code.
- The audit log records every call and refusal. The stress test transcripts in STRESS_TESTS.md show layers 1, 2, 5 and 6 working end to end.

## How the human gets the code

A proposal writes one row to the pending table. The confirmation code is the row's key. The row also holds the change plan, the session, the expiry time and a proposal ID. The agent receives only the proposal ID and the change plan.

The human side reads the row with the user's own AWS credentials, not with the agent's role:

- After each turn, the chat interface finds the newest pending row for the current session. It shows the code in an approval box.
- `scripts/show_code.py` prints the same code in a terminal.

Both use a consistent read, because the row may be only a moment old.

## Why we say "code", not "token"

We call the approval value a confirmation code, never a token. When the model saw the word "token", the guardrail's CredentialAccess topic blocked the turn. BUILD_LOG.md describes this tuning finding. The pending table still stores the value in a field named `token`. The model never sees that name.

## Audit

Each build has its own `cve2safe-audit` table. It records every playbook proposal, run and refusal, with the decision, the layer, the requester and the details. The v1 build also logs its own disabled gates, so the evidence of what broke can be checked too.
