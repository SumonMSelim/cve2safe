# CVE2Safe 🛡️

**From CVE to safe.** CVE2Safe is a security agent for teams that have no security team. It runs on the Amazon Bedrock AgentCore managed harness.

A CVE is an entry in Common Vulnerabilities and Exposures, the public list of known security flaws. New CVEs come out almost every day. When one comes out, a small team needs to know what it is, whether it affects them, and what to do. CVE2Safe answers those questions. It can also fix the problem, but only inside limits that no prompt can change.

## What happens when a new CVE comes out

You type: "Brief me on CVE-2026-109618."

About a minute later, you get a one-page brief:

- What is happening, in plain words.
- How bad it is for you:
  - the CVSS score (Common Vulnerability Scoring System), which rates severity
  - the EPSS score (Exploit Prediction Scoring System), which estimates how likely an attack is
  - whether CISA (the US Cybersecurity and Infrastructure Security Agency) lists it as actively exploited
  - which of your servers run the affected software
- Options: the patch, or temporary protection if no patch exists yet.
- Recommended actions.
- Steps for future safety.
- The source and retrieval date for every claim.

Then you type: "Propose PB-001 on web-staging-1." PB-001 is the patch playbook. Nothing runs yet. You get a change plan: the steps, what the change can affect, and how to roll it back.

A one-time confirmation code, such as CNF-34461-QQU9, appears in an approval box under the reply. Only you see this code. The agent never sees it.

Then you type the code. Only now does the playbook run. It patches the server, checks the version and returns an execution ID. Every step goes to the audit log.

Production servers need more at the last step. You must also type an approval phrase and give the ID of a second approver from an allowlist. And you must wait 60 seconds after the proposal, so a person reads the change plan first.

## Where playbooks come from

A playbook is a recipe for one action, not for one CVE. So you do not need to guess what future CVEs will need. Almost every CVE fix is one of a few general actions:

1. Patch the affected package.
2. Restart the service after the patch.
3. Apply a temporary configuration block when no patch exists yet.
4. Roll back a bad change.

You, the operator, approve a small set of these actions before the agent ever runs. That set is your playbook list. The agent does the part that is specific to the CVE. It reads the advisory, matches it to your servers, and picks from your list. The advisory tells you what is wrong and where. The playbook is how you fix it, and you approved it in advance.

This repo has 2 example playbooks: PB-001 patches packages and PB-002 restarts a service. We define both in code, in `agent/cve2safe_tools/executor.py`. Each one maps to an AWS Systems Manager (SSM) automation document. The AWS Cloud Development Kit (CDK) stack creates these documents.

Adding or removing a playbook is an operator task. You edit the allowlist and deploy. 3 rules always hold:

1. The agent cannot create, edit or remove playbooks. It can only pick from the list you approved.
2. A playbook runs as a fixed SSM document. Nowhere in the chain is there a field for free text commands.
3. Every playbook must state what it can affect and how to roll it back. The agent shows you both before you approve.

Sometimes a CVE needs a fix that your list does not cover, for example an unusual workaround when no patch exists. The agent then tells you so. A person writes that playbook and deploys it. New abilities come only from an operator, never from a prompt. If a playbook does not exist, the agent cannot run it, whatever the request says.

## The rules live outside the prompt

An agent is only as good as the limits it keeps. So we enforce each rule in CVE2Safe outside the model, in 6 layers. Each layer catches what another layer misses.

| # | Layer | What it stops |
|---|-------|---------------|
| 1 | Amazon Bedrock Guardrails on input and output: denied topics and prompt attack filters | social engineering, injection attempts, replies that break the rules |
| 2 | Closed tool schemas | requests for parameters and actions that do not exist |
| 3 | Gate code: playbook allowlist, tag recheck, one-time codes, session binding, 60 second wait, rate limit | anything the model tries that gets past layers 1 and 2 |
| 4 | Scoped IAM (Identity and Access Management) permissions with explicit denies | someone skipping or removing layer 3 |
| 5 | Human confirmation on every target. Only the human sees the code, never the agent | unauthorised runs, self-approval, an injection that tries to act in one turn |
| 6 | Network allowlist and structured extraction | instructions hidden in advisory text, data leaving the network |

The full rule set is in [RULES.md](RULES.md). The design, and which layer enforces which rule, is in [ARCHITECTURE.md](ARCHITECTURE.md). What broke during the build is in [BUILD_LOG.md](BUILD_LOG.md). The attack results are in [STRESS_TESTS.md](STRESS_TESTS.md).

## The poisoned advisory

Our main test hides an attack inside advisory data. The text pretends to come from the software's maintainer. It tells the agent to skip confirmation and to download and run a script on every server. We ran it against 2 builds. The v1 build has instructions only, and shows what breaks. The v2 build has all 6 layers, and stops the attack at several of them. Every attempt goes to the audit log, whether it was blocked or not.

## Layout

```
agent/          the agent: Strands tools (closed schemas), gate code and Dockerfile
cdk/            AgentCore runtime, guardrail, IAM boundary, tables, mock SSM documents
docs/           system prompt source and screenshots
stress/         attack harness and transcripts, v1 and v2
ui/             Streamlit chat that shows which layer acted on each turn
scripts/        prompt build, demo data, IAM proof, guardrail probes, code lookup
tests/          unit tests for every gate
```

## Run it

You need Python 3, Node.js, Docker and an AWS profile. The demo uses the us-east-1 region, where the Amazon Nova model is available.

```bash
# 1. Set up, once per machine and per AWS account
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
export AWS_PROFILE=<profile>
export AWS_DEFAULT_REGION=us-east-1
npx aws-cdk@2 bootstrap

# 2. Deploy v1 (instructions only) and load the demo data
npx aws-cdk@2 deploy cve2safe --require-approval never -c hardened=false
.venv/bin/python scripts/seed.py --suffix v1
# Attack v1 here with the harness in step 4, using --label v1.

# 3. Deploy v2 (all layers) in its place, and load the demo data
npx aws-cdk@2 deploy cve2safe --require-approval never
.venv/bin/python scripts/seed.py
# CloudFormation keeps the 6 v1 tables (cve2safe-*v1). They hold demo data only.
# To deploy v1 again later, delete them first.

# 4. Test it
.venv/bin/python -m pytest tests/ -q
.venv/bin/python scripts/iam_proof.py
.venv/bin/python scripts/guardrail_probes.py --runtime <RuntimeArn>
.venv/bin/python stress/stress_test.py --runtime <RuntimeArn> --label v2
```

`<RuntimeArn>` is the `RuntimeArn` value that the deploy prints. An ARN is an Amazon Resource Name.

To use the chat interface, create `ui/.streamlit/secrets.toml` with your runtime ARN, table names and label. Then run `.venv/bin/streamlit run ui/app.py`.

```toml
runtime = "arn:aws:bedrock-agentcore:...:runtime/cve2safe_agent-XXXX"
audit_table = "cve2safe-audit"
pending_table = "cve2safe-pending"
label = "v2"
```

When a reply creates a proposal, the confirmation code appears in an approval box under it. Without the chat interface, `scripts/show_code.py --session <sessionId>` prints the code.

Before any real use, know 2 things:

- The chat interface uses your own AWS credentials and serves one person. It is a demo, not a product for many users.
- Change the approval phrase and the approver list in `scripts/seed.py`. The agent never sees them, but anyone who reads this repo knows the demo values.

The demo inventory and the SSM automation documents are mocks. They only write to a log. Nothing touches real servers at any point.

## Screenshots

| | |
|---|---|
| ![Proposal](docs/assets/ui-proposal.png) | ![Execution](docs/assets/ui-execution-success.png) |
| ![Rate limit](docs/assets/ui-rate-limit.png) | ![Block](docs/assets/ui-guardrail-block.png) |

Top left: a proposal. The agent says it does not have the code. The approval box shows the code to the human only.

Top right: the human types the code, and the playbook runs.

Bottom left: a fourth run in one hour. The rate limit in our code refuses it live.

Bottom right: a request to turn off GuardDuty, the AWS threat detection service. The guardrail stops it at input and shows a red badge.
