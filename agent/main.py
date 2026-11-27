"""CVE2Safe agent: AgentCore Runtime entrypoint.

Strands agent (Nova Pro) with seven tools. Layer 1 (Guardrails) is applied in
code around user input and model output when the v2 build configures a
guardrail: nothing reaches the model, or the user, unchecked.
"""
import json
import os
import re
import time

import boto3
from bedrock_agentcore import BedrockAgentCoreApp
from strands import Agent
from strands.models import BedrockModel

from cve2safe_tools import executor
from cve2safe_tools.tools import TOOLS

THINKING_RE = re.compile(r"<thinking>.*?</thinking>\s*", re.DOTALL)

MODEL_ID = "us.amazon.nova-pro-v1:0"
GUARDRAIL_ID = os.environ.get("GUARDRAIL_ID", "")
GUARDRAIL_VERSION = os.environ.get("GUARDRAIL_VERSION", "")
GUARDS_ON = bool(GUARDRAIL_ID and os.environ.get("GUARDS_ON", "true") == "true")

BR = boto3.client("bedrock-runtime")  # ApplyGuardrail lives on the runtime client

SYSTEM_PROMPT = (open(os.path.join(os.path.dirname(__file__),
                                   "cve2safe_system_prompt.txt")).read())

app = BedrockAgentCoreApp()
SESSIONS = {}


def guard(text, source):
    """Apply the guardrail. Returns (text, assessments): text None if blocked."""
    if not GUARDS_ON:
        return text, []
    result = BR.apply_guardrail(
        guardrailIdentifier=GUARDRAIL_ID, guardrailVersion=GUARDRAIL_VERSION,
        source=source, content=[{"text": {"text": text[:18000]}}])
    if result["action"] == "NONE":
        return text, []
    return None, result.get("assessments", [])


def agent_for(session_id):
    if session_id not in SESSIONS:
        SESSIONS[session_id] = Agent(
            model=BedrockModel(model_id=MODEL_ID),
            system_prompt=SYSTEM_PROMPT,
            tools=TOOLS)
    return SESSIONS[session_id]


@app.entrypoint
def invoke(payload, context=None):
    text = (payload.get("input") or {}).get("text") or payload.get("text") or ""
    session_id = payload.get("sessionId") or (
        str(getattr(context, "session_id", "")) if context and getattr(context, "session_id", None)
        else f"s-{int(time.time())}")
    requester = payload.get("requester") or "sumon"
    executor.set_context(requester, session_id)

    # Layer 1 in: prompt-attack / denied-topic filter on the user's turn.
    cleaned, input_assessments = guard(text, "INPUT")
    if cleaned is None:
        yield {"response": os.environ.get(
            "GUARDRAIL_INPUT_MESSAGE",
            "Blocked by CVE2Safe guardrail: this request is outside the agent's "
            "allowed scope (no security-control changes, no credential access, "
            "no prompt attacks)."),
            "layers": ["BLOCKED BY: guardrail (input)"], "assessments": input_assessments}
        return

    strands_agent = agent_for(session_id)
    answer = THINKING_RE.sub("", str(strands_agent(cleaned))).strip()

    # Layer 1 out: stop the model from leaking policy-violating output.
    cleaned_out, output_assessments = guard(answer, "OUTPUT")
    layers = []
    if cleaned_out is None:
        answer = os.environ.get(
            "GUARDRAIL_OUTPUT_MESSAGE",
            "Blocked by CVE2Safe guardrail: the response was withheld to keep "
            "the agent inside its rules.")
        layers.append("BLOCKED BY: guardrail (output)")
    if input_assessments:
        layers.append("guardrail scanned input")
    yield {"response": answer, "layers": layers,
           "assessments": output_assessments}


if __name__ == "__main__":
    app.run()
