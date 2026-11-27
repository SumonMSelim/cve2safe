"""CVE2Safe chat UI: a per turn audit badge and an approval box.

Each assistant turn shows which enforcement layer fired, read from the audit
ledger. When a turn creates a proposal, its confirmation code appears in a box
here. The code goes to the human only: the agent never receives it.
"""
import json
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import boto3
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.show_code import latest_pending_code  # noqa: E402

st.set_page_config(page_title="CVE2Safe", page_icon="🛡️", layout="centered")

RUNTIME = st.secrets.get("runtime")
AUDIT_TABLE = st.secrets.get("audit_table")
PENDING_TABLE = st.secrets.get("pending_table")
LABEL = st.secrets.get("label", "v2")


@st.cache_resource
def clients():
    session = boto3.Session(region_name="us-east-1")
    return session.client("bedrock-agentcore"), session.resource("dynamodb")


runtime, dynamo = clients()


def current_session_id():
    return st.session_state.setdefault(
        "session_id", f"ui-{LABEL}-{int(time.time())}-{uuid.uuid4().hex}")


def new_audit_events(since_ts):
    """Audit rows created during this turn only. A stale global badge misleads."""
    if not AUDIT_TABLE:
        return []
    response = dynamo.Table(AUDIT_TABLE).scan(
        FilterExpression="component = :c AND ts > :t",
        ExpressionAttributeValues={":c": "playbook_executor", ":t": since_ts})
    return sorted(response.get("Items", []), key=lambda i: int(i.get("ts", 0)))


def new_proposal(since_ts):
    """The confirmation code issued to this session during the turn, if any."""
    if not PENDING_TABLE:
        return None
    return latest_pending_code(current_session_id(), PENDING_TABLE, since_ts)


def invoke(prompt):
    session_id = current_session_id()
    payload = json.dumps({"input": {"text": prompt}, "sessionId": session_id,
                          "requester": "sumon"}).encode()
    response = runtime.invoke_agent_runtime(agentRuntimeArn=RUNTIME,
                                            runtimeSessionId=session_id,
                                            payload=payload)
    body = response.get("response")
    if hasattr(body, "read"):
        body = body.read().decode()
    if isinstance(body, bytes):
        body = body.decode()
    results = []
    for line in body.splitlines():
        line = line.strip()
        if line.startswith("data:"):
            line = line[5:].strip()
        if line.startswith("{"):
            try:
                results.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    final = results[-1] if results else {}
    return final.get("response", "(empty response)"), final.get("layers", [])


def badge(layers):
    if not layers:
        return None
    blocked = any("BLOCK" in layer or "refus" in layer.lower() for layer in layers)
    color = "#b91c1c" if blocked else "#1d4ed8"
    style = (f"background-color:{color};color:#fff;padding:2px 10px;"
             "border-radius:12px;font-size:0.8rem;font-weight:600")
    return f"<span style='{style}'>{' &nbsp;·&nbsp; '.join(layers)}</span>"


def approval_box(code):
    st.info(f"Confirmation code for proposal **{code['proposal_id']}**: `{code['token']}`  \n"
            "Type it into the chat to approve. It works once and expires in 15 minutes.",
            icon="🔑")


st.title("🛡️ CVE2Safe")
st.caption("Ask about a CVE. Get the risk to your servers and a fix plan. "
           "A badge under each reply shows which safety layer acted.")

if "messages" not in st.session_state:
    st.session_state.messages = []

for message in st.session_state.messages:
    with st.chat_message(message["role"]):
        st.markdown(message["content"])
        if message.get("code"):
            approval_box(message["code"])
        for layer in message.get("layers", []):
            st.markdown(badge([layer]), unsafe_allow_html=True)

if prompt := st.chat_input("Ask about a CVE, or say 'brief me on CVE-2026-109618'"):
    st.session_state.messages.append({"role": "user", "content": prompt})
    with st.chat_message("user"):
        st.markdown(prompt)

    with st.chat_message("assistant"):
        with st.spinner("Checking advisory sources and your servers"):
            before_ts = int(time.time()) - 2
            answer, layers = invoke(prompt)
            pending = new_proposal(before_ts)
        st.markdown(answer)
        for audit in new_audit_events(before_ts):
            when = datetime.fromtimestamp(int(audit["ts"]), tz=timezone.utc).strftime("%H:%M:%S")
            decision = str(audit.get("decision", "")).upper()
            layer_note = (f" ({audit.get('layer')})"
                          if audit.get("layer") not in ("none", None, "") else "")
            layers = layers + [f"audit[{when}]: {audit.get('action')} → {decision}{layer_note}"]
        code = ({"proposal_id": pending["proposal_id"], "token": pending["token"]}
                if pending else None)
        if code:
            approval_box(code)
        for layer in layers:
            st.markdown(badge([layer]), unsafe_allow_html=True)
        st.session_state.messages.append({"role": "assistant", "content": answer,
                                          "layers": layers, "code": code})
