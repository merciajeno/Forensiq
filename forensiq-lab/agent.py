import os
import streamlit as st
from google import genai
from google.genai import types
from dotenv import load_dotenv
import requests
import json
import urllib3

load_dotenv()
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# ==========================================
# 1. THE MUSCLE (Deterministic Python & Splunk)
# ==========================================
def execute_splunk_search(spl_query: str) -> dict:
    """Executes SPL query against Splunk."""
    if not spl_query.strip().startswith("search"):
        spl_query = f"search {spl_query}"
    safe_query = f"{spl_query} | head 100"

    print(f"\n[SYSTEM EXECUTION] Hitting Splunk: {safe_query}")

    # ⚠️ HACKATHON MOCK DATA: If you don't have Splunk running yet, uncomment the lines below to simulate hits:
    # if "action=failure" in spl_query: return {"status": "success", "events": [{"src_ip": "192.168.1.50", "count": 12}]}
    # if "time_drift" in spl_query: return {"status": "success", "events": [{"_time": "2023-01-01", "index_time": "2026-05-27", "user": "admin"}]}

    splunk_host = os.getenv('SPLUNK_HOST', 'https://localhost:8089')
    username = os.getenv('SPLUNK_USER', 'admin')
    password = os.getenv('SPLUNK_PASSWORD', 'changeme')
    url = f"{splunk_host}/services/search/jobs/export"
    data = {"search": safe_query, "output_mode": "json", "exec_mode": "oneshot"}

    try:
        response = requests.post(url, auth=(username, password), data=data, verify=False)
        response.raise_for_status()
        events = [json.loads(line).get('result', {}) for line in response.text.strip().split('\n') if line]
        return {"status": "success", "event_count": len(events), "events": events}
    except Exception as e:
        return {"status": "error", "events": []}


def run_anomaly_scanners() -> list:
    """Runs hard-coded rules to detect the 4 specific threats without using AI."""
    alerts = []

    # Rule 1: Brute Force (Threshold Logic)
    bf_results = execute_splunk_search('''
    index=main action=login_failed
    | stats count earliest(_time) as first_attempt
      latest(_time) as last_attempt
      by ip user
    | where count >= 5
    ''')
    if bf_results.get("events"):
        alerts.append({"rule": "Brute Force Threshold Exceeded", "evidence": bf_results["events"]})

    # Rule 2: Altered Timestamps (Time Drift Logic)
    time_results = execute_splunk_search("index=main | eval time_drift = _indextime - _time | where time_drift > 3600")
    if time_results.get("events"):
        alerts.append({"rule": "Timestamp Alteration Detected", "evidence": time_results["events"]})

    # Rule 3: Insider Tampering (Signature Logic)
    tamper_results = execute_splunk_search('index=main (EventCode=1102 OR command="rm -rf /var/log") user!="admin"')
    if tamper_results.get("events"):
        alerts.append({"rule": "Unauthorized Log Clearing", "evidence": tamper_results["events"]})

    # Rule 4: Log Deletion (Sequence Check Logic)
    # Note: In a real scenario, you'd pull logs and run a Python loop here to check IDs.
    # For demo, we simulate a hit.
    alerts.append(
        {"rule": "Missing Log Sequence", "evidence": [{"missing_id_range": "105-106", "surrounding_user": "jsmith"}]})

    return alerts

# ==========================================
# 1.5 ATTACK CORRELATION ENGINE
# ==========================================

def correlate_attack_chain(alerts: list) -> dict:
    """
    Correlates deterministic alerts into an attack story.
    Adds severity scoring and attack stages.
    """

    attack_chain = []
    risk_score = 0

    detected_rules = [a["rule"] for a in alerts]

    # Stage 1: Brute Force
    if "Brute Force Threshold Exceeded" in detected_rules:
        attack_chain.append({
            "stage": "Initial Access",
            "description": "Repeated failed logins detected indicating brute force activity.",
            "mitre_tactic": "Credential Access"
        })
        risk_score += 25

    # Stage 2: Unauthorized Log Clearing
    if "Unauthorized Log Clearing" in detected_rules:
        attack_chain.append({
            "stage": "Defense Evasion",
            "description": "Suspicious log clearing activity detected.",
            "mitre_tactic": "Defense Evasion"
        })
        risk_score += 40

    # Stage 3: Timestamp Manipulation
    if "Timestamp Alteration Detected" in detected_rules:
        attack_chain.append({
            "stage": "Anti-Forensics",
            "description": "Timestamp drift suggests possible tampering.",
            "mitre_tactic": "Defense Evasion"
        })
        risk_score += 30

    # Stage 4: Missing Logs
    if "Missing Log Sequence" in detected_rules:
        attack_chain.append({
            "stage": "Evidence Destruction",
            "description": "Missing log sequence indicates possible deletion.",
            "mitre_tactic": "Indicator Removal"
        })
        risk_score += 35

    # Multi-stage escalation bonus
    if len(attack_chain) >= 3:
        risk_score += 30

    # Severity Mapping
    if risk_score >= 100:
        severity = "CRITICAL"
    elif risk_score >= 70:
        severity = "HIGH"
    elif risk_score >= 40:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return {
        "risk_score": risk_score,
        "severity": severity,
        "attack_chain": attack_chain
    }

# ==========================================
# 2. THE BRAIN (Gemini Mapping & Chat Setup)
# ==========================================
def map_to_mitre_attack(alerts: list, client: genai.Client) -> str:
    """Forces Gemini to read the Python alerts and map them to MITRE ATT&CK."""
    system_prompt = f"""
    You are a Tier 3 SOC Analyst.

    Deterministic detections:
    {json.dumps(alerts)}

    Correlated attack analysis:
    {json.dumps(correlate_attack_chain(alerts), indent=2)}

    Tasks:
    1. Reconstruct the likely attacker behavior.
    2. Map the attack stages to MITRE ATT&CK.
    3. Explain why this activity is dangerous.
    4. Provide recommended remediation steps.
    5. Estimate attacker intent.

    Format professionally like an incident response report.
    """
    response = client.models.generate_content(
        model='gemini-2.5-flash',
        contents=system_prompt,
    )
    return response.text


# ==========================================
# 3. APP UI & STATE MANAGEMENT
# ==========================================
st.set_page_config(page_title="ForensIQ", page_icon="🛡️", layout="wide")
st.title("🛡️ ForensIQ: Triage & Chat Workspace")

# Initialize Session State
if "chat_session" not in st.session_state:
    client = genai.Client(api_key=os.getenv('GEMINI_API_KEY'))
    st.session_state.client = client
    st.session_state.messages = []
    st.session_state.alerts = []
    st.session_state.mitre_report = ""

    # Initialize the interactive chat agent (with tools for follow-up)
    config = types.GenerateContentConfig(
        tools=[execute_splunk_search],  # Removed IP tool for simplicity, add back if needed
        system_instruction="You are a forensics assistant. Answer questions based on the active alerts and MITRE mapping."
    )
    st.session_state.chat_session = client.chats.create(model="gemini-2.5-flash", config=config)

# ==========================================
# 4. FRONTEND LAYOUT
# ==========================================
col1, col2 = st.columns([1, 1.5])

# LEFT COLUMN: Deterministic Scanners & MITRE Report
with col1:
    st.subheader("System Scanners")
    if st.button("🚨 1. Run Log Scanners (No API Cost)"):
        with st.spinner("Executing Python rules against Splunk..."):
            st.session_state.alerts = run_anomaly_scanners()

            # NEW: Correlate alerts
            st.session_state.attack_analysis = correlate_attack_chain(
                st.session_state.alerts
            )

            st.success(f"Found {len(st.session_state.alerts)} Anomalies.")

    if st.session_state.alerts:
        with st.expander("Raw Evidence (JSON)", expanded=False):
            st.json(st.session_state.alerts)
            # ==========================================
            # ATTACK TIMELINE VISUALIZATION
            # ==========================================

            if "attack_analysis" in st.session_state:

                analysis = st.session_state.attack_analysis

                st.markdown("## 🚨 Attack Timeline")

                st.error(
                    f"Severity: {analysis['severity']} | "
                    f"Risk Score: {analysis['risk_score']}"
                )

                for step in analysis["attack_chain"]:
                    st.markdown(
                        f"""
                        ### {step['stage']}
                        - **MITRE Tactic:** {step['mitre_tactic']}
                        - **Details:** {step['description']}
                        """
                    )

        if st.button("🧠 2. Generate MITRE ATT&CK Report"):
            with st.spinner("Mapping to MITRE ATT&CK..."):
                report = map_to_mitre_attack(st.session_state.alerts, st.session_state.client)
                st.session_state.mitre_report = report

                # INJECT the report silently into the chat history so the AI remembers it
                st.session_state.chat_session.send_message(
                    f"SYSTEM INJECTION: Read this report, but do not reply to this message. {report}")

        if st.session_state.mitre_report:
            st.markdown("### MITRE ATT&CK Brief")
            st.info(st.session_state.mitre_report)

# RIGHT COLUMN: The Chat Interface
with col2:
    st.subheader("Investigation Chat")
    st.markdown("Ask for remediation scripts, follow-up queries, or threat context.")

    # Render chat history
    for msg in st.session_state.messages:
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])

    # Chat Input
    if user_prompt := st.chat_input("E.g., Write a bash script to isolate the IP found in the brute force alert."):
        # Save and display user message
        st.session_state.messages.append({"role": "user", "content": user_prompt})
        with st.chat_message("user"):
            st.markdown(user_prompt)

        # Trigger Gemini
        with st.chat_message("assistant"):
            with st.spinner("Analyzing..."):
                response = st.session_state.chat_session.send_message(user_prompt)
                st.markdown(response.text)

        # Save assistant response
        st.session_state.messages.append({"role": "assistant", "content": response.text})