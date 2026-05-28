# ForensIQ: AI-Powered SIEM & Triage Copilot



**ForensIQ** is a hybrid threat-hunting platform built for cyber crime investigators. It solves the biggest problem with modern "AI Security Wrappers" by strictly separating **deterministic detection** from **AI-driven investigation**. 

Instead of feeding massive, hallucination-prone log dumps to an LLM, ForensIQ uses mathematically sound rules (Splunk) to find the needle in the haystack, and uses Google Gemini to translate that needle into actionable threat intelligence and automated remediation.

---

## 🛑 The Problem
1. **The Context Window Trap:** Feeding gigabytes of daily enterprise logs to an LLM to "find anomalies" blows through API quotas and causes severe hallucinations. In a court of law, digital evidence cannot be hallucinated.
2. **Alert Fatigue:** Tier 1 SOC analysts are woken up at 2:00 AM by raw JSON alerts, forcing them to spend hours manually correlating IPs and writing complex Splunk (SPL) queries.
3. **Delayed Remediation:** Finding the threat and stopping the threat usually require two completely different toolsets.

## 💡 The Solution (Our Architecture)
ForensIQ utilizes a 3-stage pipeline:

1. **💪 The Muscle (Deterministic Detection):** We use a Python backend executing precise Splunk Processing Language (SPL) to catch high-value threats. This costs $0 in API quotas and guarantees 100% accuracy.
2. **🧠 The Brain (Contextual AI):** When the Python logic catches an anomaly, it injects only the highly relevant JSON evidence into the **Google Gemini 2.5 API**. Gemini acts as the Tier 3 Analyst, mapping the evidence to the **MITRE ATT&CK** framework.
3. **⚡ The Action (SOAR Remediation):** An interactive chat workspace allows investigators to generate custom Splunk queries in plain English and execute a 1-Click "Kill Switch" to isolate compromised hosts at the firewall level.

---

## 🎯 Threat Detection Capabilities
Our deterministic engine is currently programmed to catch four specific covert intrusions:

* **Insider Log Tampering (Sequence Breaks):** Identifies missing sequential event IDs (e.g., detecting if an admin deletes Event 106 to cover their tracks).
* **Altered Timestamps (Time Drift):** Compares the log's reported time against the index time to catch forged historical logs.
* **Brute Force Intrusions:** High-frequency threshold monitoring across VPN gateways.
* **Privilege Escalation:** Signature-based detection of standard users attempting destructive commands (e.g., `audit_log_cleared`).

---

## ⚙️ Installation & Local Setup

Follow these steps to run ForensIQ locally on your machine.

### 1. Clone the Repository
```bash
git clone [https://github.com/merciajeno/Forensiq.git](https://github.com/merciajeno/Forensiq.git)

```
### 2. Set your environment variables
Google Gemini API Key (Required for AI Investigation)
Get yours at: [https://aistudio.google.com/app/apikey](https://aistudio.google.com/app/apikey)
GEMINI_API_KEY=your_actual_gemini_api_key_here

Splunk Connection Details (Required for Log Retrieval)
The default management port for Splunk API is 8089
SPLUNK_HOST=https://localhost:8089
SPLUNK_USER=admin
SPLUNK_PASSWORD=your_splunk_password_here

### 3.Splunk Setup & Data Ingestion
ForensIQ relies on Splunk for its deterministic detection engine. You will need a local instance of Splunk running with our sample dataset loaded.

A. Install Splunk Enterprise (Free)

Download Splunk Enterprise (Free Trial) from splunk.com/download.

Install the software using the default settings.

Crucial: During installation, you will be asked to create an Administrator username and password. Make sure these match the SPLUNK_USER and SPLUNK_PASSWORD in your .env file.

B. Upload the Sample Data
Once Splunk is running, open your browser and go to the Splunk Web UI at http://localhost:8000. Log in with your admin credentials.

Click on Settings in the top menu bar, then click Add Data.

Click the Upload button.

Click Select File and upload the forensics.json file located in this repository. Click Next.

On the "Set Source Type" screen, Splunk should automatically detect it as JSON. If it doesn't, click the "Source Type" dropdown and select _json. Click Next.

On the "Input Settings" screen, leave everything as default (ensure the Index is set to main). Click Review, then click Submit.

### 4. Run the dependencies
``` bash
pip install -r requirements.txt
```
### 5. Run the code
```bash
cd forensiq-lab
streamlit run agent.py
```