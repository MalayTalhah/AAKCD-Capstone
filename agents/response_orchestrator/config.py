# config.py - lab settings for the AAKCD Response Orchestrator.
# All credentials and lab addresses come from environment variables, so
# this file is safe to commit. Set them in your shell before running, e.g.
#   export WAZUH_HOST=... WAZUH_INDEXER_PASS=... WAZUH_API_PASS=... GROQ_API_KEY=...
import os

# --- Where Wazuh lives (your PC, over Tailscale) ---
WAZUH_HOST = os.environ.get("WAZUH_HOST", "127.0.0.1")

INDEXER_URL = f"https://{WAZUH_HOST}:9200"   # where alerts are stored
INDEXER_USER = "admin"
INDEXER_PASS = os.environ.get("WAZUH_INDEXER_PASS", "")

API_URL = f"https://{WAZUH_HOST}:55000"      # where responses are sent
API_USER = "wazuh-wui"
API_PASS = os.environ.get("WAZUH_API_PASS", "")

# --- Dashboard AI summaries (Groq) ---
# Used only by summarizer.py for plain-English incident summaries. Nothing in
# the orchestrator reads the summary, so this key never affects a response.
# The environment variable GROQ_API_KEY overrides this if set.
GROQ_API_KEY = os.environ.get("GROQ_API_KEY", "")

# --- Polling ---
POLL_SECONDS = 15        # how often to check for new alerts
MIN_RULE_LEVEL = 3       # ignore Wazuh alerts below this level (routine noise)

# Noisy host-keeping Wazuh rules to drop before correlation, whatever their
# level. These fire on normal system activity and flood an incident without
# adding attack signal. A level filter alone misses the dpkg ones (they are
# level 7). Edit this list to tune; never add our own agent rules (100100+).
#   2901/2902/2904  dpkg: requested / installed / half-configured (apt churn)
#   5501/5502       PAM: login session opened / closed
#   510             rootcheck host-based anomaly (false-positive heavy)
# Sudo-to-root (5402) is kept in on purpose: repeated root escalation can matter.
IGNORE_RULES = {"2901", "2902", "2904", "5501", "5502", "510"}

# --- Correlation ---
TIME_WINDOW_MINUTES = 30 # alerts this close together can join one incident
REPEAT_THRESHOLD = 5     # this many alerts in one incident makes it "high"

# --- Response ---
# DRY_RUN = True means the orchestrator decides and logs responses but does
# NOT send them to Wazuh. Use it to test safely, then set it to False.
DRY_RUN = False

# Respond only to incidents at these severities.
RESPOND_AT = {"high", "critical"}

# Response scripts that actually exist on the victim machines.
# firewall-drop and disable-account ship with Wazuh; the others are our
# custom scripts in victim-scripts/, installed in
# /var/ossec/active-response/bin/ on each victim.
INSTALLED_RESPONSES = {"firewall-drop", "disable-account", "quarantine-file",
                       "kill-process", "block-outbound"}

# Never block these IPs, whatever the alerts say. Blocking the Wazuh
# server would cut the victim off from its own SIEM.
ALLOWLIST = {WAZUH_HOST}
# Never block the machines we protect: the victim's own addresses (LAN and Tailscale).
ALLOWLIST |= {ip for ip in os.environ.get("PROTECTED_HOSTS", "").split(",") if ip}

# A real attacker uses a handful of servers, files or accounts. If one stage
# of one incident wants to act on more targets than this, hold it for an analyst.
MAX_TARGETS_PER_STAGE = 5
