# wazuh_client.py - the only file that talks to Wazuh over the network.
# Everything else in the orchestrator works on plain Python data, so it
# never needs to know how Wazuh's APIs work.
import requests
import urllib3

import config

# The lab uses Wazuh's self-signed certificates, so we skip verification.
# A real deployment would trust the Wazuh certificate authority instead.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def fetch_alerts_since(checkpoint, size=100):
    """Return up to `size` alerts newer than `checkpoint`, oldest first.
    Skips agent 000, which is the Wazuh manager monitoring itself."""
    query = {
        "size": size,
        "sort": [{"@timestamp": {"order": "asc"}}],
        "query": {
            "bool": {
                "filter": [{"range": {"@timestamp": {"gt": checkpoint}}}],
                "must_not": [{"term": {"agent.id": "000"}}],
            }
        },
    }
    r = requests.post(
        f"{config.INDEXER_URL}/wazuh-alerts-*/_search",
        auth=(config.INDEXER_USER, config.INDEXER_PASS),
        json=query,
        verify=False,
        timeout=10,
    )
    r.raise_for_status()
    return [hit["_source"] for hit in r.json()["hits"]["hits"]]


def get_api_token():
    """Log in to the Wazuh server API and return a short-lived token."""
    r = requests.post(
        f"{config.API_URL}/security/user/authenticate?raw=true",
        auth=(config.API_USER, config.API_PASS),
        verify=False,
        timeout=10,
    )
    r.raise_for_status()
    return r.text.strip()


def run_active_response(agent_id, command, alert_data, custom=False):
    """Ask Wazuh to run an active response script on one agent.

    alert_data is passed to the script on the victim, which reads the
    evidence it needs from it (an IP, a file path, a process ID...).
    The "!" prefix runs the script in active-response/bin by name, for
    built-in and custom scripts alike. Wazuh 4.2+ rejects a "custom"
    field in the body with a 400, so the argument is kept only for
    readability and never sent."""
    body = {"command": f"!{command}", "alert": {"data": alert_data}}
    r = requests.put(
        f"{config.API_URL}/active-response",
        params={"agents_list": agent_id},
        headers={"Authorization": f"Bearer {get_api_token()}"},
        json=body,
        verify=False,
        timeout=10,
    )
    r.raise_for_status()
    return r.json()


if __name__ == "__main__":
    # Connection test only (reads data, changes nothing):
    #   python3 wazuh_client.py
    alerts = fetch_alerts_since("2026-01-01T00:00:00Z", size=3)
    print(f"Indexer OK: fetched {len(alerts)} alert(s)")
    for a in alerts:
        print(" -", a["@timestamp"], a["agent"]["name"],
              a["rule"]["id"], a["rule"]["description"])
    print("API OK: token starts", get_api_token()[:20] + "...")
