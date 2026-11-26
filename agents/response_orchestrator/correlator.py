# correlator.py - groups related alerts into incidents and decides how
# serious each incident is. Incidents persist on disk between polling
# cycles, and close once they go quiet.
import json
import os
from datetime import datetime, timedelta, timezone

import config

INCIDENTS_FILE = "incidents.json"
CLOSED_INCIDENTS_FILE = "closed_incidents.json"
COUNTER_FILE = "incident_counter.json"

WINDOW = timedelta(minutes=config.TIME_WINDOW_MINUTES)


def parse_time(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _load_json(path, default):
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    return default


def _save_json(path, value):
    with open(path, "w") as f:
        json.dump(value, f, indent=2)


def load_incidents():
    return _load_json(INCIDENTS_FILE, [])


def save_incidents(incidents):
    _save_json(INCIDENTS_FILE, incidents)


def _next_incident_id():
    n = _load_json(COUNTER_FILE, {"next_id": 1})["next_id"]
    _save_json(COUNTER_FILE, {"next_id": n + 1})
    return n


def _rate(incident):
    """Severity rules. Plain, explainable, and the same every time."""
    alerts = incident["alerts"]
    confidences = {a["confidence"] for a in alerts}
    stages = set(incident["stages"]) - {"unknown"}
    correlated = len(alerts) > 1

    if correlated and ("high" in confidences or len(stages) >= 2):
        return "critical"   # a chain, or repeated high-confidence activity
    if "high" in confidences or len(alerts) >= config.REPEAT_THRESHOLD:
        return "high"       # one strong signal, or many weak ones
    if "medium" in confidences:
        return "medium"
    return "low"


def correlate(new_alerts, incidents):
    """Add each new alert to a matching open incident, or start a new one.
    Returns (incidents, touched) where touched lists the incidents that
    changed this cycle, in order."""
    touched = []

    for alert in new_alerts:
        alert_time = parse_time(alert["timestamp"])
        match = None
        for incident in incidents:
            if incident["identifier_value"] != alert["identifier_value"]:
                continue
            last_time = parse_time(incident["alerts"][-1]["timestamp"])
            if alert_time - last_time <= WINDOW:
                match = incident
                break

        if match is None:
            match = {
                "id": _next_incident_id(),
                "identifier_type": alert["identifier_type"],
                "identifier_value": alert["identifier_value"],
                "agent_ids": [],
                "stages": [],
                "alerts": [],
                "responded_stages": [],
                "responded_targets": [],
                "skipped_stages": [],
                "opened_at": alert["timestamp"],
            }
            incidents.append(match)

        match["alerts"].append(alert)
        if alert["agent_id"] and alert["agent_id"] not in match["agent_ids"]:
            match["agent_ids"].append(alert["agent_id"])
        if alert["kill_chain_stage"] not in match["stages"]:
            match["stages"].append(alert["kill_chain_stage"])
        if match not in touched:
            touched.append(match)

    for incident in touched:
        incident["correlated"] = len(incident["alerts"]) > 1
        incident["severity"] = _rate(incident)

    return incidents, touched


def close_expired(incidents, now=None):
    """Split incidents into (still_open, newly_closed). An incident closes
    once TIME_WINDOW_MINUTES pass with no new alert. Closing is about time
    only, never about whether a response already happened."""
    now = now or datetime.now(timezone.utc)
    still_open, newly_closed = [], []
    for incident in incidents:
        last_time = parse_time(incident["alerts"][-1]["timestamp"])
        if now - last_time > WINDOW:
            incident["closed_at"] = now.isoformat()
            newly_closed.append(incident)
        else:
            still_open.append(incident)
    return still_open, newly_closed


def archive_closed(newly_closed):
    """Keep closed incidents forever, for the report and the audit trail."""
    if newly_closed:
        history = _load_json(CLOSED_INCIDENTS_FILE, [])
        history.extend(newly_closed)
        _save_json(CLOSED_INCIDENTS_FILE, history)
