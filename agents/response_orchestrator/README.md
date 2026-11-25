# Response Orchestrator and dashboard

Author: Talhah Mohd Zairil (GitHub: MalayTalhah)

The Response Orchestrator receives alerts from the five detection agents through Wazuh, groups them into incidents, and decides and carries out a response for each kill chain stage. A read-only web dashboard shows the incidents, the responses and the statistics.

## How it works

1. `poller.py` fetches new alerts from the Wazuh indexer every `POLL_SECONDS`.
2. `normalizer.py` converts each alert to one common shape.
3. `correlator.py` groups alerts that fall inside a 30 minute window into incidents.
4. `responder.py` holds the playbook. Rules decide the response, and Wazuh active response carries it out. No AI makes or carries out a response, so each action is predictable and explainable.

| Kill chain stage | Responses, best first |
|---|---|
| Reconnaissance | `firewall-drop` |
| Delivery | `quarantine-file`, then `firewall-drop` |
| Exploitation | `kill-process`, then `firewall-drop` |
| Installation | `quarantine-file`, then `disable-account` |
| Command and control | `block-outbound` |

Safety checks in `responder.py` refuse to block allowlisted, loopback, multicast, broadcast or link-local addresses, refuse to quarantine files in system folders, refuse to disable `root` or `wazuh`, and hold a stage for an analyst when it wants to act on more than `MAX_TARGETS_PER_STAGE` targets. `DRY_RUN = True` in `config.py` logs decisions without sending them.

## Dashboard

- `dashboard.py` serves the incidents, responses and statistics. It never changes a response.
- `stats.py` and `charts.py` calculate the figures with no AI.
- `summarizer.py` writes plain-English incident summaries through the Groq API, with a rule-based fallback when no key is set.
- `demo_data.py` provides sample data (`python3 dashboard.py --folder demo/`).

## Configuration

`config.py` reads every credential and address from environment variables:
`WAZUH_HOST`, `WAZUH_INDEXER_PASS`, `WAZUH_API_PASS`, `GROQ_API_KEY`, and `PROTECTED_HOSTS` (comma-separated IPs the orchestrator must never block). Never commit real values.

The dashboard needs Flask. Tests are in `tests/`.

## Known gaps

- `wazuh_client.py`, which `poller.py` and `responder.py` import, is not in this repository yet.
- The custom response scripts (`quarantine-file`, `kill-process`, `block-outbound`) that `config.py` expects on the victim machines are not in this repository yet.
- `correlator.py` is the 6 Oct version and it is cut off at line 61 in the original upload (`new_incident = {` never closes), so it does not compile. Restore the full file from your local copy before running anything.
- The code has not been run from this repository layout.
