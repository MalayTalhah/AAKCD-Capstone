# AAKCD: Agentic AI-Based Cyber Kill Chain Defence Framework

UTS Cybersecurity Capstone project. A team built defensive agents that watch for activity at different stages of the Cyber Kill Chain, plus an orchestrator that groups their alerts into incidents and responds.

This repository combines the team's work into one layout. Every folder names its owner in an `OWNER.md` file, and git history keeps each author's original commits.

## Who built what

| Component | Folder | Author | GitHub |
|---|---|---|---|
| Reconnaissance Agent | `agents/reconnaissance/` | Suraj | Skazi17 |
| Delivery Agent, shared alert schema, evaluation, Wazuh delivery rules | `agents/delivery/`, `shared/`, `evaluation/`, `wazuh/` | Francesco Scarfone | fscarf05 |
| Exploitation Agent | `agents/exploitation/` | Asher Khan | not shown in git |
| Installation Agent | `agents/installation/` | Uzzy8 | Uzzy8 |
| Command and Control Agent and its tests | `agents/command_control/`, `tests/` | Saihaj Singh | 5aihaj |
| Response Orchestrator and dashboard | `agents/response_orchestrator/` | Talhah Mohd Zairil | MalayTalhah |

See [CONTRIBUTIONS.md](CONTRIBUTIONS.md) for commit and line counts.

## Layout

```
agents/
  reconnaissance/        Suraj
  delivery/              Francesco
  exploitation/          Asher
  installation/          Uzzy8
  command_control/       Saihaj
  response_orchestrator/ Talhah
shared/                  common alert schema (Francesco)
wazuh/                   Wazuh rules and integration notes (Francesco)
evaluation/              Delivery Agent evaluation (Francesco)
tests/                   tests and fixtures (Saihaj, Francesco) and demo guides (Uzzy8)
test_samples/            sample files for the Delivery Agent (Francesco)
docs/                    project documentation
main.py                  runs the Delivery Agent file scan (Francesco)
```

## Status notes

- The Delivery Agent imports the alert schema from `shared/`. The Reconnaissance Agent keeps its own copy of the schema in its folder.
- The Installation Agent has a Windows collector only.
- Only the Reconnaissance and Delivery agents have full READMEs. The Command and Control, Exploitation and Installation READMEs are still placeholders, so ask the owner how to run them.
- The Response Orchestrator lists its open gaps in its own README.

Never commit passwords, API keys or tokens. Components that need keys read them from environment variables.
