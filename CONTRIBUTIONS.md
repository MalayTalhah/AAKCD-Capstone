# Contributions

Numbers come from `git shortlog` and `git blame -M -C` on this repository's `HEAD`, text files only (PDFs excluded). Line counts include comments and docs, so they show where code came from, not how hard it was.

| Person | GitHub handles in history | Commits | Lines surviving in HEAD | Where |
|---|---|---|---|---|
| Talhah Mohd Zairil | MalayTalhah | 9 | 2,250 | `agents/response_orchestrator/` |
| Francesco Scarfone | fscarf05 | 20 | 2,676 | `agents/delivery/`, `shared/`, `evaluation/`, `wazuh/`, `docs/`, `test_samples/`, `main.py` |
| Suraj | Skazi17 | 4 | 1,188 | `agents/reconnaissance/` |
| Saihaj Singh | 5aihaj | 13 | 923 | `agents/command_control/`, most of `tests/` |
| Uzzy8 | Uzzy8 | 7 | 371 | `agents/installation/`, demo PDFs in `tests/` |
| Asher Khan | Asher Khan | 11 | 253 | `agents/exploitation/` |

Line counts below were taken before `correlator.py` was restored. Its 131 lines add to Talhah's total.

Notes on reading these numbers:

- 7 further commits are authored as "Talhah Mohd Zairil". They are the merge, rename and README commits that built this repository. They add no teammate code of their own. The 2,102 lines blamed to that name are the Response Orchestrator source files added in one commit from Talhah's 24 Oct archive, so they are his work and are counted in the 2,250 above.
- Francesco's total merges his two git identities (`fscarf05`, `Francesco Scarfone`). Saihaj's merges `Saihaj Singh` and `5aihaj`. Both merges are inferred from names and emails, so each person should confirm theirs.
- The orchestrator's `config.py` was changed from the original to read credentials from environment variables. Every other teammate file is byte-identical to the original repository.

## Talhah's part

The Response Orchestrator and dashboard in `agents/response_orchestrator/`: alert polling, normalisation, correlation into incidents, the rule-based response playbook with safety checks, and the read-only dashboard with statistics and summaries.

He did not write the five detection agents, the shared alert schema, the Wazuh rules or the evaluation code.

## Known gaps

- `correlator.py` was truncated on GitHub. This repo uses the full 24 Oct version from Talhah's own machine.
- `wazuh_client.py` and the victim-side response scripts are not in the repository.
- Only the Reconnaissance and Delivery agents have full READMEs.
