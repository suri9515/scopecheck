# ScopeCheck

**Can a document manager archive another tenant's records?** In this offline API authorization exercise, the simulated baseline says yes. The revised policy denies the action while retaining all 10 intended permissions.

[View the evidence](evidence/decisions.json) · [Download the interactive report](https://raw.githubusercontent.com/suri9515/scopecheck/main/evidence/report.html) (save as HTML and open locally)

## Reproduce the assessment

Use Python 3.10+ from the project directory. No packages, accounts, secrets or network connections are required. On Windows, use `py` in place of `python` if needed.

```sh
python -m unittest -v
python lab.py --check before
python lab.py --check after
```

The baseline intentionally returns exit code 1. The retest returns 0. Both commands write the same comparison to `evidence/report.html` and `evidence/decisions.json`. Use `--out demo` to write elsewhere. In the report, select **Baseline mismatches**, then **Other tenant** to check the isolation boundary.

## Access contract

Each role requests read, edit and archive actions on its own document, a peer's document in the same tenant, or an external tenant's document. The guest case still exercises all three relation labels to ensure ownership alone never grants access.

| Role | Own | Peer | External |
|---|---|---|---|
| Member | Read, edit | Deny | Deny |
| Reviewer | Read | Read | Deny |
| Manager | All three | All three | Deny |
| Guest | Deny | Deny | Deny |

## Findings and retest

Four roles × three document relationships × three actions give 36 unique decisions. The four deliberately seeded deviations all grant excess access. Priority reflects the hypothetical effect in this exercise.

| Priority | Original allowance | Potential impact | Revised decision |
|---|---|---|---|
| 1 | Manager archives external document | Disruption across tenants | Deny |
| 1 | Reviewer reads external document | Disclosure across tenants | Deny |
| 2 | Reviewer edits peer document | Unauthorized change | Deny |
| 2 | Member reads peer document | Unintended disclosure | Deny |

Enforce the tenant boundary before evaluating role permissions. Limit reviewers to reading and members to their own documents. Unknown inputs default to denial. All 26 required denials and 10 required allowances pass on retest. A separate test replaces the policy with a deny-all function and verifies that 10 mismatches appear.

## Evidence and limitations

`SPEC` records expected permissions independently of the revised function. `BASELINE` stores synthetic decisions as read/edit/archive bits for each relationship. Compare both with the same contract in `evaluate()`. The baseline is a fixture, so it cannot establish the original implementation's root cause. This lab does not send requests, authenticate identities, inspect live services or establish production security. A real deployment must also verify how trusted identity and ownership information reach the policy.
