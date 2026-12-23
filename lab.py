"""ScopeCheck: deterministic, offline access-control regression lab."""
from itertools import product
from pathlib import Path
from html import escape
import json
import argparse

# Independent policy specification. Entries list permitted actions only.
SPEC = {
    "member": {"own": ["read", "edit"]},
    "reviewer": {"own": ["read"], "peer": ["read"]},
    "manager": {"own": ["read", "edit", "archive"],
                "peer": ["read", "edit", "archive"]},
    "guest": {},
}
# Synthetic recorded decisions for the earlier release, in action order.
BASELINE = {
    "member":   ("110", "100", "000"),
    "reviewer": ("100", "110", "100"),
    "manager":  ("111", "111", "001"),
    "guest":    ("000", "000", "000"),
}
RELATIONS = ("own", "peer", "external")
ACTIONS = ("read", "edit", "archive")


def authorize(role, relation, action):
    """Revised in-memory policy. Unknown inputs fail closed."""
    if relation not in ("own", "peer"):
        return False
    if role == "manager":
        return action in ACTIONS
    if role == "reviewer":
        return action == "read"
    return role == "member" and relation == "own" and action in ("read", "edit")


def evaluate(policy=authorize):
    rows = []
    for role, rel, action in product(SPEC, RELATIONS, ACTIONS):
        expected = action in SPEC[role].get(rel, [])
        before = BASELINE[role][RELATIONS.index(rel)][ACTIONS.index(action)] == "1"
        after = policy(role, rel, action)
        if type(after) is not bool:
            raise TypeError("Policy must return a boolean")
        rows.append(dict(role=role, relation=rel, action=action,
                         expected=expected, before=before, after=after))
    return rows


def failures(rows, version):
    return [r for r in rows if r[version] != r["expected"]]


def publish(rows, folder):
    folder.mkdir(exist_ok=True, parents=True)
    (folder / "decisions.json").write_text(json.dumps(rows, indent=2)+"\n", encoding="utf8")
    parts = ['''<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ScopeCheck | Authorization review</title>
<style>body{font:17px system-ui;color:#142942;background:#f4f8fa;margin:5% auto;padding:0 4%;max-width:980px}
h1{font-size:2.6rem;margin-bottom:0}strong{color:#006757}div{overflow:auto}
table{border-collapse:collapse;width:100%;background:white}th,td{padding:.65rem;text-align:left;border-bottom:1px solid #d3dee4}
th{background:#142942;color:white} .bad{color:#982e14;background:#ffe7da;font-weight:bold}
select{font:inherit;padding:.3rem;margin:1rem}caption{text-align:left;padding:1rem 0}</style>
<h1>ScopeCheck</h1><p>Offline authorization review of synthetic document permissions</p>''']
    parts.append(f'<strong>{len(rows)} cases</strong> / {len(failures(rows,"before"))} baseline mismatches / {len(failures(rows,"after"))} retest mismatches')
    parts.append('''<br><label>Show<select id="mode"><option value="all">All decisions</option>
<option value="before">Baseline mismatches</option><option value="after">Retest mismatches</option>
<option value="external">Other tenant</option></select></label><output id="count"></output>
<div><table><caption>Peer means another owner in the same tenant. External means another tenant.</caption>
<thead><tr><th>Role<th>Document<th>Action<th>Expected<th>Baseline<th>Retest</tr></thead><tbody>''')
    for r in rows:
        tags = [v for v in ("before","after") if r[v] != r["expected"]]
        parts.append('<tr class="'+' '.join(tags+[r["relation"]])+'">')
        for k in ("role","relation","action","expected","before","after"):
            v = r[k]
            text = ("Allow" if v else "Deny") if isinstance(v, bool) else escape(v)
            parts.append('<td class="'+('bad' if k in tags else '')+'">'+text+(' *' if k in tags else '')+'</td>')
        parts.append('</tr>')
    parts.append('''</tbody></table></div><p>* Decision differs from the approved policy.</p>
<script>const mode=document.querySelector('#mode');
function filter(){let n=0; for(const row of document.querySelectorAll('tbody tr')){
row.hidden=mode.value!=='all'&&!row.classList.contains(mode.value);if(!row.hidden)n++}
document.querySelector('#count').textContent=n+' cases shown';}
mode.onchange=filter;filter()</script></html>''')
    (folder / "report.html").write_text("\n".join(parts), encoding="utf8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("evidence"))
    parser.add_argument("--check", choices=["before","after"], default="after")
    args = parser.parse_args()
    rows = evaluate()
    publish(rows, args.out)
    for version in ("before", "after"):
        errors = failures(rows, version)
        print(version, len(errors), "mismatches in", len(rows), "cases")
        for r in errors:
            print(" ", r["role"], r["relation"], r["action"])
    raise SystemExit(int(bool(failures(rows, args.check))))
