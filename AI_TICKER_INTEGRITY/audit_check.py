"""Acceptance for the proposed 'runs audit-tickers' command. Python 3.10+.
Builds old synthetic runs with the exact pre-fix release. Run from project root.
Use --baseline-bin to point to a saved pre-fix executable after rebuilding intel.
The script never touches a user database or makes provider calls.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import probe as q

OLD="025e61e8186b5e1abe0cdaaeaf3001b4705e534c5eee1737d8120a7280fbadd1"
ap=argparse.ArgumentParser()
ap.add_argument("--baseline-bin",type=Path,default=q.BIN)
opt=ap.parse_args()
current=q.BIN
legacy=opt.baseline_bin.resolve()
if hashlib.sha256(legacy.read_bytes()).hexdigest()!=OLD:
    raise SystemExit("Pass --baseline-bin with a saved copy of the release SHA-256 "+OLD)

def check(label,ok,detail=""):
    q.check(label,ok,detail)

def audit(run_id):
    p=q.call(state,"runs","audit-tickers",run_id)
    try:
        report=json.loads(p.stdout)
    except ValueError:
        report={}
    return p.returncode,report

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

with tempfile.TemporaryDirectory(prefix="intel-old-run-") as tmp:
    q.root=Path(tmp)
    q.BIN=legacy
    state=q.root/"sample-db"
    fx=json.loads(q.FIX.read_bytes())
    k="https://data.sec.gov/submissions/CIK"+q.A+".json"
    second=copy.deepcopy(fx["responses"][k])
    second["body"].update(cik=q.B,name="SYNTHETIC ORBITAL LABS CORP",tickers=["SORB","SACME"],exchanges=["NYSE","NYSE"])
    fx["responses"][k.replace(q.A,q.B)]=second
    q.fixture=q.put("two.json",fx)
    v1=q.activate(state)
    source=q.put("rows.csv",q.TABLE)
    p,_,_,_=q.enrich(state,"pause",source,limit=1)
    clean,_,control,_=q.enrich(state,"clean",source)
    q.activate(state,q.SECOND,date="2026-02-02")
    bad,m,records,_=q.enrich(state,"inconsistent",resume=p["run_id"])
    assert q.ciks(control[1])==[q.A] and q.ciks(records[1])==[q.B]
    assert m["dataset_pins"]["sec-tickers"]["sha256"]==v1["sha256"]
    baseline={f:digest(f) for f in q.root.glob("*.out.*")}
    q.BIN=current
    code,a=audit(clean["run_id"])
    check("audit-clean",code==0 and a.get("ok") is True and a.get("checked_rows")==2 and a.get("mismatched_rows")==0,f"exit={code}")
    code,b=audit(bad["run_id"])
    check("audit-drift",code==2 and b.get("ok") is False and b.get("checked_rows")==2 and b.get("mismatched_rows")==1,f"exit={code}")
    hits=b.get("findings",[])
    check("specific-affected-row",len(hits)==1 and hits[0].get("row_id")=="two" and hits[0].get("row_key")=="rk1:74776f"
          and hits[0].get("expected_ciks")==[q.A] and hits[0].get("observed_ciks")==[q.B])
    check("audited-pin",b.get("dataset_version")==v1["version"] and b.get("dataset_sha256")==v1["sha256"])
    check("sample-label",b.get("synthetic_demo") is True)
    check("unchanged-bundles",bool(b) and baseline=={f:digest(f) for f in q.root.glob("*.out.*")})
    if b:
        q.cli(state,"runs","export",bad["run_id"],"--output",q.root/"readback.csv",ok=(0,2))
        rec=json.loads((q.root/"readback.evidence.jsonl").read_bytes().splitlines()[1])["record"]
        check("history-preserved",q.ciks(rec)==[q.B])
        code2,b2=audit(bad["run_id"])
        check("repeatable",code2==code and b2.get("findings")==hits and len(hits)==1)
print("Passed",len(q.passed),"Unmet",len(q.failed))
raise SystemExit(int(bool(q.failed)))
