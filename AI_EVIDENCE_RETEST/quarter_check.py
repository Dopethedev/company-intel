"""Feature acceptance tests, synthetic three-table subset only, no downloads.
Run from project root after adding form-d --from-quarter DIR.
"""
import csv
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

BIN=Path("target/release/intel"+(".exe" if os.name=="nt" else "")).resolve()
DEMO=Path(__file__).resolve().parent/"synthetic_quarter"
expected=[("0000999001","0000999001-24-000010","0000999001-24-000030","2024-03-11","5000000","3000000",1),
          ("0000999001","0000999001-24-000020","0000999001-24-000020","2024-02-02","7000000","2000000",0)]
fails=[]

def verify(label,condition):
    print(("PASS" if condition else "UNMET"),label)
    if not condition:
        fails.append(label)

def execute(d,mode="json"):
    return subprocess.run([BIN,"--offline","--data-dir",d.parent/"state","--format",mode,
                           "form-d","--from-quarter",d],cwd=d.parent,capture_output=True,
                          text=True,encoding="utf-8",timeout=30)

def results(proc,mode):
    if proc.returncode!=0:
        return []
    try:
        records=json.loads(proc.stdout) if mode=="json" else [json.loads(l) for l in proc.stdout.splitlines()]
        return sorted((r["cik"],r["offering_key"],r["latest_accession"],r["latest_filing_date"],
                       r["total_offering_amount"],r["total_amount_sold"],r["amendment_count"]) for r in records)
    except (TypeError,ValueError,KeyError):
        return []

def edit(d,table,kind):
    p=d/(table+".tsv")
    rows=list(csv.reader(p.read_text(encoding="utf-8").splitlines(),delimiter="\t"))
    if kind=="reverse":
        rows=[rows[0]]+rows[1:][::-1]
    if kind=="tie":
        rows[1][1]="Yes"
    if kind=="missing":
        rows.pop()
    if kind=="duplicate":
        rows.append(rows[2])
    if kind=="no-primary":
        for r in rows[1:]:
            r[1]="No"
    with p.open("w",newline="",encoding="utf-8") as f:
        csv.writer(f,delimiter="\t",lineterminator="\n").writerows(rows)

with tempfile.TemporaryDirectory(prefix="synthetic-formd-") as tmp:
    root=Path(tmp)
    d=Path(shutil.copytree(DEMO,root/"sample"))
    for mode in ("json","jsonl"):
        proc=execute(d,mode)
        verify("three-table-"+mode,results(proc,mode)==expected)
    for t in ("FORMDSUBMISSION","OFFERING","ISSUERS"):
        edit(d,t,"reverse")
    verify("different-row-order",results(execute(d),"json")==expected)
    edit(d,"OFFERING","duplicate")
    verify("exact-duplicate",results(execute(d),"json")==expected)
    for table,kind in [("ISSUERS","tie"),("ISSUERS","no-primary"),("OFFERING","missing")]:
        d=Path(shutil.copytree(DEMO,root/kind))
        edit(d,table,kind)
        p=execute(d)
        verify("reject-"+kind,p.returncode==3 and not results(p,"json"))
    d=Path(shutil.copytree(DEMO,root/"absent"))
    (d/"ISSUERS.tsv").unlink()
    verify("missing-table",execute(d).returncode==3)
print("Passed",8-len(fails),"Unmet",len(fails))
raise SystemExit(int(bool(fails)))
