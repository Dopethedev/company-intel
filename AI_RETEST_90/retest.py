"""Black-box CLI regression checks. Run from project root using Python 3.10+.
No builds. The release CLI runs in disposable directories with offline/replay only.
Default records a baseline. Add --check to fail on any unmet expectation.
"""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

root = Path.cwd()
binary = (root / "target/release" / ("intel.exe" if os.name == "nt" else "intel"))
demo = root / "fixtures/demo_companies.csv"
fixture = root / "fixtures/demo_replay.json"
passed, failed = [], []

def test(label, ok, info=""):
    (passed if ok else failed).append(label)
    print(f"{'PASS' if ok else 'UNMET'} {label} {info}".rstrip())

def run(db, *args, replay=False, fmt="json", expected=(0,)):
    mode = ["--replay", fixture] if replay else ["--offline"]
    proc = subprocess.run([binary, "--format", fmt, "--data-dir", db, *mode, *args],
                          cwd=work, capture_output=True, encoding="utf-8", timeout=60)
    if proc.returncode not in expected:
        raise RuntimeError((args, proc.returncode, proc.stderr[:350], proc.stdout[:200]))
    return proc.stdout

def obj(db, *args, **kwargs):
    return json.loads(run(db, *args, **kwargs))

def physical_lines(label, db, *args, **kwargs):
    raw = run(db, *args, fmt="jsonl", **kwargs)
    lines = raw.rstrip("\r\n").split("\n") if raw.strip() else []
    try:
        records = [json.loads(line) for line in lines]
        ok = bool(records) and all(isinstance(r, dict) for r in records)
    except ValueError:
        ok = False
    test("jsonl/"+label, ok, f"physical_lines={len(lines)}")

def verify(manifest, complete):
    v = obj(recipient, "verify", manifest)
    return v.get("ok") is True and v.get("complete") is complete

def sweep():
    result = obj(state, "enrich", demo, "--output", work/"clean.csv",
                 replay=True, expected=(0,2))
    rid = result["run_id"]
    test("control/complete",result["status"]=="completed" and verify(work/"clean.manifest.json",True))
    clean = (work/"clean.csv").read_bytes()
    for n in range(10):
        d = work/f"budget-{n}"
        d.mkdir()
        p = d/"paused"
        x = obj(d/"db", "enrich", demo, "--max-requests", str(n),
                "--output", p.with_suffix(".csv"), replay=True, expected=(0,2,5))
        is_done = x["status"]=="completed"
        m = p.with_suffix(".manifest.json")
        snapshot = {f:f.read_bytes() for f in d.glob("paused.*")}
        with p.with_suffix(".csv").open(encoding="utf-8-sig",newline="") as f:
            rows = list(csv.DictReader(f))
        ev = [json.loads(s) for s in p.with_suffix(".evidence.jsonl").read_bytes().splitlines()]
        ok = (len(rows)==len(ev)==5 and verify(m,is_done) and
              x["requests_this_invocation"]<=n and
              x["completed_rows"]+x["pending_rows"]+x["deferred_rows"]==5 and
              all(a["ci_row_key"]==e["row_key"] and e["row_index"]==i and
                  ((e["status"]=="done" and e["record"] is not None) or
                   (e["status"] in ("deferred","pending") and e["record"] is None
                    and not a["ci_legal_name"] and not a["ci_open_postings"]))
                  for i,(a,e) in enumerate(zip(rows,ev),1)))
        final = p.with_suffix(".csv")
        if not is_done:
            final = d/"finished.csv"
            y = obj(d/"db","enrich","--resume",x["run_id"],"--output",final,
                    replay=True,expected=(0,2))
            ok = (ok and y["status"]=="completed" and y["run_id"]==x["run_id"]
                  and verify(d/"finished.manifest.json",True))
        test(f"resume/budget-{n}",ok and final.read_bytes()==clean and
             all(path.read_bytes()==b for path,b in snapshot.items()),x["status"])
    return rid

def machine_output(rid):
    pack = work/"clean.zip"
    physical_lines("lookup",state,"lookup","--lei","549300DEMO0000000001",replay=True)
    physical_lines("dry-run",state,"enrich",demo,"--dry-run")
    physical_lines("enrich",state,"enrich",demo,"--output",work/"again.csv",
                   replay=True,expected=(0,2))
    physical_lines("runs-list",state,"runs","list")
    physical_lines("runs-show",state,"runs","show",rid)
    physical_lines("runs-export",state,"runs","export",rid,"--output",work/"copy.csv")
    physical_lines("runs-diff",state,"runs","diff",rid,rid)
    physical_lines("explain",state,"explain",rid,"--row-index","1","--field","legal_name")
    physical_lines("sources",state,"sources","status")
    physical_lines("datasets",state,"datasets","list")
    physical_lines("cache",state,"cache","stats")
    physical_lines("verify",recipient,"verify",work/"clean.manifest.json")
    physical_lines("pack",recipient,"bundle","pack",work/"clean.manifest.json","--output",pack)
    physical_lines("inspect",recipient,"bundle","inspect",pack)
    physical_lines("bundle-verify",recipient,"bundle","verify",pack)
    physical_lines("bundle-explain",recipient,"bundle","explain",pack,"--row-id","1","--field","legal_name")
    physical_lines("unpack",recipient,"bundle","unpack",pack,"--output-dir",work/"restored")
    test("roundtrip/exact", all((work/"restored"/f.name).read_bytes()==f.read_bytes()
                               for f in (work/"clean.csv",work/"clean.evidence.jsonl",work/"clean.manifest.json")))
    test("roundtrip/no-recipient-db",not any(recipient.rglob("intel.db*")))

def page_edges():
    for n in (0,1,127,128,129,255,256,257):
        f = work/f"input-{n}.csv"
        ids = ["r1","literal__dup3","@acct","'@acct","München,東京","001","1"]
        with f.open("w",encoding="utf-8-sig",newline="") as out:
            w=csv.writer(out)
            w.writerow(["ExternalRef","LEI","notes","ci_row_id","company_intel_row_key"])
            for i in range(n):
                k = ids[i] if i<len(ids) else "acct-"+str(i)
                w.writerow([k,"549300DEMO0000000001","line one\nline two, \"quoted\"","keep1","keep2"])
        dest=work/f"page-{n}.csv"
        a=obj(state,"enrich",f,"--map","row_id=ExternalRef","--output",dest,
              replay=True,expected=(0,2))
        m=dest.with_suffix(".manifest.json")
        info=json.loads(m.read_bytes())
        prefix=info["column_prefix"]
        with dest.open(encoding="utf-8-sig",newline="") as out:
            records=list(csv.DictReader(out))
        keys=[x[prefix+"row_key"] for x in records]
        want=["rk1:"+(ids[i] if i<len(ids) else "acct-"+str(i)).encode().hex() for i in range(n)]
        test(f"page/{n}",a["total_rows"]==n and keys==want and verify(m,True)
             and all(x["notes"]=='line one\nline two, "quoted"' and x["ci_row_id"]=="keep1"
                     and x["company_intel_row_key"]=="keep2" for x in records))

if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("--check",action="store_true")
    opt=ap.parse_args()
    print("binary_sha256",hashlib.sha256(binary.read_bytes()).hexdigest())
    with tempfile.TemporaryDirectory(prefix="company-intel-retest-") as tmp:
        work=Path(tmp)
        state=work/"state"
        recipient=work/"recipient"
        for name,func in [("sweep",sweep),("machine-output",lambda:machine_output(run_id)),("pages",page_edges)]:
            try:
                value=func()
                if name=="sweep":
                    run_id=value
            except Exception as err:
                test(name+"/unexpected",False,str(err)[:400])
    print("Passed",len(passed),"Unmet",len(failed))
    raise SystemExit(int(opt.check and bool(failed)))
