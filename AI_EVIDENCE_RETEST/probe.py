"""Black-box integration tests. From the project root, run with Python 3.10+.
Disposable state only. Offline reads or the local fixture transport. No packages.
The default run records the baseline. --check returns 1 on unmet requirements.
"""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

BIN = Path("target/release/intel"+(".exe" if os.name=="nt" else "")).resolve()
FIX = Path("fixtures/demo_replay.json").resolve()
UK = Path("fixtures/companies_house_sample.csv").resolve()
CIK = "0000999001"
LEI = "549300DEMO0000000001"
OTHER = "549300NORTH000000001"
SEC = "https://data.sec.gov/submissions/CIK"+CIK+".json"
GLEIF = "https://api.gleif.org/api/v1/lei-records/"+LEI
GH = "https://boards-api.greenhouse.io/v1/boards/meridiancloud/jobs"
passed,failed=[],[]

def check(label,ok,detail=""):
    (passed if ok else failed).append(label)
    print(("PASS " if ok else "UNMET")+f" {label:32} {detail}".rstrip())

def run(*args,fx=None,sample=False,ok=(0,)):
    flags=["--offline"] if fx is None else ["--replay",fx]
    if sample:
        flags+=["--sample-dataset"]
    p=subprocess.run([BIN,"--data-dir",db,"--format","json",*flags,*args],
                     capture_output=True,text=True,encoding="utf-8",timeout=35,cwd=root)
    if p.returncode not in ok:
        raise RuntimeError((args,p.returncode,p.stderr[:320],p.stdout[:160]))
    return p.stdout

def cli(*args,**kw):
    return json.loads(run(*args,**kw))

def fixture(name,key,edit):
    f=json.loads(FIX.read_bytes())
    edit(f["responses"][key]["body"])
    path=root/(name+".replay.json")
    path.write_text(json.dumps(f),encoding="utf-8")
    return path

def enrich(name,table,fx,sample=False):
    inp=root/(name+".input.csv")
    inp.write_bytes(table.encode())
    out=root/(name+".csv")
    res=cli("enrich",inp,"--output",out,fx=fx,sample=sample,ok=(0,2))
    assert res["status"]=="completed"
    env=json.loads((root/(name+".evidence.jsonl")).read_text(encoding="utf-8"))
    with out.open(encoding="utf-8-sig",newline="") as f:
        row=next(csv.DictReader(f))
    return res["run_id"],env["record"],row

def lookup(fx,*args):
    return cli("lookup",*args,fx=fx,ok=(0,2))

def timeline(rid):
    return cli("history","timeline","--run-id",rid,"--row-id","acct")

def identity():
    good=lookup(FIX,"--cik",CIK)
    check("sec-valid-control",good["identity_state"]=="verified" and good["fields"]["cik"]["value"]==CIK)
    equal=fixture("unpadded",SEC,lambda b:b.update(cik=999001))
    check("sec-numeric-equivalent",lookup(equal,"--cik",CIK)["identity_state"]=="verified")
    def sec_wrong(b):
        b.update(cik="0000999002",name="SYNTHETIC OTHER INC",tickers=["OTHER"])
    for label,edit in [
        ("wrong",sec_wrong),
        ("absent",lambda b:b.pop("cik")),
        ("invalid",lambda b:b.update(cik="unknown")),
        ("empty",lambda b:b.clear())]:
        f=fixture("sec-"+label,SEC,edit)
        r=lookup(f,"--cik",CIK)
        legal=set(r.get("fields",{})) & {"cik","legal_name","latest_filing","tickers","exchanges","sic","registrant_name","filer_name","website"}
        check("sec-"+label,r["identity_state"] not in ("verified","user_selected") and not legal,
              f"state={r['identity_state']} fields={sorted(legal)}")
        if label=="wrong":
            rid,rec,row=enrich("wrong-issuer","row_id,CIK\nacct,"+CIK+"\n",f)
            events=timeline(rid)["events"]
            check("wrong-issuer-timeline",not events and rec["identity_state"]!="verified",
                  f"state={rec['identity_state']} events={len(events)}")
            check("wrong-issuer-csv",not row["ci_legal_name"] and row["ci_identity_state"]!="verified",
                  f"state={row['ci_identity_state']}")
    check("gleif-valid-control",lookup(FIX,"--lei",LEI)["identity_state"]=="verified")
    def both(b):
        b["data"]["id"]=OTHER
        b["data"]["attributes"]["lei"]=OTHER
    for label,edit in [
        ("conflicting-ids",lambda b:b["data"].update(id=OTHER)),
        ("wrong-resource",both),
        ("wrong-attribute",lambda b:b["data"]["attributes"].update(lei=OTHER))]:
        f=fixture("gleif-"+label,GLEIF,edit)
        r=lookup(f,"--lei",LEI)
        check("gleif-"+label,r["identity_state"] not in ("verified","user_selected") and
              not (set(r.get("fields",{})) & {"lei","legal_name","registry_id"}),
              f"state={r['identity_state']} candidates={len(r.get('candidates',[]))}")

def timefacts():
    table="row_id,CIK\nacct,"+CIK+"\n"
    rid,r,_=enrich("filings",table,FIX)
    events=timeline(rid)["events"]
    check("latest-control",len(events)==1 and events[0]["event_date"]=="2026-11-12")
    def reverse(b):
        for values in b["filings"]["recent"].values():
            values.reverse()
    def invalid(b):
        b["filings"]["recent"]["filingDate"][0]="2026-02-30"
    def amended(b):
        b["filings"]["recent"]["form"][0]="10-K/A"
    for label,edit,expected in [("reordered",reverse,"2026-11-12"),("bad-date",invalid,"2026-02-20"),("amended",amended,"2026-11-12")]:
        fx=fixture(label,SEC,edit)
        rid,r,_=enrich(label,table,fx)
        events=timeline(rid)["events"]
        dates=[e["event_date"] for e in events]
        date=r["fields"].get("latest_filing",{}).get("value",{}).get("filing_date")
        ok=(date==expected and expected in dates and "2026-02-30" not in dates)
        if label=="bad-date":
            ok=ok or (date is None and not events)
        check("filing-"+label,ok,f"selected={date} timeline={dates}")
    check("synthetic-timeline-origin",bool(timeline(rid).get("synthetic_demo")) or
          "synthetic" in json.dumps(timeline(rid).get("warnings",[])).lower(),
          f"keys={list(timeline(rid))}")
    run("datasets","update","companies-house-basic","--from",UK,sample=True)
    rid,rec,_=enrich("uk","row_id,country,registry,number\nacct,GB,GB,00987654\n",FIX,sample=True)
    t=timeline(rid)
    events=t["events"]
    check("uk-incorporation-iso",any(e["event_date"]=="2019-09-19" for e in events),
          [e["event_date"] for e in events])
    check("uk-incorporation-type",any(e["event_kind"] in ("incorporation","entity_incorporation") for e in events),
          [e["event_kind"] for e in events])

def jobs():
    table=f"row_id,LEI,Website\nacct,{LEI},meridian-cloud.example\n"
    original,old,_=enrich("jobs0",table,FIX)
    check("two-jobs-control",old["fields"]["open_postings"]["value"]==2)
    def all_bad(b):
        for job in b["jobs"]:
            job.pop("id")
    def mixed(b):
        b["jobs"][1].pop("id")
    def blank(b):
        b["jobs"][1]["id"]="  "
    def clash(b):
        b["jobs"][1]["id"]=b["jobs"][0]["id"]
    def empty(b):
        b.update(jobs=[],meta={"total":0})
    def truncated(b):
        b["jobs"].pop()
    def changed(b):
        b["jobs"][0]["title"]="Site Engineer"
    for label,edit in [("zero",empty),("edit",changed),("truncated",truncated),
                       ("missing",all_bad),("mixed",mixed),("blank",blank),("clash",clash)]:
        f=fixture("jobs-"+label,GH,edit)
        new,rec,row=enrich("next-"+label,table,f)
        hist=cli("history","jobs","--old-run",original,"--new-run",new,"--row-id","acct")
        cli("watch","create",label)
        cli("watch","add",label,"--run-id",original,"--row-id","acct")
        report=cli("watch","check",label,"--run-id",new)
        business=[a["kind"] for a in report["new_alerts"] if a["class"]=="business_change"]
        removed=sum(len(b["delta"]["no_longer_listed"]) for b in hist["boards"])
        count=rec["fields"].get("open_postings",{}).get("value")
        summary=f"count={count} history={hist['status']} removed={removed} alerts={business}"
        if label=="zero":
            check("genuine-zero",count==0 and row["ci_open_postings"]=="0" and removed==2
                  and "observed_jobs_changed" in business,summary)
        elif label=="edit":
            check("title-change",count==2 and removed==0 and
                  sum(len(b["delta"]["changed"]) for b in hist["boards"])==1,summary)
        else:
            check("board-"+label+"-total",count is None and not row["ci_open_postings"],summary)
            check("board-"+label+"-history",removed==0 and hist["status"]!="compared",summary)
            check("board-"+label+"-watch",not business and bool(report["new_alerts"]),summary)

if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("--check",action="store_true")
    opt=ap.parse_args()
    print("release sha256",hashlib.sha256(BIN.read_bytes()).hexdigest())
    with tempfile.TemporaryDirectory(prefix="intel-evidence-") as path:
        root=Path(path)
        db=root/"state"
        for section in (identity,timefacts,jobs):
            try:
                section()
            except Exception as e:
                check(section.__name__+"/error",False,repr(e)[:450])
    print("Passed",len(passed),"Unmet",len(failed))
    raise SystemExit(int(opt.check and bool(failed)))
