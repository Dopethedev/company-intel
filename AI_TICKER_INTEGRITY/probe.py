"""Company Intel public CLI, Python 3.10+ from the project root. Offline or
ReplayTransport only. All local state and variant files are disposable.
Baseline mode reports mismatches. --check exits 1 when any target is unmet.
"""
import argparse
import copy
import csv
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

BIN=Path("target/release/intel"+(".exe" if os.name=="nt" else "")).resolve()
FIX=Path("fixtures/demo_replay.json").resolve()
SAMPLE=Path("fixtures/sec_tickers_sample.json").resolve()
A="0000999001"
B="0000999002"
TABLE="row_id,ticker\none,SORB\ntwo,SACME\n"
FIRST=json.loads(SAMPLE.read_bytes())
SECOND=copy.deepcopy(FIRST)
SECOND["data"][0]=[999002,"SYNTHETIC ORBITAL LABS CORP","SACME","NYSE"]
passed=[]
failed=[]

def check(label,ok,detail=""):
    (passed if ok else failed).append(label)
    print(("PASS " if ok else "UNMET")+f" {label:34} {detail}".rstrip())

def put(name,data):
    p=root/name
    p.write_text(data if isinstance(data,str) else json.dumps(data),encoding="utf-8")
    return p

def call(state,*args,replay=False,sample=True):
    mode=["--replay",fixture] if replay else ["--offline"]
    if sample:
        mode+=["--sample-dataset"]
    return subprocess.run([BIN,"--data-dir",state,"--format","json",*mode,*args],
                          capture_output=True,text=True,encoding="utf-8",cwd=root,timeout=45)

def cli(state,*args,ok=(0,),**kw):
    p=call(state,*args,**kw)
    if p.returncode not in ok:
        raise RuntimeError((args,p.returncode,p.stderr[:250],p.stdout[:150]))
    return json.loads(p.stdout)

def activate(state,data=FIRST,date="2026-01-01"):
    p=put(state.name+"-"+date+".json",data)
    return cli(state,"datasets","update","sec-tickers","--from",p,"--effective-date",date)

def enrich(state,label,inp=None,resume=None,limit=None,**kw):
    output=root/(label+".out.csv")
    args=["enrich"]+([inp] if resume is None else ["--resume",resume])
    args+=["--output",output]
    if limit is not None:
        args+=["--max-requests",str(limit)]
    res=cli(state,*args,ok=(0,2,5),replay=True,**kw)
    with output.open(encoding="utf-8-sig",newline="") as stream:
        rows=list(csv.DictReader(stream))
    meta=json.loads(output.with_suffix(".manifest.json").read_bytes())
    records=[json.loads(x)["record"] for x in output.with_suffix(".evidence.jsonl").read_bytes().splitlines()]
    return res,meta,records,rows

def ciks(rec):
    return sorted(set(c["cik"] for c in (rec or {}).get("candidates",[]) if c.get("cik")))

def ticker_cli():
    state=root/"single"
    activate(state)
    for label,ticker in [("exact","SACME"),("case","sacme")]:
        p=call(state,"lookup","--ticker",ticker,replay=True)
        r=json.loads(p.stdout) if p.returncode in (0,2) else {}
        check("ticker-lookup-"+label,p.returncode in (0,2) and ciks(r)==[A],f"rc={p.returncode} ciks={ciks(r)}")
    p=call(state,"lookup","--ticker","   ",replay=True)
    check("empty-ticker-rejected",p.returncode==3,f"rc={p.returncode}")
    check("exact-cik-still-works",cli(state,"lookup","--cik",A,replay=True)["identity_state"]=="verified")
    q=cli(state,"lookup","--cik",A,"--ticker","SORB",replay=True,ok=(0,2))
    check("ticker-vs-cik",q["identity_state"] in ("review","conflict") and
          not set(q.get("fields",{})).intersection({"cik","filer_name","latest_filing","tickers"}),
          f"state={q['identity_state']} summary={q['summary'][:105]}")
    q=cli(state,"lookup","--cik",A,"--ticker","sacme",replay=True,ok=(0,2))
    check("agreeing-cik",q["identity_state"]=="verified",q["identity_state"])

def preview():
    state=root/"planning"
    v=activate(state)
    inp=put("planning.csv",TABLE)
    p=cli(state,"enrich",inp,"--dry-run",replay=True)
    check("dry-map",p["mapping"]["ticker"]=="ticker")
    check("dry-valid",not p["invalid_rows"],p["invalid_rows"])
    check("dry-distinct",p["duplicate_input_rows"]==0,f"duplicates={p['duplicate_input_rows']}")
    check("dry-ticker-dataset",any("sec-tickers" in str(x) and v["version"] in str(x) for x in p["local_datasets_used"]),p["local_datasets_used"])
    check("dry-budget",p["potential_cold_requests_max"]>=2,f"max={p['potential_cold_requests_max']}")
    routing=str(p["destination_services"])+str(p["fields_transmitted"])+str(p.get("assumptions",[]))+str(p.get("potential_destinations",[]))
    check("dry-routing","data.sec.gov" in routing and "CIK" in routing,
          f"destinations={p['destination_services']} fields={p['fields_transmitted']}")
    off=cli(state,"enrich",inp,"--dry-run")
    check("offline-preview-private",not off["destination_services"] and not off["fields_transmitted"]
          and off["estimated_requests_max"]==0)
    check("offline-ticker-mapping",not off["invalid_rows"] and bool(off["local_datasets_used"]))
    missing=cli(root/"missing","enrich",inp,"--dry-run",replay=True)
    check("dry-missing-dataset","sec-tickers" in str(missing["missing_prerequisites"]),missing["missing_prerequisites"])
    nosec=cli(state,"enrich",inp,"--dry-run","--sources","gleif",replay=True)
    check("provider-disabled",nosec["potential_cold_requests_max"]==0 and
          "data.sec.gov" not in str(nosec["destination_services"]))
    custom=put("custom.csv","row_id,StockCode\none,SORB\ntwo,SACME\n")
    mapped=cli(state,"enrich",custom,"--map","ticker=StockCode","--dry-run",replay=True)
    check("mapped-ticker",not mapped["invalid_rows"] and mapped["potential_cold_requests_max"]>=2)
    r,_,records,_=enrich(state,"planning",inp)
    check("preview-vs-actual",p["potential_cold_requests_max"]>=r["requests_this_invocation"],
          f"advertised_max={p['potential_cold_requests_max']} replay_calls={r['requests_this_invocation']}")
    check("two-distinct-symbols",[ciks(x) for x in records]==[[B],[A]] and r["requests_this_invocation"]==2)
    check("ticker-only-conservative",all(x["identity_state"]=="review" for x in records),
          [x["identity_state"] for x in records])
    check("explain-crosswalk",all("ticker" in x["summary"].lower() or "symbol" in x["summary"].lower() for x in records),
          records[0]["summary"][:135])
    check("per-row-source",all("sec-tickers" in json.dumps(x) and v["version"] in json.dumps(x) for x in records))
    alt=put("normal.csv",TABLE)
    rr,_,records,_=enrich(state,"normal",alt,sample=False)
    check("sample-isolated",rr["requests_this_invocation"]==0 and all(not ciks(x) for x in records))

def pinned(tag,same_date):
    state=root/tag
    v1=activate(state)
    inp=put(tag+".csv",TABLE)
    p,pm,pr,_=enrich(state,tag+"-pause",inp,limit=1)
    check(tag+"/pause",p["status"]=="paused" and p["completed_rows"]==1 and ciks(pr[0])==[B] and pr[1] is None)
    clean,cm,cr,_=enrich(state,tag+"-control",inp)
    assert clean["status"]=="completed" and ciks(cr[1])==[A]
    v2=activate(state,SECOND,"2026-01-01" if same_date else "2026-02-02")
    check(tag+"/distinct-versions",v1["version"]!=v2["version"])
    r,m,recs,_=enrich(state,tag+"-resumed",resume=p["run_id"])
    pin=m["dataset_pins"]["sec-tickers"]
    check(tag+"/pin-metadata",pin["version"]==v1["version"] and pin["sha256"]==v1["sha256"] and
          m["dataset_pins"]==cm["dataset_pins"]==pm["dataset_pins"])
    check(tag+"/resumed-issuer",r["status"]=="completed" and ciks(recs[1])==ciks(cr[1]),
          f"pin={pin['version']} expected={ciks(cr[1])} resumed={ciks(recs[1])}")
    v=cli(root/"recipient","verify",root/(tag+"-resumed.out.manifest.json"))
    check(tag+"/bundle-integrity",v["ok"] and v["complete"],"structural verification only")
    fresh,fm,fr,_=enrich(state,tag+"-new",inp)
    check(tag+"/new-run-uses-new",fm["dataset_pins"]["sec-tickers"]["version"]==v2["version"] and
          ciks(fr[1])==[B] and fresh["status"]=="completed")
    check(tag+"/reexport-stable",
          cli(state,"runs","export",p["run_id"],"--output",root/(tag+"-copy.csv"),ok=(0,2))["complete"]
          and ciks(json.loads((root/(tag+"-copy.evidence.jsonl")).read_bytes().splitlines()[1])["record"])==[A])

def invalid_updates():
    for tag,rows in [("empty",[]),("unusable",[[None,"Bad","SACME","ZZ"]]),("blank",[[999001,"Bad","   ","ZZ"]])]:
        state=root/("import-"+tag)
        v=activate(state)
        bad=put("bad-"+tag+".json",dict(FIRST,data=rows))
        p=call(state,"datasets","update","sec-tickers","--from",bad,"--effective-date","2026-02-01")
        check("reject-"+tag+"-update",p.returncode!=0,f"exit={p.returncode}")
        _,meta,records,_=enrich(state,"import-"+tag,put("one-"+tag+".csv","row_id,ticker\na,SACME\n"))
        check("keep-last-good-"+tag,meta["dataset_pins"]["sec-tickers"]["version"]==v["version"] and
              ciks(records[0])==[A],f"candidate={ciks(records[0])}")

if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("--check",action="store_true")
    opt=ap.parse_args()
    print("binary sha256",hashlib.sha256(BIN.read_bytes()).hexdigest())
    with tempfile.TemporaryDirectory(prefix="intel-ticker-") as tmp:
        root=Path(tmp)
        f=json.loads(FIX.read_bytes())
        rsp=f["responses"]
        k="https://data.sec.gov/submissions/CIK"+A+".json"
        issuer=copy.deepcopy(rsp[k])
        issuer["body"].update(cik=B,name="SYNTHETIC ORBITAL LABS CORP",tickers=["SORB"],exchanges=["NYSE"])
        rsp[k.replace(A,B)]=issuer
        fixture=put("replay.json",f)
        # In the pinned tests both synthetic issuers also report SACME. The two local
        # versions pick different issuers for it. Both remain review candidates only.
        issuer["body"]["tickers"].append("SACME")
        issuer["body"]["exchanges"].append("NYSE")
        pin_fixture=put("pinned-replay.json",f)
        for label,func in [("ticker_cli",ticker_cli),("preview",preview),("revision",lambda:pinned("revision",False)),
                           ("same-date",lambda:pinned("same-date",True)),("invalid_updates",invalid_updates)]:
            try:
                if label in ("revision","same-date"):
                    fixture=pin_fixture
                func()
            except Exception as exc:
                check(label+"/unexpected",False,repr(exc)[:350])
    print("Passed",len(passed),"Unmet",len(failed))
    raise SystemExit(int(opt.check and bool(failed)))
