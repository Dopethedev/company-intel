"""Run from project root with Python 3.10+. Isolated demo fixtures and offline state only.
--check requires the new snapshot and integrity behaviors.
--portable also exercises the proposed new archive command contract.
"""
import csv
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile

BIN=Path("target/release/intel"+(".exe" if os.name=="nt" else "")).resolve()
REPLAY=Path("fixtures/demo_replay.json").resolve()
DEMO=Path("fixtures/demo_companies.csv").resolve()
failed=[]
passed=[]

def check(name, condition, detail=""):
    print("PASS" if condition else "FAIL",name,detail)
    (passed if condition else failed).append(name)

def read_csv(path):
    with path.open(newline="",encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))

def write_csv(path,rows):
    with path.open("w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

def cli(store,*args,replay=False,workdir=None):
    mode=["--replay",REPLAY] if replay else ["--offline"]
    p=subprocess.run([BIN,"--data-dir",store,"--format","json",*mode,*args],
                     text=True,encoding="utf-8",capture_output=True,cwd=workdir,timeout=35)
    if p.returncode not in (0,2,3,5):
        raise RuntimeError((args,p.returncode,p.stderr[:250]))
    try:
        return p.returncode,json.loads(p.stdout)
    except ValueError:
        return p.returncode,{"message":(p.stderr+p.stdout)[:250]}

def paths(folder):
    return [folder/("demo."+s) for s in ("csv","evidence.jsonl","manifest.json")]

def verify(file):
    return cli(root/"never-open","verify",file)

def snapshot(budget):
    d=root/f"b{budget}"
    d.mkdir()
    store=d/"state"
    csv_path,evidence,manifest=paths(d)
    rc,out=cli(store,"enrich",DEMO,"--max-requests",str(budget),"--output",csv_path,replay=True)
    assert rc==5 and out["status"]=="paused",out
    rid=out['run_id']
    rows=read_csv(csv_path)
    entries=[json.loads(x) for x in evidence.read_text(encoding="utf-8").splitlines() if x.strip()]
    meta=json.loads(manifest.read_text(encoding="utf-8"))
    check(f"budget-{budget}-rows",len(entries)==len(rows)==5 and
          all(x.get("row_index")==i and x.get("row_key")==r["ci_row_key"]
              for i,(x,r) in enumerate(zip(entries,rows),1)),f"CSV={len(rows)} JSONL={len(entries)}")
    rc,v=verify(manifest)
    check(f"budget-{budget}-verify",rc==0 and v.get("ok") is True,f"rc={rc}")
    check(f"budget-{budget}-completion",meta.get("run_status")=="paused" and
          meta.get("completed_rows")==out["completed_rows"] and v.get("complete") is False)
    if budget>0:
        check(f"budget-{budget}-replay-flag",meta.get("replay_data_present") is True)
    if budget==1:
        rc,exp=cli(store,"explain",rid,"--row-index","1","--field","legal_name")
        check("deferred-explain",exp.get("selected_value") is None and exp.get("identity_state")!="verified"
              and (exp.get("row_status")=="deferred" or rc!=0),
              f"rc={rc} selected={exp.get('selected_value')!r}")
        check("deferred-summary","verified" not in rows[0]["ci_summary"].casefold()
              and not rows[0]["ci_legal_name"],rows[0]["ci_summary"][:58])
        rc,_=cli(store,"runs","export",rid,"--output",d/"copy.csv")
        check("paused-reexport",rc in (0,2) and verify(d/"copy.manifest.json")[0]==0)
        before=[p.read_bytes() for p in paths(d)]
        rc,res=cli(store,"enrich","--resume",rid,"--output",d/"finished.csv",replay=True)
        check("resume",rc in (0,2) and res.get("status")=="completed"
              and (d/"finished.csv").read_bytes()==paths(root/"clean")[0].read_bytes()
              and verify(d/"finished.manifest.json")[0]==0 and before==[p.read_bytes() for p in paths(d)])
    return d

def review_control():
    d=root/"queue"
    d.mkdir()
    s=d/"store"
    inp=d/"ids.csv"
    inp.write_text("row_id,LEI,CIK\nABC,549300DEMO0000000001,0000999001\n",encoding="utf-8")
    rc,out=cli(s,"enrich",inp,"--max-requests","1","--output",d/"out.csv",replay=True)
    assert rc==5,out
    rid=out["run_id"]
    cli(s,"review",rid,"--export",d/"queue.csv")
    q=read_csv(d/"queue.csv")
    check("unfinished-not-actionable",not q,f"exported={len(q)}")
    if q:
        write_csv(d/"select.csv",[dict(q[0],action="SELECT")])
        rc,_=cli(s,"review",rid,"--apply",d/"select.csv")
        check("unfinished-apply-blocked",rc==3)
    rc,r=cli(s,"enrich","--resume",rid,"--output",d/"completed.csv",replay=True)
    cli(s,"review",rid,"--export",d/"after.csv")
    check("review-after-resume",r.get("status")=="completed" and len(read_csv(d/"after.csv"))==2)

def mixed_control():
    d=root/"mixed"
    d.mkdir()
    store=d/"s"
    rc,_=cli(store,"--sample-dataset","datasets","update","companies-house-basic","--from","fixtures/companies_house_sample.csv")
    assert rc==0
    (d/"mixed.csv").write_text("row_id,Website\nM,meridian-cloud.example\n",encoding="utf-8")
    rc,_=cli(store,"--sample-dataset","enrich",d/"mixed.csv","--output",d/"out.csv",replay=True)
    assert rc in (0,2)
    meta=json.loads((d/"out.manifest.json").read_text(encoding="utf-8"))
    rec=json.loads((d/"out.evidence.jsonl").read_text(encoding="utf-8"))["record"]
    modes={x.get("retrieval_mode") for x in rec["sources"]}
    check("mixed-sample-and-replay",{"offline_replay","fixture_synthetic"} <= modes and
          meta["sample_data_present"] and meta["replay_data_present"],
          f"sample={meta['sample_data_present']} replay={meta['replay_data_present']}")

def parity_control(label,col=None,value=None,rehash=True):
    d=root/label
    d.mkdir()
    for p in paths(root/"clean"):
        shutil.copyfile(p,d/p.name)
    sheet,ev,manifest=paths(d)
    meta=json.loads(manifest.read_text(encoding="utf-8"))
    if col:
        data=read_csv(sheet)
        target=1 if label=="withheld-leak" else 0
        assert data[target][col]!=value
        data[target][col]=value
        write_csv(sheet,data)
        if rehash:
            meta["files"]["csv"]["sha256"]=hashlib.sha256(sheet.read_bytes()).hexdigest()
    elif label=="missing-count":
        meta.pop("row_count")
    elif label=="missing-record":
        entries=[json.loads(x) for x in ev.read_text(encoding="utf-8").splitlines()]
        entries[0].pop("record")
        ev.write_text("".join(json.dumps(x)+"\n" for x in entries),encoding="utf-8")
        meta["files"]["evidence_jsonl"]["sha256"]=hashlib.sha256(ev.read_bytes()).hexdigest()
    manifest.write_text(json.dumps(meta),encoding="utf-8")
    rc,v=verify(manifest)
    check(label,rc==3 and v.get("ok") is not True,f"rc={rc} ok={v.get('ok')}")

def portable(clean,paused):
    # Future feature contract only. Every action is local and DB-free.
    cwd=root/"recipient"
    cwd.mkdir()
    def command(*args):
        return cli(root/"never-open","bundle",*args,workdir=cwd)
    for label,src in (("complete",clean),("paused",paused)):
        archive=cwd/(label+".zip")
        restored=cwd/(label+"-restored")
        rc,info=command("pack",paths(src)[2],"--output",archive)
        check(label+"-pack",rc==0 and archive.is_file(),info.get("message",""))
        if not archive.exists():
            continue
        with zipfile.ZipFile(archive) as z:
            check(label+"-members",sorted(z.namelist())==sorted(p.name for p in paths(src)))
        old=archive.read_bytes()
        check(label+"-no-clobber",command("pack",paths(src)[2],"--output",archive)[0]==3 and archive.read_bytes()==old)
        rc,ver=verify(archive)
        check(label+"-zip-verify",rc==0 and ver.get("ok") and ver.get("complete")== (label=="complete"))
        rc,exp=command("explain",archive,"--row-id","1","--field","legal_name")
        if label=="complete":
            check("portable-explain",rc==0 and exp.get("selected_value")=="Meridian Cloud Systems Ltd"
                  and exp.get("synthetic_demo") is True)
        else:
            check("portable-deferred",exp.get("selected_value") is None and exp.get("row_status")=="deferred")
        rc,_=command("unpack",archive,"--output-dir",restored)
        check(label+"-exact-restore",rc==0 and all((restored/p.name).read_bytes()==p.read_bytes() for p in paths(src))
              and verify(restored/"demo.manifest.json")[0]==0)
    check("reject-inconsistent-archive",command("pack",root/"wrong-jobs/demo.manifest.json","--output",cwd/"bad.zip")[0]==3
          and not (cwd/"bad.zip").exists())

with tempfile.TemporaryDirectory(prefix="intel-bundle-") as tmp:
    root=Path(tmp)
    clean=root/"clean"
    clean.mkdir()
    print("binary",hashlib.sha256(BIN.read_bytes()).hexdigest())
    rc,out=cli(root/"clean-state","enrich",DEMO,"--output",paths(clean)[0],replay=True)
    check("clean",rc in (0,2) and out.get("completed_rows")==5 and verify(paths(clean)[2])[0]==0)
    snapshot(0)
    paused=snapshot(1)
    snapshot(6)
    snapshot(7)
    review_control()
    mixed_control()
    parity_control("stale-hash","ci_open_postings","99",False)
    parity_control("wrong-jobs","ci_open_postings","99")
    parity_control("wrong-legal-name","ci_legal_name","Other Company")
    parity_control("withheld-leak","ci_legal_name","Unconfirmed Name")
    parity_control("wrong-state","ci_identity_state","unresolved")
    parity_control("missing-count")
    parity_control("missing-record")
    if "--portable" in sys.argv:
        portable(clean,paused)
    check("no-verifier-db",not (root/"never-open/intel.db").exists())
print("Passed",len(passed),"Unmet",len(failed))
if "--check" in sys.argv and failed:
    raise SystemExit(1)
