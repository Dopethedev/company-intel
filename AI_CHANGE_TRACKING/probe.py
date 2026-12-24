"""Local CLI development checks. Python 3.10+, project root, existing release binary.
Default is informational. --check fails for unmet core goals. --portable also
requires bundle diff. Cold synthetic runs use only the local ReplayTransport.
"""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

BIN = Path("target/release/intel" + (".exe" if os.name == "nt" else "")).resolve()
DEMO = Path("fixtures/demo_replay.json").resolve()
SAMPLE = Path("fixtures/companies_house_sample.csv").resolve()
LEI = "549300DEMO0000000001"
NORTH = "549300NORTH000000001"
N2 = "549300NORTH000000002"
ACME = "0000999001"
HEADER = "row_id,LEI,Website,CIK\n"
A = f"a,{LEI},meridian-cloud.example,"
B = f"b,,,{ACME}"
QUERY = "row_id,Company,Country\na,Northstar Labs,GB"
passed, failed = [], []

def call(*args, state=None, expected=(0,)):
    p = subprocess.run([BIN, "--data-dir", state or db, "--format", "json", *args],
                       capture_output=True, text=True, encoding="utf-8", timeout=60)
    if expected is not None and p.returncode not in expected:
        raise RuntimeError((args, p.returncode, p.stderr[:400], p.stdout[:300]))
    return p

def check(name, ok, detail=""):
    (passed if ok else failed).append(name)
    print(f"{'PASS' if ok else 'UNMET':5} {name:32} {detail}".rstrip())

def make(label, data, fixture=DEMO, *, budget=None, sample=False, mapping=None):
    inp = root/(label+".input.csv")
    inp.write_bytes((data+"\n").encode())
    args = ["--replay", fixture] if fixture else ["--offline"]
    if sample:
        args += ["--sample-dataset"]
    if budget is not None:
        args += ["--max-requests", str(budget)]
    args += ["enrich", inp, "--output", root/(label+".csv")]
    if mapping:
        args += ["--map", mapping]
    call(*args, expected=(5,) if budget is not None else (0, 2))
    meta = json.loads(manifest(label).read_bytes())
    assert meta["row_count"] == len(data.splitlines())-1
    if fixture:
        assert meta["replay_configured"]
    return meta["run_id"]

def manifest(label):
    return root/(label+".manifest.json")

def record(label):
    return json.loads((root/(label+".evidence.jsonl")).read_bytes().splitlines()[0])["record"]

def fixture(label, edit):
    f = json.loads(DEMO.read_bytes())
    edit(f["responses"])
    path = root/(label+".json")
    path.write_text(json.dumps(f), encoding="utf-8")
    return path

def diff(old, new):
    return json.loads(call("--offline", "runs", "diff", old, new).stdout)

def count(r, key):
    return r["counts"].get(key, 0)

def summary(r):
    return " ".join(f"{k}={v}" for k, v in r["counts"].items() if v) or "all zero"

def entry(r, rid="a"):
    return next((x for x in r["sample_changes"] if x["row_id"] == rid), {})

def select(rid):
    path = root/"queue.csv"
    call("--offline", "review", rid, "--export", path)
    with path.open(encoding="utf-8-sig", newline="") as stream:
        row = next(x for x in csv.DictReader(stream) if NORTH in x["candidate_scope"])
    row.update(action="SELECT", note="Synthetic regression choice")
    sel = root/"choice.csv"
    with sel.open("w", encoding="utf-8", newline="") as stream:
        w = csv.DictWriter(stream, fieldnames=list(row))
        w.writeheader()
        w.writerow(row)
    call("--offline", "review", rid, "--apply", sel, "--output", root/"selected.csv")
    assert record("selected")["identity_state"] == "user_selected"

def core():
    data = HEADER+A+"\n"+B
    p = make("paused", data, budget=1)
    c = make("clean", data)
    paused = json.loads(manifest("paused").read_bytes())
    assert (paused["deferred_rows"], paused["pending_rows"]) == (1, 1)
    fwd, rev, selfdiff = diff(c, p), diff(p, c), diff(p, p)
    for name, r, side in [("complete-to-paused", fwd, "new"), ("paused-to-complete", rev, "old")]:
        check(name, count(r, "incomplete")==2 and count(r,"needs_attention")==2
              and not any(count(r,k) for k in ("unavailable_due_to_retrieval_failure","field_updated","unchanged")), summary(r))
        e = entry(r)
        check(name+"-redaction", bool(e) and not e.get(side+"_scoped_id")
              and e.get(side+"_state") not in ("verified","user_selected")
              and not e.get("field_changes"), f"{side}_id={e.get(side+'_scoped_id')} fields={len(e.get('field_changes',[]))}")
    check("paused-self", count(selfdiff,"incomplete")==2 and not count(selfdiff,"unchanged")
          and LEI not in json.dumps(selfdiff), summary(selfdiff))
    check("clean-self", count(diff(c,c),"unchanged")==2)
    reordered = make("reordered", HEADER+B+"\n"+A)
    check("explicit-reorder", count(diff(c,reordered),"unchanged")==2)
    swap = make("swap", HEADER+"a,,,"+ACME+"\nb,"+LEI+",meridian-cloud.example,")
    s = diff(c, swap)
    check("disjoint-assignments-alert", count(s,"identity_changed")+count(s,"identity_unlinked")==2 and count(s,"needs_attention")==2, summary(s))
    for tag, h, first, second in [
        ("generated","LEI,Website,CIK\n",A[2:],B[2:]),
        ("duplicate",HEADER,A,"a"+B[1:]),
        ("blank",HEADER,A[1:],B[1:])]:
        old = make(tag+"1", h+first+"\n"+second)
        new = make(tag+"2", h+second+"\n"+first)
        r = diff(old, new)
        check(tag+"-reorder", count(r,"alignment_uncertain")==2 and not count(r,"identity_changed")
              and count(r,"needs_attention")==2, summary(r))
    h = "ExternalRef,LEI,Website,CIK\n"
    u,v = "r1"+A[1:],"literal__dup2"+B[1:]
    literal = make("literal", h+u+"\n"+v, mapping="row_id=ExternalRef")
    lit2 = make("lit2", h+v+"\n"+u, mapping="row_id=ExternalRef")
    r = diff(literal,lit2)
    check("mapped-literals", count(r,"unchanged")==2 and not any(
          t in " ".join(r["warnings"]).lower() for t in ("auto-generated","duplicate suffix","unstable row","misalign")), r["warnings"])
    q = make("base-review", QUERY)
    q2 = make("to-review", QUERY)
    select(q2)
    r = diff(q,q2)
    check("ordinary-review-selection", count(r,"corrected_by_reviewer")==1, summary(r))
    one = make("one",HEADER+A)
    for label, r in [("verified-to-selected",diff(one,q2)),("selected-to-verified",diff(q2,one))]:
        check(label, count(r,"identity_changed")==1 and count(r,"needs_attention")==1
              and entry(r).get("category")=="identity_changed",summary(r))
    def north(res):
        return next(v["body"] for k,v in res.items() if "Northstar%20Labs" in k)
    def change_name(res):
        north(res)["data"][1]["attributes"]["entity"]["legalName"]["name"]="Northstar Labs PLC"
    def change_member(res):
        o=north(res)["data"][1]
        o["id"]=o["attributes"]["lei"]="549300NORTH000000003"
        o["attributes"]["entity"]["registeredAs"]="00123458"
    def truncate(res):
        north(res)["meta"]["pagination"]["total"]=17
    for label, fn in [("name",change_name),("member",change_member),("order",lambda res:north(res)["data"].reverse()),("partial",truncate)]:
        newer=make(label,QUERY,fixture(label,fn))
        rec=record(label)
        assert rec["identity_state"]=="review" and len(rec["candidates"])==2
        r=diff(q,newer)
        if label=="order":
            check("candidate-order-only",count(r,"unchanged")==1,summary(r))
        elif label=="partial":
            assert rec["retrieval_state"]=="partial" and record("base-review")["retrieval_state"]=="complete"
            check("complete-to-partial", count(r,"retrieval_changed")==1 and count(r,"needs_attention")==1,summary(r))
            back=diff(newer,q)
            check("partial-to-complete",count(back,"retrieval_changed")==1,summary(back))
        else:
            check("candidate-"+label, count(r,"candidate_set_changed")==1 and count(r,"needs_attention")==1,summary(r))
    def empty_jobs(res):
        o=next(v["body"] for k,v in res.items() if "boards-api.greenhouse.io" in k)
        o.update(jobs=[],meta={"total":0})
    empty=make("empty-jobs",HEADER+A,fixture("empty-jobs",empty_jobs))
    r=diff(one,empty)
    jobs=next((x for x in entry(r).get("field_changes",[]) if x["field"]=="open_postings"),{})
    check("observed-zero-is-real",count(r,"field_updated")==1 and jobs.get("old_value")==2
          and jobs.get("new_value")==0 and jobs.get("new_ref"),summary(r))
    call("--offline","--sample-dataset","datasets","update","companies-house-basic","--from",SAMPLE)
    h="row_id,country,registry,number,LEI\na,GB,GB,00445790,"
    x=make("uk",h,sample=True)
    y=make("uk-plus",h+LEI,sample=True)
    assert record("uk")["fields"]["registry_id"]["value"]=="GB:00445790"
    assert record("uk-plus")["fields"]["registry_id"]["value"]=="RA000585:00445790"
    for label, r in [("same-register-add-lei",diff(x,y)),("same-register-lose-lei",diff(y,x))]:
        check(label,not count(r,"identity_changed") and entry(r).get("identity_relation")=="same"
              and count(r,"field_updated")==1, summary(r))
    z=make("uk-other",h.replace("00445790","00123456"),sample=True)
    r=diff(x,z)
    check("true-register-change",count(r,"identity_changed")==1 and count(r,"needs_attention")==1,summary(r))
    return c, reordered, p

def prepare_many(n):
    # Same LEI for the first n-1 rows. At the end only, replace it by a distinct LEI.
    assert n>51
    def edit(res):
        url=next(k for k in res if LEI in k)
        obj=res[url]["body"]["data"]
        obj["attributes"]["entity"]["legalName"]["name"]="Meridian Cloud Partners Ltd"
        item=json.loads(json.dumps(res[url]).replace(LEI,N2).replace("00445790","00123457").replace("Meridian Cloud Partners Ltd","Northstar Labs Limited"))
        res[url.replace(LEI,N2)]=item
    lines=["row_id,LEI"]+[f"line-{i},{LEI}" for i in range(1,n+1)]
    old=make("many-old","\n".join(lines))
    lines[-1]="line-"+str(n)+","+N2
    new=make("many-new","\n".join(lines),fixture("many-new",edit))
    return old,new

def large(n):
    old,new=prepare_many(n)
    r=diff(old,new)
    check("count-all-changes",count(r,"field_updated")==n-1 and count(r,"identity_changed")==1
          and r["changes_truncated"] and len(r["sample_changes"])==50, summary(r))
    check("late-critical-in-preview",entry(r,"line-"+str(n)).get("category")=="identity_changed",
          "last row included="+str(bool(entry(r,"line-"+str(n)))))
    out=root/"changes.jsonl"
    cmd=["--offline","runs","diff",old,new,"--changes-out",out]
    p=call(*cmd,expected=None)
    check("full-export",p.returncode==0 and out.is_file(),f"exit={p.returncode}")
    if p.returncode==0 and out.exists():
        with out.open(encoding="utf-8") as stream:
            entries=[json.loads(line) for line in stream]
        keys=["line-"+str(i) for i in range(1,n+1)]
        check("all-in-order", [e["row_id"] for e in entries]==keys and all(
              e.get("row_key")=="rk1:"+e["row_id"].encode().hex() for e in entries))
        check("no-raw-input",all("input" not in e and "record" not in e for e in entries))
        digest=hashlib.sha256(out.read_bytes()).digest()
        p=call(*cmd,expected=None)
        check("no-clobber",p.returncode==3 and hashlib.sha256(out.read_bytes()).digest()==digest)

def portable():
    recipient=root/"recipient"
    for label in ["clean","paused","reordered","many-old","many-new"]:
        call("--offline","bundle","pack",manifest(label),"--output",root/(label+".zip"),state=recipient)
    def compare(a,b,*args):
        return call("--offline","bundle","diff",a,b,*args,state=recipient,expected=None)
    supported=False
    for label, a,b,key,n in [
        ("zip-to-zip",root/"clean.zip",root/"reordered.zip","unchanged",2),
        ("manifest-to-zip",manifest("clean"),root/"paused.zip","incomplete",2),
        ("zip-to-manifest",root/"many-old.zip",manifest("many-new"),"identity_changed",1)]:
        p=compare(a,b)
        supported |= p.returncode==0
        r=json.loads(p.stdout) if p.returncode==0 else {}
        check(label,p.returncode==0 and count(r,key)==n,
              summary(r) if r else f"exit={p.returncode}")
    bad=root/"incomplete.zip"
    bad.write_bytes((root/"clean.zip").read_bytes()[:120])
    path=root/"bad-changes.jsonl"
    p=compare(root/"clean.zip",bad,"--changes-out",path)
    check("invalid-second-fails-closed",p.returncode==3 and not path.exists(),f"exit={p.returncode}")
    check("recipient-db-free",not any(recipient.rglob("intel.db*")) and supported)

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--check",action="store_true")
    parser.add_argument("--portable",action="store_true")
    opt=parser.parse_args()
    print("binary sha256",hashlib.sha256(BIN.read_bytes()).hexdigest())
    with tempfile.TemporaryDirectory(prefix="intel-diff-") as t:
        root=Path(t)
        db=root/"source"
        core()
        large(60)
        if opt.portable:
            portable()
    print("Passed",len(passed),"Unmet",len(failed))
    raise SystemExit(int(opt.check and bool(failed)))
