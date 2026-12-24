"""Run from the Company Intel project root. Python 3.10+, no packages or live calls.
All writes are in disposable state, including ack and watchlist changes.
Default prints findings. --check exits 1 for unmet targets.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

BIN=Path("target/release/intel"+(".exe" if os.name=="nt" else "")).resolve()
REPLAY=Path("fixtures/demo_replay.json").resolve()
UK=Path("fixtures/companies_house_sample.csv").resolve()
A="549300DEMO0000000001"
B="549300NORTH000000001"
passed=[]
failed=[]

def check(name,ok,detail=""):
    (passed if ok else failed).append(name)
    print(("PASS " if ok else "UNMET")+f" {name:32} {detail}".rstrip())

def invoke(*args,replay=False,sample=False):
    flags=["--replay",REPLAY] if replay else ["--offline"]
    if sample:
        flags.append("--sample-dataset")
    return subprocess.run([BIN,"--format","json","--data-dir",db,*flags,*args],
                           text=True,encoding="utf-8",capture_output=True,timeout=40,cwd=root)

def cli(*args,expect=(0,),**kw):
    p=invoke(*args,**kw)
    if p.returncode not in expect:
        raise RuntimeError((p.returncode,args,p.stderr[:400],p.stdout[:200]))
    return json.loads(p.stdout)

def save(name,data):
    path=root/name
    path.write_text(data,encoding="utf-8")
    return path

def enrich(name,csv,**kw):
    path=save(name+".csv",csv+"\n")
    r=cli("enrich",path,"--output",root/(name+".out.csv"),replay=True,expect=(0,2),**kw)
    assert r["status"]=="completed"
    return r["run_id"]

def add(name,rid,row="acct"):
    cli("watch","create",name)
    return cli("watch","add",name,"--run-id",rid,"--row-id",row)

def compare(name,rid):
    return cli("watch","check",name,"--run-id",rid)

def kinds(r):
    return [a["kind"] for a in r["new_alerts"]]

def watches():
    p=invoke("datasets","update","companies-house-basic","--from",UK,sample=True)
    assert p.returncode==0,p.stderr
    h="row_id,country,registry,number,LEI\nacct,GB,GB,00445790,"
    def uk(label,content):
        return enrich(label,content,sample=True)
    first=uk("baseline",h)
    plus=uk("plus",h+A)
    diff=cli("runs","diff",first,plus)
    check("diff-corroborated-control",diff["counts"]["identity_changed"]==0 and
          diff["sample_changes"][0]["identity_relation"]=="same")
    add("bridge",first)
    r=compare("bridge",plus)
    check("watch-corroborated",not any(a["class"]=="critical_identity" for a in r["new_alerts"]),kinds(r))
    add("reverse",plus)
    back=compare("reverse",first)
    check("watch-remove-extra-lei",not any(a["class"]=="critical_identity" for a in back["new_alerts"]),kinds(back))
    other=h.replace("00445790","00123456")
    other1=uk("other1",other)
    recovered=uk("recovered",h)
    other2=uk("other2",other)
    add("recurrence",first)
    change=compare("recurrence",other1)
    check("true-reassignment",kinds(change)==["identity_reassigned"],kinds(change))
    again=compare("recurrence",other1)
    check("repeat-suppressed",not again["new_alerts"] and again["suppressed_duplicates"]==1)
    key=change["new_alerts"][0]["event_key"]
    cli("watch","ack","recurrence","--event-key",key)
    compare("recurrence",recovered)
    repeat=compare("recurrence",other2)
    check("new-episode",kinds(repeat)==["identity_reassigned"],kinds(repeat))
    key2=repeat["new_alerts"][0]["event_key"]
    check("separate-event-keys",key!=key2,f"identical={key==key2}")
    cli("watch","ack","recurrence","--event-key",key2)
    wf=cli("watch","show","recurrence")
    alerts=[a for a in wf["alerts"] if a["kind"]=="identity_reassigned"]
    check("ack-second-episode",len(alerts)==2 and all(a["acknowledged"] for a in alerts),
          [a["acknowledged"] for a in alerts])
    check("identity-baseline-preserved",next(iter(wf["entries"].values()))["baseline_run_id"]==first)
    add("missing",first)
    p=invoke("watch","check","missing","--run-id","run_nonexistent_987")
    check("missing-run-rejected",p.returncode!=0,f"exit={p.returncode}")
    absent=uk("absent",h.replace("acct,","different,"))
    m=compare("missing",absent)
    check("missing-account-explained",m["baseline_preserved_count"]==1 and
          (any(a["class"]=="collection_warning" for a in m["new_alerts"]) or m.get("missing_entries")),
          f"checked={m['checked_entries']} preserved={m['baseline_preserved_count']} events={kinds(m)}")
    add("immutable",first)
    p=invoke("watch","add","immutable","--run-id",other1,"--row-id","acct")
    entry=next(iter(cli("watch","show","immutable")["entries"].values()))
    check("no-silent-replacement",entry["baseline_run_id"]==first,f"exit={p.returncode} replaced={entry['baseline_run_id']!=first}")
    left=uk("left","country,registry,number\nGB,GB,00445790\nGB,GB,00123456")
    right=uk("right","country,registry,number\nGB,GB,00123456\nGB,GB,00445790")
    check("diff-reorder-control",cli("runs","diff",left,right)["counts"].get("alignment_uncertain")==2)
    cli("watch","create","unstable")
    p=invoke("watch","add","unstable","--run-id",left,"--row-id","r1")
    if p.returncode==3:
        check("watch-reorder",True,"unstable baseline rejected")
    elif p.returncode==0:
        res=compare("unstable",right)
        check("watch-reorder","identity_reassigned" not in kinds(res) and
              (res["baseline_preserved_count"]==1 and bool(res["new_alerts"])),kinds(res))
    else:
        check("watch-reorder",False,f"exit={p.returncode}")

def disclosures():
    hdr="CIK,ENTITYNAME,SUBMISSIONTYPE,FILING_DATE,ACCESSIONNUMBER,PREVIOUSACCESSIONNUMBER,TOTALOFFERINGAMOUNT,TOTALAMOUNTSOLD,DATEOFFIRSTSALE\n"
    a="999001,Example Synthetic,D,2024-02-01,0000999001-24-000010,,5000000,1000000,2024-01-01\n"
    b="999001,Example Synthetic,D,2024-02-02,0000999001-24-000020,,7000000,2000000,2024-01-01\n"
    c="999001,Example Synthetic,D/A,2024-03-01,0000999001-24-000030,0000999001-24-000010,5000000,3000000,2024-01-01\n"
    def parse(parts):
        return cli("form-d","--from",save("form.csv",hdr+parts))
    single=parse(a+c)
    check("formd-linked-control",len(single)==1 and single[0]["total_amount_sold"]=="3000000" and single[0]["amendment_count"]==1)
    two=parse(a+b)
    check("formd-distinct-initial",len(two)==2,"returned="+str(len(two)))
    x,y=parse(a+b+c),parse(b+a+c)
    def keys(items):
        return sorted((v["offering_key"],v["total_amount_sold"],v["amendment_count"]) for v in items)
    check("formd-order-invariance",keys(x)==keys(y),f"forward={keys(x)} reverse={keys(y)}")
    check("formd-correct-attribution",keys(x)==[("0000999001-24-000010","3000000",1),("0000999001-24-000020","2000000",0)])
    dup=parse(a+c+c)
    check("formd-deduplicate",keys(dup)==keys(single),f"amendment_count={dup[0]['amendment_count']}")
    p=invoke("form-d","--from",save("unsupported.csv","foo,bar\n1,2\n"))
    check("formd-invalid-schema",p.returncode==3,f"exit={p.returncode}")

def financials():
    def fact(value,year=2024):
        return {"start":f"{year}-01-01","end":f"{year}-12-31","form":"10-K","fp":"FY","fy":year,"filed":f"{year+1}-02-01","accn":f"0000999001-{year-1999:02d}-000010","val":value}
    def payload(rows,metric="Revenues",unit="USD",cik="999001"):
        raw=json.dumps({"cik":999001,"facts":{"us-gaap":{metric:{"units":{unit:rows}}}}})
        raw=raw.replace('"EXACT_NUMBER"', '123456789012345678.91')
        return invoke("financials","--cik",cik,"--from",save("facts.json",raw))
    p=payload([fact(100,2023),fact(125)])
    r=json.loads(p.stdout)
    check("growth-control",r["growth"][0]["growth_pct"]=="25.00")
    check("issuer-control",payload([fact(12)],cik="999002").returncode==3)
    for name,rows,metric,unit in [
        ("null",[fact(None)],"Revenues","USD"),
        ("boolean",[fact(True)],"Revenues","USD"),
        ("non-numeric",[fact("unavailable")],"Revenues","USD"),
        ("shares-as-revenue",[fact(23)],"Revenues","shares"),
        ("invalid-filed",[dict(fact(10),filed="2025-02-30")],"Revenues","USD"),
        ("impossible-instant",[{"val":2,"end":"2024-02-31","form":"10-K","fp":"FY","filed":"2025-02-01","accn":"0000999001-25-000010"}],"Assets","USD")]:
        p=payload(rows,metric,unit)
        facts=json.loads(p.stdout)["facts"] if p.returncode==0 else []
        check("financials-"+name,p.returncode==3 or (p.returncode==0 and not facts),
              f"rc={p.returncode} accepted={[item['value'] for item in facts]}")
    p=payload([fact("EXACT_NUMBER")])
    facts=json.loads(p.stdout)["facts"] if p.returncode==0 else []
    check("financials-exact-decimal",len(facts)==1 and facts[0]["value"]=="123456789012345678.91",
          f"stored={[item['value'] for item in facts]}")
    p=payload([fact(5),fact(15)])
    q=payload([fact(15),fact(5)])
    def chosen(proc):
        if proc.returncode==3:
            return []
        return [f["value"] for f in json.loads(proc.stdout)["facts"]]
    check("conflicting-same-fact",not chosen(p) and not chosen(q),f"forward={chosen(p)} reverse={chosen(q)}")

def search_and_groups():
    inp=save("sirene.csv","siren,denominationUniteLegale,statutDiffusionUniteLegale,categorieJuridiqueUniteLegale\n001234567,ÉTOILE SYNTHETIQUE,O,5710\n001234568,ÉTOILE HIDDEN,P,5710\n")
    def search(q):
        return [x["siren"] for x in cli("sirene","--from",inp,"--query",q)["records"]]
    check("sirene-public-only",search("TOILE")==["001234567"])
    check("sirene-unicode-case",search("étoile")==["001234567"],f"matches={search('étoile')}")
    hdr="child_lei,parent_lei,relationship_type,relationship_status\n"
    def edges(start,end):
        return start+","+end+",IS_DIRECTLY_CONSOLIDATED_BY,ACTIVE\n"
    def graph(lines):
        p=invoke("groups","--from",save("groups.csv",hdr+lines))
        if p.returncode==3:
            return []
        return sorted((r["child_lei"],r["parent_lei"]) for r in json.loads(p.stdout)["relationships"])
    check("groups-control",graph(edges(A,B))==[(A,B)])
    a,b=graph(edges(A,B)+edges(B,A)),graph(edges(B,A)+edges(A,B))
    check("groups-order-invariance",a==b,f"forward={a} reverse={b}")

if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("--check",action="store_true")
    opt=ap.parse_args()
    print("binary sha256",hashlib.sha256(BIN.read_bytes()).hexdigest())
    with tempfile.TemporaryDirectory(prefix="intel-carryover-") as d:
        root=Path(d)
        db=root/"state"
        for section in (watches,disclosures,financials,search_and_groups):
            try:
                section()
            except Exception as exc:
                check(section.__name__+"/unexpected",False,str(exc)[:360])
    print("Passed",len(passed),"Unmet",len(failed))
    raise SystemExit(int(opt.check and bool(failed)))
