"""Offline black-box tests for intel groups, Python 3.10+.
Run from repo root. Synthetic, reduced CSV columns only. No real company labels.
The --compare suite adds targets for a proposed feature, separate from today's CLI.
"""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

A, B, C, D, E = ["549300TEST" + str(i).zfill(10) for i in range(1, 6)]
DIRECT = "IS_DIRECTLY_CONSOLIDATED_BY"
ULT = "IS_ULTIMATELY_CONSOLIDATED_BY"
REL, ACC, FILE = "RELATIONSHIP_PERIOD", "ACCOUNTING_PERIOD", "DOCUMENT_FILING_PERIOD"
EX = ["LEI", "Exception.Category", "Exception.Reason"]
WHY = [A, "ULTIMATE_ACCOUNTING_CONSOLIDATION_PARENT", "NON_PUBLIC"]
HDR = ["Relationship.StartNode.NodeID", "Relationship.EndNode.NodeID",
       "Relationship.RelationshipType", "Relationship.RelationshipStatus",
       "Registration.RegistrationStatus"]
for n in (1, 2, 3):
    HDR += [f"Relationship.Period.{n}.{k}" for k in ("periodType", "startDate", "endDate")]
SHORT = ["child_lei", "parent_lei", "relationship_type", "relationship_status",
         "start_date", "end_date"]
t = "T00:00:00.000Z"
ongoing = (REL, "2018-04-01" + t, "")
books = (ACC, "2023-01-01" + t, "2023-12-31" + t)
filing = (FILE, "2024-02-01" + t, "2024-02-02" + t)
ended = (REL, "2018-04-01" + t, "2020-12-31" + t)
blank = ("", "", "")
def edge(x=A, y=B, kind=DIRECT, status="ACTIVE", reg="PUBLISHED", periods=(ongoing, books)):
    assert len(periods) <= 3
    return [x, y, kind, status, reg, *sum(tuple(periods)+(blank,)*(3-len(periods)), ())]

def save(name, rows, hdr=HDR):
    f = tmp/name
    with f.open("w", encoding="utf-8-sig", newline="") as fp:
        out = csv.writer(fp)
        out.writerow(hdr)
        out.writerows(rows)
    return f

def invoke(rows, *, hdr=HDR, lei=None, exc=None, extra=(), fmt="json"):
    cmd = [binary, "--data-dir", tmp/"unused", "--offline", "--format", fmt, "groups",
           "--from", save("rr.csv", rows, hdr)]
    if lei is not None:
        cmd.extend(["--lei", lei])
    if exc is not None:
        cmd.extend(["--exceptions", save("exc.csv", *exc)])
    p = subprocess.run([*cmd, *extra], cwd=tmp, text=True, capture_output=True, timeout=20,
                       encoding="utf-8")
    if p.returncode == 0:
        result = json.loads(p.stdout)
        if not isinstance(result, dict):
            raise AssertionError(f"Expected JSON object, got {type(result)}")
        if fmt == "jsonl" and len(p.stdout.splitlines()) != 1:
            raise AssertionError("Expected a single JSONL object")
        return 0, result
    return p.returncode, {}

def read(rows, **kwargs):
    rc, obj = invoke(rows, **kwargs)
    if rc:
        raise AssertionError(f"expected successful parse, got rc={rc}")
    return obj

def pairs(obj, key="relationships"):
    return sorted((r["child_lei"], r["parent_lei"]) for r in obj.get(key, []))

def brief(obj):
    fields = ["relationships", "historical_relationships", "disputed_relationships",
              "exceptions", "cycle_edges_flagged"]
    return "active/history/disputed/exceptions/cycle-flags=" + "/".join(
        str(len(obj.get(k, []))) for k in fields)

def check(label, ok, note=""):
    (passed if ok else failed).append(label)
    print(("PASS  " if ok else "UNMET ") + f"{label:36} {note}".rstrip())

def baseline():
    first = read([edge()])
    check("active control", pairs(first) == [(A,B)], brief(first))
    check("child filter", pairs(read([edge()], lei=A), "direct_parents") == [(A,B)])
    check("reverse filter", pairs(read([edge()], lei=B), "reported_children") == [(A,B)])
    dup = read([edge(), edge()])
    check("dedup", pairs(dup) == [(A,B)] and dup["duplicate_edges_skipped"] == 1)
    simple = [[A, B, DIRECT, "ACTIVE", "2019-01-01", ""]]
    check("compact fixture", pairs(read(simple, hdr=SHORT)) == [(A,B)])
    for key, periods in [("accounting first", (books, ongoing)), ("filing first", (filing, books, ongoing)),
                         ("position three", (blank, books, ongoing))]:
        obj = read([edge(periods=periods)])
        cur = obj.get("relationships", [])
        check(key, pairs(obj) == [(A,B)] and str(cur[0].get("start_date"))[:10]=="2018-04-01"
              and not cur[0].get("end_date"), brief(obj))
    obj = read([edge(periods=(books,))])
    check("accounting period alone", pairs(obj) == [(A,B)] and
          all(not obj["relationships"][0].get(k) for k in ("start_date", "end_date")), brief(obj))
    obj = read([edge(status="INACTIVE", periods=(books, ended))])
    hist = obj.get("historical_relationships", [])
    check("actual historical end date", pairs(obj, "historical_relationships") == [(A,B)]
          and str(hist[0].get("end_date"))[:10]=="2020-12-31",
          "end=" + str(hist[0].get("end_date") if hist else None))
    obj = read([edge(periods=(books, ongoing)), edge(B,A)])
    check("cycle masked by accounting period", not pairs(obj) and
          pairs(obj,"disputed_relationships")==[(A,B),(B,A)], brief(obj))
    for label, row in [("null annulled", edge(status="NULL",reg="ANNULLED")),
                       ("null duplicate", edge(status="NULL",reg="DUPLICATE")),
                       ("missing status", edge(status="")),
                       ("invented status", edge(status="PROBABLY_ACTIVE")),
                       ("invalid calendar date", edge(periods=((REL,"2023-02-29",""),books))),
                       ("published vs retired mismatch", edge(reg="RETIRED"))]:
        rc, obj = invoke([row])
        check(label, rc==3 or (rc==0 and not pairs(obj) and
              bool(obj.get("disputed_relationships") or obj.get("diagnostics") or obj.get("excluded_relationships"))),
              f"rc={rc} " + brief(obj))
    bad = [[A,B,DIRECT,"INACTIVE","2020-01-01","2020-02-30"]]
    rc, obj = invoke(bad,hdr=SHORT)
    check("invalid end outside history", rc==3 or (rc==0 and not pairs(obj) and
          not pairs(obj,"historical_relationships") and bool(obj.get("disputed_relationships")
          or obj.get("diagnostics") or obj.get("excluded_relationships"))), f"rc={rc} " + brief(obj))
    for label, hdr in [("old exception spelling",["LEI","ExceptionCategory","ExceptionReason"]),
                       ("dotted exception spelling",EX)]:
        obj = read([edge()], exc=([WHY],hdr), lei=A)
        check(label, [(e["lei"],e["exception_category"],e["exception_reason"])
                      for e in obj.get("exceptions",[])]==[tuple(WHY)],brief(obj))
    for label, kw in [("unrecognized RR file", dict(hdr=["garbage"])),
                      ("conflicting child columns",dict(hdr=[*HDR,"child_lei"])),
                      ("unrecognized exception file",dict(exc=([["bad"]], ["garbage"])))]:
        rows = [["bad"]] if label.startswith("unrecognized RR") else (
            [[*edge(),C]] if label.startswith("conflicting") else [edge()])
        rc, _ = invoke(rows,**kw)
        check(label,rc==3,f"rc={rc}")
    mixed=[edge(),edge(B,A,ULT),edge(C,D)]
    obj=read(mixed)
    check("cross-type circular claims",pairs(obj)==[(C,D)] and
          pairs(obj,"disputed_relationships")==[(A,B),(B,A)],brief(obj))
    obj=read([edge(),edge(A,C,ULT),edge(B,C)])
    check("distinct direct and ultimate",pairs(obj)==[(A,B),(A,C),(B,C)],brief(obj))
    loop=[edge(),edge(B,C),edge(C,A),edge(D,E)]
    obj=read(loop)
    check("ordinary cycle control",pairs(obj)==[(D,E)] and len(obj["disputed_relationships"])==3)
    check("stable edge order",all(obj.get(k)==read(loop[::-1]).get(k) for k in
          ("relationships","disputed_relationships","cycle_edges_flagged")))
    obj=read(loop,lei=D)
    check("scoped cycle details", not obj.get("cycle_edges_flagged") and
          pairs(obj,"direct_parents")==[(D,E)],"unrelated flags="+str(len(obj.get("cycle_edges_flagged",[]))))
    check("compact JSONL", pairs(read([edge()],fmt="jsonl"))==[(A,B)])
    check("invalid LEI filter",invoke([edge()],lei="invalid")[0]==3)

def comparison():
    # Proposed public contract. Each side is an independent local snapshot.
    def compare(label, old, new, expect, old_exc=None, new_exc=None, subject=A):
        args=["--compare-from",save("old.csv",old)]
        if old_exc is not None:
            args+=["--compare-exceptions",save("old_exc.csv",old_exc,EX)]
        rc,obj=invoke(new,lei=subject,extra=args,exc=(new_exc,EX) if new_exc is not None else None)
        diff=obj.get("comparison",{})
        got=(diff.get("direct",{}).get("state"),diff.get("ultimate",{}).get("state"))
        ok=rc==0 and got==expect
        if ok and expect[0]=="changed":
            node=diff["direct"]
            ok=node.get("before_parent_lei")==B and node.get("after_parent_lei")==C
        check(label,ok,f"rc={rc} got={got}")
    compare("verified parent switch",[edge()],[edge(A,C)],("changed","unknown"))
    compare("period reorder stable",[edge()],[edge(periods=(books,ongoing))],("unchanged","unknown"))
    compare("newly observed",[edge(C,D)],[edge()],("newly_observed","unknown"))
    compare("missing is unconfirmed",[edge()],[edge(C,D)],("no_longer_observed","unknown"))
    compare("explicit inactive",[edge()],[edge(status="INACTIVE",periods=(ended,books))],("reported_inactive","unknown"))
    compare("cycle withholds change",[edge()],[edge(A,C),edge(C,A)],("review","unknown"))
    compare("same-role disagreement",[edge()],[edge(A,C),edge(A,D)],("review","unknown"))
    compare("unrelated exception",[edge()],[edge()],("unchanged","exception"),[],[WHY])
    compare("direct and ultimate independent",[edge(),edge(A,E,ULT)],[edge(A,C),edge(A,E,ULT)],("changed","unchanged"))
    compare("no transitive inference",[edge(),edge(B,C)],[edge(),edge(B,C)],("unchanged","unknown"))

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check",action="store_true")
    parser.add_argument("--compare",action="store_true",help="also test proposed comparison contract")
    parser.add_argument("--bin",type=Path,default=Path("target/release/intel"+(".exe" if os.name=="nt" else "")))
    opts=parser.parse_args()
    binary=opts.bin.resolve(strict=True)
    print("binary sha256",hashlib.sha256(binary.read_bytes()).hexdigest())
    passed,failed=[],[]
    with tempfile.TemporaryDirectory(prefix="groups-check-") as root:
        tmp=Path(root)
        baseline()
        if opts.compare:
            print("--- Proposed group comparison ---")
            comparison()
        check("no local DB created",not list(tmp.rglob("intel.db")))
    print("Passed",len(passed),"Unmet",len(failed))
    raise SystemExit(int(bool(failed) and opts.check))
