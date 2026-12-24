"""Fresh CLI subprocesses. Synthetic 10k change tracking benchmark. Python 3.10+.
Run python3 -B AI_CHANGE_TRACKING/measure.py from the project root.
Use --changes after implementing --changes-out, --portable for bundle diff as well.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import time
import probe

def run(name, *args, state=None):
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        start=time.monotonic()
        p=subprocess.Popen([probe.BIN,"--offline","--data-dir",state or probe.db,"--format","json",*args],
                           stdout=out, stderr=err)
        peak=0
        while p.poll() is None:
            try:
                for line in Path(f"/proc/{p.pid}/status").read_text().splitlines():
                    if line.startswith("VmHWM:"):
                        peak=max(peak,int(line.split()[1]))
            except (OSError, UnicodeError):
                pass
            if time.monotonic()-start>180:
                p.kill()
                p.wait()
                raise TimeoutError(name)
            time.sleep(0.01)
        elapsed=(time.monotonic()-start)*1000
        out.seek(0)
        err.seek(0)
        if p.returncode:
            raise RuntimeError((name,p.returncode,err.read(500),out.read(400)))
        rep=json.load(out)
        print(name,"ms",round(elapsed,1),"sampled_VmHWM_MiB",round(peak/1024,2) if peak else "unknown",flush=True)
        return rep

def validate(report,n,changes=None):
    counts=report["counts"]
    assert counts["identity_changed"]==1 and counts["field_updated"]==n-1, counts
    assert report["changes_truncated"] and len(report["sample_changes"])==50
    found=bool(probe.entry(report,"line-"+str(n)))
    print("field_updated",counts["field_updated"],"identity_changed",counts["identity_changed"],
          "critical_last_row_in_preview",found)
    if changes:
        seen=0
        with changes.open(encoding="utf-8") as stream:
            for seen,line in enumerate(stream,1):
                e=json.loads(line)
                assert e["row_id"]=="line-"+str(seen) and e["row_key"]=="rk1:"+e["row_id"].encode().hex()
                assert e["category"]==("identity_changed" if seen==n else "field_updated")
        assert seen==n and found
        print("validated_changes",seen,"bytes",changes.stat().st_size)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--rows",type=int,default=10000)
    parser.add_argument("--changes",action="store_true")
    parser.add_argument("--portable",action="store_true")
    args=parser.parse_args()
    n=args.rows
    print("binary sha256",hashlib.sha256(probe.BIN.read_bytes()).hexdigest(),"rows",n,flush=True)
    with tempfile.TemporaryDirectory(prefix="intel-changes-measure-") as d:
        probe.root=root=Path(d)
        probe.db=root/"state"
        receiver=root/"receiver"
        old,new=probe.prepare_many(n)
        print("source_DB_bytes", (probe.db/"intel.db").stat().st_size)
        report=run("runs-diff","runs","diff",old,new)
        validate(report,n)
        if args.changes or args.portable:
            path=root/"local.jsonl"
            local=run("runs-diff-export","runs","diff",old,new,"--changes-out",path)
            validate(local,n,path)
        for name in ["many-old","many-new"]:
            path=root/(name+".zip")
            run("pack-"+name,"bundle","pack",probe.manifest(name),"--output",path,state=receiver)
            raw=sum((root/(name+ext)).stat().st_size for ext in [".csv",".manifest.json",".evidence.jsonl"])
            checked=run("verify-"+name,"verify",path,state=receiver)
            assert checked["ok"] and checked["complete"] and checked["declared_row_count"]==n
            print(name,"loose_bytes",raw,"zip_bytes",path.stat().st_size)
        if args.portable:
            path=root/"remote.jsonl"
            remote=run("bundle-diff-export","bundle","diff",root/"many-old.zip",root/"many-new.zip",
                       "--changes-out",path,state=receiver)
            validate(remote,n,path)
            assert remote["counts"]==local["counts"]
        assert not any(receiver.rglob("intel.db*"))
        print("recipient_DB_absent",True)

if __name__=="__main__":
    main()
