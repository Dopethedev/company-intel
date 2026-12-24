"""Offline development probes. Run with Python 3.10+ from the project root.
Every lookup uses an isolated ReplayTransport. No live traffic, new labels or builds.
Use --check to fail on unmet targets. Older historical reports stay unchanged.
"""
import csv
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

BIN = Path("target/release/intel" + (".exe" if os.name == "nt" else "")).resolve()
DEMO = Path("fixtures/demo_replay.json")
UK = Path("fixtures/companies_house_sample.csv")
EVAL = Path("evaluation/v2_prospective")
HOME = "https://meridian-cloud.example/"
LEI = "549300DEMO0000000001"
NAME = "Meridian Cloud Systems Ltd"
BOARD = "https://boards.greenhouse.io/meridiancloud"
GOOD = f"<p>This website is operated by {NAME}. LEI: {LEI}.</p>"
LINK = f'<a href="{BOARD}">See open roles</a>'
failures = []

def run(*args):
    p = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", timeout=45)
    if p.returncode not in (0, 2, 3):
        raise RuntimeError((p.returncode, p.stderr[:400]))
    return p

def check(label, good, detail):
    print(f"{'PASS' if good else 'FAIL'}  {label:27} {detail}")
    if not good:
        failures.append(label)

def site(label, wanted, *, legal=None, careers=None, homepage=None, sample=False,
         extras=(), redirected=None, rename_board=False, skip_domain=False):
    store = root/label
    if sample:
        p = run(BIN, "--offline", "--sample-dataset", "--data-dir", store,
                "datasets", "update", "companies-house-basic", "--from", UK)
        if p.returncode:
            raise RuntimeError(p.stderr)
    fixture = json.loads(DEMO.read_text(encoding="utf-8"))
    responses = fixture["responses"]
    for page, html in [("", homepage), ("legal", legal), ("careers", careers)]:
        if html is not None:
            responses[HOME + page]["body_text"] = html
    if redirected is not None:
        responses[HOME + redirected]["final_url"] = "https://third-company.example/" + redirected
    if rename_board:
        k = next(k for k in responses if "boards-api.greenhouse.io" in k)
        data = responses.pop(k)
        responses[k.replace("meridiancloud", "birchbakery")] = json.loads(
            json.dumps(data).replace("meridiancloud", "birchbakery"))
    path = root/(label+".json")
    path.write_text(json.dumps(fixture),encoding="utf-8")
    args = ["--sample-dataset"] if sample else []
    if not skip_domain:
        args.extend(["--domain", HOME])
    p = run(BIN, "--data-dir", store, "--format", "json", "--replay", path,
            "lookup", *args, *extras)
    if p.returncode == 3:
        check(label, False, p.stderr[:180])
        return
    rec = json.loads(p.stdout)
    assert rec.get("synthetic_demo")
    fields = rec.get("fields", {})
    state = rec["identity_state"]
    owned = any(b.get("ownership_verified") for b in rec.get("job_boards", []))
    jobs = fields.get("open_postings",{}).get("value")
    boards = [b["board_token"] for b in rec.get("job_boards",[]) if b["board_token"] != "none"]
    valid = state=="verified" and fields.get("legal_name",{}).get("value","").casefold()==NAME.casefold()
    blank = not owned and "open_postings" not in fields
    full = valid and owned and jobs==2
    abstain = (state in ("review","unresolved","conflict") and blank
               and not {"legal_name","registry_id","lei","cik","company_status","jurisdiction"}.intersection(fields))
    ok = {"full":full, "abstain":abstain, "legal":valid and blank, "no-board":valid and blank and not boards,
          "same-id":valid and fields.get("lei",{}).get("value")==LEI and blank,
          "linked":full and fields.get("lei",{}).get("value")==LEI}[wanted]
    cands = [(c["source_name"],c["score"]) for c in rec.get("candidates",[])]
    check(label, ok, f"expected={wanted:8} {state:10} jobs={jobs} boards={boards} {rec['acceptance_rule']} {cands}")

def score_control(label, manifest):
    path = root/(label+".json")
    path.write_text(json.dumps(manifest),encoding="utf-8")
    p = run(sys.executable, "-B", "evaluation/score.py", "--labels", EVAL/"labels.csv",
            "--manifest", EVAL/"runs/run_01/pred.manifest.json", "--eval-manifest", path,
            "--equivalences", EVAL/"equivalences.csv", "--held-out-verified")
    if not p.stdout.strip() and p.returncode == 3:
        check(label, True, "rejected")
        return
    report = json.loads(p.stdout)
    verdict = report.get("bundle_verdict",{})
    flags = [verdict.get(k) for k in ("evaluation_binding_ok","held_out_eligible","release_ready")]
    flags.extend(report.get(k,{}).get("eligible_for_release_metrics") for k in ("system","system_jsonl"))
    check(label, not any(flags), f"binding, held-out, release, CSV-eligible, JSONL-eligible = {flags}")

def review_roundtrip(label, partner):
    store=root/label
    def cli(*args, replay=None):
        opts=["--replay",replay] if replay else ["--offline"]
        p=run(BIN,"--data-dir",store,"--format","json",*opts,*args)
        if p.returncode==3:
            raise RuntimeError((p.stderr,p.stdout[:200]))
        if args[0]=="review": return
        return json.loads(p.stdout)
    def read(path):
        with path.open(newline="", encoding="utf-8") as f:
            return list(csv.DictReader(f))
    def write(path,row):
        with path.open("w",newline="",encoding="utf-8") as f:
            writer=csv.DictWriter(f,fieldnames=list(row))
            writer.writeheader()
            writer.writerow(row)
    def export(name):
        path=base/(name+".csv")
        assert cli("verify",path.with_suffix(".manifest.json"))["ok"]
        return read(path)[0]
    base=root/(label+"-files")
    base.mkdir()
    write(base/"query.csv",dict(row_id="R1",Company="Unrelated Bakery Limited",
                                Website=HOME,Country="GB"))
    fixture=root/"partner-board.json" if partner else DEMO
    report=cli("enrich",base/"query.csv","--output",base/"before.csv",replay=fixture)
    rid=report["run_id"]
    before=export("before")
    cli("review",rid,"--export",base/"queue.csv")
    q=read(base/"queue.csv")
    if not q:
        check(label,False,"no review candidates")
        return
    write(base/"select.csv",dict(q[0],action="SELECT"))
    cli("review",rid,"--apply",base/"select.csv","--output",base/"selected.csv")
    after=export("selected")
    cli("review",rid,"--export",base/"decided.csv","--include-decided")
    undo=read(base/"decided.csv")[0]
    write(base/"undo.csv",dict(undo,action="REVERT"))
    cli("review",rid,"--apply",base/"undo.csv","--output",base/"restored.csv")
    restored=export("restored")
    def values(col):
        return [r[col] for r in (before,after,restored)]
    check(label+"-state", values("ci_identity_state")==["review","user_selected","review"]
          and before==restored, str(values("ci_identity_state"))+" restored="+str(before==restored))
    check(label+"-title", values("ci_website_title")==["Meridian Cloud"]*3,str(values("ci_website_title")))
    jobs=values("ci_open_postings")
    check(label+"-jobs",jobs==["","" if partner else "2",""],str(jobs))

with tempfile.TemporaryDirectory(prefix="intel-entity-") as td:
    root=Path(td)
    print("Binary",hashlib.sha256(BIN.read_bytes()).hexdigest())
    print("A. Can the same entity agree with itself across GLEIF and Companies House?")
    identity = ("--lei", LEI, "--registry", "GB", "--number", "00445790")
    site("gleif-only", "full")
    site("snapshot-only", "full", sample=True, legal=f"<p>{NAME}. Registered in England and Wales, number 00445790.</p>", extras=("--sources","companies-house-basic,first-party-site,job-boards"))
    site("same-site-ch-only", "full", sample=True, extras=("--sources","companies-house-basic,first-party-site,job-boards"))
    site("same-site-gleif-only", "full", sample=True, extras=("--sources","gleif,first-party-site,job-boards"))
    site("both-domain", "linked", sample=True)
    site("both-with-name", "linked", sample=True, extras=("--name", NAME))
    site("both-exact-id", "same-id", sample=True, skip_domain=True, extras=identity)
    site("both-id-name", "same-id", sample=True, skip_domain=True, extras=identity+("--name", NAME))
    site("different-number", "abstain", sample=True, skip_domain=True,
         extras=("--lei",LEI,"--registry","GB","--number","00987654"))
    site("duplicate-name-only", "abstain", sample=True, skip_domain=True,
         extras=("--name", NAME, "--country", "GB"))
    print("B. Whose site is this?")
    site("inline-operator", "full", legal=GOOD.replace("Meridian","<b>Meridian</b>"))
    site("split-lei", "full", legal=GOOD.replace(LEI, LEI[:9]+"<span>"+LEI[9:]+"</span>"))
    site("two-operators", "abstain", legal=GOOD+"<p>This website is operated by Birch Bakery Limited.</p>")
    site("two-operators-reverse", "abstain", legal="<p>This website is operated by Birch Bakery Limited.</p>"+GOOD)
    site("imprint-wrong-name", "abstain", legal=f"<p>Birch Bakery Limited. Company Number: 00445790. LEI: {LEI}.</p>")
    site("false-name-one-id", "abstain", legal=f"<p>Birch Bakery Limited. LEI: {LEI}.</p>")
    site("negative-operator", "abstain", legal=f"<p>This website is not operated by {NAME}. LEI: {LEI}.</p>")
    site("different-subject", "abstain", legal=f"<p>Our pension scheme is operated by {NAME}. LEI: {LEI}.</p>")
    site("supplier-heading", "abstain", legal=f"<section><h2>Our suppliers</h2><p>{NAME}. LEI: {LEI}.</p></section>")
    site("hidden-important", "abstain", legal=f'<div style="display: none !important">{GOOD}</div>')
    site("external-legal-redirect", "abstain", redirected="legal")
    site("correct-plus-supplier", "full", legal=GOOD+"<p>Our vendor is Birch Bakery Limited.</p>")
    print("C. Does a job link belong to the accepted operator?")
    site("visible-board", "full", careers=LINK)
    site("board-hidden-parent", "no-board", careers=f"<div hidden>{LINK}</div>")
    site("board-external-redirect", "legal", redirected="careers")
    site("important-visible", "full", careers=f'<div style="display:block !important">{LINK}</div>')
    site("partner-board", "legal", rename_board=True,
         careers='<p>Jobs at our partner Birch Bakery Ltd. <a href="https://boards.greenhouse.io/birchbakery">Their jobs</a></p>')
    site("user-only-board", "legal", careers="<p>No roles</p>", extras=("--board-url",BOARD))
    site("user-and-visible-board", "full", careers=LINK, extras=("--board-url",BOARD))
    print("D. CSV review, select and revert. Each exported bundle must verify.")
    review_roundtrip("review-own",False)
    review_roundtrip("review-partner",True)
    print("E. Frozen historical data, read-only. No new holdout claim.")
    frozen=json.loads((EVAL/"manifest.json").read_text(encoding="utf-8"))
    score_control("missing-input-digest",frozen)
    score_control("only-label-hash",{"frozen_files":{"labels.csv":frozen["frozen_files"]["labels.csv"]}})
    frozen["frozen_files"]["labels.csv"]["sha256"]="0"*64
    score_control("mismatched-label-hash",frozen)
print("Unmet targets:",len(failures),", ".join(failures))
if "--check" in sys.argv and failures:
    raise SystemExit(1)
