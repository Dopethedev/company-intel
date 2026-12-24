"""Company Intel handoff diagnostics. Run from the project root. No product edits.
Uses the existing release binary, isolated state, local files and ReplayTransport only.
The default reports the baseline. Add --check to require the new behavior.
Synthetic scoring controls below cannot be used for real evaluation.
The saved historical trace is read-only. Its 21 partial/unavailable mismatches
must remain visible in this diagnostic even when new runs have been fixed.
"""
from pathlib import Path
import csv, json, tempfile, subprocess, sys, os, shutil
from collections import Counter

failures = []
def expect(condition, message):
    if not condition:
        failures.append(message)


binary = Path('target/release/intel' + ('.exe' if os.name == 'nt' else '')).resolve()
v2 = Path('evaluation/v2_prospective')
saved = v2/'runs/run_01'
def readcsv(p):
    with p.open(encoding='utf-8-sig', newline='') as f:
        return list(csv.DictReader(f))
def writecsv(p, rows):
    with p.open('w',encoding='utf-8',newline='') as f:
        w = csv.DictWriter(f,fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
def run(*args, allow=(0,2)):
    cp = subprocess.run(args,capture_output=True,text=True,encoding='utf-8',timeout=30)
    if cp.returncode not in allow:
        raise RuntimeError((args,cp.returncode,cp.stderr[:500],cp.stdout[:300]))
    return cp
def parsed(cp):
    return json.loads(cp.stdout)
def score(title,labels,*args):
    cp=run(sys.executable,'-B','evaluation/score.py','--labels',labels,*args,allow=(0,2,3))
    try:
        s=parsed(cp)
    except ValueError:
        expect(cp.returncode == 3, title+' missing report without a validation failure')
        print(title,'rc',cp.returncode,cp.stderr[:150])
        return
    v=s.get('bundle_verdict',{})
    print(title,'rc',cp.returncode,{k:v.get(k) for k in ['ok','parity_ok','held_out_eligible','release_ready']},s.get('system',{}).get('metrics',{}).get('resolvable_auto_coverage'))
    if title.startswith("SYNTHETIC"):
        expect(cp.returncode != 0 and not v.get("held_out_eligible") and not v.get("release_ready"), title+" passed a strict release gate")
    if title.startswith("tampered"):
        expect(cp.returncode != 0 and not v.get("ok") and not v.get("held_out_eligible"), title+" accepted invalid companion")
    return s

with tempfile.TemporaryDirectory(prefix='intel-check-') as tmp:
    d=Path(tmp)
    def local(*args):
        return parsed(run(binary,'--data-dir',d/'local','--offline','--format','json',*args))
    local('datasets','update','companies-house-basic','--from','AI_UK_PILOT/reference.csv')
    local('enrich','AI_UK_PILOT/queries.csv','--sources','companies-house-basic','--output',d/'pilot.csv')
    for row, exp in zip(readcsv(d/'pilot.csv'),readcsv(Path('AI_UK_PILOT/expectations.csv')),strict=True):
        assert row['ci_row_id']==exp['row_id'] and row['ci_identity_state']==dict(verified='verified',abstain='review',flag_mismatch='conflict')[exp['desired_action']]
        assert row['ci_legal_name']==exp['name_if_verified'] and row['ci_registry_id']==('GB:'+exp['number_if_verified'] if exp['number_if_verified'] else '')
    print('pilot passed, verify:',local('verify',d/'pilot.manifest.json')['ok'])
    for reg,num,cc,extra in [('RA000587','SC045551','GB',[]),('RA000585','SC045551','GB',[]),('CH','00445790','CH',[]),('GB','00445790','GB',['--lei','INVALID']),('GB','00445790','GB',['--cik','nope'])]:
        r=local('lookup','--registry',reg,'--country',cc,'--number',num,*extra)
        print(reg,num,extra,r['identity_state'],r['acceptance_rule'])
    manifest=saved/'pred.manifest.json'
    print('saved v2 verify:',local('verify',manifest)['ok'])
    s=score('v2',v2/'labels.csv','--manifest',manifest,'--equivalences',v2/'equivalences.csv')
    r=parsed(run(sys.executable,'-B','evaluation/rank_report.py','--labels',v2/'labels.csv','--manifest',manifest,'--equivalences',v2/'equivalences.csv'))
    print('rank',r['counts'])
    print('same saved counts',s['system']['counts']==json.loads((saved/'score_report.json').read_text())['system']['counts'],r['counts']==json.loads((saved/'rank_report.json').read_text())['counts'])
    records=[json.loads(line)['record'] for line in (saved/'pred.evidence.jsonl').read_text().splitlines()]
    print('source vs aggregate',Counter((x['sources'][0]['status'],x['retrieval_state'],len(x['candidates'])) for x in records))
    for p in saved.glob('pred.*'):
        shutil.copyfile(p,d/p.name)
    with (d/'pred.evidence.jsonl').open('ab') as f:
        f.write(b'\n')
    score('tampered companion, dual',v2/'labels.csv','--manifest',d/'pred.manifest.json','--held-out-verified')
    score('tampered companion, single',v2/'labels.csv','--predictions',d/'pred.csv','--held-out-verified')
    labels=[]; preds=[]
    for i in range(200):
        ok=i<150
        sid=f'GB:{99000000+i}' if ok else ''
        cid=f'SYNTHETIC-{i}'
        labels.append(dict(case_id=cid,disposition='resolvable' if ok else 'ambiguous',expected_scoped_id=sid,input_class='exact_id' if ok else 'name_only',corporate_family='synthetic_only',status='checked'))
        preds.append(dict(case_id=cid,identity_state='verified' if ok else 'review',predicted_scoped_id=sid))
    writecsv(d/'synthetic-labels.csv',labels)
    writecsv(d/'synthetic-baseline.csv',preds)
    score('SYNTHETIC STANDALONE ONLY',d/'synthetic-labels.csv','--predictions',d/'synthetic-baseline.csv','--format','standalone','--held-out-verified','--strict')

    home='https://meridian-cloud.example/'
    lei='549300DEMO0000000001'
    def replay(title,*extra,legal=None,homepage=None,careers=None):
        fx=json.loads(Path('fixtures/demo_replay.json').read_text())
        for path,body in [('',homepage),('legal',legal),('careers',careers)]:
            if body is not None:
                fx['responses'][home+path]['body_text']=body
        fixture=d/(title+'.json')
        fixture.write_text(json.dumps(fx))
        r=parsed(run(binary,'--data-dir',d/title,'--replay',fixture,'--format','json','lookup','--domain',home,*extra))
        assert r['synthetic_demo']
        verified = r['identity_state'] == 'verified'
        fields = r.get('fields', {})
        has_owned = any(b.get('ownership_verified') for b in r.get('job_boards', []))
        if title in ['good','explicit-board','id-single-operator','operator-no-country']:
            expect(verified and fields.get('legal_name',{}).get('value') == 'Meridian Cloud Systems Ltd',title+' should verify the explicit operator')
            expect(has_owned and fields.get('open_postings',{}).get('value') == 2,title+' should retain the two linked jobs')
        elif title == 'unrelated-board':
            expect(verified and not has_owned and 'open_postings' not in fields,title+' should withhold user-only board')
        else:
            expect(not verified and not has_owned and not {'open_postings','legal_name','lei','cik','registry_id'}.intersection(fields),title+' should withhold identity and jobs')
        print(title, r['identity_state'],r['acceptance_rule'],[(c['display_name'], c['score']) for c in r.get('candidates',[])],{k:v['value'] for k,v in fields.items() if k in ['legal_name','open_postings']},[(b.get('link_source'),b.get('ownership_verified')) for b in r.get('job_boards',[])],[(i['registry'],i['number']) for i in (r.get('website') or {}).get('extracted_legal_ids',[])])
    replay('good')
    replay('explicit-board','--board-url','https://boards.greenhouse.io/meridiancloud')
    replay('no-id',legal='<p>Welcome to Meridian Cloud</p>')
    replay('script-only',legal=f'<script>const example = "LEI: {lei}";</script><p>Contact us</p>')
    replay('hidden-only',legal=f'<div hidden>LEI: {lei}</div><p>Contact us</p>')
    replay('supplier',legal=f'<p>Our cloud vendor is Meridian Cloud Systems Ltd. LEI: {lei}.</p>')
    replay('different-name','--name','Unrelated Bakery Limited','--country','GB')
    replay('different-operator','--country','GB',homepage='<title>Birch Bakery</title><a href="/legal">Legal</a><a href="/careers">Careers</a>',legal=f'<p>This site is operated by Birch Bakery Ltd.</p><p>Infrastructure supplier: Meridian Cloud Systems Ltd. LEI: {lei}.</p>')
    replay('two-entities','--country','GB','--lei',lei,'--cik','0000999001',careers='<p>Separate US company: Synthetic Acme Holdings Inc. CIK: 0000999001.</p>')
    replay('id-single-operator','--country','GB',homepage='<title>Meridian Cloud</title><a href="/legal">Legal Notice</a><a href="/careers">Careers</a>',legal=f'<p>This website is operated by Meridian Cloud Systems Ltd. LEI: {lei}.</p>')
    replay('bad-numbers','--country','GB',legal=f'<p>Meridian Cloud Systems Ltd. Company Number: 00987654. LEI: {lei}.</p>')
    replay('two-numbers','--country','GB',legal=f'<p>Meridian Cloud Systems Ltd. Company Number: 00445790.</p><p>Other company: Company Number: 00987654.</p>')
    replay('unrelated-board','--board-url','https://boards.greenhouse.io/meridiancloud',careers='<p>All roles closed.</p>')
    replay('operator-no-country',homepage='<title>Meridian Cloud</title><a href="/legal">Legal Notice</a><a href="/careers">Careers</a>',legal=f'<p>This website is operated by Meridian Cloud Systems Ltd. LEI: {lei}.</p>')
    rows=[]
    for i,lbl in enumerate(labels):
        lbl['expected_scoped_id']='LEI:'+lei if i<150 else ''
        rows.append(dict(row_id=lbl['case_id'],lei=lei if i<150 else '',name='' if i<150 else 'Northstar Labs',country='GB'))
    writecsv(d/'demo-labels.csv',labels)
    writecsv(d/'demo-input.csv',rows)
    run(binary,'--data-dir',d/'synth200','--replay','fixtures/demo_replay.json','enrich',d/'demo-input.csv','--output',d/'demo.csv')
    print('replay marker',json.loads((d/'demo.manifest.json').read_text())['replay_data_present'])
    score('SYNTHETIC REPLAY BUNDLE ONLY',d/'demo-labels.csv','--manifest',d/'demo.manifest.json','--held-out-verified','--strict')

    # An independent fixture with a deliberately truncated first page.
    fx=json.loads(Path('fixtures/demo_replay.json').read_text())
    for key, data in fx['responses'].items():
        if 'Northstar%20Labs' in key:
            data['body']['meta']['pagination']['total']=17
    fxpath=d/'truncated.json'
    fxpath.write_text(json.dumps(fx))
    x=parsed(run(binary,'--data-dir',d/'truncated','--replay',fxpath,'--format','json','lookup','--sources','gleif','--name','Northstar Labs','--country','GB'))
    print('truncated page', x['sources'][0]['status'], x['retrieval_state'], len(x.get('candidates',[])))
    expect(x['retrieval_state']=='partial' and len(x.get('candidates',[]))==2 and x['identity_state']!='verified', 'partial page should retain both candidates and report partial')
print('Unmet target behaviors:',len(failures))
for f in failures:
    print(' *',f)
if '--check' in sys.argv and failures:
    raise SystemExit(1)
