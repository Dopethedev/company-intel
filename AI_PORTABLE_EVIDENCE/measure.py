"""Measure local synthetic exports and a standard ZIP round trip. No product edits.
Run with Python 3.10+ in the company-intel root. Uses temporary space (~500 MB).
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile
import shutil

binary = Path('target/release/intel' + ('.exe' if os.name == 'nt' else '')).resolve()
def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for part in iter(lambda:stream.read(1 << 20), b''):
            h.update(part)
    return h.hexdigest()

def trial(title, manifest, parent):
    m=json.loads(manifest.read_text(encoding='utf-8'))
    files=[manifest]+[manifest.parent/m["files"][k]["path"] for k in ("csv","evidence_jsonl")]
    assert all(p.parent.resolve()==manifest.parent.resolve() for p in files)
    size=sum(p.stat().st_size for p in files)
    out=parent/(title+'.zip')
    with zipfile.ZipFile(out,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for p in files:
            z.write(p,p.name)
    restore=parent/title
    restore.mkdir()
    with zipfile.ZipFile(out) as z:
        for p in files:
            dest=restore/p.name
            with z.open(p.name) as src,dest.open('xb') as w:
                shutil.copyfileobj(src,w,1 << 20)
            assert digest(p)==digest(dest)
    rep=json.loads(subprocess.check_output([binary,'--offline','--data-dir',parent/'unused','--format','json','verify',restore/manifest.name]))
    assert rep['ok'] and not (parent/'unused'/'intel.db').exists()
    print(title,dict(rows=m['row_count'],raw_bytes=size,jsonl_bytes=files[-1].stat().st_size,zip_bytes=out.stat().st_size,
                     saved_percent=round(100*(1-out.stat().st_size/size),2),byte_identical=True,verify=True))
with tempfile.TemporaryDirectory(prefix='intel-measure-') as tmp:
    d=Path(tmp)
    print("binary",digest(binary))
    for phase in ("cold","warm-online","warm-offline"):
        raw=subprocess.check_output([binary,'--data-dir',d/'scratch','--format','json','benchmark','--bench-dir',d/'bench',
                                     '--scale-rows','10000','--unique-entities','500','--phase',phase])
        p=json.loads(raw)['scale']['phases'][0]
        assert p['integrity']['ok']
        print(phase,{k:p[k] for k in ('elapsed_ms','peak_rss_mib','scheduler_requests','transport_dispatches')},
              'cumulative DB bytes', p['disk']['db_bytes'],'integrity',p['integrity']['ok'])
        if phase=='cold':
            trial('fixture10k',d/'bench/exports/cold.manifest.json',d)
    trial('historical85',Path('evaluation/v2_prospective/runs/run_01/pred.manifest.json'),d)
