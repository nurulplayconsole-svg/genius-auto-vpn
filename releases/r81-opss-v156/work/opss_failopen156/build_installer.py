from pathlib import Path
import base64, hashlib, json, zlib
root=Path(__file__).resolve().parents[2]
here=Path(__file__).parent
old=root/'R81_OPSS_RECOVERY151.py'
from runpy import run_path
m=run_path(str(old))
names=['ddos_active81_legacy.py','opss_multi81.py','ddos_active_status81.py']
pins=m['PINS'].copy()
del pins[str(m['D']/'ddos_active81_legacy.py')]
pins[str(m['PANEL'])]=m['NEW_HASH']['ddos_protection81.py']
pins[str(m['WATCHER'])]=m['NEW_HASH']['opss_catalog_queue81.py']
old_hash={'ddos_active81_legacy.py':m['PINS'][str(m['D']/'ddos_active81_legacy.py')],**{n:m['NEW_HASH'][n] for n in names[1:]}}
files={n:(here/n).read_bytes() for n in names}
new_hash={n:hashlib.sha256(b).hexdigest() for n,b in files.items()}
payload=base64.b64encode(zlib.compress(json.dumps({n:base64.b64encode(b).decode() for n,b in files.items()},sort_keys=True).encode(),9)).decode()
src=old.read_text().split('def apply():',1)[0]
src=src.replace('RECOVERY151','FAILOVER156')
src=src[src.index('import base64,'):];src='#!/usr/bin/env python3\n"""OPSS only: consent-bound WARP to ordinary routing failover. No direct router writes."""\n'+src
replacements={'PAYLOAD':repr(payload),'PINS':repr(pins),'NEW_HASH':repr(new_hash),'OLD_HASH':repr(old_hash),'FILES':"(D/'ddos_active81_legacy.py',D/'opss_multi81.py',REPORTER)"}
src='\n'.join((l.split('=',1)[0]+'='+replacements[l.split('=',1)[0]] if l.split('=',1)[0] in replacements else l) for l in src.splitlines())+'\n'
# Remove unused legacy installer functions, keeping validated authority helpers.
start=src.index('def baseline():')
end=src.index('def installed():',start)
src=src[:start]+src[end:]
src+= (here/'installer_tail.py.txt').read_text()
compile(src,'R81_OPSS_FAILOVER156.py','exec')
(root/'R81_OPSS_FAILOVER156.py').write_text(src)
