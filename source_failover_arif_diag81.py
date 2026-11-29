#!/usr/bin/env python3
"""Bounded read-only diagnosis of the one V3 blocker. No activation or writes."""
import json, os, re, shutil, subprocess, sys, tempfile, time
from pathlib import Path
import source_failover_cleanup_exact81 as exact
import source_failover_withdraw81 as wd
import source_port_activate81 as old
import failover_runtime81 as fo

HERE=Path(__file__).resolve().parent
PEER='10.253.246.2'
NAME='Arif Network 1'
def emit(k,v):print('R81_ARIF_DIAG_'+k+'='+json.dumps(v,sort_keys=True),flush=True)
def need(ok,why):
    if not ok:raise ValueError(why)
def trap_class(message):
    m=message.lower()
    for expression,label in (
        (r'no such item|invalid internal item|item not found|no such connection','ITEM_ABSENT'),
        (r'not enough permissions|permission denied|not permitted|not allowed','PERMISSION'),
        (r'no such command|unknown command|bad command','COMMAND_UNSUPPORTED'),
        (r'unknown parameter|invalid argument|invalid value|input does not match|no such property|unknown property','PROPERTY_OR_ARGUMENT'),
        (r'busy|timeout|timed out|interrupted','BUSY_OR_TIMEOUT')):
        if re.search(expression,m):return label
    return 'OTHER'
class Trap(ValueError):
    def __init__(self,labels):self.labels=labels;super().__init__('QUERY_TRAP')
def exchange(s,words):
    # Strictly read-only except authentication. Same response limits as live
    # failover decoder. Drain traps through !done; never log returned tuples,
    # credentials, scripts, addresses, or arbitrary remote message text.
    need(words[0]=='/login' or words[0].endswith('/print'),'READ_ONLY')
    end=time.monotonic()+30
    s.settimeout(30);s.sendall(b''.join(exact.encode(len(w.encode()))+w.encode() for w in words)+b'\0')
    rows=[];size=0;traps=[]
    con=words[0]==fo.CONN+'print';limit=32768 if con else 4096
    for _ in range(limit+3):
        parts=[]
        for __ in range(65):
            a=exact.readn(s,1,end)[0]
            n=a if a<128 else ((a&63)<<8)|exact.readn(s,1,end)[0] if a<192 else -1
            need(0<=n<16384,'API_LENGTH')
            if not n:break
            size+=n;need(size<=(16 if con else 4)*1024*1024,'API_READ_LIMIT')
            parts.append(exact.readn(s,n,end).decode())
        else:raise ValueError('API_SENTENCE_LIMIT')
        need(parts,'API_EMPTY')
        kind=parts[0]
        if kind=='!trap':
            m=next((x[9:] for x in parts[1:] if x.startswith('=message=')),'')
            c=next((x[10:] for x in parts[1:] if x.startswith('=category=')),'')
            traps.append({'kind':trap_class(m),'category':c if c in ('0','1','2','3','4','5','6','7') else None})
            continue
        if kind=='!done':
            if traps:raise Trap(traps)
            return rows
        if kind=='!empty':continue
        need(kind=='!re' and len(rows)<limit and not traps,'API_RESPONSE')
        row={}
        for x in parts[1:]:
            need(x.startswith('=') and '=' in x[1:],'API_FIELD')
            k,v=x[1:].split('=',1);need(k not in row,'API_DUPLICATE_FIELD');row[k]=v
        rows.append(row)
    raise ValueError('API_ROW_LIMIT')
def query(label,reader,words):
    began=time.monotonic()
    try:
        rows=reader(words)
        emit('QUERY',{'label':label,'result':'OK','rows':len(rows),'seconds':round(time.monotonic()-began,2),
            'fasttrack_field_missing':sum('fasttrack' not in r for r in rows) if words[0]==fo.CONN+'print' else None})
        return rows
    except Trap as e:
        emit('QUERY',{'label':label,'result':'TRAP','traps':e.labels,'seconds':round(time.monotonic()-began,2)})
        return None
def inspect(v,peer,identity,journal,reader,call):
    need(v==7 and peer==PEER,'PEER_IDENTITY')
    profile=call(['/system/resource/print','=.proplist=version,board-name'])
    emit('PLATFORM',[{k:r.get(k) for k in ('version','board-name')} for r in profile])
    # Exact same live connection print forms as the failing controller.
    seen=set();ok=0
    for proto in ('tcp','udp'):
        rows=query(proto+'_full',call,fo.conn_words(proto))
        if rows is None:continue
        ok+=1
        seen.update(r.get('.id') for r in rows)
        f=[r for r in rows if fo.fasttracked(r) and fo.OID.fullmatch(r.get('.id',''))]
        emit('COUNTS',{'protocol':proto,'total':len(rows),'fasttracked':len(f),'hardware_offloaded':sum(fo.flag(r.get('hw-offload')) for r in rows)})
        for i,r in enumerate(f[:3]):
            oid=r['.id']
            hit=query(proto+'_exact_'+str(i),call,fo.conn_words(oid=oid))
            if hit is not None:
                emit('ID_READBACK',{'protocol':proto,'matched':len(hit)==1 and hit[0].get('.id')==oid,'empty':not hit})
        # This lookup tests absent-ID semantics without deleting any connection.
        absent=next(('*'+format(i,'X') for i in range(1,1024) if '*'+format(i,'X') not in seen),None)
        if absent:query(proto+'_unseen_id_readonly',call,fo.conn_words(oid=absent))
    emit('DONE',{'full_queries_ok':ok,'writes':0})
def main():
    if sys.argv[1:]==['--worker']:
        exact.TARGETS[7]=(NAME,PEER,'unused-readonly')
        exact.exchange=exchange
        exact.run_v7(inspect);return
    need(os.geteuid()==0 and not sys.argv[1:],'ROOT_REQUIRED')
    need(not os.path.lexists(fo.MARKER) and not os.path.lexists(fo.CANARY),'STRICT_NOT_PAUSED')
    need(not wd.remaining(),'WITHDRAW_NOT_COMPLETE')
    need(old.read(Path('/root/GENIUS_R81_STRICT_V3_ONLINE/failed-marker'))[0]==b'R81_STRICT_FAILOVER_V2\n','V3_PAUSE_PROOF')
    need(old.sha(old.read(Path('/opt/genius-fast77/failover_runtime81.py'))[0])=='3f0af40ce5772c3b440cd5d1102c16e09a287190746d73f074c287a7609e305f','RUNTIME_DRIFT')
    emit('BASE',old.safe_summary(old.status()))
    with tempfile.TemporaryDirectory(prefix='genius-arif-diag-',dir='/run') as tmp:
        stage=Path(tmp);stage.chmod(0o755)
        # Every dependency is local repo code and no credential is copied.
        for f in HERE.glob('*.py'):
            shutil.copyfile(f,stage/f.name);(stage/f.name).chmod(0o644)
        cmd=['systemd-run','--quiet','--wait','--pipe','--collect',
             '--property=User=geniusautovpn5','--property=Group=geniusautovpn5',
             '--property=NoNewPrivileges=yes','--property=ProtectSystem=strict',
             '--property=ProtectHome=yes','--property=PrivateTmp=yes',
             '--property=ReadWritePaths=/var/lib/genius-auto-vpn-r18',
             '--property=LoadCredential=monitor-key:/etc/genius-auto-vpn-r18/monitor.key',
             '--property=RuntimeMaxSec=240s','/usr/bin/python3','-B',str(stage/Path(__file__).name),'--worker']
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=260)
        for l in p.stdout.splitlines():
            if l.startswith('R81_ARIF_DIAG_'):print(l,flush=True)
        need(p.returncode==0 and 'R81_ARIF_DIAG_DONE=' in p.stdout,'WORKER_REVIEW')
    print('RESULT=R81_ARIF_QUERY_DIAGNOSTIC_COMPLETE; ROUTER_WRITES=0; SERVICE_RESTARTS=0',flush=True)
if __name__=='__main__':
    os.umask(0o077)
    try:main()
    except Exception as e:
        emit('REVIEW',str(e) if re.fullmatch('[A-Z0-9_]{1,100}',str(e)) else type(e).__name__);sys.exit(1)
