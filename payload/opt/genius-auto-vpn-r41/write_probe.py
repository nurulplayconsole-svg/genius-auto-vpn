"""One explicitly approved inert address-list CRUD probe. Never edits an existing rule."""
import re,time,secrets
import router_api as api
BASE='/ip/firewall/address-list/'
ADDR='192.0.2.1'
class ProbeError(ValueError): pass

def exchange(s,words,deadline):
    s.sendall(b''.join(api.encode_len(len(w.encode()))+w.encode() for w in words)+b'\0')
    rows=[];empty=False
    for _ in range(34):
        sentence=[]
        for _ in range(33):
            word=api.read_word(s,deadline)
            if word is None:break
            sentence.append(word)
        else:raise ProbeError('SENTENCE_LIMIT')
        if not sentence:raise ProbeError('EMPTY_SENTENCE')
        kind=sentence[0]; fields={}
        for w in sentence[1:]:
            if not w.startswith('=') or '=' not in w[1:]:raise ProbeError('INVALID_FIELD')
            k,v=w[1:].split('=',1)
            if k in fields:raise ProbeError('DUPLICATE_FIELD')
            fields[k]=v
        if kind in ('!trap','!fatal'):raise ProbeError('API_REJECTED')
        if kind=='!done':return rows
        if kind=='!empty' and not rows and not empty and not fields:empty=True;continue
        if kind!='!re' or empty:raise ProbeError('UNEXPECTED_REPLY')
        rows.append(fields)
    raise ProbeError('ROW_LIMIT')

def token():return 'genius-r28-probe-'+secrets.token_hex(12)
def run(call,name,emit=print):
    if not re.fullmatch(r'genius-r28-probe-[0-9a-f]{24}',name):raise ProbeError('INVALID_TOKEN')
    before=name+'-add';after=name+'-edit'
    def read():
        return call([BASE+'print','=.proplist=.id,list,address,comment,disabled,dynamic','?list='+name])
    def owned(row,comments):
        return (re.fullmatch(r'\*[0-9A-Fa-f]+',row.get('.id','')) is not None and row.get('list')==name and row.get('address') in (ADDR,ADDR+'/32') and row.get('disabled')=='true' and row.get('dynamic')=='false' and row.get('comment') in comments)
    if read():raise ProbeError('PREEXISTING_COLLISION')
    emit('PROBE_LIST='+name)
    attempted=False; success=False; failure=None; item=None
    try:
        attempted=True
        call([BASE+'add','=list='+name,'=address='+ADDR,'=comment='+before,'=disabled=yes'])
        rows=read()
        if len(rows)!=1 or not owned(rows[0],(before,)):raise ProbeError('ADD_READBACK_MISMATCH')
        item=rows[0]['.id'];emit('API_ADD_DISABLED_ENTRY=PASS')
        call([BASE+'set','=.id='+item,'=comment='+after])
        rows=read()
        if len(rows)!=1 or not owned(rows[0],(after,)) or rows[0]['.id']!=item:raise ProbeError('EDIT_READBACK_MISMATCH')
        emit('API_EDIT_DISABLED_ENTRY=PASS');success=True
    except Exception as e:
        failure=str(e) if isinstance(e,ProbeError) else 'TRANSPORT_OR_READBACK_ERROR'
    finally:
        if attempted:
            try:
                rows=read()
                if rows:
                    if len(rows)!=1 or not owned(rows[0],(before,after)) or (item and rows[0]['.id']!=item):raise ProbeError('CLEANUP_OWNERSHIP_UNCERTAIN')
                    call([BASE+'remove','=.id='+rows[0]['.id']])
                if read():raise ProbeError('CLEANUP_REMAINS')
                emit('PROBE_ENTRY_ABSENT=PASS')
            except Exception:
                emit('PROBE_CLEANUP=UNVERIFIED');raise ProbeError('CLEANUP_REVIEW_REQUIRED') from None
    if not success:raise ProbeError(failure or 'PROBE_FAILED')
    emit('API_ADD_EDIT_DELETE=PASS')
