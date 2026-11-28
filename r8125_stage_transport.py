"""Narrow adapter for disabled stage using existing authenticated API sessions."""
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import time

from r8125_disabled_stage import Stage,Journal,PATHS,need,OID

def exchange(wire,s,words,deadline):
    # RouterOS add returns =ret=*ID in !done. Persist that ID for exact
    # disabled cleanup, including when the field readback is incompatible.
    need(words[0] in {p+op for p in PATHS.values() for op in ('add','remove')},'STAGE_TRANSPORT_COMMAND')
    s.sendall(b''.join(wire.encode_len(len(x.encode()))+x.encode() for x in words)+b'\0')
    trapped=False
    for _ in range(34):
        sentence=[]
        for _ in range(65):
            w=wire.read_word(s,deadline)
            if w is None:break
            sentence.append(w)
        else:raise ValueError('STAGE_API_WORD_LIMIT')
        need(sentence,'STAGE_API_EMPTY')
        kind=sentence[0];fields={}
        for w in sentence[1:]:
            need(w.startswith('=') and '=' in w[1:],'STAGE_API_FIELD')
            k,v=w[1:].split('=',1);need(k not in fields,'STAGE_API_FIELD');fields[k]=v
        if kind=='!trap':trapped=True;continue
        if kind=='!fatal':raise ValueError('STAGE_API_FATAL')
        if kind=='!done':
            need(not trapped,'STAGE_API_REJECTED')
            ack=fields.get('ret')
            need(not ack or OID.fullmatch(ack),'STAGE_API_ACK')
            return ack
        need(kind in ('!re','!empty'),'STAGE_API_RESPONSE')
    raise ValueError('STAGE_API_LIMIT')

def install_v7_exchange(ft):
    # Only the stage worker process alters its local function pointer;
    # installed production files are never changed by this command.
    original=ft.exchange
    def call(s,w,deadline):
        if w[0] in {p+op for p in PATHS.values() for op in ('add','remove')}:
            return exchange(ft.api,s,w,deadline)
        return original(s,w,deadline)
    ft.exchange=call

@contextmanager
def v7_session(ft,bid,creds,path):
    j=Journal(path)
    @contextmanager
    def session():
        stage=None
        def permit(w,g):
            need(stage is not None and stage.generation==g,'STAGE_SESSION_GENERATION')
            stage.authorize(w)
        with ft.bound_saved(bid,creds,permit) as values:
            _,_,read,call,_,_,generation=values
            stage=Stage(j,7,bid,generation,lambda k:read((k,))[k],call,
                        rules=lambda:read(('R67_RULE',))['R67_RULE'])
            yield values,stage
    try:
        with session() as (values,stage):
            stage.cleanup()
            yield values,stage
    except BaseException:
        # Always reopen after API trap/timeout; same identity and original
        # per-router lock are retained by the caller.
        if j.load() and j.load()['state']!='CLEAN':
            try:
                with session() as (_,stage):stage.cleanup()
            except Exception as exc:
                reason=str(exc)
                raise ValueError('STAGE_CLEANUP_REVIEW_'+(reason if reason.startswith('STAGE_') else type(exc).__name__.upper())) from None
        raise

@contextmanager
def v6_session(f,r,row,dev,path):
    import sync71
    parent=Path(path).parent
    parent.mkdir(mode=0o700,exist_ok=True)
    j=Journal(path)
    fd=os.open(parent/(Path(path).stem+'.lock'),os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        idx=int(Path('/sys/class/net',dev,'ifindex').read_text())
        expiry=time.time()+420
        def guard():
            sync71.guard(row,dev,idx,expiry)
        @contextmanager
        def session():
            guard()
            with r.Client(row,dev) as c:
                stage=None
                def call(w):
                    stage.authorize(w)
                    return exchange(r.wire,c.s,w,time.monotonic()+15)
                stage=Stage(j,6,str(row['slot']),row['api']['gen'],
                            lambda k:c.read(PATHS[k]),call,guard)
                yield c,stage
        try:
            with session() as (c,stage):
                stage.cleanup()
                yield c,stage
        except BaseException:
            if j.load() and j.load()['state']!='CLEAN':
                try:
                    with session() as (_,stage):stage.cleanup()
                except Exception as exc:
                    reason=str(exc)
                    raise ValueError('STAGE_CLEANUP_REVIEW_'+(reason if reason.startswith('STAGE_') else type(exc).__name__.upper())) from None
            raise
    finally:os.close(fd)
