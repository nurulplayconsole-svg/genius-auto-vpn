"""Independent target GitHub recovery. Owner-authenticated workflow, no source key.
All private recovery material is opened in memory, then materialized only by
the clean-target installer. No public data, identity fields or tokens logged.
"""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

from cryptography.hazmat.primitives.asymmetric import rsa
import handoff_crypto as h
import recovery_handoff as transport
import portable_recovery as portable

OWNER='nurulplayconsole-svg'
DATA=OWNER+'/genius-auto-vpn-dr-data'
ESCROW=OWNER+'/genius-auto-vpn-dr-escrow'
DATA_ID=1474896601
ESCROW_ID=1474910464
WORKFLOW='restore-install.yml'
# Filled at release publication. A workflow on a different unreviewed commit
# is never dispatched by the installer.
ESCROW_COMMIT='4b5df2f43b0e271022bad71b6f92045948de2b6a'


def need(ok,code):
    if not ok:raise h.Review(code)


def json_obj(raw):
    data=json.loads(raw)
    need(isinstance(data,dict),'GITHUB_JSON')
    return data


class GitHub:
    def __init__(self,path):
        self.path=Path(path)
        self.env={'PATH':'/usr/bin:/bin','HOME':str(self.path),
                  'GH_CONFIG_DIR':str(self.path),'LANG':'C.UTF-8',
                  'GH_HOST':'github.com','GH_PAGER':'cat','BROWSER':'/bin/false',
                  'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null',
                  'GH_NO_UPDATE_NOTIFIER':'1','GH_NO_EXTENSION_UPDATE_NOTIFIER':'1'}
    def run(self,*a,raw=None,timeout=60):
        p=subprocess.run(['/usr/bin/gh',*a],env=self.env,input=raw,
                         stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
        need(p.returncode==0,'GITHUB_REQUEST_FAILED')
        need(len(p.stdout)<=16*1024*1024,'GITHUB_RESPONSE_LIMIT')
        return p.stdout
    def api(self,endpoint,method=None,body=None,raw=False):
        need(endpoint.startswith(('repos/','user')),'GITHUB_ENDPOINT')
        args=['api','--hostname','github.com']
        if method:args+=['--method',method]
        if raw:args+=['-H','Accept: application/vnd.github.raw+json']
        if body is not None:args+=['--input','-']
        args+=[endpoint]
        return self.run(*args,raw=h.pack(body) if body is not None else None)
    def login(self):
        # A temporary CLI authorization, not a remembered PAT. GitHub itself
        # requires browser account approval. The installer never asks an OTP.
        p=subprocess.run(['/usr/bin/gh','auth','login','--hostname','github.com',
                          '--web','--git-protocol','https','--scopes','repo',
                          '--insecure-storage'],env=self.env,timeout=900)
        need(p.returncode==0,'GITHUB_OWNER_LOGIN_REQUIRED')
        need(json_obj(self.api('user')).get('login')==OWNER,'WRONG_GITHUB_ACCOUNT')
        for repo,ident in ((DATA,DATA_ID),(ESCROW,ESCROW_ID)):
            d=json_obj(self.api('repos/'+repo))
            need(d.get('private') is True and d.get('id')==ident and
                 d.get('full_name')==repo and d.get('default_branch')=='main',
                 'PRIVATE_RECOVERY_REPO')
    def logout(self):
        # gh as shipped on older Ubuntu removes local credential only.
        # On newer versions it may also revoke it. Do not claim remote revoke.
        subprocess.run(['/usr/bin/gh','auth','logout','--hostname','github.com',
                        '--user',OWNER],env=self.env,stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
    def head(self,repo):
        d=json_obj(self.api('repos/'+repo+'/git/ref/heads/main'))
        sha=d.get('object',{}).get('sha','')
        need(re.fullmatch('[a-f0-9]{40}',sha) is not None,'GITHUB_COMMIT')
        return sha
    def file(self,repo,commit,name):
        need(re.fullmatch('[a-f0-9]{40}',commit) is not None and
             name in ('snapshot.json','snapshot-manifest.json'),'GITHUB_FILE')
        return self.api('repos/'+repo+'/contents/'+name+'?ref='+commit,raw=True)


@contextlib.contextmanager
def session():
    # Fresh root-only temporary directory. No credentials from the old VPS,
    # user global gh config, environment token, or SSH agent are consulted.
    with tempfile.TemporaryDirectory(prefix='genius-r81-owner-',dir='/run') as tmp:
        g=GitHub(tmp)
        try:
            g.login()
            yield g
        finally:
            try:g.logout()
            except Exception:pass


def matching_run(r,digest,sha):
    return (r.get('display_title')=='R81 restore '+digest and
            r.get('event')=='workflow_dispatch' and r.get('head_branch')=='main' and
            r.get('head_sha')==sha and r.get('actor',{}).get('login')==OWNER and
            r.get('triggering_actor',{}).get('login')==OWNER and
            type(r.get('id')) is int and r['id']>0 and r.get('run_attempt')==1)


def extract_envelope(log,digest):
    # gh run view --log adds job/step/timestamp columns. Only exact single
    # markers from the intended successful run may be used.
    text=log.decode('utf-8')
    ids=re.findall(r'(?m)R81_HANDOFF_REQUEST_SHA256=([a-f0-9]{64})\s*$',text)
    sealed=re.findall(r'(?m)R81_ENCRYPTED_HANDOFF=([A-Za-z0-9+/=]+)\s*$',text)
    need(ids==[digest] and len(sealed)==1 and
         len(re.findall(r'(?m)RESULT=R81_OWNER_AUTHORIZED_INSTALL_HANDOFF_PASS[ \t]*$',text))==1,
         'OWNER_HANDOFF_LOG')
    return json_obj(h.unb64(sealed[0],48000))


def recover(g,clock=time.time,sleep=time.sleep):
    target=rsa.generate_private_key(public_exponent=65537,key_size=3072)
    request=h.request(target.public_key(),purpose=h.INSTALL)
    digest=hashlib.sha256(h.pack(request)).hexdigest()
    sha=g.head(ESCROW)
    need(re.fullmatch('[a-f0-9]{40}',ESCROW_COMMIT) is not None and sha==ESCROW_COMMIT,
         'ESCROW_WORKFLOW_COMMIT_REVIEW')
    g.api('repos/'+ESCROW+'/actions/workflows/'+WORKFLOW+'/dispatches',
          method='POST',body={'ref':'main','inputs':{'target_request':h.b64(h.pack(request)),
                                                     'request_sha256':digest}})
    print('R81_AUTHORIZED_INSTALL_HANDOFF=REQUESTED',flush=True)
    run_id=None
    while clock()<request['expires']-30:
        d=json_obj(g.api('repos/'+ESCROW+'/actions/workflows/'+WORKFLOW+
                         '/runs?event=workflow_dispatch&branch=main&per_page=30'))
        runs=[r for r in d['workflow_runs'] if matching_run(r,digest,sha)]
        need(len(runs)<=1,'DUPLICATE_HANDOFF_RUN')
        if runs and runs[0].get('status')=='completed':
            need(runs[0].get('conclusion')=='success','OWNER_HANDOFF_FAILED')
            run_id=runs[0]['id'];break
        sleep(8)
    need(run_id is not None,'OWNER_HANDOFF_TIMEOUT')
    log=g.run('run','view',str(run_id),'--repo',ESCROW,'--log',timeout=90)
    envelope=extract_envelope(log,digest)
    key,config=h.open_bundle(request,envelope,target,purpose=h.INSTALL)
    import install_gate
    install_gate.confirm_identity(config)
    # Select one immutable snapshot commit. Never fetch snapshot and manifest
    # from two different moving HEADs. Old source SSH key is never used.
    commit=g.head(DATA)
    raw=g.file(DATA,commit,'snapshot.json')
    manifest=g.file(DATA,commit,'snapshot-manifest.json')
    counts,stamp,age=transport.verify_snapshot(raw,manifest,key)
    files,actual=portable.decode(raw,key)
    need(actual==counts,'RESTORE_COUNTS')
    pub=portable.public_pem(key.public_key())
    print('R81_INDEPENDENT_OWNER_RECOVERY=PASS',flush=True)
    print('R81_REMOTE_SNAPSHOT_COMMIT='+commit,flush=True)
    print('R81_RESTORE_COUNTS='+json.dumps(counts,sort_keys=True),flush=True)
    return config,files,counts,stamp,age,pub,commit
