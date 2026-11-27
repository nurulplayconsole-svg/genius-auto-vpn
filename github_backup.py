#!/usr/bin/env python3
"""R81.5: ciphertext-only GitHub backup, independently cloned readback.
Never uploads a private key, personal identifier, unencrypted archive, or source code.
Uses the dedicated source deploy key; normal fast-forward commits only.
"""
import argparse
import base64
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import tempfile

import portable_recovery as p
import recovery_snapshot as s

ROOT = Path('/root/genius-auto-vpn-dr-ssh')
REMOTE = 'git@github.com:nurulplayconsole-svg/genius-auto-vpn-dr-data.git'
HOST = b'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n'
SNAPSHOT = 'snapshot.json'
MANIFEST = 'snapshot-manifest.json'
BRANCH = 'main'

class Review(RuntimeError):
    pass

def need(ok, reason):
    if not ok:
        raise Review(reason)

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def envelope_check(raw, public):
    need(0 < len(raw) <= p.MAX_ENVELOPE, 'ENVELOPE_SIZE')
    d = json.loads(raw)
    need(isinstance(d, dict) and set(d) == {'format','key_fingerprint','payload'}
         and d['format'] == 'GENIUS-R81-PORTABLE-1'
         and d['key_fingerprint'] == p.fingerprint(public), 'ENVELOPE_KEY')
    obj = d['payload']
    need(isinstance(obj, dict) and set(obj) == {'schema','wrapped','nonce','cipher'}
         and type(obj['schema']) is int and obj['schema'] == 1, 'ENVELOPE_SCHEMA')
    need(len(base64.b64decode(obj['wrapped'], validate=True)) == 384
         and len(base64.b64decode(obj['nonce'], validate=True)) == 12
         and 16 < len(base64.b64decode(obj['cipher'], validate=True)) <= s.MAX_COMPRESSED + 16,
         'ENVELOPE_SHAPE')
    return d['key_fingerprint']

def git_env(key, known):
    # Ignore user Git/SSH configuration, hooks, credential helpers and agents.
    ssh = ['ssh','-F','/dev/null','-i',str(key),'-o','IdentitiesOnly=yes',
           '-o','IdentityAgent=none','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
           '-o','UserKnownHostsFile='+str(known),'-o','GlobalKnownHostsFile=/dev/null',
           '-o','HostKeyAlgorithms=ssh-ed25519','-o','ConnectTimeout=15',
           '-o','ServerAliveInterval=15','-o','ServerAliveCountMax=2']
    return {'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','HOME':'/nonexistent',
            'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null',
            'GIT_TERMINAL_PROMPT':'0','GIT_SSH_COMMAND':shlex.join(ssh),
            'GIT_AUTHOR_NAME':'GENIUS Auto VPN Backup',
            'GIT_AUTHOR_EMAIL':'backup@users.noreply.github.com',
            'GIT_COMMITTER_NAME':'GENIUS Auto VPN Backup',
            'GIT_COMMITTER_EMAIL':'backup@users.noreply.github.com',
            'GIT_ALLOW_PROTOCOL':'ssh'}

def git(args, env, cwd=None, raw=None):
    cmd=['/usr/bin/git','-c','core.hooksPath=/dev/null','-c','gc.auto=0',*args]
    proc=subprocess.run(cmd,env=env,cwd=cwd,input=raw,capture_output=True,timeout=150)
    need(proc.returncode==0, 'GIT_'+args[0].upper().replace('-','_'))
    return proc.stdout

def oid(raw):
    val=raw.decode('ascii').strip()
    need(re.fullmatch(r'[a-f0-9]{40}',val) is not None, 'GIT_OBJECT_ID')
    return val

def send(raw, public, work, env, remote=REMOTE, now=None, expected_parent=None):
    """Never checkout the remote tree or force a branch update."""
    fp=envelope_check(raw, public)
    now=now or datetime.datetime.now(datetime.timezone.utc)
    stamp=now.isoformat(timespec='seconds')
    sha=digest(raw)
    metadata=json.dumps({'schema':1,'ciphertext_sha256':sha,
                         'ciphertext_bytes':len(raw),'key_fingerprint':fp,
                         'published_utc':stamp},sort_keys=True,separators=(',',':')).encode()+b'\n'
    repo=work/'writer.git'
    git(['clone','--bare','--depth','1','--single-branch','--branch',BRANCH,remote,str(repo)],env)
    parent=oid(git(['rev-parse','HEAD'],env,repo))
    need(expected_parent is None or parent==expected_parent,'RECOVERY_PARENT_ADVANCED')
    git(['read-tree',parent],env,repo)
    for name,data in ((SNAPSHOT,raw),(MANIFEST,metadata)):
        blob=oid(git(['hash-object','-w','--stdin'],env,repo,data))
        git(['update-index','--add','--cacheinfo','100644,'+blob+','+name],env,repo)
    tree=oid(git(['write-tree'],env,repo))
    commit=oid(git(['commit-tree',tree,'-p',parent,'-m','Encrypted routing snapshot '+stamp],env,repo))
    git(['push',remote,commit+':refs/heads/'+BRANCH],env,repo)
    # A second, independent clone proves bytes are actually remotely available.
    read=work/'reader.git'
    git(['clone','--bare','--depth','1','--single-branch','--branch',BRANCH,remote,str(read)],env)
    need(oid(git(['rev-parse','HEAD'],env,read))==commit,'REMOTE_HEAD_CHANGED')
    need(git(['show',commit+':'+SNAPSHOT],env,read)==raw,'REMOTE_CIPHERTEXT_MISMATCH')
    need(git(['show',commit+':'+MANIFEST],env,read)==metadata,'REMOTE_MANIFEST_MISMATCH')
    return commit,sha,len(raw)

def publish(public_path, existing=None, private_path=None, root=ROOT):
    p.private_dir(root)
    key=root/'id_ed25519'
    p.read_regular(key,65536)
    pub=p.load_public(public_path)
    # A private lock prevents overlapping publishers. No live VPN locks held during Git I/O.
    fd=os.open(root/'publish.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as lock:
        need(stat.S_ISREG(os.fstat(lock.fileno()).st_mode),'LOCK_SHAPE')
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if existing is not None:
            need(private_path is not None,'INITIAL_DECRYPT_CHECK_REQUIRED')
            raw=p.read_regular(existing,p.MAX_ENVELOPE)
            private=p.load_private(private_path)
            _,counts=p.decode(raw,private)
            need(p.fingerprint(private.public_key())==p.fingerprint(pub),'KEY_MISMATCH')
            print('R81_INITIAL_LOCAL_DECRYPT=PASS',flush=True)
        else:
            files,counts=s.capture_retry()
            raw=p.encode(files,pub)
        with tempfile.TemporaryDirectory(prefix='publish-',dir=root) as tmp:
            work=Path(tmp)
            known=work/'known_hosts'
            p.exclusive_write(known,HOST)
            commit,sha,size=send(raw,pub,work,git_env(key,known))
    print('R81_OFFHOST_COUNTS='+json.dumps(counts,separators=(',',':')),flush=True)
    print('R81_GITHUB_COMMIT='+commit)
    print('R81_GITHUB_SHA256='+sha)
    print('R81_GITHUB_BYTES='+str(size))
    print('R81_GITHUB_EXACT_REMOTE_READBACK=PASS')
    print('R81_RECOVERY_PRIVATE_KEY_OFFHOST=NOT_VERIFIED')
    print('PRODUCTION_CONFIGURATION_WRITES=0')
    print('RESULT=R81_GITHUB_CIPHERTEXT_BACKUP_PASS')

if __name__=='__main__':
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--public-key',required=True)
    parser.add_argument('--existing')
    parser.add_argument('--private-key')
    a=parser.parse_args()
    try:
        need(os.geteuid()==0,'ROOT_REQUIRED')
        need(bool(a.existing)==bool(a.private_key),'INITIAL_PARAMETERS')
        publish(Path(a.public_key),a.existing,a.private_key)
    except (Exception,KeyboardInterrupt) as e:
        print('R81_GITHUB_REVIEW='+ (str(e) if isinstance(e,(Review,p.Review,s.Review)) else type(e).__name__),file=sys.stderr)
        raise SystemExit(1) from None
