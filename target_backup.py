"""Provision a new target-specific deploy identity, not the old server's key.
First encrypted publication is accepted only if the selected backup commit
is still HEAD. No force push, no credential copy, no private key upload.
"""
import json, os, pwd, tempfile, time, stat
from pathlib import Path
import fresh_install as f
import owner_recovery as o
import github_backup as g
import portable_recovery as p
import recovery_snapshot as s
import restore_state
import install_github_backup as installer

def prepare_locks():
    account=pwd.getpwnam(f.ACCOUNT)
    names=list(s.LOCKS)+[n.removesuffix('.json')+'.lock' for n in s.discover(Path('/')) if n.endswith('/r49-stage.json')]
    for name in names:
        path=Path('/')/name
        u=0 if name.startswith(s.V) else account.pw_uid
        group=0 if u==0 else account.pw_gid
        # A valid existing lock is never replaced.
        if not os.path.lexists(path):
            try:f.new(path,b'',uid=u,gid=group)
            except FileExistsError:pass
        st=path.lstat()
        f.require(stat.S_ISREG(st.st_mode) and st.st_uid==u and not st.st_mode&0o077,'BACKUP_LOCK_SHAPE')

def provision(gh,pub,selected,counts,validator,*,coexist=False):
    f.require(f.MARK.read_text()=='CANDIDATE_RESTORED_MANAGEMENT_TEST_PASS\n','BACKUP_RESTORE_MARKER')
    f.require(gh.head(o.DATA)==selected,'BACKUP_SOURCE_ADVANCED')
    prepare_locks()
    rawfiles,actual=s.capture_retry()
    f.require(actual==counts and restore_state.plan(rawfiles,validator)['counts']==counts,'BACKUP_TARGET_COUNTS')
    f.require(not os.path.lexists(g.ROOT),'BACKUP_KEY_DIRECTORY_EXISTS')
    f.mkdir(g.ROOT)
    key=g.ROOT/'id_ed25519'
    f.cmd('ssh-keygen','-q','-t','ed25519','-N','','-C','genius-auto-vpn-r81-target','-f',str(key))
    public_text=f.cmd('ssh-keygen','-y','-f',str(key)).decode().strip()
    # Authenticated GitHub API must explicitly return a write deploy key
    # scoped to the already verified private data repository.
    deploy=o.json_obj(gh.api('repos/'+o.DATA+'/keys',method='POST',
                      body={'title':'GENIUS R81 restored VPS '+str(int(time.time())),
                            'key':public_text,'read_only':False}))
    f.require(type(deploy.get('id')) is int and deploy.get('read_only') is False
              and deploy.get('key','').split()[:2]==public_text.split()[:2],'TARGET_DEPLOY_KEY')
    got=o.json_obj(gh.api('repos/'+o.DATA+'/keys/'+str(deploy['id'])))
    f.require(got.get('id')==deploy['id'] and got.get('read_only') is False and
              got.get('key','').split()[:2]==public_text.split()[:2],'TARGET_DEPLOY_KEY_READBACK')
    with tempfile.TemporaryDirectory(dir=g.ROOT) as tmp:
        w=Path(tmp);pk=w/'recovery-public.pem'
        p.exclusive_write(pk,pub);public=p.load_public(pk)
        f.require(p.fingerprint(public)==o.h.RECOVERY_FP,'TARGET_RECOVERY_KEY')
        known=w/'known_hosts'
        p.exclusive_write(known,g.HOST)
        commit,sha,size=g.send(p.encode(rawfiles,public),public,w,g.git_env(key,known),expected_parent=selected)
    src=installer.sources();src[p.PUBLIC]=pub
    installer.enable_publisher(src,coexist=coexist)
    f.say('R81_TARGET_BACKUP_COMMIT='+commit)
    f.say('R81_TARGET_AUTOMATIC_BACKUP=PASS')
