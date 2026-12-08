#!/usr/bin/env python3
"""Integrated R44 outage-recovery rehearsal. Not a production installer."""
import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import resource
import shutil
import stat
import subprocess
import sys
import tempfile

BASE='762f13193d540614cc19a2fa8d8319274a4c4b34'
STAGE='7e882ca1d9874bee07cc08a4060b768c3242ccb4'
REMOTE='https://github.com/nurulplayconsole-svg/genius-auto-vpn.git'
PINS={
    'r31_assets.py':'861e3be29560e3238c7e89b4ae51b8d7f7d1d2a1460a50f0bb37d6d738759313',
    'r32_migration_plan.py':'dedffec18c33d8ab723f4ea2fe5f7107498cea6677042101410dfbbd9fe94d7a',
    'r33_render.py':'bc47ae0963b46a315d77cc11fc9707c22b63cb9824a20296899e2d462129a546',
    'r34_target_plan.py':'e6721e079c2f1b823f03f9d669aca22c2e15f2424673b370354261b5639c0057',
    'r36_prepare.py':'f4904b787ab5fe866d3f43a0ad9f401084daaaa87778857cdf4fc4b5207bd894',
    'r37_stage.py':'3788fcac00d4dee71a1016786bb62d4db59eb96abd656ce5e2b6fafa01584f62',
    'r39_layout.py':'8104f844c80d1297790d8a103eb7d4cd95c1e413f1cc9e2f9110af200cc22e9f',
    'r40_integrated.py':'45fbe218de6895c394003d6584c9449f64b70e5c208842c9826a20c49aec8fc4',
    'r41_bootstrap.py':'f6c67e5a87675374b38014753f0b618f176c04f3c85d833762038ba5a7426a19',
    'r42_promotion.py':'139ddce063a6613f0a55ccb28cf939bb59de2da18ba1ee7bd0c81703e330bded',
    'r43_service_plan.py':'1bc5dba274a784354e44ce82edcb6fee9d5975d1aec4db0835fa2adede96cfe3',
}
BLOCK=('opt/genius-auto-vpn-r8','opt/genius-auto-vpn-r55','opt/genius-auto-vpn-r5-admin','opt/genius-l2tp-r70','opt/genius-r81-recovery','opt/genius-r81-github-backup','var/lib/genius-auto-vpn-r18','var/lib/genius-auto-vpn-r5-admin','etc/genius-r81','etc/genius-auto-vpn-r5-admin','etc/genius-r81-source-https','root/GENIUS_R28_RUNTIME_SOURCE.zip')
TOOLS=('git','gh','ip','ss','findmnt','wg')
PACKAGES=('git','gh','python3-cryptography','iproute2','util-linux','wireguard-tools','ca-certificates')
CLEAN_CODE='import sys;sys.path.insert(0,sys.argv[1]);import fresh_install as f,render_payload as r;f.check_clean({},r.check_payload(f.HERE/"payload"));print("R43_BASE_CLEAN_CHECK=PASS",flush=True)'
RUN_CODE='import sys,runpy;from pathlib import Path;p=Path(sys.argv[1]);sys.path.insert(0,str(p.parent));sys.argv=[str(p),"--target-rehearsal"];runpy.run_path(str(p),run_name="__main__")'


def need(ok,code):
    if not ok:raise RuntimeError(code)


def clean_env(home):
    return {'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':str(home),'LANG':'C.UTF-8','LC_ALL':'C.UTF-8','GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_TERMINAL_PROMPT':'0','GIT_ALLOW_PROTOCOL':'https','GIT_CONFIG_SYSTEM':'/dev/null','PYTHONDONTWRITEBYTECODE':'1','DEBIAN_FRONTEND':'noninteractive','NEEDRESTART_MODE':'l'}


def check_host(root=Path('/')):
    s=(root/'etc/os-release').read_text().splitlines()
    need('ID=ubuntu' in s and 'VERSION_ID="24.04"' in s,'UBUNTU_24_04_REQUIRED')
    need((root/'run/systemd/system').is_dir(),'SYSTEMD_REQUIRED')
    need(not any(os.path.lexists(root/p) for p in BLOCK),'EXISTING_ROUTING_DEPLOYMENT_REFUSED')
    need((root/'proc/sys/net/ipv4/ip_forward').read_text().strip()=='0','EXISTING_FORWARDING_REFUSED')
    need(len((root/'proc/swaps').read_text().splitlines())==1,'ACTIVE_SWAP_REVIEW')
    p=root/'run';s=p.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022 and p.resolve()==p,'PRIVATE_TMPFS_PARENT')


def run(args,env,*,capture=False,timeout=120,cwd=None):
    return subprocess.run(args,env=env,cwd=cwd,stdout=subprocess.PIPE if capture else None,stderr=subprocess.PIPE if capture else None,check=True,timeout=timeout).stdout


def missing_tools():
    out=[t for t in TOOLS if not shutil.which(t,path='/usr/sbin:/usr/bin:/sbin:/bin')]
    if importlib.util.find_spec('cryptography') is None:out.append('python3-cryptography')
    return out


def apt_plan_safe(data):
    # A simulation must not propose removals or upgrades of installed packages.
    text=data.decode('utf-8')
    return not re.search(r'(?m)^(?:Remv|Purg)\s|^Inst\s+\S+\s+\[',text) and bool(re.search(r'(?m)^0 upgraded, \d+ newly installed, 0 to remove',text))


def prepare(env,allowed):
    absent=missing_tools()
    if not absent:return
    print('R43_MISSING_TOOLS='+','.join(absent),flush=True)
    need(allowed,'TARGET_TOOLS_REQUIRED')
    need(shutil.which('apt-get',path=env['PATH']) is not None,'APT_REQUIRED')
    # Explicit --prepare-tools only. No service or firewall is activated by this code.
    # The apt transaction is limited to prerequisite tooling; package hooks may run.
    need(not Path('/usr/sbin/policy-rc.d').exists(),'EXISTING_PACKAGE_POLICY')
    run(['/usr/bin/apt-get','update'],env,timeout=600)
    args=['/usr/bin/apt-get','--no-install-recommends','--no-remove','--no-upgrade','install',*PACKAGES]
    preview=run([args[0],'-s',*args[1:]],env,capture=True,timeout=120)
    need(apt_plan_safe(preview),'PACKAGE_CONFLICT_REVIEW')
    run([args[0],'-y',*args[1:]],env,timeout=600)
    need(not missing_tools(),'TARGET_TOOLS_INCOMPLETE')


def checkout(work,env):
    git='/usr/bin/git';repo=work/'source';repo.mkdir(mode=0o700)
    def g(*a,capture=False):return run([git,'-C',str(repo),'-c','core.hooksPath=/dev/null',*a],env,capture=capture,timeout=180)
    g('init','-q');g('fetch','--depth=1',REMOTE,BASE,STAGE)
    for commit in (BASE,STAGE):need(g('rev-parse','--verify',commit+'^{commit}',capture=True).decode().strip()==commit,'GIT_RELEASE_PIN')
    g('checkout','-q','--detach',BASE)
    need(g('rev-parse','HEAD',capture=True).decode().strip()==BASE,'GIT_BASE_PIN')
    dest=repo/'migration';need(not os.path.lexists(dest),'BASE_MIGRATION_PATH_COLLISION');dest.mkdir(mode=0o700)
    for name,digest in PINS.items():
        b=g('show',STAGE+':migration/'+name,capture=True)
        need(hashlib.sha256(b).hexdigest()==digest,'MIGRATION_SOURCE_PIN')
        compile(b,name,'exec');p=dest/name
        with p.open('xb') as f:f.write(b)
        need(p.read_bytes()==b,'MIGRATION_SOURCE_READBACK')
    print('R43_PINNED_MODULES=11/11 PASS',flush=True)
    adapt_outage_recovery(dest/'r37_stage.py')
    return repo


AGE_ANCHOR="    need(age<=3600 and not any(result[n] for n in ('stage_pending','pair_pending','group_pending')) and result['pair_phase']!='REVIEW' and result['group_phase']!='REVIEW','STATE_FRESHNESS_OR_TRANSITION_REVIEW')\n"
AGE_REPLACEMENT="""    need(not any(result[n] for n in ('stage_pending','pair_pending','group_pending')) and result['pair_phase']!='REVIEW' and result['group_phase']!='REVIEW','STATE_TRANSITION_REVIEW')
    need(type(age) is int and age>=-300,'BACKUP_AGE_INVALID')
    need(re.fullmatch('[a-f0-9]{40}',commit) is not None,'BACKUP_COMMIT_SHAPE')
    print('R44_SELECTED_BACKUP_COMMIT='+commit,flush=True)
    print('R44_SELECTED_BACKUP_PUBLISHED_UTC='+stamp,flush=True)
    if age>3600:
        print('R44_STALE_BACKUP: source may be offline; later changes may be missing. Rehearsal only.',flush=True)
        need(input('To review this older backup, type REVIEW '+commit+': ')=='REVIEW '+commit,'STALE_BACKUP_NOT_ACCEPTED')
    need(g.head(a.DATA)==commit,'BACKUP_SOURCE_ADVANCED')
"""


def adapt_outage_recovery(path):
    # Only the pinned, temporary checkout is changed. Never patch a running VPS.
    raw=path.read_bytes()
    need(hashlib.sha256(raw).hexdigest()==PINS['r37_stage.py'],'R44_STAGE_PREIMAGE')
    old=AGE_ANCHOR.encode();new=AGE_REPLACEMENT.encode()
    need(raw.count(old)==1,'R44_AGE_ANCHOR')
    patched=raw.replace(old,new)
    compile(patched,str(path),'exec')
    path.write_bytes(patched)
    need(path.read_bytes()==patched,'R44_STAGE_READBACK')
    print('R44_OFFLINE_SOURCE_RECOVERY_REVIEW_ENABLED',flush=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--qualify',action='store_true',required=True)
    p.add_argument('--prepare-tools',action='store_true',help='Permit install-only prerequisite packages on clean target')
    a=p.parse_args();need(os.geteuid()==0 and sys.stdin.isatty() and sys.stderr.isatty(),'ROOT_INTERACTIVE_REQUIRED')
    os.umask(0o077);resource.setrlimit(resource.RLIMIT_CORE,(0,0));check_host()
    need(subprocess.check_output(['/usr/bin/findmnt','-n','-o','FSTYPE','--target','/run'],text=True,timeout=5).strip()=='tmpfs','TMPFS_REQUIRED')
    with tempfile.TemporaryDirectory(prefix='genius-r43-',dir='/run') as tmp:
        work=Path(tmp);env=clean_env(work);prepare(env,a.prepare_tools);check_host()
        repo=checkout(work,env)
        # Run clean-host checks in a separate interpreter before requesting the owner handoff.
        run(['/usr/bin/python3','-I','-B','-c',CLEAN_CODE,str(repo)],env,cwd=repo,timeout=60)
        run(['/usr/bin/python3','-I','-B','-c',RUN_CODE,str(repo/'migration/r43_service_plan.py')],env,cwd=repo,timeout=2400)
    print('RESULT=R44_QUALIFICATION_REHEARSAL_COMPLETE; NO_PRODUCTION_INSTALL; NO_ROUTER_WRITE; NO_ACTIVATION',flush=True)

if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        s=str(e);print('R43_HOLD='+(s if re.fullmatch('[A-Z0-9_]{1,100}',s) else type(e).__name__),flush=True);raise SystemExit(2) from None
