#!/usr/bin/env python3
"""R28 migration source mirror. Never installs, restores, or activates routing."""
import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import zipfile

SHA = '09e11e3db887b384ff7e77d72f708fe8d9d0670b4f958d78eb24ad52dcc4cfc3'
OWNER = 'nurulplayconsole-svg'
NAME = 'genius-auto-vpn-runtime-private'
REPO = OWNER + '/' + NAME
FILE = 'runtime/GENIUS_R28_RUNTIME_SOURCE.zip'
ROOTS = ('opt/genius-auto-vpn-r55/', 'opt/genius-fast77/',
         'opt/genius-auto-vpn-r5-admin/', 'opt/genius-r81-ddos-status/')


def need(ok, code):
    if not ok:
        raise RuntimeError(code)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verify(data, live=False):
    need(digest(data) == SHA, 'ARCHIVE_HASH_MISMATCH')
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = z.namelist()
        manifest = {}
        for line in z.read('SHA256SUMS').decode().splitlines():
            h, n = line.split('  ', 1)
            p = PurePosixPath(n)
            need(n not in manifest and not p.is_absolute() and '..' not in p.parts
                 and n.startswith(ROOTS) and n.endswith('.py'), 'MANIFEST_PATH')
            manifest[n] = h
        need(len(manifest) == 158 and len(names) == 159 and
             set(names) == set(manifest) | {'SHA256SUMS'}, 'MANIFEST_COUNT')
        for n, h in manifest.items():
            b = z.read(n)
            need(digest(b) == h, 'SOURCE_HASH')
            compile(b, n, 'exec')
            if live:
                p = Path('/') / n
                need(p.is_file() and p.resolve() == p and digest(p.read_bytes()) == h,
                     'LIVE_SOURCE_DRIFT')
    print('SOURCE_HASH_AND_COMPILE=158/158 PASS', flush=True)


def gh(endpoint, method='GET', body=None, allow404=False):
    cmd = ['gh', 'api', '--hostname', 'github.com', '--method', method, endpoint]
    if body is not None:
        cmd += ['--input', '-']
    r = subprocess.run(cmd, input=None if body is None else json.dumps(body).encode(),
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
    if r.returncode:
        if allow404 and b'HTTP 404' in r.stderr:
            return None
        raise RuntimeError('GITHUB_API_FAILED')
    return json.loads(r.stdout)


def private_repo(create):
    need(gh('user')['login'] == OWNER, 'WRONG_GITHUB_ACCOUNT')
    r = gh('repos/' + REPO, allow404=True)
    if r is None and create:
        r = gh('user/repos', 'POST', {'name': NAME, 'private': True, 'auto_init': True,
                                    'description': 'Private routing source migration archive'})
    need(r is not None and r['full_name'] == REPO and r['private'] is True and
         r.get('visibility') == 'private', 'PRIVATE_REPO_REQUIRED')
    return r['default_branch']


def mirror(data):
    branch = private_repo(True)
    endpoint = 'repos/' + REPO + '/contents/' + FILE
    from urllib.parse import quote
    read_endpoint = endpoint + '?ref=' + quote(branch, safe='')
    current = gh(read_endpoint, allow404=True)
    if current is None:
        gh(endpoint, 'PUT', {'message': 'Archive verified R22 runtime source export',
                            'branch': branch, 'content': base64.b64encode(data).decode()})
    current = gh(read_endpoint)
    remote = base64.b64decode(current['content'])
    need(remote == data, 'REMOTE_SOURCE_MISMATCH')
    print('PRIVATE_SOURCE_REMOTE_READBACK=PASS', flush=True)


def inventory():
    # Presence only; never read or publish private state, profile, or credentials.
    paths = {
        'OWNER_DB': '/var/lib/genius-auto-vpn-r5-admin/opss-emergency178.sqlite3',
        'WARP_POLICY_DB': '/var/lib/genius-auto-vpn-r5-admin/warp81-policy.sqlite3',
        'EMERGENCY_AUTHORITY': '/etc/genius-r81-emergency178/qualified.json',
        'QA_AUTHORITY': '/etc/genius-r81-emergency178/qa-qualified.json',
        'PORT_POLICY': '/var/lib/genius-auto-vpn-r18/port-policy.json',
        'MANUAL_PREFIXES': '/var/lib/genius-r79-sources/config/manual-prefixes.json',
    }
    for name, p in paths.items():
        print('STATE_' + name + '=' + ('PRESENT' if Path(p).is_file() else 'ABSENT'))
    root = Path('/var/lib/genius-auto-vpn-r18/r55-fleet')
    for name in ('r81-warp-router-pilot.json', 'r81-opss-pair.json',
                 'r81-opss-group-v163.json', 'r81-opss-emergency-v178.json'):
        print('JOURNAL_COUNT ' + name + '=' + str(sum(p.is_file() for p in root.glob('*/' + name))))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--archive', default='/root/GENIUS_R28_RUNTIME_SOURCE.zip')
    p.add_argument('--publish', action='store_true')
    a = p.parse_args()
    data = Path(a.archive).read_bytes()
    verify(data, live=a.publish)
    if a.publish:
        mirror(data)
        inventory()
    print('RESULT=R28_SOURCE_MIRROR_COMPLETE' if a.publish else 'RESULT=R28_SOURCE_CHECK_COMPLETE')
    print('PRODUCTION_INSTALLER_READY=NO; NO_ROUTER_WRITE; NO_RESTART; NO_ACTIVATION')


if __name__ == '__main__':
    os.umask(0o077)
    try:
        main()
    except (Exception, KeyboardInterrupt) as e:
        s = str(e)
        print('HOLD=' + (s if s.isupper() and s.replace('_', '').isalnum() else type(e).__name__))
        raise SystemExit(2) from None
