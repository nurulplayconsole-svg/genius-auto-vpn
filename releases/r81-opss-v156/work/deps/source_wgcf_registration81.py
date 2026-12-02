#!/usr/bin/env python3
"""One owner-authorized wgcf profile registration. No data-plane changes."""
import base64, configparser, hashlib, ipaddress, os, re, subprocess, sys
from pathlib import Path

HOME=Path('/root/GENIUS_R81_WGCF_PILOT')
VERSION='2.3.1'
MANIFEST_HASH='15ab012ba30009ca2183483b246fc3b805318a91be9f35db89dfd85e7ca635ad'
ASSET='wgcf_2.3.1_linux_amd64'
URL=f'https://github.com/ViRb3/wgcf/releases/download/v{VERSION}/'
class Review(RuntimeError):pass
def need(ok,why):
    if not ok:raise Review(why)
def download(name):
    dest=HOME/name
    subprocess.run(['curl','-fsSL','--proto','=https','--proto-redir','=https','--connect-timeout','15','--max-time','100','--max-filesize','30000000',URL+name,'-o',str(dest)],check=True)
    return dest
def hashfile(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
def profile_info(path):
    cfg=configparser.ConfigParser(interpolation=None,strict=True)
    cfg.read_string(path.read_text())
    need(set(cfg.sections())=={'Interface','Peer'},'PROFILE_SECTIONS')
    i,p=cfg['Interface'],cfg['Peer']
    for key in (i['PrivateKey'],p['PublicKey']):
        need(len(base64.b64decode(key,validate=True))==32,'PROFILE_KEY')
    addresses=[v.strip() for v in i['Address'].split(',')]
    ip4=ipaddress.IPv4Interface(addresses[0])
    need(ip4.network.prefixlen==32 and not ip4.ip.is_unspecified and not ip4.ip.is_multicast,'PROFILE_IPV4')
    ipv6_present=False
    for raw in addresses[1:]:
        try:
            v=ipaddress.IPv6Interface(raw)
            ipv6_present=not v.ip.is_unspecified and v.network.prefixlen==128
        except ValueError:pass
    allowed={str(ipaddress.ip_network(x.strip())) for x in p['AllowedIPs'].split(',')}
    need('0.0.0.0/0' in allowed,'PROFILE_ALLOWED_IPV4')
    endpoint=p['Endpoint']
    host,sep,port=endpoint.rpartition(':')
    need(sep and port.isdigit() and 1<=int(port)<=65535 and len(host)<=253 and re.fullmatch(r'[A-Za-z0-9.\-:\[\]]+',host),'PROFILE_ENDPOINT')
    need(int(i['MTU'])==1280 and int(p['PersistentKeepalive'])==25,'PROFILE_LINK_SETTINGS')
    return {'ipv4_profile':True,'ipv6_profile':ipv6_present,'keepalive_seconds':25,'mtu':1280,'endpoint_port':int(port)}
def run(stage,args):
    log=HOME/(stage+'.log')
    with log.open('xb') as out:
        try:
            result=subprocess.run([str(HOME/ASSET),*args],cwd=HOME,stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT,timeout=60,env={k:v for k,v in os.environ.items() if not k.startswith('WGCF_')})
        except subprocess.TimeoutExpired:raise Review(stage.upper()+'_TIMEOUT_NO_AUTORETRY') from None
    if result.returncode:
        info=log.read_text(errors='replace')[:1000000]
        code=next((v for v in (429,403,401,500,502,503) if re.search(r'\b'+str(v)+r' (?:Too Many Requests|Forbidden|Unauthorized|Internal Server Error|Bad Gateway|Service Unavailable)\b',info)),None)
        raise Review(stage.upper()+'_'+(str(code) if code else 'FAILED')+'_NO_AUTORETRY')
    return log
def main():
    need(os.geteuid()==0 and os.uname().machine=='x86_64','ROOT_X86_64_REQUIRED')
    need(not os.path.lexists(HOME),'PILOT_ALREADY_EXISTS_NO_DUPLICATE_REGISTRATION')
    print('wgcf is unofficial. Review Cloudflare terms: https://www.cloudflare.com/application/terms/',flush=True)
    need(input('Accept terms and create ONE test registration? Type YES: ').strip()=='YES','NOT_AUTHORIZED')
    os.umask(0o077); HOME.mkdir(mode=0o700)
    manifest=download('checksums.txt')
    need(hashfile(manifest)==MANIFEST_HASH,'RELEASE_MANIFEST_HASH')
    rows=[l.split() for l in manifest.read_text().splitlines() if len(l.split())==2 and l.split()[1].lstrip('*')==ASSET]
    need(len(rows)==1 and re.fullmatch(r'[a-f0-9]{64}',rows[0][0]),'ASSET_DIGEST')
    binfile=download(ASSET);need(hashfile(binfile)==rows[0][0],'ASSET_HASH')
    binfile.chmod(0o700)
    print('R81_WGCF_RELEASE_INTEGRITY=PASS',flush=True)
    reg=run('register',['register','--accept-tos','--name','GENIUS-R81-pilot'])
    account=HOME/'wgcf-account.toml'
    need(account.is_file() and account.stat().st_size>0,'ACCOUNT_FILE')
    account.chmod(0o600)
    account_type=re.search(r'^Account type\s*:\s*(free|limited|unlimited|team)\s*$',reg.read_text(errors='replace'),re.M|re.I)
    print('R81_WGCF_ACCOUNT_TYPE='+ (account_type.group(1).lower() if account_type else 'UNKNOWN'),flush=True)
    run('generate',['generate','--keepalive=25'])
    profile=HOME/'wgcf-profile.conf'
    need(profile.is_file(),'PROFILE_FILE')
    profile.chmod(0o600)
    import json
    print('R81_WGCF_PROFILE='+json.dumps(profile_info(profile),sort_keys=True),flush=True)
    print('RESULT=R81_WGCF_SINGLE_PROFILE_GENERATION_PASS',flush=True)
if __name__=='__main__':
    try:main()
    except Exception as ex:
        print('RESULT=R81_WGCF_REVIEW_'+(str(ex) if isinstance(ex,Review) else type(ex).__name__),flush=True)
        sys.exit(1)
    finally:
        print('ROUTER_WRITES=0; VPN_SERVICE_RESTARTS=0; ROUTING_WRITES=0; WARP_TRAFFIC_ACTIVATED=NO; PRIVATE_KEYS_PRINTED=NO; LOGS_PRIVATE=YES',flush=True)
