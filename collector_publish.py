#!/usr/bin/env python3
"""Candidate publisher on the existing authorized Collector producer VPS.

Provides only the exact public history IP list (no observations or keys).
--check is read-only. --publish explicitly writes the designated GCS object.
Does not change the live R80 routing, source registry or host service config.
"""
import argparse
import ipaddress
import json
import os
import stat
import re
from pathlib import Path
import subprocess
import sys
from urllib.parse import urlsplit
sys.path.insert(0,str(Path(__file__).resolve().parent/'payload/opt/genius-r79-sources'))
import collector_bridge as bridge

def origin_args(url,local_ipv4=None):
    p=urlsplit(url)
    if (p.scheme!='https' or not p.hostname or p.username or p.password or p.port not in (None,443)
            or p.path!='/collector/history.json' or p.query or p.fragment
            or not re.fullmatch(r'[A-Za-z0-9.-]+',p.hostname) or ':' in p.hostname):
        raise ValueError('COLLECTOR_ORIGIN_URL')
    # No TLS downgrade, redirects or proxy. A local IP override is useful for
    # cloud NAT hairpin failures; certificate still validated for the origin.
    args=['curl','--noproxy','*','--fail','--silent','--show-error','--proto','=https',
          '--connect-timeout','5','--max-time','20','--max-filesize',str(bridge.LIMIT)]
    if local_ipv4:
        i=ipaddress.IPv4Address(local_ipv4)
        if i.is_unspecified or i.is_multicast:raise ValueError('COLLECTOR_ORIGIN_LOCAL_IP')
        args+=['--connect-to',f'{p.hostname}:443:{i}:443']
    return args+[url]

def read_origin(url,local_ipv4=None):
    if local_ipv4:
        doc=json.loads(subprocess.check_output(['ip','-j','-4','address','show'],timeout=5))
        own={a['local'] for x in doc for a in x.get('addr_info',[]) if a.get('family')=='inet'}
        if local_ipv4 not in own:raise ValueError('COLLECTOR_ORIGIN_NOT_LOCAL')
    result=subprocess.run(origin_args(url,local_ipv4),capture_output=True,timeout=25,check=True)
    return bridge.envelope(result.stdout)

def config_file(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o077 or st.st_size>4096:
            raise ValueError('COLLECTOR_CONFIG_FILE')
        d=json.loads(f.read(4097))
    if not isinstance(d,dict) or set(d)!={'origin','local_ipv4','destination'}:
        raise ValueError('COLLECTOR_CONFIG_SCHEMA')
    origin_args(d['origin'],d['local_ipv4'])
    bridge.object_ref(d['destination'])
    return d

def main():
    p=argparse.ArgumentParser(description=__doc__)
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--check',action='store_true')
    mode.add_argument('--publish',action='store_true')
    p.add_argument('--origin')
    p.add_argument('--config')
    p.add_argument('--local-ipv4')
    p.add_argument('--destination')
    a=p.parse_args()
    try:
        if a.config:
            if a.origin or a.local_ipv4 or a.destination:raise ValueError('COLLECTOR_CONFIG_MODE')
            d=config_file(a.config)
            a.origin,a.local_ipv4,a.destination=d['origin'],d['local_ipv4'],d['destination']
        if not a.origin:raise ValueError('COLLECTOR_ORIGIN_REQUIRED')
        data=read_origin(a.origin,a.local_ipv4)
        doc=bridge.unwrap(data)
        if a.publish:
            if os.geteuid()!=0 or not a.destination:raise ValueError('COLLECTOR_PUBLISH_REQUIRED')
            bridge.upload(a.destination,data)
        print('COLLECTOR_IPS='+str(doc['unique_ips']))
        print('RESULT=R81_COLLECTOR_'+('RELAY_PUBLISHED' if a.publish else 'READ_ONLY_PASS'))
    except Exception as e:
        print('RESULT=R81_COLLECTOR_REVIEW_'+type(e).__name__)
        raise SystemExit(1) from None
if __name__=='__main__':main()
