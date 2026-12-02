#!/usr/bin/env python3
"""Isolated discovery catalog and owner-selected protection preparation.

This module has no forwarding-plane authority. Candidate hostnames are not
an IP routing policy: shared CDN addresses, arbitrary STUN/TURN use, and
unknown domains must not be silently redirected. No client data is collected.
"""
import base64, concurrent.futures, html, ipaddress, json, os, re, sqlite3, stat, subprocess, sys, tempfile, time
import xml.etree.ElementTree as ET
import warp_split_panel81 as warp_split_panel
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import urlsplit, urlencode, parse_qs
from urllib.request import build_opener, HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request
from urllib.error import HTTPError, URLError

REPORT = Path('/var/lib/genius-r81-ddos-discovery/catalog.json')
CONTROLLER_REPORT=Path('/var/lib/genius-r81-ddos-status/status.json')
CONTROLLER_ROOT=Path('/opt/genius-auto-vpn-r55/r81-ddos')
PORT_SNAPSHOT=Path('/var/lib/genius-r81-ddos-discovery/port-inputs.json')
OPSS='10.253.246.8'
CONTROLLER_STATES={'NOT_MANAGED','ACTIVE_READBACK','UNCONFIRMED','PAUSED','PAUSE_REQUESTED','CHECKING','REVIEW'}

MAX_BYTES = 1024 * 1024
MAX_ROWS = 2048
SOURCES = {
    'librespeed': 'https://raw.githubusercontent.com/librespeed/speedtest/master/server-list.json',
    'mlab': 'https://locate.measurementlab.net/v2/nearest/ndt/ndt7',
}
SEEDS = (
    ('ip-check', 'api.ipify.org', 'ipify'),
    ('ip-check', 'api64.ipify.org', 'ipify'),
    ('ip-check', 'www.cloudflare.com', 'Cloudflare trace (shared hostname)'),
    ('ip-check', 'ifconfig.me', 'ifconfig.me'),
    ('ip-check', 'ipv4.ifconfig.me', 'ifconfig.me'),
    ('ip-check', 'ipv6.ifconfig.me', 'ifconfig.me'),
    ('ip-check', 'browserleaks.com', 'BrowserLeaks'),
    ('webrtc-test', 'browserleaks.com', 'BrowserLeaks'),
    ('stun-turn', 'stun.cloudflare.com', 'Cloudflare Realtime'),
    ('stun-turn', 'turn.cloudflare.com', 'Cloudflare Realtime'),
    ('speed-test', 'librespeed.org', 'LibreSpeed'),
    ('speed-test', 'fast.com', 'Netflix FAST (frontend only)'),
    ('speed-test', 'locate.measurementlab.net', 'M-Lab Locate'),
)
# Each hostname below is a discovery seed only, not a verified route.
# DNS/IP leak frontends are kept in the existing ip-check category so the
# already-running panel can read the expanded catalog without a restart.
SEED_GROUPS = {
    'ip-check': (
        'ipinfo.io','api.ipinfo.io','ip-api.com','ipapi.co','ipapi.com',
        'ipwho.is','ipwhois.io','icanhazip.com','ipv4.icanhazip.com',
        'ident.me','v4.ident.me','api.ident.me','tnedi.me','checkip.amazonaws.com',
        'checkip.dyndns.org','whatismyip.com','whatismyipaddress.com',
        'whatismyip.network','whatismyip.org','ip.me','ifconfig.co',
        'ifconfig.io','ifconfig.xyz','ipecho.net','ipchicken.com','myip.com',
        'myip.ms','myip.is','showip.net','check-host.net','iplocation.net',
        'geoiptool.com','iplocation.io','ip2location.com','db-ip.com',
        'iplocation.com','whoer.net','whoer.com','2ip.io','2ip.ru',
        'ip-check.info','ipcheck.com','ipinfo.dev','ipgeolocation.io',
        'ip.sb','api.ip.sb','icanhazip.com','wtfismyip.com','ipify.org',
        'ipaddress.com','ipverse.net','www.ipaddress.my','whatismyip.li',
        'ip4.me','ip6.me','api.myip.com','ip.guide','ip.nf','ifconfig.pro',
        'ip.seeip.org','api.seeip.org','ip.hetzner.com','checkip.synology.com',
        'icanhazip.com','whatsmyip.fyi'),
    'dns-leak': (
        'dnsleaktest.com','dnsleak.com','ipleak.net','ipleak.org',
        'browserleaks.com','browserleaks.io','dnscheck.tools','dnsleaktest.org',
        'dnsleaktest.net','mullvad.net','tenta.com','expressvpn.com',
        'surfshark.com','protonvpn.com','nordvpn.com','perfect-privacy.com',
        'ipx.ac','privacy.net','dns-oarc.net','dnsrobot.net'),
    'webrtc-test': (
        'browserleaks.com','browserleaks.io','ipleak.net','ipleak.org',
        'webrtc.github.io','test.webrtc.org','webrtc-test.com','webrtc.org',
        'webbrowsertools.com','test-ipv6.com','ip8.com','iphey.com',
        'pixelscan.net','coveryourtracks.eff.org','amiunique.org',
        'whoer.net','dnsrobot.net','privbay.com','litport.net',
        'rankmyip.com','beeping.app','iplense.cc'),
    'stun-turn': (
        'stun.l.google.com','stun1.l.google.com','stun2.l.google.com',
        'stun3.l.google.com','stun4.l.google.com','global.stun.twilio.com',
        'stun.cloudflare.com','turn.cloudflare.com','stun.ideasip.com',
        'stun.sipgate.net','stun.sipnet.net','stun.ekiga.net',
        'stun.voiparound.com','stun.voipbuster.com','stun.voipstunt.com',
        'stun.nextcloud.com','stunserver.org','stun.services.mozilla.com')
}
CATEGORIES = {'ip-check', 'webrtc-test', 'stun-turn', 'speed-test'}
SEARCH_TERMS = {
    'search-ip': ('ip-check','"what is my ip" OR "IP address checker"'),
    'search-leak': ('ip-check','"DNS leak test" OR "IP leak test"'),
    'search-webrtc': ('webrtc-test','"WebRTC leak test" OR "STUN TURN test"')
}
SEARCH_LIMIT=350
def search_link(raw):
    # Decode a documented-in-response Bing result wrapper locally. Never
    # fetch the wrapper, follow a result link, or trust it as routing proof.
    if not isinstance(raw,str) or len(raw)>8192:raise ValueError('URL')
    u=urlsplit(raw)
    if u.scheme=='https' and u.hostname=='www.bing.com' and u.path=='/ck/a':
        values=parse_qs(u.query,max_num_fields=32).get('u',[])
        if len(values)!=1 or not values[0].startswith('a1'):raise ValueError('SEARCH_WRAPPER')
        token=values[0][2:]
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,4096}={0,2}',token):raise ValueError('SEARCH_WRAPPER')
        try:raw=base64.b64decode(token+'='*((-len(token))%4),altchars=b'-_',validate=True).decode('utf-8','strict')
        except (ValueError,UnicodeError):raise ValueError('SEARCH_WRAPPER') from None
    return url_host(raw,{'https','http'})

class SearchRedirect(HTTPRedirectHandler):
    max_redirections=2
    max_repeats=1
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        # Only the same HTTPS search endpoint may redirect. No credentials,
        # external hosts, arbitrary paths, result link traversal, or HTTP.
        u=urlsplit(newurl)
        if u.scheme!='https' or u.netloc!='www.bing.com' or u.path!='/search' or u.fragment:
            raise ValueError('SEARCH_REDIRECT_REFUSED')
        return super().redirect_request(req,fp,code,msg,headers,newurl)

def rss_fetch(key):
    q=SEARCH_TERMS[key][1]
    url='https://www.bing.com/search?'+urlencode({'q':q,'format':'rss','count':'30','setlang':'en-US'})
    opener=build_opener(ProxyHandler({}),HTTPSHandler(),SearchRedirect())
    req=Request(url,headers={'Accept':'application/rss+xml, application/xml, text/xml','User-Agent':'GENIUS-Discovery/81 (public candidate catalog)'})
    with opener.open(req,timeout=5) as response:
        if response.status!=200:raise ValueError('SEARCH_HTTP')
        raw=response.read(256*1024+1)
    if len(raw)>256*1024:raise ValueError('SEARCH_SIZE')
    if b'<!doctype' in raw.lower() or b'<!entity' in raw.lower():raise ValueError('SEARCH_XML')
    return raw

SAFE_ERRORS={'SEARCH_HTTP','SEARCH_SIZE','SEARCH_XML','SEARCH_SCHEMA','SEARCH_EMPTY_OR_LIMIT',
             'SEARCH_NO_CANDIDATES','SEARCH_REDIRECT_REFUSED','SEARCH_WRAPPER','REDIRECT_REFUSED',
             'HTTP_STATUS','SIZE','LIBRE_SCHEMA','LIBRE_EMPTY','MLAB_SCHEMA','MLAB_EMPTY'}
def source_error(ex):
    # Never log upstream bodies, URLs, tokens or free-form exception text.
    if isinstance(ex,HTTPError):return {'reason':'HTTPError','http_status':ex.code if type(ex.code) is int else None}
    if isinstance(ex,ET.ParseError):return {'reason':'INVALID_XML'}
    if isinstance(ex,UnicodeError):return {'reason':'INVALID_TEXT'}
    if isinstance(ex,ValueError):
        code=str(ex)
        return {'reason':code if code in SAFE_ERRORS else type(ex).__name__}
    if isinstance(ex,URLError):return {'reason':'NETWORK_REVIEW'}
    return {'reason':type(ex).__name__}

def search_rows(key,raw):
    if not isinstance(raw,bytes) or len(raw)>256*1024 or b'<!doctype' in raw.lower() or b'<!entity' in raw.lower():
        raise ValueError('SEARCH_XML')
    decoded=raw.decode('utf-8','strict')
    if '\0' in decoded or '<!doctype' in decoded.lower() or '<!entity' in decoded.lower():raise ValueError('SEARCH_XML')
    root=ET.fromstring(decoded)
    if root.tag!='rss':raise ValueError('SEARCH_SCHEMA')
    rows=root.findall('./channel/item')
    if not 1<=len(rows)<=100:raise ValueError('SEARCH_EMPTY_OR_LIMIT')
    out=set()
    for item in rows:
        title=(item.findtext('title') or '').lower()
        desc=(item.findtext('description') or '').lower()
        text=html.unescape(re.sub(r'<[^>]{1,300}>',' ',(title+' '+desc)[:8192]))
        if key=='search-ip':
            match=('ip address' in text or 'my ip' in text) and any(x in text for x in ('check','lookup','what is','find','show'))
        elif key=='search-leak':
            match=('dns leak' in text or 'ip leak' in text) and ('test' in text or 'check' in text)
        else:
            match=('webrtc' in text or ('stun' in text and 'turn' in text)) and ('test' in text or 'check' in text)
        if not match:continue
        try:h=search_link(item.findtext('link'))
        except ValueError:continue
        if any(h==x or h.endswith('.'+x) for x in ('bing.com','microsoft.com','google.com','youtube.com','facebook.com','reddit.com','github.com')):
            continue
        out.add(h)
    if not out:raise ValueError('SEARCH_NO_CANDIDATES')
    return out

class RejectRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError('REDIRECT_REFUSED')

def host_name(raw):
    if not isinstance(raw, str) or not raw or len(raw) > 253 or raw.endswith('.'):
        raise ValueError('HOST')
    raw = raw.lower()
    if not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?', raw):
        raise ValueError('HOST')
    parts = raw.split('.')
    if len(parts) < 2 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', x) for x in parts):
        raise ValueError('HOST')
    if parts[-1] in ('local','localhost','internal','test','invalid','example','onion') or not parts[-1].isalpha():
        raise ValueError('HOST')
    return raw

def url_host(raw, schemes):
    if not isinstance(raw, str) or len(raw) > 8192 or any(ord(c) < 32 for c in raw):
        raise ValueError('URL')
    u = urlsplit('https:'+raw if raw.startswith('//') else raw)
    if u.scheme not in schemes or u.username is not None or u.password is not None or not u.hostname or u.fragment:
        raise ValueError('URL')
    if u.port is not None and not 1 <= u.port <= 65535:
        raise ValueError('PORT')
    return host_name(u.hostname)

def libre_rows(doc):
    if not isinstance(doc, list) or not 1 <= len(doc) <= MAX_ROWS:
        raise ValueError('LIBRE_SCHEMA')
    out = set()
    for row in doc:
        if not isinstance(row, dict) or 'server' not in row:
            raise ValueError('LIBRE_SCHEMA')
        try: out.add(url_host(row['server'], {'https','http'}))
        except ValueError: continue
    if not out: raise ValueError('LIBRE_EMPTY')
    return out

def mlab_rows(doc):
    if not isinstance(doc, dict) or not isinstance(doc.get('results'), list) or not 1 <= len(doc['results']) <= 100:
        raise ValueError('MLAB_SCHEMA')
    out = set()
    for row in doc['results']:
        if not isinstance(row, dict) or not isinstance(row.get('urls'), dict) or len(row['urls']) > 20:
            raise ValueError('MLAB_SCHEMA')
        for url in row['urls'].values():
            try: h = url_host(url, {'wss','https'})
            except ValueError: continue
            if h.endswith('.measurement-lab.org'):
                out.add(h)
    if not out: raise ValueError('MLAB_EMPTY')
    return out

def fetch(source):
    # Only fixed official catalog URLs. Never connect to returned destinations,
    # follow redirects or transmit router information. Do not persist API tokens.
    opener = build_opener(ProxyHandler({}), HTTPSHandler(), RejectRedirect())
    with opener.open(SOURCES[source], timeout=10) as response:
        if response.status != 200: raise ValueError('HTTP_STATUS')
        raw = response.read(MAX_BYTES+1)
    if len(raw) > MAX_BYTES: raise ValueError('SIZE')
    return json.loads(raw)

def retry_deadline(ex,now):
    if not isinstance(ex,HTTPError) or ex.code!=429:return None
    retry=now+3600
    try:
        raw=ex.headers.get('Retry-After','') if ex.headers is not None else ''
        if len(raw)<=100:
            if re.fullmatch(r'[0-9]{1,8}',raw):retry=max(retry,now+int(raw))
            elif raw:
                dt=parsedate_to_datetime(raw)
                if dt.tzinfo is not None:retry=max(retry,int(dt.timestamp()))
    except (ValueError,OverflowError,TypeError):pass
    return retry

def collect(fetcher=fetch, now=None, searcher=None, previous=None):
    now=int(time.time() if now is None else now)
    rows = {(c,h): {s} for c,h,s in SEEDS}
    sources = {}
    for group,hosts in SEED_GROUPS.items():
        category='ip-check' if group=='dns-leak' else group
        for h in hosts:rows.setdefault((category,host_name(h)),set()).add('seed:'+group)
    # Preserve older discoveries across temporary search failure. Candidate
    # inventory is not a live DNS/address lease and has no routing authority.
    retained=0
    for row in (previous or {}).get('rows',[]):
        if retained>=SEARCH_LIMIT:break
        try:
            c=row['category'];h=host_name(row['host'])
            ss={x for x in row['sources'] if x in SEARCH_TERMS}
            if c not in CATEGORIES or not ss:continue
            rows.setdefault((c,h),set()).update(ss);retained+=1
        except (KeyError,TypeError,ValueError):continue
    if searcher is not None:
        for key,(category,_) in SEARCH_TERMS.items():
            try:
                hosts=search_rows(key,searcher(key))
                for h in sorted(hosts):
                    if (category,h) not in rows and retained>=SEARCH_LIMIT:continue
                    if (category,h) not in rows:retained+=1
                    rows.setdefault((category,h),set()).add(key)
                sources[key]={'status':'OK','count':len(hosts)}
            except Exception as ex:
                sources[key]={'status':'REVIEW',**source_error(ex),'count':0}
    for src, parser in [('librespeed',libre_rows), ('mlab',mlab_rows)]:
        prior_sources=(previous or {}).get('sources',{})
        previous_source=prior_sources.get(src,{}) if isinstance(prior_sources,dict) else {}
        if not isinstance(previous_source,dict):previous_source={}
        retry=previous_source.get('retry_after')
        if type(retry) is int and now<retry and (previous_source.get('http_status')==429 or previous_source.get('reason')=='RATE_LIMIT_BACKOFF'):
            sources[src]={'status':'REVIEW','reason':'RATE_LIMIT_BACKOFF','http_status':429,'retry_after':retry,'count':0}
            continue
        try:
            hosts = parser(fetcher(src))
            for h in sorted(hosts):
                if ('speed-test',h) in rows or len(rows)<MAX_ROWS:rows.setdefault(('speed-test',h),set()).add(src)
            sources[src] = {'status':'OK','count':len(hosts)}
        except Exception as ex:
            sources[src] = {'status':'REVIEW',**source_error(ex),'count':0}
            retry=retry_deadline(ex,now)
            if retry is not None:sources[src]['retry_after']=retry
    return {'schema':1,'updated':now,
            'sources':sources,'rows':[{'category':c,'host':h,'sources':sorted(s),'state':'CANDIDATE'} for (c,h),s in sorted(rows.items())],
            'activation':'NOT_ACTIVE','route_writes':0}

def resolve_public4(host):
    try:
        p=subprocess.run(['/usr/bin/getent','ahostsv4',host],capture_output=True,text=True,timeout=3,check=True)
        vals=sorted(set(ipaddress.IPv4Address(x.split()[0]) for x in p.stdout.splitlines() if x.split()))
        if not 1<=len(vals)<=16 or any(not v.is_global or v.is_multicast for v in vals):
            return {'dns_status':'REVIEW','ipv4':[]}
        return {'dns_status':'OK','ipv4':[str(v) for v in vals]}
    except (OSError,ValueError,subprocess.SubprocessError):
        return {'dns_status':'REVIEW','ipv4':[]}

def read_port_snapshot(config,now=None,path=None):
    # The isolated discovery process has no DAC override capability. A
    # separate local-only service publishes just the validated port numbers.
    now=time.time() if now is None else now
    path=PORT_SNAPSHOT if path is None else path
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'r') as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or stat.S_IMODE(st.st_mode)!=0o600 or st.st_size>8192:
            raise ValueError('PORT_SNAPSHOT_FILE')
        data=json.load(f)
    if not isinstance(data,dict) or set(data)!={'schema','created','ports'} or type(data['schema']) is not int or data['schema']!=1 or type(data['created']) is not int or not 0<=now-data['created']<=180:
        raise ValueError('PORT_SNAPSHOT_STALE_OR_SCHEMA')
    ports=data['ports']
    if not isinstance(ports,list) or len(ports)>len(config.PORTS)+config.MAX_EXTRA or not all(type(p) is int for p in ports) or ports!=sorted(set(ports)) or not set(config.PORTS)<=set(ports):
        raise ValueError('PORT_SNAPSHOT_VALUES')
    extras=sorted(set(ports)-set(config.PORTS))
    config.validate({'schema':1,'extra':extras})
    return set(ports)

def planning_inputs():
    path=Path('/var/lib/genius-auto-vpn-r46/policy.json')
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022 or st.st_size>1024*1024:raise ValueError('POLICY_FILE')
        d=json.load(f)
    if not isinstance(d['destinations'],list) or len(d['destinations'])>4096:raise ValueError('POLICY_BOUNDS')
    nets=[ipaddress.IPv4Network(x) for x in d['destinations'] if ':' not in x]
    if not nets or any(n.prefixlen==0 for n in nets):raise ValueError('POLICY_EMPTY_OR_DEFAULT')
    sys.path.insert(0,str(CONTROLLER_ROOT))
    try:
        import port_config81
        if os.environ.get('GENIUS_DISCOVERY_PORT_SNAPSHOT')=='1':
            ports=read_port_snapshot(port_config81)
        else:
            ports=set(port_config81.current_ports())
    finally:sys.path.pop(0)
    return nets,ports

DNS_EVIDENCE_MAX_AGE=3600
KNOWN_STUN_PORTS={'stun.cloudflare.com':{3478,53},'turn.cloudflare.com':{3478,53,80,5349,443},
    **{h:{19302} for h in ('stun.l.google.com','stun1.l.google.com','stun2.l.google.com','stun3.l.google.com','stun4.l.google.com')}}

def validate_dns(r):
    if not isinstance(r,dict) or r.get('dns_status')!='OK':return {'dns_status':'REVIEW','ipv4':[]}
    try:
        vals=r['ipv4']
        if not isinstance(vals,list) or not 1<=len(vals)<=16 or not all(isinstance(v,str) for v in vals):return {'dns_status':'REVIEW','ipv4':[]}
        ips={ipaddress.IPv4Address(v) for v in vals}
        if any(not v.is_global or v.is_multicast for v in ips):return {'dns_status':'REVIEW','ipv4':[]}
        return {'dns_status':'OK','ipv4':sorted(str(v) for v in ips)}
    except (TypeError,ValueError,KeyError):return {'dns_status':'REVIEW','ipv4':[]}

def plan_candidates(doc,previous=None,resolver=resolve_public4,inputs=planning_inputs,now=None):
    now=int(time.time() if now is None else now)
    # Independently timed observations, never routing authority. Reevaluate
    # previous DNS samples against PRESENT GENIUS policy on every refresh.
    hosts={}
    for row in doc['rows']:
        if row['category']!='speed-test':hosts.setdefault(row['host'],set()).add(row['category'])
    keys=sorted(hosts);cursor=(previous or {}).get('planning',{}).get('next_cursor',0)
    if type(cursor) is not int or cursor<0 or cursor>=len(keys):cursor=0
    sample=(keys[cursor:]+keys[:cursor])[:48]
    result={'routing_authority':False,'scope':'VPS_DNS_SAMPLE_ONLY','next_cursor':(cursor+len(sample))%max(1,len(keys)), 'total_hosts':len(keys),'sampled_hosts':len(sample),'rows':[]}
    try:nets,ports=inputs()
    except (OSError,ValueError,ImportError,TypeError,KeyError) as ex:
        result['status']='POLICY_REVIEW'
        label=str(ex)
        result['policy_error']=label if re.fullmatch(r'(?:POLICY|PORT_CONFIG|PORT_SNAPSHOT)_[A-Z0-9_]{1,75}',label) else type(ex).__name__
        return result
    def classify(h,r,stamp):
        data=validate_dns(r)
        ip_overlap=[v for v in data['ipv4'] if any(ipaddress.IPv4Address(v) in n for n in nets)]
        pset={443} if hosts[h]-{'stun-turn'} else set()
        pset|=KNOWN_STUN_PORTS.get(h,set())
        return {'host':h,'categories':sorted(hosts[h]),**data,'observed_at':stamp,
                'genius_prefix_overlap':ip_overlap,'genius_port_overlap':sorted(ports&pset),
                'protocol_unconfirmed':'stun-turn' in hosts[h] and h not in KNOWN_STUN_PORTS,
                'routing_approved':False}
    accumulated={}
    historical=(previous or {}).get('planning',{})
    coverage=historical.get('coverage',{}) if isinstance(historical,dict) else {}
    prior=coverage.get('rows',[]) if isinstance(coverage,dict) else []
    if isinstance(prior,list):
        for row in prior[:MAX_ROWS]:
            if not isinstance(row,dict):continue
            h=row.get('host');stamp=row.get('observed_at')
            if not isinstance(h,str) or h not in hosts or type(stamp) is not int or not 0<=now-stamp<=DNS_EVIDENCE_MAX_AGE:continue
            accumulated[h]=classify(h,row,stamp)
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        for h,r in zip(sample,pool.map(resolver,sample)):
            row=classify(h,r,now)
            result['rows'].append(row);accumulated[h]=row
    rows=[accumulated[h] for h in sorted(accumulated)]
    result['coverage']={'observed_hosts':len(rows),'total_hosts':len(hosts),
        'dns_ok':sum(r['dns_status']=='OK' for r in rows),
        'prefix_conflicts':sum(bool(r['genius_prefix_overlap']) for r in rows),
        'port_conflicts':sum(bool(r['genius_port_overlap']) for r in rows),
        'unknown_protocols':sum(r['protocol_unconfirmed'] for r in rows),
        'max_age_seconds':DNS_EVIDENCE_MAX_AGE,'rows':rows}
    result['status']='CANDIDATES_ONLY'
    return result

def write_report(data):
    fd, name = tempfile.mkstemp(dir=REPORT.parent, prefix='.catalog-')
    try:
        with os.fdopen(fd, 'w') as f:
            os.fchmod(f.fileno(), 0o644)
            json.dump(data, f, sort_keys=True); f.flush(); os.fsync(f.fileno())
        os.replace(name, REPORT)
    finally:
        Path(name).unlink(missing_ok=True)

def read_report(allow_stale=False):
    try:
        with os.fdopen(os.open(REPORT, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'r') as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022 or st.st_size>MAX_BYTES:
                raise ValueError('REPORT')
            d=json.load(f)
        if d['schema']!=1 or not 0<=time.time()-d['updated']<=(90*86400 if allow_stale else 3600) or d['activation']!='NOT_ACTIVE' or d['route_writes']!=0 or not isinstance(d['rows'],list) or len(d['rows'])>MAX_ROWS+100:
            raise ValueError('REPORT')
        for row in d['rows']:
            if row['category'] not in CATEGORIES or host_name(row['host'])!=row['host'] or row['state']!='CANDIDATE' or not isinstance(row['sources'],list) or len(row['sources'])>32 or any(not isinstance(x,str) or len(x)>128 for x in row['sources']):
                raise ValueError('ROW')
        return d
    except (OSError,ValueError,TypeError,KeyError): return None

def inventory(telemetry):
    # The selection is a request only, not a durable routing authorization.
    # A later controller MUST rebind to actual peer identity, not address reuse.
    out={}
    if not telemetry.get('updated'): return out
    for r in telemetry.get('rows',[]):
        try:
            v=str(r['version']); i=ipaddress.IPv4Address(r['ip'])
            if v not in ('6','7'): continue
            n=ipaddress.IPv4Network('10.253.'+('246' if v=='7' else '247')+'.0/24')
            if i not in n or i in (n.network_address,n.broadcast_address,n.network_address+1): continue
            if r['api']!='Verified' or r['vpn']!='Connected': continue
            name=r['name']
            if not isinstance(name,str) or not 1<=len(name)<=128: continue
            if str(i) in out: raise ValueError('AMBIGUOUS_PEER')
            out[str(i)]={'name':name,'version':v}
        except (KeyError,TypeError):continue
    return out

def schema(c):
    c.execute('CREATE TABLE IF NOT EXISTS ddos81_requests (ip TEXT PRIMARY KEY, name TEXT NOT NULL, version TEXT NOT NULL CHECK(version IN ("6","7")), updated INTEGER NOT NULL)')

def requests(store):
    with store.db() as c:
        schema(c)
        return c.execute('SELECT ip,name,version,updated FROM ddos81_requests ORDER BY name,ip').fetchall()

def controller_status(now=None):
    """Read only a small root-published report, never a WARP key or API journal."""
    now=time.time() if now is None else now
    managed=any((CONTROLLER_ROOT/n).exists() for n in ('activation-request.json','prepared-intent.json'))
    fallback={'managed':managed,'state':'REVIEW' if managed else 'NOT_MANAGED','fresh':False,'target':None,'routing':'UNKNOWN','port_binding':'UNKNOWN','last_verified':None,'lease_until_estimate':None,'pair_state':None,'selectors':[],'extra_automatic_enabled':False,'https_automatic_enabled':False,'catalog_automatic_enabled':False,'verified_scope_enabled':False,'extra_scope':[],'catalog_queue':{}}
    try:
        with os.fdopen(os.open(CONTROLLER_REPORT,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'r') as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022 or st.st_size>8192:raise ValueError('STATUS_FILE')
            d=json.load(f)
        if d['schema']!=1 or d['peer']!=OPSS or type(d['managed']) is not bool or d['state'] not in CONTROLLER_STATES or type(d['updated']) is not int or d['updated']>now+2 or d['client_tls_proven'] is not False:raise ValueError('STATUS')
        if d['target'] is not None and (not ipaddress.IPv4Address(d['target']).is_global or str(ipaddress.IPv4Address(d['target']))!=d['target']):raise ValueError('TARGET')
        if d['routing'] not in ('SYNCED','WAITING','REVIEW','STALE','UNKNOWN') or d['port_binding'] not in ('CURRENT','NOT_CURRENT','UNKNOWN'):raise ValueError('ROUTING')
        for k in ('last_verified','lease_until_estimate'):
            if d[k] is not None and type(d[k]) is not int:raise ValueError('TIMESTAMP')
        # Controller-owned objects remain listed if the timer stops, but a
        # stale or expired readback never appears as current admission.
        d['managed']=d['managed'] or managed
        d['fresh']=0<=now-d['updated']<=100
        if d['state']=='ACTIVE_READBACK' and (not d['fresh'] or not (CONTROLLER_ROOT/'activation-request.json').exists() or not d['managed'] or d['target'] is None or d['last_verified'] is None or d['lease_until_estimate'] is None or not 0<d['last_verified']<=min(now+2,d['updated']+2) or not now<d['lease_until_estimate']<=d['last_verified']+900):
            d['state']='UNCONFIRMED'
        if not d['fresh'] and d['managed']:d['state']='UNCONFIRMED'
        # Pair reporter is a new optional schema extension. Never show two
        # active destinations from an old, expired, or inconsistent report.
        pair=d.get('pair_state')
        if pair not in (None,'PENDING','STAGING','READY','ACTIVE','ROLLBACK','ROLLED_BACK','REVIEW','EXPANDING','CONTRACTING'):
            raise ValueError('PAIR_STATE')
        d['pair_state']=pair
        raw_selectors=d.get('selectors')
        d['selectors']=[]
        d['extra_automatic_enabled']=d.get('extra_automatic_enabled') is True and (CONTROLLER_ROOT/'opss-extra-authorization.json').exists()
        d['https_automatic_enabled']=d.get('https_automatic_enabled') is True and d['extra_automatic_enabled']
        d['catalog_automatic_enabled']=d.get('catalog_automatic_enabled') is True and d['extra_automatic_enabled'] and (CONTROLLER_ROOT/'opss-catalog-expansion.json').exists()
        d['verified_scope_enabled']=d.get('verified_scope_enabled') is True and d['catalog_automatic_enabled'] and (CONTROLLER_ROOT/'opss-catalog-verified-v2.json').exists()
        raw_scope=d.get('extra_scope');d['extra_scope']=[]
        q=d.get('catalog_queue');d['catalog_queue']={}
        if d['catalog_automatic_enabled'] and type(q) is dict and q.get('state') in ('CURRENT','REVIEW') and type(q.get('candidate_count')) is int and 0<=q['candidate_count']<=7 and q.get('poll_seconds')==5 and q.get('batch_seconds')==600:
            d['catalog_queue']={'state':q['state'],'candidate_count':q['candidate_count'],'poll_seconds':5,'batch_seconds':600}
        if d['state']=='ACTIVE_READBACK':
            if pair=='ACTIVE':
                rows=raw_selectors
                if rows is None:raise ValueError('PAIR_SELECTORS')
                if (not (CONTROLLER_ROOT/'opss-pair-request.json').exists() or d.get('reason')!='PAIR_LAST_READBACK' or
                    not isinstance(d.get('pair_nonce'),str) or not re.fullmatch('[0-9a-f]{32}',d['pair_nonce']) or
                    d['routing']!='SYNCED' or d['port_binding']!='CURRENT'):
                    d['state']='UNCONFIRMED'
                    return {k:d[k] for k in fallback}
                wanted={('104.26.12.205','tcp',443),('74.125.250.129','udp',19302)}
                if (not isinstance(rows,list) or not 2<=len(rows)<=(9 if d['catalog_automatic_enabled'] else 3) or
                    any(type(x) is not dict or set(x)!={'address','protocol','port'} or type(x['port']) is not int for x in rows) or
                    d.get('client_stun_proven') is not False or d['target']!='104.26.12.205'):
                    raise ValueError('PAIR_SELECTORS')
                reported={(x['address'],x['protocol'],x['port']) for x in rows}
                if not wanted<=reported or len(reported)!=len(rows):raise ValueError('PAIR_SELECTORS')
                extra=reported-wanted
                if extra:
                    scope=raw_scope
                    google=('stun1.l.google.com','stun2.l.google.com')
                    catalog=('ident.me','tnedi.me','ifconfig.me','api.ip.sb')
                    verified=('api.seeip.org', 'ip.seeip.org', 'ip.me')
                    if not d['extra_automatic_enabled'] or not isinstance(scope,list) or len(scope)!=len(extra):
                        raise ValueError('EXTRA_SCOPE')
                    expected=set();seen={x[0] for x in wanted};hosts=set()
                    for r in scope:
                        if type(r) is not dict or set(r)!={'address','host'}:raise ValueError('EXTRA_SCOPE')
                        host,addr=r['host'],r['address'];q=ipaddress.IPv4Address(addr)
                        if host in hosts:raise ValueError('EXTRA_HOST_DUPLICATE')
                        hosts.add(host)
                        if not (q.is_global and not q.is_multicast and str(q)==addr and addr not in seen):
                            raise ValueError('EXTRA_ADDRESS')
                        if host in google:proto,port='udp',19302
                        elif host=='ip.hetzner.com' and d['https_automatic_enabled']:proto,port='tcp',443
                        elif host in catalog and d['catalog_automatic_enabled']:proto,port='tcp',443
                        elif host in verified and d['verified_scope_enabled']:proto,port='tcp',443
                        else:raise ValueError('EXTRA_HOST')
                        seen.add(addr);expected.add((addr,proto,port))
                    if extra!=expected:raise ValueError('EXTRA_SCOPE')
                    d['extra_scope']=scope
                d['selectors']=rows
            elif pair in (None,'PENDING','ROLLED_BACK'):
                d['selectors']=[{'address':d['target'],'protocol':'tcp','port':443}]
            else:
                d['state']='UNCONFIRMED'
        return {k:d[k] for k in fallback}
    except (OSError,ValueError,TypeError,KeyError,AttributeError):return fallback

def controller_row(d,now=None):
    now=time.time() if now is None else now
    state=d['state'];labels={'ACTIVE_READBACK':'Active - last controller readback','UNCONFIRMED':'Status stale / admission not verified','PAUSED':'Paused','PAUSE_REQUESTED':'Pause requested','CHECKING':'Checking','REVIEW':'Review / status unavailable','NOT_MANAGED':'Not active'}
    b='<tr><td><b>OPSS</b><small class="row-sub">v7 · '+OPSS+' · Controller-managed</small></td><td><b>'+e(labels.get(state,'Review'))+'</b>'
    if state=='ACTIVE_READBACK':
        for item in d.get('selectors',[]):
            host={r['address']:r['host'] for r in d.get('extra_scope',[])}.get(item['address'],'Google STUN' if item['protocol']=='udp' else 'api.ipify.org')
            b+='<small class="row-sub">'+e(host)+' · '+e(item['address'])+'/32 '+e(item['protocol'].upper())+'/'+e(item['port'])+'</small>'
        b+='<small class="row-sub">Controller-confirmed selectors: '+e(len(d.get('selectors',[])))+' · Lease estimate '+e(max(0,int(d['lease_until_estimate']-now)))+'s</small>'
    elif d.get('pair_state'):
        b+='<small class="row-sub">Pair state: '+e(d['pair_state'])+' · No current dual-route proof</small>'
    elif d.get('target'):
        b+='<small class="row-sub">Last reported target: '+e(d['target'])+'</small>'
    if d.get('extra_automatic_enabled'):
        b+='<small class="row-sub">Automatic extra Google STUN admission: enabled (eligibility required)</small>'
    if d.get('https_automatic_enabled'):b+='<small class="row-sub">Hetzner HTTPS: automatic exact-tuple admission enabled; shared IP exclusivity not proven</small>'
    if d.get('catalog_automatic_enabled'):b+='<small class="row-sub">Catalog expansion: 5s VPS candidate watcher · 10-minute eligible delta batch · approved services only</small>'
    if d.get('verified_scope_enabled'):b+='<small class="row-sub">Expanded documented HTTPS services: eligible delta only; 9 total selector budget</small>'
    q=d.get('catalog_queue',{})
    if q:b+='<small class="row-sub">Candidate queue: '+e(q['state'])+' · '+e(q['candidate_count'])+' HTTPS hints (not active routes)</small>'
    b+='<small class="row-sub">Client HTTPS / STUN egress: not proven · Broad discovery catalog not activated</small>'
    if d.get('fresh'):b+='<small class="row-sub">Base routing: '+e(d['routing'])+' · Port binding: '+e(d['port_binding'])+'</small>'
    return b+'</td><td>Managed by controller; no preparation request required. Pause / exact withdrawal via server.</td></tr>'


def change(store, session, fields, live):
    if not session[2]: raise PermissionError('OWNER_REQUIRED')
    if fields.get('action') in ('warp_add','warp_remove','warp_clear'):
        return warp_split_panel.change(store,session,fields,inventory(live))
    if set(fields)!={'csrf','action','ip','confirm'} or fields['confirm']!='yes':
        raise ValueError('FIELDS')
    ip=str(ipaddress.IPv4Address(fields['ip']))
    action=fields['action']
    if action not in ('add','remove'): raise ValueError('ACTION')
    if ip==OPSS and controller_status()['managed']:raise ValueError('CONTROLLER_MANAGED')
    with store.db() as c:
        schema(c)
        c.execute('BEGIN IMMEDIATE')
        if action=='add':
            row=inventory(live).get(ip)
            if not row: raise ValueError('ROUTER_NOT_VERIFIED')
            existing=c.execute('SELECT name,version FROM ddos81_requests WHERE ip=?',(ip,)).fetchone()
            if existing:
                if tuple(existing)!=(row['name'],row['version']):raise ValueError('OLD_REQUEST_REVIEW')
                return
            if c.execute('SELECT COUNT(*) FROM ddos81_requests').fetchone()[0]>=150: raise ValueError('CAPACITY')
            c.execute('INSERT INTO ddos81_requests VALUES(?,?,?,?)',(ip,row['name'],row['version'],int(time.time())))
        else:
            c.execute('DELETE FROM ddos81_requests WHERE ip=?',(ip,))
        c.execute('INSERT INTO audit VALUES(?,?,?,?)',(int(time.time()),session[0],'ddos81-request-'+action,ip))

def e(s):return html.escape(str(s),quote=True)
def page(store,session,live,report,notice=''):
    saved=requests(store)
    current=inventory(live)
    controller=controller_status()
    managed=controller['managed']
    selected={x[0] for x in saved}|({OPSS} if managed else set())
    verified={x[0] for x in saved if current.get(x[0])=={'name':x[1],'version':x[2]}}
    count=int(managed and controller['state']=='ACTIVE_READBACK')
    b='<section><h3>DDoS Protection · WARP egress</h3><p>Controller-managed routers appear automatically. Preparation requests do not enable routing. Only explicitly verified destinations are eligible; this is not volumetric DDoS mitigation.</p>'
    if notice:b+='<p role="status">'+e(notice)+'</p>'
    try:b+=warp_split_panel.page(session,current)
    except (ValueError,OSError,sqlite3.Error,TypeError,KeyError):b+='<section>WARP requests unavailable; no activation confirmed.</section>'
    b+='<p>Selected routers: '+str(len(selected))+' · Verified candidates now: '+str(len(current))+' · Routers with verified narrow admission: '+str(count)+'</p>'
    if session[2]:
        hidden='<input type="hidden" name="csrf" value="'+e(session[1])+'">'
        candidates=[(ip,r) for ip,r in sorted(current.items()) if ip not in selected]
        if candidates:
            b+='<form method="post" action="/ddos-protection">'+hidden+'<input type="hidden" name="action" value="add"><label>Select verified MikroTik <select name="ip" required>'
            for ip,r in candidates:b+='<option value="'+e(ip)+'">'+e(r['name'])+' · v'+e(r['version'])+' · '+e(ip)+'</option>'
            b+='</select></label><label><input type="checkbox" name="confirm" value="yes" required> Save preparation request (not active)</label><button>Add Protection</button></form>'
    b+='<div class="tablewrap"><table><thead><tr><th>Selected router</th><th>State / scope</th><th>Action</th></tr></thead><tbody>'
    if managed:b+=controller_row(controller)
    for ip,name,v,_ in saved:
        if managed and ip==OPSS:
            if (name,v)!=('OPSS','7'):b+='<tr><td colspan="3">OPSS saved request identity requires review; controller identity is shown separately.</td></tr>'
            continue
        b+='<tr><td>'+e(name)+' · v'+e(v)+' · '+e(ip)+'</td><td>'+('Awaiting WARP qualification' if ip in verified else 'Offline / identity review')+'</td><td>'
        if session[2]:
            b+='<form method="post" action="/ddos-protection">'+hidden+'<input type="hidden" name="action" value="remove"><input type="hidden" name="ip" value="'+e(ip)+'"><label><input type="checkbox" name="confirm" value="yes" required> Confirm</label><button class="danger">Remove request</button></form>'
        b+='</td></tr>'
    if not selected:b+='<tr><td colspan="3">No routers selected.</td></tr>'
    b+='</tbody></table></div></section><section><h3>Automatic discovery catalog</h3><p>Candidate hostnames only. Shared IPs, other apps using STUN/TURN, IPv6 and unknown services need separate checks. This is not upstream DDoS mitigation.</p>'
    if not report:return b+'<p>Catalog pending or stale.</p></section>'
    rows=report['rows'];counts={c:sum(r['category']==c for r in rows) for c in sorted(CATEGORIES)}
    b+='<p>'+e(' · '.join(c+': '+str(n) for c,n in counts.items()))+'</p>'
    b+='<p>'+e(' · '.join(k+': '+v['status'] for k,v in report['sources'].items()))+'</p>'
    b+='<details><summary>Show discovered candidates ('+str(len(rows))+')</summary><div class="tablewrap"><table><thead><tr><th>Category</th><th>Hostname</th><th>Source</th></tr></thead><tbody>'
    for r in rows:b+='<tr><td>'+e(r['category'])+'</td><td>'+e(r['host'])+'</td><td>'+e(', '.join(r['sources']))+'</td></tr>'
    return b+'</tbody></table></div></details></section>'

if __name__=='__main__':
    if sys.argv[1:]!=['--discover']:raise SystemExit('MODE')
    previous=read_report(allow_stale=True)
    d=collect(searcher=rss_fetch,previous=previous)
    try:d['planning']=plan_candidates(d,previous)
    except Exception:d['planning']={'status':'REVIEW','routing_authority':False}
    write_report(d)
    print('R81_DDOS_CATALOG='+json.dumps({'sources':d['sources'],'counts':{c:sum(r['category']==c for r in d['rows']) for c in sorted(CATEGORIES)},'activation':d['activation'],'planning_status':d['planning']['status'],'sampled_hosts':d['planning'].get('sampled_hosts',0),'routing_authority':False},sort_keys=True))
