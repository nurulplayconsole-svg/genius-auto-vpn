"""Concrete nft transaction adapter for explicitly named isolated lab namespaces.
No production invocation. Tests the per-peer interval/timeout design of R47.
"""
import json, re, subprocess, ipaddress
from host_plan import create_intent, replace_intent, identity
TABLE='inet genius_auto_vpn_r8'
class HostLab:
    def __init__(self,namespace):
        if not re.fullmatch(r'g48-[0-9a-f]{10}-h',namespace):raise ValueError('LAB_NAMESPACE_REQUIRED')
        self.ns=namespace;self.peers={}
    def cmd(self,*a,input=None):
        return subprocess.run(['ip','netns','exec',self.ns,'/usr/sbin/nft',*a],input=input,check=True,text=True,capture_output=True,timeout=20).stdout
    def apply(self,text):
        self.cmd('-c','-f','-',input=text);self.cmd('-f','-',input=text)
    def read(self):return json.loads(self.cmd('-j','list','table','inet','genius_auto_vpn_r8'))['nftables']
    def create(self,bid,ip):
        name,ip=identity(bid,ip)
        if bid in self.peers or ip in self.peers.values():raise ValueError('DUPLICATE_PEER')
        if any(x.get('set',{}).get('name')==name or x.get('rule',{}).get('comment') in (name+'-new',name+'-retry') for x in self.read()):raise ValueError('OBJECT_COLLISION')
        self.apply(create_intent(bid,ip)+f'add element {TABLE} r36_armed {{ {ip} }}\n')
        self.peers[bid]=ip
        rows=self.read()
        sets=[x['set'] for x in rows if x.get('set',{}).get('name')==name]
        rules=[x['rule'] for x in rows if x.get('rule',{}).get('comment') in (name+'-new',name+'-retry')]
        if len(sets)!=1 or set(sets[0].get('flags',[]))!={'interval','timeout'} or len(rules)!=2 or {r.get('comment') for r in rules}!={name+'-new',name+'-retry'}:raise ValueError('OBJECT_READBACK')
    def replace(self,bid,prefixes,lease):
        ip=self.peers[bid];self.apply(replace_intent(bid,ip,prefixes,lease))
        # Membership/expiry and isolation independently tested by real packets.
