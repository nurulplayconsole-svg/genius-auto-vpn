"""Validate the frozen R45 policy independently, no network or mutation."""
import datetime as dt,hashlib,ipaddress,json
from pathlib import Path
from feed_policy import net4,utc
MAX_PREFIXES=128

def validate(doc,now=None):
    now=now or dt.datetime.now(dt.timezone.utc)
    if type(doc.get('schema')) is not int or doc['schema']!=1 or doc.get('routing_active') is not False or doc.get('scope')!='desired IPv4 destination policy, not app-exclusive; no live routes':raise ValueError('POLICY_SCHEMA')
    if not dt.timedelta(0)<=now-utc(doc['created_utc'])<=dt.timedelta(minutes=35):raise ValueError('POLICY_SNAPSHOT_STALE')
    rows=doc['destinations']
    if not isinstance(rows,list) or len(rows)>MAX_PREFIXES or doc['prefix_count']!=len(rows):raise ValueError('PREFIX_LIMIT')
    if not rows:
        counts=doc.get('source_counts')
        if not isinstance(counts,dict) or set(counts)!={'collector','AS36131','AS212879'} or any(type(x) is not int or x!=0 for x in counts.values()):raise ValueError('EMPTY_POLICY_SOURCE_COUNTS')
    nets=[net4(x) for x in rows]
    if [str(x) for x in ipaddress.collapse_addresses(nets)]!=rows:raise ValueError('NONCANONICAL_PREFIXES')
    if sum(n.num_addresses for n in nets)!=doc['ipv4_addresses'] or doc['ipv4_addresses']>65536:raise ValueError('ADDRESS_COUNT')
    if hashlib.sha256(json.dumps(rows,separators=(',',':')).encode()).hexdigest()!=doc['policy_sha256']:raise ValueError('POLICY_HASH')
    # RouterOS transport has a 4096-byte API word bound.
    if len(','.join(['10.253.246.1/32']+rows).encode())>3500:raise ValueError('PEER_WORD_LIMIT')
    return tuple(rows)

def load_targets(path):
    p=Path(path)
    if p.stat().st_size>1024*1024:raise ValueError('POLICY_FILE_LIMIT')
    return validate(json.loads(p.read_text()))
if __name__=='__main__':
    import sys
    print('VALIDATED_PREFIX_COUNT='+str(len(load_targets(sys.argv[1]))))
