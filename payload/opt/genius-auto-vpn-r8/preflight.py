import ipaddress, json, sys
POOL = ipaddress.ip_network('10.253.246.0/24')
def conflicts(rows):
    out=[]
    for row in rows:
        dst=row.get('dst','default')
        if dst in ('default','0.0.0.0/0'): continue
        net=ipaddress.ip_network(dst,strict=False)
        if net.version==4 and net.overlaps(POOL): out.append(str(net))
    return out
if __name__=='__main__':
    found=conflicts(json.load(sys.stdin))
    if found: raise SystemExit('POOL_CONFLICT='+','.join(found))
    print('POOL_PREFLIGHT=PASS')
