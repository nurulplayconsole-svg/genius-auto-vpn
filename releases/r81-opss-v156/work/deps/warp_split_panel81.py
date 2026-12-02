"""Owner-only intent controls and honest readback on existing DDoS page."""
import html, time
import warp_split_bridge81 as bridge
import warp_split_policy81 as policy
def e(x):return html.escape(str(x),quote=True)

def change(store,session,fields,live_inventory):
    bridge.require(session[2] in (1,True),'OWNER_REQUIRED')
    action=fields.get('action')
    base={'csrf','action','ip','identity','revision','confirm'}
    required=base if action=='warp_clear' else base|{'address','protocol','port'}
    bridge.require(set(fields)==required and fields['confirm']=='yes' and action in ('warp_add','warp_remove','warp_clear'),'FIELDS')
    ip=bridge.peer_ip(fields['ip'])
    bridge.require(ip in live_inventory and live_inventory[ip]['version']=='7','ROUTER_NOT_VERIFIED')
    r=bridge.receipts().get(ip)
    bridge.require(r and r['identity']==fields['identity'],'CONTROLLER_IDENTITY_REVIEW')
    # Authoritative monitor snapshot binds current public peer, not IP reuse.
    import monitor_runtime as rt
    import r56_control
    with rt.lock():
        rows=[x for x in rt.snapshot()['rows'] if x['ip']==ip]
        bridge.require(len(rows)==1 and r56_control.binding(rows[0])==r['bid'],'PEER_BINDING_CHANGED')
        rev=int(fields['revision'])
        selector=None if action=='warp_clear' else policy.Selector.parse({'address':fields['address'],'protocol':fields['protocol'],'port':int(fields['port'])})
        bridge.update(bridge.DB,ip,r['identity'],selector,action,rev)
    with store.db() as c:
        c.execute('INSERT INTO audit VALUES(?,?,?,?)',(int(time.time()),session[0],action,ip))

def page(session,live_inventory):
    p=bridge.policy_read();rev=p.revision if p else 0
    req={r.router:r for r in p.routers} if p else {}
    receipts=bridge.receipts()
    b='<section><h3>WARP split-routing requests (IPv4)</h3><p>Save explicit service destinations only. No automatic admission from the discovery catalog. Existing GENIUS policy retains priority. Requests remain inactive until dedicated WARP resources and actual client egress are verified. Routing selected check endpoints is not general leak protection.</p>'
    for ip in sorted(set(req)|set(receipts)):
        r=receipts.get(ip);q=req.get(ip)
        name=live_inventory.get(ip,{}).get('name',ip)
        state=r['state'] if r and r['revision']==rev and (not q or r['identity']==q.binding) else 'AWAITING_CONTROLLER_READBACK'
        b+='<details><summary>'+e(name)+' · '+e(ip)+' · '+e(state)+'</summary>'
        if q:
            reasons={(x['address'],x['protocol'],x['port']):x['reason'] for x in (r['selectors'] if r and state!='AWAITING_CONTROLLER_READBACK' else [])}
            for s in q.selectors:
                b+='<p>'+e(s.address)+'/32 '+e(s.protocol.upper())+'/'+e(s.port)+' · '+e(reasons.get((s.address,s.protocol,s.port),'Pending evaluation'))+'</p>'
        else:b+='<p>No requested destinations.</p>'
        if session[2] and r and ip in live_inventory and live_inventory[ip]['version']=='7':
            hidden=''.join('<input type="hidden" name="'+k+'" value="'+e(v)+'">' for k,v in (('csrf',session[1]),('ip',ip),('identity',r['identity']),('revision',rev)))
            b+='<form method="post" action="/ddos-protection">'+hidden+'<label>Dedicated destination IPv4 <input name="address" required maxlength="15"></label><label>Protocol <select name="protocol"><option value="tcp">TCP</option><option value="udp">UDP</option></select></label><label>Port <input type="number" name="port" min="1" max="65535" required></label><label><input type="checkbox" name="confirm" value="yes" required> Confirm exact service destination (request only)</label><button name="action" value="warp_add">Save route request</button><button name="action" value="warp_remove">Remove destination</button></form>'
            if q:b+='<form method="post" action="/ddos-protection">'+hidden+'<label><input type="checkbox" name="confirm" value="yes" required> Confirm removal of all requests</label><button class="danger" name="action" value="warp_clear">Clear requests</button></form>'
        b+='</details>'
    if not req and not receipts:b+='<p>Waiting for the next normal V7 controller cycle.</p>'
    return b+'</section>'
