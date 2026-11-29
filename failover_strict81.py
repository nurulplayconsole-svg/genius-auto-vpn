"""Router-local second witness for R81 WAN permission.

No server firewall change. A running L2TP interface or recent WireGuard
handshake vetoes WAN fallback even when the VPS heartbeat is absent.
A read error / unknown local state withdraws WAN permission. WireGuard
uses a conservative 180-second stale-handshake threshold; the 25-second
persistent keepalive of the managed peer is independently checked.
"""
import re
from failover_lease_guard81 import check_tag,need

def local_witness(version):
    if version == 6:
        return (
          ':local loc "X";'
          ':local link [/interface l2tp-client find where name="genius-l2tp-r70"];'
          ':if ([:len $link] = 1) do={'
          ':local running [/interface l2tp-client get $link running];'
          ':if ([:typeof $running] = "bool") do={'
          ':if ($running = true) do={:set loc "U";} else={:set loc "D";};};};')
    need(version==7,'STRICT_VERSION')
    return (
      ':local loc "X";'
      ':local link [/interface wireguard find where name="genius-auto-vpn-r16"];'
      ':local peer [/interface wireguard peers find where interface="genius-auto-vpn-r16"];'
      ':if (([:len $link] = 1) && ([:len $peer] = 1)) do={'
      ':if (([/interface wireguard get $link disabled] = true) || '
      '([/interface wireguard peers get $peer disabled] = true)) do={:set loc "D";} else={'
      ':local ka [/interface wireguard peers get $peer persistent-keepalive];'
      ':local age [/interface wireguard peers get $peer last-handshake];'
      ':local kat $ka;:local at $age;'
      ':if ([:typeof $ka] = "str") do={:set kat [:totime $ka];};'
      ':if ([:typeof $age] = "str") do={:set at [:totime $age];};'
      ':if ([:typeof $ka] = "num") do={:set kat [:totime ($ka . "s")];};'
      ':if ([:typeof $age] = "num") do={:set at [:totime ($age . "s")];};'
      ':if (([:typeof $kat] = "time") && ([:typeof $at] = "time")) do={'
      ':if ($at < 3m) do={:set loc "U";} else={'
      ':if (($kat > 0s) && ($kat <= 30s)) do={:set loc "D";};};};};};')

def strict_script(t,version,flush_marks=()):
    check_tag(t)
    need(all(re.fullmatch(r'(?:g47-[a-f0-9]{16}|g71-[a-f0-9]{12}|g8125-[a-f0-9]{12})',m)
             for m in flush_marks),'STRICT_MARKS')
    down=t+'-down';lc=t+'-lease';rx=t+'-rx';state=t+'-state';src=t+'-src'
    clear=(':local leases [/ip firewall address-list find where list="'+down+'" and comment="'+lc+'"];'
           ':if ([:len $leases] > 0) do={/ip firewall address-list remove $leases;};')
    def purge(marks):
        return ''.join(':local f'+str(i)+' [/ip firewall connection find where connection-mark="'+m+'"];'
            ':if ([:len $f'+str(i)+'] > 0) do={/ip firewall connection remove $f'+str(i)+';};'
            for i,m in enumerate(marks))
    fall=purge(flush_marks)
    recover=purge((t+'-fb',)) if flush_marks else ''
    # A fresh marker OR local UP indicates VPN-only. Both absent/stale and a
    # positive local DOWN observation are required to renew WAN leases.
    # No permanent allow entry is ever created.
    return ('{:do {'
      ':local r [/ip firewall filter find where comment="'+rx+'"];'
      ':local s [/ip firewall filter find where chain="'+state+'"];'
      ':if (([:len $r] != 1) || ([:len $s] != 1)) do={:error "strict guard identity";};'
      ':local memo [/ip firewall filter get $s comment];'
      ':local sep [:find $memo ":"];:local end [:find $memo ":" ($sep + 1)];'
      ':local sep3 [:find $memo ":" ($end + 1)];'
      ':local tick ([:tonum [:pick $memo ($sep3 + 1) [:len $memo]]] + 1);'
      ':local previous [:tonum [:pick $memo 0 $sep]];'
      ':local missed [:tonum [:pick $memo ($sep + 1) $end]];'
      ':local current [:tonum [/ip firewall filter get $r packets]];'
      +local_witness(version)+
      ':if (($current > $previous) || ($loc = "U")) do={'+clear+
      recover+
      '/ip firewall filter set $s disabled=no comment=($current . ":0:" . $loc . ":" . $tick);'
      '} else={:if (($current < $previous) || ($loc != "D")) do={'+clear+
      recover+
      '/ip firewall filter set $s disabled=yes comment=($current . ":0:" . $loc . ":" . $tick);'
      '} else={:local was $missed;:set missed ($missed + 1);'
      ':if ($missed >= 3) do={'+
      (':if ($was < 3) do={'+fall+'};' if fall else '')+
      ':foreach entry in=[/ip firewall address-list find where list="'+src+'"] do={'
      ':local network [/ip firewall address-list get $entry address];'
      ':local old [/ip firewall address-list find where list="'+down+'" and comment="'+lc+'" and address=$network];'
      ':if ([:len $old] > 0) do={/ip firewall address-list remove $old;};'
      '/ip firewall address-list add list="'+down+'" address=$network timeout=8s comment="'+lc+'";'
      '};/ip firewall filter set $s disabled=yes comment=($current . ":3:" . $loc . ":" . $tick);'
      '} else={/ip firewall filter set $s disabled=yes comment=($current . ":" . $missed . ":" . $loc . ":" . $tick);};};};'
      '} on-error={'+clear+'};}')

def strengthen(plan,base_marks):
    """Return a production candidate with dual-witness scheduler."""
    import copy
    out=copy.deepcopy(plan);t=out['tag'];v=out['version']
    for k,f in out['resources']:
        if k=='FILTER' and f.get('chain')==t+'-state':
            f['comment']='0:0:X:0'
        if k=='SCHED':
            f['on-event']=strict_script(t,v,base_marks)
    if v==7:
        need(len(base_marks)==2,'STRICT_BASE_MARKS')
        rows=[]
        for k,f in out['resources']:
            rows.append((k,f))
            if k=='MANGLE' and '-wan-' in f.get('comment',''):
                x=dict(f)
                kind='prefix' if x['dst-address-list']==t+'-prefix' else 'port'
                x.update(action='mark-connection',passthrough='true',comment=f['comment'].replace('-wan-','-shield-'))
                x.pop('new-routing-mark')
                x['connection-mark']='no-mark'
                x['new-connection-mark']=base_marks[0 if kind=='prefix' else 1]
                x['src-address-list']='!'+t+'-down'
                rows.append((k,x))
        out['resources']=rows
    out['local_witness']='L2TP_RUNNING' if v==6 else 'WG_KEEPALIVE_AND_HANDSHAKE_AGE'
    return out
