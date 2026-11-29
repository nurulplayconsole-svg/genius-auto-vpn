"""Read-only telemetry + authenticated menu regression."""
import importlib.util,json,sys,tempfile,time,unittest,subprocess
from pathlib import Path
from unittest.mock import patch
import source_port_monitor81 as deploy
import render_payload as render
import fresh_install
ROOT=Path(__file__).resolve().parents[1]
P=ROOT/'payload/opt'
sys.path.insert(0,str(P/'genius-fast77'))
sys.path.insert(0,str(P/'genius-r81-port-monitor'))
sys.path.insert(0,str(P/'genius-auto-vpn-r5-admin'))
import port_monitor81 as mon
import port_monitor_ui81 as ui

def line(v,proto='tcp',port=3478):
    return f'ipv4 2 {proto} {6 if proto=="tcp" else 17} 119 src=10.253.{246 if v==7 else 247}.2 dst=8.8.8.8 sport=53211 dport={port} src=8.8.8.8 dst=1.1.1.1 sport={port} dport=53211 mark={int(mon.MARKS[v],16)} use=1'

def table(v):
    t=mon.TABLES[v]
    rows=[{'set':{'family':'inet','table':t,'name':mon.PORTSET,'elem':list(mon.PORTS)}},
          {'set':{'family':'inet','table':t,'name':mon.READY,
                  'elem':[{'elem':{'val':'fixture','expires':1000}},{'elem':{'val':'expired','expires':0}}]}}]
    for i,k in enumerate(mon.ACTIONS):
        rows.append({'rule':{'family':'inet','table':t,'chain':'forward' if k!='NAT' else ('r36_nat' if v==7 else 'natout'),'comment':'R8125-PORT-'+k,'handle':i+1,'expr':[{'counter':{'packets':i,'bytes':i*20}}]}})
    return rows

class Monitor(unittest.TestCase):
    def test_flow_original_mark_only(self):
        for v in (6,7):
            for p in mon.PORTS:
                for proto in mon.PROTO:
                    self.assertEqual(mon.flow(line(v,proto,p),v),(str(p),proto))
        for x in (line(7,port=8080),line(6),line(7).replace('mark='+str(int(mon.MARKS[7],16)),'mark=0'),line(7).replace('ipv4','ipv6')):
            with self.assertRaises(ValueError):mon.flow(x,7)
    def test_conntrack_stream(self):
        def reader(args,consume,**kw):
            self.assertEqual(args,['conntrack','-L','-f','ipv4','-m',mon.MARKS[7]+'/0xffffffff','-o','extended'])
            raw=(line(7)+'\n'+line(7,'udp',5222)).encode()
            consume(raw[:42]);consume(raw[42:])
        with patch.object(mon,'run_read',reader):d=mon.conn_counts(7)
        self.assertEqual(d['3478'],{'tcp':1,'udp':0});self.assertEqual(d['5222']['udp'],1)
        self.assertEqual(sum(sum(x.values()) for x in d.values()),2)
        self.assertNotIn('8.8.8.8',json.dumps(d))
    def test_zero_is_not_unavailable(self):
        with patch.object(mon,'run_read',lambda *a,**k:None):self.assertEqual(mon.conn_counts(6),mon.zero())
        with patch.object(mon,'marker',return_value=True),patch.object(mon,'conn_counts',side_effect=ValueError),patch.object(mon,'table_sample',side_effect=ValueError):
            d,c=mon.sample()
        self.assertIsNone(d['versions']['6']['flows']);self.assertIn('Unknown',ui.page(d))
        self.assertNotIn('>Idle<',ui.page(d))
    def test_nft_table_readback(self):
        for v in (6,7):
            ready,c=mon.inspect_table(table(v),v)
            self.assertEqual(ready,1);self.assertEqual(c['BACK']['bytes'],40)
            with self.assertRaises(ValueError):mon.inspect_table(table(v)+[table(v)[-1]],v)
            bad=table(v);bad[0]['set']['elem'].pop()
            with self.assertRaises(ValueError):mon.inspect_table(bad,v)
    def test_rates_and_privacy(self):
        with patch.object(mon,'marker',return_value=True),patch.object(mon,'table_sample',side_effect=lambda v:mon.inspect_table(table(v),v)),patch.object(mon,'conn_counts',side_effect=lambda v:mon.zero()):
            a,cache=mon.sample()
            cache={v:(t-1,x) for v,(t,x) in cache.items()}
            b,_=mon.sample(cache)
        self.assertEqual(b['versions']['7']['out_bps'],0)
        self.assertEqual(len(a['ports']),71);self.assertEqual(tuple(a['ports']),ui.PORTS)
        self.assertNotIn('8.8.8.8',json.dumps(a))
        h=ui.page(a);self.assertEqual(h.count('>TCP + UDP<'),71);self.assertIn('>Idle<',h)
        self.assertIn('Destination port activity',h)
        self.assertIn('1-second sampling',h)
    def test_no_confusing_zero_on_partial(self):
        d={'updated':int(time.time()),'enabled':True,'versions':{'6':{'flows':mon.zero()},'7':{'flows':None}}}
        h=ui.page(d);self.assertIn('incomplete or stale',h);self.assertNotIn('>Idle<',h)
    def test_original_panel_patch(self):
        src=(P/'genius-auto-vpn-r5-admin/admin_panel.py').read_text()
        with self.assertRaises(deploy.Review):deploy.patch_panel(src)
        self.assertIn("if not s:return self.send(303,location='/login')",src)
        self.assertLess(src.index("if not s:return self.send(303,location='/login')"),src.index("if self.path=='/api/ports':"))
        self.assertIn(fresh_install.PORT_MONITOR,fresh_install.RESTORE_UNITS)
    def test_authenticated_route(self):
        # Real handler instance over localhost. Fixture DB/session only.
        program=r"""
import http.client,threading,sys,tempfile
from http.server import HTTPServer
from pathlib import Path
from admin_panel import Store,handler,OWNER
with tempfile.TemporaryDirectory() as d:
    store=Store(str(Path(d)/'admin.sqlite'));store.init('test-password')
    token='x'*64;session=store.session(OWNER)
    srv=HTTPServer(('127.0.0.1',0),handler(store,'bgp.geniusapps.store',token))
    thread=threading.Thread(target=srv.serve_forever,daemon=True);thread.start()
    def get(path,cookie=None,proxy=token):
        c=http.client.HTTPConnection('127.0.0.1',srv.server_address[1],timeout=4)
        try:
            h={'Host':'bgp.geniusapps.store','X-Genius-Proxy':proxy}
            if cookie:h['Cookie']='__Host-genius='+cookie
            c.request('GET',path,headers=h);r=c.getresponse();return r.status,r.read()
        finally:c.close()
    try:
        for path in ('/port-monitoring','/api/ports'):
            assert get(path)[0]==303
            assert get(path,session,'bad')[0]==403
            status,h=get(path,session)
            assert status==200 and h.count(b'>TCP + UDP<')==71
            assert b'Destination port activity' in h
        for path in ('/api/ports-speed','/assets/port_speed81.js'):
            assert get(path)[0]==303
            assert get(path,session,'bad')[0]==403
            assert get(path,session)[0]==200
        status,h=get('/port-monitoring',session)
        assert b'/assets/port_speed81.js' in h
        assert b'href="/port-monitoring" aria-current="page"' in h
    finally:srv.shutdown();srv.server_close();thread.join()
"""
        r=subprocess.run([sys.executable,'-B','-c',program],cwd=P/'genius-auto-vpn-r5-admin',capture_output=True,text=True,timeout=20)
        self.assertEqual(r.returncode,0,r.stderr)
    def test_fast_counter_path_never_reads_conntrack(self):
        with patch.object(mon,'marker',return_value=True),patch.object(mon,'table_sample',side_effect=lambda v:mon.inspect_table(table(v),v)),patch.object(mon,'conn_counts',side_effect=AssertionError('blocking flow read')):
            cacheflows={6:(time.monotonic(),mon.zero()),7:(time.monotonic()-30,mon.zero())}
            d,c=mon.sample(flows=cacheflows)
            self.assertIsNotNone(d['versions']['6']['flows'])
            self.assertIsNone(d['versions']['7']['flows'])
            self.assertEqual(mon.INTERVAL,1)
            self.assertEqual(mon.FLOW_INTERVAL,10)
            d,_=mon.sample({v:(t-1,x) for v,(t,x) in c.items()},cacheflows)
            self.assertTrue(ui.speed_snapshot(d)['live'])
            self.assertEqual(d['versions']['7']['out_bps'],0)
            d['versions']['7']['counter_updated']-=10
            self.assertFalse(ui.speed_snapshot(d)['live'])
            self.assertEqual(ui.speed_snapshot(d)['up'],'—')
    def test_rate_handles_counter_reset_and_delayed_sample(self):
        with patch.object(mon,'marker',return_value=True),patch.object(mon,'table_sample',side_effect=lambda v:mon.inspect_table(table(v),v)):
            _,c=mon.sample(flows={})
            old={v:(t-10,x) for v,(t,x) in c.items()}
            d,_=mon.sample(old,{})
            self.assertIsNone(d['versions']['6']['out_bps'])
            old={v:(t-1,{k:dict(z,bytes=z['bytes']+1000) for k,z in x.items()}) for v,(t,x) in c.items()}
            d,_=mon.sample(old,{})
            self.assertIsNone(d['versions']['7']['back_bps'])
    def test_sample_output_bounds(self):
        with self.assertRaises(ValueError):mon.run_read([sys.executable,'-c','print("x"*1000)'],lambda x:None,limit=10)
        with self.assertRaises(ValueError):mon.run_read([sys.executable,'-c','import time;time.sleep(2)'],lambda x:None,timeout=.1)
if __name__=='__main__':unittest.main()
