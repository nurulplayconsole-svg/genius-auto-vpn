import json,sys,unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'payload/opt/genius-auto-vpn-r5-admin'),str(ROOT/'payload/opt/genius-r81-port-monitor')]
import port_monitor81 as mon
import audit_dynamic_port_traffic81 as a
class LiveEvidence(unittest.TestCase):
    def line(self,v=7,proto='udp',p=12345,flags='[ASSURED]',accounting=''):
        return f'ipv4 2 {proto} {17 if proto=="udp" else 6} 119 src=10.253.{246 if v==7 else 247}.2 dst=8.8.8.8 sport=32100 dport={p} {accounting} src=8.8.8.8 dst=1.1.1.1 sport={p} dport=32100 {accounting} {flags} mark={int(mon.MARKS[v],16)} use=1'
    def obs(self,line,v=7,ports=(12345,3478),extra=(12345,),ready=None):
        return a.observation(line,v,ports,extra,ready or {f'10.253.{246 if v==7 else 247}.2':'iface'},mon,b'test')
    def test_positive_both_versions_and_protocols(self):
        for v in (6,7):
            for proto in ('tcp','udp'):
                pair,ident,confirmed=self.obs(self.line(v,proto),v)
                self.assertEqual(pair,('12345',proto));self.assertEqual(len(ident),32);self.assertTrue(confirmed)
    def test_unreplied_or_no_assurance(self):
        for flags in ('[UNREPLIED]',''):
            self.assertFalse(self.obs(self.line(flags=flags))[2])
        self.assertTrue(self.obs(self.line(flags='',accounting='packets=3 bytes=9'))[2])
        self.assertFalse(self.obs(self.line(flags='[UNREPLIED]',accounting='packets=3 bytes=9'))[2])
    def test_only_extra_and_currently_leased(self):
        self.assertIsNone(self.obs(self.line(p=3478)))
        self.assertIsNone(self.obs(self.line(),ready={'10.253.246.9':'iface'}))
        with self.assertRaises(ValueError):self.obs(self.line().replace('mark='+str(int(mon.MARKS[7],16)),'mark=0'))
    def test_new_flows_and_no_repeat(self):
        first,seen,new={},{},{};pair=('12345','tcp');x=b'x';y=b'y'
        a.merge_observations(first,seen,new,{pair:{x:False}},True)
        for _ in range(2):a.merge_observations(first,seen,new,{pair:{x:True,y:True}},False)
        self.assertEqual(len(seen[pair]),2);self.assertEqual(len(new[pair]),1)
if __name__=='__main__':unittest.main()
