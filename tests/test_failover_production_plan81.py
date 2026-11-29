import unittest,hashlib,json
from failover_production_plan81 import decision,port_set,canonical,owned_journal

class TestFailoverSafety(unittest.TestCase):
    def test_sender_failure_is_not_tunnel_failure(self):
        self.assertEqual(decision(reverse_heartbeat="DOWN",local_tunnel="UP",controller_proven=True,misses=3),"VPN_ONLY")
    def test_unknown_is_fail_closed(self):
        self.assertEqual(decision(reverse_heartbeat="DOWN",local_tunnel="UNKNOWN",controller_proven=True,misses=8),"BLOCK_WAN")
    def test_both_down_and_proven(self):
        kw=dict(reverse_heartbeat="DOWN",local_tunnel="DOWN",controller_proven=True,misses=3)
        self.assertEqual(decision(**kw),"WAN_LEASE")
        self.assertEqual(decision(**dict(kw,controller_proven=False)),"BLOCK_WAN")
        self.assertEqual(decision(**dict(kw,misses=2)),"BLOCK_WAN")
        self.assertEqual(decision(**dict(kw,reverse_heartbeat="UP")),"VPN_ONLY")
    def test_port_chunk_and_collapse(self):
        self.assertEqual(port_set("80,443,5222-5223"),{80,443,5222,5223})
        self.assertEqual(canonical(["8.8.8.8/32","8.8.8.9/32"]),["8.8.8.8/31"])
        with self.assertRaises(ValueError):canonical(["0.0.0.0/0"])
    def test_journal_compiler_both_versions(self):
        for v in (6,7):
            tag="g47-0123456789abcdef" if v==7 else "g71-0123456789ab"
            prefix=[{"chain":"prerouting","action":"mark-connection" if v==7 else "mark-routing",
                     "in-interface":"LAN-ZONE","src-address":"10.100.0.0/16",
                     "dst-address-type":"!local","protocol":proto} for proto in ("tcp","udp")]
            route={"dst-address":"8.8.8.0/24"}
            port="g8125-0123456789ab"
            j={"pending":None,"tag":tag,"port81":{"phase":"ACTIVE","version":v,"tag":port,"pending":None,
                "coverage":["8.0.0.0/8"],
                "objects":[{"kind":"MANGLE","fields":dict(f,action="mark-connection",
                **{"dst-port":"5222,5223","dst-address-list":port+"-admit"}),"row":{"disabled":"false"}} for f in prefix]}}
            if v==7:
                j.update(state="OWNED",binding="a"*64,generation="b"*64,ip="10.253.246.2",
                         objects=[{"kind":"MANGLE","fields":f} for f in prefix]+[{"kind":"ROUTE","fields":route}])
                identity=j["binding"]+":"+j["generation"];peer=j["ip"]
            else:
                j.update(binding=[2,"router","api","router","board"],
                    objects={str(i):{"path":"/ip/firewall/mangle/","row":f} for i,f in enumerate(prefix)})
                j["objects"]["route"]={"path":"/ip/route/","row":route}
                identity=hashlib.sha256(json.dumps(j["binding"],sort_keys=True).encode()).hexdigest();peer="10.253.247.2"
            p=owned_journal(j,v,identity,peer,["8.8.8.0/24"],[5222,5223])
            self.assertEqual(p["activation"],"BLOCKED_UNTIL_PRODUCTION_PROOFS")
            self.assertEqual(p["configured_ports"],[5222,5223])
            self.assertTrue(all(f.get("disabled")=="true" for k,f in p["resources"] if k=="MANGLE"))
            self.assertTrue(p["required_proofs"])
            with self.assertRaises(ValueError):
                owned_journal(j,v,identity,peer,["8.8.8.0/24"],[5222,5223,5228])
if __name__=="__main__":unittest.main()
