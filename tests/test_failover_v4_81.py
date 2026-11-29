import io, unittest
from types import SimpleNamespace
from unittest.mock import patch
import failover_runtime81 as fo
import source_failover_v4_independent81 as v4
from test_failover_v2_81 import journal,row
from source_failover_cleanup_exact81 import encode
class Socket:
    def __init__(self,sentences):
        self.b=io.BytesIO(b''.join(b''.join(encode(len(w.encode()))+w.encode() for w in sentence)+b'\0' for sentence in sentences))
        self.writes=[]
    def settimeout(self,_):pass
    def sendall(self,b):self.writes.append(b)
    def recv(self,n):return self.b.read(n)
class TestV4(unittest.TestCase):
    def test_read_trap_retries_after_done(self):
        s=Socket([['!trap','=message=busy'],['!done'],['!done']])
        with patch.object(fo.time,'sleep'):
            self.assertEqual(fo.wide_exchange(s,fo.conn_words('tcp'),fo.time.monotonic()+20,SimpleNamespace(encode_len=encode)),[])
        self.assertEqual(len(s.writes),2)
    def test_remove_trap_not_retried(self):
        s=Socket([['!trap','=message=no such item'],['!done']])
        with self.assertRaises(fo.QueryTrap) as c:
            fo.wide_exchange(s,[fo.CONN+'remove','=.id=*AA'],fo.time.monotonic()+20,SimpleNamespace(encode_len=encode))
        self.assertEqual(c.exception.kind,'ITEM_ABSENT')
        self.assertEqual(len(s.writes),1)
    def test_permission_trap_not_retried(self):
        s=Socket([['!trap','=message=not enough permissions'],['!done']])
        with self.assertRaises(fo.QueryTrap):
            fo.wide_exchange(s,fo.conn_words('udp'),fo.time.monotonic()+20,SimpleNamespace(encode_len=encode))
        self.assertEqual(len(s.writes),1)
    def test_selection_scope_stays_exact(self):
        match=fo.selection(journal()['failover81'])
        self.assertTrue(match(row()))
        self.assertFalse(match(row(s='10.200.0.1:1111')))
        self.assertFalse(match(row(d='9.9.9.9:5222')))
    def test_timeout_does_not_withdraw_proven_peer(self):
        data={'10.253.246.2':{'verified':False},'10.253.247.3':{'verified':True}}
        with patch.object(v4,'read_reports',return_value=data),patch.object(v4.old,'read',return_value=(v4.v3.MARK_BYTES,None)),patch.object(v4.v3,'snapshot',side_effect=ValueError('PENDING')),patch.object(v4.old,'status',return_value={}),patch.object(v4,'emit') as e,patch.object(v4.os,'replace') as r:
            v4.watch(1,0)
            r.assert_not_called()
            e.assert_any_call('ACTIVE_PROVEN',['10.253.247.3'])
if __name__=='__main__':unittest.main()
