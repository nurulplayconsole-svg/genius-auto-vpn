#!/usr/bin/env python3
"""Offline R81.25J target opt-in and recovery guards; never touch live state."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch
import contextlib
import sys
import activate81 as a
import restore_state as r

COUNTS={'v7_managed':4,'v6_active':2}

def summary(n):
    return {'port_policy_enabled':True,'port_synced':n,'port_review':0,'port_review_reasons':[]}

class TargetPortTests(unittest.TestCase):
    def test_exact_status(self):
        self.assertTrue(a.port_ready(summary(4),summary(2),COUNTS))
        for changes in ({'port_policy_enabled':False},{'port_synced':3},
                        {'port_synced':True},{'port_review':1},{'port_review_reasons':['REVIEW']}):
            self.assertFalse(a.port_ready(dict(summary(4),**changes),summary(2),COUNTS))
        self.assertFalse(a.port_ready({},summary(2),COUNTS))

    def test_empty_fleet(self):
        self.assertTrue(a.port_ready(summary(0),summary(0),{'v7_managed':0,'v6_active':0}))

    def test_exact_host_readback(self):
        fast=SimpleNamespace(lock=contextlib.nullcontext,rows=lambda v:[v],
                            split=lambda rows:(rows,[]),ownership=lambda *args,**kwargs:None)
        ports=SimpleNamespace(enabled=lambda:True,present=lambda v,rows:True,
                             elements=lambda v,f:list(range({7:4,6:2}[v])),
                             coverage=lambda v,items:dict(enumerate(items)))
        with patch.dict(sys.modules,{'fast77':fast,'port_host81':ports}):
            self.assertTrue(a.port_host_ready(COUNTS))
            ports.present=lambda v,rows:v==7
            self.assertFalse(a.port_host_ready(COUNTS))
            ports.present=lambda v,rows:True
            ports.elements=lambda v,f:[0]
            self.assertFalse(a.port_host_ready(COUNTS))
            ports.enabled=lambda:False
            self.assertFalse(a.port_host_ready(COUNTS))

    def test_restore_envelope(self):
        self.assertIsNone(r.port_journal({},7))
        for v in (6,7):
            obj={'schema':1,'version':v,'tag':'g8125-0123456789ab',
                 'phase':'ACTIVE','objects':[],'coverage':[],
                 'entries':{},'pending':None,'expanded':False}
            self.assertIs(r.port_journal({'port81':obj},v),obj)
            for change in ({'version':13},{'tag':'foreign'},{'phase':'BAD'},
                           {'pending':True},{'expanded':1},{'coverage':{}}):
                with self.assertRaises(r.snap.Review):
                    r.port_journal({'port81':dict(obj,**change)},v)
            self.assertIsNotNone(r.port_journal({'port81':dict(obj,phase='WITHDRAW',pending={})},v))

if __name__=='__main__':
    unittest.main()
