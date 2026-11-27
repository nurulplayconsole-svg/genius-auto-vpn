"""Private fsynced write-intent journal for one offline-tested lease controller.
An interrupted rotation blocks subsequent rotations; never infer success.
The timed lists expire without operator/API access. No live adaptation here.
"""
from durable_router_stage import Store
from router_lease import Controller
from reconcile import ReviewRequired
from copy import deepcopy
import re

class LeaseJournal:
    def __init__(self,d):self.store=Store(d)
    def initialize(self,binding,generation,tag,state):
        if not re.fullmatch(r'[0-9a-f]{64}',binding) or not re.fullmatch(r'[0-9a-f]{64}',generation) or tag!='g47-'+binding[:16]:raise ReviewRequired('LEASE_BINDING')
        # Caller must obtain initialized exact owned rule/list state from a
        # separately verified production activation; no auto-adoption.
        with self.store.lock():
            if self.store.load() is not None:raise ReviewRequired('LEASE_JOURNAL_EXISTS')
            self.store.save({'schema':1,'binding':binding,'generation':generation,'tag':tag,'state':'READY','lease':deepcopy(state),'events':[]})
    def rotate(self,binding,generation,desired,read_rules,read_list,call):
        with self.store.lock():
            j=self.store.load()
            if not j or (j.get('binding'),j.get('generation'))!=(binding,generation) or j.get('state')!='READY':raise ReviewRequired('LEASE_JOURNAL_REVIEW')
            j['state']='PENDING';j['events']=[];self.store.save(j)
            def record(event,details):
                j['events'].append({'event':event,'details':deepcopy(details)})
                self.store.save(j)
            try:
                Controller(j['tag'],read_rules,read_list,call,record,j['lease']).rotate(desired)
            except Exception:
                j['state']='REVIEW';self.store.save(j);raise
            j['state']='READY';self.store.save(j)
            return True
