"""R81 private off-host snapshots. Publishes only an authenticated encrypted envelope.
A storage readback is required; a Pub/Sub message ID alone is not a backup.
No live restoration is implemented here.
"""
import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import recovery_snapshot as snapshot

TOPIC='genius-r81-backup'
LOCATION='asia-southeast1'
PREFIX='snapshots/'
CONFIG='backup-config.json'
MAX_MESSAGE=6*1024*1024
MAX_OBJECT=16*1024*1024
METADATA='http://169.254.169.254/computeMetadata/v1/'
PROJECT=NUMBER=BUCKET=KEY=RECOVERY_SA=OLD_SA=GCS=PUB=KMS=None


def configure(project,number):
    global PROJECT,NUMBER,BUCKET,KEY,RECOVERY_SA,OLD_SA,GCS,PUB,KMS
    need(re.fullmatch('[a-z][a-z0-9-]{4,28}[a-z0-9]',project)
         and re.fullmatch('[0-9]{6,20}',number),'PROJECT_FORMAT')
    PROJECT,NUMBER=project,number
    BUCKET='genius-r81-recovery-'+NUMBER
    KEY='projects/'+PROJECT+'/locations/'+LOCATION+'/keyRings/genius-r81/cryptoKeys/recovery/cryptoKeyVersions/1'
    RECOVERY_SA='genius-r81-recovery@'+PROJECT+'.iam.gserviceaccount.com'
    OLD_SA=NUMBER+'-compute@developer.gserviceaccount.com'
    GCS='https://storage.googleapis.com/storage/v1/b/'+BUCKET+'/o'
    PUB='https://pubsub.googleapis.com/v1/projects/'+PROJECT+'/topics/'+TOPIC+':publish'
    KMS='https://cloudkms.googleapis.com/v1/'+KEY+':asymmetricDecrypt'



class Review(Exception):
    pass


def need(ok,reason):
    if not ok:raise Review(reason)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None


OPENER=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())


def compact(doc):
    return json.dumps(doc,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')


def fetch(url,headers=None,body=None,limit=MAX_OBJECT):
    try:
        with OPENER.open(urllib.request.Request(url,data=body,headers=headers or {}),timeout=15) as response:
            need(response.status==200,'HTTP_STATUS')
            if url.startswith(METADATA):
                need(response.headers.get('Metadata-Flavor')=='Google','METADATA_RESPONSE')
            data=response.read(limit+1)
    except urllib.error.HTTPError as e:
        raise Review('HTTP_'+str(e.code)) from None
    need(len(data)<=limit,'HTTP_LIMIT')
    return data


def metadata(path):
    need(path in ('project/project-id','project/numeric-project-id','instance/id','instance/service-accounts/default/email',
                  'instance/service-accounts/default/token'),'METADATA_PATH')
    return fetch(METADATA+path,{'Metadata-Flavor':'Google'},limit=16384)


def token():
    t=json.loads(metadata('instance/service-accounts/default/token')).get('access_token')
    need(isinstance(t,str) and re.fullmatch(r'[A-Za-z0-9._~+/=-]{20,8192}',t),'TOKEN_SHAPE')
    return t


def identity():
    p=metadata('project/project-id').decode().strip()
    number=metadata('project/numeric-project-id').decode().strip()
    configure(p,number)
    i=metadata('instance/id').decode().strip()
    a=metadata('instance/service-accounts/default/email').decode().strip()
    need(re.fullmatch('[0-9]{1,24}',i),'VM_IDENTITY')
    return i,a


class Client:
    def __init__(self,token_provider=token):
        self.token_provider=token_provider
    def request(self,url,body=None,limit=MAX_OBJECT):
        need(url==PUB or url==KMS or url.startswith(GCS+'?') or url.startswith(GCS+'/'),
             'API_URL')
        h={'Authorization':'Bearer '+self.token_provider()}
        if body is not None:h['Content-Type']='application/json'
        return fetch(url,h,compact(body) if body is not None else None,limit)
    def object(self,name,generation=None,limit=MAX_OBJECT):
        need(name==CONFIG or valid_object(name),'OBJECT_NAME')
        q={'alt':'media'}
        if generation is not None:
            need(re.fullmatch('[0-9]+',str(generation)),'GENERATION');q['generation']=str(generation)
        return self.request(GCS+'/'+urllib.parse.quote(name,safe='')+'?'+urllib.parse.urlencode(q),limit=limit)
    def config(self):
        return validate_config(json.loads(self.object(CONFIG,limit=16384)))
    def list(self,start=None):
        q={'prefix':PREFIX,'maxResults':1000,'fields':'items(name,generation,size,timeCreated),nextPageToken'}
        if start:q['startOffset']=start
        rows=[]
        for _ in range(200):
            doc=json.loads(self.request(GCS+'?'+urllib.parse.urlencode(q),limit=512*1024))
            for row in doc.get('items',[]):
                need(valid_object(row.get('name')) and re.fullmatch('[0-9]+',str(row.get('generation','')))
                     and re.fullmatch('[0-9]+',str(row.get('size',''))),'OBJECT_LIST_SHAPE')
                rows.append(row)
            page=doc.get('nextPageToken')
            if not page:return rows
            q['pageToken']=page
        raise Review('OBJECT_LIST_LIMIT')
    def publish(self,raw):
        need(len(raw)<=MAX_MESSAGE,'PUBLISH_LIMIT')
        result=json.loads(self.request(PUB,{'messages':[{'data':base64.b64encode(raw).decode()}]},limit=16384))
        ids=result.get('messageIds')
        need(isinstance(ids,list) and len(ids)==1 and isinstance(ids[0],str) and ids[0],'PUBSUB_ACK')
    def unwrap(self,wrapped):
        need(len(wrapped)==384,'WRAPPED_KEY_LENGTH')
        doc=json.loads(self.request(KMS,{'ciphertext':base64.b64encode(wrapped).decode(),
                       'ciphertextCrc32c':str(crc32c(wrapped))},limit=16384))
        need(doc.get('verifiedCiphertextCrc32c') is True,'KMS_CIPHERTEXT_INTEGRITY')
        raw=base64.b64decode(doc['plaintext'],validate=True)
        need(len(raw)==32 and int(doc['plaintextCrc32c'])==crc32c(raw),'KMS_PLAINTEXT_INTEGRITY')
        return raw


def crc32c(raw):
    crc=0xffffffff
    for byte in raw:
        crc^=byte
        for _ in range(8):
            crc=(crc>>1)^((0x82f63b78) if crc&1 else 0)
    return crc^0xffffffff


def valid_object(name):
    return isinstance(name,str) and bool(re.fullmatch(r'snapshots/[A-Za-z0-9_:+.-]{1,220}\.jsonl',name))


def validate_config(d):
    need(isinstance(d,dict) and set(d)=={'schema','project','source_instance','source_service_account',
                                           'key_version','public_key_pem'} and d['schema']==1,'CONFIG_SCHEMA')
    need(d['project']==PROJECT and d['key_version']==KEY and d['source_service_account']==OLD_SA
         and isinstance(d['source_instance'],str) and re.fullmatch('[0-9]{1,24}',d['source_instance']),'CONFIG_IDENTITY')
    key=serialization.load_pem_public_key(d['public_key_pem'].encode())
    need(isinstance(key,rsa.RSAPublicKey) and key.key_size==3072,'CONFIG_KEY')
    return d,key


def build_message(files,config,key,now=None):
    now=int(time.time()) if now is None else now
    wrapped=snapshot.encrypt(files,key)
    doc={'schema':1,'id':uuid.uuid4().hex,'captured_at':now,'source_instance':config['source_instance'],
         'key_version':KEY,'payload':wrapped}
    raw=compact(doc)
    return raw


def parse_message(raw,config):
    need(len(raw)<=MAX_MESSAGE,'MESSAGE_LIMIT')
    d=json.loads(raw)
    need(isinstance(d,dict) and set(d)=={'schema','id','captured_at','source_instance','key_version','payload'}
         and d['schema']==1 and d['key_version']==KEY and d['source_instance']==config['source_instance']
         and isinstance(d['id'],str) and re.fullmatch('[a-f0-9]{32}',d['id'])
         and type(d['captured_at']) is int and 1700000000<=d['captured_at']<=int(time.time())+300,'MESSAGE_SCHEMA')
    return d


def since_name(ts):
    return PREFIX+dt.datetime.fromtimestamp(ts,dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S')


def readback(client,raw,started,wait_seconds=180,log=print):
    end=time.monotonic()+wait_seconds
    checked=set()
    while True:
        for row in client.list(start=since_name(started-600)):
            key=(row['name'],str(row['generation']))
            if key in checked:continue
            checked.add(key)
            need(int(row['size'])<=MAX_OBJECT,'OBJECT_SIZE')
            stored=client.object(*key)
            if any(line==raw for line in stored.splitlines()):
                log('R81_OFFHOST_STORAGE_READBACK=PASS')
                return row
        if time.monotonic()>=end:raise Review('STORAGE_READBACK_TIMEOUT')
        log('R81_OFFHOST_WAITING_FOR_STORAGE')
        time.sleep(min(10,max(0,end-time.monotonic())))


def publish_once(client=None,vm=None,capture=None):
    client=Client() if client is None else client
    vm=identity() if vm is None else vm
    config,key=client.config()
    need(vm==(config['source_instance'],config['source_service_account']),'PUBLISHER_VM_MISMATCH')
    capture=snapshot.capture_retry if capture is None else capture
    files,counts=capture()
    started=int(time.time())
    raw=build_message(files,config,key,started)
    client.publish(raw)
    print('R81_PUBSUB_ACK=PASS',flush=True)
    readback(client,raw,started,log=lambda s:print(s,flush=True))
    print('R81_OFFHOST_COUNTS='+json.dumps(counts,separators=(',',':')),flush=True)
    print('R81_OFFHOST_ENVELOPE_BYTES='+str(len(raw)),flush=True)
    print('RESULT=R81_OFFHOST_BACKUP_PERSISTED',flush=True)


def latest(client,config):
    rows=client.list()
    need(rows,'NO_BACKUP_OBJECT')
    # Object timestamps are service-generated; inspect the latest window for delayed
    # delivery and duplicate messages. Never silently ignore a malformed newest object.
    rows.sort(key=lambda row:row['name'],reverse=True)
    candidates=[]
    for row in rows[:20]:
        need(int(row['size'])<=MAX_OBJECT,'OBJECT_SIZE')
        raw=client.object(row['name'],row['generation'])
        need(raw.strip(),'EMPTY_OBJECT')
        for line in raw.splitlines():
            if line.strip():candidates.append(parse_message(line,config))
        if len(candidates)>200:raise Review('RECOVERY_BATCH_LIMIT')
    need(candidates,'NO_BACKUP_MESSAGE')
    return max(candidates,key=lambda d:(d['captured_at'],d['id']))


def check_restore(client=None,vm=None):
    client=Client() if client is None else client
    vm=identity() if vm is None else vm
    need(vm[1]==RECOVERY_SA,'RECOVERY_VM_IDENTITY')
    config,_=client.config()
    d=latest(client,config)
    files=snapshot.decrypt(d['payload'],client.unwrap)
    _,counts=snapshot.validate(files)
    print('R81_RESTORE_COUNTS='+json.dumps(counts,separators=(',',':')))
    print('R81_BACKUP_AGE_SECONDS='+str(max(0,int(time.time())-d['captured_at'])))
    print('RESULT=R81_CLOUD_DECRYPT_REHEARSAL_PASS')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument('--publish',action='store_true')
    g.add_argument('--restore-check',action='store_true')
    a=p.parse_args()
    os.umask(0o077)
    need(os.geteuid()==0,'ROOT_REQUIRED')
    if a.publish:publish_once()
    else:check_restore()


if __name__=='__main__':
    try:main()
    except Exception as e:
        reason=str(e) if isinstance(e,(Review,snapshot.Review)) else type(e).__name__
        print('R81_CLOUD_BACKUP_REVIEW='+reason,flush=True)
        sys.exit(1)
