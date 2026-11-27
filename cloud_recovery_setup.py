#!/usr/bin/env python3
"""One-time owner-authorized R81 cloud setup, run in Google Cloud Shell.
Creates only named dedicated resources, never deletes data or changes VM/DNS.
No service-account key, credential or phone is printed.
"""
import argparse
import getpass
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

TOPIC='genius-r81-backup'
SUB='genius-r81-backup-storage'
LOCATION='asia-southeast1'
RING='genius-r81'
KEY='recovery'
SA_ID='genius-r81-recovery'
LABEL='genius-r81-recovery'
PUBSUB_SCOPE='https://www.googleapis.com/auth/pubsub'
CLOUD_SCOPE='https://www.googleapis.com/auth/cloud-platform'
PROJECT=NUMBER=IP=BUCKET=SA=SOURCE=AGENT=KMSBASE=GCS=PS=KEYVERSION=None


def configure(project,number,source_ip):
    global PROJECT,NUMBER,IP,BUCKET,SA,SOURCE,AGENT,KMSBASE,GCS,PS,KEYVERSION
    need(re.fullmatch('[a-z][a-z0-9-]{4,28}[a-z0-9]',project)
         and re.fullmatch('[0-9]{6,20}',number),'PROJECT_FORMAT')
    PROJECT,NUMBER,IP=project,number,str(ipaddress.IPv4Address(source_ip))
    BUCKET='genius-r81-recovery-'+NUMBER
    SA=SA_ID+'@'+PROJECT+'.iam.gserviceaccount.com'
    SOURCE=NUMBER+'-compute@developer.gserviceaccount.com'
    AGENT='service-'+NUMBER+'@gcp-sa-pubsub.iam.gserviceaccount.com'
    KMSBASE='https://cloudkms.googleapis.com/v1/projects/'+PROJECT+'/locations/'+LOCATION+'/keyRings/'+RING
    GCS='https://storage.googleapis.com/storage/v1/b/'+BUCKET
    PS='https://pubsub.googleapis.com/v1/projects/'+PROJECT
    KEYVERSION=KMSBASE.split('/v1/')[1]+'/cryptoKeys/'+KEY+'/cryptoKeyVersions/1'



class Review(Exception):pass


def need(ok,reason):
    if not ok:raise Review(reason)


def cli(*args,label=None):
    if label:print('R81_CLOUD_STEP='+label,flush=True)
    p=subprocess.run(['gcloud',*args,'--project='+PROJECT,'--quiet'],
                     capture_output=True,timeout=240)
    if p.returncode:
        # Do not print commands' raw stderr, since local gcloud provides identity.
        # Common status codes are enough for the caller to distinguish IAM conflicts.
        msg=p.stderr.decode(errors='replace')
        flags=[x for x in ('PERMISSION_DENIED','ALREADY_EXISTS','NOT_FOUND','UNAUTHENTICATED','INVALID_ARGUMENT',
                            'FAILED_PRECONDITION','RESOURCE_EXHAUSTED') if x in msg]
        raise Review('GCLOUD_'+(label or 'READ')+('_'+flags[0] if flags else '_FAILED'))
    return p.stdout


def jcli(*args):
    return json.loads(cli(*args,'--format=json'))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None


OPENER=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())


def get(url,optional=False,raw=False):
    access=cli('auth','print-access-token').decode().strip()
    need(re.fullmatch(r'[A-Za-z0-9._~+/=-]{20,8192}',access),'TOKEN_SHAPE')
    try:
        with OPENER.open(urllib.request.Request(url,headers={'Authorization':'Bearer '+access}),timeout=20) as f:
            data=f.read(1024*1024+1)
    except urllib.error.HTTPError as e:
        if optional and e.code==404:return None
        raise Review('CLOUD_READ_HTTP_'+str(e.code)) from None
    need(len(data)<=1024*1024,'CLOUD_RESPONSE_LIMIT')
    return data if raw else json.loads(data)


def source_instance(rows):
    candidates=[]
    for r in rows:
        ips=[a.get('natIP') for nic in r.get('networkInterfaces',[]) for a in nic.get('accessConfigs',[])]
        if IP in ips:candidates.append(r)
    need(len(candidates)==1,'SOURCE_VM_NOT_UNIQUE')
    r=candidates[0];accounts=r.get('serviceAccounts',[])
    need(r.get('status')=='RUNNING' and len(accounts)==1 and accounts[0].get('email')==SOURCE
         and bool(set(accounts[0].get('scopes',[]))&{PUBSUB_SCOPE,CLOUD_SCOPE}),
         'SOURCE_VM_IDENTITY_OR_SCOPE')
    i=str(r.get('id',''))
    need(re.fullmatch('[0-9]{1,24}',i),'SOURCE_INSTANCE_ID')
    return i


def bucket_ok(d):
    iam=d.get('iamConfiguration',{})
    need(str(d.get('projectNumber'))==NUMBER and d.get('name')==BUCKET and d.get('location','').lower()==LOCATION
         and d.get('labels',{}).get('purpose')==LABEL and iam.get('publicAccessPrevention')=='enforced'
         and iam.get('uniformBucketLevelAccess',{}).get('enabled') is True
         and not d.get('lifecycle',{}).get('rule') and not d.get('billing',{}).get('requesterPays'),
         'BUCKET_EXISTING_DRIFT')


def topic_ok(d):
    need(d.get('name')=='projects/'+PROJECT+'/topics/'+TOPIC and d.get('labels',{}).get('purpose')==LABEL,
         'TOPIC_EXISTING_DRIFT')


def subscription_ok(d):
    c=d.get('cloudStorageConfig',{})
    need(d.get('name')=='projects/'+PROJECT+'/subscriptions/'+SUB and
         d.get('topic')=='projects/'+PROJECT+'/topics/'+TOPIC and
         d.get('labels',{}).get('purpose')==LABEL and c.get('bucket')==BUCKET and
         c.get('filenamePrefix')=='snapshots/' and c.get('filenameSuffix')=='.jsonl'
         and c.get('maxDuration')=='60s' and 'textConfig' in c
         and int(c.get('maxBytes','0')) in (8000000,8388608)
         and c.get('serviceAccountEmail','') in ('',AGENT)
         and 'expirationPolicy' in d and not d['expirationPolicy'].get('ttl'),'SUBSCRIPTION_EXISTING_DRIFT')


def ensure(url,create,check):
    doc=get(url,optional=True)
    if doc is None:
        create()
        for _ in range(12):
            doc=get(url,optional=True)
            if doc is not None:break
            time.sleep(3)
    need(doc is not None,'RESOURCE_NOT_VISIBLE')
    check(doc)
    return doc


def binding(args,member,role):
    condition=() if args[:2]==('pubsub','topics') else ('--condition=None',)
    cli(*args,'--member=serviceAccount:'+member,'--role='+role,*condition,
        label='IAM_'+role.split('/')[-1])


def object_url(n):
    return GCS+'/o/'+urllib.parse.quote(n,safe='')+'?alt=media'


def write_new_json(name,doc):
    with tempfile.TemporaryDirectory(prefix='r81-cloud-') as d:
        p=Path(d)/'object.json';p.write_text(json.dumps(doc,separators=(',',':')))
        p.chmod(0o600)
        cli('storage','cp',str(p),'gs://'+BUCKET+'/'+name,'--if-generation-match=0',
            '--content-type=application/json',label='CREATE_PRIVATE_CONFIG')
    need(get(object_url(name))==doc,'CONFIG_READBACK')


def setup():
    os.umask(0o077)
    project=jcli('projects','describe',PROJECT)
    need(project.get('projectId')==PROJECT and str(project.get('projectNumber'))==NUMBER
         and project.get('lifecycleState','ACTIVE')=='ACTIVE','PROJECT_IDENTITY')
    instance=source_instance(jcli('compute','instances','list'))
    print('R81_SOURCE_VM_MATCH=PASS')
    print('Create dedicated private Cloud Storage, Pub/Sub and software KMS resources.')
    print('Cloud usage can incur charges. No instance, firewall or DNS changes.')
    need(input('Type YES to provision: ').strip()=='YES','OWNER_CANCELLED')
    cli('services','enable','cloudkms.googleapis.com','pubsub.googleapis.com',
        'storage.googleapis.com','iam.googleapis.com',label='ENABLE_APIS')
    cli('beta','services','identity','create','--service=pubsub.googleapis.com',label='PUBSUB_SERVICE_IDENTITY')
    ensure(GCS,lambda:cli('storage','buckets','create','gs://'+BUCKET,'--location='+LOCATION,
                         '--uniform-bucket-level-access','--public-access-prevention',
                         '--labels=purpose='+LABEL,label='PRIVATE_BUCKET'),bucket_ok)
    ring_name=KMSBASE.split('/v1/')[1]
    ensure(KMSBASE,lambda:cli('kms','keyrings','create',RING,'--location='+LOCATION,
                             label='KMS_KEYRING'),
           lambda x:need(x.get('name')==ring_name,'KEYRING_DRIFT'))
    key_url=KMSBASE+'/cryptoKeys/'+KEY
    def key_ok(x):
        v=x.get('versionTemplate',{})
        need(x.get('name')==ring_name+'/cryptoKeys/'+KEY and x.get('purpose')=='ASYMMETRIC_DECRYPT'
             and v.get('algorithm')=='RSA_DECRYPT_OAEP_3072_SHA256'
             and v.get('protectionLevel')=='SOFTWARE','KMS_KEY_DRIFT')
    ensure(key_url,lambda:cli('kms','keys','create',KEY,'--keyring='+RING,'--location='+LOCATION,
                              '--purpose=asymmetric-encryption','--default-algorithm=rsa-decrypt-oaep-3072-sha256',
                              label='KMS_RECOVERY_KEY'),key_ok)
    version=get(key_url+'/cryptoKeyVersions/1')
    need(version.get('name')==KEYVERSION and version.get('state')=='ENABLED'
         and version.get('algorithm')=='RSA_DECRYPT_OAEP_3072_SHA256','KMS_VERSION')
    pem=cli('kms','keys','versions','get-public-key','1','--key='+KEY,'--keyring='+RING,
            '--location='+LOCATION).decode().strip()+'\n'
    need(pem.startswith('-----BEGIN PUBLIC KEY-----\n') and pem.endswith('-----END PUBLIC KEY-----\n')
         and len(pem)<4096,'KMS_PUBLIC_KEY')
    sa_url='https://iam.googleapis.com/v1/projects/'+PROJECT+'/serviceAccounts/'+SA
    ensure(sa_url,lambda:cli('iam','service-accounts','create',SA_ID,'--display-name=GENIUS R81 Recovery',
                             label='RECOVERY_IDENTITY'),
           lambda x:need(x.get('email')==SA and not x.get('disabled'),'RECOVERY_SA_DRIFT'))
    ensure(PS+'/topics/'+TOPIC,lambda:cli('pubsub','topics','create',TOPIC,'--labels=purpose='+LABEL,
                                        label='BACKUP_TOPIC'),topic_ok)
    bucket_bind=('storage','buckets','add-iam-policy-binding','gs://'+BUCKET)
    binding(bucket_bind,AGENT,'roles/storage.objectCreator')
    binding(bucket_bind,AGENT,'roles/storage.legacyBucketReader')
    binding(bucket_bind,SOURCE,'roles/storage.objectViewer')
    binding(bucket_bind,SA,'roles/storage.objectViewer')
    binding(('pubsub','topics','add-iam-policy-binding',TOPIC),SOURCE,'roles/pubsub.publisher')
    binding(('kms','keys','add-iam-policy-binding',KEY,'--keyring='+RING,'--location='+LOCATION),
            SA,'roles/cloudkms.cryptoKeyDecrypter')
    def subscription_create():
        # Allow bucket IAM propagation before asking Pub/Sub to verify the bucket.
        time.sleep(15)
        cli('pubsub','subscriptions','create',SUB,'--topic='+TOPIC,'--cloud-storage-bucket='+BUCKET,
            '--cloud-storage-file-prefix=snapshots/','--cloud-storage-file-suffix=.jsonl',
            '--cloud-storage-max-duration=1m','--cloud-storage-max-bytes=8388608',
            '--cloud-storage-output-format=text','--expiration-period=never',
            '--message-retention-duration=7d','--labels=purpose='+LABEL,label='STORAGE_SUBSCRIPTION')
    ensure(PS+'/subscriptions/'+SUB,subscription_create,subscription_ok)
    topic_subs=get(PS+'/topics/'+TOPIC+'/subscriptions')
    need(set(topic_subs.get('subscriptions',[]))=={'projects/'+PROJECT+'/subscriptions/'+SUB}
         and not topic_subs.get('nextPageToken'),'UNEXPECTED_SUBSCRIPTIONS')
    config={'schema':1,'project':PROJECT,'source_instance':instance,'source_service_account':SOURCE,
            'key_version':KEYVERSION,'public_key_pem':pem}
    old=get(object_url('backup-config.json'),optional=True)
    if old is None:write_new_json('backup-config.json',config)
    else:need(old==config,'CONFIG_EXISTING_DRIFT')
    settings=get(object_url('installer-settings.json'),optional=True)
    if settings is None:
        number=getpass.getpass('Your Qatar mobile number (8 digits, not OTP): ').strip()
        need(re.fullmatch('[0-9]{8}',number),'PHONE_FORMAT')
        settings={'schema':1,'owner_phone':number,'collector_url':'https://cdn.geniusapps.store/collector/history.json'}
        write_new_json('installer-settings.json',settings)
    else:
        need(set(settings)=={'schema','owner_phone','collector_url'} and settings['schema']==1
             and isinstance(settings['owner_phone'],str) and re.fullmatch('[0-9]{8}',settings['owner_phone'])
             and settings['collector_url']=='https://cdn.geniusapps.store/collector/history.json','INSTALL_SETTINGS_DRIFT')
    print('R81_PRIVATE_BUCKET=PASS')
    print('R81_RECOVERY_KEY_VERSION=1')
    print('R81_SOURCE_AND_RECOVERY_IDENTITIES=PASS')
    print('R81_STORAGE_SUBSCRIPTION=PASS')
    print('R81_PRIVATE_INSTALL_SETTINGS=PASS')
    print('R81_ACTUAL_BACKUP=WAITING_FOR_SOURCE')
    print('RESULT=R81_CLOUD_RECOVERY_PROVISIONED')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--project',required=True)
    p.add_argument('--project-number',required=True)
    p.add_argument('--source-ip',required=True)
    args=p.parse_args()
    try:
        configure(args.project,args.project_number,args.source_ip)
        setup()
    except Exception as e:
        print('R81_CLOUD_SETUP_REVIEW='+ (str(e) if isinstance(e,Review) else type(e).__name__))
        raise SystemExit(1) from None
