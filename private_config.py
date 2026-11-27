"""Private configuration for local, non-OTP installer confirmation.

No credentials are embedded. GCE access requires a VM service account with
read access only to the particular private object. Non-GCE use needs a locally
provisioned root-owned configuration file. No phone-based access to secrets.
"""
import json
import os
from pathlib import Path
import re
import stat
import urllib.request
import urllib.parse

from install_gate import valid_identity_config

MAX=16384
DEFAULT_COLLECTOR_URL="https://cdn.geniusapps.store/collector/history.json"
METADATA="http://169.254.169.254/computeMetadata/v1/"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*_args,**_kwargs):
        return None


OPENER=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())


def bounded(url,headers=None,limit=MAX):
    with OPENER.open(urllib.request.Request(url,headers=headers or {}),timeout=10) as r:
        if r.status!=200:raise ValueError("PRIVATE_CONFIG_HTTP")
        if url.startswith(METADATA) and r.headers.get("Metadata-Flavor")!="Google":
            raise ValueError("METADATA_RESPONSE")
        raw=r.read(limit+1)
        if len(raw)>limit:raise ValueError("PRIVATE_CONFIG_LIMIT")
        return raw


def metadata(relative,limit=MAX):
    if relative not in ("instance/service-accounts/default/token",
                         "instance/network-interfaces/0/access-configs/0/external-ip",
                         "project/project-id","instance/id"):
        raise ValueError("METADATA_PATH")
    return bounded(METADATA+relative,{"Metadata-Flavor":"Google"},limit)


def gcs_uri(uri):
    p=urllib.parse.urlsplit(uri)
    if (p.scheme!="gs" or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]",p.netloc)
            or not re.fullmatch(r"/[A-Za-z0-9_./-]{1,240}",p.path)
            or ".." in p.path.split("/") or p.query or p.fragment):
        raise ValueError("PRIVATE_CONFIG_URI")
    return p.netloc,p.path[1:]


def from_gcs(uri):
    bucket,obj=gcs_uri(uri)
    token=json.loads(metadata("instance/service-accounts/default/token"))["access_token"]
    if not isinstance(token,str) or not re.fullmatch(r"[A-Za-z0-9._~+/-]{20,8192}={0,2}",token):
        raise ValueError("VM_IDENTITY_TOKEN")
    url="https://storage.googleapis.com/storage/v1/b/"+bucket+"/o/"+urllib.parse.quote(obj,safe="")+"?alt=media"
    return validate(json.loads(bounded(url,{"Authorization":"Bearer "+token})))


def from_file(path):
    path=Path(path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_mode&0o077 or s.st_size>MAX:
            raise ValueError("PRIVATE_CONFIG_FILE")
        raw=f.read(MAX+1)
        if len(raw)>MAX:raise ValueError("PRIVATE_CONFIG_LIMIT")
    return validate(json.loads(raw))


def validate(d):
    if not isinstance(d,dict) or type(d.get("schema")) is not int:
        raise ValueError("PRIVATE_CONFIG_SCHEMA")
    allowed={"schema","collector_url","collector_mode"}
    if d["schema"]==1:
        required={"owner_phone"}
        if not isinstance(d.get("owner_phone"),str) or not re.fullmatch(r"[0-9]{8}",d["owner_phone"]):
            raise ValueError("PRIVATE_CONFIG_SCHEMA")
    elif d["schema"]==2:
        required={"identity_salt","identity_verifier"}
        if not valid_identity_config(d):
            raise ValueError("PRIVATE_CONFIG_SCHEMA")
    else:
        raise ValueError("PRIVATE_CONFIG_SCHEMA")
    if (not required<=set(d) or not set(d)<=allowed|required
            or ("collector_url" in d and not isinstance(d["collector_url"],str))
            or d.get("collector_mode","https") not in ("https","gcs-private-relay")
            or (d.get("collector_mode")=="gcs-private-relay" and "collector_url" not in d)):
        raise ValueError("PRIVATE_CONFIG_SCHEMA")
    return {**d,"collector_url":d.get("collector_url",DEFAULT_COLLECTOR_URL)}
