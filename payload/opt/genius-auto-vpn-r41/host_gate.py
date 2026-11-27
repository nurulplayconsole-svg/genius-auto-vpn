"""Read-only gate inspection. Root-required for real nft invocation. No writes."""
import subprocess,json
from gate import empty_ok,SETS
from write_probe import ProbeError

def assert_closed(read_set=None):
    if read_set is None:
        def read_set(name):
            return json.loads(subprocess.check_output(['/usr/sbin/nft','-j','list','set','inet','genius_auto_vpn_r8',name],timeout=5))
    for name in SETS:
        if not empty_ok(read_set(name),name):raise ProbeError('HOST_GATE_NOT_CLOSED')
    return True
