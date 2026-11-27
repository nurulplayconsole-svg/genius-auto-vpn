import importlib.util
import tempfile
from pathlib import Path
from types import SimpleNamespace
import unittest
import copy
from unittest.mock import patch
import collector_domain_migrate as m
from private_config import DEFAULT_COLLECTOR_URL

HERE=Path(__file__).resolve().parents[1]

def module(name,source):
    mod=SimpleNamespace(__name__=name)
    exec(compile(source,name,"exec"),mod.__dict__)
    return mod

def cfg():
    source=(HERE/"payload/opt/genius-r79-sources/source_config.py").read_text()
    return module("fixture",source.replace("__R81_COLLECTOR_URL__",m.OLD))

class Migrate(unittest.TestCase):
    def setUp(self):
        self.cfg=cfg()
        self.row={"id":"a"*32,"name":"collector","url":m.OLD,"selector":"","enabled":True}
        other={**self.row,"id":"b"*32,"name":"other","url":"https://example.org/ips"}
        self.reg={"schema":1,"revision":"c"*32,"rows":[self.row,other]}
        self.entry={"fingerprint":self.cfg.fingerprint(self.row),"rows":["8.8.8.8/32"],"excluded":0,"last_success":990}
        self.cache={self.row["id"]:self.entry,other["id"]:{"fingerprint":"other","last_success":980}}
        self.expected=(["8.8.8.8/32"],0)

    def test_cache_and_registry_identity(self):
        orig=copy.deepcopy((self.reg,self.cache))
        r,c=m.prepare_registry(self.cfg,self.reg,self.cache,self.expected,1000)
        self.assertEqual((self.reg,self.cache),orig)
        self.assertEqual(r["rows"],[{**self.row,"url":DEFAULT_COLLECTOR_URL},self.reg["rows"][1]])
        self.assertNotEqual(r["revision"],self.reg["revision"])
        self.assertEqual(c["b"*32],self.cache["b"*32])
        self.assertEqual(c["a"*32],{**self.entry,"fingerprint":self.cfg.fingerprint(r["rows"][0])})
        self.assertEqual(c["a"*32]["last_success"],990)

    def test_drift_fail_closed(self):
        for mod in ({"last_success":-10000},{"rows":["1.1.1.1/32"]},{"fingerprint":"bad"},{"excluded":1}):
            c={**self.cache,"a"*32:{**self.entry,**mod}}
            with self.subTest(mod=mod),self.assertRaises(ValueError):
                m.prepare_registry(self.cfg,self.reg,c,self.expected,1000)

    def test_no_duplicate_url(self):
        r=copy.deepcopy(self.reg);r["rows"][1]["url"]=m.NEW
        with self.assertRaisesRegex(ValueError,"COLLECTOR_REGISTRY_CHANGED"):
            m.prepare_registry(self.cfg,r,self.cache,self.expected,1000)

    def test_source_patch(self):
        source=(HERE/"payload/opt/genius-r79-sources/base_feed.py").read_text()
        source=source.replace("__R81_COLLECTOR_URL__",m.OLD).replace("__R81_PUBLIC_IPV4__","34.2.142.71")
        source=source.replace("    p=subprocess.run(args+",m.CONNECT_TO+"    p=subprocess.run(args+")
        mod=module("base_feed",m.patch_source(Path("base_feed.py"),source.encode()).decode())
        self.assertEqual(mod.URLS["collector"],m.NEW)
        self.assertTrue(any(str(p)=="34.2.142.71/32" for p in mod.PROTECTED))
        self.assertNotIn("--connect-to",m.patch_source(Path("base_feed.py"),source.encode()).decode())
        s=(HERE/"payload/opt/genius-r79-sources/source_config.py").read_text().replace("__R81_COLLECTOR_URL__",m.OLD)
        new=module("new_cfg",m.patch_source(Path("source_config.py"),s.encode()).decode())
        self.assertEqual(new.native_key({**self.row,"url":m.NEW}),"collector")
        with self.assertRaises(ValueError):m.patch_source(Path("source_config.py"),b"x=1")

    def test_atomic_replace(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"file";p.write_bytes(b"before");p.chmod(0o640)
            m.replace(p,b"after")
            self.assertEqual(p.read_bytes(),b"after")
            self.assertEqual(p.stat().st_mode&0o777,0o640)
            s=Path(td)/"symlink";s.symlink_to(p)
            with self.assertRaises(ValueError):m.replace(s,b"no")

class Transaction(unittest.TestCase):
    def scenario(self,fail=None):
        import json
        import sys
        from contextlib import nullcontext
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            runtime=root/"runtime";panel=root/"panel"
            runtime.mkdir();panel.mkdir()
            source=(HERE/"payload/opt/genius-r79-sources/source_config.py").read_text().replace("__R81_COLLECTOR_URL__",m.OLD)
            b=(HERE/"payload/opt/genius-r79-sources/base_feed.py").read_text().replace("__R81_COLLECTOR_URL__",m.OLD).replace("__R81_PUBLIC_IPV4__","34.2.142.71")
            b=b.replace("    p=subprocess.run(args+",m.CONNECT_TO+"    p=subprocess.run(args+")
            paths=(runtime/"source_config.py",panel/"source_config.py",runtime/"base_feed.py")
            for path,data in zip(paths,(source,source,b)):path.write_text(data)
            c=cfg();c.CONFIG=root/"registry.json"
            row={"id":"a"*32,"name":"collector","url":m.OLD,"selector":"","enabled":True}
            reg={"schema":1,"revision":"b"*32,"rows":[row]}
            cache=root/"cache.json";policy=root/"policy.json"
            c.CONFIG.write_bytes(m.encoded(reg))
            cache.write_bytes(m.encoded({row["id"]:{"fingerprint":c.fingerprint(row),"rows":["8.8.8.8/32"],"excluded":0,"last_success":990}}))
            policy.write_bytes(b"unchanged policy")
            c.load=lambda:c.validate(c.read(c.CONFIG))
            c.locked=nullcontext
            original={p:p.read_bytes() for p in (*paths,c.CONFIG,cache,policy)}
            states={m.TIMER:"active",m.BACK:"active",m.FRONT:"active",m.FEED:"inactive"}
            calls=[]
            def system(action,*units):
                calls.extend((action,u) for u in units)
                if fail=="timer" and action=="start" and m.TIMER in units:
                    raise RuntimeError("timer failure")
                for u in units:states[u]="active" if action=="start" else "inactive"
            def replace(p,raw):
                if fail=="write" and p==paths[1] and raw!=original[p]:
                    raise RuntimeError("write failure")
                real_replace(p,raw)
            real_replace=m.replace
            with patch.multiple(m,RUNTIME=runtime,PANEL=panel,PATCHES=paths,CACHE=cache,POLICY=policy), \
                 patch.dict(sys.modules,{"source_config":c,"base_feed":SimpleNamespace()}), \
                 patch.object(m,"global_locks",nullcontext),patch.object(m,"check_files"), \
                 patch.object(m,"fetch"),patch.object(m,"result",return_value=(["8.8.8.8/32"],0)), \
                 patch.object(m.time,"time",return_value=1000),patch.object(m.os,"geteuid",return_value=0),patch.object(m.os,"umask"), \
                 patch.object(m,"system",side_effect=system),patch.object(m,"state",side_effect=lambda u:states[u]), \
                 patch.object(m,"panel_health"),patch.object(m,"attest_new"),patch.object(m,"backup_files"),patch.object(m,"replace",side_effect=replace):
                if fail:
                    with self.assertRaises(RuntimeError):m.apply()
                else:m.apply()
            if str(runtime) in sys.path:sys.path.remove(str(runtime))
            self.assertEqual(policy.read_bytes(),original[policy])
            self.assertTrue(all(u in (m.TIMER,m.BACK,m.FRONT) for a,u in calls))
            self.assertEqual(states[m.BACK],"active")
            self.assertEqual(states[m.FRONT],"active")
            if fail=="write":
                self.assertEqual({p:p.read_bytes() for p in original},original)
                self.assertEqual(states[m.TIMER],"active")
            else:
                self.assertEqual(c.load()["rows"][0]["url"],m.NEW)
                self.assertEqual(json.loads(cache.read_bytes())[row["id"]]["last_success"],990)
    def test_success(self):self.scenario()
    def test_mid_write_rollback(self):self.scenario("write")
    def test_timer_failure_no_unsafe_rollback(self):self.scenario("timer")
