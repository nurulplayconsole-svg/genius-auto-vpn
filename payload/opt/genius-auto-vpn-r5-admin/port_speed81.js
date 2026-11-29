'use strict';
(() => {
  const statusId='port-speed-live';
  if (!document.getElementById(statusId)) return;
  const metrics={up:'port-up',down:'port-down',outbytes:'port-outbytes',backbytes:'port-backbytes'};
  function show(data) {
    for (const [key,id] of Object.entries(metrics)) {
      const el=document.getElementById(id);
      if (el) el.textContent=typeof data[key]==='string'?data[key]:'—';
    }
    const s=document.getElementById(statusId);
    if(s) {
      s.textContent=typeof data.status==='string'?data.status:'Live speed unavailable';
      s.className='badge '+(data.live===true?'good':'neutral');
    }
  }
  async function poll() {
    const start=performance.now();
    const c=new AbortController(),timer=setTimeout(()=>c.abort(),2000);
    try {
      if(document.hidden)return;
      const r=await fetch('/api/ports-speed',{cache:'no-store',credentials:'same-origin',redirect:'error',signal:c.signal});
      if(!r.ok)throw Error('status');
      show(await r.json());
    } catch {show({});}
    finally {clearTimeout(timer);setTimeout(poll,Math.max(100,1000-(performance.now()-start)));}
  }
  poll();
})();
