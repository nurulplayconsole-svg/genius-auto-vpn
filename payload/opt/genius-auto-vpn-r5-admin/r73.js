'use strict';
(() => {
  const $ = id => document.getElementById(id);
  const set = (id, value) => { const el=$(id); if(el&&el.textContent!==String(value))el.textContent=value; };
  const n = v => typeof v === 'number' && Number.isFinite(v) && v >= 0;
  function speed(v) { if (!n(v)) return '—'; for (const [s,u] of [[1e9,'Gbps'],[1e6,'Mbps'],[1e3,'Kbps'],[1,'bps']]) if(v>=s||s===1)return (v/s).toLocaleString(undefined,{maximumFractionDigits:2,minimumFractionDigits:2})+' '+u; }
  function bytes(v,precision=2) { return !n(v)?'—':(v/(v>=1e12?1e12:1e9)).toLocaleString(undefined,{maximumFractionDigits:precision,minimumFractionDigits:precision})+(v>=1e12?' TB':' GB'); }
  function badge(text) { const s=document.createElement('span'); s.textContent=text; s.className='badge '+(['Connected','Verified','Synced','Verified at sync','Open','active','SYNCED'].includes(text)?'good':['Review','Unavailable','failed','REVIEW'].includes(text)?'bad':'neutral'); return s; }
  function bindFilter(el){if(el.dataset.bound)return;el.dataset.bound='1';el.addEventListener('input',()=>filter(el));}
  function filter(input) { const table=$(input.dataset.filter); if(table) for(const tr of table.querySelectorAll('tr')) tr.hidden=!tr.textContent.toLowerCase().includes(input.value.toLowerCase()); }
  document.querySelectorAll('[data-filter]').forEach(bindFilter);
  document.querySelectorAll('textarea[readonly]').forEach(el=>{ const b=document.createElement('button'); b.type='button';b.className='secondary';b.textContent='Copy command';el.before(b);b.addEventListener('click',async()=>{try{await navigator.clipboard.writeText(el.value);b.textContent='Copied';}catch{el.focus();el.select();b.textContent='Select and copy command';}}); });
  if (!['router-live','inventory','services-live','live-router-select','live-policy'].some(id=>$(id))) return;
  const history=[]; let last=0;
  const cv=$('traffic-chart');
  function graph() {
    if(!cv)return;
    const rect=cv.getBoundingClientRect();const w=Math.max(200,rect.width), h=Math.max(130,rect.height);const dpr=Math.min(window.devicePixelRatio||1,2);cv.width=w*dpr;cv.height=h*dpr;const ctx=cv.getContext('2d');ctx.scale(dpr,dpr);
    const left=44,top=12,right=w-10,bottom=h-24;
    const max=Math.max(1,...history.flatMap(x=>[x.rx,x.tx]).filter(n))/1e6;const scale=Math.max(1,Math.ceil(max/5)*5);
    ctx.font='11px system-ui';ctx.fillStyle='#718198';ctx.strokeStyle='#e5eaf2';ctx.lineWidth=1;
    for(let i=0;i<=4;i++){const y=bottom-(bottom-top)*i/4;ctx.beginPath();ctx.moveTo(left,y);ctx.lineTo(right,y);ctx.stroke();ctx.fillText((scale*i/4).toFixed(scale<=5?1:0),3,y+4);}
    ctx.fillText('Earlier',left,h-4);ctx.fillText('Now',right-23,h-4);
    if(!history.length){ctx.fillText('Waiting for traffic samples',left+15,top+25);return;}
    for(const [key,color] of [['rx','#2563eb'],['tx','#0d9488']]){
      ctx.beginPath();ctx.strokeStyle=color;ctx.lineWidth=2.2;let open=false;
      history.forEach((p,i)=>{const v=p[key];if(!n(v)){open=false;return;}const x=right-(history[history.length-1].t-p.t)*(right-left)/59, y=bottom-(bottom-top)*v/1e6/scale;if(open)ctx.lineTo(x,y);else{ctx.moveTo(x,y);open=true;}});
      ctx.stroke();
    }
  }
  function resource(id,v,label){ const b=$(id+'-bar');if(b){if(n(v))b.value=Math.min(100,v);else b.removeAttribute('value');}set(id+'-text',label); }
  const labelMap=new Map();
  document.querySelectorAll('#inventory tr[data-router-ip]').forEach(tr=>labelMap.set(tr.dataset.routerName+'|'+tr.dataset.routerIp,tr.cells[0].textContent));
  const select=$('live-router-select');
  if(select)for(const o of select.options)if(o.value)labelMap.set(o.value+'|'+o.textContent.split(' · ').at(-1),o.textContent.split(' · ').slice(0,-1).join(' · '));
  const rowLabel=r=>labelMap.get(r.name+'|'+r.ip)||r.name;
  const textCell=(tr,i,value)=>{const c=tr.cells[i];if(c.textContent!==String(value))c.textContent=value;};
  function badgeCell(tr,i,value){const c=tr.cells[i];if(c.textContent!==value||!c.firstElementChild)c.replaceChildren(badge(value));}
  function trafficCell(tr,i,traffic,key,withTotal){
    const c=tr.cells[i],rate=speed(traffic?.[key+'_bps']),total=bytes(traffic?.[key+'_bytes'],3);
    let main=c.querySelector('span'),sub=c.querySelector('small');
    c.className='num';if(!main){main=document.createElement('span');c.replaceChildren(main);sub=null;}
    if(main.textContent!==rate)main.textContent=rate;
    if(withTotal){if(!sub){sub=document.createElement('small');sub.className='row-sub';c.append(sub);}if(sub.textContent!==total)sub.textContent=total;}
  }
  function addRow(body,r,inventory){
    const tr=document.createElement('tr');tr.dataset.routerIp=r.ip;tr.dataset.routerName=r.name;tr.dataset.routerVersion=r.version;
    for(let i=0;i<(inventory?9:8);i++)tr.append(document.createElement('td'));
    body.append(tr);return tr;
  }
  function updateRows(body,rows,ok,errors,inventory){
    if(!body)return;
    const byIp=new Map(rows.map(r=>[r.ip,r]));
    // A missing registry or stale sample is not evidence of router deletion.
    const lost=(ver)=>!ok||errors.includes('v'+ver+' registry')||errors.includes('v6 registry capacity')&&ver==='6';
    for(const tr of Array.from(body.rows)){
      const ip=tr.dataset.routerIp;
      if(!ip){tr.remove();continue;}
      const ver=tr.dataset.routerVersion||(inventory?tr.cells[2]?.textContent.slice(1):'');
      if(!byIp.has(ip)){if(lost(ver))byIp.set(ip,{ip,version:ver,name:tr.dataset.routerName,vpn:'Unknown',api:'Unknown',routing:'Unknown',firewall:'Unknown',gate:'Unknown',traffic:{}});else tr.remove();}
    }
    const existing=new Map(Array.from(body.rows).map(tr=>[tr.dataset.routerIp,tr]));
    for(const r of byIp.values()){
      let tr=existing.get(r.ip);
      if(tr&&tr.dataset.routerName!==r.name){tr.remove();tr=null;}
      if(!tr)tr=addRow(body,r,inventory);
      tr.dataset.routerVersion=r.version;
      if(inventory){textCell(tr,0,rowLabel(r));textCell(tr,1,r.ip);textCell(tr,2,'v'+r.version);['vpn','api','routing','firewall'].forEach((k,i)=>badgeCell(tr,3+i,r[k]||'Unknown'));trafficCell(tr,7,r.traffic,'tx',true);trafficCell(tr,8,r.traffic,'rx',true);}
      else{
        const info=tr.cells[0];if(!info.querySelector('b')){const b=document.createElement('b'),small=document.createElement('small');small.className='row-sub';info.replaceChildren(b,small);}
        info.querySelector('b').textContent=r.name;info.querySelector('small').textContent='v'+r.version+' · '+r.ip;
        ['vpn','api','routing','firewall','gate'].forEach((k,i)=>badgeCell(tr,1+i,r[k]||'Unknown'));trafficCell(tr,6,r.traffic,'tx',true);trafficCell(tr,7,r.traffic,'rx',true);
      }
    }
    if(!body.rows.length){const tr=body.insertRow(),td=tr.insertCell();td.colSpan=inventory?9:8;td.className='empty';td.textContent=ok?'No current routers':'Live router data unavailable';}
  }
  let optionKey=null, pendingOptions=null;
  function updateOptions(rows,ok,errors){
    if(!select)return;
    const active=rows.filter(r=>r.vpn==='Connected'&&['6','7'].includes(r.version));
    const selected=select.value;
    const key=JSON.stringify([ok,errors,active.map(r=>[r.version,r.name,r.ip])]);
    if(!ok||errors.some(x=>x.includes('registry'))){pendingOptions=null;select.setCustomValidity('Live VPN list unavailable. Wait for the next sample.');set('live-options-note','VPN list temporarily unavailable. Entered credentials retained.');return;}
    if(document.activeElement===select){pendingOptions=[rows,ok,errors];return;}
    pendingOptions=null;
    if(key!==optionKey){
      const placeholder=document.createElement('option');placeholder.value='';placeholder.textContent='Select router';placeholder.disabled=true;select.replaceChildren(placeholder);
      for(const ver of ['7','6']){
        const list=active.filter(r=>r.version===ver);if(!list.length)continue;
        const group=document.createElement('optgroup');group.label='RouterOS v'+ver;
        for(const r of list){const o=document.createElement('option');o.value=r.name;o.textContent=rowLabel(r)+' · '+r.ip;group.append(o);}select.append(group);
      }
      if(selected&&!active.some(r=>r.name===selected)){const o=document.createElement('option');o.value=selected;o.textContent=selected+' · VPN unavailable';o.disabled=true;select.append(o);}
      select.value=selected||'';optionKey=key;
    }
    const unavailable=!!select.value&&!active.some(r=>r.name===select.value);
    select.setCustomValidity(unavailable?'Selected router VPN is not connected.':'');
    set('live-options-note',active.length+' connected router(s) · '+(unavailable?'Select a connected router.':'Entered credentials are retained.'));
  }
  if(select){select.addEventListener('blur',()=>{if(pendingOptions)updateOptions(...pendingOptions);});select.addEventListener('change',()=>{if(!select.selectedOptions[0]?.disabled)select.setCustomValidity('');});}
  function health(d,h,ok){
    set('health-cpu',h.cpus??'—');set('health-memory',bytes(h.memory?.total));set('health-disk',bytes(h.disk?.total));set('health-forward',h.forwarding===true?'Enabled':h.forwarding===false?'Disabled':'Unknown');
    set('health-cpu-percent',n(h.cpu_percent)?h.cpu_percent.toFixed(1)+'%':'—');set('health-memory-used',bytes(h.memory?.used));set('health-disk-used',bytes(h.disk?.used));set('health-uptime',n(h.uptime_seconds)?Math.floor(h.uptime_seconds/86400)+'d '+Math.floor(h.uptime_seconds%86400/3600)+'h '+Math.floor(h.uptime_seconds%3600/60)+'m':'—');
    const body=$('services-live');if(!body)return;
    const services=ok?d.services||{}:{};
    for(const tr of Array.from(body.rows)){const name=tr.cells[0]?.textContent;if(name&&tr.cells.length===2)badgeCell(tr,1,services[name]||'Unknown');else tr.remove();}
    const names=new Set(Array.from(body.rows).map(tr=>tr.cells[0].textContent));
    for(const [name,state] of Object.entries(services)){if(names.has(name))continue;const tr=body.insertRow();tr.insertCell().textContent=name;tr.insertCell().append(badge(state));}
    set('services-time',ok&&n(d.services_updated)?'Checked '+new Date(d.services_updated*1000).toLocaleTimeString():'Service status unavailable');
  }
  function show(d){
    const ok=n(d.updated);const rows=ok&&Array.isArray(d.rows)?d.rows:[];const net=ok?d.network||{}:{};const h=ok?d.health||{}:{};
    set('live-state',ok?((d.errors||[]).length?'Partial telemetry':'Live telemetry'):'Telemetry unavailable');const pulse=document.querySelector('.pulse');if(pulse)pulse.className='pulse '+(!ok?'offline':(d.errors||[]).length?'partial':'');set('sample-time',ok?'Updated '+new Date(d.updated*1000).toLocaleTimeString():'Waiting for current sample');
    set('wan-rx',speed(net.rx_bps));set('wan-tx',speed(net.tx_bps));set('total-rx',bytes(net.rx_bytes,3));set('total-tx',bytes(net.tx_bytes,3));
    set('routers-count',ok&&!(d.errors||[]).some(x=>x.includes('registry'))?rows.length:'—');set('connected-count',ok?rows.filter(r=>r.vpn==='Connected').length:'—');set('synced-count',ok?rows.filter(r=>r.routing==='Synced').length:'—');set('prefix-count',ok?(d.feed?.prefixes??'—'):'—');
    resource('cpu',h.cpu_percent,n(h.cpu_percent)?h.cpu_percent.toFixed(1)+'%':'—');for(const key of ['memory','disk']){const m=h[key];resource(key,m&&m.total>0?100*m.used/m.total:null,m?bytes(m.used)+' / '+bytes(m.total):'—');}
    set('server-detail',h.cpus&&n(h.uptime_seconds)?h.cpus+' vCPU · Uptime '+Math.floor(h.uptime_seconds/86400)+'d '+Math.floor(h.uptime_seconds%86400/3600)+'h '+Math.floor(h.uptime_seconds%3600/60)+'m '+Math.floor(h.uptime_seconds%60)+'s':'—');
    set('live-errors',ok?(d.errors||[]).join(' · '):'Live data unavailable or stale');
    updateRows($('router-live'),rows,ok,d.errors||[],false);
    updateRows($('inventory'),rows,ok,d.errors||[],true);
    updateOptions(rows,ok,d.errors||[]);
    health(d,h,ok);
    document.querySelectorAll('[data-filter]').forEach(filter);
    let graphChanged=false;
    if(ok&&last!==d.updated){graphChanged=true;if(last&&d.updated-last>2)history.push({t:d.updated-1,rx:null,tx:null});history.push({t:d.updated,rx:net.rx_bps,tx:net.tx_bps});last=d.updated;while(history.length&&history[0].t<last-59)history.shift();}else if(!ok&&last){graphChanged=true;history.push({t:last+1,rx:null,tx:null});last=0;}
    if(cv&&graphChanged)graph();
  }
  const policy=$('live-policy');let previousPolicy=null;
  async function poll(){
    const start=performance.now(),controller=new AbortController(),timeout=setTimeout(()=>controller.abort(),2500);
    try{
      const res=await fetch(policy?policy.dataset.endpoint:'/api/live',{cache:'no-store',credentials:'same-origin',redirect:'error',signal:controller.signal});
      if(!res.ok)throw Error('status');
      if(policy){
        const value=await res.text();
        if(value!==previousPolicy){
          const filterInput=policy.querySelector('[data-filter]'),saved=filterInput?.value||'',focused=document.activeElement===filterInput;
          const doc=new DOMParser().parseFromString(value,'text/html');
          policy.replaceChildren(...Array.from(doc.body.childNodes));previousPolicy=value;
          const input=policy.querySelector('[data-filter]');if(input){input.value=saved;bindFilter(input);filter(input);if(focused)input.focus({preventScroll:true});}
        }
        const warning=!!policy.querySelector('.warn');set('live-state',warning?'Policy report needs review':'Live policy report');set('sample-time','Checked '+new Date().toLocaleTimeString());const p=document.querySelector('.pulse');if(p)p.className=warning?'pulse partial':'pulse';
      }else show(await res.json());
    }catch{
      if(policy){set('live-state','Policy report unavailable');set('sample-time','Last displayed report may be stale');const p=document.querySelector('.pulse');if(p)p.className='pulse offline';}
      else show({});
    }finally{clearTimeout(timeout);setTimeout(poll,Math.max(100,(policy?3000:1000)-(performance.now()-start)));}
  }
  window.addEventListener('resize',graph);poll();
})();
