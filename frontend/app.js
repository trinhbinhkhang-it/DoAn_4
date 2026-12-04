// =============================================================================
// frontend/app.js - SIEM Dashboard (realtime pipeline - khong doc raw file)
// =============================================================================

const API_BASE = "";
let token = null, currentUser = null, charts = {};
const $ = s => document.querySelector(s);
const $$ = s => Array.from(document.querySelectorAll(s));

function showPage(id) { $$('.page').forEach(p => p.style.display='none'); $(id).style.display='block'; }
function setActiveNav(page) {
    $$('.nav-item').forEach(e => { e.classList.remove('active'); if (e.dataset.page===page) e.classList.add('active'); });
    $$('.page-section').forEach(s => s.style.display='none');
    const el = $(`#page-${page}`); if (el) el.style.display='block';
}

async function apiRequest(path, options={}) {
    const headers = {'Content-Type':'application/json', ...(options.headers||{})};
    if (token) headers['Authorization'] = `Bearer ${token}`;
    const res = await fetch(`${API_BASE}${path}`, {...options, headers});
    if (res.status === 401) { logout(); throw new Error('Het phien'); }
    if (!res.ok) { const e = await res.json().catch(()=>({})); throw new Error(e.detail || `Loi ${res.status}`); }
    return res.json();
}

/* Auth */
async function login() {
    const u=$('#login-user').value.trim(), p=$('#login-pass').value.trim();
    if(!u||!p) return;
    try {
        const d = await apiRequest('/auth/token',{method:'POST',body:JSON.stringify({username:u,password:p})});
        token=d.access_token; localStorage.setItem('siem_token',token);
        currentUser=await apiRequest('/auth/me');
        $('#nav-user').textContent=`${currentUser.username} (${currentUser.role})`;
        showPage('#dashboard-page'); setActiveNav('overview'); loadOverview();
    } catch(e) { const el=$('#login-error'); el.style.display='block'; el.textContent=e.message; }
}
function logout(){ token=null; currentUser=null; localStorage.removeItem('siem_token'); showPage('#login-page'); }

/* Pipeline status */
async function renderPipelineStatus() {
    let s;
    try { s = await apiRequest('/pipeline/status'); }
    catch(e){ return; }
    const box = $('#pipeline-status-box');
    if(!box) return;
    const ok = x => x ? '<span class="status-chip status-ok">● OK</span>' : '<span class="status-chip status-danger">● OFF</span>';
    box.innerHTML = `
      <div class="chart-card">
        <div class="chart-title"><i class="fa-solid fa-satellite-dish"></i> Collector</div>
        ${ok(s.collector_running)} <span class="mono">${s.collector_host}:${s.collector_port}</span>
        <div class="kpi-delta">Nhan: ${s.received_count}</div>
      </div>
      <div class="chart-card">
        <div class="chart-title"><i class="fa-solid fa-layer-group"></i> Kafka</div>
        ${ok(s.kafka_connected)} <span class="mono">${s.kafka_topic}</span>
      </div>
      <div class="chart-card">
        <div class="chart-title"><i class="fa-solid fa-gears"></i> Processor</div>
        ${ok(s.processor_running)} <span class="kpi-delta">Xu ly: ${s.processed_count} | Loi: ${s.failed_count}</span>
      </div>
      <div class="chart-card">
        <div class="chart-title"><i class="fa-solid fa-database"></i> PostgreSQL</div>
        ${ok(s.database_connected)} <span class="kpi-delta">Last event: ${s.last_event_at||'-'}</span>
      </div>`;
    const warn = $('#pipeline-warning');
    if(warn) {
        if(s.received_count > s.processed_count && s.processed_count >= 0) {
            warn.style.display='block';
            warn.textContent=`⚠️ Collector da nhan ${s.received_count} log nhung Processor moi xu ly ${s.processed_count}. Kiem tra Kafka/Processor.`;
        } else { warn.style.display='none'; }
    }
}

/* Overview */
async function loadOverview() {
    await renderPipelineStatus();
    let stats;
    try { stats = await apiRequest('/events/stats'); }
    catch(e){ console.error(e); return; }
    $('#kpi-total').textContent = stats.total_events||0;
    $('#kpi-attack').textContent = stats.real_attack_count||0;
    $('#kpi-scan').textContent = stats.scan_probe_count||0;
    $('#kpi-normal').textContent = stats.normal_count||0;
    $('#kpi-normal-pct').textContent = stats.total_events ? ((stats.normal_count/stats.total_events)*100).toFixed(1)+'%' : '0%';
    renderCharts(stats);
    loadRecentEvents();
}

function renderCharts(s) {
    const labels=['Normal','Scan/Probe','Real Attack'];
    const data=[s.normal_count||0,s.scan_probe_count||0,s.real_attack_count||0];
    if(charts.pie){charts.pie.destroy();}
    charts.pie=new Chart($('#chart-pie'),{type:'doughnut',data:{labels,datasets:[{data,backgroundColor:['#059669','#d97706','#dc2626']}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{position:'bottom'}},cutout:'70%'}});
    const nodes=s.top_source_nodes||[];
    if(charts.bar){charts.bar.destroy();}
    charts.bar=new Chart($('#chart-bar'),{type:'bar',data:{labels:nodes.map(n=>n.name),datasets:[{label:'Su kien',data:nodes.map(n=>n.count),backgroundColor:'#1e4b75'}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false}}}});
}

async function loadRecentEvents() {
    const events = await apiRequest('/events?limit=10');
    const tb=$('#recent-events-body'); if(!tb) return;
    tb.innerHTML='';
    events.forEach(e=>{
        const cls=e.predicted_class||'Normal';
        const badge=cls==='Real Attack'?'badge-real-attack':cls==='Scan/Probe'?'badge-scan-probe':'badge-normal';
        const tr=document.createElement('tr');
        tr.innerHTML=`<td>${(e.timestamp_utc||'').slice(0,19)}</td><td>${e.source_node||'-'}</td><td>${e.log_type||'-'}</td><td>${e.source_ip||'-'}</td><td>${e.src_ip||'-'}</td><td>${e.dst_ip||'-'}</td><td><span class="${badge}">${cls}</span></td><td>${e.confidence!=null?(e.confidence*100).toFixed(0)+'%':'-'}</td>`;
        tb.appendChild(tr);
    });
    if(events.length===0){
        tb.innerHTML='<tr><td colspan="8" style="text-align:center;color:#64748b;">Chua co event. Kiem tra trang thai pipeline o tren.</td></tr>';
    }
}

/* Events page */
async function loadEvents() {
    const cls=$('#filter-class')?.value||'';
    const ip=$('#filter-ip')?.value.trim()||'';
    let q='/events?limit=200';
    if(cls) q+=`&predicted_class=${encodeURIComponent(cls)}`;
    if(ip) q+=`&source_ip=${encodeURIComponent(ip)}`;
    const events=await apiRequest(q);
    const tb=$('#events-table-body'); if(!tb) return;
    tb.innerHTML='';
    events.forEach(e=>{
        const c=e.predicted_class||'Normal';
        const badge=c==='Real Attack'?'badge-real-attack':c==='Scan/Probe'?'badge-scan-probe':'badge-normal';
        const tr=document.createElement('tr');
        tr.innerHTML=`<td>${(e.timestamp_utc||'').slice(0,19)}</td><td>${e.source_node||'-'}</td><td>${e.log_type||'-'}</td><td>${e.source_ip||'-'}</td><td>${e.src_ip||'-'}</td><td>${e.dst_ip||'-'}</td><td>${e.dst_port||'-'}</td><td><span class="${badge}">${c}</span></td><td>${e.confidence!=null?(e.confidence*100).toFixed(0)+'%':'-'}</td><td>${e.reason||'-'}</td>`;
        tb.appendChild(tr);
    });
}

/* Settings */
async function loadCollectorConfig(){
    const c=await apiRequest('/settings/collector');
    $('#cfg-siem-host').value=c.collector_host||'0.0.0.0';
    $('#cfg-siem-port').value=c.collector_port||1514;
}
async function saveCollectorConfig(){
    const host=$('#cfg-siem-host').value.trim(), port=parseInt($('#cfg-siem-port').value);
    const m=$('#collector-msg');
    try{const d=await apiRequest('/settings/collector',{method:'POST',body:JSON.stringify({collector_host:host,collector_port:port})});m.className='msg success';m.textContent=d.message+'. '+d.note;}
    catch(e){m.className='msg error';m.textContent=e.message;}
}
async function loadSettings(){ await loadCollectorConfig(); }

/* Devices */
async function loadDevices(){
    const ds=await apiRequest('/devices'), st=await apiRequest('/devices/stats');
    $('#kpi-device-total').textContent=st.total_devices||0;
    $('#kpi-device-online').textContent=st.online_devices||0;
    $('#kpi-device-offline').textContent=st.offline_devices||0;
    $('#kpi-device-warning').textContent=st.warning_devices||0;
    const tb=$('#devices-table-body'); if(!tb) return;
    tb.innerHTML='';
    ds.forEach(d=>{
        const tr=document.createElement('tr');
        tr.innerHTML=`<td><strong>${d.name||'-'}</strong></td><td>${d.device_type||'-'}</td><td>${d.ip_address||'-'}</td><td>${d.syslog_port||'-'}</td><td>${d.syslog_protocol||'-'}</td><td>${d.source_node||'-'}</td><td>${d.total_events||0}</td><td>${d.alert_events||0}</td><td>${d.last_seen?(d.last_seen||'').slice(0,16):'-'}</td>`;
        tb.appendChild(tr);
    });
}
async function addDevice(){
    const d={name:$('#dev-name').value.trim(),device_type:$('#dev-type').value,ip_address:$('#dev-ip').value.trim(),syslog_port:parseInt($('#dev-port').value),syslog_protocol:$('#dev-protocol').value,source_node:$('#dev-source-node')?.value||$('#dev-name').value.trim()};
    const m=$('#device-msg');
    try{await apiRequest('/devices',{method:'POST',body:JSON.stringify(d)});m.className='msg success';m.textContent='Da them thiet bị';loadDevices();}
    catch(e){m.className='msg error';m.textContent=e.message;}
}

/* Nav + listeners */
$$('.nav-item').forEach(el=>el.addEventListener('click',()=>{
    setActiveNav(el.dataset.page);
    if(el.dataset.page==='overview') loadOverview();
    if(el.dataset.page==='events') loadEvents();
    if(el.dataset.page==='settings') loadSettings();
    if(el.dataset.page==='devices') loadDevices();
    if(el.dataset.page==='analytics') loadOverview();
}));
$('#login-btn')?.addEventListener('click',login);
$('#login-pass')?.addEventListener('keypress',e=>{if(e.key==='Enter')login();});
$('#logout-btn')?.addEventListener('click',logout);
$('#btn-apply-filter')?.addEventListener('click',loadEvents);
$('#btn-save-collector')?.addEventListener('click',saveCollectorConfig);
$('#btn-add-device')?.addEventListener('click',addDevice);
$('#btn-refresh')?.addEventListener('click',()=>loadOverview());

/* Realtime refresh */
setInterval(()=>{ if(currentUser && $('#page-overview')?.style.display!=='none') loadOverview(); },10000);

/* Init */
const saved=localStorage.getItem('siem_token');
if(saved){ token=saved; apiRequest('/auth/me').then(u=>{currentUser=u;$('#nav-user').textContent=`${u.username} (${u.role})`;showPage('#dashboard-page');setActiveNav('overview');loadOverview();}).catch(()=>logout()); }
else showPage('#login-page');
