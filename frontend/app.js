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
async function loadSettings(){
    await loadCollectorConfig();
    try{
        const d = await apiRequest('/settings/discord');
        $('#cfg-discord-url').value = d.webhook_url||'';
        $('#cfg-enable-discord').checked = !!d.enabled;
    }catch(e){ console.error('loadDiscord',e); }
}

async function saveDiscordConfig(){
    const m=$('#discord-msg');
    try{
        const d = await apiRequest('/settings/discord',{
            method:'POST',
            body:JSON.stringify({
                webhook_url:$('#cfg-discord-url').value.trim(),
                enabled:$('#cfg-enable-discord').checked,
            })
        });
        m.className='msg success'; m.textContent=d.message + '. Can restart processor de ap dung.';
    }catch(e){ m.className='msg error'; m.textContent=e.message; }
}

async function testDiscord(){
    const m=$('#discord-msg');
    try{
        const d = await apiRequest('/settings/discord/test',{method:'POST'});
        m.className = d.ok?'msg success':'msg error';
        m.textContent=d.message;
    }catch(e){ m.className='msg error'; m.textContent=e.message; }
}

$('#btn-save-discord')?.addEventListener('click',saveDiscordConfig);
$('#btn-test-discord')?.addEventListener('click',testDiscord);

/* Rules */
async function loadStandardRules(){
    try {
        const rules = await apiRequest('/standard-rules');
        const tb = $('#standard-rules-table-body'); if(!tb) return;
        tb.innerHTML = '';
        rules.forEach(r => {
            const badge = r.predicted_class==='Real Attack'?'badge-real-attack':r.predicted_class==='Scan/Probe'?'badge-scan-probe':'badge-normal';
            const tr=document.createElement('tr');
            tr.innerHTML = `<td><strong>${r.rule_name}</strong></td><td>${r.rule_type||'-'}</td><td>${r.pattern||'-'}</td><td>${r.technique||'-'}</td><td><span class="${badge}">${r.predicted_class}</span></td><td>${r.confidence!=null?(r.confidence*100).toFixed(0)+'%':'-'}</td><td>${r.is_active?'Hoạt động':'Tắt'}</td>`;
            tb.appendChild(tr);
        });
        if(rules.length===0) tb.innerHTML='<tr><td colspan="7" style="text-align:center;color:#64748b;">Chưa có quy tắc chuẩn.</td></tr>';
    } catch(e){ console.error('loadStandardRules',e); }
}

async function loadUserRules(){
    try {
        const rules = await apiRequest('/user-rules');
        const tb = $('#user-rules-table-body'); if(!tb) return;
        tb.innerHTML = '';
        rules.forEach(r => {
            const badge = r.predicted_class==='Real Attack'?'badge-real-attack':r.predicted_class==='Scan/Probe'?'badge-scan-probe':'badge-normal';
            const tr=document.createElement('tr');
            tr.innerHTML = `<td><strong>${r.rule_name}</strong></td><td>${r.rule_type||'-'}</td><td>${r.pattern||'-'}</td><td>${r.threshold_value||'-'} / ${r.window_sec||15}s</td><td><span class="${badge}">${r.predicted_class}</span></td><td>${r.is_active?'Hoạt động':'Tắt'}</td><td><button class="btn-outline" style="padding:0.3rem 0.6rem;font-size:0.8rem;color:var(--danger);" onclick="deleteUserRule(${r.id})">Xóa</button></td>`;
            tb.appendChild(tr);
        });
        if(rules.length===0) tb.innerHTML='<tr><td colspan="7" style="text-align:center;color:#64748b;">Chưa có luật người dùng. Thêm luật ở form trên.</td></tr>';
    } catch(e){ console.error('loadUserRules',e); }
}

async function addUserRule(){
    const data = {
        rule_name: $('#user-rule-name').value.trim(),
        rule_type: $('#user-rule-type').value,
        pattern: $('#user-rule-pattern').value.trim(),
        threshold_value: parseInt($('#user-rule-threshold').value)||null,
        window_sec: parseInt($('#user-rule-window').value)||15,
        technique: $('#user-rule-technique').value.trim()||null,
        predicted_class: $('#user-rule-class').value,
        confidence: parseFloat($('#user-rule-confidence').value)||0.85,
        description: $('#user-rule-desc').value.trim()||null,
    };
    const m=$('#user-rule-msg');
    if(!data.rule_name||!data.pattern){ m.className='msg error'; m.textContent='Nhập tên và pattern.'; return; }
    try{ await apiRequest('/user-rules',{method:'POST',body:JSON.stringify(data)}); m.className='msg success'; m.textContent='Đã thêm luật'; loadUserRules(); }
    catch(e){ m.className='msg error'; m.textContent=e.message; }
}
async function deleteUserRule(id){
    if(!confirm('Xóa luật này?')) return;
    try{ await apiRequest(`/user-rules/${id}`,{method:'DELETE'}); loadUserRules(); }catch(e){ alert(e.message); }
}

$('#btn-rules-tab-standard')?.addEventListener('click',()=>{
    $('#rules-tab-standard-content').style.display='block';
    $('#rules-tab-user-content').style.display='none';
    $('#btn-rules-tab-standard').className='btn-primary';
    $('#btn-rules-tab-user').className='btn-outline';
});
$('#btn-rules-tab-user')?.addEventListener('click',()=>{
    $('#rules-tab-standard-content').style.display='none';
    $('#rules-tab-user-content').style.display='block';
    $('#btn-rules-tab-standard').className='btn-outline';
    $('#btn-rules-tab-user').className='btn-primary';
    loadUserRules();
});
$('#btn-add-user-rule')?.addEventListener('click',addUserRule);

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
        tr.innerHTML=`<td><strong>${d.name||'-'}</strong></td><td>${d.device_type||'-'}</td><td>${d.ip_address||'-'}</td><td>${d.syslog_port||'-'}</td><td>${d.syslog_protocol||'-'}</td><td>${d.source_node||'-'}</td><td>${d.total_events||0}</td><td>${d.alert_events||0}</td><td>${d.last_seen?(d.last_seen||'').slice(0,16):'-'}</td><td>
            <button class="btn-outline" style="padding:0.3rem 0.6rem;font-size:0.8rem;" onclick="editDevice(${d.id})"><i class="fa-solid fa-pen"></i> Sửa</button>
            <button class="btn-outline" style="padding:0.3rem 0.6rem;font-size:0.8rem;color:var(--danger);" onclick="deleteDevice(${d.id})"><i class="fa-solid fa-trash"></i> Xóa</button>
        </td>`;
        tb.appendChild(tr);
    });
    if(ds.length===0) tb.innerHTML='<tr><td colspan="10" style="text-align:center;color:#64748b;">Chưa có thiết bị. Thêm ở form trên.</td></tr>';
}

async function deleteDevice(id){
    if(!confirm('Bạn chắc chắn muốn xóa thiết bị này?')) return;
    try{ await apiRequest(`/devices/${id}`,{method:'DELETE'}); loadDevices(); }
    catch(e){ alert(e.message); }
}

async function editDevice(id){
    const ds = await apiRequest('/devices');
    const d = ds.find(x=>x.id===id);
    if(!d) return;
    $('#dev-name').value = d.name||'';
    $('#dev-type').value = d.device_type||'router';
    $('#dev-ip').value = d.ip_address||'';
    $('#dev-port').value = d.syslog_port||1515;
    $('#dev-protocol').value = d.syslog_protocol||'UDP';

    const btn = $('#btn-add-device');
    const orig = btn.textContent;
    btn.textContent = 'Cập nhật Thiết bị';
    btn.onclick = async ()=>{
        try{
            await apiRequest(`/devices/${id}`,{
                method:'PUT',
                body:JSON.stringify({
                    name:$('#dev-name').value.trim(),
                    device_type:$('#dev-type').value,
                    ip_address:$('#dev-ip').value.trim(),
                    syslog_port:parseInt($('#dev-port').value)||1515,
                    syslog_protocol:$('#dev-protocol').value,
                    source_node:$('#dev-name').value.trim(),
                })
            });
            btn.textContent=orig; btn.onclick=addDevice; loadDevices();
            const m=$('#device-msg'); m.className='msg success'; m.textContent='Đã cập nhật thiết bị';
        }catch(e){ alert(e.message); }
    };
    $('#dev-name').scrollIntoView({behavior:'smooth',block:'center'});
}
async function addDevice(){
    const d={name:$('#dev-name').value.trim(),device_type:$('#dev-type').value,ip_address:$('#dev-ip').value.trim(),syslog_port:parseInt($('#dev-port').value),syslog_protocol:$('#dev-protocol').value,source_node:$('#dev-source-node')?.value||$('#dev-name').value.trim()};
    const m=$('#device-msg');
    try{await apiRequest('/devices',{method:'POST',body:JSON.stringify(d)});m.className='msg success';m.textContent='Da them thiet bị';loadDevices();}
    catch(e){m.className='msg error';m.textContent=e.message;}
}

/* Threat Intel - nguon tan cong tu dong */
async function loadThreats(){
    try{
        const [list, st] = await Promise.all([
            apiRequest('/threat-intel?limit=200'),
            apiRequest('/threat-intel/stats'),
        ]);
        $('#kpi-threat-total').textContent = st.total_threats||0;
        $('#kpi-threat-active').textContent = st.active_threats||0;
        $('#kpi-threat-attacks').textContent = st.total_attacks||0;

        const tb = $('#threats-table-body'); if(!tb) return;
        tb.innerHTML='';
        list.forEach(t=>{
            const classes = (()=>{ try{ return JSON.parse(t.classes||'[]'); }catch{ return []; } })();
            const techs = (()=>{ try{ return JSON.parse(t.techniques||'[]'); }catch{ return []; } })();
            const nodes = (()=>{ try{ return JSON.parse(t.source_nodes||'[]'); }catch{ return []; } })();
            const badge = classes.includes('Real Attack')?'badge-real-attack':classes.includes('Scan/Probe')?'badge-scan-probe':'badge-normal';
            const statusBadge = t.status==='blocked'?'status-chip status-ok':'status-chip status-danger';
            const tr=document.createElement('tr');
            tr.innerHTML=`
                <td><strong>${t.ip||'-'}</strong></td>
                <td>${(t.first_seen||'').slice(0,16)}</td>
                <td>${(t.last_seen||'').slice(0,16)}</td>
                <td><strong>${t.attack_count||0}</strong></td>
                <td>${classes.map(c=>`<span class="${badge}">${c}</span>`).join(' ')||'-'}</td>
                <td>${techs.join(', ')||'-'}</td>
                <td>${nodes.join(', ')||'-'}</td>
                <td>${t.last_reason||'-'}</td>
                <td><span class="${statusBadge}">${t.status||'active'}</span></td>
                <td><button class="btn-outline" style="padding:0.3rem 0.6rem;font-size:0.8rem;" onclick="blockThreat(${t.id})"><i class="fa-solid fa-ban"></i> Đánh dấu chặn</button></td>
            `;
            tb.appendChild(tr);
        });
        if(list.length===0) tb.innerHTML='<tr><td colspan="10" style="text-align:center;color:#64748b;">Chưa phát hiện nguồn tấn công nào.</td></tr>';
    }catch(e){ console.error('loadThreats',e); }
}

async function blockThreat(id){
    try{
        await apiRequest(`/threat-intel/${id}/status`,{method:'PUT',body:JSON.stringify({status:'blocked'})});
        loadThreats();
    }catch(e){ alert(e.message); }
}

/* Nav + listeners */
$$('.nav-item').forEach(el=>el.addEventListener('click',()=>{
    setActiveNav(el.dataset.page);
    if(el.dataset.page==='overview') loadOverview();
    if(el.dataset.page==='events') loadEvents();
    if(el.dataset.page==='settings') loadSettings();
    if(el.dataset.page==='devices') loadDevices();
    if(el.dataset.page==='rules'){ loadStandardRules(); loadUserRules(); }
    if(el.dataset.page==='threats') loadThreats();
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
