// MC-Shield v2 — Web Dashboard
// Real-time monitoring UI — no build step, pure HTTP server

import http from 'http';
import { getConfig, updateConfig } from './config.js';
import { getServiceStates } from './watchdog.js';
import { getAlerts, getUnacknowledgedCount, acknowledgeAlert, acknowledgeAll, emitAlert } from './alerts.js';
import { getResourceSnapshot } from './resources.js';

let _server: http.Server | null = null;

export function startDashboard(port: number): void {
    _server = http.createServer(handleRequest);
    _server.listen(port, '0.0.0.0', () => {
        console.log(`[DASHBOARD] Running on http://0.0.0.0:${port}`);
    });
}

export function stopDashboard(): void {
    if (_server) { _server.close(); _server = null; }
}

function handleRequest(req: http.IncomingMessage, res: http.ServerResponse): void {
    const url = req.url || '/';

    // CORS
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }

    // API routes
    if (url === '/api/status') return jsonResponse(res, getStatus());
    if (url === '/api/services') return jsonResponse(res, getServiceStates());
    if (url === '/api/resources') return jsonResponse(res, getResourceSnapshot());
    if (url === '/api/alerts') return jsonResponse(res, getAlerts(100));
    if (url === '/api/alerts/count') return jsonResponse(res, { count: getUnacknowledgedCount() });
    if (url.startsWith('/api/alerts/ack/') && req.method === 'POST') {
        const id = parseInt(url.split('/').pop() || '0');
        return jsonResponse(res, { ok: acknowledgeAlert(id) });
    }
    if (url === '/api/alerts/ack-all' && req.method === 'POST') {
        acknowledgeAll();
        return jsonResponse(res, { ok: true });
    }
    if (url === '/api/config' && req.method === 'GET') {
        const config = getConfig();
        // Don't expose sensitive tokens
        const safe = { ...config, alerts: { ...config.alerts, telegram: { ...config.alerts.telegram, botToken: config.alerts.telegram.botToken ? '***' : '' } }, backup: { ...config.backup, githubToken: config.backup.githubToken ? '***' : '' } };
        return jsonResponse(res, safe);
    }
    if (url === '/api/config' && req.method === 'POST') {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', () => {
            try { updateConfig(JSON.parse(body)); jsonResponse(res, { ok: true }); }
            catch (e) { jsonResponse(res, { error: String(e) }, 400); }
        });
        return;
    }

    // Dashboard HTML
    if (url === '/' || url === '/dashboard') {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end(dashboardHtml());
        return;
    }

    res.writeHead(404); res.end('Not found');
}

function jsonResponse(res: http.ServerResponse, data: any, status = 200): void {
    res.writeHead(status, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(data));
}

function getStatus() {
    const services = getServiceStates();
    const resources = getResourceSnapshot();
    const alertCount = getUnacknowledgedCount();
    const allUp = services.every(s => s.status === 'up');
    return {
        status: allUp ? 'healthy' : 'degraded',
        services: services.length,
        servicesUp: services.filter(s => s.status === 'up').length,
        servicesDown: services.filter(s => s.status === 'down').length,
        alerts: alertCount,
        cpu: resources?.cpu.percent || 0,
        ram: resources?.ram.percent || 0,
        disk: resources?.disk.percent || 0,
        uptime: resources?.uptime || 0,
    };
}

function dashboardHtml(): string {
    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>MC-Shield v2 — Dashboard</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:-apple-system,'Segoe UI',sans-serif;background:#0a0a0f;color:#e0e0e0;min-height:100vh}
.top{background:#12121a;border-bottom:1px solid #1e1e2e;padding:16px 24px;display:flex;align-items:center;justify-content:space-between}
.top h1{font-size:18px;font-weight:700;color:#fff;display:flex;align-items:center;gap:10px}
.top h1 span{color:#d4a853;font-size:12px;background:rgba(212,168,83,0.15);padding:2px 8px;border-radius:12px}
.bell{position:relative;cursor:pointer;font-size:20px;padding:8px}
.bell-badge{position:absolute;top:2px;right:2px;background:#ef4444;color:#fff;font-size:10px;font-weight:700;min-width:18px;height:18px;border-radius:9px;display:flex;align-items:center;justify-content:center;padding:0 4px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:16px;padding:24px}
.card{background:#12121a;border:1px solid #1e1e2e;border-radius:12px;padding:20px}
.card h3{font-size:12px;text-transform:uppercase;letter-spacing:1px;color:#666;margin-bottom:12px}
.stat{font-size:32px;font-weight:700;color:#fff}
.stat.green{color:#22c55e}.stat.yellow{color:#eab308}.stat.red{color:#ef4444}
.bar{height:8px;background:#1e1e2e;border-radius:4px;margin-top:8px;overflow:hidden}
.bar-fill{height:100%;border-radius:4px;transition:width 0.5s}
.bar-fill.green{background:#22c55e}.bar-fill.yellow{background:#eab308}.bar-fill.red{background:#ef4444}
.svc{display:flex;align-items:center;gap:10px;padding:8px 0;border-bottom:1px solid #1a1a2e}
.svc:last-child{border:none}
.dot{width:10px;height:10px;border-radius:50%;flex-shrink:0}
.dot.up{background:#22c55e;box-shadow:0 0 8px rgba(34,197,94,0.4)}
.dot.down{background:#ef4444;box-shadow:0 0 8px rgba(239,68,68,0.4);animation:pulse 1.5s infinite}
.dot.unknown{background:#666}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:0.4}}
.svc-name{font-weight:600;font-size:14px;color:#fff;flex:1}
.svc-uptime{font-size:12px;color:#666}
.svc-ms{font-size:11px;color:#444}
.alert-list{max-height:300px;overflow-y:auto}
.alert{padding:10px 12px;border-bottom:1px solid #1a1a2e;display:flex;gap:10px;align-items:flex-start;cursor:pointer}
.alert:hover{background:rgba(255,255,255,0.02)}
.alert.unread{border-left:3px solid #d4a853}
.alert-icon{font-size:14px;flex-shrink:0;margin-top:2px}
.alert-body{flex:1}
.alert-title{font-size:13px;font-weight:600;color:#fff}
.alert-msg{font-size:11px;color:#666;margin-top:2px}
.alert-time{font-size:10px;color:#444;margin-top:4px}
.critical .alert-icon{color:#ef4444}
.warning .alert-icon{color:#eab308}
.info .alert-icon{color:#3b82f6}
.full{grid-column:1/-1}
.settings-link{color:#d4a853;font-size:12px;text-decoration:none;padding:6px 12px;border:1px solid rgba(212,168,83,0.3);border-radius:6px}
.settings-link:hover{background:rgba(212,168,83,0.1)}
</style>
</head>
<body>
<div class="top">
    <h1>MC-Shield <span>v2</span></h1>
    <div style="display:flex;gap:16px;align-items:center">
        <a href="#" class="settings-link" onclick="showSettings()">Settings</a>
        <div class="bell" onclick="showAlerts()">&#128276;<div class="bell-badge" id="alertBadge">0</div></div>
    </div>
</div>
<div class="grid" id="main">
    <div class="card">
        <h3>System Status</h3>
        <div id="statusText" class="stat green">Healthy</div>
    </div>
    <div class="card">
        <h3>CPU</h3>
        <div id="cpuVal" class="stat">0%</div>
        <div class="bar"><div class="bar-fill green" id="cpuBar" style="width:0%"></div></div>
    </div>
    <div class="card">
        <h3>RAM</h3>
        <div id="ramVal" class="stat">0%</div>
        <div class="bar"><div class="bar-fill green" id="ramBar" style="width:0%"></div></div>
    </div>
    <div class="card">
        <h3>Disk</h3>
        <div id="diskVal" class="stat">0%</div>
        <div class="bar"><div class="bar-fill green" id="diskBar" style="width:0%"></div></div>
    </div>
    <div class="card full">
        <h3>Services</h3>
        <div id="servicesList"></div>
    </div>
    <div class="card full">
        <h3>Recent Alerts <button onclick="ackAll()" style="float:right;background:none;border:1px solid #333;color:#888;padding:2px 10px;border-radius:4px;font-size:11px;cursor:pointer">Mark all read</button></h3>
        <div class="alert-list" id="alertList"></div>
    </div>
</div>
<script>
function formatUptime(s){if(!s)return'—';if(s<60)return s+'s';if(s<3600)return Math.floor(s/60)+'m';if(s<86400)return Math.floor(s/3600)+'h '+Math.floor((s%3600)/60)+'m';return Math.floor(s/86400)+'d '+Math.floor((s%86400)/3600)+'h'}
function barColor(pct){return pct>90?'red':pct>70?'yellow':'green'}
function refresh(){
    fetch('/api/status').then(r=>r.json()).then(d=>{
        document.getElementById('statusText').textContent=d.status==='healthy'?'Healthy':'Degraded';
        document.getElementById('statusText').className='stat '+(d.status==='healthy'?'green':'red');
        ['cpu','ram','disk'].forEach(k=>{
            var v=Math.round(d[k]);
            document.getElementById(k+'Val').textContent=v+'%';
            document.getElementById(k+'Val').className='stat '+barColor(v);
            document.getElementById(k+'Bar').style.width=v+'%';
            document.getElementById(k+'Bar').className='bar-fill '+barColor(v);
        });
    }).catch(()=>{});
    fetch('/api/services').then(r=>r.json()).then(svcs=>{
        var h='';
        svcs.forEach(function(s){
            h+='<div class="svc"><div class="dot '+(s.status==='up'?'up':s.status==='down'?'down':'unknown')+'"></div>';
            h+='<span class="svc-name">'+s.name+'</span>';
            h+='<span class="svc-uptime">'+formatUptime(s.uptimeSeconds)+'</span>';
            if(s.responseTimeMs!==null)h+='<span class="svc-ms">'+s.responseTimeMs+'ms</span>';
            if(s.totalRestarts>0)h+='<span style="color:#ef4444;font-size:11px">'+s.totalRestarts+' restarts</span>';
            h+='</div>';
        });
        document.getElementById('servicesList').innerHTML=h||'<div style="color:#666;font-size:13px">No services configured</div>';
    }).catch(()=>{});
    fetch('/api/alerts').then(r=>r.json()).then(alerts=>{
        var h='';
        alerts.slice(0,50).forEach(function(a){
            var icon=a.level==='critical'?'&#9888;':a.level==='warning'?'&#9888;':'&#8505;';
            var time=new Date(a.timestamp).toLocaleTimeString();
            h+='<div class="alert '+a.level+(a.acknowledged?'':' unread')+'" onclick="ack('+a.id+')">';
            h+='<div class="alert-icon">'+icon+'</div>';
            h+='<div class="alert-body"><div class="alert-title">'+a.title+'</div>';
            h+='<div class="alert-msg">'+a.message+'</div>';
            h+='<div class="alert-time">'+time+'</div></div></div>';
        });
        document.getElementById('alertList').innerHTML=h||'<div style="color:#666;font-size:13px;padding:16px">No alerts</div>';
    }).catch(()=>{});
    fetch('/api/alerts/count').then(r=>r.json()).then(d=>{
        var b=document.getElementById('alertBadge');
        b.textContent=d.count;
        b.style.display=d.count>0?'flex':'none';
    }).catch(()=>{});
}
function ack(id){fetch('/api/alerts/ack/'+id,{method:'POST'}).then(refresh)}
function ackAll(){fetch('/api/alerts/ack-all',{method:'POST'}).then(refresh)}
function showAlerts(){document.getElementById('alertList').scrollIntoView({behavior:'smooth'})}
function showSettings(){alert('Settings: Configure in shield.config.json or via API POST /api/config')}
refresh();
setInterval(refresh,3000);
</script>
</body>
</html>`;
}
