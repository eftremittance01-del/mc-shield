/**
 * MC-Shield Dashboard
 *
 * Real-time HTTP dashboard to monitor your shield.
 * No React, no build step — just a simple HTTP server
 * that serves JSON stats + a single-page HTML dashboard.
 */

import http from 'node:http';
import type { McProxy } from './proxy.js';
import type { RateLimiter } from './rate-limiter.js';
import type { ReportShield } from './report-shield.js';
import type { ShieldConfig } from './config.js';
import type { Logger } from 'pino';

export class Dashboard {
  private server: http.Server;
  private config: ShieldConfig;
  private proxy: McProxy;
  private rateLimiter: RateLimiter;
  private reportShield: ReportShield;
  private log: Logger;

  constructor(
    config: ShieldConfig,
    proxy: McProxy,
    rateLimiter: RateLimiter,
    reportShield: ReportShield,
    log: Logger,
  ) {
    this.config = config;
    this.proxy = proxy;
    this.rateLimiter = rateLimiter;
    this.reportShield = reportShield;
    this.log = log;

    this.server = http.createServer((req, res) => this.handleRequest(req, res));
  }

  async start(): Promise<void> {
    if (this.config.dashboardPort === 0) return;

    return new Promise((resolve) => {
      this.server.listen(this.config.dashboardPort, '127.0.0.1', () => {
        this.log.info(`Dashboard at http://127.0.0.1:${this.config.dashboardPort}`);
        resolve();
      });
    });
  }

  private handleRequest(req: http.IncomingMessage, res: http.ServerResponse): void {
    // CORS
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

    const url = new URL(req.url || '/', `http://${req.headers.host}`);

    if (req.method === 'GET' && url.pathname === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(this.renderDashboard());
      return;
    }

    if (req.method === 'GET' && url.pathname === '/api/stats') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(this.getAllStats(), null, 2));
      return;
    }

    if (req.method === 'GET' && url.pathname === '/api/bans') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(this.rateLimiter.getBannedIps()));
      return;
    }

    if (req.method === 'GET' && url.pathname === '/api/offenders') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(this.rateLimiter.getTopOffenders()));
      return;
    }

    if (req.method === 'GET' && url.pathname === '/api/report-evidence') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(this.reportShield.getEvidenceSummary(), null, 2));
      return;
    }

    if (req.method === 'POST' && url.pathname === '/api/ban') {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        try {
          const { ip, durationMs } = JSON.parse(body);
          this.rateLimiter.banIp(ip, durationMs);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true, ip }));
        } catch {
          res.writeHead(400);
          res.end('invalid json');
        }
      });
      return;
    }

    if (req.method === 'POST' && url.pathname === '/api/unban') {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        try {
          const { ip } = JSON.parse(body);
          const result = this.rateLimiter.unbanIp(ip);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: result, ip }));
        } catch {
          res.writeHead(400);
          res.end('invalid json');
        }
      });
      return;
    }

    res.writeHead(404);
    res.end('not found');
  }

  private getAllStats() {
    return {
      proxy: this.proxy.getStats(),
      reports: this.reportShield.stats,
      config: {
        proxyPort: this.config.proxyPort,
        backendPort: this.config.backendPort,
        maxConnsPerIp: this.config.maxConnsPerIp,
        maxConcurrentGlobal: this.config.maxConcurrentGlobal,
        banDurationMs: this.config.banDurationMs,
      },
    };
  }

  private renderDashboard(): string {
    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MC-Shield Dashboard</title>
<style>
  * { margin:0; padding:0; box-sizing:border-box; }
  body { font-family:'Courier New',monospace; background:#0a0a0a; color:#00ff41; padding:20px; }
  h1 { text-align:center; font-size:2em; margin-bottom:20px; text-shadow:0 0 10px #00ff41; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(300px,1fr)); gap:16px; margin-bottom:20px; }
  .card { background:#111; border:1px solid #00ff41; border-radius:8px; padding:16px; }
  .card h2 { font-size:1em; color:#00ff41; margin-bottom:12px; border-bottom:1px solid #333; padding-bottom:8px; }
  .stat { display:flex; justify-content:space-between; margin:6px 0; }
  .stat .label { color:#888; }
  .stat .value { color:#00ff41; font-weight:bold; }
  .stat .value.danger { color:#ff4141; }
  .stat .value.warning { color:#ffaa00; }
  table { width:100%; border-collapse:collapse; margin-top:8px; }
  th,td { padding:6px 8px; text-align:left; border-bottom:1px solid #222; font-size:0.85em; }
  th { color:#888; }
  .bar { height:6px; background:#333; border-radius:3px; margin-top:4px; }
  .bar-fill { height:100%; background:#00ff41; border-radius:3px; transition:width 0.5s; }
  .btn { background:none; border:1px solid #00ff41; color:#00ff41; padding:4px 10px; cursor:pointer; font-family:inherit; font-size:0.8em; border-radius:4px; }
  .btn:hover { background:#00ff41; color:#0a0a0a; }
  .btn.danger { border-color:#ff4141; color:#ff4141; }
  .btn.danger:hover { background:#ff4141; color:#0a0a0a; }
  #status { text-align:center; margin-bottom:10px; font-size:0.85em; color:#888; }
  .attack-indicator { text-align:center; padding:10px; margin-bottom:16px; border-radius:8px; font-weight:bold; font-size:1.2em; }
  .attack-indicator.safe { background:#0a1a0a; border:1px solid #00ff41; color:#00ff41; }
  .attack-indicator.warning { background:#1a1a0a; border:1px solid #ffaa00; color:#ffaa00; }
  .attack-indicator.danger { background:#1a0a0a; border:1px solid #ff4141; color:#ff4141; animation:pulse 1s infinite; }
  @keyframes pulse { 0%,100%{opacity:1} 50%{opacity:0.6} }
  input { background:#222; border:1px solid #444; color:#00ff41; padding:4px 8px; font-family:inherit; border-radius:4px; }
</style>
</head>
<body>

<h1>MC-SHIELD</h1>
<div id="status">connecting...</div>
<div id="attack-indicator" class="attack-indicator safe">NORMAL</div>

<div class="grid">
  <div class="card">
    <h2>CONNECTIONS</h2>
    <div class="stat"><span class="label">Active</span><span class="value" id="conn-active">-</span></div>
    <div class="stat"><span class="label">Total</span><span class="value" id="conn-total">-</span></div>
    <div class="stat"><span class="label">Blocked</span><span class="value danger" id="conn-blocked">-</span></div>
    <div class="stat"><span class="label">Block Rate</span><span class="value" id="conn-rate">-</span></div>
    <div class="bar"><div class="bar-fill" id="conn-bar" style="width:0%"></div></div>
  </div>

  <div class="card">
    <h2>RATE LIMITER</h2>
    <div class="stat"><span class="label">Tracked IPs</span><span class="value" id="rl-tracked">-</span></div>
    <div class="stat"><span class="label">Active Bans</span><span class="value danger" id="rl-bans">-</span></div>
    <div class="stat"><span class="label">Total Banned</span><span class="value" id="rl-total-banned">-</span></div>
  </div>

  <div class="card">
    <h2>REPORT SHIELD</h2>
    <div class="stat"><span class="label">Total Reports</span><span class="value" id="rpt-total">-</span></div>
    <div class="stat"><span class="label">Blocked</span><span class="value danger" id="rpt-blocked">-</span></div>
    <div class="stat"><span class="label">Legitimate</span><span class="value" id="rpt-legit">-</span></div>
    <div class="stat"><span class="label">Bot Patterns</span><span class="value warning" id="rpt-bots">-</span></div>
  </div>

  <div class="card">
    <h2>BANDWIDTH</h2>
    <div class="stat"><span class="label">In</span><span class="value" id="bw-in">-</span></div>
    <div class="stat"><span class="label">Out</span><span class="value" id="bw-out">-</span></div>
    <div class="stat"><span class="label">Uptime</span><span class="value" id="uptime">-</span></div>
  </div>
</div>

<div class="grid">
  <div class="card">
    <h2>BLOCK REASONS</h2>
    <table>
      <thead><tr><th>Reason</th><th>Count</th></tr></thead>
      <tbody id="block-reasons"></tbody>
    </table>
  </div>

  <div class="card">
    <h2>VERSION DISTRIBUTION</h2>
    <table>
      <thead><tr><th>Version</th><th>Connections</th></tr></thead>
      <tbody id="versions"></tbody>
    </table>
  </div>

  <div class="card">
    <h2>TOP OFFENDERS</h2>
    <table>
      <thead><tr><th>IP</th><th>Violations</th><th>Banned</th><th>Action</th></tr></thead>
      <tbody id="offenders"></tbody>
    </table>
  </div>

  <div class="card">
    <h2>MANUAL BAN</h2>
    <div style="display:flex;gap:8px;margin-top:8px;">
      <input type="text" id="ban-ip" placeholder="IP address" style="flex:1">
      <button class="btn danger" onclick="manualBan()">BAN</button>
    </div>
    <div style="margin-top:12px;">
      <button class="btn" onclick="exportEvidence()">Export Report Evidence</button>
    </div>
  </div>
</div>

<script>
function fmt(n){if(n>=1e9)return (n/1e9).toFixed(1)+'GB';if(n>=1e6)return (n/1e6).toFixed(1)+'MB';if(n>=1e3)return (n/1e3).toFixed(1)+'KB';return n+'B';}
function fmtTime(s){const h=Math.floor(s/3600),m=Math.floor((s%3600)/60);return h>0?h+'h '+m+'m':m+'m '+s%60+'s';}

async function refresh(){
  try{
    const [statsRes,offendersRes]=await Promise.all([fetch('/api/stats'),fetch('/api/offenders')]);
    const stats=await statsRes.json();
    const offenders=await offendersRes.json();

    const p=stats.proxy;
    document.getElementById('conn-active').textContent=p.connections.active;
    document.getElementById('conn-total').textContent=p.connections.total;
    document.getElementById('conn-blocked').textContent=p.connections.blocked;
    const rate=p.connections.total>0?((p.connections.blocked/p.connections.total)*100).toFixed(1)+'%':'0%';
    document.getElementById('conn-rate').textContent=rate;
    const pct=Math.min(100,(p.connections.active/stats.config.maxConcurrentGlobal)*100);
    document.getElementById('conn-bar').style.width=pct+'%';

    document.getElementById('rl-tracked').textContent=p.rateLimiter.trackedIps;
    document.getElementById('rl-bans').textContent=p.rateLimiter.activeBans;
    document.getElementById('rl-total-banned').textContent=p.rateLimiter.totalBanned;

    const r=stats.reports;
    document.getElementById('rpt-total').textContent=r.totalReports;
    document.getElementById('rpt-blocked').textContent=r.blockedReports;
    document.getElementById('rpt-legit').textContent=r.legitimateReports;
    document.getElementById('rpt-bots').textContent=r.botPatternsDetected;

    document.getElementById('bw-in').textContent=fmt(p.bandwidth.bytesIn);
    document.getElementById('bw-out').textContent=fmt(p.bandwidth.bytesOut);
    document.getElementById('uptime').textContent=fmtTime(p.uptime);

    // Block reasons
    const br=document.getElementById('block-reasons');
    br.innerHTML=Object.entries(p.rateLimiter.blocksByReason).sort((a,b)=>b[1]-a[1]).map(([r,c])=>'<tr><td>'+r+'</td><td>'+c+'</td></tr>').join('');

    // Versions
    const vt=document.getElementById('versions');
    vt.innerHTML=Object.entries(p.connections.byVersion).sort((a,b)=>b[1]-a[1]).map(([v,c])=>'<tr><td>'+v+'</td><td>'+c+'</td></tr>').join('');

    // Offenders
    const ot=document.getElementById('offenders');
    ot.innerHTML=offenders.map(o=>'<tr><td>'+o.ip+'</td><td>'+o.violations+'</td><td>'+(o.banned?'YES':'no')+'</td><td>'+(o.banned?'<button class="btn" onclick="unban(\\''+o.ip+'\\')">unban</button>':'<button class="btn danger" onclick="ban(\\''+o.ip+'\\')">ban</button>')+'</td></tr>').join('');

    // Attack indicator
    const blockRate=p.connections.total>0?p.connections.blocked/p.connections.total:0;
    const ind=document.getElementById('attack-indicator');
    if(blockRate>0.5||p.rateLimiter.activeBans>10){ind.className='attack-indicator danger';ind.textContent='UNDER ATTACK — '+p.rateLimiter.activeBans+' IPs banned';}
    else if(blockRate>0.2||p.rateLimiter.activeBans>3){ind.className='attack-indicator warning';ind.textContent='ELEVATED THREAT';}
    else{ind.className='attack-indicator safe';ind.textContent='NORMAL';}

    document.getElementById('status').textContent='Last update: '+new Date().toLocaleTimeString();
  }catch(e){
    document.getElementById('status').textContent='Error: '+e.message;
  }
}

async function ban(ip){await fetch('/api/ban',{method:'POST',body:JSON.stringify({ip})});refresh();}
async function unban(ip){await fetch('/api/unban',{method:'POST',body:JSON.stringify({ip})});refresh();}
function manualBan(){const ip=document.getElementById('ban-ip').value.trim();if(ip)ban(ip);}
async function exportEvidence(){const r=await fetch('/api/report-evidence');const d=await r.json();const w=window.open('','_blank');w.document.write('<pre>'+JSON.stringify(d,null,2)+'</pre>');}

refresh();
setInterval(refresh,2000);
</script>
</body>
</html>`;
  }
}
