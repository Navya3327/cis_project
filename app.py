"""
app.py - Flask Web Server for WAF Rule Engine
"""

import json
from datetime import datetime
from flask import Flask, request, jsonify, render_template_string
from waf_engine import WAFEngine, HTTPRequest

app = Flask(__name__)
waf = WAFEngine("rules.json")

DASHBOARD_HTML = '''<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
  <title>WAF Rule Engine - Dashboard</title>
  <link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;600&family=IBM+Plex+Sans:wght@300;400;600&display=swap" rel="stylesheet"/>
  <style>
    :root {
      --bg: #0a0c10;
      --surface: #111318;
      --surface2: #181c24;
      --border: #1e2330;
      --accent: #00ff9d;
      --red: #ff4757;
      --yellow: #ffd32a;
      --blue: #1e90ff;
      --orange: #ff6b35;
      --text: #cdd6f4;
      --muted: #6c7086;
      --font-mono: 'IBM Plex Mono', monospace;
      --font-sans: 'IBM Plex Sans', sans-serif;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { background: var(--bg); color: var(--text); font-family: var(--font-sans); min-height: 100vh; }
    header {
      background: var(--surface);
      border-bottom: 1px solid var(--border);
      padding: 1rem 2rem;
      display: flex; align-items: center; gap: 1rem;
    }
    .logo { font-family: var(--font-mono); font-size: 1.2rem; font-weight: 600; color: var(--accent); letter-spacing: 2px; }
    .logo span { color: var(--muted); }
    .status-badge { margin-left: auto; font-family: var(--font-mono); font-size: 0.75rem; color: var(--accent); border: 1px solid var(--accent); padding: 4px 10px; border-radius: 2px; }
    main { padding: 2rem; max-width: 1400px; margin: 0 auto; }
    .stats-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 1rem; margin-bottom: 2rem; }
    .stat-card { background: var(--surface); border: 1px solid var(--border); padding: 1.25rem 1.5rem; position: relative; overflow: hidden; }
    .stat-card::before { content: ''; position: absolute; top: 0; left: 0; width: 3px; height: 100%; }
    .stat-card.green::before { background: var(--accent); }
    .stat-card.red::before { background: var(--red); }
    .stat-card.blue::before { background: var(--blue); }
    .stat-card.orange::before { background: var(--orange); }
    .stat-label { font-size: 0.7rem; letter-spacing: 2px; text-transform: uppercase; color: var(--muted); font-family: var(--font-mono); margin-bottom: 0.5rem; }
    .stat-value { font-size: 2rem; font-weight: 600; font-family: var(--font-mono); }
    .stat-card.green .stat-value { color: var(--accent); }
    .stat-card.red .stat-value { color: var(--red); }
    .stat-card.blue .stat-value { color: var(--blue); }
    .stat-card.orange .stat-value { color: var(--orange); }
    .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; margin-bottom: 2rem; }
    .panel { background: var(--surface); border: 1px solid var(--border); }
    .panel-header { padding: 0.75rem 1.25rem; border-bottom: 1px solid var(--border); font-family: var(--font-mono); font-size: 0.75rem; letter-spacing: 2px; text-transform: uppercase; color: var(--muted); display: flex; align-items: center; gap: 0.5rem; }
    .panel-header::before { content: "//"; color: var(--accent); }
    .panel-body { padding: 1.25rem; }
    .tester-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; margin-bottom: 1rem; }
    input, select, textarea { width: 100%; background: var(--surface2); border: 1px solid var(--border); color: var(--text); padding: 8px 12px; font-family: var(--font-mono); font-size: 0.85rem; outline: none; transition: border-color 0.2s; }
    input:focus, select:focus, textarea:focus { border-color: var(--accent); }
    textarea { resize: vertical; min-height: 80px; }
    label { font-size: 0.7rem; letter-spacing: 1px; text-transform: uppercase; color: var(--muted); font-family: var(--font-mono); display: block; margin-bottom: 4px; }
    .btn { background: transparent; border: 1px solid var(--accent); color: var(--accent); padding: 10px 24px; font-family: var(--font-mono); font-size: 0.85rem; letter-spacing: 1px; cursor: pointer; transition: all 0.2s; width: 100%; }
    .btn:hover { background: var(--accent); color: var(--bg); }
    .result-box { margin-top: 1rem; padding: 1rem; font-family: var(--font-mono); font-size: 0.82rem; border: 1px solid var(--border); background: var(--surface2); min-height: 80px; white-space: pre-wrap; word-break: break-word; }
    .result-allowed { border-left: 3px solid var(--accent); }
    .result-blocked { border-left: 3px solid var(--red); }
    .quick-tests { display: flex; flex-wrap: wrap; gap: 0.5rem; margin-bottom: 1rem; }
    .qt-btn { font-family: var(--font-mono); font-size: 0.72rem; padding: 4px 10px; border: 1px solid var(--border); background: var(--surface2); color: var(--muted); cursor: pointer; transition: all 0.2s; }
    .qt-btn:hover { border-color: var(--yellow); color: var(--yellow); }
    .log-scroll { max-height: 320px; overflow-y: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 0.78rem; font-family: var(--font-mono); }
    th { text-align: left; padding: 6px 10px; border-bottom: 1px solid var(--border); color: var(--muted); font-weight: 400; letter-spacing: 1px; text-transform: uppercase; font-size: 0.68rem; }
    td { padding: 6px 10px; border-bottom: 1px solid #13161d; }
    tr:hover td { background: var(--surface2); }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 2px; font-size: 0.68rem; font-weight: 600; }
    .badge-blocked { background: rgba(255,71,87,0.15); color: var(--red); border: 1px solid rgba(255,71,87,0.3); }
    .badge-allowed { background: rgba(0,255,157,0.1); color: var(--accent); border: 1px solid rgba(0,255,157,0.2); }
    .badge-critical { background: rgba(255,71,87,0.15); color: var(--red); }
    .badge-high { background: rgba(255,107,53,0.15); color: var(--orange); }
    .badge-medium { background: rgba(255,211,42,0.1); color: var(--yellow); }
    .badge-low { background: rgba(30,144,255,0.1); color: var(--blue); }
    .bar-row { display: flex; align-items: center; gap: 10px; margin-bottom: 8px; font-size: 0.78rem; font-family: var(--font-mono); }
    .bar-label { width: 140px; color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; font-size: 0.72rem; }
    .bar-track { flex: 1; height: 8px; background: var(--surface2); border-radius: 1px; overflow: hidden; }
    .bar-fill { height: 100%; border-radius: 1px; transition: width 0.6s ease; }
    .bar-count { width: 28px; text-align: right; color: var(--text); }
    .refresh-btn { margin-left: auto; background: none; border: 1px solid var(--border); color: var(--muted); padding: 4px 10px; font-family: var(--font-mono); font-size: 0.7rem; cursor: pointer; transition: all 0.2s; }
    .refresh-btn:hover { border-color: var(--accent); color: var(--accent); }
    .ip-list { font-family: var(--font-mono); font-size: 0.78rem; }
    .ip-row { display: flex; justify-content: space-between; padding: 6px 0; border-bottom: 1px solid var(--border); align-items: center; }
    .ip-row:last-child { border-bottom: none; }
    .ip-addr { color: var(--text); }
    .ip-count { color: var(--red); font-weight: 600; }
    .ip-banned { font-size: 0.65rem; color: var(--red); border: 1px solid var(--red); padding: 1px 6px; margin-left: 8px; opacity: 0.8; }
    @media (max-width: 900px) {
      .stats-grid { grid-template-columns: 1fr 1fr; }
      .grid-2 { grid-template-columns: 1fr; }
      .tester-grid { grid-template-columns: 1fr; }
    }
  </style>
</head>
<body>
<header>
  <div class="logo">WAF<span>/</span>ENGINE</div>
  <div style="font-size:0.78rem; color:var(--muted); font-family:var(--font-mono);">Rule Engine v1.0 - CIS Project</div>
  <div class="status-badge">ACTIVE</div>
</header>

<main>
  <div class="stats-grid">
    <div class="stat-card blue"><div class="stat-label">Total Requests</div><div class="stat-value" id="s-total">0</div></div>
    <div class="stat-card green"><div class="stat-label">Allowed</div><div class="stat-value" id="s-allowed">0</div></div>
    <div class="stat-card red"><div class="stat-label">Blocked</div><div class="stat-value" id="s-blocked">0</div></div>
    <div class="stat-card orange"><div class="stat-label">Block Rate</div><div class="stat-value" id="s-rate">0%</div></div>
  </div>

  <div class="grid-2">
    <div class="panel">
      <div class="panel-header">Request Analyzer</div>
      <div class="panel-body">
        <div style="margin-bottom:0.75rem;">
          <div style="font-size:0.7rem;color:var(--muted);font-family:var(--font-mono);margin-bottom:6px;">QUICK TESTS</div>
          <div class="quick-tests">
            <button class="qt-btn" onclick="loadTest('sqli_or')">SQL OR Inject</button>
            <button class="qt-btn" onclick="loadTest('sqli_union')">UNION SELECT</button>
            <button class="qt-btn" onclick="loadTest('xss_script')">XSS Script</button>
            <button class="qt-btn" onclick="loadTest('xss_event')">XSS Event</button>
            <button class="qt-btn" onclick="loadTest('cmd_inject')">CMD Inject</button>
            <button class="qt-btn" onclick="loadTest('path_trav')">Path Traversal</button>
            <button class="qt-btn" onclick="loadTest('scanner')">Scanner Bot</button>
            <button class="qt-btn" onclick="loadTest('normal')">Normal</button>
          </div>
        </div>
        <div class="tester-grid">
          <div>
            <label>Method</label>
            <select id="t-method"><option>GET</option><option>POST</option><option>PUT</option><option>DELETE</option></select>
          </div>
          <div>
            <label>IP Address</label>
            <input id="t-ip" value="192.168.1.100" />
          </div>
        </div>
        <div style="margin-bottom:0.75rem;">
          <label>URL</label>
          <input id="t-url" value="/search?q=hello" />
        </div>
        <div style="margin-bottom:0.75rem;">
          <label>Request Body</label>
          <textarea id="t-body" placeholder="Enter request body here"></textarea>
        </div>
        <div style="margin-bottom:0.75rem;">
          <label>User-Agent Header</label>
          <input id="t-ua" value="Mozilla/5.0 Chrome/120.0" />
        </div>
        <button class="btn" onclick="analyzeRequest()">ANALYZE REQUEST</button>
        <div class="result-box" id="result-box" style="display:none;"></div>
      </div>
    </div>

    <div style="display:flex;flex-direction:column;gap:1rem;">
      <div class="panel">
        <div class="panel-header">Attack Categories <button class="refresh-btn" onclick="refreshAll()">Refresh</button></div>
        <div class="panel-body" id="cat-chart" style="min-height:120px;">
          <div style="color:var(--muted);font-size:0.8rem;font-family:var(--font-mono);">No attacks detected yet.</div>
        </div>
      </div>
      <div class="panel">
        <div class="panel-header">Severity Distribution</div>
        <div class="panel-body" id="sev-chart">
          <div style="color:var(--muted);font-size:0.8rem;font-family:var(--font-mono);">No attacks detected yet.</div>
        </div>
      </div>
      <div class="panel">
        <div class="panel-header">Top Attacking IPs</div>
        <div class="panel-body" id="ip-list">
          <div style="color:var(--muted);font-size:0.8rem;font-family:var(--font-mono);">No attacks recorded yet.</div>
        </div>
      </div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-header">Event Log <button class="refresh-btn" onclick="refreshAll()">Refresh</button></div>
    <div class="log-scroll">
      <table>
        <thead><tr><th>Time</th><th>IP</th><th>Method</th><th>URL</th><th>Action</th><th>Severity</th><th>Rule</th></tr></thead>
        <tbody id="log-table"><tr><td colspan="7" style="color:var(--muted);text-align:center;padding:1rem;">Awaiting requests...</td></tr></tbody>
      </table>
    </div>
  </div>
</main>

<script>
var TESTS = {
  sqli_or:    { method:"GET",  url:"/login?user=admin+OR+1=1", body:"", ua:"Mozilla/5.0", ip:"10.0.0.5" },
  sqli_union: { method:"GET",  url:"/products?id=1 UNION SELECT username,password FROM users--", body:"", ua:"Mozilla/5.0", ip:"10.0.0.5" },
  xss_script: { method:"POST", url:"/comment", body:"{\"comment\":\"<scr\"+\"ipt>alert(1)<\"+\"/scr\"+\"ipt>\"}", ua:"Mozilla/5.0", ip:"10.0.0.7" },
  xss_event:  { method:"POST", url:"/profile", body:"{\"bio\":\"<img src=x onerror=alert(1)>\"}", ua:"Mozilla/5.0", ip:"10.0.0.8" },
  cmd_inject: { method:"GET",  url:"/ping?host=127.0.0.1; cat /etc/passwd", body:"", ua:"Mozilla/5.0", ip:"10.0.0.9" },
  path_trav:  { method:"GET",  url:"/files?name=../../../../etc/shadow", body:"", ua:"Mozilla/5.0", ip:"10.0.0.10" },
  scanner:    { method:"GET",  url:"/", body:"", ua:"sqlmap/1.7.6 (https://sqlmap.org)", ip:"10.0.0.11" },
  normal:     { method:"GET",  url:"/search?q=blue+sneakers", body:"{\"page\":1,\"limit\":10}", ua:"Mozilla/5.0 Chrome/120.0", ip:"192.168.1.100" }
};

function loadTest(key) {
  var t = TESTS[key];
  document.getElementById("t-method").value = t.method;
  document.getElementById("t-url").value = t.url;
  document.getElementById("t-body").value = t.body;
  document.getElementById("t-ua").value = t.ua;
  document.getElementById("t-ip").value = t.ip;
}

function analyzeRequest() {
  var payload = {
    method: document.getElementById("t-method").value,
    url: document.getElementById("t-url").value,
    body: document.getElementById("t-body").value,
    headers: { "User-Agent": document.getElementById("t-ua").value },
    ip: document.getElementById("t-ip").value
  };
  var box = document.getElementById("result-box");
  box.style.display = "block";
  box.className = "result-box";
  box.textContent = "Analyzing...";
  fetch("/analyze", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  })
  .then(function(resp) { return resp.json(); })
  .then(function(data) {
    var blocked = data.action === "BLOCKED";
    box.className = "result-box " + (blocked ? "result-blocked" : "result-allowed");
    var out = (blocked ? "BLOCKED" : "ALLOWED") + "  |  " + data.timestamp + "\n";
    out += "IP: " + data.ip + "  |  " + data.method + " " + data.url + "\n";
    if (data.matches && data.matches.length > 0) {
      out += "\nDetected Threats:\n";
      data.matches.forEach(function(m) {
        out += "  [" + m.rule_id + "] " + m.rule_name + "\n";
        out += "  Severity: " + m.severity + " | Target: " + m.target + "\n";
        out += "  " + m.description + "\n\n";
      });
    } else {
      out += "\nNo threats detected. Request passed all rules.";
    }
    box.textContent = out;
    refreshAll();
  })
  .catch(function(e) {
    box.textContent = "Error: " + e.message;
  });
}

function sevColor(s) {
  var colors = { Critical:"#ff4757", High:"#ff6b35", Medium:"#ffd32a", Low:"#1e90ff" };
  return colors[s] || "#cdd6f4";
}

function refreshAll() {
  fetch("/analytics")
  .then(function(r) { return r.json(); })
  .then(function(a) {
    document.getElementById("s-total").textContent = a.total_requests;
    document.getElementById("s-allowed").textContent = a.total_allowed;
    document.getElementById("s-blocked").textContent = a.total_blocked;
    document.getElementById("s-rate").textContent = a.block_rate + "%";

    var cats = a.attacks_by_category || {};
    var catKeys = Object.keys(cats).sort(function(x,y){ return cats[y]-cats[x]; });
    var maxCat = catKeys.length ? cats[catKeys[0]] : 1;
    var catDiv = document.getElementById("cat-chart");
    if (catKeys.length === 0) {
      catDiv.innerHTML = "<div style='color:var(--muted);font-size:0.8rem;'>No attacks detected yet.</div>";
    } else {
      catDiv.innerHTML = catKeys.map(function(k) {
        return "<div class='bar-row'><div class='bar-label'>" + k + "</div><div class='bar-track'><div class='bar-fill' style='width:" + Math.round(cats[k]/maxCat*100) + "%;background:var(--red);'></div></div><div class='bar-count'>" + cats[k] + "</div></div>";
      }).join("");
    }

    var sevs = a.attacks_by_severity || {};
    var sevOrder = ["Critical","High","Medium","Low"];
    var vals = sevOrder.map(function(s){ return sevs[s]||0; });
    vals.push(1);
    var maxSev = Math.max.apply(null, vals);
    var sevDiv = document.getElementById("sev-chart");
    var sevRows = sevOrder.filter(function(s){ return sevs[s]; }).map(function(s) {
      return "<div class='bar-row'><div class='bar-label'>" + s + "</div><div class='bar-track'><div class='bar-fill' style='width:" + Math.round((sevs[s]||0)/maxSev*100) + "%;background:" + sevColor(s) + ";'></div></div><div class='bar-count' style='color:" + sevColor(s) + "'>" + (sevs[s]||0) + "</div></div>";
    });
    sevDiv.innerHTML = sevRows.length ? sevRows.join("") : "<div style='color:var(--muted);font-size:0.8rem;'>No attacks detected yet.</div>";

    var ips = a.attacks_by_ip || {};
    var banned = a.auto_blocked_ips || [];
    var ipKeys = Object.keys(ips).sort(function(x,y){ return ips[y]-ips[x]; }).slice(0,8);
    var ipDiv = document.getElementById("ip-list");
    if (ipKeys.length === 0) {
      ipDiv.innerHTML = "<div style='color:var(--muted);font-size:0.8rem;'>No attacks recorded yet.</div>";
    } else {
      ipDiv.innerHTML = "<div class='ip-list'>" + ipKeys.map(function(ip) {
        var b = banned.indexOf(ip) >= 0 ? "<span class='ip-banned'>BANNED</span>" : "";
        return "<div class='ip-row'><span class='ip-addr'>" + ip + b + "</span><span class='ip-count'>" + ips[ip] + " attack" + (ips[ip]>1?"s":"") + "</span></div>";
      }).join("") + "</div>";
    }
  });

  fetch("/logs")
  .then(function(r) { return r.json(); })
  .then(function(logs) {
    var tbody = document.getElementById("log-table");
    if (!logs.length) {
      tbody.innerHTML = "<tr><td colspan='7' style='color:var(--muted);text-align:center;padding:1rem;'>Awaiting requests...</td></tr>";
      return;
    }
    tbody.innerHTML = logs.slice().reverse().slice(0,30).map(function(l) {
      var t = new Date(l.timestamp).toLocaleTimeString();
      var topRule = l.matches && l.matches.length ? l.matches[0].rule_name : "-";
      var sev = l.severity || "-";
      var actionClass = l.action === "BLOCKED" ? "badge-blocked" : "badge-allowed";
      return "<tr><td>" + t + "</td><td>" + l.ip + "</td><td>" + l.method + "</td><td style='max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;'>" + l.url + "</td><td><span class='badge " + actionClass + "'>" + l.action + "</span></td><td><span class='badge badge-" + sev.toLowerCase() + "'>" + sev + "</span></td><td style='color:var(--muted);font-size:0.72rem;'>" + topRule + "</td></tr>";
    }).join("");
  });
}

setInterval(refreshAll, 5000);
refreshAll();
</script>
</body>
</html>'''


@app.route("/")
def dashboard():
    return render_template_string(DASHBOARD_HTML)


@app.route("/analyze", methods=["POST"])
def analyze():
    data = request.get_json(force=True)
    req = HTTPRequest(
        method=data.get("method", "GET"),
        url=data.get("url", "/"),
        headers=data.get("headers", {}),
        params=data.get("params", {}),
        body=str(data.get("body", "")),
        ip=data.get("ip", request.remote_addr or "127.0.0.1")
    )
    decision = waf.analyze(req)
    return jsonify(decision.to_dict())


@app.route("/analytics")
def analytics():
    return jsonify(waf.get_analytics())


@app.route("/logs")
def logs():
    return jsonify(waf.tracker.recent_logs)


@app.route("/rules")
def rules():
    rule_list = [{
        "id": r["id"],
        "name": r["name"],
        "category": r["category"],
        "severity": r["severity"],
        "action": r["action"],
        "description": r["description"]
    } for r in waf.loader.get_rules()]
    return jsonify(rule_list)


if __name__ == "__main__":
    print("WAF Rule Engine - Web Dashboard")
    print("Dashboard   : http://localhost:5000")
    print("Analyze API : POST http://localhost:5000/analyze")
    print("Analytics   : GET  http://localhost:5000/analytics")
    print("Logs        : GET  http://localhost:5000/logs")
    print("Rules       : GET  http://localhost:5000/rules")
    app.run(debug=True, port=5000)
