/**
 * PhishWatch dashboard: listens to the feed, draws the lists and the charts.
 */

class PhishWatchDashboard {
    constructor() {
        this.socket = io();
        this.detections = [];
        this.monitoring = false;
        this.charts = {};
        this.init();
    }

    init() {
        this.bindUI();
        this.bindSocket();
        this.initCharts();
        this.fetchStatus();
        setInterval(() => { if (this.monitoring) this.fetchReading(); }, 2000);
    }

    bindUI() {
        document.querySelectorAll('.nav-item').forEach(el => {
            el.addEventListener('click', e => { e.preventDefault(); this.switchView(el.dataset.view); });
        });
        document.getElementById('toggleMonitor').addEventListener('click', () => this.toggleMonitoring());
        ['filterRisk', 'filterSource'].forEach(id => {
            const el = document.getElementById(id);
            if (el) el.addEventListener('change', () => this.applyFilters());
        });
        document.getElementById('btnExportCSV').addEventListener('click', () => { window.open('/api/v2/export?format=csv', '_blank'); });
        document.getElementById('btnRefresh').addEventListener('click', () => this.fetchDetections());
        document.getElementById('btnAnalyze').addEventListener('click', () => this.analyzeDomain());
        document.getElementById('analyzeDomain').addEventListener('keypress', e => { if (e.key === 'Enter') this.analyzeDomain(); });
        document.getElementById('modalClose').addEventListener('click', () => this.closeModal());
        document.getElementById('modalOverlay').addEventListener('click', e => { if (e.target === e.currentTarget) this.closeModal(); });
    }

    bindSocket() {
        this.socket.on('connect', () => console.log('[WS] Connected'));
        this.socket.on('new_detection', det => {
            this.detections.unshift(det);
            if (this.detections.length > 500) this.detections.pop();
            this.renderFeed();
            this.renderTable();
            this.renderThreatFeed();
            this.updateCharts();
            this.showToast(det);
        });
        this.socket.on('stats_update', stats => this.updateStats(stats));
    }

    switchView(name) {
        document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
        document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
        const view = document.getElementById(`view-${name}`);
        if (view) view.classList.add('active');
        const nav = document.querySelector(`.nav-item[data-view="${name}"]`);
        if (nav) nav.classList.add('active');
        const titles = { dashboard: 'Dashboard', detections: 'Detections', threats: 'Highest risk', analyze: 'Check a name' };
        document.getElementById('viewTitle').textContent = titles[name] || 'Dashboard';
    }

    async toggleMonitoring() {
        const endpoint = this.monitoring ? '/api/v2/stop' : '/api/v2/start';
        try {
            const res = await fetch(endpoint, { method: 'POST' });
            const data = await res.json();
            this.monitoring = data.active;
            this.updateMonitorUI();
            this.fetchReading();
        } catch (err) { console.error('Toggle error:', err); }
    }

    updateMonitorUI() {
        const btn = document.getElementById('toggleMonitor');
        const dot = document.getElementById('statusDot');
        const label = document.getElementById('statusLabel');
        if (this.monitoring) {
            btn.textContent = 'Stop monitoring'; btn.classList.add('active');
            dot.classList.add('active'); label.textContent = 'Monitoring';
        } else {
            btn.textContent = 'Start monitoring'; btn.classList.remove('active');
            dot.classList.remove('active'); label.textContent = 'Not monitoring';
        }
    }

    updateStats(stats) {
        this.monitoring = stats.monitoring;
        this.updateMonitorUI();
        this.setText('sTotalDetections', stats.total || 0);
        this.setText('sCritical', stats.critical || 0);
        this.setText('sHigh', stats.high || 0);
        this.setText('sAvgRisk', stats.avg_risk || 0);
    }

    renderFeed() {
        const container = document.getElementById('detectionFeed');
        const filtered = this.getFiltered();
        if (!filtered.length) {
            const why = this.detections.length ? 'No name matches these filters.' : 'Nothing yet. Choose Start monitoring and the names appear here as they are found.';
            container.innerHTML = `<div class="feed__empty"><p>${why}</p></div>`;
            return;
        }
        container.innerHTML = filtered.slice(0, 80).map(d => {
            const rc = this.riskClass(d);
            const time = this.timeAgo(d.timestamp);
            const targetBadge = `<span>${this.imitates(d)}</span>`;
            const icsBadge = d.ics_targeted ? `<span>Industrial</span>` : '';
            return `<div class="feed-item" onclick="dashboard.showDetail(${d.id})">
                <div>
                    <div class="feed-item__domain">${this.esc(d.domain)}</div>
                    <div class="feed-item__meta">
                        <span>${d.source}</span>
                        <span>${time}</span>
                        ${targetBadge}${icsBadge}
                    </div>
                </div>
                <span class="risk-pill risk-pill--${rc}">${d.risk_score}</span>
            </div>`;
        }).join('');
    }

    renderTable() {
        const tbody = document.getElementById('detectionsBody');
        if (!tbody) return;
        document.getElementById('detectionsEmpty').hidden = this.detections.length > 0;
        tbody.innerHTML = this.detections.slice(0, 200).map(d => {
            const rc = this.riskClass(d);
            return `<tr onclick="dashboard.showDetail(${d.id})" style="cursor:pointer">
                <td class="mono">${this.esc(d.domain)}</td>
                <td><span class="risk-pill risk-pill--${rc}">${d.risk_score}</span></td>
                <td>${this.level(d.threat_level)}</td>
                <td>${d.source}</td>
                <td>${this.brand(d.similarity?.target) || 'No brand'}</td>
                <td>${this.timeAgo(d.timestamp)}</td>
            </tr>`;
        }).join('');
    }

    renderThreatFeed() {
        const container = document.getElementById('threatFeed');
        if (!container) return;
        const critical = this.detections.filter(d => d.risk_score >= 80);
        if (!critical.length) {
            container.innerHTML = '<div class="feed__empty"><p>No name has scored 80 or more yet.</p></div>';
            return;
        }
        container.innerHTML = critical.slice(0, 50).map(d => {
            const rc = this.riskClass(d);
            return `<div class="feed-item" onclick="dashboard.showDetail(${d.id})">
                <div>
                    <div class="feed-item__domain">${this.esc(d.domain)}</div>
                    <div class="feed-item__meta">
                        <span>${this.level(d.threat_level)}</span>
                        <span>${this.imitates(d)}</span>
                        <span>${this.timeAgo(d.timestamp)}</span>
                        ${d.homograph?.detected ? '<span>Look-alike letters</span>' : ''}
                        ${d.ics_targeted ? '<span>Industrial</span>' : ''}
                    </div>
                </div>
                <span class="risk-pill risk-pill--${rc}">${d.risk_score}</span>
            </div>`;
        }).join('');
    }

    showDetail(id) {
        const d = this.detections.find(x => x.id === id);
        if (!d) return;
        const body = document.getElementById('modalBody');

        let icsSection = '';
        if (d.ics_targeted) {
            icsSection = `<div class="detail-ics">
                <h4>Aimed at industrial systems</h4>
                <div class="detail-grid">
                    <div class="detail-item"><label>Category</label><span>${d.ics_category || 'None'}</span></div>
                    <div class="detail-item"><label>Sector</label><span>${d.ics_sector || 'None'}</span></div>
                    <div class="detail-item"><label>Vendors</label><span class="mono">${(d.ics_vendors || []).join(', ') || 'None'}</span></div>
                    <div class="detail-item"><label>Protocols</label><span class="mono">${(d.ics_protocols || []).join(', ') || 'None'}</span></div>
                    <div class="detail-item"><label>ATT&amp;CK for ICS</label><span class="mono">${(d.ics_mitre || []).join(', ') || 'None'}</span></div>
                </div>
            </div>`;
        }

        body.innerHTML = `
            <div class="result-header">
                <span class="risk-pill risk-pill--big risk-pill--${this.riskClass(d)}">${d.risk_score}</span>
                <div>
                    <div style="font-family:var(--font-mono); font-size:1.05rem; color:var(--text-0); overflow-wrap:anywhere">${this.esc(d.domain)}</div>
                    ${this.readsAs(d.domain, d.readable, d.homograph?.chars)}
                    <div style="font-size:0.82rem; color:var(--text-2)">${this.level(d.threat_level)}, from ${d.source === 'Certificates' ? 'a certificate' : d.source}, ${new Date(d.timestamp).toLocaleString('en-GB')}</div>
                </div>
            </div>
            <div class="detail-grid" style="margin-top:1rem">
                <div class="detail-item"><label>Imitates</label><span>${this.brand(d.similarity?.target) || 'No brand'}</span></div>
                <div class="detail-item"><label>Likeness</label><span>${d.similarity?.score || 0}%</span></div>
                <div class="detail-item"><label>Entropy</label><span class="mono">${(d.entropy || 0).toFixed(2)}</span></div>
                <div class="detail-item"><label>IP address</label><span class="mono">${d.ip_address || 'No answer in DNS'}</span></div>
                <div class="detail-item"><label>Look-alike letters</label><span>${this.lookalikes(d.homograph?.chars) || 'None'}</span></div>
                <div class="detail-item"><label>Log</label><span>${this.esc(d.log) || 'None'}</span></div>
            </div>
            ${icsSection}
            <div style="margin-top:1rem">
                <h4 class="detail-h">Found in the name</h4>
                <ul class="found">
                    ${(d.risk_factors || []).map(f => `<li>${this.esc(this.factor(f))}</li>`).join('') || '<li>None of the words or endings</li>'}
                </ul>
            </div>`;
        document.getElementById('modalOverlay').classList.add('active');
    }

    closeModal() { document.getElementById('modalOverlay').classList.remove('active'); }

    async analyzeDomain() {
        const input = document.getElementById('analyzeDomain');
        const domain = input.value.trim();
        if (!domain) return;
        const resultDiv = document.getElementById('analyzeResult');
        resultDiv.classList.remove('hidden');
        resultDiv.innerHTML = '<p style="color:var(--text-2)">Checking…</p>';
        try {
            const res = await fetch('/api/v2/analyze', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ domain }) });
            const data = await res.json();
            if (!res.ok || data.risk_score === undefined) throw new Error(data.error || res.status);
            let icsHtml = '';
            if (data.ics_context) {
                const ctx = data.ics_context;
                icsHtml = `<div class="result-section">
                    <h4>Aimed at industrial systems</h4>
                    <ul><li>Category: ${ctx.category || 'None'}</li><li>Sector: ${ctx.sector || 'None'}</li><li>Vendors: ${(ctx.vendors || []).join(', ') || 'None'}</li><li>ATT&amp;CK for ICS: ${(ctx.mitre_techniques || []).join(', ') || 'None'}</li></ul>
                </div>`;
            }
            resultDiv.innerHTML = `
                <div class="result-header">
                    <span class="risk-pill risk-pill--big risk-pill--${this.riskClass(data)}">${data.risk_score}</span>
                    <div>
                        <div style="font-family:var(--font-mono); font-size:1.1rem; color:var(--text-0); overflow-wrap:anywhere">${this.esc(domain)}</div>
                        ${this.readsAs(domain, data.readable, data.lookalikes)}
                        <div style="color:var(--text-2)">${this.level(data.threat_level)} risk</div>
                    </div>
                </div>
                <div class="result-sections" style="margin-top:1rem">
                    ${icsHtml}
                    <div class="result-section"><h4>What to do</h4><ul>${(data.recommendations || []).map(r => `<li>${this.esc(r)}</li>`).join('')}</ul></div>
                </div>`;
        } catch (err) { console.error('Check error:', err); resultDiv.innerHTML = '<p style="color:var(--red)">The server gave no score. See whether PhishWatch is still running, then try again.</p>'; }
    }

    initCharts() {
        Chart.defaults.color = '#4b6068'; Chart.defaults.borderColor = '#d3dde0'; Chart.defaults.font.family = "'Jost', system-ui, sans-serif"; Chart.defaults.font.size = 13;
        const riskCtx = document.getElementById('chartRisk');
        if (riskCtx) {
            this.charts.risk = new Chart(riskCtx, {
                type: 'doughnut',
                data: { labels: ['Critical', 'High', 'Medium', 'Low'], datasets: [{ data: [0,0,0,0], backgroundColor: ['#a8241b','#b8641c','#c6a55a','#a9b9be'], borderWidth: 0 }] },
                options: { responsive: true, maintainAspectRatio: false, cutout: '70%', plugins: { legend: { position: 'bottom', labels: { boxWidth: 12, padding: 12 } } } }
            });
        }
        const timeCtx = document.getElementById('chartTimeline');
        if (timeCtx) {
            this.charts.timeline = new Chart(timeCtx, {
                type: 'bar',
                data: { labels: Array.from({length:12},(_,i)=>`${i*2}:00`), datasets: [{ label: 'Detections', data: new Array(12).fill(0), backgroundColor: '#0b6170' }] },
                options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { x: { grid: { display: false } }, y: { beginAtZero: true, grid: { color: '#d3dde0' }, ticks: { precision: 0 } } } }
            });
        }
    }

    updateCharts() {
        if (this.charts.risk) {
            const c = ['critical', 'high', 'medium', 'low'].map(l => this.detections.filter(d => this.riskClass(d) === l).length);
            this.charts.risk.data.datasets[0].data = c; this.charts.risk.update('none');
        }
        if (this.charts.timeline) {
            const buckets = new Array(12).fill(0);
            this.detections.forEach(d => { try { buckets[Math.floor(new Date(d.timestamp).getHours()/2)]++; } catch{} });
            this.charts.timeline.data.datasets[0].data = buckets; this.charts.timeline.update('none');
        }
    }

    getFiltered() {
        let list = [...this.detections];
        const risk = document.getElementById('filterRisk')?.value || 'all';
        const source = document.getElementById('filterSource')?.value || 'all';
        if (risk !== 'all') list = list.filter(d => this.riskClass(d) === risk);
        if (source !== 'all') list = list.filter(d => d.source.toLowerCase() === source);
        return list;
    }

    applyFilters() { this.renderFeed(); }

    showToast(d) {
        if (!['critical', 'high'].includes(this.riskClass(d))) return;
        const container = document.getElementById('toastContainer');
        const toast = document.createElement('div');
        toast.className = 'toast';
        toast.innerHTML = `<div class="toast__title">${this.level(d.threat_level)} risk</div><div class="toast__domain">${this.esc(d.domain)}</div><div class="toast__score">${d.risk_score} of 100${d.similarity?.target ? ', imitates ' + this.brand(d.similarity.target) : ''}</div>`;
        container.appendChild(toast);
        setTimeout(() => toast.remove(), 6000);
    }

    // How much has been read, so that a quiet list is not mistaken for a program that has stopped
    async fetchReading() {
        let c;
        try { c = (await (await fetch('/api/v2/status')).json()).certificates; } catch { return; }
        const line = document.getElementById('statusRead');
        line.hidden = !this.monitoring;
        line.textContent = c.silent ? 'The certificate logs do not answer. It keeps trying.'
            : c.read ? `${c.read.toLocaleString('en-GB')} certificates read, the latest from ${new Date(c.latest).toLocaleTimeString('en-GB')}`
            : 'Connecting to the certificate logs';
    }

    async fetchStatus() {
        try { const res = await fetch('/api/v2/status'); const data = await res.json(); this.monitoring = data.monitoring; this.updateMonitorUI(); this.updateStats(data.stats); } catch {}
        this.fetchDetections();
    }

    async fetchDetections() {
        try { const res = await fetch('/api/v2/detections?limit=200'); const data = await res.json(); this.detections = data.detections || []; this.renderFeed(); this.renderTable(); this.renderThreatFeed(); this.updateCharts(); } catch (err) { console.error('Fetch error:', err); }
    }

    setText(id, val) { const el = document.getElementById(id); if (el) el.textContent = val; }
    brand(b) {
        const spelt = { abb: 'ABB', aveva: 'AVEVA', factorytalk: 'FactoryTalk', 'ge-digital': 'GE Digital', github: 'GitHub', linkedin: 'LinkedIn', paypal: 'PayPal', stackoverflow: 'Stack Overflow', whatsapp: 'WhatsApp' };
        return b ? spelt[b] || b[0].toUpperCase() + b.slice(1) : '';
    }
    imitates(d) { const b = this.brand(d.similarity?.target); return b ? `Imitates ${b}` : 'No brand'; }
    // a coded name as the eye would read it, with the letters that are not what they seem marked
    readsAs(domain, readable, chars) {
        if (!readable || (readable === domain && !Object.keys(chars || {}).length)) return '';
        const letters = [...readable].map(c => c in (chars || {}) ? `<mark>${this.esc(c)}</mark>` : this.esc(c)).join('');
        return `<div class="reads">Reads as <span class="mono">${letters}</span></div>`;
    }
    lookalikes(chars) {
        const code = c => 'U+' + c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0');
        return Object.entries(chars || {}).map(([odd, plain]) => `${this.esc(odd)} (${code(odd)}) for ${this.esc(plain)}`).join(', ');
    }
    // what the analyzer writes for the score, in the words of the page
    factor(f) { return f.replace(/^Suspicious keyword: /, 'the word ').replace(/^Suspicious TLD: /, 'the ending ').replace('Excessive', 'many').replace('Unusually long domain', 'a very long name').replace(/^High entropy/, 'random letters'); }
    level(l) { return l ? l[0] + l.slice(1).toLowerCase() : ''; }
    riskClass(d) { const l = d.threat_level.toLowerCase(); return l === 'minimal' ? 'low' : l; }
    timeAgo(ts) { const s = Math.floor((Date.now() - new Date(ts).getTime()) / 1000); if (s<60) return s+'s ago'; if (s<3600) return Math.floor(s/60)+'m ago'; if (s<86400) return Math.floor(s/3600)+'h ago'; return Math.floor(s/86400)+'d ago'; }
    esc(str) { const d = document.createElement('div'); d.textContent = str || ''; return d.innerHTML; }
}

document.addEventListener('DOMContentLoaded', () => { window.dashboard = new PhishWatchDashboard(); });
