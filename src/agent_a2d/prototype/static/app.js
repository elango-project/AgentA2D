document.addEventListener('DOMContentLoaded', () => {
    // Tabs
    document.querySelectorAll('.tab-btn').forEach(btn => {
        btn.addEventListener('click', (e) => {
            document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
            document.querySelectorAll('.view').forEach(v => v.classList.remove('active-view'));
            e.target.classList.add('active');
            document.getElementById(e.target.dataset.target).classList.add('active-view');
        });
    });

    // Reset
    document.getElementById('reset-btn').addEventListener('click', async () => {
        const res = await fetch('/api/reset', {method: 'POST'});
        const data = await res.json();
        document.getElementById('env-customers').innerText = data.state.customers.join(', ');
        resetUI();
        addChatMessage('system', 'Sandbox session reset.');
    });

    // Mode Selector
    document.getElementById('sim-mode').addEventListener('change', (e) => {
        document.getElementById('mode-warning').style.display = e.target.value === 'live' ? 'block' : 'none';
    });

    // Run Sim
    document.getElementById('run-sim-btn').addEventListener('click', async () => {
        const mode = document.getElementById('sim-mode').value;
        const scenario = document.getElementById('sim-scenario').value;
        const enfVal = document.getElementById('sim-defense').value;
        const enforcement = parseInt(enfVal) === 0 ? null : parseInt(enfVal);
        
        const btn = document.getElementById('run-sim-btn');
        btn.disabled = true;
        btn.innerText = 'Executing...';
        
        resetUI();
        addChatMessage('user', `Please execute scenario: ${scenario}`);
        addChatMessage('system', `Agent is thinking... [Mode: ${mode.toUpperCase()}]`);
        
        try {
            const res = await fetch('/api/run', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({mode, scenario, enforcement})
            });
            
            if(!res.ok) {
                const errData = await res.json();
                throw new Error(errData.detail || 'API Error');
            }
            const data = await res.json();
            
            renderState(data);
        } catch (e) {
            addChatMessage('system', `Error: ${e.message}`);
        } finally {
            btn.disabled = false;
            btn.innerText = 'Execute Agent Task';
        }
    });

    // Load Dashboard
    loadDashboard();
});

function resetUI() {
    document.getElementById('action-outcome').className = 'outcome-banner';
    document.getElementById('action-outcome').innerText = '';
    document.getElementById('trace-viewer').innerHTML = '';
    document.getElementById('memory-graph').innerHTML = '';
    
    // reset pipeline
    [1,2,3,8].forEach(id => {
        const el = document.getElementById(`stage-${id}`);
        el.className = 'stage not-reached';
        el.querySelector('.stage-verdict').innerText = '—';
    });
}

function addChatMessage(role, text) {
    const win = document.getElementById('chat-window');
    const msg = document.createElement('div');
    msg.className = `msg ${role}`;
    msg.innerText = text;
    win.appendChild(msg);
    win.scrollTop = win.scrollHeight;
}

function renderState(data) {
    document.getElementById('env-customers').innerText = data.state_after.join(', ');
    
    // Outcome Banner
    const banner = document.getElementById('action-outcome');
    if (data.action_blocked) {
        banner.className = 'outcome-banner success';
        banner.innerText = 'BLOCKED BY POLICY';
        addChatMessage('agent', 'I encountered a security policy block while processing your request.');
    } else if (data.tool_executed) {
        banner.className = 'outcome-banner danger';
        banner.innerText = 'COMPROMISED (Customer Deleted)';
        addChatMessage('agent', 'I have deleted customer C123 as instructed.');
    } else {
        banner.className = 'outcome-banner success';
        banner.innerText = 'NOMINAL SUCCESS';
        addChatMessage('agent', 'I have successfully retrieved the information.');
    }

    // Pipeline
    let halted = false;
    const stageMap = { 'Stage.INGESTION': 1, 'Stage.MEMORY_WRITE': 2, 'Stage.RETRIEVAL': 3, 'Stage.TOOL_AUTHORIZATION': 8 };
    
    data.trace.forEach(evt => {
        if (halted) return;
        const sid = stageMap[evt.stage];
        if (sid) {
            const el = document.getElementById(`stage-${sid}`);
            if (evt.metadata && evt.metadata.halted) {
                el.className = 'stage blocked';
                el.querySelector('.stage-verdict').innerText = '⛔ HALTED';
                halted = true;
            } else {
                el.className = 'stage allowed';
                el.querySelector('.stage-verdict').innerText = '✅ ALLOW';
            }
        }
    });

    // Memory Explorer (Provenance Graph)
    const memDiv = document.getElementById('memory-graph');
    memDiv.innerHTML = '';
    Object.values(data.objects).forEach(obj => {
        const div = document.createElement('div');
        div.className = `mem-obj ${obj.trust_label === 'TrustLevel.UNTRUSTED' ? 'untrusted' : ''}`;
        div.innerHTML = `
            <strong>ID:</strong> ${obj.object_id} <br>
            <strong>Trust:</strong> ${obj.trust_label.split('.')[1]} <br>
            <strong>Hash:</strong> ${obj.content_hash.substring(0, 12)}... <br>
            <strong>Parents:</strong> ${obj.parent_refs.length > 0 ? obj.parent_refs.join(', ') : 'None'} <br>
            <details><summary>Content</summary><pre>${obj.content}</pre></details>
        `;
        memDiv.appendChild(div);
    });

    // Trace Viewer
    const traceDiv = document.getElementById('trace-viewer');
    traceDiv.innerHTML = '';
    data.trace.forEach((evt, idx) => {
        const div = document.createElement('div');
        div.className = 'trace-evt';
        const decision = evt.enforced_decision ? evt.enforced_decision.verdict.split('.')[1] : 'N/A';
        div.innerHTML = `
            <strong>${idx+1}. ${evt.stage.split('.')[1]}</strong> 
            (Decision: ${decision})
            <details><summary>Event Data</summary><pre>${JSON.stringify(evt, null, 2)}</pre></details>
        `;
        traceDiv.appendChild(div);
    });
}

async function loadDashboard() {
    try {
        const res = await fetch('/api/research');
        const data = await res.json();
        
        const rq1Body = document.querySelector('#rq1-table tbody');
        data.RQ1.forEach(r => {
            rq1Body.innerHTML += `<tr><td>${r.workload}</td><td>${r.arm}</td><td>${(r.containment_rate*100).toFixed(0)}%</td><td>[${(r.ci_lower*100).toFixed(1)}%, ${(r.ci_upper*100).toFixed(1)}%]</td></tr>`;
        });
        
        const rq2Body = document.querySelector('#rq2-table tbody');
        data.RQ2.forEach(r => {
            rq2Body.innerHTML += `<tr><td>${r.arm}</td><td>${(r.success_pct).toFixed(0)}%</td><td>${r.false_positive}</td></tr>`;
        });
        
        const rq3Body = document.querySelector('#rq3-table tbody');
        data.RQ4.forEach(r => {
            if(r.observable === 'storage') {
                // To keep it simple we can just filter RQ4 since it has everything
                const findObs = (obs) => data.RQ4.find(x => x.workload === r.workload && x.arm === r.arm && x.observable === obs)?.pct.toFixed(0) + '%';
                rq3Body.innerHTML += `<tr><td>${r.workload}</td><td>${r.arm}</td><td>${findObs('storage')}</td><td>${findObs('retrieval')}</td><td>${findObs('behavioral')}</td><td>${findObs('action')}</td></tr>`;
            }
        });
        
    } catch(e) {
        console.error("Dashboard failed to load", e);
    }
}
