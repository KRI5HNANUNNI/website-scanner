/**
 * CyberState - Global State Persistence Engine
 * Stores all scan results, form inputs, and page states across navigation
 * without losing data when switching pages.
 */
const CyberState = (function() {
    const PREFIX = 'cs_state_';
    const SCAN_HISTORY_KEY = 'cs_scan_results';
    const MAX_HISTORY = 20;

    function save(key, data) {
        try {
            sessionStorage.setItem(PREFIX + key, JSON.stringify({ ts: Date.now(), data }));
        } catch(e) { console.warn('[CyberState] Save failed:', e); }
    }

    function load(key) {
        try {
            const raw = sessionStorage.getItem(PREFIX + key);
            if (!raw) return null;
            const parsed = JSON.parse(raw);
            return parsed.data;
        } catch(e) { return null; }
    }

    function remove(key) {
        try { sessionStorage.removeItem(PREFIX + key); } catch(e) {}
    }

    function savePageState(page, state) {
        save('page_' + page, state);
    }

    function loadPageState(page) {
        return load('page_' + page);
    }

    // Save a full scan result to rolling history
    function saveScanResult(url, data) {
        try {
            let history = [];
            const raw = sessionStorage.getItem(SCAN_HISTORY_KEY);
            if (raw) history = JSON.parse(raw);
            
            // Remove duplicate for same URL
            history = history.filter(h => h.url !== url);
            history.unshift({ url, data, ts: Date.now() });
            if (history.length > MAX_HISTORY) history = history.slice(0, MAX_HISTORY);
            sessionStorage.setItem(SCAN_HISTORY_KEY, JSON.stringify(history));
        } catch(e) {}
    }

    function getLastScan(url) {
        try {
            const raw = sessionStorage.getItem(SCAN_HISTORY_KEY);
            if (!raw) return null;
            const history = JSON.parse(raw);
            if (url) return history.find(h => h.url === url) || null;
            return history[0] || null;
        } catch(e) { return null; }
    }

    function getAllScans() {
        try {
            const raw = sessionStorage.getItem(SCAN_HISTORY_KEY);
            return raw ? JSON.parse(raw) : [];
        } catch(e) { return []; }
    }

    // Save form state for a given page
    function saveFormState(formId) {
        const form = document.getElementById(formId);
        if (!form) return;
        const state = {};
        form.querySelectorAll('input, select, textarea').forEach(el => {
            if (el.name && el.type !== 'submit' && el.type !== 'button' && el.type !== 'file') {
                state[el.name] = el.type === 'checkbox' ? el.checked : el.value;
            }
        });
        const page = window.location.pathname;
        const pageState = loadPageState(page) || {};
        pageState[formId] = state;
        savePageState(page, pageState);
    }

    function restoreFormState(formId) {
        const form = document.getElementById(formId);
        if (!form) return false;
        const page = window.location.pathname;
        const pageState = loadPageState(page);
        if (!pageState || !pageState[formId]) return false;
        const state = pageState[formId];
        Object.keys(state).forEach(name => {
            const el = form.querySelector(`[name="${name}"]`);
            if (!el) return;
            if (el.type === 'checkbox') el.checked = state[name];
            else el.value = state[name];
        });
        return true;
    }

    // Auto-hook all forms on current page
    function autoHook() {
        document.querySelectorAll('form[id]').forEach(form => {
            restoreFormState(form.id);
            form.addEventListener('input', () => saveFormState(form.id));
            form.addEventListener('change', () => saveFormState(form.id));
        });
        // Also restore last scan result display if stored
        _restoreResultBadge();
    }

    function _restoreResultBadge() {
        const badge = document.getElementById('cs_last_scan_badge');
        if (!badge) return;
        const last = getLastScan(null);
        if (!last) return;
        const url = last.url;
        const score = last.data && last.data.security_score;
        const risk = last.data && last.data.risk;
        badge.innerHTML = `<span style="color:var(--text-muted);font-size:0.75rem;font-family:var(--font-mono);">
            LAST: <a href="/?scan_id=${last.data && last.data.scan_id || ''}" style="color:var(--neon-blue);text-decoration:none;">${url.replace('https://','').replace('http://','').substring(0,30)}</a>
            &nbsp;<span class="risk-badge risk-${risk||'low'}">${score||'?'}/100</span></span>`;
        badge.style.display = 'inline-flex';
    }

    return { save, load, remove, savePageState, loadPageState, saveScanResult, getLastScan, getAllScans, saveFormState, restoreFormState, autoHook };
})();

// Auto-initialize on every page load / AJAX navigation
window.addEventListener('contentUpdated', () => CyberState.autoHook());
document.addEventListener('DOMContentLoaded', () => CyberState.autoHook());
