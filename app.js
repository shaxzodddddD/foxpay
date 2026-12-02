// Foxpay Enterprise Autonomous OS — Frontend Controller
let ACTIVE_API_KEY = localStorage.getItem('foxpay_api_key') || '';
let ACTIVE_TENANT_ID = localStorage.getItem('foxpay_tenant_id') || '';
let ACTIVE_ENTITY_TYPE = localStorage.getItem('foxpay_entity_type') || 'company';

const TEN_BANK_MODULES_DATA = [
    { id: "01", title: "Instant Interbank Clearing", fee: "0.20%", sla: "0.001ms", desc: "Banklararo sof saldoni (Net Settlement) kun oxirini kutmasdan millisekundlarda yopish." },
    { id: "02", title: "Automated Corporate Accounting", fee: "0.50%", sla: "0.005ms", desc: "Yuridik mijozlarning barcha tranzaksiyalarini 1C, SAP va ERP provodkalariga avtomatik oʻgirish." },
    { id: "03", title: "AI Credit Scoring & Risk Engine", fee: "0.30%", sla: "0.010ms", desc: "Pul oqimi dinamikasi asosida mijozning kredit toʻlov qobiliyatini soniyada baholash." },
    { id: "04", title: "No-Code Financial Product Builder", fee: "0.40%", sla: "0.002ms", desc: "Dasturchi yollamasdan kredit, BNPL (boʻlib toʻlash), lizing va depozit tariflarini yaratish." },
    { id: "05", title: "Cross-Border FX & Liquidity Router", fee: "0.25%", sla: "0.001ms", desc: "Xalqaro valyuta konvertatsiyasi va likvidlik oqimini minimal spred bilan marshrutlash." },
    { id: "06", title: "Smart Escrow & Trade Finance", fee: "1.00%", sla: "0.003ms", desc: "Yirik B2B shartnomalar va xalqaro savdo uchun aqlli akkreditiv hisob-kitoblarini boshqarish." },
    { id: "07", title: "Real-Time AML & Fraud Shield", fee: "0.10%", sla: "0.001ms", desc: "Shubhali tranzaksiyalarni toʻlov amalga oshishidan oldin neyrotarmoq orqali bloklash." },
    { id: "08", title: "Automated Tax & Regulatory Reporting", fee: "0.30%", sla: "0.008ms", desc: "Markaziy bank va soliq organlari uchun majburiy hisobotlarni xatosiz generatsiya qilish." },
    { id: "09", title: "Merchant & E-Commerce Acquiring Hub", fee: "4.00%", sla: "0.002ms", desc: "Internet-doʻkonlar va platformalarga bitta API orqali global toʻlov qabul qilishni ulash." },
    { id: "10", title: "Treasury & Idle Cash Yield Optimizer", fee: "0.20%", sla: "0.004ms", desc: "Bank gʻaznasidagi boʻsh turgan likvidlikni avtomatik taqsimlab daromad olish." }
];

document.addEventListener('DOMContentLoaded', () => {
    renderBankModules();
    updateSessionBanner();
    calculatePreview();
});

function updateSessionBanner() {
    const statusBox = document.getElementById('sessionStatusBadge');
    const keyDisplay = document.getElementById('activeKeyDisplay');
    if (ACTIVE_API_KEY) {
        statusBox.innerHTML = `<span class="w-2 h-2 rounded-full bg-emerald-400"></span> Faol Tugun: <strong>${ACTIVE_TENANT_ID}</strong> (${ACTIVE_ENTITY_TYPE.toUpperCase()})`;
        keyDisplay.innerText = ACTIVE_API_KEY.slice(0, 14) + '••••••••••••';
    } else {
        statusBox.innerHTML = `<span class="w-2 h-2 rounded-full bg-amber-400"></span> Demo Sandbox Rejimi (API kalit olish uchun roʻyxatdan oʻting)`;
        keyDisplay.innerText = 'Kalit ulanmagan';
    }
}

function renderBankModules() {
    const grid = document.getElementById('bankModulesContainer');
    if (!grid) return;
    grid.innerHTML = TEN_BANK_MODULES_DATA.map(m => `
        <div class="glass-panel p-6 rounded-2xl flex flex-col justify-between group">
            <div>
                <div class="flex items-center justify-between mb-3">
                    <span class="px-2.5 py-1 rounded-lg bg-orange-500/15 text-orange-400 text-xs font-black">MODUL #${m.id}</span>
                    <span class="text-[11px] font-mono text-slate-400">${m.sla}</span>
                </div>
                <h4 class="text-base font-bold text-white group-hover:text-cyan-400 transition">${m.title}</h4>
                <p class="text-xs text-slate-400 mt-2 leading-relaxed">${m.desc}</p>
            </div>
            <div class="mt-5 pt-3 border-t border-slate-800/80 flex items-center justify-between">
                <span class="text-[11px] text-slate-400">Tarif: <strong class="text-white">${m.fee}</strong></span>
                <button onclick="testBankModule('${m.id}')" class="text-xs font-bold text-cyan-400 hover:underline">
                    API Sinash &rarr;
                </button>
            </div>
        </div>
    `).join('');
}

function switchWorkspaceTab(tabName) {
    document.querySelectorAll('.workspace-panel').forEach(el => el.classList.add('hidden'));
    document.querySelectorAll('.tab-btn').forEach(btn => btn.classList.remove('active'));
    document.getElementById(`panel-${tabName}`).classList.remove('hidden');
    document.getElementById(`tab-${tabName}`).classList.add('active');
}

function openAuthModal(entityType = 'company') {
    document.getElementById('regEntityType').value = entityType;
    document.getElementById('modalHeading').innerText = entityType === 'bank' 
        ? 'Bank Open Banking API Tugunini Ulash' 
        : 'Kompaniya Hisobini Ochish (100% Banksiz)';
    document.getElementById('authModal').classList.remove('hidden');
}

function closeAuthModal() {
    document.getElementById('authModal').classList.add('hidden');
}

async function submitRegistration(event) {
    event.preventDefault();
    const orgName = document.getElementById('regOrgName').value;
    const email = document.getElementById('regEmail').value;
    const entityType = document.getElementById('regEntityType').value;
    const resultBox = document.getElementById('regResultBox');

    try {
        const res = await fetch('/api/v1/register', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                organization_name: orgName,
                email: email,
                entity_type: entityType,
                privacy_consent: true
            })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || 'Xatolik yuz berdi');

        ACTIVE_API_KEY = data.api_key;
        ACTIVE_TENANT_ID = data.tenant_id;
        ACTIVE_ENTITY_TYPE = data.entity_type;

        localStorage.setItem('foxpay_api_key', ACTIVE_API_KEY);
        localStorage.setItem('foxpay_tenant_id', ACTIVE_TENANT_ID);
        localStorage.setItem('foxpay_entity_type', ACTIVE_ENTITY_TYPE);

        updateSessionBanner();
        resultBox.classList.remove('hidden');
        resultBox.innerHTML = `
            <div class="font-bold text-emerald-400 mb-1">Muvaffaqiyatli roʻyxatdan oʻtildi!</div>
            <div>ID: <code class="text-white">${data.tenant_id}</code></div>
            <div class="mt-1 break-all">API Kalit: <code class="text-cyan-300">${data.api_key}</code></div>
        `;
    } catch (err) {
        resultBox.classList.remove('hidden');
        resultBox.innerHTML = `<span class="text-rose-400">Xato: ${err.message}</span>`;
    }
}

function calculatePreview() {
    const amount = parseFloat(document.getElementById('calcAmount').value) || 0;
    const mode = document.getElementById('calcMode').value;
    const taxRate = parseFloat(document.getElementById('calcTaxRate').value) || 0.12;

    const rates = { ecommerce: 0.04, bankless_internal: 0.005, bank_clearing: 0.002 };
    const fee = amount * (rates[mode] || 0.04);
    const tax = amount * taxRate;
    const net = Math.max(0, amount - fee - tax);

    document.getElementById('outGross').innerText = `$${amount.toLocaleString('en-US', { minimumFractionDigits: 2 })}`;
    document.getElementById('outFee').innerText = `$${fee.toLocaleString('en-US', { minimumFractionDigits: 2 })}`;
    document.getElementById('outTax').innerText = `$${tax.toLocaleString('en-US', { minimumFractionDigits: 2 })}`;
    document.getElementById('outNet').innerText = `$${net.toLocaleString('en-US', { minimumFractionDigits: 2 })}`;
}

async function executeLedgerCalculation() {
    const amount = parseFloat(document.getElementById('calcAmount').value) || 0;
    const mode = document.getElementById('calcMode').value;
    const taxRate = parseFloat(document.getElementById('calcTaxRate').value) || 0.12;
    const desc = document.getElementById('calcDesc').value || 'Korporativ hisob-kitob';
    const consoleOut = document.getElementById('apiConsoleOutput');

    if (!ACTIVE_API_KEY) {
        openAuthModal('company');
        return;
    }

    try {
        const res = await fetch('/api/v1/accounting/calculate', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-API-Key': ACTIVE_API_KEY
            },
            body: JSON.stringify({ amount, currency: 'USD', mode, tax_rate: taxRate, description: desc })
        });
        const data = await res.json();
        consoleOut.innerText = JSON.stringify(data, null, 2);
    } catch (err) {
        consoleOut.innerText = `Xatolik: ${err.message}`;
    }
}

async function createInvoiceAction() {
    if (!ACTIVE_API_KEY) return openAuthModal('company');
    const clientName = document.getElementById('invClient').value;
    const clientEmail = document.getElementById('invEmail').value;
    const amount = parseFloat(document.getElementById('invAmount').value) || 0;
    const consoleOut = document.getElementById('apiConsoleOutput');

    const res = await fetch('/api/v1/invoices/create', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': ACTIVE_API_KEY },
        body: JSON.stringify({ client_name: clientName, client_email: clientEmail, amount, currency: 'USD', due_days: 7 })
    });
    consoleOut.innerText = JSON.stringify(await res.json(), null, 2);
}

async function runFxConversion() {
    const amount = parseFloat(document.getElementById('fxAmount').value) || 1000;
    const fromCurr = document.getElementById('fxFrom').value;
    const toCurr = document.getElementById('fxTo').value;
    const consoleOut = document.getElementById('apiConsoleOutput');

    const res = await fetch(`/api/v1/fx/convert?amount=${amount}&from_curr=${fromCurr}&to_curr=${toCurr}`);
    consoleOut.innerText = JSON.stringify(await res.json(), null, 2);
}

async function fetchCopilotReport() {
    if (!ACTIVE_API_KEY) return openAuthModal('company');
    const consoleOut = document.getElementById('apiConsoleOutput');
    const res = await fetch('/api/v1/copilot/report', {
        headers: { 'X-API-Key': ACTIVE_API_KEY }
    });
    consoleOut.innerText = JSON.stringify(await res.json(), null, 2);
}

async function testBankModule(moduleId) {
    if (!ACTIVE_API_KEY || ACTIVE_ENTITY_TYPE !== 'bank') {
        openAuthModal('bank');
        return;
    }
    const consoleOut = document.getElementById('apiConsoleOutput');
    const res = await fetch('/api/v1/bank/execute', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': ACTIVE_API_KEY },
        body: JSON.stringify({
            module_id: moduleId,
            user_consent_token: 'OWNER_VERIFIED_TOKEN_2026',
            payload: { amount: 50000, currency: 'USD' }
        })
    });
    consoleOut.innerText = JSON.stringify(await res.json(), null, 2);
    document.getElementById('workspace').scrollIntoView({ behavior: 'smooth' });
}

async function purgeTenantData() {
    if (!ACTIVE_API_KEY) return;
    if (!confirm("Diqqat! Barcha hisob-kitoblar va API kalitlar tizimdan butunlay oʻchiriladi. Tasdiqlaysizmi?")) return;
    const res = await fetch('/api/v1/privacy/purge', {
        method: 'DELETE',
        headers: { 'X-API-Key': ACTIVE_API_KEY }
    });
    const data = await res.json();
    localStorage.clear();
    ACTIVE_API_KEY = '';
    ACTIVE_TENANT_ID = '';
    updateSessionBanner();
    document.getElementById('apiConsoleOutput').innerText = JSON.stringify(data, null, 2);
}
