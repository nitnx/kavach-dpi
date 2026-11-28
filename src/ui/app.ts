import {
  createSigningKey,
  PRESET_INTENTS,
  runStressBenchmark,
  signDpiIntent,
  verifyEnvelope,
} from '../core/trustEngine'
import type {
  DpiProtocol,
  DpiTransactionIntent,
  SignedEnvelope,
  StressBenchmarkReport,
  VerificationDecision,
} from '../core/types'

function esc(txt: string): string {
  return txt
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
}

interface AppState {
  tab: 'firewall' | 'benchmark'
  key: CryptoKey | null
  intent: DpiTransactionIntent
  envelope: SignedEnvelope | null
  decision: VerificationDecision | null
  bench: StressBenchmarkReport | null
  seenNonces: Set<string>
  lastTampered: boolean
}

export function mountKavachApp(root: HTMLElement): void {
  const basePreset = PRESET_INTENTS[0].intent
  const state: AppState = {
    tab: 'firewall',
    key: null,
    intent: { ...basePreset, timestampMs: Date.now() },
    envelope: null,
    decision: null,
    bench: null,
    seenNonces: new Set<string>(),
    lastTampered: false,
  }

  async function ensureKey(): Promise<CryptoKey> {
    if (!state.key) state.key = await createSigningKey()
    return state.key
  }

  async function evaluateCurrent(mode: 'normal' | 'tamper' | 'replay'): Promise<void> {
    const key = await ensureKey()
    state.lastTampered = mode === 'tamper'

    if (mode === 'replay' && state.envelope) {
      state.decision = await verifyEnvelope(key, state.envelope, state.seenNonces, Date.now())
      render()
      return
    }

    const freshIntent: DpiTransactionIntent = {
      ...state.intent,
      timestampMs: Date.now(),
      nonce: mode === 'normal' ? `n-${Math.floor(10000 + Math.random() * 89999)}` : state.intent.nonce,
    }
    state.intent = freshIntent
    const env = await signDpiIntent(key, freshIntent)

    if (mode === 'tamper') {
      // Simulate MitM payload mutation after HMAC signature was attached
      env.intent = { ...env.intent, amountInr: env.intent.amountInr + 50000 }
    }

    state.envelope = env
    state.decision = await verifyEnvelope(key, env, state.seenNonces, Date.now())
    render()
  }

  async function executeBenchmark(): Promise<void> {
    const key = await ensureKey()
    state.bench = await runStressBenchmark(key)
    render()
  }

  function render(): void {
    const dec = state.decision
    const env = state.envelope

    root.innerHTML = `
      <div class="kv-shell">
        <header class="kv-header">
          <div class="kv-brand">
            <div class="kv-logo">KD</div>
            <div>
              <h1>KavachDPI</h1>
              <p>Verifiable WebCrypto Trust Layer &amp; AI-Resilient Firewall for Digital Public Infrastructure</p>
            </div>
          </div>
          <div class="kv-tabs">
            <button id="tab-fw" class="kv-tab ${state.tab === 'firewall' ? 'active' : ''}" type="button">Live Intent Firewall</button>
            <button id="tab-bench" class="kv-tab ${state.tab === 'benchmark' ? 'active' : ''}" type="button">Adversarial Benchmark Lab</button>
          </div>
        </header>

        ${
          state.tab === 'firewall'
            ? `
          <div class="kv-grid">
            <section class="kv-card">
              <h2>1. Select Scenario or Edit DPI Packet</h2>
              <div class="kv-presets">
                ${PRESET_INTENTS.map(
                  p => `<button class="kv-btn secondary" data-preset="${p.id}" type="button">${esc(p.label)}</button>`,
                ).join('')}
              </div>

              <div class="kv-form-grid">
                <div class="kv-field">
                  <label>DPI Protocol</label>
                  <select id="f-proto" class="kv-select">
                    ${(['UPI-Intent', 'ONDC-Catalog', 'DigiLocker-VC', 'ABDM-Consent'] as DpiProtocol[]).map(
                      pr => `<option value="${pr}" ${state.intent.protocol === pr ? 'selected' : ''}>${pr}</option>`,
                    ).join('')}
                  </select>
                </div>
                <div class="kv-field">
                  <label>Amount (INR)</label>
                  <input id="f-amt" class="kv-input" type="number" value="${state.intent.amountInr}" />
                </div>
                <div class="kv-field">
                  <label>Sender VPA / DID</label>
                  <input id="f-sender" class="kv-input" value="${esc(state.intent.senderVpaOrDid)}" />
                </div>
                <div class="kv-field">
                  <label>Recipient Domain</label>
                  <input id="f-domain" class="kv-input" value="${esc(state.intent.recipientDomain)}" />
                </div>
                <div class="kv-field">
                  <label>Burst (req/min)</label>
                  <input id="f-req" class="kv-input" type="number" value="${state.intent.requestsLastMinute}" />
                </div>
                <div class="kv-field">
                  <label>Device Trust (0-100)</label>
                  <input id="f-dev" class="kv-input" type="number" min="0" max="100" value="${state.intent.deviceTrustScore}" />
                </div>
              </div>

              <div class="kv-field" style="margin-bottom:14px">
                <label>Agent / Payment Metadata Note</label>
                <input id="f-note" class="kv-input" value="${esc(state.intent.metadataNote)}" />
              </div>

              <div class="kv-actions">
                <button id="btn-verify" class="kv-btn" type="button">Sign &amp; Verify Live</button>
                <button id="btn-tamper" class="kv-btn danger" type="button">Simulate MitM Tamper</button>
                <button id="btn-replay" class="kv-btn amber" type="button">Simulate Replay Attack</button>
              </div>
            </section>

            <section class="kv-card">
              <h2>
                <span>2. Cryptographic &amp; Behavioral Trust Verdict</span>
                <span style="font-size:12px;color:var(--muted)">Nonces Consumed: ${state.seenNonces.size}</span>
              </h2>
              ${
                dec && env
                  ? `
                <div class="kv-verdict ${dec.verdict}">
                  <div style="display:flex;justify-content:space-between;align-items:center">
                    <strong style="font-size:18px;font-family:var(--mono)">VERDICT: ${dec.verdict}</strong>
                    <span style="font-family:var(--mono);font-size:13px">Latency: ${dec.latencyUs} µs</span>
                  </div>
                  <div style="margin-top:6px;font-size:13px">${esc(dec.summary)}</div>
                </div>

                <div class="kv-kpis">
                  <div class="kv-kpi">
                    <div class="kv-kpi-l">Risk Score</div>
                    <div class="kv-kpi-v" style="color:${dec.riskScore >= 65 ? 'var(--rose)' : dec.riskScore >= 30 ? 'var(--amber)' : 'var(--emerald)'}">${dec.riskScore}/100</div>
                  </div>
                  <div class="kv-kpi">
                    <div class="kv-kpi-l">HMAC-SHA256 Sig</div>
                    <div class="kv-kpi-v" style="color:${dec.signatureValid ? 'var(--emerald)' : 'var(--rose)'}">${dec.signatureValid ? 'VALID' : 'BROKEN'}</div>
                  </div>
                  <div class="kv-kpi">
                    <div class="kv-kpi-l">Replay Guard</div>
                    <div class="kv-kpi-v" style="color:${dec.replayDetected ? 'var(--rose)' : 'var(--emerald)'}">${dec.replayDetected ? 'BLOCKED' : 'UNIQUE'}</div>
                  </div>
                  <div class="kv-kpi">
                    <div class="kv-kpi-l">Envelope Amount</div>
                    <div class="kv-kpi-v" style="color:var(--sky)">₹${env.intent.amountInr}</div>
                  </div>
                </div>

                <div class="kv-sig-box">
                  <div><strong>SHA-256 Digest:</strong> ${env.digestHex}</div>
                  <div style="margin-top:4px"><strong>WebCrypto HMAC:</strong> ${env.signatureHex}</div>
                </div>

                ${
                  dec.findings.length > 0
                    ? dec.findings
                        .map(
                          f => `
                      <div class="kv-finding">
                        <div class="kv-finding-head">
                          <span style="color:var(--rose)">${esc(f.code)}</span>
                          <span style="color:var(--amber)">+${f.scoreDelta} risk · ${f.severity.toUpperCase()}</span>
                        </div>
                        <div style="font-size:12.5px;color:#cbd5e1">${esc(f.detail)}</div>
                      </div>
                    `,
                        )
                        .join('')
                    : `<div class="kv-finding"><div class="kv-finding-head"><span style="color:var(--emerald)">ALL 7 TRUST CHECKS PASSED</span><span>0 risk delta</span></div><div style="font-size:12.5px;color:#cbd5e1">Zero tamper, zero replay collision, trusted DPI suffix, clean AI metadata.</div></div>`
                }
              `
                  : `<p style="color:var(--muted)">Initializing WebCrypto engine...</p>`
              }
            </section>
          </div>
        `
            : `
          <section class="kv-card">
            <h2>
              <span>Adversarial DPI Attack Stress Benchmark (Real WebCrypto Calls)</span>
              <button id="btn-rerun-bench" class="kv-btn" type="button">Re-Run Benchmark</button>
            </h2>
            ${
              state.bench
                ? `
              <div class="kv-kpis" style="margin-bottom:16px">
                <div class="kv-kpi"><div class="kv-kpi-l">Cases Passed</div><div class="kv-kpi-v" style="color:var(--emerald)">${state.bench.passedCases}/${state.bench.totalCases}</div></div>
                <div class="kv-kpi"><div class="kv-kpi-l">Attack Recall</div><div class="kv-kpi-v" style="color:var(--emerald)">${state.bench.detectionRecallPct}%</div></div>
                <div class="kv-kpi"><div class="kv-kpi-l">False Positives</div><div class="kv-kpi-v" style="color:var(--sky)">${state.bench.falsePositivePct}%</div></div>
                <div class="kv-kpi"><div class="kv-kpi-l">Throughput</div><div class="kv-kpi-v" style="color:var(--amber)">${state.bench.throughputOpsPerSec.toLocaleString()} ops/s</div></div>
              </div>
              <table class="kv-table">
                <thead>
                  <tr><th>Case</th><th>Attack / Scenario</th><th>Expected</th><th>Predicted</th><th>Risk</th><th>Latency</th><th>Status</th></tr>
                </thead>
                <tbody>
                  ${state.bench.rows
                    .map(
                      r => `
                    <tr>
                      <td style="font-family:var(--mono)">${r.id}</td>
                      <td>${esc(r.attackType)}</td>
                      <td style="font-family:var(--mono)">${r.expected}</td>
                      <td style="font-family:var(--mono)">${r.predicted}</td>
                      <td style="font-family:var(--mono)">${r.riskScore}/100</td>
                      <td style="font-family:var(--mono)">${r.latencyUs} µs</td>
                      <td style="color:${r.passed ? 'var(--emerald)' : 'var(--rose)'};font-weight:700">${r.passed ? 'PASS' : 'FAIL'}</td>
                    </tr>
                  `,
                    )
                    .join('')}
                </tbody>
              </table>
            `
                : `<p style="color:var(--muted)">Running adversarial stress suite...</p>`
            }
          </section>
        `
        }
      </div>
    `

    const syncInputs = () => {
      const proto = root.querySelector<HTMLSelectElement>('#f-proto')?.value as DpiProtocol | undefined
      if (proto) state.intent.protocol = proto
      state.intent.amountInr = Number(root.querySelector<HTMLInputElement>('#f-amt')?.value ?? state.intent.amountInr)
      state.intent.senderVpaOrDid = root.querySelector<HTMLInputElement>('#f-sender')?.value ?? state.intent.senderVpaOrDid
      state.intent.recipientDomain = root.querySelector<HTMLInputElement>('#f-domain')?.value ?? state.intent.recipientDomain
      state.intent.requestsLastMinute = Number(root.querySelector<HTMLInputElement>('#f-req')?.value ?? state.intent.requestsLastMinute)
      state.intent.deviceTrustScore = Number(root.querySelector<HTMLInputElement>('#f-dev')?.value ?? state.intent.deviceTrustScore)
      state.intent.metadataNote = root.querySelector<HTMLInputElement>('#f-note')?.value ?? state.intent.metadataNote
    }

    root.querySelector('#tab-fw')?.addEventListener('click', () => {
      state.tab = 'firewall'
      render()
    })

    root.querySelector('#tab-bench')?.addEventListener('click', () => {
      state.tab = 'benchmark'
      void executeBenchmark()
    })

    root.querySelector('#btn-rerun-bench')?.addEventListener('click', () => {
      void executeBenchmark()
    })

    root.querySelectorAll<HTMLButtonElement>('[data-preset]').forEach(btn => {
      btn.addEventListener('click', () => {
        const p = PRESET_INTENTS.find(x => x.id === btn.dataset.preset)
        if (!p) return
        state.intent = { ...p.intent, timestampMs: Date.now() }
        void evaluateCurrent(p.mode === 'tamper' ? 'tamper' : 'normal')
      })
    })

    root.querySelector('#btn-verify')?.addEventListener('click', () => {
      syncInputs()
      void evaluateCurrent('normal')
    })

    root.querySelector('#btn-tamper')?.addEventListener('click', () => {
      syncInputs()
      void evaluateCurrent('tamper')
    })

    root.querySelector('#btn-replay')?.addEventListener('click', () => {
      void evaluateCurrent('replay')
    })
  }

  void evaluateCurrent('normal')
}
