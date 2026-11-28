import { describe, expect, it } from 'vitest'
import {
  createSigningKey,
  PRESET_INTENTS,
  runStressBenchmark,
  signDpiIntent,
  verifyEnvelope,
} from '../src/core/trustEngine'

describe('KavachDPI verifiable trust & AI firewall engine', () => {
  it('verifies authentic WebCrypto HMAC-SHA256 intents with zero risk delta', async () => {
    const key = await createSigningKey()
    const nonces = new Set<string>()
    const now = Date.now()
    const env = await signDpiIntent(key, { ...PRESET_INTENTS[0].intent, timestampMs: now })
    const dec = await verifyEnvelope(key, env, nonces, now)
    expect(dec.signatureValid).toBe(true)
    expect(dec.verdict).toBe('ALLOW')
    expect(dec.riskScore).toBe(0)
  })

  it('catches MitM payload mutation and duplicate nonce replay immediately', async () => {
    const key = await createSigningKey()
    const nonces = new Set<string>()
    const now = Date.now()

    const cleanEnv = await signDpiIntent(key, { ...PRESET_INTENTS[0].intent, timestampMs: now, nonce: 'uniq-1' })
    const first = await verifyEnvelope(key, cleanEnv, nonces, now)
    expect(first.verdict).toBe('ALLOW')

    const replay = await verifyEnvelope(key, cleanEnv, nonces, now)
    expect(replay.replayDetected).toBe(true)
    expect(replay.verdict).toBe('QUARANTINE')

    const tampered = await signDpiIntent(key, { ...PRESET_INTENTS[0].intent, timestampMs: now, nonce: 'uniq-2' })
    tampered.intent.amountInr = 999999
    const tamperedDec = await verifyEnvelope(key, tampered, nonces, now)
    expect(tamperedDec.signatureValid).toBe(false)
    expect(tamperedDec.verdict).toBe('QUARANTINE')
  })

  it('passes all 6 adversarial cases in the stress benchmark with 100% recall and 0% false positives', async () => {
    const key = await createSigningKey()
    const rpt = await runStressBenchmark(key)
    expect(rpt.passedCases).toBe(rpt.totalCases)
    expect(rpt.detectionRecallPct).toBe(100)
    expect(rpt.falsePositivePct).toBe(0)
  })
})
