export type DpiProtocol = 'UPI-Intent' | 'ONDC-Catalog' | 'DigiLocker-VC' | 'ABDM-Consent'

export type RiskVerdict = 'ALLOW' | 'STEP_UP_MFA' | 'QUARANTINE'

export interface DpiTransactionIntent {
  id: string
  protocol: DpiProtocol
  senderVpaOrDid: string
  recipientDomain: string
  amountInr: number
  nonce: string
  timestampMs: number
  requestsLastMinute: number
  deviceTrustScore: number // 0..100
  geoVelocityKmh: number
  metadataNote: string
}

export interface SignedEnvelope {
  intent: DpiTransactionIntent
  digestHex: string
  signatureHex: string
}

export interface SignalFinding {
  code: string
  severity: 'low' | 'medium' | 'high' | 'critical'
  scoreDelta: number
  detail: string
}

export interface VerificationDecision {
  verdict: RiskVerdict
  riskScore: number // 0..100
  signatureValid: boolean
  replayDetected: boolean
  latencyUs: number
  findings: SignalFinding[]
  summary: string
}

export interface StressBenchmarkRow {
  id: string
  attackType: string
  expected: RiskVerdict
  predicted: RiskVerdict
  riskScore: number
  latencyUs: number
  passed: boolean
}

export interface StressBenchmarkReport {
  totalCases: number
  passedCases: number
  detectionRecallPct: number
  falsePositivePct: number
  meanLatencyUs: number
  throughputOpsPerSec: number
  rows: StressBenchmarkRow[]
}
