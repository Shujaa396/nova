export type ScanSeverity = 'safe' | 'suspicious' | 'threat' | 'unknown'

export interface ScanFinding {
  title: string
  explanation: string
  severity?: ScanSeverity
}

export type ScanCheckStatus = 'ok' | 'failed' | 'skipped' | 'unavailable'

export interface ScanCheck {
  name: string
  status: ScanCheckStatus
  detail?: string
}

export interface ScanLayer {
  name: string
  status: ScanSeverity
  detail?: string
}

export interface ScanDomainInfo {
  creationDate?: string | null
  registrar?: string | null
  ageDays?: number | null
}

export interface ScanIntelSource {
  name: string
  status: string
}

export interface ScanIntelResult {
  provider: string
  target: string
  status: string
  detail?: string
  detections?: number
  total?: number
  permalink?: string
  creationDate?: string
}

export interface ScanIntel {
  status: string
  detail?: string | null
  sources?: ScanIntelSource[]
  results?: ScanIntelResult[]
}

export interface PublicAnalysisResult {
  provider: string
  status: 'submitted' | 'static_only' | 'unavailable'
  reportUrl?: string
  detail: string
}

export interface ScanEngine {
  name: string
  version: string
  checks: ScanCheck[]
  intel?: ScanIntel | null
  hashes?: Record<string, string | number | null>
  extractedText?: string
  methodology?: string
  riskScore?: number
  categories?: string[]
  domainInfo?: ScanDomainInfo | null
  layers?: ScanLayer[]
  executedContent?: boolean
  publicAnalysis?: PublicAnalysisResult
}

export interface ScanResult {
  severity: ScanSeverity
  verdict: string
  summary: string
  findings: ScanFinding[]
  timestamp: string
  source: string
  mode?: 'live'
  engine?: ScanEngine
}
