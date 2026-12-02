// These match the responses from the Python services.

export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type Mode = "dry_run" | "enforce";
export type Permission = "view" | "analyze" | "respond" | "admin";
export type Json = string | number | boolean | null | Json[] | { [key: string]: Json };

export interface Range {
  value: number;
  low: number;
  high: number;
}

export interface SystemInfo {
  demo_mode: boolean;
  containment_mode: Mode;
  version: string;
}

export interface Profile {
  name: string;
  role: string;
  permissions: Permission[];
  expires_at: string | null;
}

export interface Payload {
  kind: string;
  [key: string]: unknown;
}

export interface SecurityEvent {
  event: {
    event_id: string;
    asset_id: string;
    source: string;
    severity: Severity;
    payload: Payload;
  };
  event_time: string;
  received_at: string;
}

export interface Detection extends Payload {
  kind: "detection";
  detector: string;
  detector_version: string;
  method: "conventional" | "ai";
  title: string;
  description: string;
  category: string;
  confidence: number;
  risk_score: number;
  explanations: { name: string; contribution: number; detail: string }[];
  ai_scores: {
    maliciousness: number;
    automation_likelihood: number | null;
    authorship: { status: string; score: number | null };
  } | null;
  evidence_event_ids: string[];
  technique_ids: string[];
}

export interface Cursor {
  before_time: string;
  before_id: string;
}

export interface AlertPage {
  alerts: SecurityEvent[];
  next: Cursor | null;
}

export interface AlertBucket {
  hour: string;
  severity: Severity;
  count: number;
}

export interface Asset {
  asset_id: string;
  online: boolean;
  last_seen: string | null;
  heartbeat: {
    hostname: string;
    operating_system: string;
    kernel: string;
    agent_version: string;
    uptime_seconds: number;
    buffered_events: number;
    dropped_events: number;
  } | null;
  resources: {
    cpu_percent: number;
    memory_percent: number;
    process_count: number;
    top_processes: {
      pid: number;
      name: string;
      cpu_percent: number;
      memory_bytes: number;
    }[];
  } | null;
  alerts_24h: number;
}

export interface ResourcePoint {
  time: string;
  cpu_percent: number;
  memory_percent: number;
}

export interface Reason {
  name: string;
  weight: number;
  detail: string;
}

export interface Technique {
  id: string;
  name: string | null;
}

export interface Incident {
  id: string;
  title: string;
  severity: Severity;
  risk_score: number;
  factors: Reason[];
  alert_count: number;
  asset_ids: string[];
  techniques: Technique[];
  first_seen: string;
  last_seen: string;
  active: boolean;
}

export interface IncidentPage {
  incidents: Incident[];
  next: Cursor | null;
}

export interface IncidentDetail {
  incident: Incident;
  chain: {
    alert_id: string;
    time: string;
    asset_id: string;
    title: string;
    risk_score: number;
    repeats: number;
    tactic: string | null;
    techniques: Technique[];
    link_score: number | null;
    reasons: Reason[];
    possible_path: GraphEdge[];
  }[];
  chain_truncated: boolean;
  graph_complete: boolean;
}

export interface GraphNode {
  id: string;
  kind: string;
  label: string;
  asset_id: string | null;
  first_seen: string;
  last_seen: string;
  attributes: Record<string, Json>;
  risk_score: number;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  relation: string;
  qualifier: string;
  first_seen: string;
  last_seen: string;
  count: number;
}

export interface NodePage {
  nodes: GraphNode[];
  truncated: boolean;
}

export interface Subgraph extends NodePage {
  edges: GraphEdge[];
}

export interface Factor {
  name: string;
  effect: "raises" | "lowers" | "context";
  detail: string;
}

export interface IncidentPrediction {
  incident_id: string;
  asset_id: string;
  incident_risk: number;
  observed_stages: string[];
  horizon_hours: number;
  next_stages: { stage: string; probability: Range }[];
  no_new_stage: number;
  confidence: number;
  model: string;
  explanations: Factor[];
}

export interface AccessState {
  asset: string;
  level: "user" | "admin" | null;
}

export interface AttackPath {
  start: AccessState;
  start_reason: string;
  target: AccessState;
  steps: {
    source: AccessState;
    target: AccessState;
    kind: string;
    likelihood: Range;
    reference: string;
    reasons: string[];
  }[];
  likelihood: Range;
  risk_score: number;
  confidence: number;
}

export interface PathList {
  paths: AttackPath[];
  common_steps: { reference: string; path_count: number }[];
  complete: boolean;
}

export interface AssetRisk {
  asset_id: string;
  name: string;
  criticality: string;
  severity: Severity;
  risk_score: number;
  user_access: Range;
  admin_access: Range;
}

export interface PredictionStatus {
  generated_at: string;
  learned_sequences: number;
  gnn_version: string | null;
  warnings: string[];
}

export interface Topology {
  nodes: { id: string; kind: string; label: string }[];
  links: { source: string; target: string; kind: string; detail: string }[];
}

export interface TwinState {
  synced_at: string;
  stale: boolean;
  warnings: string[];
  undeclared_connections: { source: string; target: string; endpoint: string }[];
}

export interface Simulation {
  id: string;
  created_at: string;
  result: {
    baseline: {
      risk: Range;
      expected_assets_reached: number;
      key_asset_access: number;
      detection: number;
    };
    timeline: { hour: number; risk: number }[];
    example_run: {
      hour: number;
      type: string;
      asset_id: string | null;
      level: string | null;
      detail: string;
    }[];
    strategies: {
      rank: number;
      name: string;
      actions: Record<string, string>[];
      residual_risk: Range;
      risk_reduction: Range;
      disruption: { score: number };
      score: number;
      recommended: boolean;
    }[];
    complete: boolean;
    warnings: string[];
  };
}

export interface SimulationSummary {
  id: string;
  created_at: string;
}

export interface Decoy {
  id: string;
  kind: "service" | "file";
  template: string;
  asset_id: string;
  placement: "local" | "manual";
  status: string;
  status_detail: string;
  risk_score: number;
  reasons: string[];
  filename: string | null;
  expires_at: string | null;
}

export interface DeceptionStatus {
  mode: Mode;
  sensor_asset_id: string | null;
  sensor_online: boolean;
  sensor_in_sync: boolean;
  running_services: string[];
  events_dropped: number;
  warnings: string[];
}

export interface DecoySuggestion {
  kind: "service" | "file";
  template: string;
  asset_id: string;
  score: number;
  reasons: string[];
}

export interface ResponseAction {
  id: string;
  asset_id: string;
  action: string;
  target: Record<string, Json>;
  duration_seconds: number;
  mode: Mode;
  status: string;
  detail: string;
  source: string;
  risk_score: number;
  reasons: string[];
  required_approvals: number;
  created_at: string;
  expires_at: string | null;
  action_hash: string;
}

export interface ResponseState {
  mode: Mode;
  emergency_stop: boolean;
  stop_reason: string;
  audit_valid: boolean;
  audit_detail: string;
  enforcers: {
    asset_id: string;
    online: boolean;
    last_seen: string;
    mode: Mode;
    ready: boolean;
    detail: string;
  }[];
}

export interface AuditEntry {
  seq: number;
  record: { time?: string; event?: string; actor?: string; action_id?: string | null };
}

export interface Feedback {
  subject: "alert" | "incident";
  subject_id: string;
  verdict: "confirmed" | "false_positive" | "conflict";
}

export interface DriftReport {
  created_at: string;
  status: "insufficient" | "stable" | "moderate" | "significant";
  result: {
    features: Record<string, number>;
    models: {
      name: string;
      reference_alert_rate?: number;
      recent_alert_rate?: number;
      drifted?: boolean;
      error?: string;
    }[];
    alert_quality: {
      detector: string;
      reviewed: number;
      false_positive_rate: number;
      needs_review: boolean;
    }[];
    recent_windows: number;
    reference_windows: number;
  };
}

export interface TrainingRun {
  id: string;
  status: string;
  requested_by: string;
  reason: string;
  created_at: string;
  provenance: {
    sha256?: string;
    windows?: number;
    first_window?: string;
    last_window?: string;
    reviewed_false_positives?: number;
    excluded?: Record<string, number>;
  };
  error: string;
}

export interface Model {
  family: string;
  name: string;
  version: string;
  created_at: string;
  active: boolean;
  checks_passed: boolean;
  metrics: Record<string, number>;
  training: Record<string, string | number>;
  manifest_hash: string;
}

export interface ServiceHealth {
  checked_at: string | null;
  services: Record<string, boolean>;
}

export interface Workflow {
  id: string;
  service: string;
  status: string;
  problem: string;
  steps: string[];
  detected_at: string;
  resolved_at: string | null;
}

export interface PipelineMetrics {
  status: "healthy" | "degraded";
  queue_depth: number;
  queue_limit: number;
  oldest_event_age_seconds: number;
  counters: Record<string, number>;
}

export interface Report {
  id: string;
  incident_id: string;
  title: string;
  severity: Severity;
  simulated: boolean;
  created_at: string;
}

export interface Promotion {
  id: string;
  family: string;
  name: string;
  version: string;
  previous_version: string | null;
  reason: string;
  created_at: string;
}
