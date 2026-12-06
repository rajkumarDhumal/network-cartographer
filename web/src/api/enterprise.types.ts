/**
 * Local mirror of crates/nc-model/src/enterprise.rs (snake_case fields, snake_case enum strings).
 * Isolated here so it can be replaced by types generated into schema.d.ts (`scripts\dev.ps1 api`):
 * swap the declarations below for re-exports of `components['schemas'][...]`.
 */
import type { Epistemic } from './types';

export type SubnetMethod = 'trace_net' | 'point_to_point' | 'contiguous_hosts' | 'name_hint';
export type AliasMethod = 'ip_id_monotonic' | 'common_source' | 'point_to_point_mate' | 'name_match';
export type IpIdCounter = 'shared_monotonic' | 'per_interface' | 'random' | 'zero' | 'unknown';
export type L3NodeKind = 'observer' | 'router' | 'anonymous' | 'subnet';
export type L3EdgeKind = 'next_hop' | 'serves';
export type AggregateKind = 'site' | 'subnet' | 'host';
export type BlockState = 'pending' | 'sampled' | 'exhausted' | 'skipped';

export interface InferredSubnet {
  id: string;
  cidr: string;
  prefix_len: number;
  gateway: string | null;
  distance: number | null;
  members: string[];
  responsive_hosts: number;
  methods: SubnetMethod[];
  confidence: number;
  epistemic: Epistemic;
  evidence: string[];
  site: string | null;
  role: string | null;
}

export interface AliasSet {
  id: string;
  addresses: string[];
  methods: AliasMethod[];
  confidence: number;
  epistemic: Epistemic;
  evidence: string[];
  name: string | null;
}

export interface SamplingBudget {
  max_probes: number;
  pps: number;
  max_targets_per_job: number;
}

export interface SamplingStats {
  budget: SamplingBudget;
  probes_sent: number;
  blocks_total: number;
  blocks_probed: number;
  blocks_skipped: number;
  hosts_found: number;
  /** (mean, low, high) 90% interval. */
  estimated_hosts: [number, number, number] | null;
  jobs: { index: number; targets: number; blocks: string[]; state: BlockState }[];
  within_budget: boolean;
}

export interface L3Node {
  id: string;
  kind: L3NodeKind;
  label: string;
  addresses: string[];
  site: string | null;
  epistemic: Epistemic;
  betweenness: number | null;
  articulation: boolean;
  hosts: number | null;
}

export interface L3Edge {
  from: string;
  to: string;
  kind: L3EdgeKind;
  observations: number;
  bridge: boolean;
  epistemic: Epistemic;
}

export interface L3Graph {
  nodes: L3Node[];
  edges: L3Edge[];
  betweenness_sampled: boolean;
  pivots: number | null;
}

export interface AggregateEntry {
  id: string;
  parent: string | null;
  kind: AggregateKind;
  label: string;
  cidr: string | null;
  subnets: number;
  hosts: number;
  routers: number;
  roles: Record<string, number>;
  epistemic: Epistemic;
}

export interface WhatIfRequest {
  remove_nodes: string[];
  remove_edges: [string, string][];
}

export interface WhatIfResult {
  request: WhatIfRequest;
  cut_off: string[];
  cut_off_subnets: number;
  cut_off_hosts: number;
  reachable_share: number;
  new_articulation: string[];
  epistemic: Epistemic;
  notes: string[];
}

export interface EnterpriseRunRequest {
  targets: string[];
  max_probes?: number | null;
  use_hints?: boolean | null;
  alias_resolution?: boolean | null;
}

export interface EnterpriseReport {
  id: string;
  network_id: string;
  started_at: string;
  finished_at: string;
  scope: string[];
  authorization_id: string;
  traces: number;
  sampling: SamplingStats;
  subnets: InferredSubnet[];
  aliases: AliasSet[];
  graph: L3Graph;
  hints: unknown[];
  tree: AggregateEntry[];
  ipid_counters: Record<string, IpIdCounter>;
  notes: string[];
}

export interface EnterpriseStatus {
  running: boolean;
  phase: string | null;
  probes_sent: number;
  max_probes: number;
  last_report_id: string | null;
  error: string | null;
}

/** SSE payloads. */
export interface EnterpriseProgressEvent {
  phase: string;
  probes_sent: number;
  max_probes: number;
}
export interface EnterpriseFinishedEvent {
  report_id: string;
}
