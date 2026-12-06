/**
 * Local mirror of crates/nc-model/src/survey.rs (snake_case fields, snake_case enum strings).
 * Isolated here so it can be replaced by types generated into schema.d.ts.
 */
import type { Epistemic, WifiBand } from './types';

export type SurveyMode = 'room_labels' | 'grid_sketch' | 'continuous_walk';
export type CoverageVerdict = 'good' | 'usable' | 'weak' | 'dead';

export interface SketchRoom {
  name: string;
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface WalkSurvey {
  id: string;
  network_id: string;
  name: string;
  mode: SurveyMode;
  started_at: string;
  finished_at: string | null;
  grid_w: number | null;
  grid_h: number | null;
  unit_m: number | null;
  rooms: SketchRoom[];
  router_room: string | null;
  router_x: number | null;
  router_y: number | null;
}

export interface HeardBss {
  key: string;
  own: boolean;
  band: WifiBand;
  channel: number;
  rssi_dbm: number;
  seen: number;
  scans: number;
}

export interface LinkReading {
  connected_bssid: string | null;
  band: WifiBand | null;
  channel: number | null;
  rssi_dbm: number | null;
  rx_rate_mbps: number | null;
  tx_rate_mbps: number | null;
  gw_rtt_ms: number | null;
  gw_rtt_p90_ms: number | null;
  gw_loss: number | null;
  roamed: boolean;
}

export interface SurveySpot {
  id: string;
  survey_id: string;
  at: string;
  room: string | null;
  x: number | null;
  y: number | null;
  note: string | null;
  link: LinkReading;
  heard: HeardBss[];
  duration_s: number;
  epistemic: Epistemic;
}

export interface RoomVerdict {
  room: string;
  spots: number;
  verdict: CoverageVerdict;
  rssi_dbm: number | null;
  rx_rate_mbps: number | null;
  gw_rtt_ms: number | null;
  gw_loss: number | null;
  best_band: WifiBand | null;
  walls_estimate: number | null;
  advice: string[];
  epistemic: Epistemic;
  evidence: string[];
}

export interface Zone {
  id: string;
  label: string | null;
  spot_ids: string[];
  x: number;
  y: number;
  verdict: CoverageVerdict;
  rssi_dbm: number | null;
  walls_estimate: number | null;
  labels: Record<string, number>;
  epistemic: Epistemic;
}

export interface ZoneLink {
  a: string;
  b: string;
  distance: number;
  walls_estimate: number | null;
}

export interface ZoneMap {
  zones: Zone[];
  links: ZoneLink[];
  router_zone: string | null;
  stress: number | null;
  epistemic: Epistemic;
  notes: string[];
}

export interface Heatmap {
  cols: number;
  rows: number;
  cell: number;
  rssi_dbm: (number | null)[];
  method: string;
  epistemic: Epistemic;
}

export interface SurveyAnalysis {
  survey: WalkSurvey;
  spots: SurveySpot[];
  rooms: RoomVerdict[];
  zones: ZoneMap | null;
  heatmap: Heatmap | null;
  summary: string[];
  notes: string[];
}

export interface StartSurvey {
  name?: string | null;
  mode?: SurveyMode | null;
  grid_w?: number | null;
  grid_h?: number | null;
  unit_m?: number | null;
  rooms?: SketchRoom[];
  router_room?: string | null;
  router_x?: number | null;
  router_y?: number | null;
}

export interface RecordSpot {
  room?: string | null;
  x?: number | null;
  y?: number | null;
  note?: string | null;
  seconds?: number | null;
  pings?: number | null;
}

export interface SurveyList {
  items: WalkSurvey[];
}
