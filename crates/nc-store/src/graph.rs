//! Graph snapshot persistence and evidence lookups (Phase 4).
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use nc_model::{EdgeEvidence, EvidenceItem, GraphEdge, GraphNode, GraphStats, GraphView, ProbeResult};
use sqlx::Row;
use ulid::Ulid;
use uuid::Uuid;

use crate::{Store, StoreError, to_ulid, to_uuid};

/// An observation reference used as evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObsRef {
    pub id: i64,
    pub at: DateTime<Utc>,
}

impl Store {
    /// Most recent session of a network (active or ended).
    pub async fn latest_session_for_network(&self, network: Ulid) -> Result<Option<Ulid>, StoreError> {
        let id: Option<Uuid> = sqlx::query_scalar("SELECT id FROM core.session WHERE network_id = $1 ORDER BY started_at DESC LIMIT 1")
            .bind(to_uuid(network))
            .fetch_optional(self.pool())
            .await?;
        Ok(id.map(to_ulid))
    }

    /// Most recently seen network.
    pub async fn latest_network(&self) -> Result<Option<Ulid>, StoreError> {
        let id: Option<Uuid> = sqlx::query_scalar("SELECT id FROM core.network ORDER BY last_seen DESC LIMIT 1").fetch_optional(self.pool()).await?;
        Ok(id.map(to_ulid))
    }

    /// Latest observation of a kind within a session, with its id (for evidence links).
    pub async fn latest_observation(&self, session: Ulid, kind: &str) -> Result<Option<(ObsRef, serde_json::Value)>, StoreError> {
        let row = sqlx::query(
            "SELECT id, observed_at, payload FROM obs.observation WHERE session_id = $1 AND kind = $2 ORDER BY observed_at DESC, id DESC LIMIT 1",
        )
        .bind(to_uuid(session))
        .bind(kind)
        .fetch_optional(self.pool())
        .await?;
        Ok(row.map(|r| (ObsRef { id: r.get("id"), at: r.get("observed_at") }, r.get("payload"))))
    }

    /// Recent positive probe evidence for IPs on a network: ip → newest observation refs (max `per_ip`).
    pub async fn probe_evidence(&self, network: Ulid, ips: &[String], per_ip: usize) -> Result<BTreeMap<String, Vec<ObsRef>>, StoreError> {
        let rows = sqlx::query(
            "SELECT o.id, o.observed_at, o.payload->>'target' AS target, o.payload->>'outcome' AS outcome \
             FROM obs.observation o JOIN core.session s ON s.id = o.session_id \
             WHERE s.network_id = $1 AND o.kind = 'probe_result' AND o.payload->>'target' = ANY($2) \
             AND o.payload->>'outcome' IN ('reply', 'refused') \
             ORDER BY o.observed_at DESC LIMIT 5000",
        )
        .bind(to_uuid(network))
        .bind(ips)
        .fetch_all(self.pool())
        .await?;
        let mut out: BTreeMap<String, Vec<ObsRef>> = BTreeMap::new();
        for r in rows {
            let v = out.entry(r.get::<String, _>("target")).or_default();
            if v.len() < per_ip {
                v.push(ObsRef { id: r.get("id"), at: r.get("observed_at") });
            }
        }
        Ok(out)
    }

    /// Register (or find) an algorithm version.
    pub async fn algorithm_version(&self, name: &str, semver: &str) -> Result<Uuid, StoreError> {
        Ok(sqlx::query_scalar(
            "INSERT INTO core.algorithm_version (id, name, semver) VALUES ($1, $2, $3) \
             ON CONFLICT (name, semver) DO UPDATE SET name = EXCLUDED.name RETURNING id",
        )
        .bind(to_uuid(Ulid::generate()))
        .bind(name)
        .bind(semver)
        .fetch_one(self.pool())
        .await?)
    }

    /// Persist a graph snapshot with its run and evidence links. Returns the snapshot id.
    pub async fn save_graph(
        &self,
        view: &GraphView,
        algorithm: (&str, &str),
        input_spec: serde_json::Value,
        evidence: &BTreeMap<String, Vec<ObsRef>>,
    ) -> Result<Ulid, StoreError> {
        let alg = self.algorithm_version(algorithm.0, algorithm.1).await?;
        let run = to_uuid(Ulid::generate());
        let snap: Ulid = view.snapshot_id.parse().unwrap_or_else(|_| Ulid::generate());
        let network: Ulid = view.network_id.parse().unwrap_or_default();
        let params = serde_json::json!({ "projection": view.projection });
        let mut tx = self.pool().begin().await?;
        sqlx::query("INSERT INTO derived.analysis_run (id, kind, algorithm_version_id, params, params_hash, input_spec, ended_at, metrics) VALUES ($1, 'graph_build', $2, $3, $4, $5, now(), $6)")
            .bind(run)
            .bind(alg)
            .bind(&params)
            .bind(format!("projection={}", view.projection))
            .bind(&input_spec)
            .bind(serde_json::to_value(&view.stats).unwrap_or_default())
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO derived.graph_snapshot (id, run_id, network_id, projection, as_of, node_count, edge_count, stats, notes) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)")
            .bind(to_uuid(snap))
            .bind(run)
            .bind(to_uuid(network))
            .bind(&view.projection)
            .bind(view.as_of)
            .bind(view.nodes.len() as i32)
            .bind(view.edges.len() as i32)
            .bind(serde_json::to_value(&view.stats).unwrap_or_default())
            .bind(serde_json::to_value(&view.notes).unwrap_or_default())
            .execute(&mut *tx)
            .await?;
        for n in &view.nodes {
            sqlx::query("INSERT INTO derived.graph_node (snapshot_id, node_key, kind, label, parent_key, ref_id, epistemic, confidence, attrs, metrics) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)")
                .bind(to_uuid(snap))
                .bind(&n.id)
                .bind(enum_str(&n.kind))
                .bind(&n.label)
                .bind(&n.parent)
                .bind(n.ref_id.as_deref().and_then(|r| r.parse::<Ulid>().ok()).map(to_uuid))
                .bind(enum_str(&n.epistemic))
                .bind(n.confidence as f32)
                .bind(serde_json::to_value(&n.attrs).unwrap_or_default())
                .bind(n.metrics.as_ref().map(|m| serde_json::to_value(m).unwrap_or_default()))
                .execute(&mut *tx)
                .await?;
        }
        for e in &view.edges {
            sqlx::query("INSERT INTO derived.graph_edge (snapshot_id, edge_key, src_key, dst_key, kind, directed, epistemic, confidence, label, method) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)")
                .bind(to_uuid(snap))
                .bind(&e.id)
                .bind(&e.source)
                .bind(&e.target)
                .bind(enum_str(&e.kind))
                .bind(e.directed)
                .bind(enum_str(&e.epistemic))
                .bind(e.confidence as f32)
                .bind(&e.label)
                .bind(algorithm.0)
                .execute(&mut *tx)
                .await?;
            for r in evidence.get(&e.id).into_iter().flatten() {
                sqlx::query("INSERT INTO derived.edge_evidence (snapshot_id, edge_key, observation_id, observed_at) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING")
                    .bind(to_uuid(snap))
                    .bind(&e.id)
                    .bind(r.id)
                    .bind(r.at)
                    .execute(&mut *tx)
                    .await?;
            }
        }
        tx.commit().await?;
        Ok(snap)
    }

    /// Latest stored snapshot for a network/projection, if any, plus its age in seconds.
    pub async fn load_latest_graph(&self, network: Ulid, projection: &str) -> Result<Option<(GraphView, i64)>, StoreError> {
        let Some(s) = sqlx::query(
            "SELECT g.id, g.as_of, g.stats, g.notes, av.name || ' ' || av.semver AS alg, extract(epoch FROM now() - g.as_of)::bigint AS age \
             FROM derived.graph_snapshot g JOIN derived.analysis_run r ON r.id = g.run_id JOIN core.algorithm_version av ON av.id = r.algorithm_version_id \
             WHERE g.network_id = $1 AND g.projection = $2 ORDER BY g.as_of DESC LIMIT 1",
        )
        .bind(to_uuid(network))
        .bind(projection)
        .fetch_optional(self.pool())
        .await?
        else {
            return Ok(None);
        };
        let snap: Uuid = s.get("id");
        let nodes = sqlx::query("SELECT node_key, kind, label, parent_key, ref_id, epistemic, confidence, attrs, metrics FROM derived.graph_node WHERE snapshot_id = $1 ORDER BY node_key")
            .bind(snap)
            .fetch_all(self.pool())
            .await?
            .iter()
            .filter_map(|r| {
                Some(GraphNode {
                    id: r.get("node_key"),
                    kind: from_str(r.get("kind"))?,
                    label: r.get("label"),
                    parent: r.get("parent_key"),
                    epistemic: from_str(r.get("epistemic"))?,
                    confidence: r.get::<f32, _>("confidence") as f64,
                    ref_id: r.get::<Option<Uuid>, _>("ref_id").map(|u| to_ulid(u).to_string()),
                    attrs: serde_json::from_value(r.get("attrs")).unwrap_or_default(),
                    metrics: r.get::<Option<serde_json::Value>, _>("metrics").and_then(|m| serde_json::from_value(m).ok()),
                })
            })
            .collect();
        let edges = self.load_edges(snap, None).await?;
        let stats: GraphStats = serde_json::from_value(s.get("stats")).unwrap_or(GraphStats {
            node_count: 0,
            edge_count: 0,
            components: 0,
            articulation_points: vec![],
            bridges: vec![],
        });
        Ok(Some((
            GraphView {
                snapshot_id: to_ulid(snap).to_string(),
                network_id: network.to_string(),
                projection: projection.to_string(),
                as_of: s.get("as_of"),
                algorithm_version: s.get("alg"),
                nodes,
                edges,
                stats,
                notes: serde_json::from_value(s.get("notes")).unwrap_or_default(),
            },
            s.get("age"),
        )))
    }

    async fn load_edges(&self, snap: Uuid, only: Option<&str>) -> Result<Vec<GraphEdge>, StoreError> {
        let rows = sqlx::query(
            "SELECT e.edge_key, e.src_key, e.dst_key, e.kind, e.directed, e.epistemic, e.confidence, e.label, \
             (SELECT count(*) FROM derived.edge_evidence v WHERE v.snapshot_id = e.snapshot_id AND v.edge_key = e.edge_key) AS n \
             FROM derived.graph_edge e WHERE e.snapshot_id = $1 AND ($2::text IS NULL OR e.edge_key = $2) ORDER BY e.edge_key",
        )
        .bind(snap)
        .bind(only)
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .iter()
            .filter_map(|r| {
                Some(GraphEdge {
                    id: r.get("edge_key"),
                    source: r.get("src_key"),
                    target: r.get("dst_key"),
                    kind: from_str(r.get("kind"))?,
                    directed: r.get("directed"),
                    epistemic: from_str(r.get("epistemic"))?,
                    confidence: r.get::<f32, _>("confidence") as f64,
                    evidence_count: r.get::<i64, _>("n") as usize,
                    label: r.get("label"),
                })
            })
            .collect())
    }

    /// "Why is this edge here?" — the observations supporting it, summarized.
    pub async fn edge_evidence(&self, snapshot: Ulid, edge: &str) -> Result<Option<EdgeEvidence>, StoreError> {
        let Some(e) = self.load_edges(to_uuid(snapshot), Some(edge)).await?.pop() else { return Ok(None) };
        let rows = sqlx::query(
            "SELECT o.observation_ulid, o.kind, o.method, o.observed_at, o.payload FROM derived.edge_evidence v \
             JOIN obs.observation o ON o.id = v.observation_id AND o.observed_at = v.observed_at \
             WHERE v.snapshot_id = $1 AND v.edge_key = $2 ORDER BY o.observed_at DESC LIMIT 50",
        )
        .bind(to_uuid(snapshot))
        .bind(edge)
        .fetch_all(self.pool())
        .await?;
        let evidence = rows
            .iter()
            .map(|r| {
                let kind: String = r.get("kind");
                let payload: serde_json::Value = r.get("payload");
                EvidenceItem {
                    observation_id: to_ulid(r.get("observation_ulid")).to_string(),
                    summary: summarize(&kind, &payload),
                    kind,
                    method: r.get("method"),
                    observed_at: r.get("observed_at"),
                }
            })
            .collect();
        Ok(Some(EdgeEvidence { edge: e, evidence }))
    }
}

fn summarize(kind: &str, p: &serde_json::Value) -> String {
    match kind {
        "probe_result" => match serde_json::from_value::<ProbeResult>(p.clone()) {
            Ok(r) => {
                let method = serde_json::to_value(r.method).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default();
                let mut s = format!("{method} probe to {}: {:?}", r.target, r.outcome).to_lowercase();
                if let Some(m) = r.mac {
                    s += &format!(", MAC {m}");
                }
                if let Some(port) = r.port {
                    s += &format!(", port {port}");
                }
                if let Some(rtt) = r.rtt_us {
                    s += &format!(", {:.1} ms", rtt as f64 / 1000.0);
                }
                s
            }
            Err(_) => "probe result".into(),
        },
        "interface_snapshot" => format!(
            "Interface snapshot: {} {} via gateway {} (DNS {})",
            p["interface"].as_str().unwrap_or("?"),
            p["ipv4"].as_array().and_then(|a| a.first()).and_then(|v| v.as_str()).unwrap_or("?"),
            p["gateways"].as_array().map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default(),
            p["dns"].as_array().map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default(),
        ),
        "service_announcement" => format!(
            "Announcement from {}: services {}",
            p["ip"].as_str().unwrap_or("?"),
            p["services"].as_array().map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default()
        ),
        other => other.replace('_', " "),
    }
}

fn enum_str<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default()
}

fn from_str<T: serde::de::DeserializeOwned>(s: String) -> Option<T> {
    serde_json::from_value(serde_json::Value::String(s)).ok()
}
