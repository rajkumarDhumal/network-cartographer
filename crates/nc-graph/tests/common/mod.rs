//! Shared fixture loading for integration tests.
#![allow(dead_code)]

use std::path::PathBuf;

use nc_graph::Graph;
use serde_json::Value;

pub struct Fixture {
    pub name: String,
    pub directed: bool,
    pub n: usize,
    pub edges: Vec<(usize, usize, f64)>,
    pub expected: serde_json::Map<String, Value>,
}

impl Fixture {
    pub fn graph(&self) -> Graph {
        Graph::from_edges(self.n, self.directed, self.edges.iter().copied())
    }
}

pub fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/graphs")
}

/// All fixtures except `manifest.json`, sorted by file name.
pub fn load_all() -> Vec<Fixture> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(fixtures_dir())
        .expect("fixtures/graphs directory missing")
        .map(|e| e.expect("dir entry").path())
        .filter(|p| p.extension().is_some_and(|x| x == "json") && p.file_name().is_some_and(|f| f != "manifest.json"))
        .collect();
    paths.sort();
    paths.iter().map(parse).collect()
}

fn as_usize(v: &Value) -> usize {
    usize::try_from(v.as_u64().unwrap_or_else(|| panic!("expected unsigned int, got {v}"))).expect("fits usize")
}

fn parse(path: &PathBuf) -> Fixture {
    let text = std::fs::read_to_string(path).expect("read fixture");
    let v: Value = serde_json::from_str(&text).expect("parse fixture json");
    let name = v["name"].as_str().expect("name").to_owned();
    let directed = v["directed"].as_bool().expect("directed");
    let nodes = v["nodes"].as_array().expect("nodes");
    for (i, node) in nodes.iter().enumerate() {
        assert_eq!(as_usize(node), i, "{name}: nodes must be 0..n-1");
    }
    let edges = v["edges"]
        .as_array()
        .expect("edges")
        .iter()
        .map(|e| {
            let e = e.as_array().expect("edge array");
            let w = e.get(2).map_or(1.0, |w| w.as_f64().expect("weight"));
            (as_usize(&e[0]), as_usize(&e[1]), w)
        })
        .collect();
    let expected = v["expected"].as_object().expect("expected").clone();
    Fixture { name, directed, n: nodes.len(), edges, expected }
}

pub fn usize_list(v: &Value) -> Vec<usize> {
    v.as_array().expect("array").iter().map(as_usize).collect()
}

pub fn nested_list(v: &Value) -> Vec<Vec<usize>> {
    v.as_array().expect("array").iter().map(usize_list).collect()
}

/// `{"0": x, "1": y, ...}` → dense vector (missing keys → `None`).
pub fn node_map<T>(v: &Value, n: usize, f: impl Fn(&Value) -> T) -> Vec<Option<T>> {
    let mut out: Vec<Option<T>> = (0..n).map(|_| None).collect();
    for (k, val) in v.as_object().expect("object") {
        let i: usize = k.parse().expect("node-id key");
        assert!(i < n, "key {i} out of range");
        out[i] = Some(f(val));
    }
    out
}

pub fn f64_of(v: &Value) -> f64 {
    v.as_f64().expect("number")
}

pub fn usize_of(v: &Value) -> usize {
    as_usize(v)
}

/// Fixture tolerance: relative error ≤ 1e-9 with an absolute floor of 1e-12.
pub fn close(actual: f64, expected: f64) -> bool {
    (actual - expected).abs() <= (1e-9 * expected.abs()).max(1e-12)
}
