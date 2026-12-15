use super::*;
use sharded_compute::lagrange::{LagrangeCodedInference, LccOutput, LccTask};
use std::collections::HashSet;

pub(crate) const MAX_OFFLOAD_DEGREE: usize = 2;

#[derive(Default)]
struct ComputeState {
    offloaded_jobs: u64,
    completed_jobs: u64,
    rejected_nonlinear_jobs: u64,
}

fn state() -> &'static Mutex<ComputeState> {
    static STATE: OnceLock<Mutex<ComputeState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(ComputeState::default()))
}

pub(crate) fn enabled() -> bool {
    toggle("GHOST_SHARDED_COMPUTE", true)
}

#[allow(dead_code)]
pub(crate) fn prepare_offload(
    layer: &[u64],
    inputs: &[Vec<u64>],
    masks: usize,
    worker_asns: &[u32],
) -> Result<Vec<LccTask>, &'static str> {
    if !enabled() {
        return Err("sharded_compute disabled");
    }
    if layer.is_empty() {
        return Err("empty layer polynomial");
    }
    let layer_degree = layer.len() - 1;
    if layer_degree > MAX_OFFLOAD_DEGREE {
        state().lock().rejected_nonlinear_jobs += 1;
        return Err("scope rule: only linear/quadratic layers (d <= 2) may be offloaded");
    }
    let unique_asns: HashSet<u32> = worker_asns.iter().copied().collect();
    let lcc = LagrangeCodedInference::new(inputs.len(), masks)
        .map_err(|_| "invalid LCC shape (data_symbols and masks must be >= 1)")?;
    let min_workers = lcc.required_workers(layer_degree, 0, 0);
    if unique_asns.len() < min_workers {
        return Err("insufficient distinct worker ASNs for LCC degree bound");
    }
    let tasks = lcc
        .encode(inputs, worker_asns)
        .map_err(|_| "LCC encode failed")?;
    state().lock().offloaded_jobs += 1;
    Ok(tasks)
}

#[allow(dead_code)]
pub(crate) fn complete_offload(
    data_symbols: usize,
    masks: usize,
    layer_degree: usize,
    byzantine: usize,
    outputs: &[Option<LccOutput>],
) -> Result<Vec<Vec<u64>>, &'static str> {
    if !enabled() {
        return Err("sharded_compute disabled");
    }
    if layer_degree > MAX_OFFLOAD_DEGREE {
        state().lock().rejected_nonlinear_jobs += 1;
        return Err("scope rule: layer degree exceeds d <= 2");
    }
    let lcc = LagrangeCodedInference::new(data_symbols, masks).map_err(|_| "invalid LCC shape")?;
    let recovered = lcc
        .decode(outputs, layer_degree, byzantine)
        .map_err(|_| "LCC decode failed (too few evaluations or malformed output)")?;
    state().lock().completed_jobs += 1;
    Ok(recovered)
}

pub(crate) fn status() -> serde_json::Value {
    let st = state().lock();
    serde_json::json!({
        "enabled": enabled(),
        "max_offload_degree": MAX_OFFLOAD_DEGREE,
        "offloaded_jobs": st.offloaded_jobs,
        "completed_jobs": st.completed_jobs,
        "rejected_nonlinear_jobs": st.rejected_nonlinear_jobs,
    })
}

#[cfg(test)]
pub(crate) fn reset_for_test() {
    *state().lock() = ComputeState::default();
}
