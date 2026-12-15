use super::*;

const DEFAULT_HALF_LIFE_SECS: f64 = 300.0;
const MIN_HALF_LIFE_SECS: f64 = 10.0;
const DEFAULT_THETA: f64 = 2.0;
const MIN_THETA: f64 = 0.5;

struct MetabolicState {
    clock: metabolic::MetabolicClock,
    theta: f64,
}

impl MetabolicState {
    fn with_params(half_life: f64, theta: f64) -> Self {
        let clock =
            metabolic::MetabolicClock::new(half_life).expect("validated positive finite half-life");
        Self { clock, theta }
    }
}

fn parse_f64_env(name: &str, default: f64, floor: f64) -> f64 {
    match std::env::var(name) {
        Ok(raw) => raw
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && *v >= floor)
            .unwrap_or(default),
        Err(_) => default,
    }
}

fn state() -> &'static Mutex<MetabolicState> {
    static STATE: OnceLock<Mutex<MetabolicState>> = OnceLock::new();
    STATE.get_or_init(|| {
        let half_life = parse_f64_env(
            "GHOST_METABOLIC_HALF_LIFE_SECS",
            DEFAULT_HALF_LIFE_SECS,
            MIN_HALF_LIFE_SECS,
        );
        let theta = parse_f64_env("GHOST_METABOLIC_THETA", DEFAULT_THETA, MIN_THETA);
        Mutex::new(MetabolicState::with_params(half_life, theta))
    })
}

pub(crate) fn enabled() -> bool {
    toggle("GHOST_METABOLIC", true)
}

pub(crate) fn domain_for_ip(ip: IpAddr) -> metabolic::DomainId {
    let mut h = Sha256::new();
    match ip {
        IpAddr::V4(v4) => {
            h.update(b"VB-METABOLIC-V4-16");
            let oct = v4.octets();
            h.update([oct[0], oct[1]]);
        }
        IpAddr::V6(v6) => {
            h.update(b"VB-METABOLIC-V6-32");
            let seg = v6.segments();
            h.update(seg[0].to_be_bytes());
            h.update(seg[1].to_be_bytes());
        }
    }
    let digest = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

pub(crate) fn note_peer_pulse(ip: IpAddr, at: u64) {
    if !enabled() {
        return;
    }
    let domain = domain_for_ip(ip);
    state().lock().clock.note_pulse(domain, at);
}

#[allow(dead_code)]
pub(crate) fn is_authorized() -> bool {
    if !enabled() {
        return true;
    }
    let st = state().lock();
    st.clock.is_authorized(now_secs(), st.theta)
}

pub(crate) fn status_at(now: u64) -> serde_json::Value {
    let st = state().lock();
    let mass = st.clock.mass(now);
    let mass_rounded = (mass * 10_000.0).round() / 10_000.0;
    serde_json::json!({
        "enabled": enabled(),
        "domains": st.clock.domains(),
        "mass": mass_rounded,
        "theta": st.theta,
        "half_life_secs": st.clock.half_life(),
        "authorized": st.clock.is_authorized(now, st.theta),
        "projected_death_secs": st.clock.projected_death(now, st.theta),
    })
}

pub(crate) fn status() -> serde_json::Value {
    status_at(now_secs())
}

#[cfg(test)]
pub(crate) fn reset_and_record_for_test(
    half_life: f64,
    theta: f64,
    pulses: &[(IpAddr, u64)],
    eval_at: u64,
) -> serde_json::Value {
    let mut st = state().lock();
    *st = MetabolicState::with_params(half_life, theta);
    for (ip, at) in pulses {
        st.clock.note_pulse(domain_for_ip(*ip), *at);
    }
    drop(st);
    status_at(eval_at)
}
