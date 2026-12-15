use super::*;

pub(crate) const MAGIC: &[u8; 4] = b"GBWD";
const VERSION: u8 = 1;
const HEADER: usize = 16;
const MESSAGE: usize = 8;
const MAX_GROUPS: usize = 64;

struct Group {
    n: usize,
    k: usize,
    shards: HashMap<usize, Vec<u8>>,
    opened: std::time::Instant,
}

fn groups() -> &'static Mutex<HashMap<(IpAddr, [u8; 8]), Group>> {
    static GROUPS: OnceLock<Mutex<HashMap<(IpAddr, [u8; 8]), Group>>> = OnceLock::new();
    GROUPS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| toggle("GHOST_BOND_WORLDS", false))
}

pub(crate) fn encode_probe(n: usize, tag: &[u8; 4]) -> Option<([u8; 8], u8, u8, Vec<Vec<u8>>)> {
    if n < 3 {
        return None;
    }
    let k = n - 1;
    let code = polysemy::PolysemicCode::new(n, k, MESSAGE).ok()?;
    let worlds: Vec<Vec<u8>> = (0..code.world_count())
        .map(|world| {
            let mut message = Vec::with_capacity(MESSAGE);
            message.extend_from_slice(&(world as u32).to_be_bytes());
            message.extend_from_slice(tag);
            message
        })
        .collect();
    let shards = code.encode(&worlds).ok()?;
    let mut id = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut id);
    Some((id, n as u8, k as u8, shards))
}

pub(crate) fn wrap(id: &[u8; 8], path: u8, n: u8, k: u8, shard: &[u8]) -> Vec<u8> {
    let mut datagram = Vec::with_capacity(HEADER + shard.len());
    datagram.extend_from_slice(MAGIC);
    datagram.push(VERSION);
    datagram.push(n);
    datagram.push(k);
    datagram.push(path);
    datagram.extend_from_slice(id);
    datagram.extend_from_slice(shard);
    datagram
}

pub(crate) fn handle_datagram(
    datagram: &[u8],
    from: IpAddr,
) -> Option<(Vec<usize>, [u8; MESSAGE])> {
    if datagram.len() <= HEADER || &datagram[..4] != MAGIC || datagram[4] != VERSION {
        return None;
    }
    let n = datagram[5] as usize;
    let k = datagram[6] as usize;
    let path = datagram[7] as usize;
    if n < 3 || k == 0 || k > n || path >= n {
        return None;
    }
    let mut id = [0u8; 8];
    id.copy_from_slice(&datagram[8..HEADER]);
    let shard = datagram[HEADER..].to_vec();

    let mut all = groups().lock();
    if all.len() >= MAX_GROUPS {
        let oldest = all
            .iter()
            .min_by_key(|(_, group)| group.opened)
            .map(|(key, _)| *key);
        if let Some(key) = oldest {
            all.remove(&key);
        }
    }
    if all
        .get(&(from, id))
        .is_some_and(|group| group.n != n || group.k != k)
    {
        all.remove(&(from, id));
    }
    let group = all.entry((from, id)).or_insert_with(|| Group {
        n,
        k,
        shards: HashMap::new(),
        opened: std::time::Instant::now(),
    });
    group.shards.insert(path, shard);
    if group.shards.len() < k {
        return None;
    }
    let mut survivors: Vec<usize> = group.shards.keys().copied().collect();
    survivors.sort_unstable();
    survivors.truncate(k);
    let mut shards: Vec<Vec<u8>> = vec![Vec::new(); n];
    for (&index, bytes) in &group.shards {
        if let Some(slot) = shards.get_mut(index) {
            *slot = bytes.clone();
        }
    }
    all.remove(&(from, id));

    let code = polysemy::PolysemicCode::new(n, k, MESSAGE).ok()?;
    let message = code.collapse(&shards, &survivors).ok()?;
    let mut body = [0u8; MESSAGE];
    body.copy_from_slice(&message);
    let world = u32::from_be_bytes(body[..4].try_into().ok()?) as usize;
    let expected = code.world_index(&survivors)?;
    if world != expected {
        tracing::warn!(
            %from,
            survivors = ?survivors,
            claimed = world,
            expected,
            "polysemy: recovered world does not name the surviving path set"
        );
        return None;
    }
    Some((survivors, body))
}

#[cfg(test)]
pub(crate) fn group_count() -> usize {
    groups().lock().len()
}
