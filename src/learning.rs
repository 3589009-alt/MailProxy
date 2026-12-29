use super::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Sample {
    tokens: Vec<u64>,
    key: String,
}
#[derive(Default)]
struct Model {
    seen: HashSet<String>,
    counts: [u32; 2],
    words: HashMap<u64, [u32; 2]>,
}
#[derive(Default, Deserialize)]
struct Feed {
    at: i64,
    observed: usize,
    folders: usize,
    errors: usize,
    labels: HashMap<String, String>,
}
#[derive(Default)]
struct State {
    models: HashMap<String, Model>,
    at: i64,
    stats: serde_json::Value,
}
static STATE: once_cell::sync::Lazy<std::sync::RwLock<State>> =
    once_cell::sync::Lazy::new(Default::default);
fn key(mid: &str, addr: &str) -> String {
    Sha256::digest(
        format!(
            "{}\n{}",
            mid.trim().trim_matches(['<', '>']).to_ascii_lowercase(),
            addr.to_ascii_lowercase()
        )
        .as_bytes(),
    )
    .iter()
    .map(|b| format!("{b:02x}"))
    .collect()
}
fn vector(secret: &[u8], subject: &str, body: &str) -> Vec<u64> {
    let mut v = BTreeSet::new();
    for field in [subject, body] {
        let mut prev = String::new();
        let text = field
            .chars()
            .take(24000)
            .collect::<String>()
            .to_lowercase()
            .replace('ё', "е");
        for word in text
            .split(|c: char| !c.is_alphabetic())
            .filter(|s| (3..=48).contains(&s.len()))
            .take(1400)
        {
            for term in [word.to_owned(), format!("{prev} {word}")] {
                let hash = Sha256::new()
                    .chain_update(secret)
                    .chain_update(term.as_bytes())
                    .finalize();
                v.insert(u64::from_le_bytes(hash[..8].try_into().unwrap()));
            }
            prev = word.to_owned();
        }
    }
    v.into_iter().take(384).collect()
}
impl Model {
    fn add(&mut self, s: &Sample, bad: bool) {
        if self.seen.len() >= 2000 || !self.seen.insert(s.key.clone()) {
            return;
        }
        let i = usize::from(bad);
        self.counts[i] += 1;
        for &t in &s.tokens {
            self.words.entry(t).or_default()[i] += 1;
        }
    }
    fn predict(&self, tokens: &[u64]) -> Option<(i32, usize)> {
        let [good, bad] = self.counts;
        if good < 5 || bad < 5 {
            return None;
        }
        let mut hits = Vec::new();
        for t in tokens {
            if let Some(&[g, b]) = self.words.get(t) {
                if g + b < 3 {
                    continue;
                }
                let weight = (((b + 1) as f64 / (bad + 2) as f64)
                    / ((g + 1) as f64 / (good + 2) as f64))
                    .ln();
                if weight.abs() >= 0.65 {
                    hits.push(weight.clamp(-2., 2.))
                }
            }
        }
        hits.sort_by(|a, b| b.abs().total_cmp(&a.abs()));
        let n = hits.len().min(12);
        if n < 4 {
            return None;
        }
        let total = hits.iter().take(n).sum::<f64>() / n as f64;
        Some(((total * 100.).round() as i32, n))
    }
}
pub fn analyze(c: &Config, j: &mut Job, mid: Option<&str>, body: &str) -> Result<()> {
    if !c.learning || c.stage || j.to.len() != 1 || j.released {
        return Ok(());
    }
    let Some(mid) = mid.filter(|s| !s.is_empty() && s.len() < 512) else {
        return Ok(());
    };
    let secret = fs::read("data/feature.key")?;
    ensure!(secret.len() == 32);
    let addr = &j.to[0];
    let sample = Sample {
        key: key(mid, addr),
        tokens: vector(&secret, &j.subject, body),
    };
    let pred = STATE.read().ok().and_then(|st| {
        if now() - st.at < 7200 {
            st.models.get(addr)?.predict(&sample.tokens)
        } else {
            None
        }
    });
    j.sample = Some(sample);
    if let Some((weight, n)) = pred {
        let points =
            if c.learning_apply && weight >= 105 && !c.allow.contains(&j.from.to_ascii_lowercase())
            {
                2
            } else {
                0
            };
        j.flag(
            points,
            &format!("Анализ текста · индекс {weight}, признаков {n}, +{points}"),
        );
    }
    Ok(())
}
pub fn refresh(c: &Config, all: &[Job]) -> Result<()> {
    if !c.learning || c.stage {
        let _ = fs::remove_file("reports/targets.json");
        *STATE.write().unwrap() = State::default();
        return Ok(());
    }
    let path = Path::new("data/feature.key");
    if !path.try_exists()? {
        save(
            path,
            &[
                uuid::Uuid::new_v4().as_bytes().as_slice(),
                uuid::Uuid::new_v4().as_bytes().as_slice(),
            ]
            .concat(),
        )?
    }
    let mut st = State::default();
    let feed = match fs::read("settings/feedback.json") {
        Ok(bytes) => serde_json::from_slice::<Feed>(&bytes)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Feed::default(),
        Err(e) => return Err(e.into()),
    };
    st.at = feed.at;
    let mut targets = Vec::new();
    let mut samples = 0;
    let mut positive = 0;
    let mut negative = 0;
    for j in all {
        if j.released
            || j.status != "delivered"
            || j.to.len() != 1
            || now() - j.created > 30 * 86400
        {
            continue;
        }
        let Some(s) = &j.sample else { continue };
        samples += 1;
        targets.push(serde_json::json!({"k":s.key,"a":j.to[0],"t":j.created}));
        let Some(label) = feed.labels.get(&s.key) else {
            continue;
        };
        let bad = match label.as_str() {
            "junk" | "blocked" => true,
            "inbox" | "safe" | "reply" => false,
            _ => continue,
        };
        st.models.entry(j.to[0].clone()).or_default().add(s, bad);
    }
    let out = serde_json::to_vec(&targets)?;
    let path = Path::new("reports/targets.json");
    if fs::read(path).ok().as_ref() != Some(&out) {
        save(path, &out)?;
    }
    for m in st.models.values() {
        positive += m.counts[0];
        negative += m.counts[1]
    }
    let ready = st
        .models
        .values()
        .filter(|m| m.counts.iter().all(|n| *n >= 5))
        .count();
    st.stats = serde_json::json!({"at":feed.at,"observed":feed.observed,"errors":feed.errors,"folders":feed.folders,"votes":feed.labels.len(),"samples":samples,"good":positive,"bad":negative,"ready":ready});
    *STATE.write().unwrap() = st;
    Ok(())
}
pub fn stats() -> serde_json::Value {
    STATE.read().unwrap().stats.clone()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn separation() {
        let mut m = Model::default();
        let a = vector(
            b"k",
            "БЕСПЛАТНЫЕ ПРИЗЫ",
            "выигрыш акция подарок заберите приз",
        );
        let b = vector(b"k", "отчёт", "работа отчёт продажи сотрудников декабрь");
        for i in 0..6 {
            for bad in [true, false] {
                let s = Sample {
                    tokens: if bad { a.clone() } else { b.clone() },
                    key: format!("{bad}{i}"),
                };
                m.add(&s, bad);
                m.add(&s, bad);
            }
            if i < 4 {
                assert!(m.predict(&a).is_none())
            }
        }
        assert_eq!(m.counts, [6, 6]);
        assert!(m.predict(&a).unwrap().0 >= 105);
        assert!(m.predict(&b).unwrap().0 < 0);
        assert!(m.predict(&[]).is_none());
    }
    #[test]
    fn isolation() {
        assert_ne!(key("msg", "a"), key("msg", "b"));
        assert_eq!(key("<MSG>", "A"), key("msg", "a"));
        assert_ne!(vector(b"1", "тест", ""), vector(b"2", "тест", ""));
    }
}
