use super::*;
use serde_json::json;
#[derive(Deserialize)]
struct Request {
    actor: String,
    action: String,
    id: String,
}
fn execute(req: &Request) -> Result<()> {
    let id = uuid::Uuid::parse_str(&req.id)?.to_string();
    let mut j: Job = serde_json::from_slice(&fs::read(format!("data/jobs/{id}.json"))?)?;
    ensure!(j.id == id);
    match req.action.as_str() {
        "release" | "discard" => admin(&req.action, &id),
        "retry" => {
            ensure!(j.status == "queued");
            j.next = 0;
            j.store()
        }
        "deny" | "unlist" => {
            let sender = j.from.to_ascii_lowercase();
            ensure!(!sender.is_empty());
            let mut list = denied()?;
            list.retain(|x| x != &sender);
            if req.action == "deny" {
                list.push(sender)
            }
            save(Path::new("data/denied.json"), &serde_json::to_vec(&list)?)
        }
        _ => bail!("unknown action"),
    }
}
pub fn denied() -> Result<Vec<String>> {
    if !Path::new("data/denied.json").exists() {
        return Ok(vec![]);
    }
    Ok(serde_json::from_slice(&fs::read("data/denied.json")?)?)
}
pub fn commands() -> Result<()> {
    for file in fs::read_dir("commands")?.take(100) {
        let p = file?.path();
        if p.extension().is_none_or(|x| x != "cmd")
            || p.symlink_metadata()?.len() > 2048
            || !p.symlink_metadata()?.is_file()
        {
            continue;
        }
        let req: Request = match serde_json::from_slice(&fs::read(&p)?) {
            Ok(r) => r,
            Err(_) => {
                log("invalid web action");
                fs::remove_file(p)?;
                continue;
            }
        };
        fs::remove_file(p)?;
        let result = execute(&req);
        let event = format!(
            "{} {} {} {} {}",
            Utc::now().to_rfc3339(),
            req.actor,
            req.action,
            req.id,
            match result {
                Ok(()) => "OK".into(),
                Err(e) => format!("ERROR {e}"),
            }
        );
        log(&event);
        let mut history = fs::read_to_string("data/actions.log").unwrap_or_default();
        history.push_str(&event);
        history.push('\n');
        save(Path::new("data/actions.log"), history.as_bytes())?;
    }
    Ok(())
}
pub fn snapshot(c: &Config) -> Result<()> {
    let mut all = jobs()?;
    all.sort_by_key(|j| std::cmp::Reverse(j.created));
    if let Err(e) = learning::refresh(c, &all) {
        log(format!("learning unavailable {e}"))
    }
    for j in &mut all {
        j.sample = None;
    }
    let mut stats = HashMap::<String, usize>::new();
    for j in &all {
        *stats.entry(j.status.clone()).or_default() += 1;
    }
    let history = fs::read_to_string("data/actions.log").unwrap_or_default();
    let view = json!({"learning":learning::stats(),"revision":c.revision,"at":now(),"version":env!("CARGO_PKG_VERSION"),"stage":c.stage,"server":format!("{}:{}",c.relay,c.port),"threshold":c.threshold,
 "aliases":directory().map(|d|d.len()).unwrap_or_default(),"av":fresh("rules/av.ok",3600).is_ok(),"drop":fresh("rules/drop.json",259200).is_ok(),
 "domains":fresh("rules/disposable.txt",172800).is_ok(),"stats":stats,"denied":denied()?,"actions":history.lines().rev().take(12).collect::<Vec<_>>(),
 "jobs":all.iter().filter(|j|j.status!="delivered").take(1500).chain(all.iter().filter(|j|j.status=="delivered").take(500)).collect::<Vec<_>>()});
    save(
        Path::new("reports/console.json"),
        &serde_json::to_vec(&view)?,
    )
}
