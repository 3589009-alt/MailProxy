use super::*;
use mail_auth::{
    AuthenticatedMessage, DkimResult, DmarcResult, MessageAuthenticator, SpfResult,
    dmarc::{Policy, verify::DmarcParameters},
    spf::verify::SpfParameters,
};

fn tag(s: impl ToString) -> String {
    s.to_string()
        .split(';')
        .next()
        .unwrap_or("none")
        .replace(' ', "")
}
pub fn verify(c: &Config, j: &mut Job, raw: &[u8]) -> Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(30), check(c, j, raw))
            .await
            .context("mail auth timeout")?
    })
}
async fn check(c: &Config, j: &mut Job, raw: &[u8]) -> Result<()> {
    let a = MessageAuthenticator::new_system_conf()?;
    let msg = AuthenticatedMessage::parse(raw).context("invalid RFC5322")?;
    ensure!(
        msg.dkim_signatures().len() <= 12,
        "too many DKIM signatures"
    );
    let ip = j.ip.parse()?;
    let params = if j.from.is_empty() {
        SpfParameters::helo(ip, &j.helo, &c.host)
    } else {
        SpfParameters::mail_from(ip, &j.helo, &c.host, &j.from)
    };
    let spf = a.verify_spf(params).await;
    let dkim = a.verify_dkim(&msg).await;
    let dm = a
        .verify_dmarc(DmarcParameters::new(&msg, &dkim, spf.domain(), &spf))
        .await;
    let dk = if dkim.iter().any(|d| matches!(d.result(), DkimResult::Pass)) {
        "pass".into()
    } else {
        dkim.first().map(|d| tag(d.result())).unwrap_or_else(|| {
            if msg.has_dkim_errors() {
                "permerror".into()
            } else {
                "none".into()
            }
        })
    };
    let dr = dm.result();
    j.auth = format!(
        "spf={}; dkim={}; dmarc={}; policy={:?}",
        spf.result(),
        dk,
        tag(&dr),
        dm.policy()
    );
    if matches!(dr, DmarcResult::TempError(_))
        || (matches!(dr, DmarcResult::None) && spf.result() == SpfResult::TempError && dk != "pass")
    {
        bail!("temporary authentication failure {}", j.auth)
    }
    if msg.from_addresses().len() != 1
        || msg
            .headers()
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(b"from"))
            .count()
            != 1
    {
        j.flag(c.threshold, "Некорректный From")
    }
    if !matches!(dr, DmarcResult::Pass) {
        if matches!(dr, DmarcResult::Fail(_))
            && matches!(dm.policy(), Policy::Reject | Policy::Quarantine)
        {
            j.flag(
                c.threshold,
                "DMARC: нет выравнивания, политика карантина или отказа",
            )
        }
        if spf.result() == SpfResult::Fail {
            j.flag(3, "SPF fail")
        } else if spf.result() == SpfResult::SoftFail {
            j.flag(1, "SPF softfail")
        }
        if dk == "fail" {
            j.flag(2, "DKIM fail")
        }
    }
    Ok(())
}
pub fn probe() -> Result<()> {
    let mut j = Job {
        ip: "192.0.2.1".into(),
        helo: "example.com".into(),
        from: "probe@example.com".into(),
        ..Default::default()
    };
    verify(&cfg()?,&mut j,b"From: probe@example.com\r\nTo: test@example.com\r\nDKIM-Signature: v=1; bad\r\nSubject: DNS check\r\n\r\nTest\r\n")?;
    println!("{} score={}", j.auth, j.score);
    ensure!(j.auth.contains("spf=fail") && j.auth.contains("dmarc=fail"));
    Ok(())
}
