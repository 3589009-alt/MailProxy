use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    net::{IpAddr, Ipv4Addr},
    path::Path,
};
const CURRENT: &str = "settings/current.json";
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Options {
    pub host: String,
    pub domains: Vec<String>,
    pub listen: std::net::SocketAddr,
    pub private_listen: Option<std::net::SocketAddr>,
    pub stage: bool,
    pub relay: Ipv4Addr,
    pub relay_name: String,
    pub port: u16,
    pub threshold: u32,
    pub limit: usize,
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    pub phrases: Vec<String>,
    #[serde(default)]
    pub peers: Vec<IpAddr>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub revision: String,
    pub values: Options,
}
fn dns(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.parse::<IpAddr>().is_err()
        && name.split('.').all(|s| {
            (1..=63).contains(&s.len())
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}
impl Options {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            dns(&self.host),
            "Укажите полное DNS-имя шлюза, например gateway.example.org."
        );
        ensure!(
            (1..=128).contains(&self.domains.len()) && self.domains.iter().all(|d| dns(d)),
            "Укажите от 1 до 128 почтовых доменов без @ и пробелов."
        );
        ensure!(
            self.listen.ip().is_loopback() && self.listen.port() != 0,
            "Локальный SMTP требует адрес loopback и ненулевой порт."
        );
        if let Some(a) = self.private_listen {
            ensure!(
                matches!(a.ip(),IpAddr::V4(ip) if ip.is_private()) && a.port() != 0,
                "Для сетевого SMTP укажите частный IPv4 и порт."
            );
            ensure!(
                self.stage || !self.peers.is_empty(),
                "Добавьте разрешённые IP источников SMTP."
            );
        }
        ensure!(
            ![Some(self.listen), self.private_listen]
                .contains(&Some((self.relay, self.port).into())),
            "Маршрут доставки совпадает с адресом приёма."
        );
        ensure!(
            self.port > 0
                && !self.relay.is_unspecified()
                && !self.relay.is_multicast()
                && !self.relay.is_broadcast(),
            "Укажите IPv4 и порт сервера доставки."
        );
        ensure!(dns(&self.relay_name), "Укажите корректное DNS-имя для TLS.");
        ensure!(
            (1..=100).contains(&self.threshold) && (1024..=104857600).contains(&self.limit),
            "Проверьте порог и размер письма."
        );
        ensure!(
            self.peers.len() <= 128
                && self
                    .peers
                    .iter()
                    .all(|ip| !ip.is_unspecified() && !ip.is_multicast()),
            "Проверьте IP источников."
        );
        ensure!(
            self.phrases.len() <= 250
                && self.phrases.iter().all(|s| !s.trim().is_empty()
                    && s.len() <= 300
                    && !s.chars().any(|c| c.is_control())),
            "Проверьте список фраз."
        );
        for s in self.allow.iter().chain(&self.deny) {
            ensure!(
                s.len() <= 254
                    && s.matches('@').count() == 1
                    && !s.starts_with('@')
                    && !s.ends_with('@')
                    && !s.chars().any(|c| c.is_whitespace() || c.is_control()),
                "Некорректный адрес отправителя."
            );
        }
        ensure!(
            self.allow.len() + self.deny.len() <= 500
                && !self
                    .allow
                    .iter()
                    .any(|s| self.deny.iter().any(|b| b.eq_ignore_ascii_case(s))),
            "Проверьте количество адресов и пересечение списков."
        );
        Ok(())
    }
}
pub fn read() -> Result<Option<Record>> {
    if !Path::new(CURRENT).try_exists()? {
        return Ok(None);
    }
    let rec = decode(&fs::read(CURRENT)?, &fs::read("config.json")?)?;
    Ok(Some(rec))
}
fn decode(bytes: &[u8], base: &[u8]) -> Result<Record> {
    let mut data: serde_json::Value = serde_json::from_slice(bytes)?;
    let b: serde_json::Value = serde_json::from_slice(base)?;
    for key in ["host", "domains", "listen", "stage", "private_listen"] {
        if data["values"].get(key).is_none() {
            data["values"][key] = b[key].clone();
        }
    }
    let rec: Record = serde_json::from_value(data)?;
    rec.values.validate()?;
    Ok(rec)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn migration() {
        let base = include_bytes!("../config.json");
        let mut old: serde_json::Value = serde_json::from_slice(base).unwrap();
        for k in ["host", "domains", "listen", "stage"] {
            old.as_object_mut().unwrap().remove(k);
        }
        old["threshold"] = 9.into();
        let r = decode(
            &serde_json::to_vec(&serde_json::json!({"revision":"old","values":old})).unwrap(),
            base,
        )
        .unwrap();
        assert_eq!(r.values.host, "gateway.example.org");
        assert_eq!(r.values.threshold, 9);
        let mut v = r.values;
        v.host = "bad\r\n.test".into();
        assert!(v.validate().is_err());
        v.host = "smtp.example.org".into();
        v.private_listen = Some("0.0.0.0:25".parse().unwrap());
        assert!(v.validate().is_err());
        v.private_listen = None;
        v.domains = vec!["*.org".into()];
        assert!(v.validate().is_err());
    }
    #[test]
    fn limits() {
        let mut v: Options = serde_json::from_str(include_str!("../config.json")).unwrap();
        v.validate().unwrap();
        v.threshold = 0;
        assert!(v.validate().is_err());
        v.threshold = 7;
        v.relay_name = "host\n.invalid".into();
        assert!(v.validate().is_err());
        v.relay_name = "mail.example.org".into();
        v.allow.push("a@example.org".into());
        v.deny.push("A@example.org".into());
        assert!(v.validate().is_err());
    }
}
