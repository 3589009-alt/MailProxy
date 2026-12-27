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
impl Options {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.port > 0
                && !self.relay.is_unspecified()
                && !self.relay.is_multicast()
                && !self.relay.is_broadcast(),
            "Укажите IPv4 и порт сервера доставки."
        );
        ensure!(
            self.relay_name.len() <= 253
                && self.relay_name.contains('.')
                && self
                    .relay_name
                    .split('.')
                    .all(|s| (1..=63).contains(&s.len())
                        && !s.starts_with('-')
                        && !s.ends_with('-')
                        && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')),
            "Укажите корректное DNS-имя для TLS."
        );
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
    let rec: Record = serde_json::from_slice(&fs::read(CURRENT)?)?;
    rec.values.validate()?;
    Ok(Some(rec))
}
#[cfg(test)]
mod tests {
    use super::*;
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
