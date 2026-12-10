use crate::{valid_name, Binding, Error, HTTP_CAPABILITY};
use serde::{Deserialize, Serialize};
use trusted_contracts::ExecutionIdentity;

/// Fleet's immutable launch binding. It is control-plane data, not environment
/// variables or workload-visible configuration. Execution identity comes from
/// the admitted allocation and is never supplied by the sandbox.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchBinding {
    pub issuer: String,
    pub owner: String,
    pub agent: String,
    pub names: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_capabilities: Option<Vec<String>>,
    /// Hosts of the agent's own platform (its model, its operator's API, its
    /// channels): the enforcer may pass plain HTTPS to them without asking the
    /// Authority. Not part of `Binding`, so the Authority never sees it. An
    /// empty list is the same as none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_hosts: Option<Vec<String>>,
}

/// A lowercase DNS hostname: no scheme, port, wildcard, trailing dot or IP literal.
pub fn valid_host(host: &str) -> bool {
    let labels: Vec<_> = host.split('.').collect();
    !host.is_empty()
        && host.len() <= 253
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && !labels
            .last()
            .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
}
impl LaunchBinding {
    pub fn validate(&self) -> Result<(), Error> {
        let names: std::collections::BTreeSet<_> = self.names.iter().collect();
        if self.protocol.unwrap_or(2) != 2
            || ![&self.issuer, &self.owner, &self.agent]
                .iter()
                .all(|s| valid_name(s))
            || self.names.is_empty()
            || self.names.len() > 8
            || names.len() != self.names.len()
            || !self.names.iter().all(|s| valid_name(s))
            || self
                .required_capabilities
                .as_ref()
                .is_some_and(|caps| caps.as_slice() != [HTTP_CAPABILITY])
            || !self.platform_hosts_valid()
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    /// The platform hosts, none when absent.
    pub fn platform_hosts(&self) -> &[String] {
        self.platform_hosts.as_deref().unwrap_or_default()
    }
    fn platform_hosts_valid(&self) -> bool {
        let hosts = self.platform_hosts();
        let unique: std::collections::BTreeSet<_> = hosts.iter().collect();
        hosts.len() <= 32 && unique.len() == hosts.len() && hosts.iter().all(|h| valid_host(h))
    }
    pub fn bind(&self, execution: ExecutionIdentity) -> Result<Binding, Error> {
        self.validate()?;
        let mut names = self.names.clone();
        names.sort();
        Ok(Binding {
            issuer: self.issuer.clone(),
            owner: self.owner.clone(),
            agent: self.agent.clone(),
            names,
            execution,
            capabilities: vec![HTTP_CAPABILITY.into()],
        })
    }
}
