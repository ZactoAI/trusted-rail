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
        {
            return Err(Error::Invalid);
        }
        Ok(())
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
