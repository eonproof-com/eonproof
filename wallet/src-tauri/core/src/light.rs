//! Light mode: the wallet keeps only block headers and asks a full node,
//! over HTTPS, for proofs of everything else. See `eonproof::lightnode`.

use eonproof::lightnode::{self, LightConfig, LightHandle, MAX_ANSWER_BYTES, Source};
use eonproof::networks::Known;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// A full node's public interface behind a web address.
pub struct Https {
    base: String,
    agent: ureq::Agent,
}

impl Https {
    pub fn new(base: &str) -> Https {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            // A refusal is an answer to be read, not a failure of the connection.
            .http_status_as_error(false)
            .https_only(base.starts_with("https://"))
            .max_redirects(0)
            .build();
        Https { base: base.trim_end_matches('/').to_string(), agent: config.into() }
    }
}

impl Source for Https {
    fn request(&self, method: &str, path: &str, body: &str) -> Result<(u16, String), String> {
        let url = format!("{}{path}", self.base);
        let mut response = match method {
            "POST" => self.agent.post(&url).header("Content-Type", "text/plain").send(body),
            _ => self.agent.get(&url).call(),
        }
        .map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        let text = response.body_mut().with_config().limit(MAX_ANSWER_BYTES).read_to_string().map_err(|e| e.to_string())?;
        Ok((status, text))
    }
}

/// Starts following `network` by its headers, asking `servers`, or that
/// network's public server if none are given. Every server is asked for
/// headers; the others carry on when one is silent or wrong, and no answer
/// is shown that does not check out against the headers held here.
pub fn start(dir: &Path, network: &Known, servers: &[String]) -> Result<LightHandle, String> {
    let spec = network.spec();
    let params = spec.to_params()?;
    spec.announce()?;
    let sources: Vec<Arc<dyn Source>> = if servers.is_empty() {
        if network.explorer_url.is_empty() {
            return Err("This network has no public server for a wallet in light mode to ask.".into());
        }
        vec![Arc::new(Https::new(network.explorer_url))]
    } else {
        servers.iter().map(|base| Arc::new(Https::new(base)) as Arc<dyn Source>).collect()
    };
    lightnode::start(LightConfig {
        params,
        network: spec.name.clone(),
        sources,
        data_dir: Some(dir.join("light").join(network.name)),
        poll: Duration::from_secs(10),
    })
    .map_err(|e| format!("Light mode could not start: {e}"))
}
