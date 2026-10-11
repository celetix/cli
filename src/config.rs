use anyhow::{Result, bail};
use url::Url;

pub const VERSION: &str = if cfg!(feature = "development") {
    concat!(env!("CARGO_PKG_VERSION"), "-dev")
} else {
    env!("CARGO_PKG_VERSION")
};

pub const SYSTEM_STATE: &str = "/var/lib/celetix";
pub const AGENT_STATE: &str = "/var/lib/celetix-agent";
pub const UNIT: &str = "celetix.service";
pub const REVOKED_EXIT: u8 = 42;
pub const BLOCKED_EXIT: u8 = 43;

pub const ENDPOINT_ENV: &str = "CELETIX_ENDPOINT";
pub const ALLOW_HTTP_ENV: &str = "CELETIX_ALLOW_HTTP";

/// Process/service configuration, never part of the registration identity.
pub struct Network {
    pub endpoint: Url,
    pub allow_http: bool,
}

impl Network {
    pub fn from_env() -> Result<Self> {
        let value = std::env::var(ENDPOINT_ENV)
            .map_err(|_| anyhow::anyhow!("CELETIX_ENDPOINT is required."))?;
        let allow_http = match std::env::var(ALLOW_HTTP_ENV) {
            Ok(value) => match value.as_str() {
                "true" | "1" => true,
                "false" | "0" => false,
                _ => bail!("CELETIX_ALLOW_HTTP must be true, false, 1 or 0."),
            },
            Err(std::env::VarError::NotPresent) => false,
            Err(_) => bail!("Invalid CELETIX_ALLOW_HTTP."),
        };
        Self::parse(&value, allow_http)
    }

    pub fn parse(value: &str, allow_http: bool) -> Result<Self> {
        Ok(Self {
            endpoint: endpoint(value, false, allow_http)?,
            allow_http,
        })
    }

    pub fn environment(&self) -> [(&'static str, String); 2] {
        [
            (ENDPOINT_ENV, self.endpoint.to_string()),
            (ALLOW_HTTP_ENV, self.allow_http.to_string()),
        ]
    }
}

pub fn endpoint(value: &str, allow_loopback: bool, allow_http: bool) -> Result<Url> {
    if value.len() > 4096 || value.chars().any(char::is_control) {
        bail!("Invalid server URL.");
    }
    let url = Url::parse(value).map_err(|_| anyhow::anyhow!("Invalid server URL."))?;
    let local = url.host_str().is_some_and(|host| {
        host.trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    });
    let permit_http = cfg!(feature = "development") && (allow_http || (allow_loopback && local));
    if !matches!(url.scheme(), "https" | "http") || url.host_str().is_none() {
        bail!("Invalid server URL.");
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("Server URL must not contain a username or password.");
    }
    if url.query().is_some() || url.fragment().is_some() || url.path() != "/" {
        bail!("Use a server URL without a path, query or fragment.");
    }
    if url.scheme() == "http" && !permit_http {
        if cfg!(feature = "development") {
            if allow_loopback {
                bail!("--allow-insecure-loopback requires a loopback IP.");
            }
            bail!("HTTP requires CELETIX_ALLOW_HTTP=true.");
        }
        bail!("HTTPS is required.");
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_silently_downgrades_tls_or_forwards_credentials() {
        assert!(endpoint("https://example.com", false, false).is_ok());
        assert_eq!(
            endpoint("http://127.0.0.1:3000", true, false).is_ok(),
            cfg!(feature = "development")
        );
        for value in [
            "http://example.com",
            "http://localhost",
            "https://user:pass@example.com",
            "https://example.com/path",
            "https://example.com/?code=secret",
        ] {
            assert!(endpoint(value, true, false).is_err());
        }
        assert!(endpoint("http://127.0.0.1:3000", false, false).is_err());
    }

    #[test]
    fn http_requires_explicit_registration_opt_in_and_keeps_origin_constraints() {
        for value in [
            "http://100.64.0.1:3000",
            "http://192.168.1.10:3000",
            "http://example.com",
        ] {
            assert!(endpoint(value, false, false).is_err());
            assert!(endpoint(value, true, false).is_err());
            assert_eq!(
                endpoint(value, false, true).is_ok(),
                cfg!(feature = "development")
            );
        }
        for value in [
            "http://user:pass@example.com",
            "http://example.com/path",
            "http://example.com/?token=x",
            "http://example.com/#fragment",
            "ftp://example.com",
            "ws://example.com",
        ] {
            assert!(endpoint(value, false, true).is_err());
        }
    }
}
