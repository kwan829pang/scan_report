//! LLM settings loaded from `.env` / process environment.

use std::env;
use std::str::FromStr;

use anyhow::{bail, Context, Result};

/// Supported chat-completions backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LlmProvider {
    Ollama,
    Openai,
}

impl FromStr for LlmProvider {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ollama" => Ok(Self::Ollama),
            "openai" => Ok(Self::Openai),
            other => bail!("unsupported LLM_PROVIDER `{other}` (expected `ollama` or `openai`)"),
        }
    }
}

/// Runtime LLM configuration for the analyst mode.
#[derive(Debug, Clone)]
pub struct LlmConfig {
    pub provider: LlmProvider,
    pub base_url: String,
    pub model: String,
    pub api_key: Option<String>,
    /// True when base URL is loopback (127.0.0.1 / localhost / ::1).
    pub is_local: bool,
}

impl LlmConfig {
    /// Load `.env` from cwd (if present), then read `LLM_*` variables.
    pub fn from_env() -> Result<Self> {
        // Missing `.env` is fine when variables are already exported.
        let _ = dotenvy::dotenv();

        let provider = env::var("LLM_PROVIDER")
            .unwrap_or_else(|_| "ollama".to_string())
            .parse()
            .context("parse LLM_PROVIDER")?;

        let default_base = match provider {
            LlmProvider::Ollama => "http://127.0.0.1:11434/v1",
            LlmProvider::Openai => "https://api.openai.com/v1",
        };

        let base_url = env::var("LLM_BASE_URL")
            .unwrap_or_else(|_| default_base.to_string())
            .trim_end_matches('/')
            .to_string();

        let model = env::var("LLM_MODEL")
            .context("LLM_MODEL is required (set in .env or the environment)")?
            .trim()
            .to_string();
        if model.is_empty() {
            bail!("LLM_MODEL must not be empty");
        }

        let api_key = env::var("LLM_API_KEY")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        if provider == LlmProvider::Openai && api_key.is_none() {
            bail!("LLM_API_KEY is required when LLM_PROVIDER=openai");
        }

        let is_local = is_local_base_url(&base_url);

        Ok(Self {
            provider,
            base_url,
            model,
            api_key,
            is_local,
        })
    }
}

pub fn is_local_base_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.contains("127.0.0.1")
        || lower.contains("localhost")
        || lower.contains("[::1]")
        || lower.contains("://::1")
}

pub fn remote_llm_allowed(cli_allow: bool) -> bool {
    if cli_allow {
        return true;
    }
    matches!(
        env::var("LLM_ALLOW_REMOTE")
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes" | "on"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_urls() {
        assert!(is_local_base_url("http://127.0.0.1:11434/v1"));
        assert!(is_local_base_url("http://localhost:11434/v1"));
        assert!(!is_local_base_url("https://api.openai.com/v1"));
    }
}
