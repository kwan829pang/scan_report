//! OpenAI-compatible chat completions client (Ollama `/v1` and OpenAI).

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use super::config::LlmConfig;

#[derive(Debug, Serialize)]
struct ChatRequest<'a> {
    model: &'a str,
    messages: Vec<ChatMessage<'a>>,
}

#[derive(Debug, Serialize)]
struct ChatMessage<'a> {
    role: &'a str,
    content: &'a str,
}

#[derive(Debug, Deserialize)]
struct ChatResponse {
    choices: Vec<ChatChoice>,
}

#[derive(Debug, Deserialize)]
struct ChatChoice {
    message: ChatResponseMessage,
}

#[derive(Debug, Deserialize)]
struct ChatResponseMessage {
    content: Option<String>,
}

/// Send a single chat completion and return the assistant text.
pub fn chat_completion(config: &LlmConfig, system: &str, user: &str) -> Result<String> {
    let url = format!("{}/chat/completions", config.base_url.trim_end_matches('/'));

    let body = ChatRequest {
        model: &config.model,
        messages: vec![
            ChatMessage {
                role: "system",
                content: system,
            },
            ChatMessage {
                role: "user",
                content: user,
            },
        ],
    };

    let mut request = ureq::post(&url)
        .set("Content-Type", "application/json")
        .set("Accept", "application/json");

    if let Some(key) = &config.api_key {
        request = request.set("Authorization", &format!("Bearer {key}"));
    }

    let response = match request.send_json(serde_json::to_value(&body)?) {
        Ok(resp) => resp,
        Err(ureq::Error::Status(code, resp)) => {
            let detail = resp
                .into_string()
                .unwrap_or_else(|_| String::from("(unreadable body)"));
            bail!("LLM HTTP {code} from {url}: {detail}");
        }
        Err(err) => {
            return Err(err).with_context(|| format!("LLM request to {url}"));
        }
    };

    let parsed: ChatResponse = response
        .into_json()
        .context("parse LLM chat/completions JSON")?;

    let content = parsed
        .choices
        .into_iter()
        .next()
        .and_then(|c| c.message.content)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    content.ok_or_else(|| anyhow::anyhow!("LLM returned an empty completion"))
}
