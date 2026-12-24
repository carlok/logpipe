//! Asks any server that speaks OpenAI's chat API: Ollama, LM Studio, llama.cpp, vLLM, DeepSeek, OpenAI...

use serde_json::{Value, json};
use std::time::Duration;
use ureq::http::Uri;

/// Room for models that think before they answer
const MAX_OUTPUT_TOKENS: u32 = 10_000;
/// A local model may need many minutes.
const TIMEOUT: Duration = Duration::from_secs(1800);
const MAX_ANSWER_BYTES: u64 = 4 << 20;
/// A token is about 3 bytes of a digest. If it seems to be more than this, the server dropped part of the prompt.
const MOST_BYTES_PER_TOKEN: usize = 8;

pub struct Server {
    endpoint: String,
    key: Option<String>,
    here: bool,
}

pub struct Answer {
    pub json: Value,
    pub tokens: Option<(u64, u64)>,
    pub warning: Option<String>,
}

impl Server {
    /// `url` is the base, such as `http://localhost:11434/v1`.
    pub fn new(url: &str, key: Option<String>) -> Result<Server, String> {
        // the address itself is not repeated in errors: it may hold a password
        let uri: Uri = url.parse().map_err(|_| "the model URL is not valid")?;
        let (Some(scheme @ ("http" | "https")), Some(authority)) = (uri.scheme_str(), uri.authority()) else {
            return Err("the model URL must start with http:// or https://".into());
        };
        if authority.as_str().contains('@') {
            return Err("the model URL must not contain a user or password; use LOGPIPE_API_KEY".into());
        }
        let here = matches!(authority.host(), "localhost" | "127.0.0.1" | "[::1]");
        // a name without a dot is a container or a machine in the local network; the other one is what a container calls
        // the machine it runs on
        let near = here || !authority.host().contains(['.', ':']) || authority.host() == "host.containers.internal";
        let key = key.map(|k| k.trim().to_string()).filter(|k| !k.is_empty());
        if key.is_some() && scheme == "http" && !near {
            return Err("an API key is sent only over https".into());
        }
        let base = url.trim_end_matches('/');
        let endpoint = if base.ends_with("/chat/completions") { base.to_string() } else { format!("{base}/chat/completions") };
        Ok(Server { endpoint, key, here })
    }

    fn post(&self, body: &Value) -> Result<(u16, String), String> {
        let mut config = ureq::Agent::config_builder()
            .timeout_global(Some(TIMEOUT))
            .http_status_as_error(false)
            .max_redirects(0) // the digest goes to the configured server and nowhere else
            .user_agent("logpipe");
        if self.here {
            config = config.proxy(None);
        }
        let agent: ureq::Agent = config.build().into();
        let mut request = agent.post(&self.endpoint).header("Content-Type", "application/json");
        if let Some(key) = &self.key {
            request = request.header("Authorization", format!("Bearer {key}"));
        }
        let failed = |e: ureq::Error| self.hide(&format!("no answer from the model server: {e}"));
        let mut response = request.send(body.to_string()).map_err(failed)?;
        let status = response.status().as_u16();
        let bytes = response.body_mut().with_config().limit(MAX_ANSWER_BYTES).read_to_vec().map_err(failed)?;
        Ok((status, String::from_utf8_lossy(&bytes).into_owned()))
    }

    /// Servers like to repeat the key they did not accept.
    fn hide(&self, text: &str) -> String {
        self.key.as_ref().map_or_else(|| text.to_string(), |key| text.replace(key.as_str(), "<key>"))
    }

    pub fn ask(&self, model: &str, system: &str, prompt: &str, schema: &Value) -> Result<Answer, String> {
        let system = format!("{system}\nAnswer with one JSON object that fits this schema, and nothing else:\n{schema}");
        let mut body = json!({"model": model, "stream": false, "max_tokens": MAX_OUTPUT_TOKENS,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}],
            "response_format": {"type": "json_schema", "json_schema": {"name": "report", "strict": true, "schema": schema}}});
        let text = loop {
            let (status, text) = self.post(&body)?;
            match status {
                200 => break text,
                // the request was refused before the model ran; servers differ in what they accept
                400 | 422 if simpler(&mut body, &text) => {}
                _ => {
                    let start: String = self.hide(&text).chars().take(300).collect();
                    return Err(format!("the model server answered {status}: {start}"));
                }
            }
        };
        let answer: Value = serde_json::from_str(&text).unwrap_or_default();
        let choice = &answer["choices"][0];
        let content = choice["message"]["content"].as_str().ok_or("the server's reply is not a chat answer")?;
        if choice["finish_reason"] == "length" {
            return Err("the model's answer was cut off: its context or output limit is too small".into());
        }
        let json = object_in(content).ok_or("there is no JSON object in the model's answer")?;
        let usage = &answer["usage"];
        let tokens = usage["prompt_tokens"].as_u64().zip(usage["completion_tokens"].as_u64());
        let sent = system.len() + prompt.len();
        let warning = tokens.filter(|(read, _)| (*read as usize) < sent / MOST_BYTES_PER_TOKEN).map(|(read, _)| {
            format!(
                "the model read only {read} tokens of about {}: its context is too small and part of the digest was dropped. \
                 Give the model a larger context, or use --max-prompt-kb",
                sent / 3
            )
        });
        Ok(Answer { json, tokens, warning })
    }
}

/// Takes out what the server may have refused; false when nothing is left to try.
fn simpler(body: &mut Value, refusal: &str) -> bool {
    let fields = body.as_object_mut().expect("built as an object");
    if refusal.contains("max_completion_tokens")
        && let Some(limit) = fields.remove("max_tokens")
    {
        fields.insert("max_completion_tokens".into(), limit);
        return true;
    }
    match fields.get("response_format").map(|f| f["type"] == "json_schema") {
        Some(true) => fields.insert("response_format".into(), json!({"type": "json_object"})).is_some(),
        Some(false) => fields.remove("response_format").is_some(),
        None => false,
    }
}

/// The JSON object in an answer that may also hold thoughts, an introduction or a code fence.
fn object_in(content: &str) -> Option<Value> {
    let answer = content.rsplit_once("</think>").map_or(content, |(_, answer)| answer);
    answer.match_indices('{').take(50).find_map(|(at, _)| {
        let mut values = serde_json::Deserializer::from_str(&answer[at..]).into_iter::<Value>();
        values.next()?.ok().filter(|v| v.get("findings").is_some())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_goes_over_plain_http_only_to_this_machine_or_a_local_name() {
        let with_key = |url: &str| Server::new(url, Some("k".into())).is_ok();
        for url in ["http://localhost:1234/v1", "http://127.0.0.1/v1", "http://[::1]:80/v1", "http://ollama:11434/v1",
                    "http://host.containers.internal:1234/v1", "https://api.example.com/v1"] {
            assert!(with_key(url), "{url}");
        }
        for url in ["http://api.example.com/v1", "http://192.168.1.5:11434/v1", "http://[2001:db8::1]/v1", "http://localhost.example.com/v1"] {
            assert!(!with_key(url), "{url}");
            assert!(Server::new(url, None).is_ok() && Server::new(url, Some(" \n".into())).is_ok(), "{url}: fine without a key");
        }
    }

    #[test]
    fn the_address_may_end_with_a_slash_or_be_complete() {
        for url in ["http://h/v1", "http://h/v1/", "http://h/v1/chat/completions"] {
            assert_eq!(Server::new(url, None).unwrap().endpoint, "http://h/v1/chat/completions");
        }
    }

    #[test]
    fn the_answer_is_found_among_other_text() {
        let answer = json!({"findings": [], "notes": "a } brace"});
        for text in [format!("{answer}"), format!("```json\n{answer}\n```"), format!("{{\"findings\": 1}}</think>ok {{x}} {answer} bye")] {
            assert_eq!(object_in(&text), Some(answer.clone()), "{text}");
        }
        assert_eq!(object_in("{\"other\": 1}"), None);
    }
}
