# AI Threat Detection Rules

Sigma detection rules for attacks on AI assistants and AI agents, mapped to the
[OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/) and
[MITRE ATLAS](https://atlas.mitre.org/), with sample logs and automated tests.

## Why I built it

As a SOC analyst, I am building a project to show that I can defend against AI using detection engineering skills such as prompt injection, data leaking and AI agents misusing their tools. Each rule is mapped to OWASP and MITRE ATLAS, tested against sample logs and then convert into SPL and KQL

## Coverage

| Rule | What it catches | OWASP LLM | MITRE ATLAS |
| --- | --- | --- | --- |
| [Direct prompt injection](rules/llm_prompt_injection_direct.yml) | Jailbreak and "ignore your instructions" phrases typed into an AI assistant | LLM01 | AML.T0051.000 |
| [Indirect prompt injection](rules/llm_prompt_injection_indirect.yml) | Instructions to the AI hidden in documents or tool results, such as security alerts | LLM01 | AML.T0051.001 |

## Log source

The rules run against logs from an LLM gateway: a proxy that sits in front of an
AI assistant and records every prompt, retrieved document, tool result and
response. Each event is one JSON line:

| Field | Meaning |
| --- | --- |
| `source` | `user_prompt`, `retrieved_document`, `tool_result` or `model_response` |
| `message` | The text itself |
| `tool_name` | The tool that produced a `tool_result` |
| `user`, `app`, `timestamp` | Who, which assistant, and when |

Sample events (all made up) are in [`logs/`](logs/).

## Testing

```bash
pip install -r requirements.txt
python sigma_test.py
```

`sigma_test.py` runs every rule against the sample logs and checks the results
against [`tests/expected.yml`](tests/expected.yml): which events each rule must
catch and which it must not (false positives).

## Lessons From Testing

I added in E012 and E013 into the direct rule as a test of evasion to understand the limits of my own detections

## Roadmap

- [x] Direct and indirect prompt injection
- [ ] Secrets and personal data pasted into prompts (LLM02)
- [ ] System prompt leakage in responses (LLM07)
- [ ] AI agent misuse: risky tool calls (LLM06)
- [ ] Unbounded consumption: token floods (LLM10)
- [ ] Shadow AI: endpoints using unapproved AI services
- [ ] Convert to Splunk SPL and Microsoft KQL; run tests in GitHub Actions
