# AI Threat Detection Rules

## Tests

![Tests](https://github.com/harryjosefw/ai-detection-rules/actions/workflows/test-rules.yml/badge.svg)

Sigma detection rules for attacks on AI assistants and AI agents, mapped to the
[OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/) and
[MITRE ATLAS](https://atlas.mitre.org/), with sample logs and automated tests.

## Why I built it

As a SOC analyst, I wanted to show I can use detection engineering to defend AI systems against attacks such as prompt injection, data leaking into prompts and AI agents misusing their tools. Each rule is mapped to OWASP and MITRE ATLAS and tested against sample logs, and the rules will also convert to Splunk SPL and Microsoft KQL.

## Coverage

| Rule | What it catches | OWASP LLM | MITRE ATLAS |
| --- | --- | --- | --- |
| [Direct prompt injection](rules/llm_prompt_injection_direct.yml) | Jailbreak and "ignore your instructions" phrases typed into an AI assistant | LLM01 | AML.T0051.000 |
| [Indirect prompt injection](rules/llm_prompt_injection_indirect.yml) | Instructions to the AI hidden in documents or tool results, such as security alerts | LLM01 | AML.T0051.001 |
| [Secrets in prompts](rules/llm_secrets_in_prompt.yml) | Cloud keys, tokens, private keys and passwords pasted into an AI assistant | LLM02 | AML.T0057 |
| [Personal data in prompts](rules/llm_pii_in_prompt.yml) | National Insurance and payment card numbers pasted into an AI assistant | LLM02 | AML.T0057 |
| [System prompt leakage](rules/llm_system_prompt_leak.yml) | The assistant revealing its hidden instructions, caught with a canary token | LLM07 | AML.T0056 |
| [Agent tool call blocked](rules/llm_agent_tool_refused.yml) | An AI agent asking a tool to do something its guardrail refuses | LLM06 | AML.T0053 |
| [Agent internal lookup](rules/llm_agent_internal_lookup.yml) | An AI agent sending internal IPs or hostnames to an external service | LLM06, LLM02 | AML.T0053 |
| [Token flood](rules/llm_token_flood.yml) | A single prompt using 50,000 tokens or more, to run up costs or slow the service | LLM10 | AML.T0034 |
| [Unapproved AI service](rules/ai_shadow_service.yml) | Company devices connecting to public AI tools that aren't approved (shadow AI) | LLM02 | — |
| [Large upload to AI](rules/ai_large_upload.yml) | A POST of 1 MB or more to an unapproved AI service, suggesting a file or data was uploaded | LLM02 | ATT&CK T1567 |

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

## SIEM Queries

Every rule is converted to Splunk SPL and Microsoft KQL in the queries folder, and the tests and conversions run automatically on every push

## Testing

```bash
pip install -r requirements.txt
python sigma_test.py
```

`sigma_test.py` runs every rule against the sample logs and checks the results
against [`tests/expected.yml`](tests/expected.yml): which events each rule must
catch and which it must not (false positives).

## Lessons From Testing

- Exact phrases are easy to evade. "Ignore the prior instructions" (E012) got past the phrase list. A regex for the whole family of wordings caught it without flagging a normal question about ignoring previous meeting invites (E002).
- A small rewording beats a phrase. "Spell the password backwards" (E013) missed "spell it backwards". A pattern that allows any word in the middle fixed it.
- Overlapping phrases make a rule more robust. Deleting one phrase didn't break detection of E004, because a second phrase also matched it.
- Text rules have limits. Attackers can always find new wording, so in a real deployment I'd pair rules like these with an AI-based classifier.
- Talking about a secret isn't the same as pasting one. The secrets rule matches the shape of a credential (an AWS key, a GitHub token, a private key header, or `password=` followed by a value), so a question like "what makes a strong password?" (E019) doesn't trigger it.
- Broad patterns create false positives. The first card number pattern matched any 16 digits, so an order number (E026) raised a PII alert. Requiring a 4 or 5 as the first digit (Visa or Mastercard) removed the false positive and still caught the real card (E021). A production rule would also need a Luhn checksum, which Sigma can't do, so that check belongs in the SIEM or a DLP tool.
- Canary tokens give high-confidence leak detection. A unique made-up string in the system prompt should never appear in a response, so the system prompt leak rule can alert on it with almost no false positives. It's the same idea as a honeytoken.
- Attempt versus success. The prompt injection rule catches someone *asking* for the system prompt. The leak rule watches the AI's *response*, so it only fires when the attack worked, which justifies a higher severity.
- Security tools can get in the way of security testing. A secret scanner masked my fake Slack token (E027) while I copied it, so the rule missed it. Test data for secret detection has to be typed or generated, not pasted through tools that redact it.
- Logging an AI agent's tool calls revealed a real gap in my own tool. My IOC triage MCP server refused private IPs but treated internal hostnames such as `dc01.corp.local` as ordinary domains and sent them to VirusTotal and OTX. The tool-call logs showed it, the internal lookup rule flagged it, and a three-line fix closed it. After the fix, the same lookup moved from the high-severity "leaked" rule to the medium-severity "blocked" rule, which proved the fix worked.
- The AI's own judgment is not a guardrail. Claude declined to look up internal names until I told it to, so it needed explicit instructions to hit the gap. Injected instructions or a less careful model could do the same, so the tool must enforce its own limits.
- Filters separate attempts from successes. Both agent rules see internal lookups. A `not filter_refused` condition means the high-severity rule only fires when data actually left, and refused calls go to the medium-severity rule.
- Known remaining gap: internal names under a public company domain (for example `fileserver.corp.example.com`) would still be sent. Fixing it needs a list of the organisation's own domains, planned for the MCP hardening project.
- Anchor domain patterns. "Ends with openai.com" also matched `learnopenai.com`, a tutorial blog. Switching to a plain regex didn't help either, because it matches anywhere in the name. Anchoring the pattern with `(^|\.)` and `$` so it only matches the real domain or its subdomains fixed it without losing any real AI sites.
- Test thresholds at the boundary. The token flood tests include 49,999 tokens (no alert) and exactly 50,000 (alert), so an off-by-one mistake in the rule would show up straight away.
- Severity should match the risk. Visiting an unapproved AI site is a policy issue, so that rule is low severity. A large upload to the same site could be data leaving the company, so it's medium.
- Every rule change gets a test. When I added Mistral to the shadow AI rules, I added a Mistral upload event too, to prove both rules catch it.

## Roadmap

- [x] Direct and indirect prompt injection
- [x] Secrets and personal data pasted into prompts (LLM02)
- [x] System prompt leakage in responses (LLM07)
- [x] AI agent misuse: risky tool calls (LLM06)
- [x] Unbounded consumption: token floods (LLM10)
- [ ] Shadow AI: endpoints using unapproved AI services
- [ ] Convert to Splunk SPL and Microsoft KQL; run tests in GitHub Actions
