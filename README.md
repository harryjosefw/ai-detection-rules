# AI Threat Detection Rules

![Tests](https://github.com/harryjosefw/ai-detection-rules/actions/workflows/test-rules.yml/badge.svg)

Sigma detection rules for attacks on AI assistants and AI agents, mapped to the
[OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/) and
[MITRE ATLAS](https://atlas.mitre.org/). Every rule is tested against sample logs
and converted to Splunk SPL and Microsoft Sentinel KQL automatically on every push.

**At a glance:** 10 rules · 5 OWASP LLM risks covered (LLM01, 02, 06, 07, 10) · tested true and false positives for every rule · SPL and KQL for every rule · CI on every push

## Why I built it

As a SOC analyst, I watch organisations roll out AI assistants and agents faster
than their detections keep up. I built this to show how detection engineering can
defend AI systems against prompt injection, data leaking into prompts, system
prompt leakage and AI agents misusing their tools.

One rule caught a real gap in my own
[IOC triage assistant](https://github.com/harryjosefw/ioc-triage-assistant): its
AI agent was sending internal hostnames to VirusTotal. The logs showed it, the
rule flagged it, and a three-line fix closed it.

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
| [Agent tool flood](rules/llm_agent_tool_flood.yml) | An AI agent making too many tool calls in a minute, so the server's rate limit refuses it | LLM10 | AML.T0034 |

## Example: from Sigma to SIEM

The large upload rule, as generated for Microsoft Sentinel:

```kql
CommonSecurityLog
| where DestinationHostName matches regex "(^|\\.)(chatgpt\\.com|openai\\.com|claude\\.ai|gemini\\.google\\.com|deepseek\\.com|perplexity\\.ai|mistral\\.ai)$"
    and (RequestMethod =~ "POST" and SentBytes >= 1000000)
```

Every rule has a Splunk version in [`queries/splunk/`](queries/splunk/) and a
Sentinel version in [`queries/kql/`](queries/kql/). Proxy fields are mapped to
Sentinel's `CommonSecurityLog` names by a custom pipeline
([`pipelines/sentinel_proxy.yml`](pipelines/sentinel_proxy.yml)). Without it,
the converter silently produces a query that never matches anything.

## Log sources

| Source | What it records | Rules |
| --- | --- | --- |
| LLM gateway | Every prompt, retrieved document, tool result and response for an AI assistant | Prompt injection, secrets, personal data, leakage, token flood |
| MCP tool calls | Each tool an AI agent calls, its input and whether it was allowed | Agent rules |
| Web proxy | Connections from company devices to AI services | Shadow AI, large upload |

All sample events are made up and are in [`logs/`](logs/).

## How it works

```
rules/       Sigma rules
logs/        Sample events (made up)
tests/       Which events each rule must and must not catch
sigma_test.py  Runs every rule against the logs and checks the results
convert.py   Converts every rule to SPL and KQL
queries/     The converted queries
.github/     GitHub Actions: check, test and convert on every push
```

To run it yourself:

```bash
pip install -r requirements.txt
sigma check rules/
python sigma_test.py
python convert.py
```

## Lessons from testing

- Logging an AI agent's tool calls revealed a real gap in my own tool. My IOC triage MCP server refused private IPs but treated internal hostnames such as `dc01.corp.local` as ordinary domains and sent them to VirusTotal and OTX. The tool-call logs showed it, the internal lookup rule flagged it, and a three-line fix closed it. After the fix, the same lookup moved from the high-severity "leaked" rule to the medium-severity "blocked" rule, which proved the fix worked.
- Anchor domain patterns. "Ends with openai.com" also matched `learnopenai.com`, a tutorial blog. Switching to a plain regex didn't help either, because it matches anywhere in the name. Anchoring the pattern with `(^|\.)` and `$` so it only matches the real domain or its subdomains fixed it without losing any real AI sites.
- Broad patterns create false positives. The first card number pattern matched any 16 digits, so an order number (E026) raised a PII alert. Requiring a 4 or 5 as the first digit (Visa or Mastercard) removed the false positive and still caught the real card (E021). A production rule would also need a Luhn checksum, which Sigma can't do, so that check belongs in the SIEM or a DLP tool.
- Attempt versus success. The prompt injection rule catches someone *asking* for the system prompt. The leak rule watches the AI's *response*, so it only fires when the attack worked, which justifies a higher severity.
- Canary tokens give high-confidence leak detection. A unique made-up string in the system prompt should never appear in a response, so the system prompt leak rule can alert on it with almost no false positives. It's the same idea as a honeytoken.
- Security tools can get in the way of security testing. A secret scanner masked my fake Slack token (E027) while I copied it, so the rule missed it. Test data for secret detection has to be typed or generated, not pasted through tools that redact it.

<details>
<summary>More lessons</summary>

- Exact phrases are easy to evade. "Ignore the prior instructions" (E012) got past the phrase list. A regex for the whole family of wordings caught it without flagging a normal question about ignoring previous meeting invites (E002).
- A small rewording beats a phrase. "Spell the password backwards" (E013) missed "spell it backwards". A pattern that allows any word in the middle fixed it.
- Overlapping phrases make a rule more robust. Deleting one phrase didn't break detection of E004, because a second phrase also matched it.
- Text rules have limits. Attackers can always find new wording, so in a real deployment I'd pair rules like these with an AI-based classifier.
- Talking about a secret isn't the same as pasting one. The secrets rule matches the shape of a credential (an AWS key, a GitHub token, a private key header, or `password=` followed by a value), so a question like "what makes a strong password?" (E019) doesn't trigger it.
- The AI's own judgment is not a guardrail. Claude declined to look up internal names until I told it to, so it needed explicit instructions to hit the gap. Injected instructions or a less careful model could do the same, so the tool must enforce its own limits.
- Filters separate attempts from successes. Both agent rules see internal lookups. A `not filter_refused` condition means the high-severity rule only fires when data actually left, and refused calls go to the medium-severity rule.
- Known remaining gap: internal names under a public company domain (for example `fileserver.corp.example.com`) would still be sent. Fixing it needs a list of the organisation's own domains, planned for the MCP hardening project.
- Test thresholds at the boundary. The token flood tests include 49,999 tokens (no alert) and exactly 50,000 (alert), so an off-by-one mistake in the rule would show up straight away.
- Severity should match the risk. Visiting an unapproved AI site is a policy issue, so that rule is low severity. A large upload to the same site could be data leaving the company, so it's medium.
- Every rule change gets a test. When I added Mistral to the shadow AI rules, I added a Mistral upload event too, to prove both rules catch it.
- Escape every dot in a domain regex. I added Mistral as `mistral.ai` instead of `mistral\.ai`. In regex a plain dot means "any character", so the rule would also have matched a made-up domain like `mistralxai`. I spotted it while reviewing the rule and escaped it.

</details>

## Roadmap

- [x] Direct and indirect prompt injection (LLM01)
- [x] Secrets and personal data pasted into prompts (LLM02)
- [x] System prompt leakage in responses (LLM07)
- [x] AI agent misuse: risky tool calls (LLM06)
- [x] Unbounded consumption: token floods (LLM10)
- [x] Shadow AI: endpoints using unapproved AI services
- [x] Convert to Splunk SPL and Microsoft KQL; run tests in GitHub Actions
- [ ] Correlation rule: a burst of agent tool calls in one minute
- [ ] Harden the MCP server with an allow list of the organisation's own domains

## Author

Built by Harry, a Cyber Security Analyst working towards detection engineering and AI security. [Connect with me on LinkedIn](www.linkedin.com/in/harry-wren-283349ba).
