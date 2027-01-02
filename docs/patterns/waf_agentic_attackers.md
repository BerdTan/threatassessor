# WAF rules against agent-driven attackers (research note, WF-1)

Read 2027-01-02 by a research subagent through a page summariser. Not verified line by line, and nothing here is tested. Rates marked "guess" are untuned. Check each ID at its source before it becomes a rule.

## Candidate pack

| Behaviour | Rule | Start as | False positives |
|---|---|---|---|
| Scanner user agent | CRS 913100; AWS `AWSManagedRulesCommonRuleSet` | block; missing user agent: count | low; easy to evade |
| ARTEX user agents (`artex-*`, `scopeweaver`; `norma/*`) | custom match | block `artex`; `norma` is a library default, count | low / medium |
| `/.git`, `/.env`, `/.aws` probes | CRS 930130 | block | low |
| Traversal and OS files | CRS 930100-930120 | count, then block | medium |
| Exploit attempts | CRS 931-933, 941, 942, 944; AWS `AWSManagedRulesKnownBadInputsRuleSet` | count, then block | medium |
| SSRF | CRS 934110, 934190 (PL1), 934120 (PL2) | PL1 block, PL2 count | medium where APIs take URLs |
| Credential stuffing, signup abuse | AWS `AWSManagedRulesATPRuleSet`, `AWSManagedRulesACFPRuleSet` | challenge | shared addresses |
| Bursts, enumeration | rate-based rule (guess: 300 per 60 s per address) | throttle | shared addresses, crawlers |
| Canary credential replay, decoy admin route | custom match on a planted token or unused path | block and alert | very low; link scanners can trip it |

## What a WAF cannot see

Needs application or identity logs, or state across sessions: mutation-retry, authorization failures and IDOR, password spray from rotating addresses, success after many failures, whether an SSRF reached metadata, stolen valid credentials used at normal speed.

## Reading it from IaC

A repo without these resources is "not assessed", not "missing": the WAF may be managed elsewhere.

| Provider | Resource | Detect-only marker |
|---|---|---|
| AWS | `aws_wafv2_web_acl` (and its association or CloudFront `web_acl_id`) | `override_action { count {} }` |
| Cloudflare | `cloudflare_ruleset` | `action = "log"` |
| Azure | `azurerm_web_application_firewall_policy` | `policy_settings.mode = "Detection"` |
| Google | `google_compute_security_policy` | `rule.preview = true` |

## Microsoft community blueprint (read 2027-01-02)

"7-Pillar Blueprint", Microsoft Mission Critical Blog, byline zmustafa, dated 2026-12-15. Read through a page summariser, cut at about 40k of 51k characters. Its incident figures and time thresholds have no source.

Terms: AOF (agentic offensive framework) is the category; ARTEX is one example. Keep ARTEX-only string matches apart from behaviour rules (error spikes, probing bursts), which may apply to other AOFs.

Ideas for WF-1, none tested:

- A WAF can be bypassed by calling the origin directly. Check the origin is locked to the WAF: Azure Front Door Private Link or `X-Azure-FDID` check; AWS CloudFront VPC origin, or prefix list plus origin-secret header.
- Detect-only mode left on counts as a failure (matches the IaC marker table above).
- Rate limit on 4xx/5xx spikes per address or ASN (no numbers given).
- Candidate strings, check at source first: `NEMESIIS`, `ARTEX-P5-`; virtual-patch patterns for paths over 259 characters and `WEB~1.CON`.

Outside a WAF: uniform error bodies, no exposed API docs or version headers, decoy credentials, session revocation, burst rule (more than 15 secret-store reads by one identity in 60 s, unsourced).

## Loop breakers (same article, pillars 4 to 7)

Roadmap LB-1. Mostly application and identity controls, so kept apart from the WAF rules. The article gives no evidence that attacking agents behave this way, and its time limits are design goals.

| Agent's loop | Breaker | Simple test |
|---|---|---|
| Reads errors and repairs its payload | Same bare error for every failure, with a correlation ID; no exposed API docs | Send a malformed probe, check nothing leaks |
| Keeps using stolen tokens | Revoke sessions, not only passwords | Revoke a test session, time when access stops |
| Scrapes fast and noisily | Burst detection (detects only unless something blocks) | Replay a burst, see if it fires |
| Tries every credential it finds | Decoy credentials | Use one, see the alert and block |

## Sources

- https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/
- https://unit42.paloaltonetworks.com/defense-against-agentic-offensive-frameworks/
- https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks (names no WAF rule)
- https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting (partly read)
- https://github.com/coreruleset/coreruleset/tree/main/rules
- https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-baseline.html
- https://github.com/saenel/ArtexFight (unverified; tests use its author's own scenarios)
- https://techcommunity.microsoft.com/blog/microsoftmissioncriticalblog/defending-against-agentic-offensive-frameworks-7-pillar-blueprint-for-machine-sp/4582364
