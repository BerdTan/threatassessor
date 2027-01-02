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

## Sources

- https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/
- https://unit42.paloaltonetworks.com/defense-against-agentic-offensive-frameworks/
- https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks (names no WAF rule)
- https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting (partly read)
- https://github.com/coreruleset/coreruleset/tree/main/rules
- https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-baseline.html
- https://github.com/saenel/ArtexFight (unverified; tests use its author's own scenarios)
