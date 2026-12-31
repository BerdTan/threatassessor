# ThreatAssessor

Give it an architecture diagram, a Git repo or IaC files. It tells you how an attacker would get through, what to fix first, and how much to trust the answer.

## What you get

| You get | What it means |
|---|---|
| **A threat model** | MITRE ATT&CK techniques mapped to each component and hop. No LLM needed. |
| **A short action plan** | Expert review by five critics, then five actions up front and the rest as backlog. |
| **A redesign warning** | From expert review, when the diagram shows no authentication or defensibility scores below 40. |
| **Detection signals** | 78 rules, emitted as OCSF events for your SOC. |
| **Claims you can check** | A separate verifier marks each cited claim VERIFIED, UNVERIFIABLE or REFUTED. |

## How it works

```mermaid
flowchart LR
    in["Your design<br/>diagram · repo · IaC"] --> gate["Gates<br/>stop abuse"] --> engine["Analysis<br/>+ expert review"] --> out["Threat model<br/>+ action plan"]
    check["Verifier and benchmark<br/>test the output"] -.-> out

    classDef plain fill:#f1f5f9,stroke:#475569,color:#0f172a
    classDef main fill:#dbeafe,stroke:#2563eb,color:#0f172a
    class in,gate,check plain
    class engine,out main
```

The full system picture is in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## The TA family

![The six branches of TAfamily: Assess, Guard, Prove, Act, Know, Grow](docs/assets/ta_family.png)

Every part of TA has one home in this family. Names, status and dependencies are in [`docs/FAMILY.yaml`](docs/FAMILY.yaml).

## Quick start

You need Python 3.10+ and two data files in `chatbot/data/` (not in the repo): [`enterprise-attack.json`](https://github.com/mitre/cti/tree/master/enterprise-attack) (~44 MB) and `technique_embeddings.npz`, built from it with `/build-embeddings-cache`.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env          # set API_KEY; add OPENROUTER_API_KEY for expert review
make start                    # http://localhost:8000/dashboard
```

Try one of the 38 sample diagrams:

```bash
curl -X POST http://localhost:8000/api/v1/analyze \
  -H "TM-API-KEY: your-key" \
  -F "architecture_file=@tests/data/architectures/00_serviceentry.mmd"
```

Settings, including which model each agent uses, are documented in [`.env.example`](.env.example).

## Use it from an AI agent

18 tools over MCP. Start the REST API first, then add this to your MCP client:

```json
{
  "mcpServers": {
    "threatassessor": {
      "command": "python",
      "args": ["-m", "mcp_server.server"],
      "env": {
        "TM_API_BASE_URL": "http://localhost:8000",
        "TM_API_KEY": "your-key-here"
      }
    }
  }
}
```

Tools and client setup: [`mcp_server/README.md`](mcp_server/README.md). Command line: [`docs/TACLAW.md`](docs/TACLAW.md).

## Know the limits

- **Spend gate:** fails closed, but per-caller limits are soft and only REST routes are gated.
- **Governance gate:** halts on critical signals before the critics run. It sits after analysis, so it does not stop all spend.
- **API key:** every endpoint needs `TM-API-KEY` except `/health`. The default MCP transport is local only; network transport needs `TM_MCP_KEY`.
- **Secrets:** a pre-commit hook (`scripts/hooks/install.sh`) and CI checks cover some leak channels, not all.
- **Early work:** the [component gap heatmap](chatbot/modules/ar_heatmap.py) is command line only and not yet compared with a human review. The code sandbox is built but nothing calls it yet.

Open work: [`docs/ROADMAP.md`](docs/ROADMAP.md).

## Go deeper

[Architecture](docs/ARCHITECTURE.md) · [Developer reference](CLAUDE.md) · [Detection rules](policies/soc_detection_rules.yaml) · [Benchmark](docs/tmbench/) · [Decision log](docs/DECISIONS.md)

## Build story

49 posts on how it was built, including what went wrong. [Full index](docs/BLOG_INDEX.md). Latest:

- Part 48: [My roadmap let three decisions drift for weeks, so I made it fail](https://medium.com/@breadtan/my-roadmap-let-three-decisions-drift-for-weeks-so-i-made-it-fail-35658c9c12c5)
- Part 49: [My sandbox passed every test I wrote. It still had a hole](https://medium.com/@breadtan/my-sandbox-passed-every-test-i-wrote-it-still-had-a-hole-456c925f3699)
