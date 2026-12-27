# Answer keys (FW-J)

Threats a person expects for an architecture, written from the diagram alone. The reports are compared with these.

## Scoring rules (from the labeller)

- Score diagram-grounded paths first: every "Must have" row has to trace a real edge or shared pivot in the .mmd.
- Separate drawn from implied: keep node names exact, and note missing trust, IAM or logging assumptions in the review notes rather than inventing nodes.
- Keep "Nice to have" for secondary chains: async queues, retrieval poisoning, multi-provider drift, once ingress and high-impact pivots are covered.

## How the keys are used

The integrity check reads them (Entry 362). A report whose diagram has the same components and links as the `mermaid` block in a key is doubtful when a "Must have" row has no attack path from one of its entry points to one of its targets. So the block, the table heading "## Threats I expect", the column order and exact node names all matter; comma-separate several entry points or targets. Every entry point in a row needs a path to every target in it, so a row that names two app servers expects two routes.

## Status

Three keys, three rows each. Written by the author together with a different AI model, with reference to external sources (not listed here). Treat it as a second opinion the author reviewed, not as independent human judgement.

First comparison (2026-12-24): 6 of 9 rows covered, 3 partly, 0 missed. The rows are broad, so "covered" is an easy bar. The key has not yet been shown to tell a good report from a damaged one.

Held-out key 06_azure_hub_spoke, after the first fixes: 0 covered, 3 partly, 1 missed. It is no longer held out for anything fixed from this result.
