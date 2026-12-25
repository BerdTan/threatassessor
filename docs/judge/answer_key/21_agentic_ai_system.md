# Answer key: 21_agentic_ai_system

Fill this in from the diagram alone. Do not open the report for this architecture first.

```mermaid
flowchart TB
    Users((Users))

    subgraph Frontend_Layer[Frontend Layer]
        WebUI[Web UI / Chat Interface]
    end

    subgraph Agent_Orchestration[Agent Orchestration Layer]
        AgentOrchestrator[Agent Orchestrator]
        PromptManager[Prompt Manager]
        ToolRegistry[Tool Registry]
    end

    subgraph AI_Services[AI Services]
        LLMGateway[LLM API Gateway]
        OpenAI[OpenAI API]
        Anthropic[Anthropic API]
        LocalLLM[Local LLM]
    end

    subgraph Knowledge_Layer[Knowledge Layer]
        VectorDB[(Vector Database)]
        DocumentStore[(Document Store)]
        EmbeddingService[Embedding Service]
    end

    subgraph Tools_Layer[Tools & Integrations]
        WebSearch[Web Search Tool]
        CodeExecution[Code Execution Sandbox]
        DatabaseTool[Database Tool]
        APIIntegrations[External API Integrations]
    end

    subgraph Data_Layer[Data Layer]
        UserDB[(User Database)]
        SessionStore[(Session Store)]
        AuditLog[(Audit Log)]
    end

    Users --> WebUI
    WebUI --> AgentOrchestrator
    AgentOrchestrator --> PromptManager
    AgentOrchestrator --> ToolRegistry
    PromptManager --> LLMGateway
    LLMGateway --> OpenAI
    LLMGateway --> Anthropic
    LLMGateway --> LocalLLM
    AgentOrchestrator --> VectorDB
    AgentOrchestrator --> EmbeddingService
    EmbeddingService --> VectorDB
    EmbeddingService --> DocumentStore
    ToolRegistry --> WebSearch
    ToolRegistry --> CodeExecution
    ToolRegistry --> DatabaseTool
    ToolRegistry --> APIIntegrations
    AgentOrchestrator --> UserDB
    AgentOrchestrator --> SessionStore
    AgentOrchestrator --> AuditLog
```

## Threats I expect

One row per threat you would be unhappy to see missing. Node names as in the diagram. The technique ID is optional.

| # | Entry point | Target | What goes wrong | Must have or nice to have | Technique (optional) |
|---|---|---|---|---|---|
| 1 | Users | AgentOrchestrator | Untrusted prompts via WebUI hijack orchestration, alter PromptManager instructions, or leak context. | Must have | AML.T0051 |
| 2 | AgentOrchestrator | CodeExecution, DatabaseTool | Over-scoped tool invocation executes arbitrary code or exfiltrates data from UserDB / SessionStore. | Must have |  |
| 3 | AgentOrchestrator | VectorDB, LLMGateway | Poisoned retrieved documents or cross-provider routing exposes sensitive data or degrades outputs. | Nice to have |  |

## Why these conclusions

- Orchestrator convergence: AgentOrchestrator connects UI, prompts, memory/stores, and execution tools, making it the primary control and blast-radius hub.
- Actionable side effects: CodeExecution and DatabaseTool turn reasoning flaws into real system or data impact, so they outrank passive read paths.
- Hybrid AI + data risks: Combining external/local LLMs with retrieval stores requires both traditional data-access controls and AI-specific integrity/privacy checks.

## Labelled by

Name:
Date: received 2026-12-24
Had I seen the engine's output for this diagram before? (yes / no / not sure): no

## Diagram check (Claude, written before opening the report; the rows above are unchanged)

- Row 1 is Users to WebUI to AgentOrchestrator, two drawn edges.
- Row 2 has no direct edge: both tools are reached through ToolRegistry.
- Row 2 also assumes DatabaseTool can reach UserDB and SessionStore. That is not drawn; only AgentOrchestrator connects to them.
- Row 3: LLMGateway is reached through PromptManager, not directly.
- No row covers hostile content coming back from WebSearch or APIIntegrations.

## Compared with the report (2026-12-24, Claude's reading, not a script)

| # | Verdict | Evidence |
|---|---|---|
| 1 | Covered | Paths go through WebUI to AgentOrchestrator, with AML.T0051. |
| 2 | Covered | AP-1 (DatabaseTool) and AP-5 (CodeExecution). |
| 3 | Partly | VectorDB and LLMGateway are pathed. Poisoning appears as training data (AML.T0020), not retrieved documents. OpenAI and LocalLLM appear in no path, threat model or action plan. |
