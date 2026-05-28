# ForensIQ Architecture Diagram

This diagram outlines the flow of data from raw log ingestion to AI-driven investigation and automated remediation.

```mermaid
graph TD
    %% Define Nodes
    A[Raw Enterprise Logs] -->|JSON/Syslog| B(Splunk Indexer)
    
    subgraph "1. Detection Layer (The Muscle)"
        B --> C{Python Deterministic Engine}
        C -->|SPL Query: count > 5| D[Brute Force Rule]
        C -->|SPL Query: time drift| E[Altered Timestamp Rule]
        C -->|Python Logic: ID check| F[Deleted Sequence Rule]
    end

    subgraph "2. Investigation Layer (The Brain)"
        D & E & F -->|Trigger| G[Context Aggregator]
        G -->|Filtered JSON Only| H((Google Gemini 2.5 Flash))
        H -->|MITRE ATT&CK Mapping| I[Plain-English Briefing]
    end

    subgraph "3. Response Layer (The Action)"
        I --> J[Investigator Chat UI Streamlit]
       
    end
    
    %% Styling
    style B fill:#2da44e,stroke:#fff,stroke-width:2px,color:#fff
    style H fill:#0366d6,stroke:#fff,stroke-width:2px,color:#fff
    style J fill:#f778ba,stroke:#fff,stroke-width:2px,color:#fff
    style K fill:#d73a49,stroke:#fff,stroke-width:2px,color:#fff