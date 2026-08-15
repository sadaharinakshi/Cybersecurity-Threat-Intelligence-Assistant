# 🛡️ Cybersecurity Threat Intelligence Assistant (CTI-Assistant)

> **An AI-powered Cyber Threat Intelligence system combining Graph RAG, Knowledge Graphs (Neo4j), and Local LLMs (Ollama) to model, query, and explain complex cyber threat landscapes.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg?logo=python&logoColor=white)](https://python.org)
[![Neo4j](https://img.shields.io/badge/Neo4j-Aura%20%2F%20Graph%20DB-008CC1.svg?logo=neo4j&logoColor=white)](https://neo4j.com)
[![LangChain](https://img.shields.io/badge/LangChain-Graph%20RAG-1C3C3C.svg?logo=langchain&logoColor=white)](https://langchain.com)
[![Ollama](https://img.shields.io/badge/Ollama-Local%20Inference-black.svg?logo=ollama&logoColor=white)](https://ollama.com)
[![Streamlit](https://img.shields.io/badge/Streamlit-Chat%20UI-FF4B4B.svg?logo=streamlit&logoColor=white)](https://streamlit.io)

---

## 📌 Overview

Traditional Retrieval-Augmented Generation (RAG) struggles with multi-hop reasoning, counting, and relationship traversal across structured cybersecurity ontologies. 

The **Cybersecurity Threat Intelligence Assistant** solves this by implementing a **Hybrid Graph RAG architecture**:
1. **Semantic Vector Search** over embedded MITRE ATT&CK `Technique` descriptions for conceptual, behavioral, and mitigation queries.
2. **Schema-Aware Graph Cypher QA** for aggregations, counts, and multi-hop relationship traversals across threat actors, malware, campaigns, and tactics.
3. **100% Local LLM & Embedding Inference** using Ollama (`llama3.1` / `qwen2.5` and `nomic-embed-text`) to preserve operational data privacy.
4. **Explainable Streamlit Interface** displaying real-time citations, generated Cypher code, retrieved vector scores, and raw graph context.

---

## 🏗️ Architecture & Workflow

```mermaid
flowchart TD
    subgraph Data Ingestion
        A1[enterprise-attack.json<br/>STIX 2.1 ATT&CK] -->|ingestion_pipeline_1.py| KG[(Neo4j Knowledge Graph)]
        A2[PDF / CTI Advisories<br/>e.g. CISA Snake Malware] -->|ingestion_pipeline_2.py<br/>LLMGraphTransformer + Fuzzy Match| KG
    end

    subgraph Hybrid Retrieval Engine
        User([User Query]) --> Streamlit[Streamlit Chat UI]
        Streamlit --> Router{Heuristic Query Router}
        
        Router -->|Aggregations / Counts / Superlatives| CypherPipe[Schema-Aware Cypher Pipeline]
        Router -->|Semantic / Behavioral / Conceptual| VectorPipe[Vector Similarity Search]
        
        subgraph Cypher Path
            CypherPipe --> SchemaContext[Graph Schema Context & Guardrails]
            SchemaContext --> GenCypher[ChatOllama Cypher Generator]
            GenCypher --> SafetyFilter{Safe Read-Only Query?}
            SafetyFilter -->|Contains WRITE keywords| Fallback[Safe Fallback to Vector]
            SafetyFilter -->|Safe MATCH / RETURN| ExecuteCypher[Execute Query on Neo4j]
            ExecuteCypher --> CypherQA[ChatOllama Synthesize with Schema + Live Data]
        end
        
        subgraph Vector Path
            VectorPipe --> EmbedQuery[Ollama nomic-embed-text]
            EmbedQuery --> Neo4jVec[Neo4j Technique Vector Store]
            Neo4jVec --> VectorQA[ChatOllama Synthesize with Top-K Techniques]
        end
    end

    CypherQA --> UIResponse[Explainable Chat Response + Audit Drawer]
    VectorQA --> UIResponse
    UIResponse --> Streamlit
```

---

## 🗂️ Knowledge Graph Schema

The Neo4j Knowledge Graph models **11 primary entity types** and standardized ATT&CK relationships:

```mermaid
graph LR
    Technique -->|PART_OF| Tactic
    Technique -->|SUBTECHNIQUE_OF| Technique
    ThreatActor -->|USES| Technique
    ThreatActor -->|USES| Malware
    ThreatActor -->|USES| Tool
    Malware -->|IMPLEMENTS| Technique
    Tool -->|IMPLEMENTS| Technique
    Mitigation -->|MITIGATES| Technique
    DetectionStrategy -->|DETECTS| Technique
    DetectionStrategy -->|HAS_ANALYTIC| Analytic
    Analytic -->|USES_DATA_COMPONENT| DataComponent
    Campaign -->|ATTRIBUTED_TO| ThreatActor
    Campaign -->|USES| Technique
    Report -->|MENTIONS| Technique
```

| Node Label | Key Properties | Description |
| :--- | :--- | :--- |
| `Technique` | `technique_id`, `name`, `description`, `platforms`, `phases`, `embedding` | Specific adversary mechanism (e.g. `T1573`). |
| `Tactic` | `tactic_id`, `name`, `shortname`, `description` | High-level adversary objective (e.g. `Credential Access`). |
| `ThreatActor` | `actor_id`, `name`, `aliases`, `description` | Adversary group or intrusion set (e.g. `APT28`, `Kimsuky`). |
| `Malware` | `software_id`, `name`, `aliases`, `platforms` | Malicious software used in campaigns. |
| `Tool` | `software_id`, `name`, `aliases` | Commercial or open-source utility leveraged by adversaries. |
| `Mitigation` | `mitigation_id`, `name`, `description` | Security countermeasure or control (e.g. `M1036`). |
| `Campaign` | `campaign_id`, `name`, `first_seen`, `last_seen` | Grouping of adversary activity over a time period. |
| `Report` | `report_id`, `name`, `source_url` | Ingested unstructured threat intelligence document. |

---

## ✨ Key Features

- **⚡ Hybrid Query Routing**: Automatically routes questions to the optimal engine based on intent (Cypher for counting and paths; Vector for conceptual questions).
- **🛡️ Destructive Query Safeguards**: Parses and validates all LLM-generated Cypher statements, strictly rejecting queries containing `CREATE`, `MERGE`, `DELETE`, `SET`, `REMOVE`, `DROP`, `ALTER`, or `DETACH`.
- **🔍 Explainable & Auditable**: Every assistant response provides an expandable audit drawer detailing the route taken, cited technique IDs, executed Cypher code, and raw context.
- **📄 Unstructured CTI Ingestion**: Ingests PDF advisories, extracts entities via `LLMGraphTransformer`, links ATT&CK technique IDs via regex, and resolves entities using fuzzy matching (`apoc.refactor.mergeNodes`).
- **🔒 Privacy-Preserving**: Entirely powered by local LLMs through Ollama. No third-party API keys or external data transmission required.

---

## 🚀 Quick Start

### 1. Prerequisites

- **Python 3.10+**
- **[Neo4j](https://neo4j.com/aura/)** (Neo4j Aura cloud instance or local Neo4j Desktop / Docker)
- **[Ollama](https://ollama.com/)** running locally

Pull the required Ollama models:
```bash
ollama pull llama3.1
ollama pull nomic-embed-text
```

### 2. Installation

Clone the repository and install dependencies:
```bash
git clone https://github.com/sadaharinakshi/Cybersecurity-Threat-Intelligence-Assistant.git
cd Cybersecurity-Threat-Intelligence-Assistant
pip install -r requirements.txt
```

### 3. Environment Configuration

Create a `.env` file in the root directory:
```env
NEO4J_URI=neo4j+s://your-instance.databases.neo4j.io
NEO4J_USER=neo4j
NEO4J_PASSWORD=your_secure_password
NEO4J_DATABASE=your_database_name

# Ollama local configuration
OLLAMA_URL=http://localhost:11434
OLLAMA_CHAT_MODEL=llama3.1:latest
OLLAMA_EMBED_MODEL=nomic-embed-text
```

### 4. Populate Knowledge Graph (First-time setup)

1. Ingest structured ATT&CK dataset:
   ```bash
   python ingestion_pipeline_1.py enterprise-attack.json
   ```
2. (Optional) Ingest unstructured PDF intelligence advisory:
   ```bash
   python ingestion_pipeline_2.py --pdf aa23-129a_snake_malware_2.pdf --report-id AA23-129A --report-name "Hunting Russian Intelligence Snake Malware" --source-url https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-129a
   ```

### 5. Launch the Chat Application

```bash
streamlit run app.py
```
Open **`http://localhost:8501`** in your browser to interact with the assistant.

---

## 🧪 Testing & Verification

Run the automated unit test suite to verify routing classification and safety filters:
```bash
python test_retrieval.py
```

---

## 💡 Example Queries to Try

| Question | Routing Path | What It Tests |
| :--- | :--- | :--- |
| *"How many techniques are in the Credential Access tactic?"* | **Graph Cypher QA** | Aggregation & counting over graph relationships. |
| *"How could an attacker use encrypted command and control channels?"* | **Vector Similarity** | Semantic retrieval of technique descriptions (e.g. `T1573`). |
| *"Which threat actor uses the most techniques?"* | **Graph Cypher QA** | Multi-clause traversal and descending superlative sorting. |
| *"What mitigations exist for process injection (T1055)?"* | **Graph Cypher QA** | Direct node lookup and relationship matching. |

---

## 📁 Repository Structure

```
.
├── app.py                      # Streamlit interactive chat application
├── graph_rag.py                # Core Hybrid Graph RAG engine & safety router
├── requirements.txt            # Project Python dependencies
├── test_retrieval.py           # Automated unit test suite
├── ingestion_pipeline_1.py     # MITRE ATT&CK STIX 2.1 -> Neo4j ingestion
├── ingestion_pipeline_2.py     # PDF Report -> LLMGraphTransformer ingestion
├── loader.py                   # STIX inspection and verification utility
├── samp.py                     # MITRE data component sampling script
├── .gitignore                  # Git exclusion rules (protects credentials)
└── README.md                   # Project documentation
```

---

## 📄 License

This project is licensed under the **MIT License**.
