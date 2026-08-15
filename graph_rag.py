"""
Hybrid Graph RAG Query System for MITRE ATT&CK Knowledge Graph.

Combines:
1. Vector similarity search over Technique nodes (using local Ollama embeddings).
2. Schema-Aware Cypher Execution Pipeline (Cypher Generation -> Graph Execution -> Schema + Data QA Synthesis).
3. Heuristic router with fallback and safety guardrails.
"""

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from dotenv import load_dotenv
from neo4j import GraphDatabase
from neo4j.exceptions import Neo4jError, ServiceUnavailable

from langchain_core.documents import Document
from langchain_core.prompts import PromptTemplate
from langchain_neo4j import Neo4jGraph, Neo4jVector
from langchain_ollama import ChatOllama, OllamaEmbeddings

# Load environment configuration
load_dotenv()

# Configuration constants
DEFAULT_OLLAMA_URL = "http://localhost:11434"
DEFAULT_CHAT_MODEL = "llama3.1:latest"
DEFAULT_EMBED_MODEL = "nomic-embed-text"
TECHNIQUE_INDEX_NAME = "technique_embedding"

# Regex for extracting ATT&CK Technique IDs (e.g. T1573, T1055.001)
TECHNIQUE_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")

# Destructive Cypher keywords that must be rejected
FORBIDDEN_CYPHER_KEYWORDS = [
    "CREATE",
    "MERGE",
    "DELETE",
    "SET",
    "REMOVE",
    "DROP",
    "ALTER",
    "DETACH",
]


class ConfigurationError(Exception):
    """Raised when required environment configurations are missing or invalid."""
    pass


class Neo4jConnectionError(Exception):
    """Raised when Neo4j database cannot be reached."""
    pass


def get_config() -> Dict[str, str]:
    """Load and validate credentials and model settings from environment."""
    load_dotenv()
    uri = os.environ.get("NEO4J_URI")
    user = os.environ.get("NEO4J_USERNAME") or os.environ.get("NEO4J_USER")
    password = os.environ.get("NEO4J_PASSWORD")
    database = os.environ.get("NEO4J_DATABASE") or user or "neo4j"
    ollama_url = os.environ.get("OLLAMA_URL", DEFAULT_OLLAMA_URL)
    chat_model = os.environ.get("OLLAMA_CHAT_MODEL", DEFAULT_CHAT_MODEL)
    embed_model = os.environ.get("OLLAMA_EMBED_MODEL", DEFAULT_EMBED_MODEL)

    missing = []
    if not uri:
        missing.append("NEO4J_URI")
    if not user:
        missing.append("NEO4J_USERNAME (or NEO4J_USER)")
    if not password:
        missing.append("NEO4J_PASSWORD")

    if missing:
        raise ConfigurationError(
            f"Missing required environment variable(s): {', '.join(missing)}. "
            f"Please verify your .env file."
        )

    return {
        "uri": uri,
        "user": user,
        "password": password,
        "database": database,
        "ollama_url": ollama_url,
        "chat_model": chat_model,
        "embed_model": embed_model,
    }


def is_safe_cypher(cypher: str) -> Tuple[bool, Optional[str]]:
    """Check if generated Cypher is strictly read-only and safe to execute."""
    if not cypher or not cypher.strip():
        return False, "Empty query"

    clean_query = re.sub(r"'[^']*'|\"[^\"]*\"", " ", cypher)
    clean_query = re.sub(r"//.*", " ", clean_query)

    for kw in FORBIDDEN_CYPHER_KEYWORDS:
        pattern = rf"\b{kw}\b"
        if re.search(pattern, clean_query, re.IGNORECASE):
            return False, f"Forbidden destructive keyword '{kw}' detected"

    return True, None


def get_neo4j_driver(config: Optional[Dict[str, str]] = None):
    """Create Neo4j driver with resilience settings."""
    cfg = config or get_config()
    try:
        driver = GraphDatabase.driver(
            cfg["uri"],
            auth=(cfg["user"], cfg["password"]),
            max_connection_lifetime=120,
            connection_timeout=10,
        )
        driver.verify_connectivity()
        return driver
    except Exception as e:
        raise Neo4jConnectionError(
            f"Unable to connect to Neo4j instance at {cfg['uri']}. "
            f"Please verify your Aura instance is active/resumed. Details: {e}"
        ) from e


def get_neo4j_graph(config: Optional[Dict[str, str]] = None) -> Neo4jGraph:
    """Initialize and refresh LangChain Neo4jGraph wrapper."""
    cfg = config or get_config()
    try:
        graph = Neo4jGraph(
            url=cfg["uri"],
            username=cfg["user"],
            password=cfg["password"],
            database=cfg.get("database"),
            refresh_schema=False,
        )
        graph.refresh_schema()
        return graph
    except Exception as e:
        raise Neo4jConnectionError(
            f"Failed to initialize Neo4jGraph schema from {cfg['uri']}. Details: {e}"
        ) from e


def get_embeddings(config: Optional[Dict[str, str]] = None) -> OllamaEmbeddings:
    """Initialize local Ollama embeddings."""
    cfg = config or get_config()
    return OllamaEmbeddings(
        base_url=cfg["ollama_url"],
        model=cfg["embed_model"],
    )


def get_vector_store(
    config: Optional[Dict[str, str]] = None,
    embeddings: Optional[OllamaEmbeddings] = None,
) -> Neo4jVector:
    """Initialize or reuse Neo4jVector over Technique nodes."""
    cfg = config or get_config()
    emb = embeddings or get_embeddings(cfg)
    db = cfg.get("database")

    retrieval_query = """
    RETURN coalesce(node.name, '') + ': ' + coalesce(node.description, '') AS text,
           score,
           {
               stix_id: node.stix_id,
               technique_id: node.technique_id,
               name: node.name,
               platforms: node.platforms,
               phases: node.phases,
               is_subtechnique: node.is_subtechnique
           } AS metadata
    """

    return Neo4jVector.from_existing_index(
        embedding=emb,
        url=cfg["uri"],
        username=cfg["user"],
        password=cfg["password"],
        database=db,
        index_name=TECHNIQUE_INDEX_NAME,
        retrieval_query=retrieval_query,
    )


# --- Custom Prompts ---

CYPHER_GENERATION_TEMPLATE = """Task: Generate a Cypher statement to query a Neo4j graph database.
Instructions:
Use only the node labels, relationship types, and properties in the schema.
Return ONLY the raw Cypher query. Do not wrap in markdown or backticks (no ```cypher or ```). Do not include any explanations.
Never generate write queries (CREATE, MERGE, DELETE, SET, DROP, REMOVE).

Schema:
{schema}

Relationship Directions in MITRE ATT&CK:
- (:Technique)-[:PART_OF]->(:Tactic)  [Techniques point TO Tactics]
- (:ThreatActor)-[:USES]->(:Technique)
- (:ThreatActor)-[:USES]->(:Malware)
- (:ThreatActor)-[:USES]->(:Tool)
- (:Malware)-[:IMPLEMENTS]->(:Technique)
- (:Tool)-[:IMPLEMENTS]->(:Technique)
- (:Mitigation)-[:MITIGATES]->(:Technique)
- (:DetectionStrategy)-[:DETECTS]->(:Technique)
- (:Technique)-[:SUBTECHNIQUE_OF]->(:Technique)
- (:Campaign)-[:ATTRIBUTED_TO]->(:ThreatActor)
- (:Report)-[:MENTIONS]->(:Technique)

Node key properties:
- Technique: technique_id (e.g. 'T1573', 'T1055'), name, description, is_subtechnique, phases
- Tactic: tactic_id (e.g. 'TA0006'), name (e.g. 'Credential Access'), shortname (e.g. 'credential-access')
- ThreatActor: actor_id, name (e.g. 'APT28', 'Kimsuky'), aliases
- Malware: software_id, name, aliases
- Tool: software_id, name, aliases
- Mitigation: mitigation_id, name, description
- Report: report_id, name, source_url

Tips:
- When matching tactic names, use: WHERE toLower(tac.name) = toLower('Credential Access')
- Note that Technique points to Tactic: (t:Technique)-[:PART_OF]->(tac:Tactic)
- Always RETURN meaningful column names (e.g. AS technique_count, AS actor, AS malware_name).

Examples:
1. Question: How many techniques are in the Credential Access tactic?
Cypher: MATCH (t:Technique)-[:PART_OF]->(tac:Tactic) WHERE toLower(tac.name) = toLower('Credential Access') OR toLower(tac.shortname) = 'credential-access' RETURN count(DISTINCT t) AS technique_count

2. Question: Which threat actor uses the most techniques?
Cypher: MATCH (a:ThreatActor)-[:USES]->(t:Technique) RETURN a.name AS actor, count(DISTINCT t) AS technique_count ORDER BY technique_count DESC LIMIT 1

3. Question: What mitigations exist for technique T1055?
Cypher: MATCH (m:Mitigation)-[:MITIGATES]->(t:Technique) WHERE t.technique_id = 'T1055' OR toLower(t.name) CONTAINS 'process injection' RETURN t.technique_id AS technique_id, t.name AS technique_name, m.mitigation_id AS mitigation_id, m.name AS mitigation_name, m.description AS description

4. Question: List all malware associated with APT28.
Cypher: MATCH (a:ThreatActor)-[:USES]->(m:Malware) WHERE toLower(a.name) = 'apt28' OR ANY(alias IN a.aliases WHERE toLower(alias) = 'apt28') RETURN m.software_id AS malware_id, m.name AS malware_name

Question: {question}
Cypher:"""

SCHEMA_AWARE_QA_TEMPLATE = """You are an expert Cyber Threat Intelligence (CTI) assistant.
Answer the user's question accurately and thoroughly using BOTH the Knowledge Graph Schema and the Retrieved Graph Query Results below.

Graph Schema:
{schema}

Executed Cypher Query:
{cypher_query}

Retrieved Graph Query Results:
{graph_data}

User Question: {question}

Instructions:
1. Ground your answer directly in the Retrieved Graph Query Results.
2. Use the Graph Schema to explain the semantic relationships (e.g. how Tactics, Techniques, Threat Actors, and Mitigations connect in MITRE ATT&CK).
3. Always cite specific identifiers (technique IDs like T1573, tactic IDs, threat actor names, malware names) whenever present.
4. If no records were returned, state clearly that no records matched the query, and explain what the query was looking for based on the schema.
5. Provide a clear, comprehensive answer.

Answer:"""


# --- Heuristic Router ---

ROUTER_CYPHER_PATTERNS = [
    r"\bhow many\b",
    r"\bcount\b",
    r"\bnumber of\b",
    r"\btotal\b",
    r"\bmost\b",
    r"\bleast\b",
    r"\bhighest\b",
    r"\blowest\b",
    r"\baverage\b",
    r"\bwhich (?:threat actor|actor|group|team|campaign|malware|tool) has the\b",
    r"\bwhich (?:threat actor|actor|group|campaign) uses the\b",
    r"\btop \d+\b",
    r"\blist all\b",
    r"\bwhat are all\b",
    r"\bconnected to\b",
    r"\bhow many techniques\b",
    r"\ball tactics\b",
]


def route_query(query: str) -> str:
    """
    Decide whether to route the query to 'cypher' or 'vector' retrieval.
    - cypher: aggregations, counts, multi-hop relationship traversals, superlatives.
    - vector: conceptual descriptions, semantic behavior questions, mitigation advice.
    """
    q_lower = query.lower()
    for pattern in ROUTER_CYPHER_PATTERNS:
        if re.search(pattern, q_lower):
            return "cypher"
    return "vector"


# --- Vector QA Synthesis ---

VECTOR_QA_TEMPLATE = """You are an expert Cyber Threat Intelligence (CTI) assistant.
Answer the user's question based strictly on the retrieved MITRE ATT&CK techniques below.
Always explicitly cite the relevant technique IDs (e.g. T1573, T1055) and their names.

Retrieved Techniques:
{context}

Question: {question}

Answer:"""


def execute_vector_retrieval(
    query: str,
    vector_store: Neo4jVector,
    config: Optional[Dict[str, str]] = None,
    top_k: int = 5,
) -> Dict[str, Any]:
    """Execute vector similarity search and generate grounded answer."""
    cfg = config or get_config()
    qa_llm = ChatOllama(
        base_url=cfg["ollama_url"],
        model=cfg["chat_model"],
        temperature=0,
    )

    docs_and_scores = vector_store.similarity_search_with_score(query, k=top_k)

    retrieved_nodes = []
    context_chunks = []
    cited_ids = set()

    for doc, score in docs_and_scores:
        meta = doc.metadata or {}
        tech_id = meta.get("technique_id") or "Unknown"
        name = meta.get("name") or "Unknown"
        text = doc.page_content or ""

        if tech_id != "Unknown":
            cited_ids.add(tech_id)

        for match in TECHNIQUE_ID_RE.findall(text):
            cited_ids.add(match)

        retrieved_nodes.append({
            "technique_id": tech_id,
            "name": name,
            "score": round(float(score), 4) if score is not None else None,
            "snippet": text[:200] + ("..." if len(text) > 200 else ""),
            "metadata": meta,
        })

        context_chunks.append(
            f"Technique ID: {tech_id}\nName: {name}\nDescription: {text}\n"
        )

    context_str = "\n---\n".join(context_chunks)
    prompt = VECTOR_QA_TEMPLATE.format(context=context_str, question=query)
    response = qa_llm.invoke(prompt)
    answer_text = response.content if hasattr(response, "content") else str(response)

    for match in TECHNIQUE_ID_RE.findall(answer_text):
        cited_ids.add(match)

    return {
        "answer": answer_text,
        "route": "vector",
        "query_used": query,
        "cited_ids": sorted(list(cited_ids)),
        "retrieved_nodes": retrieved_nodes,
        "raw_context": context_str,
        "fallback": False,
    }


def execute_cypher_retrieval(
    query: str,
    graph: Neo4jGraph,
    vector_store: Optional[Neo4jVector] = None,
    config: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """
    Execute Schema-Aware Cypher Pipeline:
    1. Generate Cypher using graph schema and instructions.
    2. Check read-only safety filter.
    3. Execute query against Neo4j to get live graph data.
    4. Provide BOTH Schema + Executed Query + Graph Data as context to LLM for rich synthesis.
    """
    cfg = config or get_config()
    cypher_llm = ChatOllama(
        base_url=cfg["ollama_url"],
        model=cfg["chat_model"],
        temperature=0,
    )
    qa_llm = ChatOllama(
        base_url=cfg["ollama_url"],
        model=cfg["chat_model"],
        temperature=0,
    )

    schema_str = graph.schema

    try:
        # Step 1: Generate Cypher
        gen_prompt = CYPHER_GENERATION_TEMPLATE.format(schema=schema_str, question=query)
        cypher_res = cypher_llm.invoke(gen_prompt)
        raw_cypher = cypher_res.content if hasattr(cypher_res, "content") else str(cypher_res)
        
        # Clean markdown formatting if any
        clean_cypher = raw_cypher.strip()
        clean_cypher = re.sub(r"^```(?:cypher)?\s*", "", clean_cypher, flags=re.IGNORECASE)
        clean_cypher = re.sub(r"\s*```$", "", clean_cypher)
        clean_cypher = clean_cypher.strip()

        # Step 2: Safety Check
        safe, reason = is_safe_cypher(clean_cypher)
        if not safe:
            print(f"[Security Warning] Rejected generated Cypher: {reason}")
            if vector_store:
                res = execute_vector_retrieval(query, vector_store, cfg)
                res["fallback"] = True
                res["fallback_reason"] = f"Generated Cypher was rejected ({reason}). Fell back to vector search."
                res["rejected_cypher"] = clean_cypher
                return res
            return {
                "answer": f"The query could not be executed because unsafe operations were detected: {reason}.",
                "route": "cypher",
                "query_used": clean_cypher,
                "cited_ids": [],
                "retrieved_nodes": [],
                "raw_context": "",
                "schema": schema_str,
                "fallback": False,
            }

        # Step 3: Execute against Neo4j
        graph_data = graph.query(clean_cypher)
        data_str = json.dumps(graph_data, indent=2)

        # Step 4: Synthesize Answer with BOTH Schema and Graph Data
        qa_prompt = SCHEMA_AWARE_QA_TEMPLATE.format(
            schema=schema_str,
            cypher_query=clean_cypher,
            graph_data=data_str,
            question=query,
        )
        qa_res = qa_llm.invoke(qa_prompt)
        answer = qa_res.content if hasattr(qa_res, "content") else str(qa_res)

        cited_ids = set(TECHNIQUE_ID_RE.findall(answer + " " + data_str + " " + clean_cypher))

        return {
            "answer": answer,
            "route": "cypher",
            "query_used": clean_cypher,
            "cited_ids": sorted(list(cited_ids)),
            "retrieved_nodes": [],
            "raw_context": data_str,
            "schema": schema_str,
            "fallback": False,
        }

    except Exception as e:
        print(f"[Warn] Cypher execution failed ({e}), attempting vector fallback...")
        if vector_store:
            try:
                res = execute_vector_retrieval(query, vector_store, cfg)
                res["fallback"] = True
                res["fallback_reason"] = f"Cypher QA failed ({type(e).__name__}: {e}). Fell back to vector search."
                return res
            except Exception as ve:
                print(f"[Error] Fallback vector retrieval also failed: {ve}")

        return {
            "answer": f"Error running Cypher QA: {e}",
            "route": "cypher",
            "query_used": "",
            "cited_ids": [],
            "retrieved_nodes": [],
            "raw_context": str(e),
            "schema": schema_str,
            "fallback": False,
        }


def run_hybrid_query(
    query: str,
    graph: Neo4jGraph,
    vector_store: Neo4jVector,
    chain: Optional[Any] = None,
    config: Optional[Dict[str, str]] = None,
    force_route: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Main entrypoint for hybrid queries.
    Determines route, runs appropriate retrieval, and produces explainable result.
    """
    cfg = config or get_config()
    chosen_route = force_route if force_route in ("cypher", "vector") else route_query(query)

    if chosen_route == "cypher":
        return execute_cypher_retrieval(query, graph, vector_store, cfg)
    else:
        return execute_vector_retrieval(query, vector_store, cfg)
