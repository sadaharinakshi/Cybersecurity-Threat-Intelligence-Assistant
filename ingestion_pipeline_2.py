"""
PDF/unstructured report ingestion pipeline -- optimized LLMGraphTransformer version.

Optimizations applied vs the previous version, in order of impact:
  1. MAX_CHUNK_CHARS raised 3000 -> 6000 (roughly halves the number of LLM calls)
  2. should_skip_chunk() now also does a cheap keyword pre-filter, skipping
     chunks with no entity-relevant vocabulary before ever calling Ollama
  3. graph.add_graph_documents() is called ONCE at the end on the full
     accumulated list, not once per chunk
  4. Technique-mention writes are batched into ONE UNWIND query at the end,
     not one query per technique ID per chunk
  5. Optional parallel Ollama extraction via ThreadPoolExecutor (MAX_WORKERS,
     default 1 = sequential; bump to 2-3 and benchmark -- more than that
     tends to cause RAM/VRAM contention and can make things SLOWER)
  6. Entity resolution pre-normalizes the existing-node name/alias list once
     per node type, instead of re-normalizing on every comparison

Still fundamentally one Ollama call per non-skipped chunk -- that part of
the cost doesn't go away, these changes reduce chunk count and remove all
the *other* overhead stacked on top of it.

Requires:
    pip install pypdf neo4j python-dotenv langchain-experimental langchain-neo4j langchain-ollama --break-system-packages

Usage:
    python ingest_pdf_llmgraphtransformer.py --pdf aa23-129a_snake_malware_2.pdf --report-id AA23-129A --report-name "Hunting Russian Intelligence Snake Malware" --source-url https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-129a
"""

import argparse
import difflib
import os
import re
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

from dotenv import load_dotenv
from neo4j import GraphDatabase
from neo4j.exceptions import SessionExpired, ServiceUnavailable
from pypdf import PdfReader

from langchain_core.documents import Document
from langchain_experimental.graph_transformers import LLMGraphTransformer
from langchain_neo4j import Neo4jGraph
from langchain_ollama import ChatOllama

# ---- config, loaded from .env -- never hardcode these ----
load_dotenv()
NEO4J_URI = os.environ["NEO4J_URI"]
NEO4J_USER = os.environ["NEO4J_USER"]
NEO4J_PASSWORD = os.environ["NEO4J_PASSWORD"]
OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434")

EXTRACTION_MODEL = "qwen2.5:3b"
TECHNIQUE_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
MAX_CHUNK_CHARS = 6000          # was 3000 -- fewer, larger chunks = fewer LLM calls

MAX_WORKERS = 1                 # bump to 2-3 to parallelize Ollama calls; benchmark before going higher

ALLOWED_NODES = ["ThreatActor", "Malware", "Tool"]
ALLOWED_RELATIONSHIPS = ["USES", "IMPLEMENTS", "ATTRIBUTED_TO", "ALIAS_OF", "DERIVED_FROM", "TARGETS"]

ENTITY_RESOLUTION_THRESHOLD = 0.85

ENTITY_KEYWORDS = (
    "malware", "trojan", "worm", "backdoor", "ransomware", "spyware",
    "threat actor", "group", "apt", "fsb", "gru", "svr",
    "tool", "framework", "implant", "rootkit",
    "payload", "attacker", "adversary", "operator",
    "uses", "used", "deploy", "deployed", "campaign", "attributed",
)


# ---- PDF text extraction ----

def extract_pdf_text(path):
    reader = PdfReader(path)
    pages = []
    for i, page in enumerate(reader.pages):
        text = page.extract_text() or ""
        pages.append((i + 1, text))
    return pages


def chunk_pages(pages, max_chars=MAX_CHUNK_CHARS):
    chunks = []
    current_text = ""
    current_pages = set()

    for page_num, text in pages:
        for para in text.split("\n\n"):
            para = para.strip()
            if not para:
                continue
            if len(current_text) + len(para) > max_chars and current_text:
                chunks.append({"text": current_text, "pages": sorted(current_pages)})
                current_text = ""
                current_pages = set()
            current_text += para + "\n\n"
            current_pages.add(page_num)

    if current_text.strip():
        chunks.append({"text": current_text, "pages": sorted(current_pages)})
    return chunks


def should_skip_chunk(text):
    """Two cheap Python-only checks before ever calling Ollama:
    1. low alphabetic density (tables, byte dumps, hex)
    2. no entity-relevant keywords present at all
    """
    if not text:
        return True

    alpha_chars = sum(c.isalpha() for c in text)
    if (alpha_chars / len(text)) < 0.5:
        return True

    text_lower = text.lower()
    if not any(keyword in text_lower for keyword in ENTITY_KEYWORDS):
        return True

    return False


def extract_technique_ids(text):
    return sorted(set(TECHNIQUE_ID_RE.findall(text)))


# ---- Neo4j write resilience ----

def run_with_retry(driver, query, max_retries=2, **params):
    for attempt in range(max_retries + 1):
        try:
            with driver.session() as session:
                return session.run(query, **params).data()
        except (SessionExpired, ServiceUnavailable) as e:
            if attempt < max_retries:
                print(f"  [warn] Neo4j connection issue ({type(e).__name__}), retrying ({attempt + 1}/{max_retries})...")
            else:
                print(f"  [error] Neo4j write failed after {max_retries} retries, skipping: {e}")
                return []


def write_report_node(driver, report_id, report_name, source_url):
    run_with_retry(driver, """
        MERGE (r:Report {report_id: $report_id})
        SET r.name = $report_name, r.source_url = $source_url
    """, report_id=report_id, report_name=report_name, source_url=source_url)


def write_all_technique_mentions(driver, report_id, technique_ids):
    """ONE query for every technique ID found across the whole document,
    instead of one query per ID per chunk."""
    if not technique_ids:
        return set()
    result = run_with_retry(driver, """
        MATCH (r:Report {report_id: $report_id})
        UNWIND $technique_ids AS technique_id
        MATCH (t:Technique {technique_id: technique_id})
        MERGE (r)-[:MENTIONS]->(t)
        RETURN t.technique_id AS found
    """, report_id=report_id, technique_ids=list(technique_ids))
    return {row["found"] for row in result}


def link_documents_to_report(driver, report_id):
    """ONE query linking every Document node created by include_source=True
    back to the Report, instead of one query per chunk."""
    run_with_retry(driver, """
        MATCH (r:Report {report_id: $report_id})
        MATCH (d:Document {report_id: $report_id})
        MERGE (r)-[:MENTIONS]->(d)
    """, report_id=report_id)


# ---- entity resolution (pre-normalized) ----

def normalize_name(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


def resolve_extracted_entities(driver, report_id):
    print("Resolving extracted entities against existing graph...")
    for node_type in ALLOWED_NODES:
        extracted = run_with_retry(driver, f"""
            MATCH (n:{node_type}:__Entity__)<-[:MENTIONS]-(:Report {{report_id: $report_id}})
            WHERE n.stix_id IS NULL
            RETURN elementId(n) AS eid, n.id AS name
        """, report_id=report_id)

        if not extracted:
            continue

        existing = run_with_retry(driver, f"""
            MATCH (n:{node_type})
            WHERE n.stix_id IS NOT NULL
            RETURN n.stix_id AS stix_id, n.name AS name, n.aliases AS aliases
        """)

        # Pre-normalize once per node type instead of re-normalizing on every comparison
        existing_normalized = []
        for cand in existing:
            for cand_name in [cand["name"]] + (cand["aliases"] or []):
                if cand_name:
                    existing_normalized.append((normalize_name(cand_name), cand))

        for ext in extracted:
            norm_target = normalize_name(ext["name"])
            best_match, best_score = None, 0.0
            for norm_cand_name, cand in existing_normalized:
                score = difflib.SequenceMatcher(None, norm_target, norm_cand_name).ratio()
                if score > best_score:
                    best_score, best_match = score, cand

            if best_match and best_score >= ENTITY_RESOLUTION_THRESHOLD:
                print(f"  Merging '{ext['name']}' -> existing node '{best_match['name']}' (score {best_score:.2f})")
                run_with_retry(driver, f"""
                    MATCH (dup) WHERE elementId(dup) = $eid
                    MATCH (canonical:{node_type} {{stix_id: $stix_id}})
                    CALL apoc.refactor.mergeNodes([canonical, dup], {{properties: 'discard', mergeRels: true}})
                    YIELD node
                    RETURN node
                """, eid=ext["eid"], stix_id=best_match["stix_id"])
            else:
                run_with_retry(driver, f"""
                    MATCH (n) WHERE elementId(n) = $eid
                    SET n.stix_id = 'extracted--' + elementId(n), n.extracted = true,
                        n.aliases = [n.id], n.name = n.id, n.source_report = $report_id
                """, eid=ext["eid"], report_id=report_id)


# ---- extraction (optionally parallel) ----

def extract_one_chunk(transformer, chunk, report_id):
    doc = Document(page_content=chunk["text"], metadata={"report_id": report_id, "pages": chunk["pages"]})
    try:
        return transformer.convert_to_graph_documents([doc])
    except Exception as e:
        print(f"  [warn] extraction failed on chunk (pages {chunk['pages']}): {e}")
        return []


# ---- main pipeline ----

def ingest_report(pdf_path, report_id, report_name, source_url):
    driver = GraphDatabase.driver(
        NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD),
        max_connection_lifetime=120, liveness_check_timeout=30,
    )
    graph = Neo4jGraph(url=NEO4J_URI, username=NEO4J_USER, password=NEO4J_PASSWORD)

    llm = ChatOllama(model=EXTRACTION_MODEL, base_url=OLLAMA_URL, temperature=0, format="json")
    transformer = LLMGraphTransformer(
        llm=llm,
        allowed_nodes=ALLOWED_NODES,
        allowed_relationships=ALLOWED_RELATIONSHIPS,
    )

    print(f"Extracting text from {pdf_path} ...")
    pages = extract_pdf_text(pdf_path)
    chunks = chunk_pages(pages)
    print(f"Split into {len(chunks)} chunks across {len(pages)} pages\n")

    write_report_node(driver, report_id, report_name, source_url)

    # Pass 1: cheap, no-LLM work -- technique IDs + skip decision, for every chunk
    all_technique_ids = set()
    chunks_to_process = []
    for chunk in chunks:
        all_technique_ids.update(extract_technique_ids(chunk["text"]))
        if not should_skip_chunk(chunk["text"]):
            chunks_to_process.append(chunk)

    print(f"{len(chunks_to_process)}/{len(chunks)} chunks will go to the LLM "
          f"({len(chunks) - len(chunks_to_process)} skipped as low-value)\n")

    # Pass 2: LLM extraction -- the expensive part, sequential or parallel
    all_graph_documents = []
    if MAX_WORKERS <= 1:
        for i, chunk in enumerate(chunks_to_process):
            print(f"Extracting chunk {i + 1}/{len(chunks_to_process)} (pages {chunk['pages']}) ...")
            all_graph_documents.extend(extract_one_chunk(transformer, chunk, report_id))
    else:
        print(f"Extracting {len(chunks_to_process)} chunks with {MAX_WORKERS} parallel workers ...")
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            futures = {executor.submit(extract_one_chunk, transformer, c, report_id): c for c in chunks_to_process}
            for i, future in enumerate(as_completed(futures)):
                all_graph_documents.extend(future.result())
                if (i + 1) % 5 == 0:
                    print(f"  {i + 1}/{len(chunks_to_process)} done")

    # Pass 3: ONE bulk write to Neo4j for all extracted graph documents
    print(f"\nWriting {len(all_graph_documents)} extracted graph documents to Neo4j in one batch ...")
    if all_graph_documents:
        graph.add_graph_documents(all_graph_documents, baseEntityLabel=True, include_source=True)

    # Pass 4: ONE bulk write for technique mentions, ONE for Report->Document links
    found_techniques = write_all_technique_mentions(driver, report_id, all_technique_ids)
    missing = all_technique_ids - found_techniques
    if missing:
        print(f"  [note] {len(missing)} technique IDs mentioned but not found in KG: {sorted(missing)}")
    link_documents_to_report(driver, report_id)

    print(f"\nExtraction done. {len(found_techniques)} techniques linked.")

    resolve_extracted_entities(driver, report_id)

    print("Done.")
    driver.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--pdf", required=True)
    parser.add_argument("--report-id", required=True)
    parser.add_argument("--report-name", required=True)
    parser.add_argument("--source-url", default="")
    args = parser.parse_args()

    ingest_report(args.pdf, args.report_id, args.report_name, args.source_url)


if __name__ == "__main__":
    main()