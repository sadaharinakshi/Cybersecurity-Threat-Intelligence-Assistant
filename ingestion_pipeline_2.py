"""
PDF/unstructured report ingestion pipeline.

This is the "unstructured extraction" arm of the project (Approach C/D from
the original guide) — it complements ingest_attack_to_neo4j.py, which only
handles structured ATT&CK data. This script handles threat reports like the
CISA Snake malware advisory.

Two extraction methods run per chunk of text:
  1. Direct regex match on MITRE technique IDs (e.g. "T1573", "T1027.002") --
     high confidence, no LLM needed, since the report already cites these
     explicitly in footnotes.
  2. LLM-based triple extraction via local Ollama -- pulls out entities
     (ThreatActor, Malware, Tool) and relationships (USES, IMPLEMENTS,
     ATTRIBUTED_TO, ALIAS_OF) that aren't already structured anywhere.

Every extracted node/edge gets a `source_report` property and (for LLM
extractions) an `evidence` snippet, so nothing here is untraceable.

Requires:
    pip install pypdf neo4j requests --break-system-packages

Usage:
    python3 ingest_pdf_report.py \\
        --pdf aa23-129a_snake_malware_2.pdf \\
        --report-id AA23-129A \\
        --report-name "Hunting Russian Intelligence Snake Malware" \\
        --source-url https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-129a
"""

import argparse
import difflib
import json
import re
import sys
import uuid

import requests
from neo4j import GraphDatabase
from pypdf import PdfReader

# ---- config ----
NEO4J_URI = "neo4j+s://cdb8b1cc.databases.neo4j.io"
NEO4J_USER = "cdb8b1cc"
NEO4J_PASSWORD = "a73LwJfMPbm50khocW8RDmAFxZtJzOkJVr3R0L-Kk5c"

OLLAMA_URL = "http://localhost:11434"
EXTRACTION_MODEL = "llama3.1"   # swap for whichever instruct model you've pulled

TECHNIQUE_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
MAX_CHUNK_CHARS = 2500

ALLOWED_SUBJECT_TYPES = ["ThreatActor", "Malware", "Tool"]
ALLOWED_RELATIONS = ["USES", "IMPLEMENTS", "ATTRIBUTED_TO", "ALIAS_OF", "TARGETS"]

EXTRACTION_SYSTEM_PROMPT = """You are extracting cybersecurity threat intelligence facts from a report excerpt.

Extract ONLY facts explicitly stated in the text below. Output a JSON array of triples, each with this exact shape:
{"subject_type": "ThreatActor|Malware|Tool", "subject_name": "...", "relation": "USES|IMPLEMENTS|ATTRIBUTED_TO|ALIAS_OF|TARGETS", "object_type": "ThreatActor|Malware|Tool|Sector|Country", "object_name": "...", "evidence": "short quote or close paraphrase, under 20 words"}

Rules:
- If the text doesn't clearly support a fact, do not include it. Do not guess or infer beyond what's written.
- subject_type and object_type must be one of the allowed values above (or "Sector"/"Country" for TARGETS relations).
- relation must be exactly one of: USES, IMPLEMENTS, ATTRIBUTED_TO, ALIAS_OF, TARGETS.
- Output ONLY the JSON array, no other text, no markdown code fences.
- If no facts are found, output an empty array: []
"""


# ---- PDF text extraction ----

def extract_pdf_text(path):
    reader = PdfReader(path)
    pages = []
    for i, page in enumerate(reader.pages):
        text = page.extract_text() or ""
        pages.append((i + 1, text))
    return pages


def chunk_pages(pages, max_chars=MAX_CHUNK_CHARS):
    """Chunk by paragraph, keeping track of which pages each chunk spans."""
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


# ---- direct technique ID extraction ----

def extract_technique_ids(text):
    return sorted(set(TECHNIQUE_ID_RE.findall(text)))


# ---- LLM extraction via Ollama ----

def call_ollama_extract(chunk_text):
    prompt = f"{EXTRACTION_SYSTEM_PROMPT}\n\nTEXT:\n{chunk_text}"
    resp = requests.post(
        f"{OLLAMA_URL}/api/generate",
        json={
            "model": EXTRACTION_MODEL,
            "prompt": prompt,
            "format": "json",
            "stream": False,
        },
        timeout=500,
    )
    resp.raise_for_status()
    raw = resp.json().get("response", "[]")

    try:
        triples = json.loads(raw)
        if not isinstance(triples, list):
            return []
        return triples
    except json.JSONDecodeError:
        print(f"  [warn] Could not parse LLM output as JSON, skipping chunk. Raw: {raw[:200]}")
        return []


def validate_triple(triple):
    return (
        triple.get("subject_type") in ALLOWED_SUBJECT_TYPES
        and triple.get("relation") in ALLOWED_RELATIONS
        and triple.get("subject_name")
        and triple.get("object_name")
    )


# ---- entity resolution against existing graph ----

def normalize_name(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


def find_existing_node(driver, name, node_type):
    """Fuzzy-match name against existing nodes of this type (by name or aliases)."""
    with driver.session() as session:
        candidates = session.run(f"""
            MATCH (n:{node_type})
            RETURN n.stix_id AS stix_id, n.name AS name, n.aliases AS aliases
        """).data()

    norm_target = normalize_name(name)
    best_match, best_score = None, 0.0
    for c in candidates:
        names_to_check = [c["name"]] + (c["aliases"] or [])
        for candidate_name in names_to_check:
            if not candidate_name:
                continue
            score = difflib.SequenceMatcher(None, norm_target, normalize_name(candidate_name)).ratio()
            if score > best_score:
                best_score, best_match = score, c

    if best_match and best_score >= 0.85:
        return best_match["stix_id"]
    return None


def get_or_create_entity(driver, node_type, name, report_id):
    existing_id = find_existing_node(driver, name, node_type)
    if existing_id:
        return existing_id, True  # (stix_id, was_existing)

    new_id = f"extracted--{uuid.uuid4()}"
    with driver.session() as session:
        session.run(f"""
            MERGE (n:{node_type} {{stix_id: $id}})
            ON CREATE SET n.name = $name, n.aliases = [$name],
                          n.source_report = $report_id, n.extracted = true
        """, id=new_id, name=name, report_id=report_id)
    return new_id, False


# ---- writing to Neo4j ----

def write_report_node(driver, report_id, report_name, source_url):
    with driver.session() as session:
        session.run("""
            MERGE (r:Report {report_id: $report_id})
            SET r.name = $report_name, r.source_url = $source_url
        """, report_id=report_id, report_name=report_name, source_url=source_url)


def write_technique_mention(driver, report_id, technique_id):
    with driver.session() as session:
        result = session.run("""
            MATCH (r:Report {report_id: $report_id}), (t:Technique {technique_id: $technique_id})
            MERGE (r)-[:MENTIONS]->(t)
            RETURN t.technique_id AS found
        """, report_id=report_id, technique_id=technique_id).single()
    return result is not None  # False means this technique_id isn't in your KG yet


def write_extracted_triple(driver, report_id, subject_id, subject_type, relation, object_id, object_type, evidence):
    with driver.session() as session:
        session.run(f"""
            MATCH (s:{subject_type} {{stix_id: $sid}}), (o:{object_type} {{stix_id: $oid}})
            MERGE (s)-[rel:{relation}]->(o)
            SET rel.source_report = $report_id, rel.evidence = $evidence
        """, sid=subject_id, oid=object_id, report_id=report_id, evidence=evidence)


def write_mentions_report(driver, report_id, entity_id, entity_type):
    with driver.session() as session:
        session.run(f"""
            MATCH (r:Report {{report_id: $report_id}}), (e:{entity_type} {{stix_id: $eid}})
            MERGE (r)-[:MENTIONS]->(e)
        """, report_id=report_id, eid=entity_id)


# ---- main pipeline ----

def ingest_report(pdf_path, report_id, report_name, source_url):
    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))

    print(f"Extracting text from {pdf_path} ...")
    pages = extract_pdf_text(pdf_path)
    chunks = chunk_pages(pages)
    print(f"Split into {len(chunks)} chunks across {len(pages)} pages\n")

    write_report_node(driver, report_id, report_name, source_url)

    all_technique_ids = set()
    total_triples_written = 0

    for i, chunk in enumerate(chunks):
        print(f"Chunk {i + 1}/{len(chunks)} (pages {chunk['pages']}) ...")

        # 1. Direct technique ID extraction
        technique_ids = extract_technique_ids(chunk["text"])
        chunk_entity_ids = []  # (stix_id, node_type) pairs found in this chunk, for co-occurrence linking
        for tid in technique_ids:
            found = write_technique_mention(driver, report_id, tid)
            if found:
                all_technique_ids.add(tid)
            else:
                print(f"  [note] {tid} mentioned but not found in KG -- may be deprecated or a typo")

        # 2. LLM-based entity/relationship extraction
        triples = call_ollama_extract(chunk["text"])
        for triple in triples:
            if not validate_triple(triple):
                continue

            subj_id, _ = get_or_create_entity(driver, triple["subject_type"], triple["subject_name"], report_id)
            write_mentions_report(driver, report_id, subj_id, triple["subject_type"])
            chunk_entity_ids.append((subj_id, triple["subject_type"]))

            # ATTRIBUTED_TO / ALIAS_OF / USES go between two known entity types
            if triple["object_type"] in ALLOWED_SUBJECT_TYPES:
                obj_id, _ = get_or_create_entity(driver, triple["object_type"], triple["object_name"], report_id)
                write_mentions_report(driver, report_id, obj_id, triple["object_type"])
                write_extracted_triple(
                    driver, report_id, subj_id, triple["subject_type"],
                    triple["relation"], obj_id, triple["object_type"], triple["evidence"]
                )
                total_triples_written += 1
            # TARGETS (Sector/Country) skipped here for simplicity -- extend if you add those node types

        # 3. Co-occurrence linking: entities and techniques mentioned in the same chunk
        #    are likely related (IMPLEMENTS), flagged as low-confidence since it's inferred
        #    from proximity, not an explicit LLM-confirmed relationship.
        for entity_id, entity_type in chunk_entity_ids:
            for tid in technique_ids:
                if tid not in all_technique_ids:
                    continue
                with driver.session() as session:
                    session.run(f"""
                        MATCH (e:{entity_type} {{stix_id: $eid}}), (t:Technique {{technique_id: $tid}})
                        MERGE (e)-[rel:IMPLEMENTS]->(t)
                        ON CREATE SET rel.source_report = $report_id,
                                      rel.confidence = 'co-occurrence-in-chunk'
                    """, eid=entity_id, tid=tid, report_id=report_id)

    print(f"\nDone. {len(all_technique_ids)} distinct techniques linked, "
          f"{total_triples_written} LLM-extracted relationships written.")
    driver.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--pdf", required=True)
    parser.add_argument("--report-id", required=True, help="e.g. AA23-129A")
    parser.add_argument("--report-name", required=True)
    parser.add_argument("--source-url", default="")
    args = parser.parse_args()

    ingest_report(args.pdf, args.report_id, args.report_name, args.source_url)


if __name__ == "__main__":
    main()