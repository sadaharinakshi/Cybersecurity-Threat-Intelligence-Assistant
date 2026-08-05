"""
Full ingestion pipeline: enterprise-attack.json -> Neo4j.

Three passes:
  1. Load file, build id->type lookup, bucket objects by type
  2. Create all nodes (batched)
  3. Create all relationships:
       a. from generic `relationship` objects (uses/mitigates/detects/subtechnique-of/attributed-to)
       b. from embedded fields (PART_OF, HAS_ANALYTIC, USES_DATA_COMPONENT)

Requires: pip install neo4j --break-system-packages

Usage:
    python3 ingest_attack_to_neo4j.py enterprise-attack.json
"""

import json
import sys
from collections import defaultdict
from neo4j import GraphDatabase

# ---- config ----
NEO4J_URI = "neo4j+s://cdb8b1cc.databases.neo4j.io"
NEO4J_USER = "cdb8b1cc"
NEO4J_PASSWORD = "a73LwJfMPbm50khocW8RDmAFxZtJzOkJVr3R0L-Kk5c"   # change me
BATCH_SIZE = 1000


# ---- helpers ----

def get_external_id(obj, source_name="mitre-attack"):
    """Pull the human-readable ID (T1055, S0266, G0102, etc.) from external_references."""
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == source_name and "external_id" in ref:
            return ref["external_id"]
    return None


def is_current(obj):
    """Filter out deprecated/revoked objects — not current TTPs."""
    return not obj.get("x_mitre_deprecated", False) and not obj.get("revoked", False)


def batched(iterable, size):
    batch = []
    for item in iterable:
        batch.append(item)
        if len(batch) >= size:
            yield batch
            batch = []
    if batch:
        yield batch


# ---- pass 1: load + bucket ----

def load_and_bucket(path):
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    objects = data["objects"]
    id_to_type = {o["id"]: o["type"] for o in objects if "id" in o}

    by_type = defaultdict(list)
    for obj in objects:
        by_type[obj.get("type", "UNKNOWN")].append(obj)

    return objects, id_to_type, by_type


# ---- pass 2: build node property dicts per type ----

def build_technique_nodes(objs):
    out = []
    for o in objs:
        if not is_current(o):
            continue
        out.append({
            "stix_id": o["id"],
            "technique_id": get_external_id(o),
            "name": o.get("name"),
            "description": o.get("description", ""),
            "is_subtechnique": o.get("x_mitre_is_subtechnique", False),
            "platforms": o.get("x_mitre_platforms", []),
            "version": o.get("x_mitre_version"),
            "phases": [p["phase_name"] for p in o.get("kill_chain_phases", [])],
        })
    return out


def build_tactic_nodes(objs):
    return [{
        "stix_id": o["id"],
        "tactic_id": get_external_id(o),
        "name": o.get("name"),
        "description": o.get("description", ""),
        "shortname": o.get("x_mitre_shortname"),
    } for o in objs]


def build_mitigation_nodes(objs):
    return [{
        "stix_id": o["id"],
        "mitigation_id": get_external_id(o),
        "name": o.get("name"),
        "description": o.get("description", ""),
    } for o in objs if is_current(o)]


def build_software_nodes(objs):
    """Shared shape for malware and tool."""
    return [{
        "stix_id": o["id"],
        "software_id": get_external_id(o),
        "name": o.get("name"),
        "description": o.get("description", ""),
        "aliases": o.get("x_mitre_aliases", []),
        "platforms": o.get("x_mitre_platforms", []),
    } for o in objs if is_current(o)]


def build_actor_nodes(objs):
    return [{
        "stix_id": o["id"],
        "actor_id": get_external_id(o),
        "name": o.get("name"),
        "description": o.get("description", ""),
        "aliases": o.get("aliases", []),
    } for o in objs if is_current(o)]


def build_campaign_nodes(objs):
    return [{
        "stix_id": o["id"],
        "campaign_id": get_external_id(o),
        "name": o.get("name"),
        "description": o.get("description", ""),
        "aliases": o.get("aliases", []),
        "first_seen": o.get("first_seen"),
        "last_seen": o.get("last_seen"),
    } for o in objs if is_current(o)]


def build_datasource_nodes(objs):
    return [{
        "stix_id": o["id"],
        "datasource_id": get_external_id(o),
        "name": o.get("name"),
        "description": o.get("description", ""),
        "platforms": o.get("x_mitre_platforms", []),
        "collection_layers": o.get("x_mitre_collection_layers", []),
    } for o in objs]


def build_datacomponent_nodes(objs):
    return [{
        "stix_id": o["id"],
        "datacomponent_id": get_external_id(o),
        "name": o.get("name"),
        "description": o.get("description", ""),
    } for o in objs]


def build_analytic_nodes(objs):
    return [{
        "stix_id": o["id"],
        "analytic_id": get_external_id(o),
        "name": o.get("name"),
        "description": o.get("description", ""),
        "platforms": o.get("x_mitre_platforms", []),
        "log_refs": o.get("x_mitre_log_source_references", []),  # consumed in pass 3
    } for o in objs if is_current(o)]


def build_detection_strategy_nodes(objs):
    return [{
        "stix_id": o["id"],
        "detection_id": get_external_id(o),
        "name": o.get("name"),
        "analytic_refs": o.get("x_mitre_analytic_refs", []),  # consumed in pass 3
    } for o in objs if is_current(o)]


# ---- pass 3a: generic relationship dispatch table ----

EDGE_MAP = {
    ("uses", "malware", "attack-pattern"): "IMPLEMENTS",
    ("uses", "tool", "attack-pattern"): "IMPLEMENTS",
    ("uses", "intrusion-set", "attack-pattern"): "USES",
    ("uses", "intrusion-set", "malware"): "USES",
    ("uses", "intrusion-set", "tool"): "USES",
    ("uses", "campaign", "attack-pattern"): "USES",
    ("uses", "campaign", "malware"): "USES",
    ("uses", "campaign", "tool"): "USES",
    ("mitigates", "course-of-action", "attack-pattern"): "MITIGATES",
    ("subtechnique-of", "attack-pattern", "attack-pattern"): "SUBTECHNIQUE_OF",
    ("attributed-to", "campaign", "intrusion-set"): "ATTRIBUTED_TO",
    ("detects", "x-mitre-detection-strategy", "attack-pattern"): "DETECTS",
    # revoked-by intentionally omitted -- skipped, not a real graph edge
}


def build_relationship_edges(rel_objs, id_to_type):
    edges = []
    skipped = defaultdict(int)
    for r in rel_objs:
        if not is_current(r):
            continue
        rtype = r.get("relationship_type")
        src_type = id_to_type.get(r.get("source_ref"))
        tgt_type = id_to_type.get(r.get("target_ref"))
        edge_label = EDGE_MAP.get((rtype, src_type, tgt_type))
        if edge_label is None:
            skipped[(rtype, src_type, tgt_type)] += 1
            continue
        edges.append({
            "src": r["source_ref"],
            "tgt": r["target_ref"],
            "label": edge_label,
            "description": r.get("description", ""),
        })
    return edges, skipped


# ---- Neo4j write functions ----

NODE_WRITE_QUERIES = {
    "Technique": """
        UNWIND $rows AS row
        MERGE (n:Technique {stix_id: row.stix_id})
        SET n += row
    """,
    "Tactic": """
        UNWIND $rows AS row
        MERGE (n:Tactic {stix_id: row.stix_id})
        SET n += row
    """,
    "Mitigation": """
        UNWIND $rows AS row
        MERGE (n:Mitigation {stix_id: row.stix_id})
        SET n += row
    """,
    "Malware": """
        UNWIND $rows AS row
        MERGE (n:Malware {stix_id: row.stix_id})
        SET n += row
    """,
    "Tool": """
        UNWIND $rows AS row
        MERGE (n:Tool {stix_id: row.stix_id})
        SET n += row
    """,
    "ThreatActor": """
        UNWIND $rows AS row
        MERGE (n:ThreatActor {stix_id: row.stix_id})
        SET n += row
    """,
    "Campaign": """
        UNWIND $rows AS row
        MERGE (n:Campaign {stix_id: row.stix_id})
        SET n += row
    """,
    "DataSource": """
        UNWIND $rows AS row
        MERGE (n:DataSource {stix_id: row.stix_id})
        SET n += row
    """,
    "DataComponent": """
        UNWIND $rows AS row
        MERGE (n:DataComponent {stix_id: row.stix_id})
        SET n += row
    """,
    "Analytic": """
        UNWIND $rows AS row
        MERGE (n:Analytic {stix_id: row.stix_id})
        SET n.analytic_id = row.analytic_id, n.name = row.name,
            n.description = row.description, n.platforms = row.platforms
    """,
    "DetectionStrategy": """
        UNWIND $rows AS row
        MERGE (n:DetectionStrategy {stix_id: row.stix_id})
        SET n.detection_id = row.detection_id, n.name = row.name
    """,
}

CONSTRAINTS = [
    "CREATE CONSTRAINT tactic_id IF NOT EXISTS FOR (n:Tactic) REQUIRE n.stix_id IS UNIQUE",
    "CREATE CONSTRAINT technique_id IF NOT EXISTS FOR (n:Technique) REQUIRE n.stix_id IS UNIQUE",
    "CREATE CONSTRAINT mitigation_id IF NOT EXISTS FOR (n:Mitigation) REQUIRE n.stix_id IS UNIQUE",
    "CREATE CONSTRAINT malware_id IF NOT EXISTS FOR (n:Malware) REQUIRE n.stix_id IS UNIQUE",
    "CREATE CONSTRAINT tool_id IF NOT EXISTS FOR (n:Tool) REQUIRE n.stix_id IS UNIQUE",
    "CREATE CONSTRAINT actor_id IF NOT EXISTS FOR (n:ThreatActor) REQUIRE n.stix_id IS UNIQUE",
    "CREATE CONSTRAINT campaign_id IF NOT EXISTS FOR (n:Campaign) REQUIRE n.stix_id IS UNIQUE",
    "CREATE CONSTRAINT datasource_id IF NOT EXISTS FOR (n:DataSource) REQUIRE n.stix_id IS UNIQUE",
    "CREATE CONSTRAINT datacomponent_id IF NOT EXISTS FOR (n:DataComponent) REQUIRE n.stix_id IS UNIQUE",
    "CREATE CONSTRAINT analytic_id IF NOT EXISTS FOR (n:Analytic) REQUIRE n.stix_id IS UNIQUE",
    "CREATE CONSTRAINT detection_id IF NOT EXISTS FOR (n:DetectionStrategy) REQUIRE n.stix_id IS UNIQUE",
]


def write_nodes(session, label, rows):
    query = NODE_WRITE_QUERIES[label]
    for batch in batched(rows, BATCH_SIZE):
        session.run(query, rows=batch)
    print(f"  Wrote {len(rows)} {label} nodes")


def write_generic_edges(session, edges):
    # group by label since relationship type must be static in Cypher
    by_label = defaultdict(list)
    for e in edges:
        by_label[e["label"]].append(e)

    for label, rows in by_label.items():
        query = f"""
            UNWIND $rows AS row
            MATCH (a {{stix_id: row.src}}), (b {{stix_id: row.tgt}})
            MERGE (a)-[r:{label}]->(b)
            SET r.description = row.description
        """
        for batch in batched(rows, BATCH_SIZE):
            session.run(query, rows=batch)
        print(f"  Wrote {len(rows)} {label} edges")


def write_part_of_edges(session, technique_rows, tactic_rows):
    shortname_to_stixid = {t["shortname"]: t["stix_id"] for t in tactic_rows}
    rows = []
    for t in technique_rows:
        for phase in t.get("phases", []):
            tactic_stix_id = shortname_to_stixid.get(phase)
            if tactic_stix_id:
                rows.append({"tech": t["stix_id"], "tac": tactic_stix_id})

    query = """
        UNWIND $rows AS row
        MATCH (t:Technique {stix_id: row.tech}), (tac:Tactic {stix_id: row.tac})
        MERGE (t)-[:PART_OF]->(tac)
    """
    for batch in batched(rows, BATCH_SIZE):
        session.run(query, rows=batch)
    print(f"  Wrote {len(rows)} Technique-[:PART_OF]->Tactic edges")


def write_has_analytic_edges(session, detection_strategy_rows):
    rows = []
    for ds in detection_strategy_rows:
        for aref in ds.get("analytic_refs", []):
            rows.append({"ds": ds["stix_id"], "a": aref})

    query = """
        UNWIND $rows AS row
        MATCH (ds:DetectionStrategy {stix_id: row.ds}), (a:Analytic {stix_id: row.a})
        MERGE (ds)-[:HAS_ANALYTIC]->(a)
    """
    for batch in batched(rows, BATCH_SIZE):
        session.run(query, rows=batch)
    print(f"  Wrote {len(rows)} DetectionStrategy-[:HAS_ANALYTIC]->Analytic edges")


def write_uses_data_component_edges(session, analytic_rows):
    rows = []
    for a in analytic_rows:
        for ref in a.get("log_refs", []):
            dc_ref = ref.get("x_mitre_data_component_ref")
            if dc_ref:
                rows.append({
                    "a": a["stix_id"],
                    "dc": dc_ref,
                    "name": ref.get("name", ""),
                    "channel": ref.get("channel", ""),
                })

    query = """
        UNWIND $rows AS row
        MATCH (a:Analytic {stix_id: row.a}), (dc:DataComponent {stix_id: row.dc})
        MERGE (a)-[r:USES_DATA_COMPONENT]->(dc)
        SET r.name = row.name, r.channel = row.channel
    """
    for batch in batched(rows, BATCH_SIZE):
        session.run(query, rows=batch)
    print(f"  Wrote {len(rows)} Analytic-[:USES_DATA_COMPONENT]->DataComponent edges")


# ---- main ----

def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "enterprise-attack.json"

    print(f"Loading {path} ...")
    objects, id_to_type, by_type = load_and_bucket(path)
    print(f"Loaded {len(objects)} objects\n")

    print("Building node rows ...")
    technique_rows = build_technique_nodes(by_type["attack-pattern"])
    tactic_rows = build_tactic_nodes(by_type["x-mitre-tactic"])
    mitigation_rows = build_mitigation_nodes(by_type["course-of-action"])
    malware_rows = build_software_nodes(by_type["malware"])
    tool_rows = build_software_nodes(by_type["tool"])
    actor_rows = build_actor_nodes(by_type["intrusion-set"])
    campaign_rows = build_campaign_nodes(by_type["campaign"])
    datasource_rows = build_datasource_nodes(by_type["x-mitre-data-source"])
    datacomponent_rows = build_datacomponent_nodes(by_type["x-mitre-data-component"])
    analytic_rows = build_analytic_nodes(by_type["x-mitre-analytic"])
    detection_strategy_rows = build_detection_strategy_nodes(by_type["x-mitre-detection-strategy"])

    print("Building generic relationship edges ...")
    generic_edges, skipped = build_relationship_edges(by_type["relationship"], id_to_type)
    if skipped:
        print("  Skipped combinations (not in EDGE_MAP or revoked-by):")
        for combo, count in skipped.items():
            print(f"    {combo}: {count}")

    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
    with driver.session() as session:
        print("\nApplying constraints ...")
        for stmt in CONSTRAINTS:
            session.run(stmt)

        print("\nWriting nodes ...")
        write_nodes(session, "Tactic", tactic_rows)
        write_nodes(session, "Technique", technique_rows)
        write_nodes(session, "Mitigation", mitigation_rows)
        write_nodes(session, "Malware", malware_rows)
        write_nodes(session, "Tool", tool_rows)
        write_nodes(session, "ThreatActor", actor_rows)
        write_nodes(session, "Campaign", campaign_rows)
        write_nodes(session, "DataSource", datasource_rows)
        write_nodes(session, "DataComponent", datacomponent_rows)
        write_nodes(session, "Analytic", analytic_rows)
        write_nodes(session, "DetectionStrategy", detection_strategy_rows)

        print("\nWriting relationships ...")
        write_generic_edges(session, generic_edges)
        write_part_of_edges(session, technique_rows, tactic_rows)
        write_has_analytic_edges(session, detection_strategy_rows)
        write_uses_data_component_edges(session, analytic_rows)

    driver.close()
    print("\nDone.")


if __name__ == "__main__":
    main()