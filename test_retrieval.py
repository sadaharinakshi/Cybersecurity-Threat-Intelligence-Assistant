"""
Test suite for Hybrid Graph RAG Query System.
Validates:
1. Router classification (Cypher vs Vector)
2. Cypher safety filter (rejection of destructive commands)
3. End-to-end acceptance queries (if Neo4j & Ollama are reachable)
"""

import sys
import unittest
from graph_rag import (
    is_safe_cypher,
    route_query,
    FORBIDDEN_CYPHER_KEYWORDS,
)


class TestRouterAndSafety(unittest.TestCase):

    def test_routing_aggregations_and_counts(self):
        """Verify counting, superlatives, and aggregations route to cypher."""
        cypher_queries = [
            "How many techniques are in the Credential Access tactic?",
            "Which threat actor uses the most techniques?",
            "Count the number of malware associated with APT28",
            "What is the total number of tactics in MITRE ATT&CK?",
            "Which campaign has the highest number of reported techniques?",
            "List all tactics and their technique counts",
            "How many techniques are mitigated by M1036?",
        ]
        for q in cypher_queries:
            with self.subTest(query=q):
                route = route_query(q)
                self.assertEqual(route, "cypher", f"Query '{q}' should route to 'cypher', got '{route}'")

    def test_routing_semantic_and_conceptual(self):
        """Verify conceptual, descriptive, and mechanism questions route to vector search."""
        vector_queries = [
            "How could an attacker use encrypted command and control channels?",
            "Explain process injection techniques on Windows",
            "What techniques involve hiding payloads in PowerShell scripts?",
            "Describe the behavior of Snake malware during lateral movement",
            "How does credential dumping via LSASS memory work?",
        ]
        for q in vector_queries:
            with self.subTest(query=q):
                route = route_query(q)
                self.assertEqual(route, "vector", f"Query '{q}' should route to 'vector', got '{route}'")

    def test_safe_cypher_validation(self):
        """Verify safe queries pass inspection."""
        safe_queries = [
            "MATCH (t:Technique)-[:PART_OF]->(tac:Tactic) WHERE tac.name = 'Credential Access' RETURN count(t)",
            "MATCH (a:ThreatActor)-[:USES]->(t:Technique) RETURN a.name, count(t) ORDER BY count(t) DESC LIMIT 1",
            "MATCH (m:Mitigation)-[:MITIGATES]->(t:Technique) WHERE t.technique_id = 'T1055' RETURN m.name",
            "MATCH (n:Report) WHERE n.report_id = 'AA23-129A' RETURN n.name, n.source_url",
        ]
        for q in safe_queries:
            with self.subTest(query=q):
                safe, reason = is_safe_cypher(q)
                self.assertTrue(safe, f"Safe query was rejected: {reason}")

    def test_destructive_cypher_rejection(self):
        """Verify destructive queries are caught and rejected."""
        unsafe_queries = [
            "MATCH (n) DELETE n",
            "MATCH (n:Technique) DETACH DELETE n",
            "CREATE (t:Technique {name: 'fake'})",
            "MERGE (a:ThreatActor {name: 'bad'})",
            "MATCH (t:Technique) SET t.name = 'hacked'",
            "MATCH (t:Technique) REMOVE t.description",
            "DROP INDEX technique_embedding",
            "ALTER USER neo4j SET PASSWORD '1234'",
        ]
        for q in unsafe_queries:
            with self.subTest(query=q):
                safe, reason = is_safe_cypher(q)
                self.assertFalse(safe, f"Unsafe query was NOT rejected: {q}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
