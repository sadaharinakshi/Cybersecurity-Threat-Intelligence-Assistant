"""
Streamlit Chat Frontend for Hybrid Cyber Threat Intelligence Assistant.
"""

import os
import sys
import streamlit as st
from dotenv import load_dotenv

# Ensure local imports work reliably
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from graph_rag import (
    ConfigurationError,
    Neo4jConnectionError,
    get_config,
    get_neo4j_graph,
    get_vector_store,
    route_query,
    run_hybrid_query,
)

# --- Streamlit Page Configuration ---
st.set_page_config(
    page_title="Cyber Threat Intelligence Assistant",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Custom CSS for Cyber/SOC styling
st.markdown("""
<style>
    /* Metric / Badge Styling */
    .route-badge {
        display: inline-block;
        padding: 4px 10px;
        border-radius: 6px;
        font-size: 0.85rem;
        font-weight: 600;
        margin-right: 6px;
    }
    .badge-cypher {
        background-color: #1e3a8a;
        color: #93c5fd;
        border: 1px solid #3b82f6;
    }
    .badge-vector {
        background-color: #064e3b;
        color: #6ee7b7;
        border: 1px solid #10b981;
    }
    .badge-fallback {
        background-color: #78350f;
        color: #fde68a;
        border: 1px solid #f59e0b;
    }
    .tech-tag {
        display: inline-block;
        background-color: #312e81;
        color: #c7d2fe;
        border: 1px solid #6366f1;
        padding: 2px 8px;
        border-radius: 4px;
        font-size: 0.8rem;
        font-family: monospace;
        margin: 2px;
    }
    .status-ok {
        color: #10b981;
        font-weight: 600;
    }
    .status-err {
        color: #ef4444;
        font-weight: 600;
    }
    .stExpander {
        border: 1px solid #374151 !important;
        border-radius: 8px !important;
    }
</style>
""", unsafe_allow_html=True)


# --- Cached Resources ---

@st.cache_resource(show_spinner=False)
def load_app_config():
    """Load configuration safely."""
    try:
        return get_config(), None
    except ConfigurationError as e:
        return None, str(e)
    except Exception as e:
        return None, f"Configuration Error: {e}"


@st.cache_resource(show_spinner=False)
def load_neo4j_graph(config_dict):
    """Cached Neo4jGraph instance."""
    try:
        graph = get_neo4j_graph(config_dict)
        return graph, None
    except Neo4jConnectionError as e:
        return None, str(e)
    except Exception as e:
        return None, f"Neo4j Connection Failed: {e}"


@st.cache_resource(show_spinner=False)
def load_vector_store(config_dict):
    """Cached Neo4jVector instance."""
    try:
        vstore = get_vector_store(config_dict)
        return vstore, None
    except Exception as e:
        return None, f"Vector Store Initialization Failed: {e}"


# --- App State & Sidebar ---

# Initialize conversation history
if "messages" not in st.session_state:
    st.session_state.messages = [
        {
            "role": "assistant",
            "content": "👋 Welcome! I am your **Cyber Threat Intelligence Assistant**, powered by **Schema-Aware Graph RAG** and **MITRE ATT&CK Knowledge Graphs**.\n\nAsk me about tactics, techniques, threat actors, malware, mitigations, or aggregation & counting queries.",
            "details": None,
        }
    ]

# Preset test queries for user convenience
PRESET_QUERIES = [
    "How many techniques are in the Credential Access tactic?",
    "How could an attacker use encrypted command and control channels?",
    "Which threat actor uses the most techniques?",
    "What mitigations exist for process injection (T1055)?",
]

config, config_err = load_app_config()

# Sidebar: System Diagnostics & Settings
with st.sidebar:
    st.title("🛡️ CTI Assistant")
    st.caption("Schema-Aware Hybrid Graph RAG Engine")
    st.divider()

    st.subheader("System Status")
    if config_err:
        st.error(f"⚠️ {config_err}")
        st.info("Please verify your `.env` file contains `NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD`, `NEO4J_DATABASE`.")
        graph, vstore = None, None
    else:
        st.markdown(f"**Neo4j URI:** `{config['uri']}`")
        st.markdown(f"**Database:** `{config['database']}`")
        st.markdown(f"**Ollama Host:** `{config['ollama_url']}`")
        st.markdown(f"**LLM Model:** `{config['chat_model']}`")
        st.markdown(f"**Embed Model:** `{config['embed_model']}`")

        with st.spinner("Connecting to Knowledge Graph & Vector Store..."):
            graph, graph_err = load_neo4j_graph(config)
            vstore, vstore_err = load_vector_store(config)

        if graph_err:
            st.markdown(f"<span class='status-err'>● Neo4j Offline</span>", unsafe_allow_html=True)
            st.warning(f"Connection issue: {graph_err}")
            st.caption("💡 Ensure your Neo4j Aura instance is Active/Resumed in your console.")
        else:
            st.markdown(f"<span class='status-ok'>● Neo4j Graph Online</span>", unsafe_allow_html=True)

        if vstore_err:
            st.markdown(f"<span class='status-err'>● Vector Store Error</span>", unsafe_allow_html=True)
        else:
            st.markdown(f"<span class='status-ok'>● Vector Store Online</span>", unsafe_allow_html=True)

    st.divider()

    st.subheader("Retrieval Mode")
    routing_mode = st.radio(
        "Select Routing Strategy:",
        options=["Auto (Heuristic Router)", "Force Cypher QA (Graph)", "Force Vector Search (Semantic)"],
        index=0,
    )
    force_route_map = {
        "Auto (Heuristic Router)": None,
        "Force Cypher QA (Graph)": "cypher",
        "Force Vector Search (Semantic)": "vector",
    }
    selected_force_route = force_route_map[routing_mode]

    st.divider()

    st.subheader("Sample Queries")
    for q in PRESET_QUERIES:
        if st.button(q, key=f"btn_{q}"):
            st.session_state["pending_query"] = q
            st.rerun()

    st.divider()
    if st.button("🗑️ Clear Conversation", use_container_width=True):
        st.session_state.messages = [
            {
                "role": "assistant",
                "content": "Conversation history cleared. How can I help you with threat intelligence?",
                "details": None,
            }
        ]
        if "pending_query" in st.session_state:
            del st.session_state["pending_query"]
        st.rerun()


# --- Main Chat View ---

st.title("🛡️ MITRE ATT&CK Threat Intelligence Assistant")
st.caption("Combining Graph Traversal, Live Cypher Execution & Schema-Aware Synthesis for Explainable Cyber Intelligence")

# Render message history
for msg in st.session_state.messages:
    with st.chat_message(msg["role"]):
        st.markdown(msg["content"])
        
        # Render explainability details if present
        details = msg.get("details")
        if details:
            route = details.get("route", "unknown")
            is_fallback = details.get("fallback", False)
            cited_ids = details.get("cited_ids", [])
            query_used = details.get("query_used", "")
            retrieved_nodes = details.get("retrieved_nodes", [])
            raw_context = details.get("raw_context", "")

            with st.expander("🔍 Retrieval Details & Citations", expanded=False):
                if is_fallback:
                    st.markdown("<span class='route-badge badge-fallback'>⚠️ Cypher Fallback → Vector Search</span>", unsafe_allow_html=True)
                    if "fallback_reason" in details:
                        st.info(details["fallback_reason"])
                elif route == "cypher":
                    st.markdown("<span class='route-badge badge-cypher'>⚡ Schema-Aware Graph Cypher QA</span>", unsafe_allow_html=True)
                else:
                    st.markdown("<span class='route-badge badge-vector'>🎯 Vector Similarity Retrieval</span>", unsafe_allow_html=True)

                if cited_ids:
                    st.markdown("**Cited Technique IDs:**")
                    tags_html = "".join([f"<span class='tech-tag'>{tid}</span>" for tid in cited_ids])
                    st.markdown(tags_html, unsafe_allow_html=True)

                if route == "cypher" and not is_fallback:
                    st.markdown("**Executed Cypher Query:**")
                    st.code(query_used if query_used else "-- No Cypher generated --", language="cypher")
                    if raw_context:
                        st.markdown("**Retrieved Graph Data (Context passed to LLM):**")
                        st.code(raw_context, language="json")
                else:
                    if retrieved_nodes:
                        st.markdown("**Top Retrieved Techniques:**")
                        for idx, node in enumerate(retrieved_nodes, 1):
                            tech_id = node.get("technique_id", "N/A")
                            name = node.get("name", "N/A")
                            score = node.get("score")
                            score_str = f" (Score: {score})" if score is not None else ""
                            st.markdown(f"- **{tech_id}**: `{name}`{score_str}")
                            with st.container():
                                st.caption(node.get("snippet", ""))

                if details.get("rejected_cypher"):
                    st.error(f"Rejected Query: `{details['rejected_cypher']}`")


# --- Chat Input: ALWAYS Unconditionally Rendered ---

chat_input_val = st.chat_input("Ask about ATT&CK techniques, threat actors, malware, or counts...")

# Determine incoming user query
user_query = None
if chat_input_val:
    user_query = chat_input_val
elif "pending_query" in st.session_state and st.session_state["pending_query"]:
    user_query = st.session_state.pop("pending_query")

# --- Execute Query if Present ---

if user_query:
    st.session_state.messages.append({"role": "user", "content": user_query, "details": None})
    with st.chat_message("user"):
        st.markdown(user_query)

    with st.chat_message("assistant"):
        if config_err or graph is None or vstore is None:
            err_msg = (
                "⚠️ **Cannot process query**: Database connection is currently unavailable.\n\n"
                "Please verify your Neo4j Aura credentials in `.env` and confirm the Aura instance is active."
            )
            st.error(err_msg)
            st.session_state.messages.append({"role": "assistant", "content": err_msg, "details": None})
        else:
            with st.spinner("Executing Graph Query & Synthesizing Schema-Aware Answer..."):
                try:
                    result = run_hybrid_query(
                        query=user_query,
                        graph=graph,
                        vector_store=vstore,
                        config=config,
                        force_route=selected_force_route,
                    )
                    answer_text = result["answer"]
                    st.markdown(answer_text)

                    with st.expander("🔍 Retrieval Details & Citations", expanded=True):
                        route = result.get("route", "unknown")
                        is_fallback = result.get("fallback", False)
                        cited_ids = result.get("cited_ids", [])
                        query_used = result.get("query_used", "")
                        retrieved_nodes = result.get("retrieved_nodes", [])
                        raw_context = result.get("raw_context", "")

                        if is_fallback:
                            st.markdown("<span class='route-badge badge-fallback'>⚠️ Cypher Fallback → Vector Search</span>", unsafe_allow_html=True)
                            if "fallback_reason" in result:
                                st.info(result["fallback_reason"])
                        elif route == "cypher":
                            st.markdown("<span class='route-badge badge-cypher'>⚡ Schema-Aware Graph Cypher QA</span>", unsafe_allow_html=True)
                        else:
                            st.markdown("<span class='route-badge badge-vector'>🎯 Vector Similarity Retrieval</span>", unsafe_allow_html=True)

                        if cited_ids:
                            st.markdown("**Cited Technique IDs:**")
                            tags_html = "".join([f"<span class='tech-tag'>{tid}</span>" for tid in cited_ids])
                            st.markdown(tags_html, unsafe_allow_html=True)

                        if route == "cypher" and not is_fallback:
                            st.markdown("**Executed Cypher Query:**")
                            st.code(query_used if query_used else "-- No Cypher generated --", language="cypher")
                            if raw_context:
                                st.markdown("**Retrieved Graph Data (Context passed to LLM):**")
                                st.code(raw_context, language="json")
                        else:
                            if retrieved_nodes:
                                st.markdown("**Top Retrieved Techniques:**")
                                for node in retrieved_nodes:
                                    tech_id = node.get("technique_id", "N/A")
                                    name = node.get("name", "N/A")
                                    score = node.get("score")
                                    score_str = f" (Score: {score})" if score is not None else ""
                                    st.markdown(f"- **{tech_id}**: `{name}`{score_str}")
                                    st.caption(node.get("snippet", ""))

                    st.session_state.messages.append({
                        "role": "assistant",
                        "content": answer_text,
                        "details": result,
                    })

                except Exception as e:
                    err_text = f"❌ An error occurred while processing your query: `{type(e).__name__}: {e}`"
                    st.error(err_text)
                    st.session_state.messages.append({
                        "role": "assistant",
                        "content": err_text,
                        "details": None,
                    })
    
    # Rerun to cleanly re-render conversation and keep chat input permanently active
    st.rerun()
