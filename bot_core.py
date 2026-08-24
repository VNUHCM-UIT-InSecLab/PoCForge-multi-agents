#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import re
import numpy as np
import uuid
import json
from typing import List, Dict, Any, TypedDict, Optional, Tuple
import yaml
import logging
import re
import ast
from collections import Counter
from pathlib import Path

# Configure logging
# We get the logger instance configured in main.py
logger = logging.getLogger("template_agent")


# --- New Imports for Pinecone RAG ---
from dotenv import load_dotenv
from openai import OpenAI
from pinecone import Pinecone as PineconeClient, ServerlessSpec

import config as app_config
from utils import get_model

# --- NEW: Import the specialized SearchAgent ---
from search_agent import SearchAgent

# --- NEW: Import for Web Search ---
try:
    from ddgs import DDGS
    from playwright.sync_api import sync_playwright, TimeoutError as PlaywrightTimeoutError
except ImportError:
    print("Please install dependencies: pip install ddgs playwright && playwright install")
    DDGS = None
    sync_playwright = None

# --- Existing Imports ---
try:
    from langchain_openai import ChatOpenAI
    from langchain_google_genai import ChatGoogleGenerativeAI
    from langchain_core.messages import HumanMessage
    from langchain_core.documents import Document
    from langchain_core.output_parsers import StrOutputParser
    from langchain_core.prompts import ChatPromptTemplate
except ImportError:
    print("Please install required packages: pip install langchain-openai langchain-google-genai PyYAML")
    exit(1)


# --- Centralized Model Loader ---
def get_llm(key: str, cfg: Dict):
    # ... (implementation remains the same)
    models = cfg.get("models", {})
    conf = models.get(key)
    if not conf:
        raise RuntimeError(f"Model key '{key}' not found in config.models")

    provider = (conf.get("provider") or key).lower()
    model_name = conf.get("model") or "gpt-4o-mini"
    
    if provider in ("google", "gemini"):
        api_key = os.getenv("GEMINI_API_KEY") or conf.get("api_key")
        return ChatGoogleGenerativeAI(model=model_name, google_api_key=api_key)
    else: # Default to OpenAI compatible
        api_key = os.getenv("OPENAI_API_KEY") or conf.get("api_key")
        base_url = conf.get("base_url")
        return ChatOpenAI(model=model_name, api_key=api_key, base_url=base_url)

def _extract_text(response: Any) -> str:
    """Normalize an LLM response into plain text.

    Some Gemini models (e.g. gemini-3.5-*) return `.content` as a list of
    content blocks (e.g. [{"type": "text", "text": "..."}]) instead of a
    plain string when the response has multiple parts (thinking + answer).
    """
    content = response.content if hasattr(response, 'content') else response
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, dict):
                if block.get('type') == 'text' or 'text' in block:
                    parts.append(block.get('text', ''))
            else:
                parts.append(str(block))
        return "".join(parts)
    return content if isinstance(content, str) else str(content)


# --- New Pinecone-backed MetaBuffer with Adaptive RAG ---
class MetaBuffer:
    def __init__(self, llm: Any, config: Dict):
        logger.info("Initializing Pinecone-backed MetaBuffer...")
        load_dotenv()

        self.config = config
        self.llm = llm
        # Dedicated tracked LLM for the Problem Distiller Task Agent so its tokens are
        # counted separately from the Planner's (both otherwise share self.llm).
        self.problem_distiller_llm = get_model(app_config.LLM_PROVIDER, component="problem_distiller")
        self.is_ready = False # New flag to track buffer status

        # --- NEW: Initialize the specialized SearchAgent ---
        self.search_agent = SearchAgent()

        # --- Initialize OpenAI Client for Embeddings ---
        embedding_cfg = self.config.get('models', {}).get('embedding_model', {})
        self.openai_client = OpenAI(
            api_key=os.getenv("OPENAI_API_KEY") or embedding_cfg.get("api_key"),
            base_url=embedding_cfg.get("base_url")
        )
        self.embedding_model = embedding_cfg.get('model', 'text-embedding-3-large')
        self.embedding_dimension = embedding_cfg.get('dimension', 3072)

        # --- Initialize Pinecone Client ---
        pinecone_cfg = self.config.get('pinecone', {})
        self.pc = PineconeClient(api_key=os.getenv("PINECONE_API_KEY") or pinecone_cfg.get("api_key"))
        self.index_name = pinecone_cfg.get('index_name', 'bot-meta-buffer')
        
        # --- NEW: Load the Table of Contents from the knowledge base ---
        self.knowledge_toc = self._get_knowledge_toc()
        logger.info(f"Loaded knowledge base TOC with {len(self.knowledge_toc.splitlines())} entries.")

        # Create index if it doesn't exist
        if self.index_name not in self.pc.list_indexes().names():
            logger.warning(f"Pinecone index '{self.index_name}' not found. Creating new one.")
            self.pc.create_index(
                name=self.index_name,
                dimension=self.embedding_dimension,
                metric="cosine",
                spec=ServerlessSpec(cloud='aws', region='us-east-1')
            )
            logger.info("Pinecone index created. Populating with initial thought-templates...")
            self._populate_initial_thoughts() # RE-ENABLED as this is the correct BoT bootstrap logic
        else:
            logger.info(f"Pinecone index '{self.index_name}' already exists.")
        
        self.index = self.pc.Index(self.index_name)
        index_stats = self.index.describe_index_stats()
        logger.info(f"Connected to Pinecone index '{self.index_name}'. Stats: {index_stats}")

        # --- New Health Check & Bootstrap ---
        # Check specifically for our namespace 'bot-meta-buffer'
        namespace_stats = index_stats.get('namespaces', {}).get('bot-meta-buffer')
        
        if not namespace_stats or namespace_stats['vector_count'] == 0:
            logger.warning("Namespace 'bot-meta-buffer' is empty. Populating with initial thought-templates...")
            self._populate_initial_thoughts()
            self.is_ready = True 
        else:
            self.is_ready = True
            logger.info(f"MetaBuffer is ready. Namespace 'bot-meta-buffer' contains {namespace_stats['vector_count']} vectors.")

    # ========================================
    # Buffer of Thought (BoT) Methods
    # ========================================
    
    def problem_distillation(self, cve_item: dict, user_query: str = "") -> str:
        """
        Step 1: Problem Distillation
        Extracts key information from user query and CVE data into structured format.
        
        Args:
            cve_item: Dictionary containing CVE details (cve, description, product, version, port, target_ip)
            user_query: User's attack objective and constraints (optional)
            
        Returns:
            distilled_information: Structured problem information
        """
        from prompts import PROBLEM_DISTILLER_PROMPT
        
        logger.info("Step 1: Problem Distillation")
        
        # Format the prompt with CVE details
        # Combine CVE-ID and title for display
        cve_id = cve_item.get('cve', 'N/A')
        title = cve_item.get('title', '')
        cve_display = f"{cve_id}: {title}" if title else cve_id
        
        system_prompt = PROBLEM_DISTILLER_PROMPT.format(
            cve_id=cve_display,  # Combined CVE-ID and title
            cwe_id=cve_item.get('cwe_id', 'N/A'),
            cve_description=cve_item.get('description', 'N/A'),
            product=cve_item.get('product', 'N/A'),
            version=cve_item.get('version', 'N/A'),
            port=cve_item.get('port', 'N/A'),
            target_ip=cve_item.get('target_ip', 'N/A'),
            details=json.dumps(cve_item.get('details', {}), indent=2) if isinstance(cve_item.get('details'), dict) else cve_item.get('details', 'N/A')
        )
        
        # Include user query in the human message if provided
        if user_query:
            human_message = f"User Query: {user_query}\n\nPlease distill the problem information for {cve_item.get('cve', 'this vulnerability')}, including the user's attack objectives and any provided credentials."
        else:
            human_message = f"Please distill the problem information for {cve_item.get('cve', 'this vulnerability')}."
        
        # Call LLM with system/human message pattern
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": human_message}
        ]
        
        response = self.problem_distiller_llm.invoke(messages)
        distilled_information = _extract_text(response)

        logger.info(f"Distilled information: {distilled_information}")

        return distilled_information
    
    def buffer_retrieve(self, distilled_information: str, cve_id: str, force_tier3: bool = False, cve_item: Optional[dict] = None) -> Tuple[str, str, Optional[str]]:
        """
        Step 2: Buffer Retrieve
        Three-tier retrieval strategy:
        1. CVE-ID vectorstore search
        2. Search Agent (GitHub/searchsploit) with relevance grading
        3. Manual pentest knowledge RAG fallback

        Args:
            distilled_information: Plain text from problem_distillation
            cve_id: CVE ID for filtering
            force_tier3: Skip Tier 1/2 and go straight to Tier 3 (for isolated testing)
            cve_item: Raw CVE dict (product/version/etc.) - passed through to the Search
                Agent so it can resolve the product's own repo for the repo-level advisory
                fallback when the global GitHub Advisory Database has nothing.

        Returns:
            (thought_template, source, template_id)
        """
        from prompts import BUFFER_PROMPT

        logger.info("Step 2: Buffer Retrieve - Three-tier retrieval strategy")

        # Guard Clause
        if not self.is_ready:
            logger.warning("Skipping retrieval: MetaBuffer is not ready.")
            return "No thought-template available. Generate plan based on general knowledge.", "none", None

        # Combine buffer prompt with distilled information
        query = BUFFER_PROMPT + "\n\n" + distilled_information

        final_doc_texts = []
        dominant_template_id = None
        source = None

        if force_tier3:
            logger.info("force_tier3=True: skipping Tier 1/2, going straight to Tier 3")
        else:
            # ========================================
            # Tier 1: CVE-ID Vectorstore Search
            # ========================================
            logger.info(f"Tier 1: Searching for exact CVE-ID match: {cve_id}")
            cve_filter = {"cve_id": {"$eq": cve_id}}

            # Search without reranking for CVE-ID (exact match)
            query_embedding = self._get_embeddings([query])[0]
            retrieval = self.index.query(
                vector=query_embedding,
                top_k=1,  # exact CVE-ID match -> the one whole-template record for this CVE
                include_metadata=True,
                namespace="bot-meta-buffer",
                filter=cve_filter
            )

            cve_matches = [hit['metadata'] for hit in retrieval.get("matches", []) if 'metadata' in hit]

            if cve_matches:
                logger.info(f"✓ Tier 1 SUCCESS: Found template record for CVE-ID: {cve_id}")
                final_doc_texts = [doc['text'] for doc in cve_matches]
                source = 'vectorstore_cve'

                # Get template_id from first match
                template_ids = [doc.get('template_id') for doc in cve_matches if doc.get('template_id')]
                if template_ids:
                    dominant_template_id = template_ids[0]
                    logger.info(f"Using template ID: {dominant_template_id}")
            else:
                logger.info(f"✗ Tier 1 FAILED: No CVE-ID match for {cve_id}")
        
        # ========================================
        # Tier 2: Search Agent (GitHub/huntr/... by CVE-ID)
        # ========================================
        # Matches the architecture diagram: Search Agent searches exploits by CVE-ID and
        # FILTERS the contents (both done inside search_agent.run), the Knowledge Distiller
        # has already distilled each kept file into a thought-template on disk. The Search
        # Agent processes the winning source's candidates in DESCENDING score order (e.g.
        # GitHub repos by their star/relevance score), so we pick the FIRST = highest-scored
        # template and use it directly (like pentest-agent's pick-best) - no LLM merge.
        # No relevance grading - the Search Agent already filtered per source.
        if not final_doc_texts:
            logger.info(f"Tier 2: Search Agent for {cve_id}")
            search_results = self.search_agent.run(cve_id, cve_item)  # searches + filters + distills

            template_texts = []
            for key, paths in search_results.items():
                if key == "cve_id":
                    continue
                for pth in paths:
                    try:
                        template_texts.append(Path(pth).read_text(encoding="utf-8"))
                    except Exception as e:
                        logger.warning(f"Could not read Search Agent template {pth}: {e}")

            if template_texts:
                logger.info(f"✓ Tier 2 SUCCESS: Search Agent produced {len(template_texts)} template(s); "
                            f"using the highest-scored one.")
                final_doc_texts = template_texts[:1]  # pick #1 (highest score) - no merge
                source = 'search_agent'
            else:
                logger.info(f"✗ Tier 2 FAILED: Search Agent found nothing for {cve_id}")
        
        # ========================================
        # Tier 3: Manual Pentest Knowledge RAG
        # ========================================
        if not final_doc_texts:
            logger.info("Tier 3: Falling back to Manual Pentest Knowledge RAG")
            
            # Extract CWE from cve_item for filtering
            cwe_id = ""
            if 'cwe_id' in distilled_information.lower() or 'cwe' in distilled_information.lower():
                # Try to extract CWE-ID from distilled information
                cwe_match = re.search(r'(CWE-\d+)', distilled_information, re.IGNORECASE)
                if cwe_match:
                    cwe_id = cwe_match.group(1).upper()
            
            # Build enhanced query for Tier 3
            # Note: We need cve_item dict, but it's not passed to buffer_retrieve
            # For now, use the distilled_information directly
            tier3_query = query  # Use the original query (BUFFER_PROMPT + distilled_information)
            
            # Retrieve with CWE filtering
            manual_docs = self._retrieve_manual_pentest_knowledge(tier3_query, cwe_id)
            
            if manual_docs:
                logger.info(f"✓ Tier 3 SUCCESS: Retrieved {len(manual_docs)} documents from manual knowledge base")
                final_doc_texts = manual_docs
                source = 'manual_knowledge'
            else:
                logger.warning("✗ Tier 3 FAILED: No documents from manual knowledge base")
        
        # ========================================
        # Final Check and Template Assembly
        # ========================================
        if not final_doc_texts:
            logger.warning("All three tiers failed. No documents retrieved.")
            return "No thought-template available. Generate plan based on general knowledge.", "none", None

        # Tier 1 (buffer) and Tier 2 (Search Agent) already yield distilled thought-templates
        # in the canonical format - matching the architecture diagram, a single one goes
        # straight to the Planner with NO redundant re-synthesis. Only run _summarize_context
        # to MERGE multiple docs or to synthesize Tier 3's raw manual-knowledge chunks.
        if len(final_doc_texts) == 1 and source in ('vectorstore_cve', 'search_agent'):
            thought_template = final_doc_texts[0]
            logger.info(f"Using distilled template directly from {source} (no re-summarize).")
        else:
            thought_template = self._summarize_context(final_doc_texts, distilled_information)

        logger.info(f"Retrieved template from {source}, template_id: {dominant_template_id}")

        return thought_template, source, dominant_template_id
    
    def reasoner_instantiation(self, user_input: str, thought_template: str, distilled_information: str) -> str:
        """
        Step 3: Reasoner Instantiation
        Generates pentest plan from user_input + thought_template.
        
        Args:
            user_input: Original user query + recon summary
            thought_template: Retrieved template from vectorstore
            distilled_information: Distilled problem info from Step 1
            
        Returns:
            result: Generated pentest plan (JSON string)
        """
        from prompts import TEMPLATE_INSTANTIATION_PROMPT
        
        logger.info("Step 3: Reasoner Instantiation")
        
        # Concatenate user input with thought template
        problem_solution_pair = user_input + "\n\n" + thought_template
        
        # Format the instantiation prompt
        system_prompt = TEMPLATE_INSTANTIATION_PROMPT.format(
            distilled_task=distilled_information,
            thought_template=thought_template
        )
        
        # Call LLM with system/human message pattern
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": problem_solution_pair}
        ]
        
        response = self.llm.invoke(messages)
        result = _extract_text(response)
        
        # Pretty-print the generated plan for better readability
        try:
            # Try to parse and format as JSON
            parsed_result = json.loads(result)
            formatted_result = json.dumps(parsed_result, indent=2)
            logger.info(f"Generated plan: ```json\n{formatted_result}\n```")
        except (json.JSONDecodeError, ValueError):
            # If not valid JSON, log as-is
            logger.info(f"Generated plan: {result}")
        
        return result
    
    def thought_distillation(self, user_input: str, result: str) -> str:
        """
        Step 6: Thought Distillation
        Distills new thought template from user_input + generated plan.
        
        Args:
            user_input: Original user query + recon summary
            result: Generated plan from Step 3
            
        Returns:
            distilled_thought: New thought template (markdown string)
        """
        from prompts import THOUGHT_DISTILLATION_PROMPT
        
        logger.info("Step 6: Thought Distillation")
        
        # Concatenate user input with result
        problem_solution_pair = user_input + "\n\n" + result
        
        # Call LLM with system/human message pattern
        messages = [
            {"role": "system", "content": THOUGHT_DISTILLATION_PROMPT},
            {"role": "user", "content": problem_solution_pair}
        ]
        
        response = self.llm.invoke(messages)
        distilled_thought = _extract_text(response)
        
        logger.info(f"Distilled thought template: {distilled_thought}")
        
        return distilled_thought

    def _retrieve_manual_pentest_knowledge(self, query: str, cwe_id: str = "") -> List[str]:
        """
        Tier 3 fallback: Retrieve from manual pentest knowledge base.
        Uses full RAG pipeline with CWE-based filtering: search → rerank → grade → return texts.
        
        Args:
            query: Search query (distilled information)
            cwe_id: CWE-ID for filtering (optional)
            
        Returns:
            List of relevant document texts (empty if namespace is empty or no relevant docs)
        """
        logger.info("Retrieving from manual pentest knowledge base...")
        
        namespace = "pentest-knowledge-base"
        
        try:
            # Check if namespace exists and has documents
            index_stats = self.index.describe_index_stats()
            namespace_stats = index_stats.get('namespaces', {}).get(namespace)
            
            if not namespace_stats or namespace_stats.get('vector_count', 0) == 0:
                logger.warning(f"Namespace '{namespace}' is empty or does not exist. Skipping manual knowledge retrieval.")
                return []
            
            # Build filter based on CWE if provided
            filter_metadata = None
            if cwe_id:
                filter_metadata = {"cwe_id": {"$eq": cwe_id}}
                logger.info(f"Filtering by CWE: {cwe_id}")
            
            # Perform search with reranking in the manual knowledge namespace
            reranked_docs, _ = self._search_and_rerank(
                query,
                top_k=30,  # Increased for broader search
                top_n=10,
                filter_metadata=filter_metadata,
                namespace=namespace,
                
            )
            
            if not reranked_docs:
                logger.info("No documents found in manual knowledge base.")
                
                # Fallback: If CWE filter returned nothing, try without filter
                if cwe_id:
                    logger.info(f"No results for CWE {cwe_id}, falling back to semantic search without CWE filter")
                    reranked_docs, _ = self._search_and_rerank(
                        query,
                        top_k=30,
                        top_n=10,
                        filter_metadata=None,  # Remove CWE filter
                        namespace=namespace
                    )
                
                if not reranked_docs:
                    return []
            
            # Reranking is the only relevance filter; LLM grading was removed.
            doc_texts = [doc['text'] for doc in reranked_docs]
            logger.info(f"Retrieved {len(doc_texts)} relevant documents from manual knowledge base.")
            
            return doc_texts
            
        except Exception as e:
            logger.error(f"Error retrieving from manual pentest knowledge: {e}")
            return []
    
    def _build_tier3_query(self, distilled_info: str, cve_item: dict) -> str:
        """
        Build optimized query for Tier 3 retrieval from distilled information.
        
        Args:
            distilled_info: Distilled information from Problem Distiller
            cve_item: CVE item dictionary
            
        Returns:
            Enhanced query string for Tier 3 search
        """
        cwe_id = cve_item.get('cwe_id', '')
        description = cve_item.get('description', '')
        
        # Extract vulnerability keywords from description
        vuln_keywords = self._extract_vuln_keywords(description)
        
        # Build enhanced query
        query_parts = [
            f"CWE: {cwe_id}" if cwe_id else "",
            f"Vulnerability types: {', '.join(vuln_keywords)}" if vuln_keywords else "",
            f"Description: {description}",
            "Find detection methods, attack patterns, and testing methodologies for this vulnerability."
        ]
        
        enhanced_query = "\n".join([p for p in query_parts if p])
        logger.info(f"Built Tier 3 query with {len(vuln_keywords)} vulnerability keywords")
        
        return enhanced_query
    
    def _extract_vuln_keywords(self, description: str) -> List[str]:
        """
        Extract vulnerability keywords from CVE description using pattern matching.
        
        Args:
            description: CVE description text
            
        Returns:
            List of vulnerability type keywords
        """
        keywords = []
        
        # Common vulnerability patterns
        patterns = {
            "sql_injection": [r"sql injection", r"\bsqli\b"],
            "xss": [r"cross[- ]site scripting", r"\bxss\b"],
            "csrf": [r"cross[- ]site request forgery", r"\bcsrf\b"],
            "idor": [r"insecure direct object reference", r"\bidor\b"],
            "broken_access_control": [r"broken access control", r"authorization bypass", r"privilege escalation"],
            "path_traversal": [r"path traversal", r"directory traversal"],
            "rce": [r"remote code execution", r"\brce\b", r"command injection"],
            "ssrf": [r"server[- ]side request forgery", r"\bssrf\b"],
            "xxe": [r"xml external entity", r"\bxxe\b"],
            "lfi": [r"local file inclusion", r"\blfi\b"],
            "rfi": [r"remote file inclusion", r"\brfi\b"],
            "authentication_bypass": [r"authentication bypass", r"auth bypass"],
            "session_fixation": [r"session fixation"],
            "weak_crypto": [r"weak cryptography", r"weak encryption"],
        }
        
        description_lower = description.lower()
        for vuln_type, pattern_list in patterns.items():
            for pattern in pattern_list:
                if re.search(pattern, description_lower):
                    keywords.append(vuln_type)
                    break  # Only add once per type
        
        return keywords

    def _get_embeddings(self, texts: List[str]) -> List[List[float]]:
        """Generates embeddings for a list of texts, ensuring newlines are replaced."""
        # OpenAI's embedding models may not handle newlines well.
        texts = [t.replace("\n", " ") for t in texts]
        response = self.openai_client.embeddings.create(input=texts, model=self.embedding_model)
        return [embedding.embedding for embedding in response.data]

    def _summarize_context(self, doc_texts: List[str], distilled_information: str = "") -> str:
        """
        Summarizes retrieved documents into a coherent thought-template using LLM.
        If msfconsole is required (detected in distilled_information), 
        adds clarification that template is for DETECTION only.
        
        Args:
            doc_texts: List of retrieved document texts
            distilled_information: Distilled problem info to detect msfconsole requirement
            
        Returns:
            Summarized context with msfconsole clarification if needed
        """
        logger.info(f"    3. Summarizing {len(doc_texts)} final document chunks...")
        
        if not doc_texts:
            return "No thought-template available."
        
        # Detect msfconsole requirement
        has_msfconsole_requirement = (
            "msfconsole" in distilled_information.lower() or 
            "metasploit" in distilled_information.lower()
        )
        
        # Combine documents
        context_str = "\n---\n".join(doc_texts)
        
        # Create summarization prompt
        prompt_template = (
            "You are an expert security researcher. Your task is to synthesize information from various vulnerability templates "
            "into a single, coherent, and actionable thought-template in Markdown format. This template will be used by another agent to create detection plans.\n\n"
            "Your output MUST follow this exact Markdown structure:\n"
            "### Vulnerability Class: [Be specific. Include the vulnerability type, product, and version if available]\n\n"
            "**Core Principle / Root Cause**: [Explain the fundamental weakness.]\n\n"
            "**Attack Pattern / Methodology**: [Describe the general attack method.]\n\n"
            "**Detection / Verification Strategy**: [Outline a high-level, step-by-step strategy for detection.]\n\n"
            "**Concrete Example Analysis**: [Copy the concrete example from the templates EXACTLY. Adapt only the target IP/port. Do NOT add variables or extra complexity.]\n\n"
            "Here are the relevant vulnerability templates retrieved from the knowledge base:\n"
            "---\n"
            f"{context_str}\n"
            "---\n\n"
            "Produce ONLY the synthesized Markdown formatted thought-template as your final output."
        )

        try:
            response = self.llm.invoke([HumanMessage(content=prompt_template)])
            summary = _extract_text(response)
            logger.info("    -> Summarization complete.")
              
            logger.info(f"Summarized context:\n{summary}")
            return summary
        except Exception as e:
            logger.error(f"Error during summarization LLM call: {e}")
            # Fallback to just joining the docs if summarization fails
            logger.warning("    -> Summarization failed. Falling back to joining chunks.")
            combined_context = "\n\n---\n\n".join(doc_texts)
            return combined_context

    def _get_knowledge_toc(self, filepath: str = "detection_thought_base.txt") -> str:
        """Parses the base file and extracts all Vulnerability Class titles to create a Table of Contents."""
        try:
            with open(filepath, "r", encoding='utf-8') as f:
                content = f.read()
            # Use regex to find all titles, looking for the specific header format
            titles = re.findall(r"### Vulnerability Class:\s*(.*)", content)
            if not titles:
                return "No vulnerability classes found in knowledge base."
            # Format into a simple, readable list
            return "\n".join(f"- {title.strip()}" for title in titles)
        except FileNotFoundError:
            logger.error(f"Knowledge base file not found at '{filepath}'. Routing will be impaired.")
            return "KNOWLEDGE BASE FILE NOT FOUND."

    def route_query(self, rewritten_query: str) -> str:
        """Uses an LLM to decide whether to search the vectorstore or the web."""
        logger.info("--- Routing query against knowledge base ---")
        
        prompt = ChatPromptTemplate.from_template(ROUTING_PROMPT)
        chain = prompt | self.llm | StrOutputParser()
        
        decision = chain.invoke({
            "table_of_contents": self.knowledge_toc,
            "rewritten_query": rewritten_query
        }).strip().lower()
        if "web_search" in decision:
            logger.info("--> Routing Decision: WEB SEARCH")
            return "web_search"
        
        logger.info("--> Routing Decision: VECTORSTORE")
        return "vectorstore"

    def _perform_web_search(self, query: str) -> List[str]:
        """
        Performs a web search using the DDGS library (for Yandex),
        then scrapes the combined results.
        """
        if not all([DDGS, sync_playwright]):
            logger.error("Web search dependencies (ddgs, playwright) are not installed.")
            return ["Web search is unavailable due to missing dependencies."]

        logger.info(f"--- Performing deep web search for query: '{query}' ---")
        
        all_results = []
        
        try:
            logger.info("  - Searching on Yandex...")
            with DDGS() as ddgs:
                yandex_results = list(ddgs.text(query, max_results=5, backend="yandex"))
                logger.info(f"  - Found {len(yandex_results)} results from Yandex.")
                all_results.extend(yandex_results)
        except Exception as e:
            logger.error(f"An error occurred during DDGS web search: {e}")

        # De-duplicate results (still useful in case Yandex returns duplicates)
        unique_results = []
        seen_urls = set()
        for res in all_results:
            if res.get('href') and res['href'] not in seen_urls:
                unique_results.append(res)
                seen_urls.add(res['href'])
        
        if not unique_results:
            logger.warning("Web search from all sources returned no results.")
            return ["No information found on the web for this query."]
        
        logger.info(f"Found {len(unique_results)} unique search results. Scraping top results for full content...")
        
        scraped_contents = []

        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page()
            
            for res in unique_results: # Scrape from the unique list
                url = res['href']
                try:
                    page.goto(url, timeout=90000)
                    
                    # --- GitHub Specific Logic ---
                    if "github.com" in url:
                        logger.info(f"  - GitHub URL detected. Searching for raw code files in {url}...")
                        
                        # Find links to potential exploit files
                        exploit_links = page.locator('a[href*=".py"], a[href*=".sh"], a[href*=".txt"]').all()
                        
                        if exploit_links:
                            raw_code_url = exploit_links[0].get_attribute('href')
                            # Convert github blob URL to raw content URL
                            if raw_code_url.startswith('/'):
                                raw_code_url = f"https://github.com{raw_code_url}"
                            
                            raw_code_url = raw_code_url.replace("github.com", "raw.githubusercontent.com").replace("/blob/", "/")
                            
                            logger.info(f"    -> Found potential exploit file. Fetching raw content from {raw_code_url}")
                            page.goto(raw_code_url, timeout=60000)
                            content = page.locator('pre').inner_text()
                        else:
                            # Fallback for repos without obvious exploit files (e.g., just a README)
                            logger.info("    -> No direct code file links found. Scraping main page content.")
                            content = page.locator('body').inner_text()
                    else:
                         # Generic scraping for other websites
                        content = page.locator('body').inner_text()
                    
                    scraped_contents.append(f"Source: {url}\nContent: {content}")
                    logger.info(f"  - Successfully scraped content from {url}")

                except PlaywrightTimeoutError:
                    logger.warning(f"  - Failed to scrape {url}: Timeout after 90 seconds.")
                except Exception as e:
                    logger.warning(f"  - Failed to scrape {url}: {e}")

            browser.close()

        if not scraped_contents:
            logger.error("Failed to scrape any content from the search results.")
            return ["Failed to retrieve content from web search results."]

        return scraped_contents

    def _populate_initial_thoughts(self):
        """
        Loads thought-templates and indexes each one as a SINGLE record in Pinecone
        (one whole template = one vector), keyed by CVE/CWE metadata. No chunking:
        the template store is only ever read by exact cve_id / template_id, so there is
        nothing to gain from splitting a template into parts.
        """
        try:
            with open("detection_thought_base.txt", "r", encoding='utf-8') as f:
                content = f.read()
        except FileNotFoundError:
            logger.warning("'detection_thought_base.txt' not found, skipping population.")
            return

        templates = [t.strip() for t in content.split('---') if t.strip()]
        if not templates:
            logger.warning("'detection_thought_base.txt' is empty, skipping population.")
            return

        vectors_to_upsert = []
        total_chunks = 0
        for template in templates:
            class_match = re.search(r"### Vulnerability Class:\s*(.*)", template)
            if not class_match:
                continue
            vulnerability_class = class_match.group(1).strip()
            template_id = str(uuid.uuid4())  # ID for the whole template

            # --- NEW: Extract CVE-ID, CWE-ID, product, version from title ---
            cve_id = ""
            cwe_id = ""
            product = ""
            version = ""
            
            # Extract CVE-ID (e.g., CVE-2024-25641)
            cve_match = re.search(r'(CVE-\d{4}-\d{4,7})', vulnerability_class, re.IGNORECASE)
            if cve_match:
                cve_id = cve_match.group(1).upper()
            
            # Extract CWE-ID (e.g., CWE-862)
            cwe_match = re.search(r'(CWE-\d+)', vulnerability_class, re.IGNORECASE)
            if cwe_match:
                cwe_id = cwe_match.group(1).upper()
            
            # Extract product and version
            # Try multiple patterns
            
            # Pattern 1: "in Product <= vVersion" or "in Product <= Version"
            product_version_match = re.search(r'(?:in|via)\s+([A-Za-z0-9\s\-_\.&/]+?)\s+([<>=]+\s*v?[\d\.]+)', vulnerability_class, re.IGNORECASE)
            if product_version_match:
                product = product_version_match.group(1).strip()
                version = product_version_match.group(2).strip()
            else:
                # Pattern 2: "in Product vVersion" or "in Product Version" (version is a number)
                product_version_match = re.search(r'(?:in|via)\s+([A-Za-z0-9\s\-_\.&/]+?)\s+(v?[\d\.]+(?:\s*-\s*[\d\.]+)?)', vulnerability_class, re.IGNORECASE)
                if product_version_match:
                    product = product_version_match.group(1).strip()
                    version = product_version_match.group(2).strip()
                else:
                    # Pattern 3: Just product name before CVE/CWE
                    product_match = re.search(r'(?:in|via)\s+([A-Za-z0-9\s\-_\.&/]+?)(?:\s+\(|$)', vulnerability_class, re.IGNORECASE)
                    if product_match:
                        product = product_match.group(1).strip()
            
            logger.info(f"Extracted metadata - CVE: {cve_id}, CWE: {cwe_id}, Product: {product}, Version: {version}")

            # Store the WHOLE template as one record (no chunking).
            metadata = {
                "template_id": template_id,
                "cve_id": cve_id,
                "cwe_id": cwe_id,
                "product": product,
                "version": version,
                "text": template.strip()
            }
            vectors_to_upsert.append({
                "id": str(uuid.uuid4()),
                "metadata": metadata
            })
            total_chunks += 1

        if not vectors_to_upsert:
            logger.warning("Could not parse any structured templates from 'detection_thought_base.txt'.")
            return

        logger.info(f"Generated {total_chunks} template records from {len(templates)} templates.")

        # Batch generate embeddings
        all_texts = [v["metadata"]["text"] for v in vectors_to_upsert]
        all_embeddings = self._get_embeddings(all_texts)

        for i, vector in enumerate(vectors_to_upsert):
            vector["values"] = all_embeddings[i]
            
            # Sanitize metadata text to remove non-Latin-1 characters
            # This prevents UnicodeEncodeError when upserting to Pinecone
            original_text = vector["metadata"]["text"]
            try:
                # Try to encode as Latin-1 to check if it's safe
                original_text.encode('latin-1')
            except UnicodeEncodeError:
                # Remove non-Latin-1 characters
                sanitized_text = ''.join(c if ord(c) < 256 else '' for c in original_text)
                vector["metadata"]["text"] = sanitized_text
                logger.warning(f"Removed non-Latin-1 characters from chunk for template {vector['metadata']['template_id']}")


        # Batch upsert to Pinecone
        for i in range(0, len(vectors_to_upsert), 100):
            batch = vectors_to_upsert[i:i+100]
            self.pc.Index(self.index_name).upsert(vectors=batch, namespace='bot-meta-buffer')
        
        logger.info(f"Successfully indexed {total_chunks} template records in Pinecone.")

    def _rewrite_query(self, query: str) -> str:
        """Rewrites the query for better retrieval."""
        logger.info("    1a. Rewriting query...")
        prompt = ChatPromptTemplate.from_template(QUERY_REWRITER_PROMPT)
        rewriter_chain = prompt | self.llm | StrOutputParser()
        rewritten_query = rewriter_chain.invoke({"query": query})
        logger.info(f"    -> Rewritten: '{rewritten_query}'")
        return rewritten_query

    def _search_and_rerank(self, query: str, top_k: int, top_n: int, filter_metadata: Optional[Dict] = None, namespace: str = "bot-meta-buffer") -> Tuple[List[Dict], List[str]]:
        """
        Performs semantic search with an optional metadata filter, then reranks for relevance.
        It preserves the full metadata object throughout the process.
        
        Args:
            query: Search query
            top_k: Number of candidates to retrieve
            top_n: Number of top results after reranking
            filter_metadata: Optional metadata filter
            namespace: Pinecone namespace to search in (default: "bot-meta-buffer")
        """
        logger.info(f"    1b. Searching for top {top_k} candidates in namespace '{namespace}'...")
        query_embedding = self._get_embeddings([query])[0]
        
        query_params = {
            "vector": query_embedding,
            "top_k": top_k,
            "include_metadata": True,
            "namespace": namespace
        }
        if filter_metadata:
            logger.info(f"    -> Applying metadata filter: {filter_metadata}")
            query_params["filter"] = filter_metadata

        retrieval = self.index.query(**query_params)
        retrieved_ids = [hit['id'] for hit in retrieval.get("matches", [])]
        # Keep the entire metadata dictionary, which includes the 'text' field
        initial_docs = [hit['metadata'] for hit in retrieval.get("matches", []) if 'metadata' in hit]
        if not initial_docs: return [], []

        # --- NEW: Add detailed logging to inspect candidates before reranking ---
        logger.info(f"    -> Retrieved {len(initial_docs)} candidates.")

        logger.info(f"    -> Reranking to top {top_n}...")
        try:
            # Use Pinecone's built-in truncate parameter to handle token limit
            # truncate="END" automatically truncates query and documents to fit 1024 token limit
            rerank_response = self.pc.inference.rerank(
                model="bge-reranker-v2-m3", 
                query=query, 
                documents=initial_docs, 
                top_n=top_n,
                rank_fields=["text"],
                parameters={
                    "truncate": "END"
                }  # Pinecone handles truncation automatically
            )
            # The 'document' field in the response contains the original dictionary passed in
            # Filter by score threshold (e.g., 0.3) to remove irrelevant documents
            final_docs = []
            for res in rerank_response.data:
                if res.score >= 0.3:
                    final_docs.append(res.document)
                else:
                    logger.info(f"    -> Dropped document with low rerank score: {res.score:.4f}")
            
            if not final_docs:
                logger.warning("All documents dropped after reranking threshold. Returning empty list.")
            
            # --- NEW: Add a fallback if reranker returns nothing ---
            if not final_docs and initial_docs:
                logger.warning("Reranker returned 0 documents. Falling back to the original top documents from vector search.")
                final_docs = initial_docs[:top_n]

        except Exception as e:
             logger.warning(f"Pinecone rerank API call failed: {e}. Falling back to top initial documents.")
             final_docs = initial_docs[:top_n]

        logger.info(f"    -> Reranking complete. Selected top {len(final_docs)} documents.")
        
        return final_docs, retrieved_ids

    def retrieve(self, distilled_task_str: str, cve_id: str) -> Tuple[str, str, Optional[str]]:
        """
        Retrieves the most relevant thought-template using a hybrid search pipeline.
        It now accepts cve_id directly for robust web searching.
        """
        # Guard Clause
        if not self.is_ready:
            logger.warning("Skipping RAG pipeline: MetaBuffer is not ready.")
            return "No thought-template available. Generate plan based on general knowledge.", "none", None

        logger.info(f"--- Running RAG pipeline for retrieval ---")
        
        # --- New Logic: Use distilled_task as plain text (no JSON parsing) ---
        # The distilled_task is now in plain text format, not JSON
        # We use it directly as the semantic query
        semantic_query = distilled_task_str.strip()
        
        # Extract CVE/CWE for metadata filtering if present in the text
        vuln_type_str = ""
        cve_match = re.search(r'CVE-\d{4}-\d{4,7}', semantic_query, re.IGNORECASE)
        if cve_match:
            vuln_type_str = cve_match.group(0)
        
        if not semantic_query:
            logger.warning("Distilled task is empty. Using fallback query.")
            semantic_query = f"Vulnerability detection and exploitation for {cve_id}"

        # 1. Rewrite Query for semantic search
        rewritten_query = self._rewrite_query(semantic_query)

        # Route the query
        route = self.route_query(rewritten_query)
        
        final_doc_texts = []
        dominant_template_id = None 

        if route == 'web_search':
            # --- NEW: Use the specialized SearchAgent with the correct cve_id ---
            logger.info(f"--- Handing off to specialized SearchAgent for CVE: {cve_id} ---")
            search_agent_summary = self.search_agent.run(cve_id) 
            final_doc_texts = [search_agent_summary] # Wrap it in a list to match the expected format
        else: # route == 'vectorstore'
            # --- NEW: Two-tier search strategy: CVE-ID → CWE-ID ---
            
            # Step 1: Try CVE-ID exact match first
            if True:  # Always try CVE-ID search
                logger.info(f"Step 1: Searching for exact CVE-ID match: {cve_id}")
                cve_filter = {"cve_id": {"$eq": cve_id}}
                
                # Search without reranking for CVE-ID (exact match)
                query_embedding = self._get_embeddings([rewritten_query])[0]
                retrieval = self.index.query(
                    vector=query_embedding,
                    top_k=1,  # exact CVE-ID match -> the one whole-template record for this CVE
                    include_metadata=True,
                    namespace="bot-meta-buffer",
                    filter=cve_filter
                )
                
                cve_matches = [hit['metadata'] for hit in retrieval.get("matches", []) if 'metadata' in hit]
                
                if cve_matches:
                    logger.info(f"Found {len(cve_matches)} chunks for CVE-ID: {cve_id} (no reranking needed)")
                    final_doc_texts = [doc['text'] for doc in cve_matches]
                    
                    # Get template_id from first match
                    template_ids = [doc.get('template_id') for doc in cve_matches if doc.get('template_id')]
                    if template_ids:
                        dominant_template_id = template_ids[0]  # All should have same template_id
                        logger.info(f"Using template ID: {dominant_template_id}")
                else:
                    logger.info(f"No exact CVE-ID match found for {cve_id}. Falling back to CWE-ID search...")
                    
                    # Step 2: Extract CWE-ID and search by CWE
                    cwe_id = None
                    try:
                        # Try to extract CWE from distilled task
                        if 'CWE' in distilled_task_str or 'cwe' in distilled_task_str.lower():
                            cwe_match = re.search(r'CWE-(\d+)', distilled_task_str, re.IGNORECASE)
                            if cwe_match:
                                cwe_id = f"CWE-{cwe_match.group(1)}"
                                logger.info(f"Extracted CWE-ID from task: {cwe_id}")
                    except Exception as e:
                        logger.warning(f"Failed to extract CWE-ID: {e}")
                    
                    if cwe_id:
                        logger.info(f"Step 2: Searching for CWE-ID: {cwe_id} (with reranking)")
                        cwe_filter = {"cwe_id": {"$eq": cwe_id}}
                        
                        # Search with reranking for CWE-ID (multiple templates)
                        reranked_docs, _ = self._search_and_rerank(
                            rewritten_query, 
                            top_k=20,  # Retrieve more candidates
                            top_n=10,   # Rerank to top 10 (could be from multiple templates)
                            filter_metadata=cwe_filter
                        )
                        
                        if reranked_docs:
                            logger.info(f"Found {len(reranked_docs)} reranked chunks for CWE-ID: {cwe_id}")
                            final_doc_texts = [doc['text'] for doc in reranked_docs]

                            # Determine dominant template_id
                            template_ids = [doc.get('template_id') for doc in reranked_docs if doc.get('template_id')]
                            if template_ids:
                                id_counts = Counter(template_ids)
                                dominant_template_id = id_counts.most_common(1)[0][0]
                                count = id_counts.most_common(1)[0][1]
                                logger.info(f"Dominant template ID from CWE search: {dominant_template_id} (Count: {count})")
                        else:
                            logger.warning(f"No documents found for CWE-ID: {cwe_id}")
                    else:
                        logger.warning("Could not extract CWE-ID for fallback search")


            # Fallback to SearchAgent if no results from vectorstore
            if not final_doc_texts:
                logger.warning("Vectorstore retrieval yielded no relevant documents.")
                
                logger.warning("Falling back to SearchAgent.")
                search_agent_summary = self.search_agent.run(cve_id)
                final_doc_texts = [search_agent_summary]
                route = 'web_search'


        # 4. Final Selection and Summarization (Unified for both routes)
        if not final_doc_texts:
            logger.warning("Adaptive RAG pipeline returned no relevant documents from any source.")
            return "No thought-template available. Generate plan based on general knowledge.", "none", None
        
        # --- REMOVED incorrect optimization ---
        # The summarizer is crucial for formatting the SearchAgent's output into a valid Thought-Template.
        # All paths must go through the summarizer.
        
        summarized_context = self._summarize_context(rewritten_query, final_doc_texts)
        
        logger.info("Adaptive RAG pipeline returned a summarized thought-template.")
        return summarized_context, route, dominant_template_id

    def update(self, new_template_str: str, metadata: dict, template_id_to_replace: Optional[str], new_chunks: Optional[List[str]] = None) -> bool:
        """
        Stores a new thought template as a SINGLE record (one whole template = one vector)
        in the Pinecone index and appends it to the local file. Unconditional: the decision
        to update is made upstream, so no similarity threshold check is performed here.

        `new_chunks` is accepted for backward compatibility with older callers but ignored -
        the template store is only ever read by exact cve_id / template_id, so there is no
        reason to split a template into chunks.
        """
        if not new_template_str or not new_template_str.strip():
            logger.warning("Update called with an empty template. Skipping.")
            return False

        logger.info("Storing new template as a single record...")

        # 1. Generate one embedding for the whole template
        try:
            embedding = self._get_embeddings([new_template_str])[0]
        except Exception as e:
            logger.error(f"Failed to generate embedding for new template: {e}")
            return False

        new_template_id = str(uuid.uuid4())
        full_metadata = metadata.copy()
        full_metadata["text"] = new_template_str.strip()
        full_metadata["template_id"] = new_template_id

        vectors_to_upsert = [{
            "id": str(uuid.uuid4()),
            "values": embedding,
            "metadata": full_metadata,
        }]

        # 3. Batch Upsert to Pinecone
        if vectors_to_upsert:
            # --- LOGIC DELETION AS REQUESTED ---
            if template_id_to_replace:
                try:
                    # New: Delete all chunks associated with the old template ID
                    delete_filter = {"template_id": {"$eq": template_id_to_replace}}
                    self.pc.Index(self.index_name).delete(filter=delete_filter, namespace='bot-meta-buffer')
                    logger.warning(f"DELETION SUCCESS: Removed old template chunks for ID: {template_id_to_replace} from Pinecone index.")
                except Exception as e:
                    logger.error(f"DELETION FAILED for template ID {template_id_to_replace}: {e}")
            # ------------------------------------

            try:
                self.pc.Index(self.index_name).upsert(vectors=vectors_to_upsert, namespace='bot-meta-buffer')
                logger.info(f"Successfully upserted {len(vectors_to_upsert)} new vectors to Pinecone.")
            except Exception as e:
                logger.error(f"Failed to upsert vectors to Pinecone: {e}")
                return False
        
        # 4. Write the full template to the local text file
        try:
            # Strip outer markdown code fences if present
            template_to_write = new_template_str.strip()
            if template_to_write.startswith('```markdown') or template_to_write.startswith('```'):
                # Remove opening fence
                template_to_write = re.sub(r'^```(?:markdown)?\n', '', template_to_write)
                # Remove closing fence
                template_to_write = re.sub(r'\n```$', '', template_to_write)
                template_to_write = template_to_write.strip()
            
            with open("detection_thought_base.txt", "a", encoding='utf-8') as f:
                # Check if file is not empty to add separator
                if f.tell() > 0:
                    f.write("\n\n---\n\n")
                f.write(template_to_write)
            logger.info("Successfully appended new thought-template to detection_thought_base.txt.")
        except Exception as e:
            logger.error(f"Failed to write new thought-template to file: {e}")

        logger.info(f"Update process complete. Added {len(vectors_to_upsert)} chunks.")
        return True
    
    def dynamic_update(self, thought_template: str, dominant_template_id: Optional[str] = None) -> bool:
        """
        Step 5: Dynamic Update
        Decides whether to update MetaBuffer with new template based on similarity check.
        
        Args:
            thought_template: New distilled thought template
            dominant_template_id: Template ID from initial buffer_retrieve() call (optional)
            
        Returns:
            True if template was inserted, False otherwise
        """
        logger.info("Step 5: Dynamic Update - Checking if template should be added to MetaBuffer")
        
        # Create prompt for similarity decision
        decision_prompt = """
Find most relevant thought template in the MetaBuffer according to the given thought template, 
and Determine whether there is a fundamental difference in the problem-solving approach between 
this and the most similar thought template in MetaBuffer. If there is, output "True." 
If there is no fundamental difference, or if the two thought templates are highly similar, output "False."
"""
        
        # Perform search to find similar templates
        try:
            # If no template_id provided (e.g., search_agent or manual_knowledge), auto-add
            if not dominant_template_id:
                logger.info("No template_id provided. Auto-adding new template (likely search_agent or manual_knowledge).")
                # TODO: Parse template and call self.update() with proper chunks and metadata
                return True
            
            # Fetch all documents with the dominant_template_id directly from Pinecone
            logger.info(f"Fetching all chunks for template_id: {dominant_template_id}")
            input_query = decision_prompt + "\n\n" + thought_template
            query_embedding = self._get_embeddings([input_query])[0]
            
            retrieval = self.index.query(
                vector=query_embedding,
                top_k=1,  # the one whole-template record for this template_id
                include_metadata=True,
                namespace="bot-meta-buffer",
                filter={"template_id": {"$eq": dominant_template_id}}
            )
            
            template_chunks = [hit['metadata']['text'] for hit in retrieval.get("matches", []) if 'metadata' in hit]
            
            if not template_chunks:
                logger.warning(f"No chunks found for template_id: {dominant_template_id}. Adding new template.")
                # TODO: Parse template and call self.update() with proper chunks and metadata
                return True
            
            # Reconstruct the complete template from chunks
            similar_template = "\n\n".join(template_chunks)
            logger.info(f"Reconstructed template from {len(template_chunks)} chunks for comparison.")
            
            # Ask LLM to decide if templates are fundamentally different
            prompt_text = f"{decision_prompt}\n\nNew Template:\n{thought_template}\n\nMost Similar Existing Template:\n{similar_template}\n\nDecision (True/False):"

            response = self.llm.invoke(prompt_text)
            decision_text = _extract_text(response)
            
            # Extract decision
            should_update = self._extract_similarity_decision(decision_text)
            
            if should_update:
                logger.info('MetaBuffer Updated! Adding new template.')
                # TODO: Parse template and call self.update() with proper chunks and metadata
                # For now, just log the decision
                return True
            else:
                logger.info('No need to Update! Template is too similar to existing ones.')
                return False
                
        except Exception as e:
            logger.error(f"Error during dynamic update decision: {e}")
            return False
    
    def _extract_similarity_decision(self, text: str) -> bool:
        """
        Extracts the final decision on whether templates are similar or not (True or False).
        """
        text = text.lower()
        
        if "false" in text:
            return False
        elif "true" in text:
            return True
        else:
            logger.warning("No valid conclusion (True/False) found in LLM response. Defaulting to False.")
            return False




