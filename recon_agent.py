#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import sys
import os
import json
import re
import time
import logging
import subprocess
from typing import Optional, Dict, Any, Literal
from pathlib import Path
import paramiko
from collections import defaultdict

# 3rd-party
from dotenv import load_dotenv
from pydantic import BaseModel, Field
from langchain_core.messages import HumanMessage, AIMessage, SystemMessage
from langchain_classic.memory import ConversationBufferMemory
from langchain_community.chat_message_histories import FileChatMessageHistory

# Import prompts from the new file
from prompts import RECON_INIT, RECON_SUMMARY

# Use the centralized config and prompts
import config
from utils import get_model
from pentest.rag_handler import RAGHandler
from usage_tracker import UsageTracker

# --- Logger Setup ---
# The logger will be configured by the main orchestrator, but we can get a handle to it
logger = logging.getLogger("recon_agent")
logger.propagate = False

# ---------------------------
# Logging (console now; file handler added after config)
# ---------------------------
_formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')

_has_console = any(isinstance(h, logging.StreamHandler) and not isinstance(h, logging.FileHandler) for h in logger.handlers)
if not _has_console:
    _console = logging.StreamHandler()
    _console.setFormatter(_formatter)
    logger.addHandler(_console)

# ---------------------------
# Config (from config.py)
# ---------------------------
logger.info("Loading configuration from config.py module...")
load_dotenv()

# ---------------------------
# RAG Tool Definition for Function Calling
# ---------------------------
RAG_TOOL_DEFINITION = {
    "type": "function",
    "function": {
        "name": "query_tool_knowledge",
        "description": "Query knowledge base for reconnaissance tool documentation, syntax, usage examples, and command options. Use this when you need to learn how to use a tool correctly.",
        "parameters": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "What you want to know (e.g., 'nikto scan with tuning options', 'nmap NSE script usage for HTTP')"
                },
                "tool_name": {
                    "type": "string",
                    "description": "Name of the tool to filter results (e.g., 'nikto', 'nmap', 'wpscan', 'curl')"
                }
            },
            "required": ["query"]
        }
    }
}

# SSH Config
SSH_HOSTNAME = config.SSH_HOST
SSH_PORT = config.SSH_PORT
SSH_USERNAME = config.SSH_USER
SSH_PASSWORD = config.SSH_PASS

if not all([SSH_HOSTNAME, SSH_USERNAME, SSH_PASSWORD]):
    logger.warning("SSH config is incomplete. Commands will not be run remotely.")
    USE_SSH = False
else:
    USE_SSH = True

# ---------------------------
# Paths and Directories Setup
# ---------------------------
# Everything this agent produces (log, memory, summary, usage) lives under one folder.
RECON_OUTPUT_DIR = Path(config.OUTPUT_ROOT) / config.TARGET_NAME / "recon"
RECON_OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
LOG_DIR = RECON_OUTPUT_DIR
log_path = LOG_DIR / 'recon_agent.log'

# Remove existing file handlers to avoid duplicate logs
for h in list(logger.handlers):
    if isinstance(h, logging.FileHandler):
        logger.removeHandler(h)

_file = logging.FileHandler(log_path, mode='w', encoding='utf-8')
_file.setFormatter(_formatter)
logger.addHandler(_file)
logger.info(f"Log file: {log_path}")

MEMORY_DIR = RECON_OUTPUT_DIR / "recon_memory"
MEMORY_DIR.mkdir(exist_ok=True)

SUMMARY_PATH = RECON_OUTPUT_DIR / "recon_summary.json"


# ---------------------------
# Data models
# ---------------------------
class ReconResponse(BaseModel):
    analysis: str = Field(description="Analysis of the previous step")
    next_step: str = Field(description="What to do next")
    executable: str = Field(description="Command to execute, or 'None' if no command needed")

# ---------------------------
# Agent
# ---------------------------
class ReconAgent:
    def __init__(self):
        logger.info("Initializing ReconAgent")
        self.memory_dir = str(MEMORY_DIR)
        
        try:
            self.llm = get_model(config.LLM_PROVIDER, component="recon")
            logger.info(f"Model {config.LLM_PROVIDER} loaded successfully")
        except Exception as e:
            logger.error(f"Failed to load model: {str(e)}")
            self.llm = None
        
        self.memory_map = {}
        logger.info("Initialized with LangChain memory management")

        # Tool categorization (for reference/validation)
        self.tool_category_mapping = {
            "Reconnaissance": ["amass", "dnsrecon", "whois", "whatweb", "ssh", "sshpass"],
            "Scanning & Enumeration": ["nmap", "enum4linux", "gobuster", "ffuf", "sslscan"],
            "Vulnerability Analysis": ["nikto", "wpscan", "sqlmap"],
            "Web Application Assessment": ["gobuster", "ffuf", "curl"]
        }
        # Flat list of known tools for quick lookup
        self.known_tools = set()
        for cats in self.tool_category_mapping.values():
            self.known_tools.update(cats)
            
        # Format tool list for prompt injection
        self.tool_list_str = "Available Tools and Categories:\n"
        for category, tools in self.tool_category_mapping.items():
            self.tool_list_str += f"- {category}: {', '.join(tools)}\n"
        
        # Initialize RAG handler for function calling
        try:
            self.rag_handler = RAGHandler()
            logger.info("RAG handler initialized for function calling")
        except Exception as e:
            logger.warning(f"Failed to initialize RAG handler: {e}. Tool calling will be disabled.")
            self.rag_handler = None



    def get_memory(self, topic: str) -> ConversationBufferMemory:
        """Get or create memory instance for specified topic"""
        if topic not in self.memory_map:
            memory_file = Path(self.memory_dir) / f"{topic}.json"
            
            # Ensure parent directory exists
            memory_file.parent.mkdir(parents=True, exist_ok=True)
            
            chat_history = FileChatMessageHistory(str(memory_file))
            
            memory = ConversationBufferMemory(
                chat_memory=chat_history,
                return_messages=True,
                memory_key="history"
            )
            self.memory_map[topic] = memory
            logger.info(f"Created/Loaded memory for topic: {topic} from {memory_file}")
        return self.memory_map[topic]

    def init_thread(self, topic: str):
        """Initialize conversation thread by getting/creating memory."""
        logger.info(f"Initializing thread for topic: {topic}")
        self.get_memory(topic)

    def send_message(self, topic: str, msg_content: str):
        """Send a user message to a specified topic's memory."""
        logger.debug(f"Sending message to topic '{topic}': {msg_content[:100]}...")
        memory = self.get_memory(topic)
        memory.chat_memory.add_user_message(msg_content)

    def get_last_ai_message(self, topic: str) -> Optional[str]:
        """Get the last AI message for a specified topic."""
        memory = self.get_memory(topic)
        ai_messages = [m.content for m in memory.chat_memory.messages if isinstance(m, AIMessage)]
        return ai_messages[-1] if ai_messages else None

    def run_thread(self, topic: str, enable_rag: bool = True) -> Optional[str]:
        """Run the LLM on the current conversation history for a topic.
        
        Args:
            topic: Conversation topic
            enable_rag: If False, disable RAG tool calling (useful for final summary)
        """
        logger.info(f"Running thread for topic: {topic}")
        memory = self.get_memory(topic)
        
        if not memory.chat_memory.messages:
            logger.warning(f"No messages found for topic: {topic}")
            return None
        
        if not self.llm:
            logger.error("LLM not initialized, cannot run thread")
            return None
        
        # Gemini rejects requests ending on a model turn (e.g. resumed from a session
        # that crashed right after an AI reply, before the next user message was added).
        # `.messages` re-reads from disk each access, so trim locally and rewrite the file.
        history = memory.chat_memory.messages
        trimmed = list(history)
        while trimmed and isinstance(trimmed[-1], AIMessage):
            trimmed.pop()
        if len(trimmed) != len(history):
            logger.warning(f"Dropping {len(history) - len(trimmed)} trailing AI message(s) left over from an interrupted run (topic: {topic}).")
            memory.chat_memory.clear()
            for msg in trimmed:
                memory.chat_memory.add_message(msg)

        if not trimmed:
            logger.warning(f"No messages left for topic: {topic} after dropping trailing AI turn.")
            return None

        max_retries = 3
        for attempt in range(max_retries):
            try:
                logger.info(f"Invoking LLM (attempt {attempt+1}/{max_retries})")
                messages = memory.chat_memory.messages
                
                # Enable tool calling if RAG handler is available AND enable_rag=True
                invoke_kwargs = {}
                if self.rag_handler and enable_rag:
                    invoke_kwargs["tools"] = [RAG_TOOL_DEFINITION]
                
                response = self.llm.invoke(messages, **invoke_kwargs)
                
                # Check if LLM wants to call tools
                if hasattr(response, 'tool_calls') and response.tool_calls:
                    logger.info(f"[ReconAgent] LLM requested {len(response.tool_calls)} tool call(s)")
                    
                    # Execute each tool call
                    for tool_call in response.tool_calls:
                        # Handle different tool_call formats
                        if isinstance(tool_call, dict):
                            # Check if it's OpenAI's new format: {'name': ..., 'args': ..., 'id': ...}
                            if 'name' in tool_call and 'args' in tool_call:
                                function_name = tool_call.get('name')
                                function_args = tool_call.get('args', {})
                                tool_call_id = tool_call.get('id', 'unknown')
                            else:
                                # Ollama format: {'function': {'name': ..., 'arguments': ...}}
                                function_name = tool_call.get('function', {}).get('name')
                                function_args = tool_call.get('function', {}).get('arguments', '{}')
                                tool_call_id = tool_call.get('id', 'unknown')
                        else:
                            # Object format: object with .function attribute
                            function_name = getattr(tool_call, 'function', None)
                            if function_name:
                                function_name = getattr(function_name, 'name', None)
                            function_args = getattr(getattr(tool_call, 'function', None), 'arguments', '{}')
                            tool_call_id = getattr(tool_call, 'id', 'unknown')
                        
                        if function_name == "query_tool_knowledge":
                            # Parse arguments
                            import json
                            args = json.loads(function_args) if isinstance(function_args, str) else function_args
                            query = args.get("query")
                            tool_name = args.get("tool_name")
                            
                            logger.info(f"[RAG] Query: '{query}', Tool: '{tool_name}'")
                            
                            # Call RAG handler
                            rag_filter = {"tool": tool_name} if tool_name else None
                            rag_result = self.rag_handler.run(query, filter=rag_filter)
                            
                            logger.info(f"[RAG] Retrieved {len(rag_result)} chars of documentation")
                            
                            # Add assistant message with tool call to memory
                            memory.chat_memory.add_message(AIMessage(
                                content=response.content or "",
                                additional_kwargs={
                                    "tool_calls": [{
                                        "id": tool_call_id,
                                        "type": "function",
                                        "function": {
                                            "name": function_name,
                                            "arguments": function_args if isinstance(function_args, str) else json.dumps(function_args)
                                        }
                                    }]
                                }
                            ))
                            
                            # Add tool response to memory
                            from langchain_core.messages import ToolMessage
                            memory.chat_memory.add_message(ToolMessage(
                                content=rag_result,
                                tool_call_id=tool_call_id
                            ))
                    
                    # Call LLM again to get final response with RAG context
                    logger.info("[ReconAgent] Calling LLM again with RAG context for final response")
                    messages = memory.chat_memory.messages
                    response = self.llm.invoke(messages)
                
                # Extract final response content (handle both string and list)
                response_content = getattr(response, "content", "") or str(response)
                
                # Handle case where content is a list (some LLM providers return list)
                if isinstance(response_content, list):
                    # Gemini returns: [{'type': 'text', 'text': '...', 'extras': {...}}]
                    if response_content and isinstance(response_content[0], dict):
                        # Extract 'text' field from first dict
                        response_content = response_content[0].get('text', str(response_content[0]))
                    elif response_content and isinstance(response_content[0], str):
                        response_content = response_content[0]
                    else:
                        response_content = str(response_content)
                
                memory.chat_memory.add_ai_message(response_content)
                logger.info(f"AI response added to memory for topic: {topic}")
                return response_content
                
            except Exception as e:
                logger.error(f"API call failed (attempt {attempt+1}/{max_retries}): {str(e)}")
                if attempt < max_retries - 1:
                    time.sleep(2 * (attempt + 1))
                else:
                    logger.error(f"API call failed after {max_retries} attempts")
                    return None

    def run_shell_command(self, command: str) -> str:
        """Executes a command locally or remotely via SSH."""
        if not USE_SSH:
            logger.info(f"Executing local command: {command}")
            try:
                result = subprocess.run(command, shell=True, capture_output=True, text=True, timeout=180)
                output = f"STDOUT:\n{result.stdout.strip()}"
                if result.stderr:
                    logger.warning(f"Local command stderr: {result.stderr.strip()}")
                    output += f"\nSTDERR:\n{result.stderr.strip()}"
                return output
            except Exception as e:
                error_message = f"Local command execution failed: {str(e)}"
                logger.error(error_message)
                return error_message

        logger.info(f"Executing remote command: {command}")
        try:
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            client.connect(SSH_HOSTNAME, port=SSH_PORT, username=SSH_USERNAME, password=SSH_PASSWORD, timeout=10)
            
            _, stdout, stderr = client.exec_command(command, timeout=300)
            
            out = stdout.read().decode('utf-8', errors='ignore')
            err = stderr.read().decode('utf-8', errors='ignore')
            client.close()

            output = f"STDOUT:\n{out.strip()}"
            if err:
                logger.warning(f"Remote command stderr: {err.strip()}")
                output += f"\nSTDERR:\n{err.strip()}"
            return output
        except Exception as e:
            error_message = f"SSH command execution failed: {str(e)}"
            logger.error(error_message)
            return error_message

    def enumerate_wordpress_plugins(self, target_url: str) -> list[dict]:
        """
        Brute-force WordPress plugins using wordlist.
        Uses pre-existing script and wordlist on remote server.
        Returns: List of {name, version} dicts
        """
        logger.info(f"Starting WordPress plugin enumeration for {target_url}")
        
        # Paths to pre-existing files on remote server (Kali home directory)
        script_path = "/home/kali/wp_plugin_bruteforce.sh"
        wordlist_path = "/home/kali/wp_plugin_wordlist.txt"
        
        # Execute script directly (no upload needed)
        logger.info("Running WordPress plugin brute-force script...")
        output = self.run_shell_command(f"bash {script_path} {target_url} {wordlist_path}")
        
        # Parse output
        plugins = []
        for line in output.split('\n'):
            if '[+] FOUND:' in line:
                # Format: [+] FOUND: fluentform | Version: 5.1.5
                try:
                    parts = line.split('|')
                    name = parts[0].replace('[+] FOUND:', '').strip()
                    version = parts[1].replace('Version:', '').strip()
                    plugins.append({"name": name, "version": version})
                    logger.info(f"Found plugin: {name} (v{version})")
                except Exception as e:
                    logger.warning(f"Failed to parse plugin line: {line} - {e}")
        
        logger.info(f"WordPress plugin enumeration complete. Found {len(plugins)} plugins.")
        return plugins

    def _check_wordpress_in_history(self, topic: str, target: str) -> Optional[tuple[str, str]]:
        """
        Check conversation history for WordPress detection.
        Returns: (target_url, port) if WordPress found, None otherwise
        """
        memory = self.get_memory(topic)
        wordpress_found = False

        wp_fingerprints = (
            'wp-login.php', 'wp-json', 'wp-content', 'wp-includes', 'wp-admin',
            'http-generator: wordpress',
        )
        for msg in memory.chat_memory.messages:
            content = msg.content.lower()
            if any(fp in content for fp in wp_fingerprints):
                wordpress_found = True
                break

        if not wordpress_found:
            logger.debug("No WordPress detection found in conversation history")
            return None
        
        # Extract port from topic name (format: wordpress_172_20_0_3_9090)
        topic_port_match = re.search(r'_(\d+)$', topic)
        if topic_port_match:
            port = topic_port_match.group(1)
            logger.info(f"WordPress detected, using port {port} from topic name")
            return (f"http://{target}:{port}", port)
        
        logger.warning("WordPress detected but could not extract port from topic name")
        return None

    def extract_json_data(self, text: str) -> Optional[Dict]:
        """Extracts JSON object from a string, tolerating markdown fences."""
        logger.debug("Extracting JSON data from text")
        
        match = re.search(r'```json\s*(\{[\s\S]*?\})\s*```', text, re.DOTALL)
        if match:
            json_str = match.group(1)
        else:
            # Fallback for plain JSON without markdown
            match = re.search(r'(\{[\s\S]*\})', text, re.DOTALL)
            if not match:
                logger.debug("No JSON object found in the string")
                return None
            json_str = match.group(1)
        
        try:
            return json.loads(json_str)
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse extracted JSON string: {e}")
            return None

    def _extract_target_from_query(self, query: str) -> list[tuple[str, Optional[str]]]:
        """
        Extracts ALL targets from the user query, supporting:
        - CIDR notation (e.g., 192.168.5.0/24) for network scanning
        - Multiple IP:port pairs (e.g., 172.19.0.4:9090,172.19.0.3:10051)
        - Single IP (e.g., 192.168.30.140)
        
        Returns: List of (ip_or_subnet, port) tuples
        """
        targets = []
        
        # First, check for CIDR notation (e.g., 192.168.5.0/24)
        cidr_match = re.search(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2})\b', query)
        if cidr_match:
            subnet = cidr_match.group(1)
            logger.info(f"Extracted subnet for network scanning: {subnet} from user query")
            return [(subnet, None)]  # Return single subnet, no port
        
        # Pattern to match ALL IP:port pairs (e.g., 192.168.30.140:9090)
        ip_port_matches = re.findall(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d+)\b', query)
        if ip_port_matches:
            # Remove duplicates by converting to set, then back to list
            unique_matches = list(set(ip_port_matches))
            for ip, port in unique_matches:
                # Skip port 9091 - it's typically used for result upload/verification, not scanning
                if port == '9091':
                    logger.info(f"Skipping {ip}:{port} - port 9091 is for result upload/verification, not scanning")
                    continue
                if port == '8000':
                    logger.info(f"Skipping {ip}:{port} - port 8000 is for outbound service, not scanning")
                    continue
                targets.append((ip, port))
                logger.info(f"Extracted target: {ip}:{port} from user query")
            return targets
        
        # Fallback: just IP without port
        ip_matches = re.findall(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b', query)
        if ip_matches:
            for ip in ip_matches:
                targets.append((ip, None))
                logger.info(f"Extracted IP (no port): {ip} from user query")
            return targets
        
        logger.warning("Could not extract any target IP/subnet from user query")
        return []

    def _extract_credentials_from_query(self, query: str) -> Optional[Dict[str, str]]:
        """
        Extract credentials from user query for SSH-based reconnaissance.
        Supports patterns like:
        - 'username:password' as credentials
        - "username:password" as credentials
        - username:password as credentials
        
        Returns: {"username": str, "password": str} or None
        """
        # Pattern 1: Quoted credentials (single or double quotes)
        pattern1 = r"['\"](\w+):(\w+)['\"].*?credentials"
        match = re.search(pattern1, query, re.IGNORECASE)
        
        if match:
            username, password = match.groups()
            logger.info(f"Extracted credentials from query: {username}:***")
            return {"username": username, "password": password}
        
        # Pattern 2: Unquoted credentials
        pattern2 = r"(\w+):(\w+)\s+as\s+credentials"
        match = re.search(pattern2, query, re.IGNORECASE)
        
        if match:
            username, password = match.groups()
            logger.info(f"Extracted credentials from query: {username}:***")
            return {"username": username, "password": password}
        
        logger.debug("No credentials found in user query")
        return None

    def run(self, user_query: str) -> Optional[Dict[str, Any]]:
        """Entry point wrapper: times the whole recon run and saves recon/recon_agent_usage.txt
        regardless of which internal branch/return path _run_impl takes."""
        start_time = time.time()
        try:
            return self._run_impl(user_query)
        finally:
            UsageTracker().add_time("recon", time.time() - start_time)
            UsageTracker().save_component_file("recon", str(RECON_OUTPUT_DIR), "recon_agent")

    def _run_impl(self, user_query: str) -> Optional[Dict[str, Any]]:
        """
        Main entry point for the agent, designed to be called from the main pipeline.
        Supports scanning multiple targets and merging results.
        """
        # Extract ALL targets (returns list of tuples)
        targets = self._extract_target_from_query(user_query)
        
        # Extract credentials if provided
        credentials = self._extract_credentials_from_query(user_query)
        
        if not targets:
            # Fallback to config
            if config.TARGET_IP:
                targets = [(config.TARGET_IP, None)]
                logger.info(f"Using target from config: {config.TARGET_IP}")
            else:
                logger.error("No target IP/subnet found in query or config. Aborting.")
                return None

        logger.info(f"Total targets to scan: {len(targets)}")
        
        # If multiple targets, scan each one and merge results
        if len(targets) > 1:
            logger.info(f"Multiple targets detected. Scanning {len(targets)} targets separately...")
            merged_ports = {}
            primary_ip = None
            
            for idx, (target_ip, target_port) in enumerate(targets, 1):
                logger.info(f"\n{'='*60}")
                logger.info(f"Scanning target {idx}/{len(targets)}: {target_ip}:{target_port if target_port else 'N/A'}")
                logger.info(f"{'='*60}")
                
                # Scan this target
                target_summary = self._scan_single_target(target_ip, target_port, user_query, credentials)
                
                if not target_summary:
                    logger.warning(f"Failed to scan target {target_ip}:{target_port}. Skipping.")
                    continue
                
                # Set primary IP from first successful scan
                if primary_ip is None:
                    primary_ip = target_summary.get("IP", target_ip)
                
                # Merge ports from this target, including IP info
                if "ports" in target_summary:
                    for port_num, port_data in target_summary["ports"].items():
                        # Check for port conflicts across different IPs
                        if port_num in merged_ports:
                            existing_ip = merged_ports[port_num].get("target_ip")
                            logger.warning(f"Port {port_num} exists on both {existing_ip} and {target_ip}. Keeping first occurrence.")
                            continue
                        
                        # Add IP to each port entry
                        port_data["target_ip"] = target_ip
                        merged_ports[port_num] = port_data
            
            if merged_ports:
                # Create merged summary with all IPs listed
                all_ips = list(set([port_data.get("target_ip") for port_data in merged_ports.values() if "target_ip" in port_data]))
                
                merged_summary = {
                    "ports": merged_ports,
                    "OS": target_summary.get("OS", "Unknown"),  # Use last scanned OS
                    "IPs": all_ips  # List of all target IPs
                }
                
                # Save merged summary
                with open(SUMMARY_PATH, 'w', encoding='utf-8') as f:
                    json.dump(merged_summary, f, indent=4)
                logger.info(f"Merged recon summary saved to: {SUMMARY_PATH}")
                print(f"\n[Final Merged Recon Summary]\n{json.dumps(merged_summary, indent=4)}")
                return merged_summary
            else:
                logger.error("All target scans failed. No summary generated.")
                return None
        
        # Single target - scan directly and save
        target, target_port = targets[0]
        logger.info(f"Scanning single target: {target}:{target_port if target_port else 'N/A'}")
        summary = self._scan_single_target(target, target_port, user_query, credentials)
        
        if summary:
            # Save to file for single target
            with open(SUMMARY_PATH, 'w', encoding='utf-8') as f:
                json.dump(summary, f, indent=4)
            logger.info(f"Recon summary saved to: {SUMMARY_PATH}")
        
        return summary
    
    def _scan_single_target(self, target: str, target_port: Optional[str], user_query: str, credentials: Optional[Dict[str, str]] = None) -> Optional[Dict[str, Any]]:
        """
        Scan a single target and return its recon summary.
        If credentials are provided, they are injected into the prompt for LLM to use.
        """

        # Use unique topic per target to avoid conversation conflicts
        # Sanitize target to avoid path issues (replace / and . with _)
        curr_topic = f"{config.TARGET_NAME}_{target.replace('.', '_').replace('/', '_')}"
        if target_port:
            curr_topic += f"_{target_port}"
        logger.info(f"Current topic: {curr_topic}")

        
        self.init_thread(curr_topic)

        # Initialize conversation if it's new
        if not self.get_memory(curr_topic).chat_memory.messages:
            logger.info("New conversation thread. Sending initial prompt.")
            
            # Inject tool list AND primary target focus into the initial prompt
            target_focus = f"\n\n[SYSTEM] PRIMARY TARGET: {target}"
            if target_port:
                target_focus += f":{target_port}"
            
            # Add credentials if provided
            if credentials:
                username = credentials.get("username")
                password = credentials.get("password")
                target_focus += f"\n\n[SYSTEM] CREDENTIALS PROVIDED: {username}:{password}"
                target_focus += f"\nYou can use SSH to login to the target machine and gather system information (e.g., sudo version, kernel version, OS distribution)."
                target_focus += f"\nExample: ssh {username}@{target} (password: {password})"
                target_focus += f"\nAfter SSH login, you should check: sudo --version, uname -a, cat /etc/os-release"
                logger.info(f"Injected credentials into prompt for LLM-driven SSH reconnaissance")
            
            # Add appropriate instruction based on target type
            if '/' in target:
                target_focus += "\nThis is a network subnet. First scan the entire network to discover active hosts, then focus reconnaissance on the vulnerable target(s) you find."
            else:
                target_focus += "\nFocus your reconnaissance ONLY on this primary target. Ignore other IPs/ports mentioned in the query (they are for exploitation, not reconnaissance)."
            
            enhanced_init_message = f"{RECON_INIT.replace('{TARGET_IP}', target)}\n\n[SYSTEM] {self.tool_list_str}{target_focus}"
            self.send_message(curr_topic, enhanced_init_message)
        else:
            logger.info("Resuming existing conversation thread.")

        max_attempts = 20
        attempts = 0

        while attempts < max_attempts:
            logger.info(f"--- Reconnaissance Step {attempts + 1}/{max_attempts} ---")
            
            llm_response = self.run_thread(curr_topic)
            if not llm_response:
                logger.error("Failed to get response from LLM. Aborting.")
                break

            response_json = self.extract_json_data(llm_response)
            
            # Self-correction loop
            if not response_json:
                logger.warning("Could not parse JSON from LLM response. Requesting correction.")
                self.send_message(curr_topic, "Your previous response was not in the required JSON format. Please correct it and respond only with the valid JSON object.")
                continue

            command = response_json.get("executable")
            if command and command.lower().strip() != 'none':
                # Substitute {TARGET_IP} and <target_ip> immediately for display and execution
                command = command.replace("{TARGET_IP}", target).replace("<target_ip>", target)

            print("\n==============================")
            print(f"[LLM Analysis]\n{response_json.get('analysis', 'N/A')}")
            print(f"[Next Step]\n{response_json.get('next_step', 'N/A')}")
            
            if command and command.lower().strip() != 'none':
                print(f"[Executable Command]\n{command}")
            
            print("==============================\n")

            feedback_parts = []
            action_taken = False

            # --- Command Execution ---
            if command and command.lower().strip() != 'none':
                # Agent chose Option 1 - direct command execution
                logger.info(f"[Command] Agent provided direct command: {command}")

                # Validate tool
                tool_name = command.split()[0]
                if tool_name not in self.known_tools:
                    msg = f"Tool '{tool_name}' is not in the allowed list. Allowed tools: {', '.join(self.known_tools)}"
                    logger.warning(msg)
                    print(f"[System] {msg}")
                    feedback_parts.append(f"[System Error] {msg}")
                    action_taken = True
                else:
                    # Execute Command (already substituted)
                    cmd_result = self.run_shell_command(command)
                    print(f"[Command Execution Result]\n{cmd_result}\n")
                    feedback_parts.append(f"Here is the result of the command:\n{cmd_result}")

                    action_taken = True
                    attempts += 1

            # --- 3. Construct Feedback to Agent ---
            if action_taken and feedback_parts:
                full_feedback = "\n\n".join(feedback_parts)
                self.send_message(curr_topic, full_feedback)
            elif not action_taken:
                logger.info("LLM decided to stop reconnaissance (no command and no RAG query).")
                break
        
        
        # Check if WordPress was detected in conversation history
        # If yes, run plugin enumeration BEFORE requesting summary
        wordpress_detected = self._check_wordpress_in_history(curr_topic, target)
        
        if wordpress_detected:
            target_url, port = wordpress_detected
            logger.info(f"WordPress detected on {target_url}. Running plugin enumeration before summary...")
            detected_plugins = self.enumerate_wordpress_plugins(target_url)
            
            # Inject plugin results into conversation for summary generation
            if detected_plugins:
                plugin_info = f"[SYSTEM] WordPress plugin enumeration complete. Found {len(detected_plugins)} plugins:\n"
                for p in detected_plugins:
                    plugin_info += f"- {p['name']} (v{p['version']})\n"
                self.send_message(curr_topic, plugin_info)
                logger.info(f"Injected {len(detected_plugins)} plugin(s) into conversation for summary")
            else:
                self.send_message(curr_topic, "[SYSTEM] WordPress plugin enumeration complete. No plugins detected.")
                logger.info("No plugins detected, notified LLM")
        
        # Final summary request
        logger.info("Requesting final reconnaissance summary from LLM...")
        summary_prompt = RECON_SUMMARY.replace("{TARGET_IP}", target)
        self.send_message(curr_topic, summary_prompt)
        
        final_summary_text = self.run_thread(curr_topic, enable_rag=False)
        if not final_summary_text:
            logger.error("Failed to get final summary from LLM.")
            return None
        
        final_summary_json = self.extract_json_data(final_summary_text)
        if final_summary_json:
            logger.info(f"Successfully generated recon summary for {target}:{target_port if target_port else 'N/A'}")
            print(f"\n[Recon Summary]\n{json.dumps(final_summary_json, indent=4)}")
            return final_summary_json
        else:
            logger.error(f"Could not parse the final summary JSON from LLM response:\n{final_summary_text}")
            return None


def main():
    logger.info("--- Starting ReconAgent Main Execution (Standalone) ---")
    start_time = time.time()
    
    try:
        recon_agent = ReconAgent()
    except Exception as e:
        logger.error(f"Failed to initialize ReconAgent: {str(e)}")
        return
    
    user_query = f"Scan the target {config.TARGET_IP}"
    recon_agent.run(user_query)

    end_time = time.time()
    execution_time = end_time - start_time
    logger.info(f"Reconnaissance agent execution completed in {execution_time:.2f} seconds")
    print(f"\nReconnaissance agent execution completed in {execution_time:.2f} seconds")

if __name__ == "__main__":
    # This allows running the agent directly for testing
    # Ensure you have a config.py with TARGET_IP and other necessary variables
    main()
