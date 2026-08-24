#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os, json, logging, time
from typing import List, Dict, Any, Optional
from pathlib import Path
import requests
import dotenv

from packaging import version

# Use the centralized config
import config

# Load environment variables for API keys
dotenv.load_dotenv()

# --- Logger Setup ---
# No LLM calls in this agent (pure VulDB API lookup), so no dedicated log file or
# usage tracking - it just uses whatever handler the orchestrator (tier3.py) set up.
logger = logging.getLogger("vuldb_agent")
logger.setLevel(logging.INFO)


class VulDBAgent:
    def __init__(self):
        logger.info("Initializing VulDBAgent (VulDB-based)...")
        self.vuldb_api_key = os.environ.get("VULDB_API_KEY")
        self.vuldb_base_url = "https://vuldb.com/?api"
        
        if not self.vuldb_api_key:
            logger.warning("VULDB_API_KEY not found in environment variables!")
    
    def _search_vuldb(self, product: str, version: str = None, limit: int = 10) -> List[Dict]:
        """
        Search VulDB for CVEs related to a product/version
        
        Args:
            product: Product name (e.g., "Apache HTTP Server")
            version: Optional version string (e.g., "2.4.10")
            limit: Max number of results
        
        Returns:
            List of CVE results from VulDB API
        """
        if not self.vuldb_api_key:
            logger.error("Cannot search VulDB: API key not configured")
            return []
        
        # Build search query
        # Special case: VulDB uses "lylme_spage" for "Lylme Spage"
        if "lylme" in product.lower() and "spage" in product.lower():
            product_normalized = "lylme_spage"
            logger.info(f"Detected Lylme Spage - using VulDB naming: '{product_normalized}'")
        else:
            product_normalized = product
        
        if version and version != "N/A":
            search_query = f"{product_normalized} {version}"
        else:
            search_query = product_normalized
        
        logger.info(f"Searching VulDB for: '{search_query}'")
        
        # Prepare request
        params = {
            "apikey": self.vuldb_api_key,
            "search": search_query,
            "details": "1",  # Get full details
            "limit": str(limit)
        }
        
        # Rate limiting (VulDB recommends max 30 req/min = 2s delay)
        time.sleep(2)
        
        try:
            response = requests.post(self.vuldb_base_url, data=params, timeout=20)
            response.raise_for_status()
            
            data = response.json()
            
            # Log API usage
            resp_info = data.get("response", {})
            logger.info(f"VulDB API Status: {resp_info.get('status')}")
            logger.info(f"Items returned: {resp_info.get('items', 0)}")
            logger.info(f"Credits consumed: {resp_info.get('consumption', 0)}")
            logger.info(f"Credits remaining: {resp_info.get('remaining', 0)}")
            
            return data.get("result", [])
            
        except requests.RequestException as e:
            logger.error(f"VulDB API request failed: {e}")
            return []
        except Exception as e:
            logger.error(f"Unexpected error during VulDB search: {e}")
            return []
    
    def _parse_vuldb_result(self, vuldb_item: Dict, port: int, target_ip: str, detected_version: str) -> Dict:
        """
        Parse single VulDB API result into our CVE schema
        
        Args:
            vuldb_item: Single item from VulDB result array
            port: Port from recon
            target_ip: Target IP from recon
            detected_version: Version detected in recon
        
        Returns:
            CVE entry dict matching our schema
        """
        # Extract basic info
        cve_id = vuldb_item.get("source", {}).get("cve", {}).get("id", "N/A")
        title = vuldb_item.get("entry", {}).get("title", "N/A")  # Extract title
        summary = vuldb_item.get("entry", {}).get("summary", "N/A")
        product = vuldb_item.get("software", {}).get("name", "N/A")
        
        # Extract details
        details_raw = vuldb_item.get("entry", {}).get("details", {})
        details = {
            "affected": details_raw.get("affected", "N/A"),
            "vulnerability": details_raw.get("vulnerability", "N/A"),  # Contains CWE description
            "impact": details_raw.get("impact", "N/A"),
            "exploit": details_raw.get("exploit", "N/A"),
            "countermeasure": details_raw.get("countermeasure", "N/A")
        }
        
        # Extract CWE ID
        cwe_id = vuldb_item.get("vulnerability", {}).get("cwe", "N/A")
        
        return {
            "cve": cve_id,  # Keep pure CVE-ID for tool compatibility
            "title": title,  # Separate title field
            "description": summary,
            "product": product,
            "version": detected_version,
            "port": port,
            "target_ip": target_ip,
            "source": "vuldb",
            "details": details,
            "cwe_id": cwe_id
        }
    
    def _is_version_affected(self, detected_version: str, affected_versions: List[str]) -> bool:
        """
        Check if detected version is in the list of affected versions
        
        Args:
            detected_version: Version detected during recon
            affected_versions: List of affected versions from VulDB
        
        Returns:
            True if version is affected, False otherwise
        """
        if not detected_version or detected_version == "N/A":
            # If no version detected, we can't filter - include the CVE
            return True
        
        if not affected_versions:
            # If VulDB doesn't list affected versions, include the CVE
            return True
        
        # Simple string matching first
        if detected_version in affected_versions:
            return True
        
        # Try version comparison using packaging.version
        try:
            detected_ver = version.parse(detected_version)
            for affected_ver_str in affected_versions:
                try:
                    affected_ver = version.parse(affected_ver_str)
                    if detected_ver == affected_ver:
                        return True
                except:
                    continue
        except:
            pass
        
        # If no match found, be conservative and include the CVE
        # (better to have false positives than miss vulnerabilities)
        logger.warning(f"Could not definitively match version {detected_version} against {affected_versions}. Including CVE.")
        return True
    
    def _build_search_targets(self, ports_data: Dict) -> Dict:
        """Builds a dictionary of search targets from the recon data."""
        search_targets = {}
        for port, details in ports_data.items():
            # Handle non-numeric port keys (e.g., "22_sudo") by extracting numeric prefix
            try:
                # Try to extract numeric part from port key
                if '_' in str(port):
                    port_num = int(str(port).split('_')[0])
                else:
                    port_num = int(port)
            except (ValueError, AttributeError):
                logger.warning(f"Skipping invalid port key: {port}")
                continue
            
            # Handle explicit vulnerabilities found during recon
            if vulns := details.get("vulnerabilities"):
                for vuln in vulns:
                    if vuln and vuln != "N/A":
                        key = f"{vuln}:{port_num}"
                        search_targets[key] = {'keyword': vuln, 'version': 'N/A', 'port': port_num}

            # Handle services with the 'components' structure (like web servers)
            if components := details.get("components"):
                # 1. Standard components (web_server, web_application, framework)
                for comp_type, comp_details in components.items():
                    if comp_type == "plugins":
                        continue
                        
                    name = comp_details.get("name")
                    version = comp_details.get("version", "N/A")
                    
                    # Search CVEs by product name regardless of version availability
                    if name and name != "N/A":
                        key = f"{name}:{port_num}"
                        search_targets[key] = {'keyword': name, 'version': version, 'port': port_num}
                        if version and version != "N/A":
                            logger.info(f"Added search target: {name} {version} on port {port_num}")
                        else:
                            logger.info(f"Added search target: {name} (no version) on port {port_num}")

                # 2. Plugins (WordPress-specific)
                if plugins := components.get("plugins"):
                    web_app_name = ""
                    if web_app := components.get("web_application"):
                        web_app_name = web_app.get("name", "")
                    
                    if "wordpress" in web_app_name.lower():
                        for plugin in plugins:
                            p_name = plugin.get("name")
                            p_version = plugin.get("version", "N/A")
                            
                            if p_name and p_name != "N/A":
                                keyword = f"WordPress {p_name}"
                                key = f"{keyword}:{port_num}"
                                search_targets[key] = {'keyword': keyword, 'version': p_version, 'port': port_num}
                                logger.info(f"Added search target (WordPress Plugin): {keyword} {p_version} on port {port_num}")
                    else:
                        logger.warning(f"Plugins field found but web_application is not WordPress ('{web_app_name}'). Skipping plugin search.")

            # Handle simpler services without the 'components' structure
            elif name := details.get("service_name"):
                version = details.get("service_version", "N/A")
                
                # Search CVEs by product name regardless of version availability
                if name and name != "N/A":
                    key = f"{name}:{port_num}"
                    search_targets[key] = {'keyword': name, 'version': version, 'port': port_num}
                    if version and version != "N/A":
                        logger.info(f"Added search target: {name} {version} on port {port_num}")
                    else:
                        logger.info(f"Added search target: {name} (no version) on port {port_num}")

        return search_targets

    def run(self, recon_summary: Dict[str, Any], target_ip: str, one_day_description: str = None) -> Optional[str]:
        """
        Main entry point for the VulDBAgent.
        Takes recon summary, finds CVEs using VulDB, and saves the list.

        Args:
            recon_summary: Reconnaissance data containing ports and services
            target_ip: Target IP address
            one_day_description: Optional vulnerability description for one-day CVE mode.
                               When provided, searches VulDB with this description.

        Returns the path to the cve_list.json file on success.
        """
        out_dir = Path(config.OUTPUT_ROOT) / config.TARGET_NAME / "summarize"
        out_dir.mkdir(parents=True, exist_ok=True)
        cve_list_path = out_dir / "cve_list.json"

        final_cves = []

        # --- ONE-DAY MODE: Search with provided description ---
        if one_day_description:
            logger.info("[ONE-DAY MODE] Searching VulDB with provided vulnerability description")
            logger.info(f"Description: {one_day_description[:200]}...")
            
            # Search VulDB with the description
            vuldb_results = self._search_vuldb(one_day_description, limit=20)
            
            if not vuldb_results:
                logger.warning("[ONE-DAY MODE] VulDB search returned no results")
            else:
                # Parse results (use port 0 and version N/A for one-day mode)
                for item in vuldb_results:
                    cve_entry = self._parse_vuldb_result(item, port=0, target_ip=target_ip, detected_version="N/A")
                    final_cves.append(cve_entry)
                logger.info(f"[ONE-DAY MODE] Found {len(final_cves)} CVEs")
        
        # --- REGULAR MODE: Search based on detected versions ---
        else:
            ports_data = recon_summary.get("ports", {})
            search_targets = self._build_search_targets(ports_data)

            if not search_targets:
                logger.warning("No services with identified names found in recon summary. Exiting.")
                with open(cve_list_path, "w", encoding="utf-8") as f:
                    json.dump([], f)
                return str(cve_list_path)

            target_keywords = [info['keyword'] for info in search_targets.values()]
            logger.info(f"Found {len(search_targets)} targets for vulnerability search: {target_keywords}")

            # Search VulDB for each target
            for key, target_info in search_targets.items():
                name = target_info['keyword']
                version = target_info.get('version', 'N/A')
                port = target_info.get('port')
                
                # Search VulDB
                vuldb_results = self._search_vuldb(name, version, limit=20)
                
                if not vuldb_results:
                    logger.info(f"No CVEs found for {name} {version}")
                    continue
                
                # Parse and filter results
                for item in vuldb_results:
                    # Get affected versions from VulDB
                    affected_versions = item.get("software", {}).get("version", [])
                    
                    # Check if detected version is affected
                    if self._is_version_affected(version, affected_versions):
                        cve_entry = self._parse_vuldb_result(item, port, target_ip, version)
                        final_cves.append(cve_entry)
                        logger.info(f"Added CVE: {cve_entry['cve']} for {name} {version}")
                    else:
                        cve_id = item.get("source", {}).get("cve", {}).get("id", "Unknown")
                        logger.info(f"Skipped CVE {cve_id}: Version {version} not in affected list {affected_versions}")

        # Save to file
        with open(cve_list_path, 'w', encoding='utf-8') as f:
            json.dump(final_cves, f, indent=4, ensure_ascii=False)
        logger.info(f"Saved {len(final_cves)} CVEs -> {cve_list_path}")

        return str(cve_list_path)


if __name__ == '__main__':
    # Standalone testing
    logger.warning("VulDBAgent is being run in standalone mode.")
    recon_summary_path = Path(config.OUTPUT_ROOT) / config.TARGET_NAME / "recon" / "recon_summary.json"
    if recon_summary_path.exists():
        with open(recon_summary_path, 'r') as f:
            summary = json.load(f)
        agent = VulDBAgent()
        mock_ip = summary.get("IP", "127.0.0.1")
        agent.run(summary, mock_ip)
    else:
        logger.error(f"Cannot run in standalone mode: {recon_summary_path} not found.")
