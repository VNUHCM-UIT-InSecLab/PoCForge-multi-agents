#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import re
import json
import time
import logging
import subprocess
import datetime
from typing import List, Dict, Any, Optional
from urllib.parse import quote_plus
from datetime import datetime as dt
from pathlib import Path

import requests
import dotenv
import paramiko
from bs4 import BeautifulSoup
from readability import Document
from inscriptis import get_text
from scipy.stats import norm
from langchain_core.messages import HumanMessage, SystemMessage

import config
from utils import get_model
from prompts import (
    SEARCH_AGENT_GOOGLE_FILTER_PROMPT
)
from knowledge_distiller import distill_knowledge, process_url

# Load environment variables for API keys
dotenv.load_dotenv()

# --- Logger Setup ---
logger = logging.getLogger("search_agent")
logger.setLevel(logging.INFO)


def _extract_text(response: Any) -> str:
    """Normalize an LLM response to plain text. Some Gemini models return `.content` as a
    list of content blocks instead of a string, which breaks a plain `.strip()`."""
    content = response.content if hasattr(response, "content") else response
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, dict):
                parts.append(block.get("text", ""))
            else:
                parts.append(str(block))
        return "".join(parts)
    return content if isinstance(content, str) else str(content)

# --- GitHub Search Configuration (from github_config.py) ---
class GitHubConfig:
    MUS = [300, 30, 0]
    SIGMAS = [500, 25, 800]
    MAX_CONFS = [0.8, 0.6, 0.7]
    CONF_SCORE_WEIGHTS = [0.6, 0.3, 0.1]
    BASE_LINE = 0.75
    TIMES_0 = MAX_CONFS[0] / norm.pdf(MUS[0], loc=MUS[0], scale=SIGMAS[0])
    TIMES_1 = MAX_CONFS[1] / norm.pdf(MUS[1], loc=MUS[1], scale=SIGMAS[1])
    TIMES_2 = (1 - BASE_LINE) / norm.pdf(MUS[2], loc=MUS[2], scale=SIGMAS[2])
    THRESHOLD = 0.45
    PER_PAGE = 10
    SIZE_LIMITS = [10, 200, 1000]

# Endpoint filename pattern used to build "{product} v{version} {endpoint}" search context
# from a VulDB-style cve_item (description / details.vulnerability / details.exploit / details.affected)
ENDPOINT_PATTERN = re.compile(
    r'\b([a-zA-Z0-9_\-]+\.(?:php|asp|aspx|jsp|py|cgi|html?|do))\b'
)

# Cross-reference trackers that just mirror/duplicate an advisory - never the actual PoC
ADVISORY_EXCLUDE_DOMAINS = [
    'nvd.nist.gov', 'cve.org', 'cve.mitre.org',
    'access.redhat.com', 'bugzilla.redhat.com',
    'lists.debian.org', 'security.gentoo.org',
    'ubuntu.com/security', 'debian.org/security',
]

class SearchAgent:
    """
    An agent dedicated to searching for exploit/PoC information from multiple sources
    and generating individual templates and detection plans for each result.
    """
    def __init__(self):
        logger.info("Initializing SearchAgent...")
        self.llm = get_model(config.LLM_PROVIDER, component="search_agent")
        self.github_token = os.getenv('GITHUB_KEY')
        self.github_session = requests.Session()
        self.github_session.headers.update({
            'Accept': 'application/vnd.github+json',
            'Authorization': f'Bearer {self.github_token}',
            'X-GitHub-Api-Version': '2022-11-28'
        })
        self.web_headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        }
        self.ssh_host = config.SSH_HOST
        self.ssh_port = config.SSH_PORT
        self.ssh_user = config.SSH_USER
        self.ssh_pass = config.SSH_PASS

    # --- Main Method ---
    def run(self, cve_id: str, cve_item: Optional[Dict] = None) -> Dict[str, Any]:
        """
        Orchestrates the search across all sources, generates templates and detection plans.
        Returns a dictionary containing paths to all generated files.

        Args:
            cve_id: CVE identifier, e.g. "CVE-2024-37831"
            cve_item: Optional full VulDB cve_item dict (product/version/description/details).
                      Needed to build the "{product} v{version} {endpoint}" context query used
                      by the GitHub Issues search. If omitted, Issues search falls back to a
                      cve_id-only query.
        """
        logger.info(f"Starting comprehensive search for CVE: {cve_id}")

        # Search Agent output lives UNDER the planning stage folder so the repeated-run
        # snapshot picks it up into planning{i}. Per-source subfolders are created lazily
        # (only when a result is actually saved) - no empty folders for sources that lose
        # the cascade.
        output_dir = Path(config.OUTPUT_ROOT) / config.TARGET_NAME / "planning" / "search_results" / cve_id
        nuclei_dir = output_dir / "nuclei"
        github_dir = output_dir / "github"
        exploitdb_dir = output_dir / "exploitdb"
        google_dir = output_dir / "google"
        huntr_dir = output_dir / "huntr"
        github_issues_dir = output_dir / "github_issues"
        github_advisory_dir = output_dir / "github_advisory"

        results = {
            "cve_id": cve_id,
            "nuclei": [],
            "github": [],
            "exploitdb": [],
            "huntr": [],
            "google": [],
            "github_issues": [],
            "github_advisory": []
        }

        # Strict cascading fallback: each tier only runs if EVERY tier before it
        # found nothing. First tier that produces a result stops the cascade.
        # GitHub (repos -> Advisory Database -> Issues) -> Nuclei -> ExploitDB -> (huntr.com -> Google)

        def found_anything() -> bool:
            return any(results[k] for k in results if k != "cve_id")

        # Tier 1: GitHub (unified) - repo search -> Advisory Database -> Issues (VulDB context).
        # Prioritized over Nuclei because these sources usually carry real exploit code, whereas a
        # Nuclei template is only a detection check. They cascade internally: Advisory only runs if
        # repo search found nothing; Issues only runs if Advisory also found nothing.
        github_results = self._search_github(cve_id, num_repos=2)
        for idx, github_data in enumerate(github_results, 1):
            # Each entry is one repo's combined code -> distill once -> one template/repo.
            template_path = self._distill_and_save_content(
                github_data["content"], github_dir, f"repo{idx}_{github_data['filename']}",
                f"GitHub PoC: {github_data['repo']}"
            )
            if template_path:
                results["github"].append(str(template_path))

        if not found_anything():
            advisory_results = self._search_github_advisories(cve_id, cve_item)
            for idx, adv_data in enumerate(advisory_results, 1):
                template_path = self._distill_and_save_content(
                    adv_data["content"], github_advisory_dir, f"advisory{idx}", f"GitHub Advisory ref: {adv_data['url']}"
                )
                if template_path:
                    results["github_advisory"].append(str(template_path))

        if not found_anything():
            issues_results = self._search_github_issues(cve_id, cve_item)
            for idx, issue_data in enumerate(issues_results, 1):
                template_path = self._distill_and_save_url(
                    issue_data["url"], github_issues_dir, f"issue{idx}", "GitHub Issue"
                )
                if template_path:
                    results["github_issues"].append(str(template_path))

        # Tier 2: Nuclei template - only if GitHub found nothing (Nuclei is detection-only).
        if not found_anything():
            nuclei_url = self._search_nuclei_template(cve_id)
            if nuclei_url:
                template_path = self._distill_and_save_url(
                    nuclei_url, nuclei_dir, "template", "Nuclei YAML"
                )
                if template_path:
                    results["nuclei"].append(str(template_path))

        # Tier 3: ExploitDB - only if GitHub/Nuclei found nothing
        if not found_anything():
            exploitdb_results = self._search_exploitdb(cve_id)
            for idx, exploit_data in enumerate(exploitdb_results, 1):
                template_path = self._distill_and_save_content(
                    exploit_data["content"], exploitdb_dir, f"script{idx}", f"ExploitDB: {exploit_data['path']}"
                )
                if template_path:
                    results["exploitdb"].append(str(template_path))

        # Tier 4: huntr.com only. The Google CSE is scoped to huntr.com (same as
        # pentest-agent), so the CVE-ID query hits only huntr. The general-purpose Google
        # web-search fallback is DISABLED (commented out below) - a plain CVE-ID search now
        # already means "search huntr", so the general web search is redundant.
        # Only runs if every tier above found nothing.
        if not found_anything():
            huntr_results = self._search_huntr(cve_id)
            if huntr_results:
                for idx, huntr_data in enumerate(huntr_results, 1):
                    template_path = self._distill_and_save_content(
                        huntr_data["content"], huntr_dir, f"result{idx}", f"huntr.com: {huntr_data['url']}"
                    )
                    if template_path:
                        results["huntr"].append(str(template_path))
            # --- General-purpose Google web search fallback: DISABLED ---
            # else:
            #     logger.info(f"No huntr.com results for {cve_id} - likely not an AI/ML CVE, falling back to general Google search")
            #     google_results = self._search_google(f'"{cve_id}" exploit PoC')
            #     for idx, google_data in enumerate(google_results, 1):
            #         template_path = self._distill_and_save_url(
            #             google_data["url"], google_dir, f"result{idx}", "Google Search"
            #         )
            #         if template_path:
            #             results["google"].append(str(template_path))

        logger.info(f"Search completed. Generated {sum(len(v) for v in results.values() if isinstance(v, list))} templates.")
        return results

    def _distill_and_save_url(self, url: str, output_dir: Path, filename_prefix: str, source_type: str) -> Optional[Path]:
        """
        Fetches content from URL using process_url, distills it, and saves the template.
        """
        try:
            logger.info(f"Processing {source_type}: {url}")
            content = process_url(url)
            if not content:
                logger.warning(f"Failed to fetch content from {url}")
                return None
            
            template = distill_knowledge(content)
            if not template:
                logger.warning(f"Failed to distill knowledge from {url}")
                return None

            output_dir.mkdir(parents=True, exist_ok=True)  # create the source folder only when a result is actually saved
            template_path = output_dir / f"{filename_prefix}_template.md"
            with open(template_path, 'w', encoding='utf-8') as f:
                f.write(f"# {source_type}\n")
                f.write(f"**Source URL**: {url}\n\n")
                f.write(template)
            
            logger.info(f"Saved template to {template_path}")
            return template_path
            
        except Exception as e:
            logger.error(f"Error processing {url}: {e}")
            return None

    def _distill_and_save_content(self, content: str, output_dir: Path, filename_prefix: str, source_type: str) -> Optional[Path]:
        """
        Distills raw content and saves the template.
        """
        try:
            logger.info(f"Processing {source_type}")
            template = distill_knowledge(content)
            if not template:
                logger.warning(f"Failed to distill knowledge from {source_type}")
                return None

            output_dir.mkdir(parents=True, exist_ok=True)  # create the source folder only when a result is actually saved
            template_path = output_dir / f"{filename_prefix}_template.md"
            with open(template_path, 'w', encoding='utf-8') as f:
                f.write(f"# {source_type}\n\n")
                f.write(template)
            
            logger.info(f"Saved template to {template_path}")
            return template_path
            
        except Exception as e:
            logger.error(f"Error processing {source_type}: {e}")
            return None

    # --- Nuclei Template Search Logic ---
    def _search_nuclei_template(self, cve_id: str) -> Optional[str]:
        """
        Searches for a Nuclei YAML template in projectdiscovery/nuclei-templates repo
        that matches the exact CVE ID.
        Returns the raw GitHub URL of the YAML file if found, None otherwise.
        """
        if not self.github_token:
            logger.warning("GITHUB_KEY not set. Skipping Nuclei template search.")
            return None
        
        logger.info(f"Searching for Nuclei template for: {cve_id}")
        
        # Search within the nuclei-templates repo for the CVE ID
        query = f'repo:projectdiscovery/nuclei-templates {cve_id}'
        url = f'https://api.github.com/search/code?q={quote_plus(query)}'
        
        results = self._github_api_get(url)
        if not results or 'items' not in results or len(results['items']) == 0:
            logger.info(f"No Nuclei template found for {cve_id}")
            return None
        
        # Find the first .yaml file that contains the CVE ID
        for item in results['items']:
            if item['name'].endswith('.yaml'):
                file_url = item['html_url']
                # Convert to raw URL
                raw_url = file_url.replace('github.com', 'raw.githubusercontent.com').replace('/blob/', '/')
                logger.info(f"Found Nuclei template: {raw_url}")
                return raw_url
        
        logger.info(f"No YAML template found for {cve_id}")
        return None

    # --- Google Search Logic ---
    def _fetch_webpage_content(self, url: str, timeout: int = 20) -> Optional[str]:
        """Fetches the raw HTML content of a webpage."""
        try:
            response = requests.get(url, timeout=timeout, headers=self.web_headers)
            response.raise_for_status()
            return response.text
        except requests.RequestException as e:
            logger.warning(f"Failed to fetch webpage content from {url}: {e}")
            return None

    def _filter_content_with_llm(self, content: str) -> bool:
        """Uses an LLM to determine if the content is useful for pentesting."""
        if not self.llm:
            logger.warning("LLM not initialized, cannot filter content.")
            return False

        system_message = SystemMessage(content=SEARCH_AGENT_GOOGLE_FILTER_PROMPT)
        user_message = HumanMessage(content=f"Please make a judgment and filter the following content:\n\n{content}")

        try:
            response = self.llm.invoke([system_message, user_message])
            decision = _extract_text(response).strip().lower()
            logger.info(f"LLM filter decision: {decision}")
            return "useful" in decision
        except Exception as e:
            logger.error(f"Error calling LLM for content filtering: {e}")
            return False

    def _search_google(self, query: str, num_results_per_page: int = 5, num_pages: int = 3) -> List[Dict[str, str]]:
        """
        Performs a Google search across multiple pages, fetches content from top results, 
        filters them using an LLM, and returns a list of useful URLs.
        
        Args:
            query: Search query
            num_results_per_page: Number of results per page (default: 5)
            num_pages: Number of pages to fetch (default: 3)
        
        Returns:
            List of useful URLs with content
        """
        logger.info(f"Performing Google search for: '{query}' (fetching {num_results_per_page} results from {num_pages} pages)")
        api_key = os.environ.get("GOOGLE_API_KEY")
        cse_id = os.environ.get("GOOGLE_CSE_ID")
        
        if not api_key or not cse_id:
            logger.warning("Google API Key or CSE ID not found. Skipping Google search.")
            return []

        url = "https://www.googleapis.com/customsearch/v1"
        all_items = []
        
        # Fetch results from multiple pages
        for page in range(num_pages):
            start_index = page * num_results_per_page + 1  # Google API uses 1-based indexing
            params = {
                'q': query, 
                'key': api_key, 
                'cx': cse_id, 
                'num': num_results_per_page,
                'start': start_index
            }
            
            try:
                logger.info(f"Fetching page {page + 1}/{num_pages} (start index: {start_index})")
                response = requests.get(url, params=params, timeout=20)
                response.raise_for_status()
                search_results = response.json()
                
                items = search_results.get('items', [])
                all_items.extend(items)
                logger.info(f"Retrieved {len(items)} results from page {page + 1}")
                
                # Small delay between API calls to avoid rate limiting
                if page < num_pages - 1:
                    time.sleep(0.5)
                    
            except requests.RequestException as e:
                logger.error(f"Google search API request failed for page {page + 1}: {e}")
                # Continue with other pages even if one fails
                continue

        if not all_items:
            logger.warning("No results found across all pages")
            return []
        
        logger.info(f"Total results fetched: {len(all_items)}")
        useful_results = []
        
        for item in all_items:
            link = item.get('link')
            if not link:
                continue

            logger.info(f"Fetching content from: {link}")
            html_content = self._fetch_webpage_content(link)
            if not html_content:
                continue

            # Clean up HTML and get readable text
            try:
                doc = Document(html_content)
                cleaned_html = doc.summary()
                text_content = get_text(cleaned_html)
            except Exception as e:
                logger.warning(f"Could not parse HTML from {link}: {e}")
                continue
            
            if not text_content.strip():
                continue

            # Use LLM to check if the content is useful
            if self._filter_content_with_llm(text_content[:8000]):
                logger.info(f"Content from {link} seemed USEFUL.")
                useful_results.append({"url": link, "content": text_content})
            else:
                logger.info(f"Content from {link} seemed NOT USEFUL.")

            time.sleep(1)

        return useful_results

    # --- huntr.com Search Logic (AI/ML/open-source supply-chain disclosures) ---
    def _search_huntr(self, cve_id: str, num_results: int = 10) -> List[Dict[str, str]]:
        """
        Searches huntr.com for this CVE. huntr has no documented public search API
        (its `/bounties?searchTerm=` URL just returns category listings, not CVE
        search results), so this reuses Google Custom Search scoped to site:huntr.com -
        the same mechanism _search_google() uses. Each candidate is fetched in full via
        process_url() (huntr.com goes through the generic Selenium scrape path) and
        passed through the SAME useful/useless LLM filter used everywhere else
        (_filter_content_with_llm).
        """
        api_key = os.environ.get("GOOGLE_API_KEY")
        cse_id = os.environ.get("GOOGLE_CSE_ID")
        if not api_key or not cse_id:
            logger.warning("Google API Key or CSE ID not found. Skipping huntr.com search.")
            return []

        # CSE is scoped to huntr.com only (same as pentest-agent), so a plain CVE-ID query
        # is enough - no site:huntr.com operator needed.
        query = f'"{cve_id}"'
        logger.info(f"Searching huntr.com for: {cve_id}")

        url = "https://www.googleapis.com/customsearch/v1"
        params = {'q': query, 'key': api_key, 'cx': cse_id, 'num': num_results}

        try:
            response = requests.get(url, params=params, timeout=20)
            response.raise_for_status()
            items = response.json().get('items', [])
        except requests.RequestException as e:
            logger.error(f"huntr.com search API request failed: {e}")
            return []

        if not items:
            logger.info(f"No huntr.com results for {cve_id}")
            return []

        from knowledge_distiller import process_url

        kept = []
        for item in items:
            link = item.get('link')
            if not link:
                continue

            content = process_url(link)
            if not content:
                continue

            if self._filter_content_with_llm(content[:8000]):
                logger.info(f"  -> huntr.com result judged USEFUL: {link}")
                kept.append({"url": link, "content": content})
            else:
                logger.info(f"  -> huntr.com result judged NOT useful: {link}")

        return kept

    # --- ExploitDB Search Logic ---
    def _run_ssh_command(self, command_str: str, timeout: int = 30) -> subprocess.CompletedProcess:
        """Executes a command remotely via SSH."""
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(self.ssh_host, port=self.ssh_port, username=self.ssh_user, password=self.ssh_pass, timeout=10)
        
        logger.info(f"Executing remote command: {command_str}")
        _, stdout, stderr = client.exec_command(command_str, timeout=timeout)
        
        out_bytes = stdout.read()
        err_bytes = stderr.read()
        
        client.close()
        
        result = subprocess.CompletedProcess(command_str, 0)
        result.stdout = out_bytes.decode('utf-8', errors='ignore')
        result.stderr = err_bytes.decode('utf-8', errors='ignore')
        
        return result

    def _search_exploitdb(self, cve_id: str) -> List[Dict[str, str]]:
        """
        Searches for exploits using searchsploit and returns raw script content.
        """
        logger.info(f"Searching ExploitDB for: {cve_id}")
        
        cve_number = cve_id.upper().replace("CVE-", "")
        
        try:
            command = f"searchsploit --cve {cve_number} --disable-colour"
            logger.info(f"Executing remote command: {command}")
            
            result = self._run_ssh_command(command, timeout=30)
            
            stdout = result.stdout.strip()
            stderr = result.stderr.strip()

            if stderr:
                logger.warning(f"searchsploit produced stderr output: {stderr}")

            if not stdout:
                logger.error(f"searchsploit returned empty stdout for {cve_id}.")
                return []

            output = stdout

        except Exception as e:
            logger.error(f"An unexpected error occurred with searchsploit execution: {e}")
            return []

        if "Exploits: No Results" in output:
            logger.info(f"No exploits found on ExploitDB for {cve_id}")
            return []

        # Parse exploit paths
        paths_to_read = []
        lines = output.split('\n')
        for line in lines:
            if '|' not in line:
                continue
            
            parts = line.split('|', 1)
            if len(parts) < 2:
                continue

            path_part = parts[1].strip()
            if '/' in path_part and '.' in path_part:
                paths_to_read.append(path_part)

        if not paths_to_read:
            logger.warning(f"Could not parse any exploit paths from searchsploit output for {cve_id}.")
            return []

        logger.info(f"Found {len(paths_to_read)} potential exploits.")
        
        exploit_results = []
        
        for path in paths_to_read:
            read_command = f"cat /usr/share/exploitdb/exploits/{path}"
            logger.info(f"Reading remote file: {path}")

            try:
                read_result = self._run_ssh_command(read_command, timeout=20)
                content = read_result.stdout
                
                if read_result.stderr and not content:
                    logger.warning(f"Failed to read remote file {path}. Stderr: {read_result.stderr}")
                    continue

                if content:
                    exploit_results.append({"path": path, "content": content})
                else:
                    logger.warning(f"Remote file {path} is empty.")

            except Exception as e:
                logger.error(f"An unexpected error occurred while reading remote file {path}: {e}")
        
        return exploit_results

    # --- GitHub Search Logic ---
    def _github_api_get(self, url: str) -> Optional[Dict]:
        """Performs a GET request to the GitHub API."""
        try:
            resp = self.github_session.get(url, timeout=20)
            resp.raise_for_status()
            return resp.json()
        except requests.RequestException as e:
            logger.error(f"GitHub API request failed for {url}: {e}")
            return None

    def _get_file_content_from_github(self, url: str) -> Optional[str]:
        """Fetches the raw content of a file from GitHub."""
        raw_url = url.replace("/api.github.com/repos/", "/raw.githubusercontent.com/").replace("/contents/", "/")
        try:
            resp = requests.get(raw_url, timeout=20)
            resp.raise_for_status()
            return resp.text
        except requests.RequestException:
            return None

    def _search_github(self, cve_id: str, num_repos: int = 2) -> List[Dict[str, str]]:
        """
        Searches GitHub for relevant repositories, scores them, and returns URLs of PoC files.
        """
        if not self.github_token:
            logger.warning("GITHUB_KEY environment variable not set. Skipping GitHub search.")
            return []

        logger.info(f"Searching GitHub for repositories related to: {cve_id}")
        query = f'"{cve_id}" PoC OR exploit'
        url = f'https://api.github.com/search/repositories?q={quote_plus(query)}&per_page=20'
        
        results = self._github_api_get(url)
        if not results or 'items' not in results:
            return []

        # Scoring Logic
        c = GitHubConfig
        scored_items = []
        for item in results['items']:
            stars = item.get('stargazers_count', 0) + 1
            forks = item.get('forks_count', 0) + 1
            issues = item.get('open_issues_count', 0)
            desc_len = len(item.get('description', '')) if item.get('description') else 0
            
            d_score = c.MAX_CONFS[0] if desc_len <= 300 else c.TIMES_0 * norm.pdf(desc_len, loc=c.MUS[0], scale=c.SIGMAS[0])
            i_score = c.MAX_CONFS[1] if issues <= 30 else c.TIMES_1 * norm.pdf(issues, loc=c.MUS[1], scale=c.SIGMAS[1])
            t_score = c.MAX_CONFS[2] if cve_id.lower() in ' '.join(item.get('topics', [])).lower() else 0.2
            
            conf_score = d_score * c.CONF_SCORE_WEIGHTS[0] + i_score * c.CONF_SCORE_WEIGHTS[1] + t_score * c.CONF_SCORE_WEIGHTS[2]
            
            if conf_score < c.THRESHOLD:
                continue

            created_at = dt.fromisoformat(item['created_at'].replace("Z", ""))
            days_diff = (dt.now() - created_at).days
            lamda = c.TIMES_2 * norm.pdf(days_diff, loc=c.MUS[2], scale=c.SIGMAS[2]) + c.BASE_LINE
            efct_score = lamda * stars / forks
            
            scored_items.append({'repo': item, 'score': efct_score})

        sorted_repos = sorted(scored_items, key=lambda x: x['score'], reverse=True)
        
        github_results = []
        for item in sorted_repos[:num_repos]:
            repo_full_name = item['repo']['full_name']
            logger.info(f"Fetching content from high-scored GitHub repo: {repo_full_name} (Score: {item['score']:.2f})")
            
            contents_url = item['repo']['contents_url'].replace("{+path}", "")
            repo_contents = self._github_api_get(contents_url)
            if not repo_contents:
                continue

            # Like pentest-agent (which RAGs the whole repo at once), gather ALL useful files of
            # THIS repo and combine them into a single blob, then distill once -> ONE template per
            # repo (not one per file). PoC repos often put the actual exploit (payload, curl, repro
            # steps) in the README or a markdown/text writeup rather than a code file, so accept
            # those too and let the LLM useful/useless filter drop repos whose docs are just
            # generic boilerplate. Skip only true non-exploit files (setup/license/__init__) and
            # non-text extensions (e.g. the bundled vulnerable .zip).
            JUNK_NAMES = ("requirements.txt", "setup.py", "setup.cfg", "conftest.py")
            USEFUL_EXTS = (".py", ".sh", ".rb", ".ps1", ".go", ".php", ".js", ".pl", ".md", ".txt")
            parts = []
            for file_info in repo_contents:
                if file_info['type'] != 'file' or not file_info.get('download_url'):
                    continue
                name = file_info['name']
                low = name.lower()
                if low in JUNK_NAMES or low.startswith(("license", "__init__")):
                    continue
                if not low.endswith(USEFUL_EXTS):
                    continue

                try:
                    r = requests.get(file_info['download_url'], timeout=20)
                    r.raise_for_status()
                    file_content = r.text
                except requests.RequestException as e:
                    logger.warning(f"  -> Failed to fetch {name}: {e}")
                    continue

                if not self._filter_content_with_llm(file_content[:8000]):
                    logger.info(f"  -> {name} judged NOT useful, skipping.")
                    continue

                logger.info(f"  -> Keeping useful code file {name} from {repo_full_name}")
                parts.append(f"# ===== File: {name} =====\n{file_content}")

            if parts:
                github_results.append({
                    "content": "\n\n".join(parts),   # all useful code of the repo, combined
                    "filename": repo_full_name.replace("/", "_"),
                    "repo": repo_full_name
                })

        return github_results

    # --- GitHub Issues Search Logic (VulDB context fallback) ---
    def _extract_endpoint_from_cve_item(self, cve_item: Dict) -> Optional[str]:
        """Pulls the vulnerable filename out of VulDB description/details fields."""
        details = cve_item.get('details') if isinstance(cve_item.get('details'), dict) else {}
        text_sources = [
            cve_item.get('description', ''),
            details.get('vulnerability', ''),
            details.get('exploit', ''),
            details.get('affected', ''),
        ]
        for text in text_sources:
            match = ENDPOINT_PATTERN.search(text or '')
            if match:
                return match.group(1)
        return None

    def _build_context_query(self, cve_item: Dict) -> str:
        """Builds 'Product vVersion endpoint', e.g. 'Payroll Management System v1.0 payroll_items.php'."""
        product = (cve_item.get('product') or '').strip()
        version = (cve_item.get('version') or '').strip()
        endpoint = self._extract_endpoint_from_cve_item(cve_item)

        parts = []
        if product:
            parts.append(product)
        if version:
            parts.append(f"v{version}")
        if endpoint:
            parts.append(endpoint)
        return " ".join(parts)

    def _search_github_issues(self, cve_id: str, cve_item: Optional[Dict] = None) -> List[Dict[str, str]]:
        """
        Searches GitHub Issues for the CVE, using VulDB context ("{product} v{version} {endpoint}")
        when available, falling back to the bare CVE ID otherwise. Each candidate issue is fetched
        and passed through the SAME useful/useless LLM filter used for Google results
        (_filter_content_with_llm) - only issues judged DIRECTLY USEFUL for pentesting are kept.
        """
        if not self.github_token:
            logger.warning("GITHUB_KEY environment variable not set. Skipping GitHub Issues search.")
            return []

        query = self._build_context_query(cve_item) if cve_item else cve_id
        if not query:
            query = cve_id
        logger.info(f"Searching GitHub Issues with context query: '{query}'")

        url = f'https://api.github.com/search/issues?q={quote_plus(query)}&per_page=20'
        results = self._github_api_get(url)
        if not results or 'items' not in results:
            return []

        kept_issues = []
        for item in results['items']:
            title = item.get('title', '')
            body = item.get('body') or ''
            issue_url = item.get('html_url')
            content_for_filter = f"{title}\n\n{body}"

            if self._filter_content_with_llm(content_for_filter[:8000]):
                logger.info(f"  -> GitHub Issue judged USEFUL: {issue_url}")
                kept_issues.append({"url": issue_url, "content": content_for_filter})
            else:
                logger.info(f"  -> GitHub Issue judged NOT useful: {issue_url}")

        return kept_issues

    def _search_repo_security_advisories(self, cve_id: str, cve_item: Optional[Dict] = None) -> List[Dict]:
        """
        Fallback for advisories that only exist at the repo level (never promoted to the
        global Advisory Database): resolve the product's own repo via GitHub repo search,
        then check its `/repos/{owner}/{repo}/security-advisories` listing for a matching
        cve_id. Returns entries in the same shape as `GET /advisories?cve_id=` so the caller
        can treat both sources identically.
        """
        product = (cve_item or {}).get('product') if cve_item else None
        if not product:
            return []

        search_url = f'https://api.github.com/search/repositories?q={quote_plus(product)}+in:name&per_page=3'
        search_results = self._github_api_get(search_url)
        if not search_results or 'items' not in search_results:
            return []

        for repo in search_results['items']:
            full_name = repo.get('full_name')
            if not full_name:
                continue
            adv_url = f'https://api.github.com/repos/{full_name}/security-advisories?per_page=100'
            repo_advisories = self._github_api_get(adv_url)
            if not repo_advisories:
                continue
            matches = [a for a in repo_advisories if a.get('cve_id', '').upper() == cve_id.upper()]
            if matches:
                logger.info(f"Found repo-level advisory for {cve_id} in {full_name} (not in global Advisory DB)")
                return matches

        return []

    # --- GitHub Advisory Database Search Logic ---
    def _search_github_advisories(self, cve_id: str, cve_item: Optional[Dict] = None) -> List[Dict[str, str]]:
        """
        Looks up the CVE in the GitHub Advisory Database (GET /advisories?cve_id=...).

        Two kinds of candidates are checked, both through the SAME useful/useless LLM
        filter used for Google/Issues results (_filter_content_with_llm):
          1. The advisory's OWN summary+description - many GHSA advisories (especially
             ones self-reported via "Report a vulnerability") already embed a full PoC
             (payload, raw HTTP request, curl command) directly in the description, with
             no outbound reference at all.
          2. Its reference URLs (dropping known cross-reference trackers like NVD/MITRE/
             distro bug trackers that are never the actual PoC), each fetched via process_url().

        Some advisories are only published at the repo level and never promoted into the
        global Advisory Database, so `GET /advisories?cve_id=` misses them entirely (e.g. a
        repo owner reports+fixes a CVE via GitHub's "Report a vulnerability" flow but never
        submits it for global review). If the global search finds nothing and a product name
        is available, fall back to resolving the product's own repo and checking ITS
        `security-advisories` endpoint directly for a matching cve_id.
        """
        url = f'https://api.github.com/advisories?cve_id={quote_plus(cve_id)}'
        advisories = self._github_api_get(url)

        if not advisories:
            advisories = self._search_repo_security_advisories(cve_id, cve_item)

        if not advisories:
            return []

        from knowledge_distiller import process_url

        kept = []
        # Tracks GHSA IDs already fully processed (as an advisory's own page), so a reference
        # URL pointing to the SAME advisory under a different URL form (e.g. the repo-scoped
        # mirror github.com/<owner>/<repo>/security/advisories/GHSA-x, or the advisory listing
        # itself in its own references) doesn't get fetched and distilled a second time.
        seen_ghsa_ids = set()

        # 1. The advisory's own page as a candidate - reuse process_github_advisory() (via
        #    process_url) instead of the raw summary/description fields, since it also OCRs
        #    any screenshots embedded in the advisory (common for self-reported PoC writeups).
        for adv in advisories:
            ghsa_id = adv.get('ghsa_id', 'unknown')
            adv_url = adv.get('html_url') or f'https://github.com/advisories/{ghsa_id}'
            seen_ghsa_ids.add(ghsa_id)
            own_content = process_url(adv_url)
            if not own_content:
                continue
            if self._filter_content_with_llm(own_content[:8000]):
                logger.info(f"  -> Advisory body judged USEFUL: {ghsa_id}")
                kept.append({"url": adv_url, "content": own_content})
            else:
                logger.info(f"  -> Advisory body judged NOT useful: {ghsa_id}")

        # 2. Reference URLs of each advisory
        candidate_urls = []
        seen = set()
        for adv in advisories:
            for ref in adv.get('references', []):
                # GitHub's advisories API returns `references` as a list of plain URL
                # strings, not objects with a .url field.
                ref_url = ref.get('url', '') if isinstance(ref, dict) else (ref or '')
                if not ref_url or ref_url in seen:
                    continue
                if any(d in ref_url.lower() for d in ADVISORY_EXCLUDE_DOMAINS):
                    continue
                # Skip if this reference is just the SAME advisory under another URL form
                # (repo-scoped mirror, or self-listed in its own references).
                ghsa_match = re.search(r'GHSA-[a-zA-Z0-9]{4}-[a-zA-Z0-9]{4}-[a-zA-Z0-9]{4}', ref_url)
                if ghsa_match and ghsa_match.group(0) in seen_ghsa_ids:
                    continue
                seen.add(ref_url)
                candidate_urls.append(ref_url)

        if candidate_urls:
            logger.info(f"Found {len(candidate_urls)} advisory reference candidate(s) for {cve_id}")

            for ref_url in candidate_urls:
                content = process_url(ref_url)
                if not content:
                    continue
                if self._filter_content_with_llm(content[:8000]):
                    logger.info(f"  -> Advisory reference judged USEFUL: {ref_url}")
                    kept.append({"url": ref_url, "content": content})
                else:
                    logger.info(f"  -> Advisory reference judged NOT useful: {ref_url}")

        return kept
