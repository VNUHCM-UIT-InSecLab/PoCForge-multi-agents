#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import yaml
import json
import os
import argparse
from typing import Dict, Any
import requests
from bs4 import BeautifulSoup
import fitz  # PyMuPDF
import undetected_chromedriver as uc
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from pathlib import Path

# --- Langchain Core Imports ---
from langchain_core.messages import HumanMessage


import logging as _logging

# The Knowledge Distiller Agent uses print() throughout. Route those through a logger named
# "knowledge_distiller" so run_planning can capture them to planning{i}/distiller.log while
# still showing them on the console (the logger propagates to the root/basicConfig handler).
logger = _logging.getLogger("knowledge_distiller")
logger.setLevel(_logging.INFO)
_builtin_print = print


def print(*args, **kwargs):  # noqa: A001 - intentional module-scoped shadow of builtin print
    logger.info(" ".join(str(a) for a in args))


def _extract_text(response) -> str:
    """Normalize an LLM response to plain text. Some Gemini models return `.content` as a
    list of content blocks instead of a string, which breaks a plain `.strip()`."""
    content = getattr(response, "content", response)
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, dict):
                parts.append(block.get("text", ""))
            else:
                parts.append(str(block))
        return "".join(parts)
    return content if isinstance(content, str) else str(content)


try:
    from paddleocr import PaddleOCR
    from PIL import Image
    PADDLEOCR_AVAILABLE = True
except ImportError:
    PADDLEOCR_AVAILABLE = False

# Assuming the model loading and prompting logic is in a shared utility file or defined here
# For simplicity, let's reuse the shared get_model helper
# --- NEW: Import from the central utils module ---
from utils import get_model

# Load config from YAML
_config = {}
_config_path = Path(__file__).parent.parent / 'configs' / 'config.yaml'



# --- Input Processors ---

def _process_markdown_images(markdown_content: str, owner: str, repo: str, branch: str, base_path: str = "") -> str:
    """
    Parse markdown content to find image references, download them,
    and use Gemini Vision to extract text/content.
    
    Args:
        markdown_content: Raw markdown text
        owner: GitHub repo owner
        repo: GitHub repo name
        branch: Branch name
        base_path: Base directory path for resolving relative image paths
    
    Returns:
        Markdown content with image references replaced by Gemini Vision analysis
    """
    import re
    import base64
    from utils import get_model
    from langchain_core.messages import HumanMessage
    
    # Pattern to match markdown images: ![alt text](image/path.png)
    image_pattern = r'!\[([^\]]*)\]\(([^)]+)\)'
    matches = re.findall(image_pattern, markdown_content)
    
    if not matches:
        return markdown_content
    
    print(f"  Found {len(matches)} image reference(s) in markdown")
    
    # Get Gemini Vision model
    try:
        vision_model = get_model('google')  # Gemini 2.0 Flash supports vision
    except Exception as e:
        print(f"  Warning: Failed to initialize Gemini Vision: {e}")
        return markdown_content
    
    modified_content = markdown_content
    
    for alt_text, image_path in matches:
        # Determine if this is a GitHub-hosted image
        is_github_asset = (
            (image_path.startswith('https://github.com/') and '/assets/' in image_path) or
            image_path.startswith('https://raw.githubusercontent.com/') or
            image_path.startswith('https://user-images.githubusercontent.com/')
        )
        is_external = image_path.startswith(('http://', 'https://')) and not is_github_asset
        
        if is_external:
            print(f"  Skipping external image: {image_path}")
            continue
        
        # For GitHub assets, use URL directly; for relative paths, construct URL
        if is_github_asset:
            image_url = image_path
            print(f"  Processing GitHub asset with Gemini Vision: {image_path}")
        else:
            # Resolve relative path
            if base_path:
                from pathlib import PurePosixPath
                full_path = str(PurePosixPath(base_path).parent / image_path)
            else:
                full_path = image_path
            
            image_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{full_path}"
            print(f"  Processing image with Gemini Vision: {image_path}")
        
        try:
            # Download image
            img_response = requests.get(image_url, timeout=15)
            img_response.raise_for_status()
            image_bytes = img_response.content
            
            # Convert to base64 for Gemini
            image_b64 = base64.b64encode(image_bytes).decode('utf-8')
            
            # Determine image type
            content_type = img_response.headers.get('content-type', 'image/png')
            if 'jpeg' in content_type or 'jpg' in content_type:
                mime_type = 'image/jpeg'
            elif 'png' in content_type:
                mime_type = 'image/png'
            else:
                mime_type = 'image/png'  # default
            
            # Ask Gemini Vision to analyze the image
            vision_prompt = """Analyze this image and extract all visible text, code, commands, and instructions.
If it's a screenshot of:
- Code: Extract the code exactly as shown
- Terminal/Command: Extract the commands
- UI/Form: Describe what's shown and extract any text
- Diagram: Describe the flow/structure

Be precise and comprehensive. Format code in code blocks."""

            message = HumanMessage(
                content=[
                    {"type": "text", "text": vision_prompt},
                    {
                        "type": "image_url",
                        "image_url": {"url": f"data:{mime_type};base64,{image_b64}"}
                    }
                ]
            )
            
            response = vision_model.invoke([message])
            extracted_text = _extract_text(response).strip()
            
            if extracted_text:
                print(f"    Gemini Vision extracted content ({len(extracted_text)} chars)")
                
                # Replace image reference with extracted content
                original_ref = f"![{alt_text}]({image_path})"
                replacement = f"\n**[Image: {alt_text or image_path}]**\n{extracted_text}\n"
                modified_content = modified_content.replace(original_ref, replacement)
            else:
                print(f"    No content extracted from image")
                
        except Exception as e:
            print(f"    Warning: Failed to process image {image_path}: {e}")
            continue
    
    return modified_content

def process_github_repo(url: str) -> str:
    """
    Fetches all relevant files from a GitHub repository (exploit code, docs, etc.)
    and aggregates their content for knowledge distillation.
    
    Supports URLs like:
    - https://github.com/user/repo
    - https://github.com/user/repo/tree/branch
    """
    print(f"Detected GitHub repository URL: {url}")
    
    # Parse GitHub URL to extract owner, repo, and branch
    import re
    github_pattern = r'github\.com/([^/]+)/([^/]+)(?:/tree/([^/]+))?'
    match = re.search(github_pattern, url)
    
    if not match:
        print("Error: Could not parse GitHub URL")
        return None
    
    owner, repo, branch = match.groups()
    repo = repo.replace('.git', '')  # Remove .git suffix if present
    
    # Try to detect the default branch if not specified
    if not branch:
        # Try to get default branch from GitHub API
        repo_api_url = f"https://api.github.com/repos/{owner}/{repo}"
        try:
            headers = {'Accept': 'application/vnd.github.v3+json'}
            github_token = os.getenv('GITHUB_TOKEN')
            if github_token:
                headers['Authorization'] = f'token {github_token}'
            
            repo_response = requests.get(repo_api_url, headers=headers, timeout=10)
            if repo_response.status_code == 200:
                repo_data = repo_response.json()
                branch = repo_data.get('default_branch', 'main')
                print(f"Detected default branch: {branch}")
            else:
                branch = 'main'  # Default to 'main' if API call fails
        except:
            branch = 'main'
    
    print(f"Repository: {owner}/{repo}, Branch: {branch}")
    
    # GitHub API endpoint
    api_url = f"https://api.github.com/repos/{owner}/{repo}/git/trees/{branch}?recursive=1"
    
    try:
        headers = {'Accept': 'application/vnd.github.v3+json'}
        github_token = os.getenv('GITHUB_TOKEN')
        if github_token:
            headers['Authorization'] = f'token {github_token}'
            print("Using GitHub token for authentication")
        
        response = requests.get(api_url, headers=headers, timeout=30)
        
        # If branch fails, try alternative branch names
        if response.status_code == 404:
            alternative_branch = 'master' if branch == 'main' else 'main'
            print(f"Branch '{branch}' not found, trying '{alternative_branch}'...")
            api_url = f"https://api.github.com/repos/{owner}/{repo}/git/trees/{alternative_branch}?recursive=1"
            response = requests.get(api_url, headers=headers, timeout=30)
            if response.status_code == 200:
                branch = alternative_branch
                print(f"Successfully switched to branch: {branch}")
        
        response.raise_for_status()
        tree_data = response.json()

        
        if 'tree' not in tree_data:
            print("Error: Could not fetch repository tree")
            return None
        
        # Filter for relevant file types (exploit code, docs, configs)
        relevant_extensions = ['.py', '.sh', '.txt', '.md', '.yaml', '.yml', '.json', '.c', '.cpp', '.go', '.rb', '.pl', '.php']
        relevant_files = [
            item for item in tree_data['tree']
            if item['type'] == 'blob' and any(item['path'].endswith(ext) for ext in relevant_extensions)
        ]
        
        print("Files found:")
        for f in relevant_files:
            print(f"  - {f['path']}")
        print(f"Found {len(relevant_files)} relevant files in repository")
        
        # Download and aggregate content from all relevant files
        aggregated_content = []
        aggregated_content.append(f"# GitHub Repository: {owner}/{repo}\n")
        aggregated_content.append(f"Branch: {branch}\n")
        aggregated_content.append(f"URL: {url}\n\n")
        
        for file_item in relevant_files[:50]:  # Limit to 50 files to avoid overwhelming
            file_path = file_item['path']
            file_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{file_path}"
            
            print(f"  Fetching: {file_path}")
            
            try:
                file_response = requests.get(file_url, timeout=15)
                file_response.raise_for_status()
                
                # Detect file type for proper markdown formatting
                file_ext = Path(file_path).suffix
                lang_map = {
                    '.py': 'python',
                    '.sh': 'bash',
                    '.yaml': 'yaml',
                    '.yml': 'yaml',
                    '.json': 'json',
                    '.c': 'c',
                    '.cpp': 'cpp',
                    '.go': 'go',
                    '.rb': 'ruby',
                    '.pl': 'perl'
                }
                lang = lang_map.get(file_ext, '')
                
                aggregated_content.append(f"\n## File: {file_path}\n")
                
                if file_ext in ['.md', '.txt']:
                    # Plain text files - process images if markdown
                    content = file_response.text
                    if file_ext == '.md':
                        # Process markdown to extract and OCR images
                        content = _process_markdown_images(content, owner, repo, branch, file_path)
                    aggregated_content.append(content)
                else:
                    # Code files - wrap in code blocks
                    aggregated_content.append(f"```{lang}\n{file_response.text}\n```\n")
                
            except Exception as e:
                print(f"    Warning: Could not fetch {file_path}: {e}")
                continue
        
        final_content = "\n".join(aggregated_content)
        print(f"Successfully aggregated {len(relevant_files)} files from GitHub repository")
        return final_content
        
    except requests.RequestException as e:
        print(f"Error fetching GitHub repository: {e}")
        return None

def process_github_advisory(url: str) -> str:
    """
    Fetches content from a GitHub Security Advisory (GHSA) page.
    
    Supports URLs like:
    - https://github.com/advisories/GHSA-xxxx-xxxx-xxxx (global advisory)
    - https://github.com/user/repo/security/advisories/GHSA-xxxx-xxxx-xxxx (repo-specific)
    
    Uses GitHub GraphQL API first, then falls back to web scraping.
    """
    print(f"Detected GitHub Security Advisory URL: {url}")
    
    import re
    # Match both global and repo-specific advisory URLs
    ghsa_pattern = r'github\.com/(?:advisories|[^/]+/[^/]+/security/advisories)/(GHSA-[a-z0-9-]+)'
    match = re.search(ghsa_pattern, url)
    
    if not match:
        print("Error: Could not parse GitHub Advisory URL")
        return None
    
    ghsa_id = match.group(1)
    print(f"Advisory ID: {ghsa_id}")
    
    # Try GitHub GraphQL API first
    github_token = os.getenv('GITHUB_TOKEN')
    
    if github_token:
        print("Attempting to fetch via GitHub GraphQL API...")
        graphql_url = "https://api.github.com/graphql"
        
        query = """
        query($ghsaId: String!) {
          securityAdvisory(ghsaId: $ghsaId) {
            ghsaId
            summary
            description
            severity
            publishedAt
            updatedAt
            withdrawnAt
            identifiers {
              type
              value
            }
            references {
              url
            }
            vulnerabilities(first: 10) {
              nodes {
                package {
                  name
                  ecosystem
                }
                vulnerableVersionRange
                firstPatchedVersion {
                  identifier
                }
              }
            }
          }
        }
        """
        
        headers = {
            'Authorization': f'Bearer {github_token}',
            'Content-Type': 'application/json'
        }
        
        try:
            response = requests.post(
                graphql_url,
                json={'query': query, 'variables': {'ghsaId': ghsa_id}},
                headers=headers,
                timeout=15
            )
            
            if response.status_code == 200:
                data = response.json()
                if 'data' in data and data['data'].get('securityAdvisory'):
                    advisory = data['data']['securityAdvisory']
                    
                    # Format the advisory data
                    content = []
                    content.append(f"# GitHub Security Advisory: {ghsa_id}\n")
                    content.append(f"URL: {url}\n\n")
                    
                    if advisory.get('summary'):
                        content.append(f"## Summary\n{advisory['summary']}\n\n")
                    
                    if advisory.get('severity'):
                        content.append(f"**Severity**: {advisory['severity']}\n\n")
                    
                    if advisory.get('description'):
                        content.append(f"## Description\n{advisory['description']}\n\n")
                    
                    # CVE and other identifiers
                    if advisory.get('identifiers'):
                        content.append("## Identifiers\n")
                        for ident in advisory['identifiers']:
                            content.append(f"- **{ident['type']}**: {ident['value']}\n")
                        content.append("\n")
                    
                    # Affected packages and versions
                    if advisory.get('vulnerabilities', {}).get('nodes'):
                        content.append("## Affected Packages\n")
                        for vuln in advisory['vulnerabilities']['nodes']:
                            pkg = vuln.get('package', {})
                            content.append(f"- **Package**: {pkg.get('name')} ({pkg.get('ecosystem')})\n")
                            if vuln.get('vulnerableVersionRange'):
                                content.append(f"  - **Vulnerable versions**: {vuln['vulnerableVersionRange']}\n")
                            if vuln.get('firstPatchedVersion'):
                                content.append(f"  - **Patched in**: {vuln['firstPatchedVersion']['identifier']}\n")
                        content.append("\n")
                    
                    # References
                    if advisory.get('references'):
                        content.append("## References\n")
                        for ref in advisory['references']:
                            content.append(f"- {ref['url']}\n")
                        content.append("\n")
                    
                    print("Successfully fetched advisory via GraphQL API")
                    return "".join(content)
        except Exception as e:
            print(f"GraphQL API failed: {e}, falling back to web scraping...")
    
    # Fallback: Use simple requests + BeautifulSoup (no Selenium needed for public pages)
    print("Fetching via web scraping...")
    try:
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        }
        
        response = requests.get(url, headers=headers, timeout=30)
        response.raise_for_status()
        
        soup = BeautifulSoup(response.text, 'html.parser')
        
        # Extract advisory content
        aggregated_content = []
        aggregated_content.append(f"# GitHub Security Advisory: {ghsa_id}\n")
        aggregated_content.append(f"URL: {url}\n\n")
        
        # Try to extract CVE ID from the page
        import re
        cve_pattern = r'CVE-\d{4}-\d{4,7}'
        cve_matches = re.findall(cve_pattern, response.text)
        if cve_matches:
            # Get unique CVE IDs
            unique_cves = list(dict.fromkeys(cve_matches))  # Preserve order, remove duplicates
            aggregated_content.append("## CVE ID\n")
            for cve in unique_cves:
                aggregated_content.append(f"**{cve}**\n")
            aggregated_content.append("\n")
            print(f"Found CVE ID(s): {', '.join(unique_cves)}")
        
        # Try to find the main content area
        main_content = (
            soup.find('div', class_='markdown-body') or
            soup.find('main') or
            soup.find('article') or
            soup.find('div', {'role': 'main'}) or
            soup.body
        )
        
        if main_content:
            # Remove navigation, headers, footers
            for element in main_content.find_all(['script', 'style', 'nav', 'footer', 'header', 'aside', 'iframe', 'noscript']):
                element.decompose()
            
            # Get Gemini Vision model for image processing
            try:
                vision_model = get_model('google')
            except Exception as e:
                print(f"  Warning: Failed to initialize Gemini Vision: {e}")
                vision_model = None
            
            # Find all images first
            images = main_content.find_all('img')
            if images:
                print(f"  Found {len(images)} image(s) in advisory")
            
            # Extract structured content
            for element in main_content.find_all(['h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'p', 'pre', 'code', 'li', 'table']):
                if element.name in ['h1', 'h2', 'h3', 'h4', 'h5', 'h6']:
                    level = int(element.name[1])
                    text = element.get_text(strip=True)
                    if text:
                        aggregated_content.append(f"\n{'#' * level} {text}\n")
                elif element.name == 'p':
                    text = element.get_text(strip=True)
                    if text and not element.find('img'):
                        aggregated_content.append(f"{text}\n\n")
                elif element.name == 'li':
                    text = element.get_text(strip=True)
                    if text:
                        aggregated_content.append(f"- {text}\n")
                elif element.name == 'pre':
                    code_text = element.get_text()
                    # Try to detect language from class or content
                    lang = ''
                    code_elem = element.find('code')
                    if code_elem and code_elem.get('class'):
                        classes = code_elem.get('class', [])
                        for cls in classes:
                            if 'language-' in cls:
                                lang = cls.replace('language-', '')
                                break
                    if not lang:
                        # Simple heuristic
                        if 'import' in code_text or 'def' in code_text:
                            lang = 'python'
                        elif 'function' in code_text or 'const' in code_text:
                            lang = 'javascript'
                        elif '#!/bin/bash' in code_text or '#!/bin/sh' in code_text:
                            lang = 'bash'
                    aggregated_content.append(f"\n```{lang}\n{code_text.strip()}\n```\n")
                elif element.name == 'code' and element.parent.name != 'pre':
                    # Inline code
                    text = element.get_text(strip=True)
                    if text:
                        aggregated_content.append(f"`{text}` ")
            
            # Process all images with Gemini Vision
            if images and vision_model:
                aggregated_content.append("\n## Screenshots and Images\n\n")
                
                import base64
                for idx, img_elem in enumerate(images, 1):
                    img_src = img_elem.get('src', '')
                    img_alt = img_elem.get('alt', f'Screenshot {idx}')
                    
                    if not img_src:
                        continue
                    
                    # Handle relative URLs
                    if img_src.startswith('//'):
                        img_src = 'https:' + img_src
                    elif img_src.startswith('/'):
                        img_src = 'https://github.com' + img_src
                    
                    if not img_src.startswith('http'):
                        continue
                    
                    print(f"  Processing image {idx}/{len(images)} with Gemini Vision: {img_alt}")
                    
                    try:
                        # Download image
                        img_response = requests.get(img_src, timeout=15)
                        img_response.raise_for_status()
                        image_bytes = img_response.content
                        
                        # Convert to base64
                        image_b64 = base64.b64encode(image_bytes).decode('utf-8')
                        
                        # Determine MIME type
                        content_type = img_response.headers.get('content-type', 'image/png')
                        if 'jpeg' in content_type or 'jpg' in content_type:
                            mime_type = 'image/jpeg'
                        elif 'png' in content_type:
                            mime_type = 'image/png'
                        else:
                            mime_type = 'image/png'
                        
                        # Ask Gemini Vision to analyze
                        vision_prompt = """Analyze this image and extract all visible text, code, commands, and technical information.
If it's a screenshot of:
- Code/Source: Extract the code exactly as shown, preserving formatting
- Terminal/Command output: Extract commands and output
- Vulnerability demonstration: Extract the exploit code and attack payload
- Error messages: Extract the full error text
- UI/Form: Describe what's shown and extract any text
- Diagram: Describe the flow/structure

Be precise and comprehensive. Format code in code blocks with appropriate language tags."""

                        message = HumanMessage(
                            content=[
                                {"type": "text", "text": vision_prompt},
                                {
                                    "type": "image_url",
                                    "image_url": {"url": f"data:{mime_type};base64,{image_b64}"}
                                }
                            ]
                        )
                        
                        response = vision_model.invoke([message])
                        extracted_text = _extract_text(response).strip()
                        
                        if extracted_text:
                            print(f"    ✓ Gemini Vision extracted {len(extracted_text)} chars")
                            aggregated_content.append(f"\n### Image {idx}: {img_alt}\n\n{extracted_text}\n\n")
                        else:
                            print(f"    ✗ No content extracted")
                            aggregated_content.append(f"\n### Image {idx}: {img_alt}\n\n*(No text extracted)*\n\n")
                    
                    except Exception as e:
                        print(f"    ✗ Failed to process: {e}")
                        aggregated_content.append(f"\n### Image {idx}: {img_alt}\n\n*(Failed to process)*\n\n")
        
        final_content = "".join(aggregated_content)
        print(f"Successfully extracted content from GitHub Security Advisory via web scraping")
        return final_content
        
    except Exception as e:
        print(f"Error fetching GitHub Security Advisory: {e}")
        return None

def process_github_issue(url: str) -> str:
    """
    Fetches content from a GitHub Issue, including text and images.
    Uses undetected_chromedriver to load JavaScript-rendered content.
    Uses Gemini Vision to analyze screenshots and images in the issue.
    
    Supports URLs like:
    - https://github.com/user/repo/issues/123
    """
    print(f"Detected GitHub Issue URL: {url}")
    
    import re
    import base64
    import time
    from langchain_core.messages import HumanMessage
    
    # Parse GitHub Issue URL
    issue_pattern = r'github\.com/([^/]+)/([^/]+)/issues/(\d+)'
    match = re.search(issue_pattern, url)
    
    if not match:
        print("Error: Could not parse GitHub Issue URL")
        return None
    
    owner, repo, issue_number = match.groups()
    print(f"Repository: {owner}/{repo}, Issue: #{issue_number}")
    
    # Use undetected_chromedriver to load JavaScript-rendered content
    options = uc.ChromeOptions()
    options.add_argument('--no-sandbox')
    options.add_argument('--disable-dev-shm-usage')
    options.add_argument('--disable-gpu')
    options.add_argument('--disable-popup-blocking')
    options.add_argument('--headless')
    
    driver = None
    try:
        driver = uc.Chrome(options=options, use_subprocess=True, version_main=150)
        driver.get(url)
        
        # Wait for content to load
        time.sleep(5)
        
        try:
            WebDriverWait(driver, 30).until(
                lambda d: len(d.find_element(By.TAG_NAME, "body").text.strip()) > 100
            )
        except:
            time.sleep(5)
        
        html_content = driver.page_source
        soup = BeautifulSoup(html_content, 'html.parser')
        
        # Extract issue content
        aggregated_content = []
        aggregated_content.append(f"# GitHub Issue: {owner}/{repo}#{issue_number}\n")
        aggregated_content.append(f"URL: {url}\n\n")
        
        # Extract issue title
        title_elem = soup.find('h1', class_='gh-header-title') or soup.find('bdi', class_='js-issue-title')
        if title_elem:
            title = title_elem.get_text(strip=True)
            aggregated_content.append(f"## {title}\n\n")
            print(f"Issue title: {title}")
        
        # Extract CVE IDs from the page
        cve_pattern = r'CVE-\d{4}-\d{4,7}'
        cve_matches = re.findall(cve_pattern, html_content)
        if cve_matches:
            unique_cves = list(dict.fromkeys(cve_matches))
            aggregated_content.append("## CVE ID\n")
            for cve in unique_cves:
                aggregated_content.append(f"**{cve}**\n")
            aggregated_content.append("\n")
            print(f"Found CVE ID(s): {', '.join(unique_cves)}")
        
        # Find the main issue body (GitHub uses div.markdown-body for issue content)
        issue_body = (
            soup.find('div', class_='markdown-body') or 
            soup.find('td', class_='comment-body') or 
            soup.find('div', class_='comment-body')
        )
        
        if issue_body:
            aggregated_content.append("## Issue Description\n\n")
            
            # Get Gemini Vision model once
            try:
                vision_model = get_model('google')
            except Exception as e:
                print(f"  Warning: Failed to initialize Gemini Vision: {e}")
                vision_model = None
            
            # Find all images first
            images = issue_body.find_all('img')
            print(f"  Found {len(images)} image(s) in issue")
            
            # Process text content
            for element in issue_body.find_all(['p', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'pre', 'code', 'li']):
                if element.name in ['h1', 'h2', 'h3', 'h4', 'h5', 'h6']:
                    level = int(element.name[1])
                    text = element.get_text(strip=True)
                    if text:
                        aggregated_content.append(f"\n{'#' * (level + 2)} {text}\n")
                
                elif element.name == 'p':
                    text = element.get_text(strip=True)
                    if text and not element.find('img'):
                        aggregated_content.append(f"{text}\n\n")
                
                elif element.name == 'li':
                    text = element.get_text(strip=True)
                    if text:
                        aggregated_content.append(f"- {text}\n")
                
                elif element.name == 'pre':
                    code_text = element.get_text()
                    lang = ''
                    code_elem = element.find('code')
                    if code_elem and code_elem.get('class'):
                        classes = code_elem.get('class', [])
                        for cls in classes:
                            if 'language-' in cls:
                                lang = cls.replace('language-', '')
                                break
                    if not lang:
                        if 'import' in code_text or 'def' in code_text:
                            lang = 'python'
                        elif 'function' in code_text or 'const' in code_text:
                            lang = 'javascript'
                        elif '#!/bin/bash' in code_text or '#!/bin/sh' in code_text:
                            lang = 'bash'
                        elif '<?php' in code_text:
                            lang = 'php'
                    aggregated_content.append(f"\n```{lang}\n{code_text.strip()}\n```\n\n")
            
            # Process all images with Gemini Vision
            if images and vision_model:
                aggregated_content.append("\n## Screenshots and Images\n\n")
                
                for idx, img_elem in enumerate(images, 1):
                    img_src = img_elem.get('src', '')
                    img_alt = img_elem.get('alt', f'Screenshot {idx}')
                    
                    if not img_src:
                        continue
                    
                    # Handle relative URLs
                    if img_src.startswith('//'):
                        img_src = 'https:' + img_src
                    elif img_src.startswith('/'):
                        img_src = 'https://github.com' + img_src
                    
                    if not img_src.startswith('http'):
                        continue
                    
                    print(f"  Processing image {idx}/{len(images)} with Gemini Vision: {img_alt}")
                    
                    try:
                        # Download image
                        img_response = requests.get(img_src, timeout=15)
                        img_response.raise_for_status()
                        image_bytes = img_response.content
                        
                        # Convert to base64
                        image_b64 = base64.b64encode(image_bytes).decode('utf-8')
                        
                        # Determine MIME type
                        content_type = img_response.headers.get('content-type', 'image/png')
                        if 'jpeg' in content_type or 'jpg' in content_type:
                            mime_type = 'image/jpeg'
                        elif 'png' in content_type:
                            mime_type = 'image/png'
                        else:
                            mime_type = 'image/png'
                        
                        # Ask Gemini Vision to analyze
                        vision_prompt = """Analyze this image and extract all visible text, code, commands, and technical information.
If it's a screenshot of:
- Code/Source: Extract the code exactly as shown, preserving formatting
- Terminal/Command output: Extract commands and output
- SQL injection or exploit: Extract the vulnerable code and attack payload
- Error messages: Extract the full error text
- UI/Form: Describe what's shown and extract any text
- Diagram: Describe the flow/structure

Be precise and comprehensive. Format code in code blocks with appropriate language tags."""

                        message = HumanMessage(
                            content=[
                                {"type": "text", "text": vision_prompt},
                                {
                                    "type": "image_url",
                                    "image_url": {"url": f"data:{mime_type};base64,{image_b64}"}
                                }
                            ]
                        )
                        
                        response = vision_model.invoke([message])
                        extracted_text = _extract_text(response).strip()
                        
                        if extracted_text:
                            print(f"    ✓ Gemini Vision extracted {len(extracted_text)} chars")
                            aggregated_content.append(f"\n### Image {idx}: {img_alt}\n\n{extracted_text}\n\n")
                        else:
                            print(f"    ✗ No content extracted")
                            aggregated_content.append(f"\n### Image {idx}: {img_alt}\n\n*(No text extracted)*\n\n")
                    
                    except Exception as e:
                        print(f"    ✗ Failed to process: {e}")
                        aggregated_content.append(f"\n### Image {idx}: {img_alt}\n\n*(Failed to process)*\n\n")
        
        final_content = "".join(aggregated_content)
        print(f"Successfully extracted content from GitHub Issue")
        return final_content
    
    except Exception as e:
        print(f"Error fetching GitHub Issue: {e}")
        import traceback
        print(f"Full traceback:\n{traceback.format_exc()}")
        return None
    
    finally:
        if driver:
            try:
                driver.quit()
            except:
                pass


def process_url(url: str) -> str:
    """
    Fetches a URL using undetected_chromedriver to bypass anti-bot measures and handle JS,
    then converts its main content HTML to a structured Markdown-like text.
    
    Special handling for:
    - GitHub repositories: crawls all source files
    - GitHub Security Advisories (GHSA): extracts vulnerability information
    - GitHub Issues: extracts text and analyzes images with Gemini Vision
    """
    # Check if this is a GitHub Issue URL
    if 'github.com' in url and '/issues/' in url:
        return process_github_issue(url)
    
    # Check if this is a GitHub Security Advisory URL (global or repo-specific)
    if 'github.com' in url and 'GHSA-' in url and ('advisories/GHSA-' in url or '/security/advisories/GHSA-' in url):
        return process_github_advisory(url)
    
    # Check if this is a GitHub repository URL
    # Matches: /tree/, /blob/, or repo root (e.g., github.com/user/repo)
    if 'github.com' in url and ('/tree/' in url or '/blob/' in url or url.count('/') <= 4):
        return process_github_repo(url)
    
    print(f"Fetching content from URL using undetected-chromedriver: {url}...")
    
    options = uc.ChromeOptions()
    # --- Cấu hình giúp ổn định hơn trên Windows ---
    options.add_argument('--no-sandbox')
    options.add_argument('--disable-dev-shm-usage')
    options.add_argument('--disable-gpu') 
    options.add_argument('--disable-popup-blocking')
    options.add_argument('--headless') 

    driver = None
    try:
        # version_main: Set to match your Chrome version (currently 145)
        driver = uc.Chrome(options=options, use_subprocess=True, version_main=150)
        
        driver.get(url)
        
        # For JavaScript-heavy sites, wait longer and look for actual content
        import time
        time.sleep(5)  # Give JavaScript time to execute
        
        # Try to wait for some actual content to appear (not just body tag)
        try:
            # Wait for main content or any meaningful element
            WebDriverWait(driver, 30).until(
                lambda d: len(d.find_element(By.TAG_NAME, "body").text.strip()) > 100
            )
        except:
            # Try one more time with additional wait
            time.sleep(5)

        html_content = driver.page_source
        
        # Extract CVE IDs from the full page source first
        import re
        cve_pattern = r'CVE-\d{4}-\d{4,7}'
        cve_matches = re.findall(cve_pattern, html_content)
        cve_info = ""
        if cve_matches:
            unique_cves = list(dict.fromkeys(cve_matches))
            cve_info = f"\n## CVE ID\n" + "\n".join([f"**{cve}**" for cve in unique_cves]) + "\n\n"
            print(f"Found CVE ID(s): {', '.join(unique_cves)}")
        
        soup = BeautifulSoup(html_content, 'html.parser')
        
        # For sites with sidebars containing metadata, use full body instead of just main
        # This ensures we capture CVE IDs and other important info
        target_soup = soup.body
        
        if not target_soup:
            return ""

        # Remove clutter
        for element in target_soup(["script", "style", "nav", "footer", "header", "aside", "iframe", "noscript"]):
            element.decompose()

        # Convert remaining HTML to a markdown-like format
        output_parts = []
        for element in target_soup.find_all(['h1', 'h2', 'h3', 'h4', 'p', 'pre', 'li']):
            if element.name in ['h1', 'h2', 'h3', 'h4']:
                output_parts.append(f"\n{'#' * int(element.name[1:])} {element.get_text(strip=True)}\n")
            elif element.name == 'p' or element.name == 'li':
                text = element.get_text(strip=True)
                if text:
                    prefix = "- " if element.name == 'li' else ""
                    output_parts.append(f"{prefix}{text}\n")
            elif element.name == 'pre':
                code_text = element.get_text()
                lang = 'python' if 'import' in code_text or 'def' in code_text else ''
                output_parts.append(f"\n```{lang}\n{code_text.strip()}\n```\n")
        
        result = "".join(output_parts)
        
        # Fallback: If no traditional HTML elements found, extract all text content
        if not result.strip():
            result = target_soup.get_text(separator='\n', strip=True)
        
        # Prepend CVE info if found
        if cve_info:
            result = cve_info + result
        
        return result

    except Exception as e:
        print(f"Error fetching URL with undetected-chromedriver: {e}")
        import traceback
        print(f"Full traceback:\n{traceback.format_exc()}")
        # In ra hướng dẫn fix nếu lỗi version
        if "version" in str(e).lower():
            print("TIP: Try updating Chrome, or pin version_main=<your Chrome major version> in uc.Chrome(...)")
        return None
    finally:
        if driver:
            try:
                driver.quit()
            except:
                pass


def process_pdf(path: str) -> str:
    """
    Extracts text and OCRs images from a PDF using PaddleOCR, then converts the
    combined content to a structured Markdown-like format.
    """
    print(f"Extracting text and images (PaddleOCR) from PDF: {path}...")
    if not PADDLEOCR_AVAILABLE:
        print("Error: PaddleOCR or its dependencies are not installed. Please run 'pip install paddlepaddle paddleocr'.")
        return None
        
    try:
        doc = fitz.open(path)
        full_text_parts = []
        # Initialize PaddleOCR once
        ocr_reader = PaddleOCR(lang='en')

        for page_num, page in enumerate(doc):
            # 1. Extract regular text from the page
            text = page.get_text("text")
            lines = text.split('\n')
            for line in lines:
                stripped_line = line.strip()
                if not stripped_line:
                    continue
                if len(stripped_line.split()) < 7 and stripped_line.istitle():
                    full_text_parts.append(f"\n## {stripped_line}\n")
                elif stripped_line.startswith(('* ', '- ', '• ')):
                    full_text_parts.append(f"{stripped_line}\n")
                else:
                    full_text_parts.append(f"{stripped_line} ")

            # 2. Extract images and perform OCR
            image_list = page.get_images(full=True)
            if image_list:
                full_text_parts.append("\n--- [Image Content OCR'd Below] ---\n")
                for img_index, img in enumerate(image_list):
                    xref = img[0]
                    base_image = doc.extract_image(xref)
                    image_bytes = base_image["image"]
                    
                    # Perform OCR on image bytes
                    ocr_results = ocr_reader.predict(image_bytes)
                    # Extract text from PaddleOCR's nested result structure
                    img_text_lines = []
                    if ocr_results and ocr_results[0] is not None:
                        for line in ocr_results[0]:
                            img_text_lines.append(line[1][0])
                    
                    img_text = "\n".join(img_text_lines)
                    full_text_parts.append(f"\n**Image {page_num + 1}.{img_index + 1}:**\n{img_text}\n")
                full_text_parts.append("--- [End of Image Content] ---\n")

        doc.close()
        structured_text = "".join(full_text_parts).replace('\n ', '\n').replace(' \n', '\n')
        return structured_text
    except Exception as e:
        print(f"Error processing PDF file: {e}")
        return None

def process_yaml(path: str) -> str:
    """Reads content from a YAML file."""
    print(f"Reading content from YAML file: {path}...")
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return f.read()
    except FileNotFoundError:
        print(f"Error: File not found at '{path}'")
        return None

# --- Conversion Logic ---

DISTILLER_PROMPT = """
You are an elite security researcher and knowledge engineer. Your task is to analyze the provided source text (from a blog, report, Nuclei template, or library documentation) and distill its core knowledge into a generalized, semantic thought-template in Markdown format.

**Key Instructions:**
1.  **Extract Version Information:** It is **CRITICAL** that you identify and extract specific version information (e.g., `< 2.2.1`, `affected version 1.2.3`, `before 5.0`). This is a mandatory part of the `Vulnerability Class`.
2.  **Include CVE ID and CWE ID:** If a CVE ID or CWE ID is mentioned in the source text, you **MUST** include them in the `Vulnerability Class` title. Format: "Vulnerability Type in Product Version (CVE-XXXX-XXXXX, CWE-XXX)". For example: "Path Traversal in Apache HTTP Server 2.4.50 (CVE-2021-41773, CWE-22)", "Missing Authorization in Modern Events Calendar Lite < 5.16.5 (CVE-2021-24146, CWE-862)".
3.  **PRIORITIZE ACTUAL CODE:** If the source text contains actual exploit code (Python, Bash, C, etc.) AND screenshots, analyze the CODE first. Screenshots are supplementary.
4.  **Focus on Code/PoC:** Pay special attention to code blocks (e.g., in a "Proof of Concept" section or a Nuclei `http` request block), as they are the most critical source for understanding the attack pattern.
5.  **Include Code Snippets:** In the "Concrete Example Analysis" section, you **MUST** include relevant code snippets from the source text. Show the actual exploit code, payloads, or critical code segments that demonstrate the vulnerability.
6.  **Adapt Your Analysis:** Adapt your analysis to the content itself. Your output **MUST** follow the exact Markdown structure below.

Instead of forcing a web-centric structure, you must **adapt your analysis to the content itself**. Your output **MUST** follow this exact Markdown structure:

### Vulnerability Class: [Be specific. Include vulnerability type, product, version, CVE ID, and CWE ID if available. e.g., "Insecure Deserialization in scikit-learn 1.3.0 (CVE-2023-XXXXX, CWE-502)", "Path Traversal in Apache HTTP Server 2.4.50 (CVE-2021-41773, CWE-22)", "Missing Authorization in WordPress Plugin < 5.16.5 (CVE-2021-24146, CWE-862)"]

**Core Principle / Root Cause**: Explain the fundamental weakness. What is the root cause? (e.g., "Trusting and deserializing untrusted data without validation", "Improper neutralization of user-supplied input in a web page", "Flawed path normalization logic").

**Attack Pattern / Methodology**: This is the most critical section. Analyze and break down the methodology of the attack as described in the text. **You must create sub-headings that are relevant to the vulnerability type.**
- If it's a web vulnerability, your sub-headings might be `Payload Structure`, `HTTP Endpoint`, etc.
- If it's a library vulnerability (like in scikit-learn), your sub-headings might be `Vulnerable Function(s)`, `Malicious Input Format`, `Exploitation Steps`.
- If it's a file format vulnerability, sub-headings could be `Malformed Header`, `Data Structure Manipulation`.
**Your goal is to create the most logical and descriptive sub-headings based on the source text.**

**Detection / Verification Strategy**: Outline a high-level, step-by-step strategy for detecting or verifying this class of vulnerability, tailored to its nature. **Base this heavily on any Proof of Concept code provided.**

**Concrete Example Analysis**: If the source text provides a specific example (a CVE, a code snippet, a specific payload), use it to illustrate the abstract principles above. 
- **For Nuclei Templates**: If the source is a Nuclei YAML template with a `code:` section (JavaScript/Python/etc.), you **MUST** include the FULL code block in your analysis. Do NOT just describe what it does - show the actual code.
- **For Exploit Scripts**: If there's a Python/Bash/C exploit script, include the **ENTIRE script verbatim**, character-for-character - every import, every line of every function, every dict/list entry, every comment. Do NOT select "key functions" or "the important parts" and drop the rest. Many exploits (e.g. deserialization/gadget-chain attacks) have no filler lines - a single omitted dict entry, variable, or seemingly-minor line can be exactly what makes the whole chain work, and you cannot reliably judge which lines are "safe" to cut. When in doubt, include more of the script, not less.
- Explain *why* the example works, connecting it to the root cause and attack pattern.
- If screenshots are provided, use them to SUPPLEMENT the code analysis, not replace it.
- **If a screenshot shows evidence the exploit actually succeeded** (e.g. a tool's output confirming the injection type, data it enumerated/extracted, a shell obtained), you **MUST** summarize that outcome as part of this section - it confirms the technique works, which is different from (and more valuable than) just describing the payload. Do not rely on the exact original artifact details (someone else's IP, file paths, hostnames) - restate the RESULT generically (e.g. "the tool confirmed boolean-based and time-based injection, and successfully enumerated database contents") rather than omitting it.
- If no example is given, state that.

---
Here is the source text to analyze:
---
{source_content}
---

Produce **only** the Markdown formatted text as your final output.
"""

def distill_knowledge(source_content: str, model_key: str = 'google', component: str = 'knowledge_distiller') -> str:
    """
    Uses an LLM to distill knowledge from a source text into a structured thought-template.
    """
    llm = get_model(model_key, component=component)
    prompt = DISTILLER_PROMPT.format(source_content=source_content)
    
    print("Requesting LLM to distill thought-template...")
    response = llm.invoke([HumanMessage(content=prompt)])
    result = _extract_text(response).strip()
    print(f"Distilled thought-template:\n{result}")
    return result

def main():
    """
    Main function to read a source (URL, PDF, YAML, or folder of YAMLs), distill knowledge, and save it.
    """
    parser = argparse.ArgumentParser(description="Knowledge Distiller for BoT Agent")
    parser.add_argument('--url', type=str, action='append', help="URL of a blog post or report to process. Can be specified multiple times to combine multiple sources.")
    parser.add_argument('--pdf', type=str, help="Path to a PDF report to process.")
    parser.add_argument('--yaml', type=str, help="Path to a Nuclei YAML template to process.")
    parser.add_argument('--folder', type=str, help="Path to a folder containing YAML templates to process (recursive).")
    args = parser.parse_args()

    # Get model config
    try:
        with open('config.yaml', 'r') as f:
            config = yaml.safe_load(f)
        model_key = config.get('runtime', {}).get('summarize', {}).get('model', 'google')
    except FileNotFoundError:
        model_key = 'google'

    output_thought_base_path = 'detection_thought_base.txt'

    # Process folder of YAML files
    if args.folder:
        import glob
        yaml_files = glob.glob(os.path.join(args.folder, '**', '*.yaml'), recursive=True)
        
        if not yaml_files:
            print(f"No YAML files found in {args.folder}")
            return
        
        print(f"Found {len(yaml_files)} YAML files. Processing...")
        
        for i, yaml_file in enumerate(yaml_files, 1):
            print(f"\n[{i}/{len(yaml_files)}] Processing: {yaml_file}")
            
            source_content = process_yaml(yaml_file)
            if not source_content:
                print(f"  ✗ Failed to process")
                continue
            
            thought_template_md = distill_knowledge(source_content, model_key)
            
            if thought_template_md:
                with open(output_thought_base_path, 'a', encoding='utf-8') as f:
                    if os.path.getsize(output_thought_base_path) > 0:
                        f.write('\n\n---\n\n')
                    f.write(thought_template_md)
                print(f"  ✓ Distilled and appended to {output_thought_base_path}")
            else:
                print(f"  ✗ Failed to distill")
        
        print(f"\n✓ Completed processing {len(yaml_files)} files")
        return

    # Process single or multiple sources
    source_content = None
    
    # Handle multiple URLs
    if args.url:
        if len(args.url) > 1:
            print(f"Processing {len(args.url)} URLs and combining content...")
            combined_content = []
            for i, url in enumerate(args.url, 1):
                print(f"\n[{i}/{len(args.url)}] Fetching: {url}")
                content = process_url(url)
                if content:
                    combined_content.append(f"=== Source {i}: {url} ===\n\n{content}")
                else:
                    print(f"  ✗ Failed to fetch content from {url}")
            
            if combined_content:
                source_content = "\n\n---\n\n".join(combined_content)
                print(f"\n✓ Successfully combined content from {len(combined_content)} URL(s)")
            else:
                print("Failed to retrieve content from any URL. Aborting.")
                return
        else:
            # Single URL
            source_content = process_url(args.url[0])
    elif args.pdf:
        source_content = process_pdf(args.pdf)
    elif args.yaml:
        source_content = process_yaml(args.yaml)
    else:
        print("Error: Please provide an input source with --url, --pdf, --yaml, or --folder.")
        return

    if not source_content:
        print("Failed to retrieve content from the source. Aborting.")
        return

    thought_template_md = distill_knowledge(source_content, model_key)
    
    if thought_template_md:
        print(f"Successfully generated thought-template. Appending to {output_thought_base_path}...")
        with open(output_thought_base_path, 'a', encoding='utf-8') as f:
            if os.path.getsize(output_thought_base_path) > 0:
                f.write('\n\n---\n\n')
            f.write(thought_template_md)
        print("Done.")
    else:
        print("Failed to generate thought-template. Nothing was saved.")

if __name__ == '__main__':
    main()
