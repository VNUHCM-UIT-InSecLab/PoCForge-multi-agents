#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Usage Tracker Module
Tracks token usage and costs across different LLM providers
"""

import logging
from typing import Dict, Optional
from dataclasses import dataclass, field
import time

logger = logging.getLogger("usage_tracker")


@dataclass
class UsageStats:
    """Statistics for a single LLM call"""
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    cost: float = 0.0
    provider: str = ""
    model: str = ""


@dataclass
class PipelineUsage:
    """Aggregated usage statistics for the entire pipeline"""
    total_input_tokens: int = 0
    total_output_tokens: int = 0
    total_tokens: int = 0
    total_cost: float = 0.0
    start_time: float = field(default_factory=time.time)
    end_time: Optional[float] = None
    
    # Breakdown by agent. Planning-stage agents map to the architecture diagram:
    # Search Agent / Knowledge Distiller / Planner (the MetaBuffer/BoT work).
    recon_tokens: int = 0
    recon_cost: float = 0.0

    summarize_tokens: int = 0
    summarize_cost: float = 0.0

    search_agent_tokens: int = 0
    search_agent_cost: float = 0.0

    distiller_tokens: int = 0          # Knowledge Distiller (distill_knowledge)
    distiller_cost: float = 0.0

    problem_distiller_tokens: int = 0  # Problem Distiller Task Agent (problem_distillation)
    problem_distiller_cost: float = 0.0

    planner_tokens: int = 0
    planner_cost: float = 0.0

    pentest_tokens: int = 0
    pentest_cost: float = 0.0

    verifier_tokens: int = 0
    verifier_cost: float = 0.0

    # Kept for backward compat with save_to_json/load_from_json (unused by new routing).
    vuln_analysis_tokens: int = 0
    vuln_analysis_cost: float = 0.0
    buffer_manager_tokens: int = 0
    buffer_manager_cost: float = 0.0
    rag_tokens: int = 0
    rag_cost: float = 0.0

    # Wall-clock time spent per agent (added explicitly via add_time(), since LLM calls
    # alone don't capture non-LLM work like shell commands/parsing).
    recon_time: float = 0.0
    summarize_time: float = 0.0
    search_agent_time: float = 0.0
    distiller_time: float = 0.0
    problem_distiller_time: float = 0.0
    planner_time: float = 0.0
    pentest_time: float = 0.0
    verifier_time: float = 0.0
    # backward compat
    vuln_analysis_time: float = 0.0
    buffer_manager_time: float = 0.0
    rag_time: float = 0.0

    @staticmethod
    def _bucket(component: str) -> str:
        """Map a component tag to an agent bucket."""
        c = (component or "").lower()
        if "recon" in c:
            return "recon"
        if "search" in c:
            return "search_agent"
        if "problem" in c:                       # Problem Distiller (check before "distiller")
            return "problem_distiller"
        if "distiller" in c or "vuln_analysis" in c:
            return "distiller"                   # Knowledge Distiller
        if "verifier" in c:
            return "verifier"
        if "pentest" in c:
            return "pentest"
        if "summarize" in c:
            return "summarize"
        # planner covers the MetaBuffer/BoT work: problem distillation, buffer retrieve
        # (summarize/grade), reasoner instantiation, plus any meta/buffer/rag tag.
        return "planner"

    def add_time(self, component: str, seconds: float):
        b = self._bucket(component)
        setattr(self, f"{b}_time", getattr(self, f"{b}_time") + seconds)

    def add_usage(self, usage: UsageStats, component: str = "other"):
        """Add usage statistics from a single call"""
        self.total_input_tokens += usage.input_tokens
        self.total_output_tokens += usage.output_tokens
        self.total_tokens += usage.total_tokens
        self.total_cost += usage.cost
        b = self._bucket(component)
        setattr(self, f"{b}_tokens", getattr(self, f"{b}_tokens") + usage.total_tokens)
        setattr(self, f"{b}_cost", getattr(self, f"{b}_cost") + usage.cost)
    
    def finalize(self):
        """Mark the end time"""
        self.end_time = time.time()
    
    def get_elapsed_time(self) -> float:
        """Get elapsed time in seconds"""
        end = self.end_time if self.end_time else time.time()
        return end - self.start_time
    
    def format_summary(self) -> str:
        """Format a human-readable summary"""
        elapsed = self.get_elapsed_time()
        hours = int(elapsed // 3600)
        minutes = int((elapsed % 3600) // 60)
        seconds = int(elapsed % 60)
        
        # Only agents that actually ran (non-zero), with clear names. No cost line.
        agents = [
            ("Recon Agent", self.recon_tokens, self.recon_time),
            ("Problem Distiller", self.problem_distiller_tokens, self.problem_distiller_time),
            ("Search Agent", self.search_agent_tokens, self.search_agent_time),
            ("Knowledge Distiller", self.distiller_tokens, self.distiller_time),
            ("Planner", self.planner_tokens, self.planner_time),
            ("Pentest Agent", self.pentest_tokens, self.pentest_time),
            ("Verifier", self.verifier_tokens, self.verifier_time),
        ]
        breakdown = "\n".join(
            f"  {name + ':':<22} {tok:,} tokens, {t:.2f}s"
            for name, tok, t in agents if tok or t
        ) or "  (no LLM calls tracked)"

        summary = f"""
{'='*80}
USAGE SUMMARY
{'='*80}

TIME SPENT:
  Total Time: {hours:02d}:{minutes:02d}:{seconds:02d} ({elapsed:.2f} seconds)

TOKEN USAGE:
  Input Tokens:  {self.total_input_tokens:,}
  Output Tokens: {self.total_output_tokens:,}
  Total Tokens:  {self.total_tokens:,}

BREAKDOWN BY AGENT:
{breakdown}

{'='*80}
"""
        return summary


class UsageTracker:
    """
    Singleton class to track token usage and costs across the pipeline
    """
    _instance = None
    
    # Pricing per 1M tokens (as of Dec 2024)
    # Update these based on current pricing
    PRICING = {
        "openai": {
            "gpt-4o": {"input": 2.50, "output": 10.00},
            "gpt-4o-mini": {"input": 0.150, "output": 0.600},
            "gpt-4-turbo": {"input": 10.00, "output": 30.00},
            "gpt-3.5-turbo": {"input": 0.50, "output": 1.50},
        },
        "google": {
            "gemini-2.0-flash-exp": {"input": 0.00, "output": 0.00},  # Free tier
            "gemini-2.0-flash": {"input": 0.00, "output": 0.00},      
            "gemini-1.5-flash": {"input": 0.075, "output": 0.30},
            "gemini-1.5-flash-8b": {"input": 0.0375, "output": 0.15},
            "gemini-1.5-pro": {"input": 1.25, "output": 5.00},
            "gemini-2.5-flash": {"input": 0.075, "output": 0.30},
        },
        "ollama": {
            # Ollama is local/self-hosted, so no API costs
            "deepseek-r1:7b": {"input": 0.00, "output": 0.00},
            "deepseek-r1": {"input": 0.00, "output": 0.00},
            "deepseek-r1:1.5b": {"input": 0.00, "output": 0.00},
            "deepseek-r1:14b": {"input": 0.00, "output": 0.00},
            "deepseek-r1:32b": {"input": 0.00, "output": 0.00},
            "deepseek-r1:70b": {"input": 0.00, "output": 0.00},
        }
    }
    
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(UsageTracker, cls).__new__(cls)
            cls._instance.pipeline_usage = PipelineUsage()
        return cls._instance
    
    @classmethod
    def reset(cls):
        """Reset the tracker for a new pipeline run"""
        cls._instance = None
        return cls()
    
    def calculate_cost(self, provider: str, model: str, input_tokens: int, output_tokens: int) -> float:
        """Calculate cost based on provider, model, and token counts"""
        provider_lower = provider.lower()
        model_lower = model.lower()
        
        # Find matching pricing
        pricing = None
        if provider_lower in self.PRICING:
            # First, try exact match
            if model_lower in self.PRICING[provider_lower]:
                pricing = self.PRICING[provider_lower][model_lower]
            else:
                # Fall back to substring match, prioritizing longest match
                best_match = None
                best_match_len = 0
                for model_key, model_pricing in self.PRICING[provider_lower].items():
                    if model_key in model_lower and len(model_key) > best_match_len:
                        best_match = model_pricing
                        best_match_len = len(model_key)
                pricing = best_match
        
        if not pricing:
            logger.warning(f"No pricing found for {provider}/{model}, using $0")
            return 0.0
        
        # Calculate cost (pricing is per 1M tokens)
        input_cost = (input_tokens / 1_000_000) * pricing["input"]
        output_cost = (output_tokens / 1_000_000) * pricing["output"]
        
        return input_cost + output_cost
    
    def track_usage(self, response, provider: str, model: str, component: str = "other") -> UsageStats:
        """
        Extract usage metadata from LLM response and track it
        
        Args:
            response: The response object from LangChain
            provider: The LLM provider (openai, google)
            model: The model name
            component: Which component made the call (recon, pentest, etc.)
        
        Returns:
            UsageStats object with the usage information
        """
        usage = UsageStats(provider=provider, model=model)
        
        # Extract usage metadata from response
        if hasattr(response, 'usage_metadata') and response.usage_metadata:
            # LangChain Google/OpenAI format (usage_metadata is a dict)
            metadata = response.usage_metadata
            usage.input_tokens = metadata.get('input_tokens', 0)
            usage.output_tokens = metadata.get('output_tokens', 0)
            usage.total_tokens = metadata.get('total_tokens', 0)
        elif hasattr(response, 'response_metadata'):
            # Alternative format
            metadata = response.response_metadata
            if 'token_usage' in metadata:
                token_usage = metadata['token_usage']
                usage.input_tokens = token_usage.get('prompt_tokens', 0)
                usage.output_tokens = token_usage.get('completion_tokens', 0)
                usage.total_tokens = token_usage.get('total_tokens', 0)
        
        # Calculate cost
        usage.cost = self.calculate_cost(provider, model, usage.input_tokens, usage.output_tokens)
        
        # Add to pipeline usage
        self.pipeline_usage.add_usage(usage, component)
        
        logger.debug(f"[{component}] Tokens: {usage.total_tokens}, Cost: ${usage.cost:.4f}")
        
        return usage
    
    def add_time(self, component: str, seconds: float):
        """Add wall-clock time spent in a component (recon, summarize, pentest, ...)."""
        self.pipeline_usage.add_time(component, seconds)

    def get_summary(self) -> str:
        """Get formatted summary of pipeline usage"""
        return self.pipeline_usage.format_summary()

    def finalize(self):
        """Mark the pipeline as complete"""
        self.pipeline_usage.finalize()

    def save_component_file(self, component: str, output_dir: str, agent_name: str):
        """Writes {agent_name}_usage.txt into output_dir with just that component's tokens/time.

        No cost line (same as pentest-agent): token pricing drifts and the free-tier models
        report $0 anyway, so we only report the token counts and wall-clock time."""
        from pathlib import Path
        p = self.pipeline_usage
        mapping = {
            "recon": (p.recon_tokens, p.recon_time),
            "summarize": (p.summarize_tokens, p.summarize_time),
            "vuln_analysis": (p.vuln_analysis_tokens, p.vuln_analysis_time),
            "pentest": (p.pentest_tokens, p.pentest_time),
            "buffer": (p.buffer_manager_tokens, p.buffer_manager_time),
            "verifier": (p.verifier_tokens, p.verifier_time),
        }
        tokens, seconds = mapping.get(component, (0, 0.0))

        out_dir = Path(output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / f"{agent_name}_usage.txt"
        with open(path, "w", encoding="utf-8") as f:
            f.write(
                f"Agent:  {agent_name}\n"
                f"Tokens: {tokens:,}\n"
                f"Time:   {seconds:.2f}s\n"
            )
        logger.info(f"{agent_name} usage saved to {path}")
    
    def save_summary_to_file(self, filepath: str):
        """Save the usage summary to a text file"""
        self.finalize()
        summary = self.get_summary()
        
        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(summary)
            logger.info(f"Usage summary saved to: {filepath}")
            print(f"\n✓ Usage summary saved to: {filepath}")
        except Exception as e:
            logger.error(f"Failed to save usage summary to file: {e}")
    
    def print_summary(self, save_to_file: bool = True, filepath: str = None):
        """
        Print the usage summary to console and logger
        
        Args:
            save_to_file: Whether to also save to a file (default: True)
            filepath: Custom filepath for saving (default: auto-generated based on config)
        """
        self.finalize()
        summary = self.get_summary()
        print(summary)
        
        # Auto-save to file if requested
        if save_to_file:
            if filepath is None:
                # Auto-generate filepath based on config
                try:
                    import config
                    from pathlib import Path
                    from datetime import datetime
                    
                    log_dir = Path(config.OUTPUT_ROOT) / config.TARGET_NAME / "template"
                    log_dir.mkdir(parents=True, exist_ok=True)

                    # Generate filename with timestamp
                    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                    filepath = log_dir / f"usage_summary_{timestamp}.txt"
                except Exception as e:
                    logger.warning(f"Could not auto-generate filepath: {e}. Using default.")
                    filepath = "usage_summary.txt"
            
            self.save_summary_to_file(str(filepath))
    
    def save_to_json(self, filepath: str):
        """Save usage data to text file for later loading (human-readable format)"""
        from pathlib import Path
        
        # Save as text file only (no JSON)
        text_path = Path(filepath).with_suffix('.txt')
        elapsed = self.pipeline_usage.get_elapsed_time()
        hours = int(elapsed // 3600)
        minutes = int((elapsed % 3600) // 60)
        seconds = int(elapsed % 60)
        
        text_content = f"""{'='*80}
USAGE DATA (Recon Phase)
{'='*80}

TIME SPENT:
  Total Time: {hours:02d}:{minutes:02d}:{seconds:02d} ({elapsed:.2f} seconds)

TOKEN USAGE:
  Input Tokens:  {self.pipeline_usage.total_input_tokens:,}
  Output Tokens: {self.pipeline_usage.total_output_tokens:,}
  Total Tokens:  {self.pipeline_usage.total_tokens:,}

TOTAL COST: ${self.pipeline_usage.total_cost:.4f}

BREAKDOWN BY COMPONENT:
  Recon Agent:            {self.pipeline_usage.recon_tokens:,} tokens, ${self.pipeline_usage.recon_cost:.4f}
  Vulnerability Analysis: {self.pipeline_usage.vuln_analysis_tokens:,} tokens, ${self.pipeline_usage.vuln_analysis_cost:.4f}

{'='*80}
"""
        
        try:
            with open(text_path, 'w', encoding='utf-8') as f:
                f.write(text_content)
            logger.info(f"Usage data saved to: {text_path}")
        except Exception as e:
            logger.error(f"Failed to save usage data: {e}")
    
    def load_from_json(self, filepath: str) -> bool:
        """Load and merge previous usage data from text file
        
        Returns:
            True if loaded successfully, False otherwise
        """
        from pathlib import Path
        import re
        
        text_path = Path(filepath).with_suffix('.txt')
        
        if not text_path.exists():
            return False
        
        try:
            with open(text_path, 'r', encoding='utf-8') as f:
                content = f.read()
            
            # Parse text file to extract values
            # Extract tokens
            input_match = re.search(r'Input Tokens:\s+([\d,]+)', content)
            output_match = re.search(r'Output Tokens:\s+([\d,]+)', content)
            total_match = re.search(r'Total Tokens:\s+([\d,]+)', content)
            cost_match = re.search(r'TOTAL COST:\s+\$([0-9.]+)', content)
            time_match = re.search(r'Total Time:.*?\(([0-9.]+) seconds\)', content)
            recon_tokens_match = re.search(r'Recon Agent:\s+([\d,]+) tokens', content)
            recon_cost_match = re.search(r'Recon Agent:.*?\$([0-9.]+)', content)
            
            # Merge with current usage
            if input_match:
                self.pipeline_usage.total_input_tokens += int(input_match.group(1).replace(',', ''))
            if output_match:
                self.pipeline_usage.total_output_tokens += int(output_match.group(1).replace(',', ''))
            if total_match:
                self.pipeline_usage.total_tokens += int(total_match.group(1).replace(',', ''))
            if cost_match:
                self.pipeline_usage.total_cost += float(cost_match.group(1))
            
            # Use earliest start time (subtract elapsed time from current)
            if time_match:
                elapsed = float(time_match.group(1))
                self.pipeline_usage.start_time -= elapsed
            
            # Merge component stats
            if recon_tokens_match:
                self.pipeline_usage.recon_tokens += int(recon_tokens_match.group(1).replace(',', ''))
            if recon_cost_match:
                self.pipeline_usage.recon_cost += float(recon_cost_match.group(1))
            
            # Load vuln_analysis data if present
            vuln_tokens_match = re.search(r'Vulnerability Analysis:\s+([\d,]+) tokens', content)
            vuln_cost_match = re.search(r'Vulnerability Analysis:.*?\$([0-9.]+)', content)
            if vuln_tokens_match:
                self.pipeline_usage.vuln_analysis_tokens += int(vuln_tokens_match.group(1).replace(',', ''))
            if vuln_cost_match:
                self.pipeline_usage.vuln_analysis_cost += float(vuln_cost_match.group(1))
            
            logger.info(f"Loaded previous usage data from: {text_path}")
            return True
        except Exception as e:
            logger.error(f"Failed to load usage data from text file: {e}")
            return False
