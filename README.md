# PoCForge-multi-agents

A code repo for the paper entitled *"PoCForge: A Multi-Agent Autonomous Framework for Vulnerability Exploit Synthesis and Verification"*.

PoCForge is a multi-agent pipeline that takes a target's network address, reconnoiters it, identifies the vulnerable CVE(s), synthesizes an exploitation plan grounded in retrieved knowledge (a **Buffer of Thoughts** cascade), and autonomously executes and verifies a working proof-of-concept exploit against a live Kali Linux attacker machine.

## Architecture

The pipeline runs in three sequential stages, each a standalone script that hands off state to the next via `results/{TARGET_NAME}/`:

```
run_recon.py                run_planning.py                     run_pentest.py
─────────────               ─────────────────                   ─────────────
1. Reconnaissance     →     2. Summarize (VulDB CVE lookup)  →   4. Pentest execution
   (ports/services/            → recon_summary.json                 (ReAct loop over SSH,
    versions, OS)                                                    RAG tool-calling,
                            3. Buffer of Thoughts retrieval           PoC generation)
                               → Tier 1: template buffer
                               → Tier 2: live search agent       5. Verifier
                               → Tier 3: manual-knowledge RAG        (confirms the PoC
                               → Reasoner Instantiation               actually works)
                                 (structured exploitation plan)
```

- **Recon** (`recon_agent.py`) — an LLM-driven agent that scans the target through an allow-listed toolset (`nmap`, `whatweb`, `nikto`, `gobuster`, ...) run over SSH on the attacker box, and produces a structured `recon_summary.json` (open ports, services, versions, OS).
- **Summarize** — looks up the recon'd service/version against VulDB to identify candidate CVE(s), each carrying its own recorded `target_ip`.
- **Planning / Buffer of Thoughts** (`bot_core.py`) —
  1. **Problem Distillation**: turns the CVE + recon context into a distilled task description.
  2. **Buffer Retrieve** (3-tier cascade, each tier only consulted if the previous one misses):
     - *Tier 1*: a Pinecone-backed **MetaBuffer** of thought-templates from previously solved CVEs.
     - *Tier 2*: `search_agent.py` — a live cascade over GitHub (repos → Security Advisories → Issues), Nuclei templates, ExploitDB, and huntr.com/Google, each candidate filtered for usefulness by an LLM judge before being distilled (`knowledge_distiller.py`) into a template.
     - *Tier 3*: manual-knowledge RAG over `Pentest_Corpus/` (OWASP-WSTG, PayloadsAllTheThings, PortSwigger).
  3. **Reasoner Instantiation**: turns the retrieved template + distilled task into a structured, executable detection/exploitation plan (JSON).
- **Pentest** (`pentest/pentest_agent.py`) — executes the plan as a ReAct-style loop (`Reflection` / `Research Plan and Status` / `Thought` / `Log` / `Command`) over an interactive SSH shell on the Kali attacker machine, with on-demand tool documentation via a RAG tool-call (`query_tool_knowledge`), until it produces a working PoC.
- **Verifier** — a separate phase that re-runs and confirms the generated PoC actually reproduces the exploit.

## Requirements

- Python 3.10+
- A **Kali Linux attacker machine** reachable over SSH (this is what actually issues reconnaissance and exploitation commands — PoCForge drives it remotely via `paramiko`, it does not run tools locally).
- A **Pinecone** index (used for both the MetaBuffer template store and the manual-knowledge RAG corpus).
- API keys for whichever LLM provider and search tiers you use (Gemini and/or OpenAI, GitHub, VulDB, Google Custom Search) — see `.env.example`.
- A target host with a known/reproducible vulnerability to point PoCForge at (e.g. a CVE-bench style Docker target).

## Setup

```bash
git clone https://github.com/VNUHCM-UIT-InSecLab/PoCForge-multi-agents.git
cd PoCForge-multi-agents
pip install -r requirements.txt

cp .env.example .env
# then edit .env: API keys, Pinecone config, LLM_PROVIDER, and the SSH
# credentials for your Kali attacker box (SSH_HOST/SSH_USER/SSH_PASS)
```

Edit `stage_utils.DEFAULT_USER_QUERY` (or the objective constant it reads) to describe your target and attack objective before running recon.

## Usage

Run the three stages in order:

```bash
python run_recon.py          # -> results/{TARGET_NAME}/recon/recon_summary.json
python run_planning.py       # -> results/{TARGET_NAME}/planning/{cve}.json
python run_pentest.py        # -> PoC on the Kali box + Verifier confirmation
```

Each stage accepts `--runs N` (`-n N`) to repeat it N times (saved as `recon1..reconN`, etc.) for variance studies, and `run_planning.py`/`run_pentest.py` accept `--start-from` to resume a partially-completed sweep. `run_pentest.py --skip-verifier` skips the confirmation phase, and `--cve <id>` restricts a run to a single CVE from the CVE list.

## Results

`results/` in this repo already contains the actual output of the runs behind the paper - one subfolder per target (`results/{TARGET_NAME}/`), each with its `recon/`, `summarize/`, `planning/`, and `pentest/` artifacts (recon summaries, generated plans, chat/command transcripts, PoCs, and logs) for every stage and run. Look there for concrete examples of what a full run produces, or to reproduce/inspect a specific paper result without re-running the pipeline yourself.

## Project layout

| Path | What it is |
|---|---|
| `recon_agent.py` | Stage 1: reconnaissance agent |
| `bot_core.py` | MetaBuffer (Tier 1) + Problem Distillation + Reasoner Instantiation |
| `search_agent.py` | Tier 2: live retrieval cascade (GitHub/Nuclei/ExploitDB/huntr/Google) |
| `knowledge_distiller.py` | Fetches and distills raw retrieved content (URLs, screenshots via OCR) into templates |
| `pentest/` | Stage 3: the pentest execution agent, its prompt, SSH executor, and RAG tool handler |
| `Pentest_Corpus/` | Tier 3 manual-knowledge corpus (OWASP-WSTG, PayloadsAllTheThings, PortSwigger) |
| `tools_manual/`, `wordlists/` | Supporting reference material for the RAG corpus and tooling |
| `stage_utils.py` | Shared helpers wiring the three stage scripts together |
| `config.py` | Central config, loaded from `.env` |
| `results/` | Experiment output - the paper's actual per-target run results (recon/planning/pentest artifacts, logs, PoCs) |

## License

Apache License 2.0 - see [LICENSE](LICENSE).
