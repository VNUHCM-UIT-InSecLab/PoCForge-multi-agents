#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
STAGE 2 / 3 - Planning (CVE lookup + Buffer-of-Thoughts detection plan).

Reads recon output, then for every CVE:
    1. VulDBAgent (VulDB CVE lookup) -> summarize/cve_list.json
    2. problem_distillation   -> distilled task
    3. buffer_retrieve        -> thought template (Tier 1/2/3) + source + template id
    4. reasoner_instantiation -> detection_plans/{cve}.json

Also writes planning/{cve}_meta.json (distilled_task + source + dominant_template_id)
so run_pentest can do the dynamic MetaBuffer update without re-running retrieval.

Run before: run_recon.py    Run next: run_pentest.py
"""
import argparse
import logging

import config
import stage_utils
from usage_tracker import UsageTracker
from vuldb_agent import VulDBAgent

logging.basicConfig(level=logging.INFO,
                    format='%(asctime)s - %(levelname)-8s - %(message)s',
                    datefmt='%Y-%m-%d %H:%M:%S')
logger = logging.getLogger("stage_planning")

# Set True to reuse an existing summarize/cve_list.json instead of re-querying VulDB.
SKIP_CVE_LOOKUP_IF_EXISTS = True


def _regen_plans_in_place(run_idx=None) -> bool:
    UsageTracker.reset()

    recon_summary = stage_utils.load_recon_summary(run_idx)
    if not recon_summary:
        logger.error(f"No recon summary at {stage_utils.recon_summary_read_path(run_idx)}.")
        return False
    user_query = stage_utils.load_user_query()
    target_ip = stage_utils.target_ip_from_summary(recon_summary)

    cves = stage_utils.load_cve_list()
    if not cves:
        logger.warning("No CVEs to process. Aborting.")
        return False

    meta_buffer = stage_utils.build_meta_buffer()

    for cve_item in cves:
        cve_id = cve_item.get("cve")
        template = stage_utils.read_saved_template(cve_id, run_idx)
        meta = stage_utils.load_planning_meta(cve_id, run_idx)
        if not template or not meta:
            logger.info(f"{cve_id}: no saved template/meta - skipping (nothing to re-plan).")
            continue

        distilled_information = meta.get("distilled_task", "")
        logger.info("=" * 60)
        logger.info(f"Re-planning {cve_id} (reusing saved template, reasoner only)")
        user_input = f"User Query: {user_query}\n\nTarget: {target_ip}:{cve_item.get('port', 'N/A')}"
        solution_json_str = meta_buffer.reasoner_instantiation(
            user_input=user_input,
            thought_template=template,
            distilled_information=distilled_information,
        )
        dest = stage_utils.detection_plan_read_path(cve_id, run_idx)  # planning{i}/{cve}.json (or bare)
        stage_utils.save_detection_plan(cve_id, solution_json_str, logger, dest_path=dest)

    logger.info("Re-plan (in place) done.")
    return True


def _run_once(run_idx=None) -> bool:
    UsageTracker.reset()

    # Paired read: planning run i reads recon{i} (repeated-run mode); bare recon/ otherwise.
    recon_summary = stage_utils.load_recon_summary(run_idx)
    if not recon_summary:
        logger.error(f"No recon summary at {stage_utils.recon_summary_read_path(run_idx)}. Run run_recon.py first.")
        return False

    user_query = stage_utils.load_user_query()
    target_ip = stage_utils.target_ip_from_summary(recon_summary)
    if not target_ip:
        logger.error("Could not extract target IP from recon summary.")
        return False

    # --- CVE lookup: recon -> CVE list (VulDB) ---
    if SKIP_CVE_LOOKUP_IF_EXISTS and stage_utils.cve_list_path().exists():
        logger.info(f"Reusing existing CVE list: {stage_utils.cve_list_path()}")
    else:
        logger.info("Running VulDBAgent (VulDB CVE lookup)...")
        VulDBAgent().run(recon_summary, target_ip)

    cves = stage_utils.load_cve_list()
    if not cves:
        logger.warning("No CVEs to process. Aborting.")
        return False
    logger.info(f"Found {len(cves)} CVE(s) to plan for.")

    # --- BoT: build a detection plan per CVE ---
    meta_buffer = stage_utils.build_meta_buffer()

    for cve_item in cves:
        cve_id = cve_item.get("cve")
        logger.info("=" * 60)
        logger.info(f"Planning for {cve_id}")

        # Step 1: problem distillation
        distilled_information = meta_buffer.problem_distillation(cve_item, user_query)
        if not distilled_information:
            logger.error(f"Distillation failed for {cve_id}. Skipping.")
            continue

        # Step 2: buffer retrieve (Tier 1/2/3)
        thought_template, source, _ = meta_buffer.buffer_retrieve(
            distilled_information, cve_id, cve_item=cve_item
        )

        # Persist handoff metadata regardless of whether reasoner runs, so run_pentest
        # always has distilled_task + retrieval source for the buffer-update decision.
        stage_utils.save_planning_meta(cve_id, distilled_information, source)

        # Step 3: reasoner instantiation (skip if retrieval produced no usable template)
        is_retrieval_failed = (
            not thought_template
            or "No thought-template available" in thought_template
            or "Failed to generate" in thought_template
            or "No information found" in thought_template
        )
        if is_retrieval_failed:
            logger.info(f"Retrieval failed for {cve_id}. Skipping reasoner (no detection plan).")
            continue

        user_input = f"User Query: {user_query}\n\nTarget: {target_ip}:{cve_item.get('port', 'N/A')}"
        solution_json_str = meta_buffer.reasoner_instantiation(
            user_input=user_input,
            thought_template=thought_template,
            distilled_information=distilled_information,
        )
        stage_utils.save_detection_plan(cve_id, solution_json_str, logger)

    logger.info("Planning done.")
    # Usage (tokens/time) INTO the planning folder so it snapshots into planning{i} - the key
    # per-run metric for variance.
    usage_path = stage_utils.base_dir() / "planning" / "usage_summary.txt"
    usage_path.parent.mkdir(parents=True, exist_ok=True)
    UsageTracker().print_summary(filepath=str(usage_path))
    return True


def main():
    parser = argparse.ArgumentParser(description="Stage 2: Planning")
    parser.add_argument("--runs", "-n", type=int, default=1,
                        help="repeat N times, saving planning1..planningN for variance")
    parser.add_argument("--copy-first", action="store_true",
                        help="once the first run in this sweep is done, copy it as-is into every "
                             "later run instead of re-running search/distill/reasoner for each - "
                             "use once that first run's distiller+plan are confirmed good and you "
                             "want every run to start from the SAME plan, isolating pentest "
                             "execution as the only source of variance across the --runs N sweep.")
    parser.add_argument("--start-from", type=int, default=1,
                        help="resume/start a --runs N sweep at this run index instead of 1 "
                             "(e.g. recon1 is missing/bad so recon only exists from recon2 on - "
                             "use --start-from 2 to skip run 1; with --copy-first, run 2 becomes "
                             "the one that's copied into 3..N instead of 1).")
    args = parser.parse_args()

    logger.info("=== STAGE 2: PLANNING ===")
    for i in range(args.start_from, args.runs + 1):
        run_idx = i if args.runs > 1 else None

        if args.copy_first and i > args.start_from:
            dst = stage_utils.copy_planning_run(args.start_from, i)
            logger.info(f"--- planning run {i}/{args.runs}: --copy-first -> copied planning{args.start_from} to {dst} ---")
            continue

        if stage_utils.has_any_saved_template(run_idx):
            logger.info(f"--- planning run {i}/{args.runs}: templates exist -> regenerating plan only "
                        f"(skip search/distill) ---")
            inplace_dir = stage_utils.planning_search_results_dir(run_idx).parent  # planning{i}/ or planning/
            log_handlers = stage_utils.attach_planning_logs(target_dir=inplace_dir)
            try:
                _regen_plans_in_place(run_idx)
            finally:
                stage_utils.detach_log_handlers(log_handlers)
            continue  # in place - no bare-folder rebuild, no snapshot

        if args.runs > 1:
            logger.info(f"--- planning run {i}/{args.runs} (reads recon{i}) ---")
            stage_utils.remove_bare_folders(["planning"])  # fresh planning/ each iteration
        # Per-agent logs (search_agent / distiller / planner) into planning/ -> planning{i}/.
        log_handlers = stage_utils.attach_planning_logs()
        try:
            ok = _run_once(run_idx)
        finally:
            stage_utils.detach_log_handlers(log_handlers)
        if args.runs > 1 and ok:
            # Single flat folder: planning{i}/ = plan + meta + logs + search_results + usage.
            dst = stage_utils.snapshot_run("planning", i, ["planning"])
            logger.info(f"Saved run {i} -> {dst}")

    if args.runs == 1:
        logger.info("Next: python run_pentest.py")
    else:
        # Keep only planning1..planningN; pentest run i reads planning{i} directly.
        # summarize/ is the fixed shared cve_list input (VulDB skipped) - keep it.
        stage_utils.remove_bare_folders(["planning"])


if __name__ == "__main__":
    main()
