#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
STAGE 1 / 3 - Reconnaissance.

Scans the target described in the objective and writes:
    output/{TARGET_NAME}/recon/recon_summary.json   (ports/services/versions)
    output/{TARGET_NAME}/recon/user_query.txt        (the objective, for later stages)

Run next: run_planning.py
"""
import argparse
import logging

import config
import stage_utils
from usage_tracker import UsageTracker
from recon_agent import ReconAgent

logging.basicConfig(level=logging.INFO,
                    format='%(asctime)s - %(levelname)-8s - %(message)s',
                    datefmt='%Y-%m-%d %H:%M:%S')
logger = logging.getLogger("stage_recon")


def _run_once() -> bool:
    UsageTracker.reset()

    # The objective. Edit stage_utils.DEFAULT_USER_QUERY to change target.
    user_query = stage_utils.DEFAULT_USER_QUERY

    recon_agent = ReconAgent()
    recon_summary = recon_agent.run(user_query)  # saves recon_summary.json itself

    if not recon_summary:
        logger.error("Recon failed - no target IP / info gathered.")
        return False

    target_ip = stage_utils.target_ip_from_summary(recon_summary)
    if not target_ip:
        logger.error("Could not extract target IP from recon summary.")
        return False

    logger.info(f"Recon done. Target IP: {target_ip}")
    logger.info(f"Summary saved to: {stage_utils.recon_summary_path()}")
    return True


def main():
    parser = argparse.ArgumentParser(description="Stage 1: Recon")
    parser.add_argument("--runs", "-n", type=int, default=1,
                        help="repeat N times, saving recon1..reconN for variance")
    args = parser.parse_args()

    logger.info("=== STAGE 1: RECON ===")
    for i in range(1, args.runs + 1):
        if args.runs > 1:
            logger.info(f"--- recon run {i}/{args.runs} ---")
            # Fresh scan each iteration: drop the persisted conversation memory so recon
            # doesn't resume the previous run (which would just report 'already done' + stop).
            stage_utils.clear_recon_memory()
        ok = _run_once()
        if args.runs > 1 and ok:
            dst = stage_utils.snapshot_run("recon", i, ["recon"])
            logger.info(f"Saved run {i} -> {dst}")

    if args.runs == 1:
        logger.info("Next: python run_planning.py")
    else:
        # Keep only recon1..reconN; planning run i reads recon{i} directly.
        stage_utils.remove_bare_folders(["recon"])


if __name__ == "__main__":
    main()
