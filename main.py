"""
main.py — Entry point for the Multi-Source IDS.

Usage
-----
    python main.py                   # Run all 5 attack scenarios
    python main.py --scenario brute_force   # Run one scenario
    python main.py --list            # List available scenarios
"""

import argparse
import sys
import os

# Ensure project root is on the path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from experiments.run_experiment import ExperimentRunner


SCENARIOS = ["brute_force", "port_scan", "noise_injection", "replay_attack", "sensor_failure"]


def main():
    parser = argparse.ArgumentParser(
        description="Multi-Source Intrusion Detection System with Correlation and Robust Alerting"
    )
    parser.add_argument(
        "--scenario", "-s",
        choices=SCENARIOS + ["all"],
        default="all",
        help="Attack scenario to run (default: all)",
    )
    parser.add_argument(
        "--list", "-l",
        action="store_true",
        help="List available scenarios and exit",
    )
    args = parser.parse_args()

    if args.list:
        print("Available scenarios:")
        for s in SCENARIOS:
            print(f"  - {s}")
        return

    runner = ExperimentRunner()

    if args.scenario == "all":
        runner.run_all()
    else:
        runner.run_scenario(args.scenario)
        runner._print_summary()
        runner._save_results()


if __name__ == "__main__":
    main()
