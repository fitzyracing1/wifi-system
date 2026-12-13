#!/usr/bin/env python3
"""Run the drop-rate x interference sweep:  python3 bench.py [--quick]"""
import sys

from wifi_system.bench import run_bench

if __name__ == "__main__":
    run_bench(quick="--quick" in sys.argv)
