#!/usr/bin/env python3
"""
Toggle Demo Mode
================
Switches between demo (sensitive) and production thresholds.

Usage:
    python toggle_demo_mode.py --status   # Check current mode
    python toggle_demo_mode.py --demo     # Switch to demo mode
    python toggle_demo_mode.py --prod     # Switch to production mode
"""

import argparse
import json
import shutil
from pathlib import Path


MODELS_DIR = Path(__file__).parent / "ids_runtime" / "models"
THRESHOLDS_FILE = MODELS_DIR / "ae_thresholds.json"
DEMO_FILE = MODELS_DIR / "ae_thresholds_demo.json"
PROD_FILE = MODELS_DIR / "ae_thresholds_production.json"


def load_thresholds(path):
    """Load thresholds from JSON file."""
    with open(path, 'r') as f:
        return json.load(f)


def save_thresholds(path, data):
    """Save thresholds to JSON file."""
    with open(path, 'w') as f:
        json.dump(data, f, indent=2)


def get_current_mode():
    """Detect current mode based on threshold values."""
    try:
        current = load_thresholds(THRESHOLDS_FILE)
        demo = load_thresholds(DEMO_FILE)
        prod = load_thresholds(PROD_FILE)
        
        # Compare percentile thresholds
        current_p99 = current.get("percentile_99", 0)
        demo_p99 = demo.get("percentile_99", 0)
        prod_p99 = prod.get("percentile_99", 0)
        
        if abs(current_p99 - demo_p99) < 0.01:
            return "demo"
        elif abs(current_p99 - prod_p99) < 0.01:
            return "production"
        else:
            return "custom"
    except Exception as e:
        return f"error: {e}"


def switch_to_demo():
    """Switch to demo mode (sensitive detection)."""
    if DEMO_FILE.exists():
        shutil.copy(DEMO_FILE, THRESHOLDS_FILE)
        print("✓ Switched to DEMO mode")
        print("  - Lower thresholds for sensitive detection")
        print("  - Ideal for demonstrations")
    else:
        print("✗ Demo thresholds file not found!")
        print(f"  Expected: {DEMO_FILE}")


def switch_to_prod():
    """Switch to production mode (fewer false positives)."""
    if PROD_FILE.exists():
        shutil.copy(PROD_FILE, THRESHOLDS_FILE)
        print("✓ Switched to PRODUCTION mode")
        print("  - Higher thresholds for fewer false positives")
        print("  - Ideal for real-world use")
    else:
        print("✗ Production thresholds file not found!")
        print(f"  Expected: {PROD_FILE}")


def show_status():
    """Show current mode and threshold values."""
    mode = get_current_mode()
    
    print("=" * 50)
    print("  HIDS Threshold Status")
    print("=" * 50)
    print(f"  Current Mode: {mode.upper()}")
    print()
    
    try:
        current = load_thresholds(THRESHOLDS_FILE)
        print("  Current Thresholds:")
        for key, value in current.items():
            if isinstance(value, float):
                print(f"    {key}: {value:.4f}")
            else:
                print(f"    {key}: {value}")
    except Exception as e:
        print(f"  Error reading thresholds: {e}")
    
    print()
    print("  Files:")
    print(f"    Active:     {THRESHOLDS_FILE}")
    print(f"    Demo:       {DEMO_FILE} {'✓' if DEMO_FILE.exists() else '✗'}")
    print(f"    Production: {PROD_FILE} {'✓' if PROD_FILE.exists() else '✗'}")
    print("=" * 50)


def main():
    parser = argparse.ArgumentParser(
        description="Toggle between demo and production detection thresholds"
    )
    
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--status", "-s", action="store_true",
                       help="Show current mode")
    group.add_argument("--demo", "-d", action="store_true",
                       help="Switch to demo mode (sensitive)")
    group.add_argument("--prod", "-p", action="store_true",
                       help="Switch to production mode")
    
    args = parser.parse_args()
    
    if args.status:
        show_status()
    elif args.demo:
        switch_to_demo()
        print("\n  ⚠️  Restart IDS runtime to apply changes!")
    elif args.prod:
        switch_to_prod()
        print("\n  ⚠️  Restart IDS runtime to apply changes!")


if __name__ == "__main__":
    main()
