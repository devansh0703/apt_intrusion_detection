#!/usr/bin/env python3
"""
Continuous attack generator for demonstration - generates attacks every 30 seconds
"""
import time
import subprocess
import sys

print("""
╔══════════════════════════════════════════════════════════════════╗
║         🎯 CONTINUOUS ATTACK DEMONSTRATION MODE 🎯               ║
╚══════════════════════════════════════════════════════════════════╝

This script will inject APT attack chains every 30 seconds.
Watch the alerts appear in real-time at: http://localhost:3000

Press Ctrl+C to stop.

""")

try:
    round_num = 1
    while True:
        print(f"\n{'='*70}")
        print(f"🎯 INJECTING ATTACK ROUND #{round_num}")
        print(f"{'='*70}\n")
        
        # Run the injection script
        result = subprocess.run(
            ["python3", "/workspaces/codespaces-blank/inject_attacks.py"],
            capture_output=False
        )
        
        if result.returncode == 0:
            print(f"\n✅ Round #{round_num} complete!")
            print(f"⏰ Next attack in 30 seconds...")
            print(f"🔍 Check http://localhost:3000 for live alerts!\n")
        else:
            print(f"\n⚠️  Round #{round_num} had errors")
        
        round_num += 1
        
        # Wait before next round
        time.sleep(30)
        
except KeyboardInterrupt:
    print("\n\n╔══════════════════════════════════════════════════════════════════╗")
    print("║              🛑 ATTACK SIMULATION STOPPED 🛑                    ║")
    print("╚══════════════════════════════════════════════════════════════════╝\n")
    print(f"Total attack rounds completed: {round_num - 1}")
    print(f"Check http://localhost:3000 for all detected threats!\n")
    sys.exit(0)
