"""
Quick inspection script: loads enterprise-attack.json and prints the first
5 objects of each distinct STIX `type` found in the bundle, so you can see
the real shape of each object type before writing ingestion logic.

Usage:
    python3 inspect_attack_json.py /path/to/enterprise-attack.json
    python3 inspect_attack_json.py            # defaults to ./enterprise-attack.json
"""

import json
import sys
from collections import defaultdict


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "enterprise-attack.json"

    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    objects = data.get("objects", [])
    print(f"Loaded {len(objects)} total objects from: {path}\n")

    # Group objects by their STIX 'type' field
    by_type = defaultdict(list)
    for obj in objects:
        obj_type = obj.get("type", "UNKNOWN")
        by_type[obj_type].append(obj)

    # Print a count summary first — useful on its own to see the shape of the file
    print("=" * 60)
    print("OBJECT TYPE COUNTS")
    print("=" * 60)
    for obj_type in sorted(by_type.keys()):
        print(f"  {obj_type:35s} {len(by_type[obj_type])}")
    print()

    # Then print the first 5 full objects for each type
    for obj_type in sorted(by_type.keys()):
        print("=" * 60)
        print(f"TYPE: {obj_type}  (showing up to 5 of {len(by_type[obj_type])})")
        print("=" * 60)
        for i, obj in enumerate(by_type[obj_type][:5]):
            print(f"\n--- {obj_type} #{i + 1} ---")
            print(json.dumps(obj, indent=2, ensure_ascii=False))
        print()


if __name__ == "__main__":
    main()