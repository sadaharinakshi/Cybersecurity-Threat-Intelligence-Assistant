import json

with open("enterprise-attack.json", "r", encoding="utf-8") as f:
    data = json.load(f)

datacomponents = [o for o in data["objects"] if o.get("type") == "x-mitre-data-component"]

for dc in datacomponents[:3]:
    print(dc.get("name"))
    print(json.dumps(dc.get("x_mitre_log_sources"), indent=2))
    print("---")