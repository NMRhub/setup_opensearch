# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Quick structural inspection of export.ndjson."""
import json

with open("export.ndjson") as f:
    objs = [json.loads(l) for l in f if l.strip()]

for o in objs:
    if o.get("type") == "dashboard":
        panels = json.loads(o["attributes"]["panelsJSON"])
        print("DASHBOARD", o["id"], o["attributes"].get("title"))
        for p in panels[:4]:
            print("  panel keys:", sorted(p.keys()), "type:", p.get("type"))
            print("  embeddableConfig keys:", sorted(p.get("embeddableConfig", {}).keys()))
        print("  refs:", [(r["type"], r["name"]) for r in o.get("references", [])][:6])
        print("  attr keys:", sorted(o["attributes"].keys()))
        break

for o in objs:
    if o.get("type") == "lens":
        print("\nLENS", o["attributes"].get("visualizationType"), o["id"])
        print(" attr keys:", sorted(o["attributes"].keys()))
        st = o["attributes"]["state"]
        print(" state keys:", sorted(st.keys()))
        print(" refs:", o.get("references"))
        print(" vis:", json.dumps(st["visualization"])[:800])
        layers = st["datasourceStates"]["formBased"]["layers"]
        for lid, layer in layers.items():
            print(" layer", lid, "cols:")
            for cid, col in layer["columns"].items():
                print("   ", cid[:8], col.get("operationType"), col.get("sourceField"), "bucketed" if col.get("isBucketed") else "")
        break

for o in objs:
    if o.get("type") == "index-pattern":
        print("\nINDEX-PATTERN attr keys:", sorted(o["attributes"].keys()))
        break

for o in objs:
    if o.get("type") == "visualization":
        print("\nVIS attr keys:", sorted(o["attributes"].keys()))
        print(" refs:", o.get("references"))
        break

# summary/null-type line
for o in objs:
    if "type" not in o:
        print("\nNO-TYPE LINE:", json.dumps(o)[:300])
