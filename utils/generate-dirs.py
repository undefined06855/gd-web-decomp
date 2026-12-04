import subprocess
import os

print("making directories...")
for name in os.listdir("./binaries"):
    print(name)
    if name.endswith(".i64"): continue
    if name.endswith(".idb"): continue
    if name.endswith(".id0"): continue
    if name.endswith(".id1"): continue
    if name.endswith(".id2"): continue
    if name.endswith(".nam"): continue
    if name.endswith(".til"): continue
    if name.endswith(".$$$"): continue
    subprocess.run(["mkdir", f"./output/{name}"])
    subprocess.run(["mkdir", f"./output/{name}/data"])
print("done")
