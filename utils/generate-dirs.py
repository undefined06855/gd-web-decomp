import subprocess
import os

print("making directories...")
for name in os.listdir("./binaries"):
    print(name)
    subprocess.run(["mkdir", f"./output/{name}"])
    subprocess.run(["mkdir", f"./output/{name}/data"])
print("done")
