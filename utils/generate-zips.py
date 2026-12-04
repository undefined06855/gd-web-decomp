import subprocess

print("zipping...")
subprocess.run(["zip", "-r", "./output/sources.zip", "./output", "-i", "*.cpp"])
subprocess.run(["zip", "-r", "./output/assemblies.zip", "./output", "-i", "*.asm"])
subprocess.run(["zip", "-r", "./output/assemblies-and-sources.zip", "./output", "-i", "*.asm", "*.cpp"])
subprocess.run(["zip", "-r", "./output/datas.zip", "./output", "-i", "*.json"])
print("done")
