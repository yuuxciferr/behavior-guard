"""Print the importable top-level modules of an installed distribution."""
import importlib.metadata
import re
import sys

spec, site_packages = sys.argv[1:3]
if spec.endswith(".whl"):
    name = spec.rsplit("/", 1)[-1].split("-")[0]
else:
    name = re.split(r"[=<>!~\[; ]", spec)[0]


def normal(text):
    return re.sub(r"[-_.]+", "-", text).lower()


for dist in importlib.metadata.distributions(path=[site_packages]):
    if normal(dist.metadata["Name"]) != normal(name):
        continue
    modules = set()
    for file in dist.files or []:
        parts = file.parts
        if len(parts) == 1 and file.suffix == ".py":
            modules.add(file.stem)
        elif len(parts) == 2 and parts[1] == "__init__.py":
            modules.add(parts[0])
    print("\n".join(sorted(m for m in modules if m.isidentifier())))
