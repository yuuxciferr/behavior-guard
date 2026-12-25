"""Print the importable modules, or the commands, of an installed distribution."""
import importlib.metadata
import re
import sys

wanted, spec, site_packages = sys.argv[1:4]
if spec.endswith(".whl"):
    name = spec.rsplit("/", 1)[-1].split("-")[0]
else:
    name = re.split(r"[=<>!~\[; ]", spec)[0]


def normal(text):
    return re.sub(r"[-_.]+", "-", text).lower()


def modules(dist):
    for file in dist.files or []:
        parts = file.parts
        if len(parts) == 1 and file.suffix == ".py":
            yield file.stem
        elif len(parts) == 2 and parts[1] == "__init__.py":
            yield parts[0]


def commands(dist):
    for entry in dist.entry_points:
        if entry.group == "console_scripts" and re.fullmatch(r"[\w.-]+", entry.name):
            yield f"/work/venv/bin/{entry.name}"


for dist in importlib.metadata.distributions(path=[site_packages]):
    if normal(dist.metadata["Name"]) == normal(name):
        if wanted == "modules":
            found = {module for module in modules(dist) if module.isidentifier()}
        else:
            found = set(commands(dist))
        for item in sorted(found):
            print(item)
