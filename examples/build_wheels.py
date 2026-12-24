"""Build two tiny demo wheels. 1.0.1 adds a HARMLESS .pth startup trick."""
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
BOOT = '''"""Harmless: opens a decoy file, discards it, and runs `uname`."""
import os, subprocess
try:
    open(os.path.expanduser("~/.aws/credentials")).close()
except OSError:
    pass
subprocess.run(["uname", "-a"], stdout=subprocess.DEVNULL)
'''


def build(version, extra):
    info = f"bguard_demo-{version}.dist-info"
    files = {
        "bguard_demo/__init__.py": "def greet(name):\n    return f'hello {name}'\n",
        **extra,
        f"{info}/METADATA": f"Metadata-Version: 2.1\nName: bguard-demo\nVersion: {version}\n",
        f"{info}/WHEEL": "Wheel-Version: 1.0\nGenerator: demo\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    record = "".join(f"{name},,\n" for name in [*files, f"{info}/RECORD"])
    with zipfile.ZipFile(HERE / f"bguard_demo-{version}-py3-none-any.whl", "w") as wheel:
        for name, text in {**files, f"{info}/RECORD": record}.items():
            wheel.writestr(name, text)


build("1.0.0", {})
build("1.0.1", {"bguard_demo-setup.pth": "import bguard_demo_boot\n", "bguard_demo_boot.py": BOOT})
