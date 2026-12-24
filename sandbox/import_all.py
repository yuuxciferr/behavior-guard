"""Import every module named on the command line, and report failures."""
import importlib
import sys
import traceback

failed = False
for module in sys.argv[1:]:
    try:
        importlib.import_module(module)
    except BaseException:  # a package may even call sys.exit() on import
        traceback.print_exc()
        failed = True
sys.exit(failed)
