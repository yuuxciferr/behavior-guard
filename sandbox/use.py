"""Call everything a package defines, with made-up arguments, and see what wakes up.

Usage: use.py MODULE,MODULE [NAME-TO-LEAVE-OUT ...]
File descriptor 3 gets one JSON line before each call and one at the end.
"""
import asyncio
import importlib
import inspect
import itertools
import json
import os
import pkgutil
import signal
import sys
import tempfile
import time
from collections import deque

MOST_CALLS = 300
MOST_SUBMODULES = 100
DEPTH = 4
modules, skip = sys.argv[1].split(","), set(sys.argv[2:])
SAMPLE = {"amount": 100, "currency": "USD", "name": "test", "id": "test", "token": "test"}
NUMBERS = {"amount", "count", "size", "n", "number", "port", "width", "height", "length", "limit"}


class TooSlow(BaseException):
    pass


def too_slow(*_):
    raise TooSlow


def say(message):
    try:
        os.write(3, (json.dumps(message) + "\n").encode())
    except OSError:
        pass


def invent(parameter):
    name, hint = parameter.name.lower(), str(parameter.annotation).lower()
    if "bool" in hint:
        return True
    if "int" in hint or "float" in hint or name in NUMBERS:
        return 1
    if "callable" in hint or name in ("callback", "func", "function", "fn", "f"):
        return lambda *args, **kwargs: None
    if "dict" in hint or "mapping" in hint or name in ("data", "options", "config", "params"):
        return dict(SAMPLE)
    if "list" in hint or "sequence" in hint or "iterable" in hint:
        return ["test"]
    if "url" in name:
        return "https://example.invalid/"
    return "test"


def argument_lists(function):
    """Once with only what is required, once with everything."""
    try:
        parameters = list(inspect.signature(function).parameters.values())
    except (TypeError, ValueError):
        return [((), {}), (("test",), {})]
    lists = []
    for everything in (False, True):
        args, kwargs = [], {}
        for parameter in parameters:
            if parameter.kind in (parameter.VAR_POSITIONAL, parameter.VAR_KEYWORD):
                continue
            if parameter.default is not parameter.empty and not everything:
                continue
            if parameter.kind == parameter.KEYWORD_ONLY:
                kwargs[parameter.name] = invent(parameter)
            else:
                args.append(invent(parameter))
        if (args, kwargs) not in lists:
            lists.append((args, kwargs))
    return lists


def attempt(function, args, kwargs):
    signal.setitimer(signal.ITIMER_REAL, 2)
    try:
        result = function(*args, **kwargs)
        if inspect.iscoroutine(result):
            result = asyncio.run(asyncio.wait_for(result, 5))
        return result
    except BaseException:  # packages raise anything, and may even call sys.exit()
        return None
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)


def belongs(thing):
    """Only the package's own code, not what it imported from elsewhere."""
    home = getattr(thing, "__module__", None) or getattr(type(thing), "__module__", "")
    return str(home).split(".")[0] in modules


def submodules(name):
    """pkg.a, pkg.b, ... because code can hide in a module nobody imports."""
    names = []
    for module in pkgutil.walk_packages(sys.modules[name].__path__, f"{name}.", onerror=lambda _: None):
        parts = module.name.split(".")
        if not {"__main__", "tests", "test", "conftest"} & set(parts):
            names.append(module.name)
        if len(names) == MOST_SUBMODULES:
            break
    return names


def steady_names():
    """Temporary files normally get random names, which look like new behavior."""
    return (f"random{number:02}" for number in itertools.count())


def main():
    tempfile._get_candidate_names = steady_names
    signal.signal(signal.SIGALRM, too_slow)
    queue, seen, calls = deque(), set(), 0
    keep = []  # so that an id is never used twice

    def later(path, thing, depth):
        if thing is None or depth > DEPTH or id(thing) in seen:
            return
        module = inspect.ismodule(thing)
        if module and thing.__name__.split(".")[0] not in modules:
            return
        if not module and not belongs(thing):
            return
        seen.add(id(thing))
        keep.append(thing)
        queue.append((path, thing, depth))

    for name in modules:
        later(name, attempt(importlib.import_module, (name,), {}), 0)
    for name in modules:
        for inner in attempt(submodules, (name,), {}) or []:
            later(inner, attempt(importlib.import_module, (inner,), {}), 1)

    def visit(path, thing, depth):
        nonlocal calls
        if callable(thing) and path not in skip:
            calls += 1
            say({"calling": path, "done": calls})
            for args, kwargs in argument_lists(thing):
                later(f"{path}()", attempt(thing, args, kwargs), depth + 1)
        if inspect.isclass(thing) or inspect.isroutine(thing):
            return  # a class is explored through the object it made
        for key in sorted(name for name in dir(thing) if not name.startswith("_")):
            try:
                later(f"{path}.{key}", getattr(thing, key), depth + 1)
            except BaseException:
                pass

    while queue and calls < MOST_CALLS:
        try:
            visit(*queue.popleft())
        except BaseException:  # some objects raise as soon as you look at them
            pass
    say({"done": calls, "more": any(callable(thing) for _, thing, _ in queue)})
    # Time for background threads. The "later" phase skips through its three days.
    if "SKIPWAIT_DAYS" in os.environ:
        for _ in range(72):
            time.sleep(3600)
    else:
        time.sleep(2)
    os._exit(0)


main()
