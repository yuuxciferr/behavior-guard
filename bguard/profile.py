"""A profile is everything one package version did, over one or more runs."""
import json
import os
import re
from dataclasses import dataclass, field

from . import events, sandbox, traffic

SEVERITY = {"leak": "HIGH", "secret": "HIGH", "persist": "HIGH", "network": "HIGH", "evade": "HIGH",
            "exec": "MEDIUM", "write": "MEDIUM", "read": "LOW"}
ORDER = ["HIGH", "MEDIUM", "LOW"]


@dataclass
class Seen:
    phases: list  # the phases the event showed up in, over all runs
    runs: int     # how many of the runs it showed up in


@dataclass
class Profile:
    ecosystem: str
    spec: str
    runs: int
    events: dict = field(default_factory=dict)    # {Event: Seen}
    problems: list = field(default_factory=list)  # what we could not watch
    used: dict = field(default_factory=dict)      # how much of the package we tried
    traffic: list = field(default_factory=list, compare=False)  # the last run's, not saved

    def add_run(self, found):
        for event, phases in found.items():
            seen = self.events.setdefault(event, Seen([], 0))
            seen.phases = sorted({*seen.phases, *phases})
            seen.runs += 1

    def fold_random(self):
        """Give paths with a different random part in every run one shared name.

        /tmp/x-ab12/log in run 1 and /tmp/x-zw76/log in run 2 are the same habit.
        A name that repeats is never folded, so /tmp/payload stays visible.
        """
        if self.runs < 2:
            return
        groups = {}
        for event, seen in self.events.items():
            if event.kind in ("write", "read", "exec") and seen.runs == 1:
                parts = event.detail.split("/")
                for spot, name in enumerate(parts):
                    around = (event.kind, *parts[:spot], len(name), *parts[spot + 1:])
                    groups.setdefault((spot, around), []).append(event)
        for (spot, _), found in groups.items():
            found = [event for event in found if event in self.events]
            if len(found) < self.runs:
                continue
            phases = {phase for event in found for phase in self.events.pop(event).phases}
            names = [event.detail.split("/")[spot] for event in found]
            # Keep the fixed start, up to its last separator: "install-ab12" -> "install-".
            fixed = re.match(r"(.*[-_.])?", os.path.commonprefix(names)).group()
            parts = found[0].detail.split("/")
            parts[spot] = f"{fixed}<{len(names[0]) - len(fixed)} random letters>"
            folded = events.Event(found[0].kind, "/".join(parts))
            self.events[folded] = Seen(sorted(phases), self.runs)

    def new_since(self, old):
        """Events that no run of the old version produced.

        One sighting in the old version is enough to call something normal.
        One sighting in the new version is enough to report it, because
        malware may well act only some of the time.
        """
        return {event: seen for event, seen in self.events.items() if event not in old.events}


def without_version(found, spec):
    """`tool --service=1.2.3` changes in every release without meaning anything."""
    version = re.search(r"(?:@|==)(\d[\w.+-]*)$", spec)
    if not version:
        return found
    pattern = re.compile(rf"(?<![\w.]){re.escape(version.group(1))}(?![\w.])")
    result = {}
    for event, phases in found.items():
        if event.kind in ("exec", "write", "read"):
            event = event._replace(detail=pattern.sub("<version>", event.detail))
        result[event] = sorted({*phases, *result.get(event, [])})
    return result


def record(ecosystem, spec, runs):
    profile = Profile(ecosystem, spec, runs)
    problems = set()
    for _ in range(runs):
        watched = sandbox.observe(ecosystem, spec)
        profile.traffic = watched.traffic
        if watched.used["functions"] >= profile.used.get("functions", 0):
            profile.used = watched.used
        profile.add_run(without_version(events.collect(watched.traces), spec)
                        | traffic.collect(watched.traffic, watched.starts, watched.decoys))
        if "import" not in watched.traces:
            problems.add("found nothing to import")
        problems.update(f"the {phase} phase ended with code {code}"
                        for phase, code in watched.exits.items()
                        if code != 0 and phase in ("install", "startup", "import"))
    profile.fold_random()
    profile.problems = sorted(problems)
    return profile


def event_rows(found):
    """Most severe first, ready for JSON or for printing."""
    rows = [{"severity": SEVERITY[event.kind], "kind": event.kind, "detail": event.detail,
             "phases": seen.phases, "runs": seen.runs} for event, seen in found.items()]
    return sorted(rows, key=lambda row: (ORDER.index(row["severity"]), row["kind"], row["detail"]))


def save(profile, path):
    data = {"ecosystem": profile.ecosystem, "spec": profile.spec, "runs": profile.runs,
            "problems": profile.problems, "used": profile.used,
            "events": event_rows(profile.events)}
    with open(path, "w") as file:
        json.dump(data, file, indent=2)
        file.write("\n")


def load(path):
    with open(path) as file:
        data = json.load(file)
    found = {events.Event(row["kind"], row["detail"]): Seen(row["phases"], row["runs"])
             for row in data["events"]}
    return Profile(data["ecosystem"], data["spec"], data["runs"], found, data["problems"],
                   data.get("used", {}))
