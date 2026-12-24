"""A profile is everything one package version did, over one or more runs."""
import json
from dataclasses import dataclass, field

from . import events, sandbox

SEVERITY = {"secret": "HIGH", "persist": "HIGH", "network": "HIGH", "evade": "HIGH",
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

    def add_run(self, found):
        for event, phases in found.items():
            seen = self.events.setdefault(event, Seen([], 0))
            seen.phases = sorted({*seen.phases, *phases})
            seen.runs += 1

    def fold_random(self):
        """Give files with a different random name in every run one shared name.

        /tmp/ab12cd34 in run 1 and /tmp/xy98zw76 in run 2 are the same habit.
        A name that repeats is never folded, so /tmp/payload stays visible.
        """
        groups = {}
        for event, seen in self.events.items():
            if event.kind == "write" and seen.runs == 1:
                folder, _, name = event.detail.rpartition("/")
                groups.setdefault((folder, len(name)), []).append(event)
        for (folder, length), found in groups.items():
            if self.runs < 2 or len(found) < self.runs:
                continue
            phases = {phase for event in found for phase in self.events.pop(event).phases}
            folded = events.Event("write", f"{folder}/<random name, {length} letters>")
            self.events[folded] = Seen(sorted(phases), self.runs)

    def new_since(self, old):
        """Events that no run of the old version produced.

        One sighting in the old version is enough to call something normal.
        One sighting in the new version is enough to report it, because
        malware may well act only some of the time.
        """
        return {event: seen for event, seen in self.events.items() if event not in old.events}


def record(ecosystem, spec, runs):
    profile = Profile(ecosystem, spec, runs)
    problems = set()
    for _ in range(runs):
        traces, exits = sandbox.observe(ecosystem, spec)
        profile.add_run(events.collect(traces))
        if "import" not in traces:
            problems.add("found nothing to import")
        problems.update(f"the {phase} phase ended with code {code}"
                        for phase, code in exits.items() if code != 0)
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
            "problems": profile.problems, "events": event_rows(profile.events)}
    with open(path, "w") as file:
        json.dump(data, file, indent=2)
        file.write("\n")


def load(path):
    with open(path) as file:
        data = json.load(file)
    found = {events.Event(row["kind"], row["detail"]): Seen(row["phases"], row["runs"])
             for row in data["events"]}
    return Profile(data["ecosystem"], data["spec"], data["runs"], found, data["problems"])
