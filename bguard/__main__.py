"""Command line: bguard run ... shows one version, bguard diff ... compares two."""
import argparse
import sys

from . import events, sandbox

SEVERITY = {"secret": "HIGH", "persist": "HIGH", "network": "HIGH", "evade": "HIGH",
            "exec": "MEDIUM", "write": "MEDIUM", "read": "LOW"}
ORDER = ["HIGH", "MEDIUM", "LOW"]
SENTENCE = {
    "secret": "touches a secret: {}",
    "persist": "writes a file that runs again later: {}",
    "network": "uses the network: {}",
    "evade": "uses a feature that hides from tracing: {}",
    "exec": "starts a program: {}",
    "write": "writes outside its folder: {}",
    "read": "reads from your home folder: {}",
}


def watch(ecosystem, spec):
    print(f"Watching {spec} ...", file=sys.stderr)
    traces, exits = sandbox.observe(ecosystem, spec)
    if "import" not in traces:
        print(f"  warning: found nothing to import in {spec}", file=sys.stderr)
    for phase, code in exits.items():
        if code != 0:
            print(f"  warning: the {phase} phase ended with code {code}", file=sys.stderr)
    return events.collect(traces)


def show(found):
    def rank(item):
        return ORDER.index(SEVERITY[item[0].kind]), item[0]

    for event, phases in sorted(found.items(), key=rank):
        detail = event.detail if len(event.detail) < 160 else event.detail[:157] + "..."
        text = SENTENCE[event.kind].format(ascii(detail)[1:-1])
        print(f"  {SEVERITY[event.kind]:<6} [{', '.join(phases)}] {text}")


def main():
    parser = argparse.ArgumentParser(prog="bguard")
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("run", help="show what one version does")
    two = commands.add_parser("diff", help="show what the new version does that the old did not")
    for command in (one, two):
        command.add_argument("ecosystem", choices=["npm", "pypi"])
    one.add_argument("spec", help="name@1.0.0 (npm), name==1.0.0 (pypi), or a local package")
    two.add_argument("old")
    two.add_argument("new")
    args = parser.parse_args()

    try:
        sandbox.build_image()
        if args.command == "run":
            found = watch(args.ecosystem, args.spec)
            print(f"\n{args.spec} did {len(found)} notable things:")
            show(found)
            return 0
        old = watch(args.ecosystem, args.old)
        new = watch(args.ecosystem, args.new)
    except sandbox.SandboxError as error:
        print(f"The sandbox failed:\n{error}", file=sys.stderr)
        return 2

    added = {event: phases for event, phases in new.items() if event not in old}
    if not added:
        print(f"\nNo new behavior in {args.new}.")
        return 0
    print(f"\nNew behavior in {args.new}:")
    show(added)
    return 1 if any(SEVERITY[event.kind] == "HIGH" for event in added) else 0


if __name__ == "__main__":
    sys.exit(main())
