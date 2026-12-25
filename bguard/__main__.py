"""Command line: bguard run ... shows one version, bguard diff ... compares two."""
import argparse
import base64
import json
import sys

from . import profile, sandbox, traffic

SENTENCE = {
    "leak": "SENDS OUT {}",
    "secret": "touches a secret: {}",
    "persist": "writes a file that runs again later: {}",
    "network": "uses the network: {}",
    "evade": "uses a feature that hides from tracing: {}",
    "exec": "starts a program: {}",
    "write": "writes outside its folder: {}",
    "read": "reads from your home folder: {}",
}


def watch(ecosystem, spec, runs):
    if spec.endswith(".json"):
        saved = profile.load(spec)
        if saved.ecosystem != ecosystem:
            raise SystemExit(f"{spec} holds a {saved.ecosystem} package, not {ecosystem}")
        return saved
    print(f"Watching {spec}, {runs} run(s) ...", file=sys.stderr)
    watched = profile.record(ecosystem, spec, runs)
    for problem in watched.problems:
        print(f"  warning: {problem}", file=sys.stderr)
    return watched


def show(found, runs):
    for row in profile.event_rows(found):
        detail = row["detail"] if len(row["detail"]) < 160 else row["detail"][:157] + "..."
        text = SENTENCE[row["kind"]].format(ascii(detail)[1:-1])
        rare = f" (in {row['runs']} of {runs} runs)" if row["runs"] < runs else ""
        print(f"  {row['severity']:<6} [{', '.join(row['phases'])}] {text}{rare}")


def exercised(watched):
    """How much we tried. Silence means little if we hardly touched the package."""
    used = watched.used
    more = " (there are more)" if used.get("more") else ""
    return (f"Tried {used.get('functions', 0)} functions{more} "
            f"and {used.get('commands', 0)} commands of {watched.spec}.")


def show_traffic(entries):
    for entry in entries:
        event = traffic.describe(entry)
        if event:
            print(f"\n--- {ascii(event.detail)[1:-1]}")
            body = base64.b64decode(entry.get("body", ""))
            print(ascii(body[:1000].decode("latin-1"))[1:-1] or "(nothing sent)")


def positive(text):
    number = int(text)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def main():
    parser = argparse.ArgumentParser(prog="bguard")
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("run", help="show what one version does")
    two = commands.add_parser("diff", help="show what the new version does that the old did not")
    for command in (one, two):
        command.add_argument("ecosystem", choices=["npm", "pypi"])
        command.add_argument("--runs", type=positive, default=2,
                             help="times to watch each version (default: 2)")
    one.add_argument("spec", help="name@1.0.0 (npm), name==1.0.0 (pypi), or a local package")
    one.add_argument("--save", metavar="FILE.json", help="keep the profile, to use with diff later")
    one.add_argument("--traffic", action="store_true", help="also print what the package sent")
    two.add_argument("old", help="a package, or a profile saved with run --save")
    two.add_argument("new", help="a package, or a profile saved with run --save")
    two.add_argument("--report", metavar="FILE.json", help="also write the result as JSON")
    args = parser.parse_args()

    try:
        sandbox.build_image()
        if args.command == "run":
            watched = watch(args.ecosystem, args.spec, args.runs)
            print(f"\n{watched.spec} did {len(watched.events)} notable things:")
            show(watched.events, watched.runs)
            print(exercised(watched))
            if args.traffic:
                show_traffic(watched.traffic)
            if args.save:
                profile.save(watched, args.save)
            return 0
        old = watch(args.ecosystem, args.old, args.runs)
        new = watch(args.ecosystem, args.new, args.runs)
    except sandbox.SandboxError as error:
        print(f"The sandbox failed:\n{error}", file=sys.stderr)
        return 2

    added = new.new_since(old)
    if args.report:
        with open(args.report, "w") as file:
            json.dump({"ecosystem": args.ecosystem, "old": old.spec, "new": new.spec,
                       "problems": {"old": old.problems, "new": new.problems},
                       "used": {"old": old.used, "new": new.used},
                       "new_behavior": profile.event_rows(added)}, file, indent=2)
            file.write("\n")
    if added:
        print(f"\nNew behavior in {new.spec}:")
        show(added, new.runs)
    else:
        print(f"\nNo new behavior in {new.spec}.")
    print(exercised(new))
    if added and old.problems:
        print("The old version did not run fully, so some of this may not really be new.")
    for side in (old, new):
        if side.problems:
            print(f"Incomplete: {side.spec} did not run fully ({'; '.join(side.problems)}).")
    return 1 if any(profile.SEVERITY[event.kind] == "HIGH" for event in added) else 0


if __name__ == "__main__":
    sys.exit(main())
