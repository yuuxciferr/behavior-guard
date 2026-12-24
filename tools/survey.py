"""Compare many trusted updates. Every line it prints is a likely false alarm.

Usage: python3 -m tools.survey [--runs 2] [--jobs 3] [--out FOLDER]
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from bguard import profile, sandbox

LIST = Path(__file__).with_name("popular.txt")


def compare(line, runs, out):
    ecosystem, name, old, new = line.split()
    joiner = "@" if ecosystem == "npm" else "=="
    try:
        profiles = [profile.record(ecosystem, f"{name}{joiner}{version}", runs)
                    for version in (old, new)]
    except sandbox.SandboxError as error:
        return line, str(error)[-300:], [], []
    if out:
        for watched in profiles:
            profile.save(watched, out / f"{ecosystem}-{watched.spec}.json")
    problems = [f"{p.spec}: {problem}" for p in profiles for problem in p.problems]
    return line, None, problems, profile.event_rows(profiles[1].new_since(profiles[0]))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--runs", type=int, default=2)
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
    lines = [line for line in LIST.read_text().splitlines() if line and line[0] != "#"]
    sandbox.build_image()
    totals = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    noisy = failed = 0
    with ThreadPoolExecutor(args.jobs) as pool:
        for line, error, problems, rows in pool.map(lambda x: compare(x, args.runs, args.out), lines):
            failed += error is not None
            noisy += bool(rows)
            print(f"{line}: {'FAILED' if error else f'{len(rows)} new'}", flush=True)
            for text in [error] if error else problems:
                print(f"    ! {text}")
            for row in rows[:8]:
                print(f"    {row['severity']} {row['phases']} {row['kind']}: {row['detail'][:140]}")
            for row in rows:
                totals[row["severity"]] += 1
    print(f"\n{noisy} of {len(lines)} updates showed something new, {failed} failed. {totals}")


if __name__ == "__main__":
    main()
