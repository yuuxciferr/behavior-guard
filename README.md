# bguard: package behavior guard

Runs two versions of an npm or PyPI package in a sandbox and prints what the new one does that the old one did not.

```
$ python3 -m bguard diff npm examples/npm-demo-1.0.0 examples/npm-demo-1.0.1

New behavior in examples/npm-demo-1.0.1:
  HIGH   [import] uses the network: lookup collector.bguard-demo.invalid
  HIGH   [import] touches a secret: /home/dev/.ssh/id_ed25519
```

## Try it

You need Linux, Docker and Python 3.10 or newer. There is nothing to pip install.

```
python3 examples/build_wheels.py      # makes the two PyPI demo packages
python3 -m bguard diff npm examples/npm-demo-1.0.0 examples/npm-demo-1.0.1
python3 -m bguard diff pypi examples/bguard_demo-1.0.0-py3-none-any.whl examples/bguard_demo-1.0.1-py3-none-any.whl
python3 -m bguard diff pypi requests==2.32.3 requests==2.32.4
python3 -m bguard run npm esbuild@0.25.0
```

## Repeat runs and saved baselines

Each version is watched twice by default. Files whose names change in every run get one shared name, so they don't raise false alarms. Something the new version did in only some of its runs is still reported, for example `(in 1 of 3 runs)`, because malware may act only some of the time.

```
python3 -m bguard run npm esbuild@0.28.1 --save esbuild.json      # keep a baseline
python3 -m bguard diff npm esbuild.json esbuild@0.28.2 --runs 3 --report result.json
```

If the result says `Incomplete`, part of the package failed to run, so "no new behavior" covers only what did run. Some packages fail because their install needs a real download.

## The pretend internet

While package code runs, its only network is a second container that pretends to be every server in the world. All names exist, every IPv4 address and TCP port answers, and HTTPS works because the sandbox trusts our certificates. Nothing leaves your computer.

```
python3 -m bguard diff npm examples/npm-demo-1.0.0 examples/npm-demo-1.0.2
python3 -m bguard run npm examples/npm-demo-1.0.2 --traffic    # also print what it sent
```

`SENDS OUT` means a decoy secret was found in the traffic. The decoys are new random values in every run, and we look through base64, base32, hex, URL encoding, gzip and zlib, up to three layers deep.

What it cannot see: secrets the package encrypts first, and what happens after a real server's answer, because ours only ever says `{}`. An install that downloads a program therefore fails, and the result says `Incomplete`. IPv6 addresses don't answer, but the attempt is still reported.

## Tests

```
python3 -m unittest tests.test_events tests.test_traffic     # instant
python3 -m unittest tests.test_sandbox    # one to two minutes, needs Docker
python3 -m tools.survey                   # 30 real updates, needs Docker and the network
```

The first run builds the sandbox image, which takes a minute or so. `diff` exits with 1 when it finds something HIGH, 0 when it does not, and 2 when the sandbox itself failed.

The demo packages are harmless. They open decoy files, throw the contents away, and look up a name that cannot exist.

## Reading order

1. `sandbox/run.sh`: what happens inside the container.
2. `bguard/sandbox.py`: how the container is locked down.
3. `bguard/events.py`: how raw system calls become events.
4. `internet/start.sh` and `internet/server.py`: the pretend internet.
5. `bguard/traffic.py`: how stolen decoys are recognized.
6. `bguard/profile.py`: how repeat runs are combined and versions compared.
7. `bguard/__main__.py`: the command line.

## Do not run real malware with this yet

A container shares its kernel with your computer, so a kernel exploit could get out. Use the demo packages and ordinary published packages until the sandbox runs in a virtual machine.

If your network needs a proxy or its own certificate, pass extra `docker run` options for the download step in `BGUARD_FETCH_ARGS`.
