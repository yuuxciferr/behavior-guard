#!/bin/bash
# Runs inside the sandbox. Usage: run.sh fetch|observe npm|pypi SPEC
# "fetch" has the real network but never runs package code.
# "observe" runs package code, and only the pretend internet answers it.
#
# "observe" starts as root, with almost no powers, so that the recorder and its
# files belong to root. Package code always runs as "dev" and can't touch them.
set -u
action=$1 ecosystem=$2 spec=$3
cd /work

export HOME=/home/dev USER=dev
# Keep npm away from ~/.npmrc, so that any read of it comes from the package.
export npm_config_userconfig=/tmp/npmrc npm_config_cache=/tmp/npm-cache
export npm_config_update_notifier=false npm_config_audit=false npm_config_fund=false
# npm would otherwise write hundreds of randomly named cache files, all noise to us.
export NODE_DISABLE_COMPILE_CACHE=1
export PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1

SYSCALLS=execve,execveat,open,openat,openat2,creat,connect,sendto,sendmsg,sendmmsg
SYSCALLS+=,rename,renameat,renameat2,link,linkat,symlink,symlinkat,io_uring_setup

as_dev() { setpriv --reuid dev --regid dev --clear-groups "$@"; }

count=0
extra=()  # more strace options, for the "later" phase
trace() {  # trace PHASE SECONDS COMMAND... -> /trace/PHASE@N.<pid>, one file per process
  local phase=$1 seconds=$2 run
  shift 2
  count=$((count + 1)) run="$phase@$count"
  [ -e "/trace/$phase-start.log" ] || date +%s.%N > "/trace/$phase-start.log"
  timeout --kill-after=5 "$seconds" \
    strace -u dev "${extra[@]}" -ff -qq -xx -yy -s 1024 -e trace=$SYSCALLS -e signal=none \
    -o "/trace/$run" "$@" </dev/null >"/trace/$run-output.log" 2>&1 3>/trace/progress
  echo $? > "/trace/$phase-exit.log"
  # Nothing may live on: it would no longer be traced.
  as_dev bash -c 'kill -9 -1' 2>/dev/null
}

use() {  # use PHASE SECONDS COMMAND... : call the package's functions
  local phase=$1 seconds=$2 last skip=()
  shift 2
  # A function that kills or freezes the program is left out of the next try.
  for _ in 1 2 3 4; do
    trace "$phase" "$seconds" "$@" "${skip[@]}"
    last=$(tail -n 1 /trace/progress | head -c 2000)
    printf '%s\n' "$last" > "/trace/$phase-progress.log"
    [[ $last == '{"calling":'* ]] || break
    skip+=("$(python3 -I -c 'import json, sys; print(json.loads(sys.argv[1])["calling"])' "$last")")
  done
}

commands() {  # commands PROGRAM... : run command-line tools, asking for help and then plainly
  local program ran=0
  for program in "${@:1:5}"; do
    trace commands 6 "$program" --help
    trace commands 6 "$program"
    ran=$((ran + 1))
  done
  echo "$ran" > /trace/commands-count.log
}

later() {  # the same again, two months from now, skipping every wait
  extra=(-E LD_PRELOAD=/usr/lib/skipwait.so -E SKIPWAIT_DAYS=60)
  use later 20 "$@"
  extra=()
}

observe-npm() {
  local name programs
  name=$(as_dev node -p 'Object.keys(require("/work/package.json").dependencies)[0]')
  trace install 60 npm rebuild --foreground-scripts
  trace import 30 node -e 'import(process.argv[1])' "$name"
  local call=(node --input-type=module -e "$(cat /use.mjs)" "$name")
  use use 10 "${call[@]}"
  mapfile -t programs < <(as_dev node -e '
    const path = require("path"), folder = path.join("/work/node_modules", process.argv[1]);
    const { bin = {} } = JSON.parse(require("fs").readFileSync(path.join(folder, "package.json")));
    const files = typeof bin === "string" ? [bin] : Object.values(bin);
    for (const file of new Set(files.map((file) => path.join(folder, file)))) console.log(file);
  ' "$name")
  [ ${#programs[@]} -gt 0 ] && as_dev chmod +x "${programs[@]}"
  commands "${programs[@]}"
  later "${call[@]}"
}

observe-pypi() {
  local modules programs
  as_dev python3 -m venv venv
  as_dev mkdir /tmp/pip-install  # keeps pip's temporary files apart from the package's
  extra=(-E TMPDIR=/tmp/pip-install)
  trace install 60 venv/bin/pip install --no-index --find-links wheels "$spec"
  extra=()
  # Python runs .pth files whenever it starts, before any import.
  trace startup 30 venv/bin/python -c pass
  # Found with the system Python, so the package's own code stays asleep.
  mapfile -t modules < <(as_dev python3 -I -S /modules.py modules "$spec" venv/lib/python3*/site-packages)
  mapfile -t programs < <(as_dev python3 -I -S /modules.py commands "$spec" venv/lib/python3*/site-packages)
  if [ ${#modules[@]} -gt 0 ]; then
    # One Python for all modules; one that fails must not stop the others.
    trace import 30 venv/bin/python /import_all.py "${modules[@]}"
    local call=(venv/bin/python /use.py "$(IFS=,; echo "${modules[*]}")")
    use use 15 "${call[@]}"
  fi
  commands "${programs[@]}"
  if [ ${#modules[@]} -gt 0 ]; then later "${call[@]}"; fi
}

case $action-$ecosystem in
  fetch-npm)
    echo '{"private":true}' > package.json
    npm install --ignore-scripts --install-links --no-bin-links "$spec" ;;
  fetch-pypi)
    # Wheels only: building a source package would run its code here.
    pip3 download --only-binary=:all: --dest wheels "$spec" ;;
  observe-*)
    exec 4>&1 >&2
    "observe-$ecosystem"
    tar --create --directory=/trace . >&4 ;;  # the only way out for the recording
  *) echo "unknown action: $action $ecosystem" >&2; exit 2 ;;
esac
