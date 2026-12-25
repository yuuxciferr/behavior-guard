#!/bin/bash
# Runs inside the sandbox. Usage: run.sh fetch|observe npm|pypi SPEC
# "fetch" has a network but never runs package code.
# "observe" runs package code, and only the pretend internet answers it.
set -u
action=$1 ecosystem=$2 spec=$3
cd /work

# Keep npm away from ~/.npmrc, so that any read of it comes from the package.
export npm_config_userconfig=/tmp/npmrc npm_config_cache=/tmp/npm-cache
export npm_config_update_notifier=false npm_config_audit=false npm_config_fund=false
# npm would otherwise write hundreds of randomly named cache files, all noise to us.
export NODE_DISABLE_COMPILE_CACHE=1
export PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1

SYSCALLS=execve,execveat,open,openat,openat2,creat,connect,sendto,sendmsg,sendmmsg
SYSCALLS+=,rename,renameat,renameat2,link,linkat,symlink,symlinkat,io_uring_setup

trace() {  # trace PHASE COMMAND...  -> one file per process: /trace/PHASE.<pid>
  local phase=$1; shift
  date +%s.%N > "/trace/$phase-start.log"
  timeout --kill-after=5 "${PHASE_TIMEOUT:-60}" \
    strace -ff -qq -xx -yy -s 1024 -e trace=$SYSCALLS -e signal=none \
    -o "/trace/$phase" "$@" >"/trace/$phase-output.log" 2>&1
  echo $? > "/trace/$phase-exit.log"
}

case $action-$ecosystem in
  fetch-npm)
    echo '{"private":true}' > package.json
    npm install --ignore-scripts --install-links --no-bin-links "$spec" ;;
  fetch-pypi)
    # Wheels only: building a source package would run its code here.
    pip3 download --only-binary=:all: --dest wheels "$spec" ;;

  observe-npm)
    name=$(node -p 'Object.keys(require("/work/package.json").dependencies)[0]')
    trace install npm rebuild --foreground-scripts
    trace import node -e 'import(process.argv[1])' "$name" ;;
  observe-pypi)
    python3 -m venv venv
    mkdir /tmp/pip-install  # keeps pip's temporary files apart from the package's
    TMPDIR=/tmp/pip-install trace install venv/bin/pip install --no-index --find-links wheels "$spec"
    # Python runs .pth files whenever it starts, before any import.
    trace startup venv/bin/python -c pass
    # Found with the system Python, so the package's own code stays asleep.
    # One Python for all modules; one that fails must not stop the others.
    modules=$(python3 -I -S /modules.py "$spec" venv/lib/python3*/site-packages)
    if [ -n "$modules" ]; then
      trace import venv/bin/python /import_all.py $modules
    fi ;;
  *) echo "unknown action: $action $ecosystem" >&2; exit 2 ;;
esac
