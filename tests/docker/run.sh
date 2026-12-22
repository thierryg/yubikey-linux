#!/usr/bin/env bash
# Build and run the Docker validation for every target in targets.conf.
#   tests/docker/run.sh [target ...]     (default: all targets)
#   KEEP_IMAGES=0 to remove the images afterwards; JOBS=N to run N in parallel.
# Logs: tests/docker/results/<target>.log, summary: tests/docker/results/summary.txt
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
RES="$HERE/results"
JOBS="${JOBS:-3}"
mkdir -p "$RES"
command -v docker >/dev/null || { echo "docker is required" >&2; exit 2; }

mapfile -t LINES < <(grep -vE '^\s*(#|$)' "$HERE/targets.conf")
want=("$@")

run_one() {
  local name="$1" base="$2"; shift 2
  local log="$RES/$name.log" tag="yubikey-linux-validate:$name" t0=$SECONDS
  {
    echo "### build $tag from $base"
    docker build -q --build-arg BASE="$base" -t "$tag" -f "$HERE/Dockerfile" "$ROOT" &&
    echo "### run" &&
    docker run --rm --name "ykl-$name-$$" "$tag" "$@"
  } >"$log" 2>&1
  local rc=$?
  local p f s
  p=$(grep -c '^RESULT PASS' "$log"); f=$(grep -c '^RESULT FAIL' "$log"); s=$(grep -c '^RESULT SKIP' "$log")
  printf '%-11s %-30s rc=%-3s pass=%-4s fail=%-3s skip=%-3s %ss\n' "$name" "$base" "$rc" "$p" "$f" "$s" "$((SECONDS - t0))" | tee -a "$RES/summary.txt"
  [ "${KEEP_IMAGES:-1}" = 1 ] || docker rmi -f "$tag" >/dev/null 2>&1
  return "$rc"
}

echo "# $(date -Is) yubikey-linux docker validation" >"$RES/summary.txt"
pids=() ; status=0
for line in "${LINES[@]}"; do
  read -r name base opts <<<"$line"
  if [ ${#want[@]} -gt 0 ] && [[ " ${want[*]} " != *" $name "* ]]; then continue; fi
  # shellcheck disable=SC2086
  run_one "$name" "$base" $opts &
  pids+=($!)
  while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do sleep 2; done
done
for p in "${pids[@]}"; do wait "$p" || status=1; done
echo "results in $RES"
exit $status
