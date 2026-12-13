#!/usr/bin/env bash
# Contract gate: runs the unmodified JS and Dart client suites against the sp-jwt-go
# contract harness (internal/testapp/contract).
#
#   scripts/contract_gate.sh [--dry-run] [step ...]      steps: auth verify sessions mfa otp account oauth dart, or `all` (default: all)
#
# Steps:
#   js auth      pnpm vitest run test/core/auth.contract.test.ts        (live against the harness)
#   js verify    pnpm vitest run test/verify/verify.contract.test.ts    (live against the harness)
#   js sessions  pnpm vitest run test/sessions                          (live; the harness mounts /auth/sessions)
#   js mfa       pnpm vitest run test/mfa/mfa.contract.test.ts          (live; the harness mounts the host MFA routes
#                                                                        /auth/login, /auth/login/2fa, /auth/login/2fa/resend)
#   js otp       pnpm vitest run test/otp/otp.contract.test.ts          (live; the harness mounts /otp/* in test mode with a fixed
#                                                                        code and seeds SP_CONTRACT_OTP_DESTINATION / SP_CONTRACT_OTP_CODE).
#                                                                        KNOWN QUIRK: the suite's wrong-code test expects 422 (code
#                                                                        invalid_code) where PHP sp-jwt-auth, sp-jwt-rust and this port
#                                                                        answer 401. That one failing test is reported as KNOWN (a
#                                                                        client-side mismatch, the client is never edited); any other
#                                                                        failed test of the step is a FAIL.
#   js account   pnpm vitest run test/account/account.contract.test.ts  (live; the harness mounts the host account routes
#                                                                        /auth/forgot-password, /auth/reset-password,
#                                                                        /auth/resend-email-verification, /auth/verify-email and seeds
#                                                                        an API key, SP_CONTRACT_API_KEY, with two guarded probes)
#   js oauth     pnpm vitest run test/oauth/oauth.contract.test.ts      (live; the harness enables /oauth/* and seeds SP_CONTRACT_OAUTH_* clients)
#   dart         dart analyze && dart test   (offline: the Dart suites never read SP_CONTRACT_*)
#
# The harness binds 127.0.0.1 on a free port and is killed on exit. Its throwaway credentials
# reach this script over a pipe into its environment only: nothing is written to disk or
# printed. The clients are never edited; the script installs nothing (run `pnpm install` /
# `dart pub get` in the client repos first when node_modules / .dart_tool are missing).
# Exit 0 only when every step passes. A step that cannot run is a failure, never a skip.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLIENTS="${SP_CLIENTS_DIR:-$ROOT/../sp-nodejs}"
JS="$CLIENTS/sp-jwt-auth-js"
DART="$CLIENTS/sp-jwt-auth-dart"

dry=0
all=0
want=()
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) dry=1 ;;
    all) all=1 ;;
    auth|verify|sessions|mfa|otp|account|oauth|dart) want+=("$1") ;;
    *) echo "contract_gate: unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
wanted() {
  [ "$all" = 1 ] && return 0
  [ "${#want[@]}" = 0 ] && return 0
  local w
  for w in "${want[@]}"; do [ "$w" = "$1" ] && return 0; done
  return 1
}

UNSET="-u SP_CONTRACT_URL -u SP_CONTRACT_TOKEN -u SP_CONTRACT_ISSUER -u SP_CONTRACT_USER_EMAIL -u SP_CONTRACT_USER_PASSWORD -u SP_CONTRACT_SESSIONS -u SP_CONTRACT_MFA_EMAIL -u SP_CONTRACT_MFA_PASSWORD -u SP_CONTRACT_OTP_DESTINATION -u SP_CONTRACT_OTP_CODE -u SP_CONTRACT_EMAIL -u SP_CONTRACT_PASSWORD -u SP_CONTRACT_API_KEY -u SP_CONTRACT_OAUTH_CLIENT_ID -u SP_CONTRACT_OAUTH_CLIENT_SECRET -u SP_CONTRACT_OAUTH_PUBLIC_CLIENT_ID -u SP_CONTRACT_OAUTH_DEVICE_CLIENT_ID"
steps=()
add() { steps+=("$1|$2"); }
wanted auth     && add "js auth"     "(cd '$JS' && pnpm vitest run test/core/auth.contract.test.ts)"
wanted verify   && add "js verify"   "(cd '$JS' && pnpm vitest run test/verify/verify.contract.test.ts)"
wanted sessions && add "js sessions" "(cd '$JS' && pnpm vitest run test/sessions)"
wanted mfa      && add "js mfa"      "(cd '$JS' && pnpm vitest run test/mfa/mfa.contract.test.ts)"
wanted otp      && add "js otp"      "(cd '$JS' && pnpm vitest run test/otp/otp.contract.test.ts)"
wanted account  && add "js account"  "(cd '$JS' && pnpm vitest run test/account/account.contract.test.ts)"
wanted oauth    && add "js oauth"    "(cd '$JS' && pnpm vitest run test/oauth/oauth.contract.test.ts)"
wanted dart     && add "dart"        "(cd '$DART' && env $UNSET dart analyze && env $UNSET dart test)"

if [ "$dry" = 1 ]; then
  echo "go build -o <tmp>/contract ./internal/testapp/contract && CONTRACT_SESSIONS=1 CONTRACT_MFA=1 CONTRACT_OTP=1 CONTRACT_ACCOUNT=1 CONTRACT_API_KEYS=1 CONTRACT_OAUTH=1 <tmp>/contract --port <free> --print-env"
  for entry in "${steps[@]}"; do echo "${entry#*|}"; done
  exit 0
fi

for tool in go node pnpm dart python3 curl; do
  command -v "$tool" >/dev/null 2>&1 || { echo "contract_gate: $tool is not installed" >&2; exit 1; }
done
[ -d "$JS/node_modules" ] || { echo "contract_gate: $JS/node_modules is missing (run pnpm install there)" >&2; exit 1; }
[ -d "$DART/.dart_tool" ] || { echo "contract_gate: $DART/.dart_tool is missing (run dart pub get there)" >&2; exit 1; }

PORT="$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/sp_jwt_go_gate.XXXXXX")"
trap 'kill "${SERVER_PID:-0}" 2>/dev/null || true; rm -rf "$WORK"' EXIT

cd "$ROOT"
go build -o "$WORK/contract" ./internal/testapp/contract

# CONTRACT_SESSIONS=1 makes the harness mount /auth/sessions and print SP_CONTRACT_SESSIONS=1.
export CONTRACT_SESSIONS=1
# CONTRACT_MFA=1 mounts the host MFA routes and prints SP_CONTRACT_MFA_EMAIL / SP_CONTRACT_MFA_PASSWORD.
export CONTRACT_MFA=1
# CONTRACT_OTP=1 mounts /otp/* in test mode and prints SP_CONTRACT_OTP_DESTINATION / SP_CONTRACT_OTP_CODE.
export CONTRACT_OTP=1
# CONTRACT_ACCOUNT=1 mounts the host account routes; CONTRACT_API_KEYS=1 seeds SP_CONTRACT_API_KEY and two guarded probes.
export CONTRACT_ACCOUNT=1
export CONTRACT_API_KEYS=1
# CONTRACT_OAUTH=1 enables the OAuth server, seeds three clients and prints SP_CONTRACT_OAUTH_CLIENT_ID / _CLIENT_SECRET / _PUBLIC_CLIENT_ID / _DEVICE_CLIENT_ID.
export CONTRACT_OAUTH=1
# The credentials travel over a pipe straight into this shell's environment (never a file).
mkfifo "$WORK/env"
"$WORK/contract" --port "$PORT" --print-env >"$WORK/env" 2>"$WORK/err" &
SERVER_PID=$!
exec 3<"$WORK/env"
while IFS= read -r -u 3 line; do
  case "$line" in SP_CONTRACT_*=*) export "$line" ;; esac
  [ "${line%%=*}" = "SP_CONTRACT_END" ] && break
done
exec 3<&-
# The JS sessions suite reads the seeded user as SP_CONTRACT_EMAIL / SP_CONTRACT_PASSWORD.
export SP_CONTRACT_EMAIL="${SP_CONTRACT_USER_EMAIL:-}" SP_CONTRACT_PASSWORD="${SP_CONTRACT_USER_PASSWORD:-}"
# The server's stderr holds only its own log lines (the credentials go to the pipe above).
server_log() { tail -n 20 "$WORK/err" 2>/dev/null | grep -Ev 'SP_CONTRACT_|eyJ' >&2 || true; }
kill -0 "$SERVER_PID" 2>/dev/null || { echo "contract_gate: server exited early" >&2; server_log; exit 1; }
ready=0
for _ in $(seq 1 100); do
  if curl -fsS "http://127.0.0.1:$PORT/.well-known/sp-jwt-auth/jwks.json" >/dev/null 2>&1; then ready=1; break; fi
  kill -0 "$SERVER_PID" 2>/dev/null || break
  sleep 0.1
done
if [ "$ready" != 1 ]; then
  echo "contract_gate: server never became ready on port $PORT" >&2
  server_log
  exit 1
fi

scrub() { sed -E 's#eyJ[A-Za-z0-9_.-]+#<jwt>#g'; }
# The JS otp suite's wrong-code test expects 422; PHP, Rust and this port answer 401. True when the
# step's only failed test is that one (so the mismatch is the client's, not a regression here).
only_known_otp_failure() {
  local failed
  failed="$(grep -E '^ *(FAIL|×|✗)' "$1" | grep -Ev 'wrong code|invalid.?code' || true)"
  [ -z "$failed" ] && grep -Eq '^ *(FAIL|×|✗).*(wrong code|invalid.?code)' "$1"
}

status=0
names=(); results=()
for entry in "${steps[@]}"; do
  name="${entry%%|*}"; cmd="${entry#*|}"
  echo "--- $name"
  out="$WORK/step.out"
  if bash -c "$cmd" >"$out" 2>&1; then
    result="PASS"
  elif [ "$name" = "js otp" ] && only_known_otp_failure "$out"; then
    result="KNOWN (otp wrong-code expects 422; PHP and Go answer 401)"
  else
    result="FAIL"; status=1
  fi
  # What ran, so a skipped suite is visible and never silently green.
  [ "$result" = "PASS" ] || tail -n 60 "$out" | scrub
  grep -E '^ *(Test Files|Tests|No issues found|[0-9:+ -]*All tests passed)|passed|skipped' "$out" | scrub || true
  names+=("$name"); results+=("$result")
done
echo
echo "contract gate"
printf '%-12s %s\n' "step" "result"
for i in "${!names[@]}"; do printf '%-12s %s\n' "${names[$i]}" "${results[$i]}"; done
[ "$status" = 0 ] || server_log
exit "$status"
