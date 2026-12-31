#!/usr/bin/env bash
# Run from the generated Flutter example. Take identity from the build host,
# independently of the getters used by the installed plugin.
set -euo pipefail
minutes=${SOAK_MINUTES:-0}
[[ $minutes =~ ^(0|[3-9]|[12][0-9]|30)$ ]] || { echo 'Expected 0 or 3..30 minutes'; exit 2; }
runs=3
if (( minutes > 0 )); then runs=20; fi
pin=''
if [[ $(uname) == Darwin ]]; then
  host=$(awk '/PRODUCT_BUNDLE_IDENTIFIER = / && !/Tests/ {gsub(/;/,"",$3);print $3;exit}' ios/Runner.xcodeproj/project.pbxproj)
else
  apk=build/app/outputs/flutter-apk/app-debug.apk
  tools=$(find "$ANDROID_HOME/build-tools" -name apksigner | sort -V | tail -1)
  host=$("$(dirname "$tools")/aapt" dump badging "$apk" | sed -n "s/^package: name='\([^']*\)'.*/\1/p")
  # Build Tools 37 uses a scheme prefix (V2 Signer:) instead of Signer #1.
  read_signer() {
    "$tools" verify --print-certs "$apk" | awk '/^(Signer #1|V[0-9.]+ Signer:) certificate SHA-256 digest:/ {print $NF}' | sort -u
  }
  digest=$(read_signer)
  [[ $digest =~ ^[a-fA-F0-9]{64}$ ]] || { echo 'Expected one debug APK certificate SHA-256 digest' >&2; exit 1; }
  pin=$(python3 -c 'import base64,sys; print(base64.b64encode(bytes.fromhex(sys.argv[1])).decode())' "$digest")
fi
[[ $host =~ ^[[:alnum:]_.-]+$ ]] || { echo 'Unable to identify the generated host' >&2; exit 1; }
extract_samples() {
  tr -d '\r' < scan.log | sed -nE 's/^.*RASP_(SAMPLE|SOAK) (\{.*\})$/\2/p' > scan-samples.jsonl
}
trap extract_samples EXIT
defines=("--dart-define=SCAN_HOST=$host" "--dart-define=SCAN_CERT=$pin"
  "--dart-define=SCAN_RUNS=$runs" "--dart-define=SOAK_MINUTES=$minutes")
if [[ $(uname) == Darwin ]]; then
  flutter build ios --simulator --debug -t integration_test/scan_test.dart \
    --dart-define=INTEGRATION_TEST_SHOULD_REPORT_RESULTS_TO_NATIVE=false "${defines[@]}"
  app=build/ios/iphonesimulator/Runner.app
  test "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$app/Info.plist")" = "$host"
  xcrun simctl install "$1" "$app"
  # Read the binding's verdict from this launch only, independent of console routing.
  python3 - "$1" "$host" <<'PY' | tee scan.log
import subprocess, sys, time
from pathlib import Path
device, host = sys.argv[1:]
cmd = ['xcrun', 'simctl']
container = subprocess.check_output(cmd + ['get_app_container', device, host, 'data'], text=True, timeout=30)
log = Path(container.strip()) / 'tmp/rasp-scan.log'
log.unlink(missing_ok=True)
launch = subprocess.check_output(cmd + ['launch', '--terminate-running-process', device, host], text=True, timeout=90)
print(launch, flush=True)
pid = int(launch.strip().split()[-1])
try:
    deadline = time.monotonic() + 120
    seen = 0
    while time.monotonic() < deadline:
        if log.exists():
            lines = log.read_bytes().split(b'\n')[:-1]
            for raw in lines[seen:]:
                line = raw.decode().rstrip('\r')
                print(line, flush=True)
                seen += 1
                deadline = time.monotonic() + 120
                if line.startswith('RASP_TEST_RESULT '):
                    sys.exit(0 if line == 'RASP_TEST_RESULT PASS' else 1)
        time.sleep(1)
    print('No new test records for 120 seconds', flush=True)
    subprocess.run(['sample', str(pid), '3', '-file', 'runner-stack.txt'], timeout=15)
    sys.exit(1)
finally:
    subprocess.run(cmd + ['terminate', device, host], timeout=15)
PY
else
  status=0
  flutter test integration_test/scan_test.dart -d "$1" -r expanded "${defines[@]}" | tee scan.log || status=$?
  # flutter test builds another APK. Reject a changed signing identity even if
  # the application reported no mismatch.
  [[ $(read_signer) == "$digest" ]] || { echo 'Test APK signer differs from control APK' >&2; exit 1; }
  if (( status )); then exit "$status"; fi
fi
extract_samples
trap - EXIT
test "$(wc -l < scan-samples.jsonl)" -eq "$((runs + 2 + minutes * 2))"
