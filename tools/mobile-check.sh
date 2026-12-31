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
  # Read the binding's final verdict directly. No VM service discovery or
  # test driver attachment is required. Missing output fails the job.
  python3 - "$1" "$host" <<'PY' | tee scan.log
import subprocess, sys
device, host = sys.argv[1:]
cmd = ['xcrun', 'simctl']
proc = subprocess.Popen(cmd + ['launch', '--console-pty', device, host], stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT, text=True, errors='replace')
try:
    for line in proc.stdout:
        print(line, end='', flush=True)
        if 'RASP_TEST_RESULT ' in line:
            sys.exit(0 if line.strip().endswith('RASP_TEST_RESULT PASS') else 1)
    sys.exit('Simulator exited without a test verdict')
finally:
    subprocess.run(cmd + ['terminate', device, host], timeout=15)
    proc.wait(timeout=15)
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
