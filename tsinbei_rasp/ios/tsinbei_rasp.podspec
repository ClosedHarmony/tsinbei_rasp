Pod::Spec.new do |s|
  s.name             = 'tsinbei_rasp'
  s.version          = '0.1.0'
  s.summary          = 'RASP SDK for iOS with a Rust detection core.'
  s.description      = <<-DESC
Fork of freeRASP (Talsec, MIT) with a Rust detection core: jailbreak, debugger, hook / injection,
tamper, simulator, passcode, VPN, store and time-spoofing detection. Reports to your own Aptabase.
                       DESC
  s.homepage         = 'https://github.com/ClosedHarmony/tsinbei_rasp'
  s.license          = { :file => '../LICENSE' }
  s.author           = { 'freeRASP fork' => 'https://github.com/ClosedHarmony/tsinbei_rasp' }
  s.source           = { :path => '.' }
  s.source_files     = 'tsinbei_rasp/Sources/**/*.swift'
  s.dependency 'Flutter'
  s.platform         = :ios, '15.0'
  # Rust core, built by ../../../build-ios.sh (cargo + xcodebuild -create-xcframework).
  s.vendored_frameworks = 'tsinbei_rasp/rasp_core.xcframework'
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES', 'EXCLUDED_ARCHS[sdk=iphonesimulator*]' => 'i386' }
  s.swift_version   = '5.0'
end
