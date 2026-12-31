Pod::Spec.new do |s|
  s.name             = 'tsinbei_rasp'
  s.version          = '0.2.0-dev.1'
  s.summary          = 'Rust RASP core for macOS desktop apps.'
  s.description      = <<-DESC
Bundles the Rust detection core of the freeRASP fork; the Dart side loads it through dart:ffi.
                       DESC
  s.homepage         = 'https://github.com/ClosedHarmony/tsinbei_rasp'
  s.license          = { :file => '../LICENSE' }
  s.author           = { 'freeRASP fork' => 'https://github.com/ClosedHarmony/tsinbei_rasp' }
  s.source           = { :path => '.' }
  # No Swift sources: the Dart FFI binding is the whole plugin on desktop.
  s.source_files     = 'Classes/*.swift'
  s.dependency 'FlutterMacOS'
  s.platform         = :osx, '10.14'
  # CocoaPods does not accept an XCFramework containing a standalone dylib.
  s.vendored_libraries = 'rasp_core.xcframework/macos-arm64_x86_64/librasp_core.dylib'
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES' }
  s.swift_version   = '5.0'
end
