import Cocoa
import FlutterMacOS

/// Desktop (macOS) plugin shell: the Rust core is called from Dart through dart:ffi, so
/// there is nothing to register; this class only satisfies Flutter's plugin registration.
public class RaspPlugin: NSObject, FlutterPlugin {
    public static func register(with registrar: FlutterPluginRegistrar) {
        // Intentionally empty: see lib/src/desktop_rasp_binding.dart in the Dart package.
    }
}
