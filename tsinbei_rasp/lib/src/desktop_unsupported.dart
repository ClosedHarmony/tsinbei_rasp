import 'models/models.dart';

/// No native library is available in a browser.
abstract interface class DesktopRaspBinding {
  static DesktopRaspBinding? get instance => null;
  void init(DesktopConfig config);
  RaspScanReport scan();
}
