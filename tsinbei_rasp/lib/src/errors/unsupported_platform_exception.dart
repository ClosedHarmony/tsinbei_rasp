import 'package:tsinbei_rasp/tsinbei_rasp.dart';

/// An exception that is thrown when a method is not supported on the current
/// platform (e.g. an Android-only method called on iOS).
///
/// This exception extends the [RaspException] class and includes an error
/// code of 'unsupported-platform'. It can include an optional [message] and
/// [stackTrace] parameter.
class UnsupportedPlatformException extends RaspException {
  /// Constructs an instance of [UnsupportedPlatformException].
  const UnsupportedPlatformException({super.message, super.stackTrace})
      : super(code: 'unsupported-platform');
}
