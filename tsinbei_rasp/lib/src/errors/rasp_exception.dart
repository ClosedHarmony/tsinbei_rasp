import 'package:flutter/services.dart';

/// A base exception class for Rasp exceptions.
///
/// This exception class implements the [Exception] interface and provides
/// a basic structure for RASP-specific exceptions. It includes an error
/// [code], an optional [message], and an optional [stackTrace]. The default
/// value for the [code] parameter is 'rasp-failure'.
class RaspException implements Exception {
  /// Constructs an instance of [RaspException].
  const RaspException({
    this.message,
    this.code = 'rasp-failure',
    this.stackTrace,
  });

  /// Constructs an instance of [RaspException] from a [PlatformException].
  RaspException.fromPlatformException(PlatformException exception)
      : this(
          message: exception.message,
          stackTrace: exception.stacktrace,
        );

  /// A [message] that provides human-readable information about the exception.
  final String? message;

  /// A [code] which identifies the type of exception.
  final String code;

  /// A [stackTrace] for this exception.
  final String? stackTrace;

  @override
  String toString() {
    var output = '$code: $message';

    if (stackTrace != null) {
      output += '\n\n$stackTrace';
    }

    return output;
  }
}
