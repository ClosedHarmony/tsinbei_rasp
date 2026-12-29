import 'package:tsinbei_rasp/tsinbei_rasp.dart';

/// An exception that is thrown when there is a failure with a Rasp
/// configuration.
///
/// This exception extends the [RaspException] class and includes an error
/// code of 'configuration-exception'. It can include an optional [message] and
/// [stackTrace] parameter.
class ConfigurationException extends RaspException {
  /// Constructs and instance of [ConfigurationException]
  const ConfigurationException({
    super.message,
    super.stackTrace,
  }) : super(
          code: 'configuration-exception',
        );
}
