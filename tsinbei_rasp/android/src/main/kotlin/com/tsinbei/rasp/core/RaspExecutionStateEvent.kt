package com.tsinbei.rasp.core

/** Execution-state codes consumed by the Dart `onRaspExecutionState` stream. */
enum class RaspExecutionStateEvent(val value: Int) {
    FastChecksFinished(187429),
    CriticalChecksFinished(614702),
    PostponedChecksFinished(952318),
}
