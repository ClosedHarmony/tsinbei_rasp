package com.tsinbei.rasp.flutter

import io.flutter.plugin.common.MethodChannel

/** Runs a handler block and maps any exception onto a Flutter method-channel error. */
internal inline fun runResultCatching(result: MethodChannel.Result, block: () -> Unit) {
    return try {
        block.invoke()
    } catch (err: Throwable) {
        result.error(err::class.java.name, err.message, null)
    }
}
