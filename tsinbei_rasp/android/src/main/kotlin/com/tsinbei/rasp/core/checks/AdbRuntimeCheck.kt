package com.tsinbei.rasp.core.checks

import android.annotation.SuppressLint
import android.content.Context
import android.content.IntentFilter
import android.net.LocalSocketAddress
import android.net.LocalSocket
import android.os.Build
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import androidx.core.content.ContextCompat
import com.tsinbei.rasp.core.RaspEvent
import com.tsinbei.rasp.core.Severity
import com.tsinbei.rasp.core.Stage
import com.tsinbei.rasp.core.Threat

/**
 * Is adbd alive right now. `Settings.Global.ADB_ENABLED` is a setting some ROMs hide or
 * delay; the daemon itself leaves two sockets behind that any app can probe, and the USB
 * sticky broadcast carries the live transport state. None of this needs a permission.
 */
internal object AdbRuntimeCheck : Check {
    private const val USB_STATE_ACTION = "android.hardware.usb.action.USB_STATE"

    override fun run(ctx: RaspContext): List<RaspEvent> {
        val out = mutableListOf<RaspEvent>()

        // init creates `/dev/socket/adbd` when the service starts and removes it on reap.
        val socket = pathState("/dev/socket/adbd")
        if (socket == PathState.PRESENT || socket == PathState.PRESENT_DENIED) {
            out += RaspEvent(Threat.ADBEnabled, Severity.WARNING, "adbd_socket_present", mapOf("state" to socket.name.lowercase()), stage = Stage.FAST)
        }

        // adbd's own JDWP control listener (abstract namespace, SEQPACKET): refused means no
        // daemon, policy-denied means the listener matched.
        val jdwp = jdwpControl()
        if (jdwp == JdwpState.CONNECTED || jdwp == JdwpState.DENIED_BY_POLICY) {
            out += RaspEvent(Threat.ADBEnabled, Severity.WARNING, "adbd_jdwp_listener", mapOf("state" to jdwp.name.lowercase()), stage = Stage.FAST)
        }

        // Live USB transport state from the sticky broadcast.
        if (usbAdbEnabled(ctx.context)) {
            out += RaspEvent(Threat.ADBEnabled, Severity.WARNING, "usb_adb_connected", stage = Stage.FAST)
        }
        return out
    }

    private enum class PathState { PRESENT, PRESENT_DENIED, ABSENT, UNKNOWN }

    private enum class JdwpState { CONNECTED, DENIED_BY_POLICY, REFUSED, UNSUPPORTED, UNKNOWN }

    private fun pathState(path: String): PathState = try {
        Os.stat(path)
        PathState.PRESENT
    } catch (e: ErrnoException) {
        when (e.errno) {
            OsConstants.ENOENT -> PathState.ABSENT
            OsConstants.EACCES, OsConstants.EPERM -> PathState.PRESENT_DENIED
            else -> PathState.UNKNOWN
        }
    }

    private fun jdwpControl(): JdwpState {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return JdwpState.UNSUPPORTED
        val socket = LocalSocket(OsConstants.SOCK_SEQPACKET)
        return try {
            socket.connect(LocalSocketAddress("jdwp-control", LocalSocketAddress.Namespace.ABSTRACT))
            socket.close()
            JdwpState.CONNECTED
        } catch (e: java.io.IOException) {
            when ((e.cause as? ErrnoException)?.errno) {
                OsConstants.ECONNREFUSED -> JdwpState.REFUSED
                OsConstants.EACCES, OsConstants.EPERM -> JdwpState.DENIED_BY_POLICY
                else -> JdwpState.UNKNOWN
            }
        } finally {
            runCatching { socket.close() }
        }
    }

    @SuppressLint("UnspecifiedRegisterReceiverFlag")
    private fun usbAdbEnabled(context: Context): Boolean = runCatching {
        val sticky = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.registerReceiver(context, null, IntentFilter(USB_STATE_ACTION), ContextCompat.RECEIVER_EXPORTED)
        } else {
            context.registerReceiver(null, IntentFilter(USB_STATE_ACTION))
        }
        sticky?.getBooleanExtra("adb", false) == true
    }.getOrDefault(false)
}
