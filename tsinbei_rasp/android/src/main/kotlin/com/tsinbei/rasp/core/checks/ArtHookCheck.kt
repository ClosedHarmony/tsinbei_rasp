package com.tsinbei.rasp.core.checks

import android.app.Activity
import android.app.Application
import android.app.Instrumentation
import android.content.Context
import android.content.ContextWrapper
import android.os.Bundle
import com.tsinbei.rasp.core.RaspEvent
import com.tsinbei.rasp.core.Severity
import com.tsinbei.rasp.core.Stage
import com.tsinbei.rasp.core.Threat
import java.lang.reflect.Method
import java.lang.reflect.Modifier

/**
 * Java-level hook evidence inside this process.
 *
 * Hook engines that redirect execution through `entry_point_from_jni_` (YAHFA, SandHook,
 * Pine, Epic) flip `ArtMethod::access_flags_` to `kAccNative`, which reflection surfaces as
 * `Modifier.NATIVE` on methods AOSP implements in Java. A pure-Java lifecycle method that
 * reports native is direct evidence of in-process flag mutation.
 */
internal object ArtHookCheck : Check {

    /** A method AOSP declares in Java, with the parameter types of the audited overload. */
    private class Audited(val className: String, val name: String, val params: Array<Class<*>?>) {
        fun resolve(): Method? = runCatching { Class.forName(className).getDeclaredMethod(name, *params) }.getOrNull()
    }

    private val audited: List<Audited> = listOf(
        Audited("android.app.Application", "onCreate", emptyArray()),
        Audited("android.app.Instrumentation", "callApplicationOnCreate", arrayOf(Application::class.java)),
        Audited("android.content.ContextWrapper", "attachBaseContext", arrayOf(Context::class.java)),
        Audited("android.app.Activity", "onCreate", arrayOf(Bundle::class.java)),
        Audited("java.lang.ClassLoader", "loadClass", arrayOf(String::class.java)),
        Audited("java.lang.ClassLoader", "loadClass", arrayOf(String::class.java, java.lang.Boolean::class.javaPrimitiveType)),
    )

    private val frameworkHandler = Regex("xposed|lsposed|lspd|edxposed|sandhook|yahfa|epic|frida|substrate|pine|whale", RegexOption.IGNORE_CASE)

    override fun run(ctx: RaspContext): List<RaspEvent> {
        val out = mutableListOf<RaspEvent>()

        for (target in audited) {
            val method = target.resolve() ?: continue
            if (Modifier.isNative(method.modifiers)) {
                out += RaspEvent(Threat.Hooks, Severity.CRITICAL, "art_method_native_flag", mapOf("method" to "${target.className}.${target.name}"), stage = Stage.FAST)
            }
        }

        // The default uncaught-exception handler points into a framework while one is active.
        val handler = runCatching { Thread.getDefaultUncaughtExceptionHandler()?.javaClass?.name }.getOrNull()
        if (handler != null && frameworkHandler.containsMatchIn(handler)) {
            out += RaspEvent(Threat.Hooks, Severity.CRITICAL, "uncaught_handler_framework", mapOf("handler" to handler), stage = Stage.FAST)
        }

        // Live Xposed bridge state: the class check alone is defeated by hiding modules,
        // a readable static field proves the bridge is loaded in this process.
        runCatching {
            val bridge = Class.forName("de.robv.android.xposed.XposedBridge", false, ctx.context.classLoader)
            val disableHooks = bridge.getDeclaredField("disableHooks").also { it.isAccessible = true }.get(null)
            out += RaspEvent(Threat.Hooks, Severity.CRITICAL, "xposed_bridge_live", mapOf("disableHooks" to disableHooks.toString()), stage = Stage.FAST)
        }
        return out
    }
}
