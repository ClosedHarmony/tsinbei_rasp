package com.tsinbei.rasp.core.checks

import com.tsinbei.rasp.core.RaspEvent
import com.tsinbei.rasp.core.Severity
import com.tsinbei.rasp.core.Stage
import com.tsinbei.rasp.core.Threat

/**
 * Java-level hook framework detection (Xposed / LSPosed / LSPatch / SandHook / Epic /
 * YAHFA / Substrate / Frida Gadget). Loaded-library and port checks live in the Rust core.
 *
 * Shamoko-style hiding removes these classes from `Class.forName`, so every signal here is
 * corroborated by a second, structural one (class-loader chain, stack frames, shared libs).
 */
internal object HookCheck : Check {
    private val FRAMEWORK_CLASSES = listOf(
        // Xposed (classic + new libxposed API)
        "de.robv.android.xposed.XposedBridge",
        "de.robv.android.xposed.XposedHelpers",
        "de.robv.android.xposed.IXposedHookLoadPackage",
        "de.robv.android.xposed.XC_MethodHook",
        "io.github.libxposed.api.XposedInterface",
        "io.github.libxposed.api.XposedModule",
        // LSPosed / LSPatch
        "org.lsposed.lspatch.loader.SigBypass",
        "org.lsposed.lspatch.loader.LSPClassLoader",
        "org.lsposed.lspd.impl.LSPosedContext",
        "org.lsposed.lspd.service.ConfigManager",
        // Other hook engines
        "com.swift.sandhook.SandHook",
        "com.swift.sandhook.xposedcompat.XposedCompat",
        "me.weishu.epic.Epic",
        "com.example.yahfa.HookMain",
        "com.saurik.substrate.MS",
        "re.frida.Gadget",
        "re.frida.Server",
    )

    private val FRAMEWORK_PACKAGE_PREFIXES = listOf(
        "de.robv.android.xposed.", "io.github.libxposed.", "org.lsposed.", "com.swift.sandhook.",
        "me.weishu.epic.", "com.example.yahfa.", "com.saurik.substrate.", "re.frida.",
    )

    /** Root / hook managers; visible only when the app's manifest declares `<queries>` for them. */
    private val MANAGEMENT_APPS = setOf(
        "de.robv.android.xposed.installer",
        "org.meowcat.edxposed.manager",
        "org.lsposed.manager",
        "io.github.libxposed.manager",
        "com.topjohnwu.magisk",
        "me.weishu.kernelsu",
        "me.bmax.apatch",
        "eu.chainfire.supersu",
        "com.noshufou.android.su",
        "com.thirdparty.superuser",
        "com.koushikdutta.superuser",
    )

    override fun run(ctx: RaspContext): List<RaspEvent> {
        val out = mutableListOf<RaspEvent>()
        val loader = ctx.context.classLoader
        val threadLoader = Thread.currentThread().contextClassLoader

        // 1. Framework classes resolvable from our class loaders.
        val present = FRAMEWORK_CLASSES.filter { c ->
            runCatching { Class.forName(c, false, loader) }.isSuccess ||
                runCatching { Class.forName(c, false, threadLoader) }.isSuccess
        }
        if (present.isNotEmpty()) {
            out += ctx.event(
                Stage.FAST, Threat.Hooks, Severity.CRITICAL, "hook_framework_class",
                "classes" to present.joinToString(","),
            )
        }

        // 2. Class-loader chain injected by the framework (LSPatch, VirtualApp ...).
        val chain = generateSequence(loader as ClassLoader?) { it.parent }.map { it.javaClass.name }.toList()
        val injected = chain.filter(::isFrameworkClass)
        if (injected.isNotEmpty()) {
            out += ctx.event(
                Stage.FAST, Threat.Hooks, Severity.CRITICAL, "hook_classloader",
                "loaders" to injected.joinToString(","),
            )
        }

        // 3. Framework classes on any thread's stack: the framework is active, not just installed.
        val frames = runCatching {
            val all: Map<Thread, Array<StackTraceElement>> = Thread.getAllStackTraces()
            all.values.flatMap<Array<StackTraceElement>, StackTraceElement> { it.asIterable() }
        }.getOrDefault(emptyList())
        val active = frames.map { it.className }.filter(::isFrameworkClass)
            .map { it.substringBeforeLast('.') }.distinct()
        if (active.isNotEmpty()) {
            out += ctx.event(
                Stage.FAST, Threat.Hooks, Severity.CRITICAL, "hook_framework_on_stack",
                "packages" to active.joinToString(","),
            )
        }

        // 4. LSPatch embeds itself as a shared library of the patched APK.
        ctx.app.sharedLibraryFiles
            ?.filter { it.contains("lspatch", ignoreCase = true) }
            ?.takeIf { it.isNotEmpty() }
            ?.let { libs ->
                out += ctx.event(
                    Stage.FAST, Threat.Hooks, Severity.CRITICAL, "lspatch_shared_library",
                    "libraries" to libs.joinToString(","),
                )
            }

        // 5. Hook / root management apps that are visible to us.
        val managers = runCatching { ctx.pm.getInstalledPackages(0).mapNotNull { it.packageName } }
            .getOrDefault(emptyList())
            .filter { it in MANAGEMENT_APPS }
        if (managers.isNotEmpty()) {
            out += ctx.event(
                Stage.FAST, Threat.Hooks, Severity.WARNING, "hook_management_app_installed",
                "packages" to managers.joinToString(","),
            )
        }
        return out
    }

    private fun isFrameworkClass(className: String): Boolean =
        FRAMEWORK_PACKAGE_PREFIXES.any { className.startsWith(it) }
}
