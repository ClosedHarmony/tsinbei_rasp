package com.tsinbei.rasp.core.catalog

import com.tsinbei.rasp.core.Severity

/**
 * Built-in catalog of tools that change how the device or another app behaves: hooking
 * frameworks, app hiders, root tools, repack / mod tools, Xposed modules, virtualization
 * hosts. An entry is evidence that a tool is *installed*, not that it is active in this
 * process, which is why hits flow through [com.tsinbei.rasp.core.Threat.SuspiciousApp] and
 * not through the hook / root threats.
 *
 * Package names and categories follow Duck Detector's `DangerousAppsCatalog` and
 * `VirtualizationHostAppsCatalog` (Apache-2.0, github.com/eltavine/Duck-Detector-Refactoring).
 */
internal enum class AppCategory(val id: String, val severity: Severity) {
    HOOK_FRAMEWORK("hookFramework", Severity.CRITICAL),
    APP_HIDE_TOOL("appHideTool", Severity.CRITICAL),
    ROOT_MANAGER("rootManager", Severity.CRITICAL),
    ROOT_TOOL("rootTool", Severity.CRITICAL),
    MOD_TOOL("modTool", Severity.WARNING),
    DEVICE_ID_MODIFICATION("deviceIdModification", Severity.WARNING),
    LOCATION_SPOOF("locationSpoof", Severity.WARNING),
    CHAT_HOOK("chatHook", Severity.WARNING),
    SYSTEM_MODIFICATION("systemModification", Severity.WARNING),
    BACKGROUND_CONTROL("backgroundControl", Severity.WARNING),
    MISC("misc", Severity.WARNING),
    PRIVACY_BYPASS("privacyBypass", Severity.INFO),
    TERMINAL_DEV("terminalDev", Severity.INFO),
    VIRTUALIZATION_HOST("virtualizationHost", Severity.WARNING),
}

internal data class CatalogApp(val packageName: String, val appName: String, val category: AppCategory)

internal object AppCatalog {
    val apps: List<CatalogApp> = buildList {
        fun category(c: AppCategory, vararg entries: Pair<String, String>) =
            entries.forEach { add(CatalogApp(it.first, it.second, c)) }

        category(
            AppCategory.HOOK_FRAMEWORK,
            "org.lsposed.manager" to "LSPosed Manager",
            "org.lsposed.lspatch" to "LSPatch",
            "org.meowcat.edxposed.manager" to "EdXposed Manager",
            "io.github.libxposed.manager" to "libxposed Manager",
            "de.robv.android.xposed.installer" to "Xposed Installer",
            "io.github.vvb2060.magisk" to "Magisk alpha",
            "com.topjohnwu.magisk" to "Magisk",
            "me.weishu.exp" to "TaiChi",
            "me.simpleHook" to "SimpleHook",
            "top.hookvip.pro" to "HookVip Pro",
            "Hook.JiuWu.Xp" to "JiuWu Hook",
            "com.bug.hookvip" to "HookVip",
            "lin.xposed" to "Lin Xposed",
        )
        category(
            AppCategory.APP_HIDE_TOOL,
            "com.tsng.hidemyapplist" to "Hide My Applist",
            "org.frknkrc44.hma_oss" to "HMA-OSS",
            "com.tsng.pzyhrx.hma" to "HMA",
            "com.topmiaohan.hidebllist" to "Hide Blacklist",
            "zako.zako.zako" to "Zako Hide",
        )
        category(
            AppCategory.ROOT_MANAGER,
            "me.weishu.kernelsu" to "KernelSU",
            "io.github.a13e300.mksu" to "KernelSU (MKSU)",
            "io.github.a13e300.ksuwebui" to "KSU WebUI",
            "com.rifsxd.ksunext" to "KernelSU-Next",
            "com.sukisu.ultra" to "SukiSU Ultra",
            "com.resukisu.resukisu" to "ReSukiSU / BakaSU",
            "com.linux.permissionmanager" to "SKRoot",
            "me.bmax.apatch" to "APatch",
        )
        category(
            AppCategory.ROOT_TOOL,
            "eu.chainfire.supersu" to "SuperSU",
            "com.noshufou.android.su" to "Superuser",
            "com.koushikdutta.superuser" to "Superuser (Koush)",
            "com.thirdparty.superuser" to "Superuser",
            "com.yellowes.su" to "SU",
            "com.kingroot.kinguser" to "KingRoot",
            "com.kingo.root" to "KingoRoot",
            "com.smedialink.oneclickroot" to "OneClickRoot",
            "com.rootmynothing.app" to "Root My Nothing",
            "dev.busung.s25uroot" to "S25U Root",
            "com.alex193a.rootmypixel" to "Root My Pixel",
        )
        category(
            AppCategory.LOCATION_SPOOF,
            "com.lerist.fakelocation" to "Fake Location",
            "com.zhufucyd.motion_emulator" to "Motion Emulator",
        )
        category(
            AppCategory.MOD_TOOL,
            "com.cshlolss.vipkill" to "VIP Kill",
            "com.modify.installer" to "Modify Installer",
            "lucky.patcher" to "Lucky Patcher",
            "com.chelpus.lackypatch" to "Lucky Patcher",
            "com.android.vending.billing.InAppBillingService.LUCK" to "Lucky Patcher",
            "ru.maximoff.apktool" to "APKTool",
            "bin.mt.plus.canary" to "MT Manager (clone)",
            "bin.mt.termex" to "MT Manager",
        )
        category(
            AppCategory.CHAT_HOOK,
            "io.github.qauxv" to "QAuxiliary",
            "com.fkzhang.wechatxposed" to "WeChat Xposed",
            "me.iacn.biliroaming" to "BiliRoaming",
            "com.padi.hook.hookqq" to "HookQQ",
            "top.sacz.timtool" to "TIM Tool",
        )
        category(
            AppCategory.SYSTEM_MODIFICATION,
            "com.sevtinge.hyperceiler" to "HyperCeiler",
            "github.tornaco.android.thanos" to "Thanox",
            "tornaco.apps.shortx" to "ShortX",
            "com.omarea.vtools" to "Scene",
            "name.monwf.customiuizer" to "Customiuizer",
            "com.coderstory.toolkit" to "Codestore Toolkit",
        )
        category(
            AppCategory.DEVICE_ID_MODIFICATION,
            "com.silverlab.app.deviceidchanger.free" to "Device ID Changer",
            "com.houvven.guise" to "Guise",
            "com.houvven.impad" to "IMPad",
        )
        category(
            AppCategory.PRIVACY_BYPASS,
            "cn.geektang.privacyspace" to "Privacy Space",
            "moe.shizuku.privileged.api" to "Shizuku",
            "me.gm.cleaner" to "Storage Isolation",
            "moe.shizuku.redirectstorage" to "Storage Redirect",
        )
        category(
            AppCategory.BACKGROUND_CONTROL,
            "nep.timeline.freezer" to "Freezer",
            "cn.myflv.noactive" to "NoActive",
            "web1n.stopapp" to "StopApp",
        )
        category(
            AppCategory.TERMINAL_DEV,
            "com.termux" to "Termux",
            "com.didjdk.adbhelper" to "ADB Helper",
        )
        category(
            AppCategory.MISC,
            "me.bingyue.IceCore" to "IceCore",
            "o.dyoo" to "Dyoo",
            "com.demo.serendipity" to "Serendipity",
            "me.teble.xposed.autodaily" to "AutoDaily",
            "moe.fuqiuluo.portal" to "Portal",
            "com.github.tianma8023.xposed.smscode" to "XposedSmsCode",
            "xzr.hkf" to "HKF",
            "xzr.konabess" to "Konabess",
            "com.xayah.databackup.foss" to "DataBackup",
            "com.byyoung.setting" to "ByYoung Setting",
            "com.junge.algorithmAidePro" to "Algorithm Aide Pro",
            "tmgp.atlas.toolbox" to "Atlas Toolbox",
            "com.wn.app.np" to "NP App",
            "top.bienvenido.saas.i18n" to "Saas i18n",
            "com.syyf.quickpay" to "QuickPay",
            "tornaco.apps.shortx.ext" to "ShortX Ext",
            "com.mio.kitchen" to "Mio Kitchen",
            "eu.faircode.xlua" to "XLua",
            "com.dna.tools" to "DNA Tools",
            "cn.myflv.monitor.noactive" to "NoActive Monitor",
            "com.yuanwofei.cardemulator.pro" to "Card Emulator Pro",
            "com.suqi8.oshin" to "Oshin",
            "me.hd.wauxv" to "Wauxv",
            "have.fun" to "Have Fun",
            "miko.client" to "Miko Client",
            "com.kooritea.fcmfix" to "FCM Fix",
            "com.twifucker.hachidori" to "Twifucker",
            "com.luckyzyx.luckytool" to "LuckyTool",
            "cn.lyric.getter" to "Lyric Getter",
            "com.parallelc.micts" to "MICTS",
            "me.plusne" to "Plusne",
            "com.hchen.appretention" to "App Retention",
            "com.hchen.switchfreeform" to "Switch Freeform",
            "cn.aodlyric.xiaowine" to "XiaoWine Lyric",
            "nep.timeline.re_telegram" to "RE Telegram",
            "com.fuck.android.rimet" to "Fuck Rimet",
            "cn.kwaiching.hook" to "Kwai Hook",
            "cn.android.x" to "Android X",
            "cc.aoeiuv020.iamnotdisabled.hook" to "IAmNotDisabled",
            "vn.kwaiching.tao" to "Kwai Tao",
            "com.nnnen.plusne" to "Plusne",
            "one.yufz.hmspush" to "HMS Push",
            "cn.fuckhome.xiaowine" to "XiaoWine",
            "com.fankes.tsbattery" to "TSBattery",
            "com.rkg.IAMRKG" to "IAMRKG",
            "com.ddm.qute" to "Qute",
            "kk.dk.anqu" to "Anqu",
            "com.qq.qcxm" to "QQ Module",
            "com.wei.vip" to "Wei VIP",
            "dknb.con" to "DKNB",
            "dknb.coo8" to "DKNB",
            "com.tencent.jingshi" to "Jingshi",
            "com.tencent.JYNB" to "JYNB",
            "com.apocalua.run" to "Apocalua Run",
            "io.github.Retmon403.oppotheme" to "Oppo Theme",
            "com.fankes.enforcehighrefreshrate" to "High Refresh Rate",
            "es.chiteroman.bootloaderspoofer" to "Bootloader Spoofer",
            "com.hchai.rescueplan" to "Rescue Plan",
        )
    }

    val byPackage: Map<String, CatalogApp> = apps.associateBy { it.packageName }

    /** Files only the named tool creates; checked with a bare stat, so no package visibility needed. */
    val specialPaths: Map<String, String> = linkedMapOf(
        // Scene 8.x daemon control files
        "/dev/cpuset/scene-daemon" to "com.omarea.vtools",
        "/dev/memcg/scene_active" to "com.omarea.vtools",
        "/dev/memcg/scene_idle" to "com.omarea.vtools",
        "/dev/scene" to "com.omarea.vtools",
        // Other tools' working directories
        "/sdcard/MT2" to "bin.mt.termex",
        "/sdcard/NP" to "com.wn.app.np",
        "/sdcard/xinhao" to "com.termux",
        "/sdcard/Download/advanced/" to "com.byyoung.setting",
        "/sdcard/.OShin" to "com.suqi8.oshin",
        // SKRoot Pro license file
        "/sdcard/1.h" to "com.linux.permissionmanager",
    )

    /** Names of packages to declare in `<queries>` so PackageManager can see them. */
    val queryPackages: Set<String> = (apps.map { it.packageName } + RootManagerCatalog.allPackageNames + VirtualizationHostCatalog.allPackageNames).toSet()
}
