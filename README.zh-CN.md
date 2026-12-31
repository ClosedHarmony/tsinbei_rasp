# Tsinbei RASP 接入

移动端 CI 先运行两轮错误标识对照，再用生成的宿主标识和 Android 调试 APK 签名证书验证正常配置。每周任务执行 20 次正常配置启动和 30 分钟前台运行，手动触发可指定 `soak_minutes` 为 3 至 30 分钟。`mobile-samples-*` 产物记录进程内存、耗时、健康状态和原因码。Android 的 `rssBytes` 来自 `/proc/self/status`，另保留 `dartRssBytes` 便于核对 16 KiB 页设备。`scanReports` 统计包含降级在内的原生报告，停止后清零。本测试仅验证应用标识和签名相关误报，无法估算设备总体误报率或耗电。

在干净的 Linux 检出目录执行 `bash tools/package.sh`，在 `dist/release` 生成 SDK、验证器、HAR 和校验清单。原生 CI 打包前会替换为当次构建的 Android、桌面及 Apple 产物。仅版本标签触发草稿发布。

等待 `Rasp.instance.start(config)` 后检查 `health`。平台未适配时为 `unsupported`。OHOS 和桌面端缺少动态库、初始化被拒绝或扫描失败时为 `failed`，宿主可继续启动。配置 OHOS 签名校验后，查询失败、超过 3 秒或返回格式无效时，若其余扫描完成则为 `degraded`。有效指纹不匹配会产生 `bundle_signer_mismatch`。Android 和 iOS 配置错误仍可能抛出异常。Dart 无法恢复原生进程崩溃，敏感操作应由服务端授权。

在仓库根目录运行 `python tools/benchmark.py tsinbei_rasp/prebuilt/x64/rasp_core.dll`（Windows）或 `python3 tools/benchmark.py tsinbei_rasp/prebuilt/x64/librasp_core.so`（Linux），库架构需与 Python 一致。脚本检查正确和错误的可执行文件哈希，输出加载初始化、首次扫描、30 次热扫描的耗时分布、进程 CPU 时间和常驻内存。计时含 FFI 和 JSON 解析，不能据此推断应用冷启动或耗电。

生成 Android 或 iOS 示例宿主后，在示例目录运行 `flutter test integration_test/scan_test.dart -d DEVICE_ID --dart-define=SCAN_RUNS=10 -r expanded`。每条 `RASP_SAMPLE` 包含从调用开始到启动返回和健康状态确定的微秒数、进程常驻内存字节数及原因码。测试故意使用错误应用标识，各轮共用一个进程。

Windows、Linux 和 macOS 已通过打包应用的错误哈希检测测试。`blockScreenCapture` 仅支持 Android。iOS 可监听截屏与录屏通知，不能保证阻止截屏。

提交 `073b168` 的[移动端实测](https://github.com/ClosedHarmony/tsinbei_rasp/actions/runs/53024090564)通过了 Android API 35 x86_64 模拟器的包名及签名证书对照、iOS 模拟器的 Bundle ID 对照。两端各完成 2 次故意错配、20 次匹配启动和 30 分钟前台运行，各取得 60 条定时样本。Android 收到 14 次周期报告，状态为 `degraded`。iOS 收到 15 次，状态为 `findings`。两端均保留模拟器和运行时告警，尚未验证真机硬件证明。

HarmonyOS NEXT 使用 PowerShell 7、Huawei SDK、`ohpm`、`hvigorw` 和配置好链接器与 sysroot 的 Rust `aarch64-unknown-linux-ohos` 目标。执行 `./build-ohos.ps1 -FlutterHar /path/to/flutter.har -OutputDirectory artifacts/ohos` 可生成[未签名的 release HAR](artifacts/ohos/tsinbei_rasp.har)，Flutter 运行时由宿主提供。

[独立 Node.js 验证器](verifier/README.md)提供 Android 证书链校验和 Apple App Attest 注册及断言接口。已测试不受信任的证书链、软件签名、重放拒绝与计数器检查。

`attestApple` 需要 App Attest 权限和支持的 iOS 真机。首次注册不传 `keyId`，后续使用服务端接受的密钥标识发起断言。服务端必须校验证书链、应用身份、环境、挑战绑定、断言和递增计数器。两个平台的 `verifyOnServer` 都由宿主接入自己的验证服务。

移动端默认关闭外部校时，可用 `mobileNtpHosts` 配置最多三个时间服务器。`isFresh` 表示最近五分钟内完成过扫描且当前状态为 `findings` 或 `noFindings`，只供本地参考。

Flutter 项目将 Git 依赖固定到已验证的提交，子目录为 `tsinbei_rasp`。参照[独立示例](tsinbei_rasp/example/lib/main.dart)填写真实包名、签名和 Team ID。先订阅 `Rasp.instance.healthChanges` 和 `events`，再调用 `start`。移动端启动返回时检查可能仍在运行。结束时取消订阅并调用 `stop()`。无需配置 Aptabase、GMS 或商业授权。移动端时间检查可能访问 NTP 服务。

`uninitialized` 为未启动，`scanning` 为检测中，`degraded` 为部分能力不可用，`failed` 为执行失败，`unsupported` 为平台不支持，`stopped` 为已停止。`findings` 表示本次运行曾有发现，`noFindings` 只表示已执行的检查没有报告风险。不要将这些本地状态用作授权凭证。

可选的 `attestAndroid` 将服务端一次性挑战交给 Android Keystore，返回的 DER 证书链只交给宿主的 `verifyOnServer`。临时密钥随即删除。服务端须校验证书链、吊销状态、应用签名、硬件级别和启动状态，绑定账号、会话及操作，原子消费未过期的挑战。缺失证明时保留未验证状态。不要向分析平台上传证明材料或本地详情。

[构建和验证矩阵](README.md#build-and-validation)列出各平台产物和限制。HarmonyOS NEXT 已编译 ARM64 核心及 HAR，使用 `DesktopConfig.expectedSigner` 传入证书 SHA-256 指纹。Apple 平台已包含 CI 构建的 XCFramework。移动端尚未在真机验证。
