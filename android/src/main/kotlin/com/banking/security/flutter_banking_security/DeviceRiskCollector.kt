package com.banking.security.flutter_banking_security

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Debug
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.security.MessageDigest

/**
 * Abstraction for reading local advisory risk inputs so unit tests can verify
 * `detected`, `notDetected`, and `unknown` handling deterministically on JVM.
 */
interface DeviceRiskEnvironment {
    val apiLevel: Int
    val buildTags: String?
    val buildFingerprint: String?
    val buildModel: String?
    val buildManufacturer: String?
    val buildBrand: String?
    val buildDevice: String?
    val buildProduct: String?
    val buildHardware: String?
    val isDebuggableBuild: Boolean?
    val isJavaDebuggerConnected: Boolean
    val isWaitingForDebugger: Boolean
    fun fileExists(path: String): Boolean?
    fun readTextFileOrNull(path: String): String?
    fun readInstallerPackageName(): String?
    fun readPrimarySigningCertSha256(): String?
    fun stackTraceContains(markers: List<String>): Boolean
}

/**
 * Production Android environment reader using only proportionate, standard
 * APIs (no `QUERY_ALL_PACKAGES`, no IMEI/Android ID/hardware serial).
 */
class AndroidDeviceRiskEnvironment(
    private val context: Context,
) : DeviceRiskEnvironment {

    override val apiLevel: Int get() = Build.VERSION.SDK_INT
    override val buildTags: String? get() = Build.TAGS
    override val buildFingerprint: String? get() = Build.FINGERPRINT
    override val buildModel: String? get() = Build.MODEL
    override val buildManufacturer: String? get() = Build.MANUFACTURER
    override val buildBrand: String? get() = Build.BRAND
    override val buildDevice: String? get() = Build.DEVICE
    override val buildProduct: String? get() = Build.PRODUCT
    override val buildHardware: String? get() = Build.HARDWARE

    override val isDebuggableBuild: Boolean?
        get() = runCatching {
            (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        }.getOrNull()

    override val isJavaDebuggerConnected: Boolean
        get() = runCatching { Debug.isDebuggerConnected() }.getOrDefault(false)

    override val isWaitingForDebugger: Boolean
        get() = runCatching { Debug.waitingForDebugger() }.getOrDefault(false)

    override fun fileExists(path: String): Boolean? = runCatching {
        File(path).exists()
    }.getOrNull()

    override fun readTextFileOrNull(path: String): String? = runCatching {
        File(path).readText()
    }.getOrNull()

    override fun readInstallerPackageName(): String? = runCatching {
        val pm = context.packageManager
        val pkg = context.packageName
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            pm.getInstallSourceInfo(pkg).installingPackageName
        } else {
            @Suppress("DEPRECATION")
            pm.getInstallerPackageName(pkg)
        }
    }.getOrNull()

    override fun readPrimarySigningCertSha256(): String? = runCatching {
        val pm = context.packageManager
        val pkg = context.packageName
        val certBytes: ByteArray? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val info = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
            val signingInfo = info.signingInfo
            val signatures = if (signingInfo?.hasMultipleSigners() == true) {
                signingInfo.apkContentsSigners
            } else {
                signingInfo?.signingCertificateHistory
            }
            signatures?.firstOrNull()?.toByteArray()
        } else {
            @Suppress("DEPRECATION")
            val info = pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES)
            @Suppress("DEPRECATION")
            info.signatures?.firstOrNull()?.toByteArray()
        }

        if (certBytes == null) {
            null
        } else {
            MessageDigest.getInstance("SHA-256")
                .digest(certBytes)
                .joinToString("") { b -> "%02x".format(b) }
        }
    }.getOrNull()

    override fun stackTraceContains(markers: List<String>): Boolean = runCatching {
        val frames = Thread.currentThread().stackTrace
        frames.any { frame ->
            val cls = frame.className.lowercase()
            markers.any { marker -> cls.contains(marker) }
        }
    }.getOrDefault(false)
}

/**
 * Collects proportionate, tri-state (`detected`, `notDetected`, `unknown`)
 * advisory local device risk signals off the UI thread.
 *
 * Results are strictly advisory and must never be used to bypass backend
 * Play Integrity or hardware-key proof verification.
 */
class DeviceRiskCollector(
    private val env: DeviceRiskEnvironment,
    private val clock: SecurityClock = SecurityClock.SYSTEM,
) {
    private companion object {
        val SU_AND_ROOT_PATHS = listOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/su/bin/su",
            "/data/local/su",
            "/data/local/bin/su",
            "/data/local/xbin/su",
            "/sbin/.magisk",
            "/data/adb/magisk",
            "/data/adb/ksu",
            "/data/adb/ap",
        )

        val EMULATOR_PATHS = listOf(
            "/dev/qemu_pipe",
            "/dev/socket/qemud",
            "/system/lib/libc_malloc_debug_qemu.so",
            "/sys/qemu_trace",
        )

        val TAMPERING_MAP_MARKERS = listOf(
            "frida",
            "frida-gadget",
            "re.frida.server",
            "xposed",
            "lsposed",
            "edxposed",
            "substrate",
            "libzygisk",
        )

        val TAMPERING_STACK_MARKERS = listOf(
            "de.robv.android.xposed",
            "com.saurik.substrate",
            "org.lsposed",
        )

        const val PLAY_STORE_PACKAGE = "com.android.vending"
    }

    /**
     * Reads all local advisory risk signals and constructs a structured
     * [BridgeDeviceRiskReport].
     *
     * When to call: at startup, on app resume, and before sensitive screens.
     * Security purpose: reports advisory risk telemetry only.
     * Backend verification: advisory only; never authorizes banking actions.
     * Failure handling: inaccessible OS files produce `UNKNOWN` rather than
     * throwing or falsely claiming `NOT_DETECTED`.
     * Limits: root-hiding and hooking tools can spoof every local check.
     */
    suspend fun collect(): BridgeDeviceRiskReport = withContext(Dispatchers.IO) {
        val findings = ArrayList<BridgeRiskSignalFinding>()

        val rootState = checkRootArtifacts(findings)
        val rwSystemState = checkReadWriteSystemMount(findings)
        val emulatorState = checkEmulatorIndicators(findings)
        val debuggerState = checkDebuggerAttached(findings)
        val debuggableState = checkDebuggableBuild(findings)
        val tamperingState = checkRuntimeTampering(findings)
        val installerPackage = env.readInstallerPackageName()
        val installerPlayState = checkInstaller(installerPackage, findings)
        val signingCertSha256 = env.readPrimarySigningCertSha256()

        findings.add(
            BridgeRiskSignalFinding(
                id = "signing_identity",
                state = if (signingCertSha256 != null) {
                    BridgeRiskSignalState.NOT_DETECTED
                } else {
                    BridgeRiskSignalState.UNKNOWN
                },
                detail = if (signingCertSha256 != null) {
                    "Primary APK signing certificate digest captured (valid signature alone cannot rule out runtime hooks)."
                } else {
                    "APK signing certificate digest unavailable."
                },
            )
        )

        BridgeDeviceRiskReport(
            collectedAtEpochMs = clock.nowEpochMs(),
            suBinaryAndRootArtifacts = rootState,
            readWriteSystemPartition = rwSystemState,
            emulatorIndicators = emulatorState,
            debuggerAttached = debuggerState,
            debuggableBuild = debuggableState,
            runtimeTamperingIndicators = tamperingState,
            installerPackageName = installerPackage,
            installerLooksLikePlayStore = installerPlayState,
            signingCertificateSha256 = signingCertSha256,
            androidApiLevel = env.apiLevel.toLong(),
            findings = findings,
        )
    }

    private fun checkRootArtifacts(findings: MutableList<BridgeRiskSignalFinding>): BridgeRiskSignalState {
        var anyChecked = false
        val matchedReasons = ArrayList<String>()

        for (path in SU_AND_ROOT_PATHS) {
            val exists = env.fileExists(path)
            if (exists != null) {
                anyChecked = true
                if (exists) {
                    matchedReasons.add("root_binary_or_manager_artifact")
                    break
                }
            }
        }

        val tags = env.buildTags
        if (tags != null) {
            anyChecked = true
            if (tags.contains("test-keys", ignoreCase = true)) {
                matchedReasons.add("test_keys_build_tags")
            }
        }

        val state = when {
            matchedReasons.isNotEmpty() -> BridgeRiskSignalState.DETECTED
            anyChecked -> BridgeRiskSignalState.NOT_DETECTED
            else -> BridgeRiskSignalState.UNKNOWN
        }
        findings.add(
            BridgeRiskSignalFinding(
                id = "su_and_root_artifacts",
                state = state,
                detail = when (state) {
                    BridgeRiskSignalState.DETECTED ->
                        "Matched local root heuristic(s): ${matchedReasons.joinToString(", ")}."
                    BridgeRiskSignalState.NOT_DETECTED ->
                        "No checked su/root artifacts or test-keys detected (root hiding can evade local checks)."
                    BridgeRiskSignalState.UNKNOWN ->
                        "Unable to evaluate root artifact paths or build tags."
                },
            )
        )
        return state
    }

    private fun checkReadWriteSystemMount(findings: MutableList<BridgeRiskSignalFinding>): BridgeRiskSignalState {
        val mounts = env.readTextFileOrNull("/proc/mounts")
        if (mounts == null) {
            findings.add(
                BridgeRiskSignalFinding(
                    id = "rw_system_mount",
                    state = BridgeRiskSignalState.UNKNOWN,
                    detail = "/proc/mounts could not be read under platform/SELinux restrictions.",
                )
            )
            return BridgeRiskSignalState.UNKNOWN
        }

        val systemTargets = setOf("/system", "/system_root", "/vendor", "/product")
        val foundRw = mounts.lineSequence().any { line ->
            val parts = line.trim().split(Regex("\\s+"))
            if (parts.size < 4) return@any false
            val mountPoint = parts[1]
            val options = parts[3].split(",")
            systemTargets.contains(mountPoint) && options.contains("rw")
        }

        val state = if (foundRw) {
            BridgeRiskSignalState.DETECTED
        } else {
            BridgeRiskSignalState.NOT_DETECTED
        }
        findings.add(
            BridgeRiskSignalFinding(
                id = "rw_system_mount",
                state = state,
                detail = if (foundRw) {
                    "System partition appeared mounted read-write in /proc/mounts."
                } else {
                    "No read-write system partition observed in /proc/mounts."
                },
            )
        )
        return state
    }

    private fun checkEmulatorIndicators(findings: MutableList<BridgeRiskSignalFinding>): BridgeRiskSignalState {
        val fingerprint = env.buildFingerprint?.lowercase() ?: ""
        val model = env.buildModel?.lowercase() ?: ""
        val manufacturer = env.buildManufacturer?.lowercase() ?: ""
        val brand = env.buildBrand?.lowercase() ?: ""
        val device = env.buildDevice?.lowercase() ?: ""
        val product = env.buildProduct?.lowercase() ?: ""
        val hardware = env.buildHardware?.lowercase() ?: ""

        val hasBuildInfo = fingerprint.isNotEmpty() || model.isNotEmpty() || hardware.isNotEmpty()
        var detected = false

        if (fingerprint.startsWith("generic") ||
            fingerprint.startsWith("unknown") ||
            fingerprint.contains("emulator") ||
            model.contains("google_sdk") ||
            model.contains("emulator") ||
            model.contains("android sdk built for x86") ||
            manufacturer.contains("genymotion") ||
            (brand.startsWith("generic") && device.startsWith("generic")) ||
            product.contains("sdk_gphone") ||
            product.contains("vbox86p") ||
            product.contains("emulator") ||
            hardware.contains("goldfish") ||
            hardware.contains("ranchu")
        ) {
            detected = true
        }

        var checkedPath = false
        for (path in EMULATOR_PATHS) {
            val exists = env.fileExists(path)
            if (exists != null) {
                checkedPath = true
                if (exists) {
                    detected = true
                    break
                }
            }
        }

        val state = when {
            detected -> BridgeRiskSignalState.DETECTED
            hasBuildInfo || checkedPath -> BridgeRiskSignalState.NOT_DETECTED
            else -> BridgeRiskSignalState.UNKNOWN
        }
        findings.add(
            BridgeRiskSignalFinding(
                id = "emulator_indicators",
                state = state,
                detail = when (state) {
                    BridgeRiskSignalState.DETECTED ->
                        "Matched emulator build or QEMU artifact heuristics (may false-positive on virtualized desktop runtimes)."
                    BridgeRiskSignalState.NOT_DETECTED ->
                        "No checked emulator heuristics detected."
                    BridgeRiskSignalState.UNKNOWN ->
                        "Build properties and emulator artifacts could not be inspected."
                },
            )
        )
        return state
    }

    private fun checkDebuggerAttached(findings: MutableList<BridgeRiskSignalFinding>): BridgeRiskSignalState {
        if (env.isJavaDebuggerConnected || env.isWaitingForDebugger) {
            findings.add(
                BridgeRiskSignalFinding(
                    id = "debugger_attached",
                    state = BridgeRiskSignalState.DETECTED,
                    detail = "Android JDWP debugger detected.",
                )
            )
            return BridgeRiskSignalState.DETECTED
        }

        val procStatus = env.readTextFileOrNull("/proc/self/status")
        if (procStatus == null) {
            findings.add(
                BridgeRiskSignalFinding(
                    id = "debugger_attached",
                    state = BridgeRiskSignalState.UNKNOWN,
                    detail = "JDWP debugger not detected, but /proc/self/status TracerPid could not be read.",
                )
            )
            return BridgeRiskSignalState.UNKNOWN
        }

        val tracerPid = procStatus.lineSequence()
            .firstOrNull { it.startsWith("TracerPid:") }
            ?.substringAfter("TracerPid:")
            ?.trim()
            ?.toIntOrNull()

        val state = when {
            tracerPid == null -> BridgeRiskSignalState.UNKNOWN
            tracerPid > 0 -> BridgeRiskSignalState.DETECTED
            else -> BridgeRiskSignalState.NOT_DETECTED
        }
        findings.add(
            BridgeRiskSignalFinding(
                id = "debugger_attached",
                state = state,
                detail = when (state) {
                    BridgeRiskSignalState.DETECTED -> "Non-zero native TracerPid observed in /proc/self/status."
                    BridgeRiskSignalState.NOT_DETECTED -> "No JDWP debugger or native TracerPid observed."
                    BridgeRiskSignalState.UNKNOWN -> "TracerPid field could not be parsed from /proc/self/status."
                },
            )
        )
        return state
    }

    private fun checkDebuggableBuild(findings: MutableList<BridgeRiskSignalFinding>): BridgeRiskSignalState {
        val state = when (env.isDebuggableBuild) {
            true -> BridgeRiskSignalState.DETECTED
            false -> BridgeRiskSignalState.NOT_DETECTED
            null -> BridgeRiskSignalState.UNKNOWN
        }
        findings.add(
            BridgeRiskSignalFinding(
                id = "debuggable_build",
                state = state,
                detail = when (state) {
                    BridgeRiskSignalState.DETECTED -> "ApplicationInfo.FLAG_DEBUGGABLE is enabled."
                    BridgeRiskSignalState.NOT_DETECTED -> "ApplicationInfo.FLAG_DEBUGGABLE is not set."
                    BridgeRiskSignalState.UNKNOWN -> "ApplicationInfo flags could not be inspected."
                },
            )
        )
        return state
    }

    private fun checkRuntimeTampering(findings: MutableList<BridgeRiskSignalFinding>): BridgeRiskSignalState {
        val stackMatched = env.stackTraceContains(TAMPERING_STACK_MARKERS)
        val mapsText = env.readTextFileOrNull("/proc/self/maps")
        val mapsMatched = mapsText?.lowercase()?.let { lower ->
            TAMPERING_MAP_MARKERS.any { marker -> lower.contains(marker) }
        }

        val state = when {
            stackMatched || mapsMatched == true -> BridgeRiskSignalState.DETECTED
            mapsText == null -> BridgeRiskSignalState.UNKNOWN
            else -> BridgeRiskSignalState.NOT_DETECTED
        }
        findings.add(
            BridgeRiskSignalFinding(
                id = "runtime_tampering_indicators",
                state = state,
                detail = when (state) {
                    BridgeRiskSignalState.DETECTED ->
                        "Detected instrumentation/hooking artifact in process maps or call stack."
                    BridgeRiskSignalState.NOT_DETECTED ->
                        "No known Frida/Xposed/Substrate artifacts observed in readable maps (stealth hooks can evade)."
                    BridgeRiskSignalState.UNKNOWN ->
                        "/proc/self/maps could not be read to inspect loaded libraries."
                },
            )
        )
        return state
    }

    private fun checkInstaller(
        installerPackage: String?,
        findings: MutableList<BridgeRiskSignalFinding>,
    ): BridgeRiskSignalState {
        val state = when {
            installerPackage == null -> BridgeRiskSignalState.UNKNOWN
            installerPackage == PLAY_STORE_PACKAGE -> BridgeRiskSignalState.DETECTED
            else -> BridgeRiskSignalState.NOT_DETECTED
        }
        findings.add(
            BridgeRiskSignalFinding(
                id = "installer_play_store_hint",
                state = state,
                detail = when (state) {
                    BridgeRiskSignalState.DETECTED ->
                        "Installer metadata matches com.android.vending (advisory only; spoofable and does not prove Play origin)."
                    BridgeRiskSignalState.NOT_DETECTED ->
                        "Installer metadata does not match Google Play Store (advisory only)."
                    BridgeRiskSignalState.UNKNOWN ->
                        "Installer metadata is unavailable (common on sideloads or restricted profiles)."
                },
            )
        )
        return state
    }
}
