package com.banking.security.flutter_banking_security

import android.content.Context
import android.app.KeyguardManager
import android.os.Build
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import android.view.WindowManager
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodChannel
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlinx.coroutines.*

internal class DeviceControls(
    private val context: Context, messenger: BinaryMessenger,
    private val holder: PluginActivityHolder
) {
    private val channel = MethodChannel(messenger, "banking/controls/v1")
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private val store = "AndroidKeyStore"
    private companion object { val lock = Any() }

    init {
        channel.setMethodCallHandler { call, result ->
            scope.launch {
                try {
                    when (call.method) {
                        "protect" -> {
                            val window = requireNotNull(holder.currentFragmentActivity()).window
                            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                            window.decorView.filterTouchesWhenObscured = true
                            if (Build.VERSION.SDK_INT >= 31) window.setHideOverlayWindows(true)
                            result.success(null)
                        }
                        "risk" -> result.success(mapOf(
                            "deviceSecure" to context.getSystemService(KeyguardManager::class.java)?.isDeviceSecure,
                            "patch" to Build.VERSION.SECURITY_PATCH,
                            "accessibilityEnabled" to context.getSystemService(android.view.accessibility.AccessibilityManager::class.java)?.isEnabled,
                            "canDrawOverlays" to Settings.canDrawOverlays(context),
                            "adb" to (Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, -1)),
                            "developer" to Settings.Global.getInt(context.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, -1)
                        ))
                        "read", "write", "delete", "retire" -> {
                            val id = requireNotNull(call.argument<String>("id"))
                            val value = call.argument<ByteArray>("value")
                            result.success(withContext(Dispatchers.IO) {
                                synchronized(lock) {
                                    if (call.method == "retire") {
                                        require(id.matches(Regex("key_v1_[a-f0-9]{32}")))
                                        val account = requireNotNull(call.argument<String>("account"))
                                        require(account.isNotBlank())
                                        val env = BridgeEnvironment.valueOf(requireNotNull(call.argument<String>("env")).uppercase())
                                        val alias = KeystoreAliasDeriver.deriveAlias(env, account, id)
                                        KeyStore.getInstance(store).apply { load(null) }.deleteEntry(alias)
                                        null
                                    } else vault(call.method, id, value)
                                }
                            })
                        }
                        else -> result.notImplemented()
                    }
                } catch (e: Exception) {
                    result.error("controls_failed", "Native security operation failed", null)
                }
            }
        }
    }

    private fun vault(op: String, id: String, value: ByteArray?): ByteArray? {
        require(id.matches(Regex("[a-f0-9]{64}")))
        val name = "fbs_store_$id"
        val file = AtomicFile(File(context.noBackupFilesDir, name))
        val keys = KeyStore.getInstance(store).apply { load(null) }
        if (op == "delete") {
            keys.deleteEntry(name)
            file.delete()
            return null
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val existing = keys.getKey(name, null) as? SecretKey
        if (op == "read") {
            val data = try { file.readFully() } catch (e: java.io.FileNotFoundException) { return null }
            require(data.size in 28..65564)
            cipher.init(Cipher.DECRYPT_MODE, requireNotNull(existing), GCMParameterSpec(128, data, 0, 12))
            cipher.updateAAD(name.toByteArray())
            return cipher.doFinal(data, 12, data.size - 12)
        }
        require(value != null && value.size <= 65536)
        val key = existing ?: KeyGenerator.getInstance("AES", store).run {
            init(KeyGenParameterSpec.Builder(name, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes("GCM").setEncryptionPaddings("NoPadding").build())
            generateKey()
        }
        cipher.init(Cipher.ENCRYPT_MODE, key)
        require(cipher.iv.size == 12)
        cipher.updateAAD(name.toByteArray())
        val data = cipher.iv + cipher.doFinal(value)
        val stream = file.startWrite()
        try {
            stream.write(data)
            file.finishWrite(stream)
        } catch (e: Exception) {
            file.failWrite(stream)
            throw e
        }
        return null
    }

    fun close() {
        channel.setMethodCallHandler(null)
        scope.cancel()
    }
}
