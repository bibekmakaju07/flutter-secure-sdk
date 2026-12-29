package com.banking.security.flutter_banking_security

import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Android Flutter plugin entry point registering the Pigeon
 * [BankingSecurityHostApi], managing [ActivityAware] lifecycle transitions for
 * `BiometricPrompt`, and owning the lifecycle of [PinnedHttpClientManager] and
 * [PlayIntegrityService].
 */
class FlutterBankingSecurityPlugin : FlutterPlugin, ActivityAware {

    private var controls: DeviceControls? = null
    private val activityHolder = PluginActivityHolder()
    private val cleanupScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var controller: BankingSecurityController? = null

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        val appContext = binding.applicationContext
        controls = DeviceControls(appContext, binding.binaryMessenger, activityHolder)
        val httpClientManager = PinnedHttpClientManager()
        val playIntegrityService = PlayIntegrityService(
            gateway = GooglePlayIntegrityGateway(appContext),
        )
        val keystoreGateway = AndroidKeystoreCryptoGateway(
            context = appContext,
            activityHolder = activityHolder,
        )
        val riskCollector = DeviceRiskCollector(
            env = AndroidDeviceRiskEnvironment(appContext),
        )

        val createdController = BankingSecurityController(
            httpClientManager = httpClientManager,
            playIntegrityService = playIntegrityService,
            keystoreGateway = keystoreGateway,
            deviceRiskCollector = riskCollector,
        )
        controller = createdController
        BankingSecurityHostApi.setUp(binding.binaryMessenger, createdController)
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        controls?.close()
        controls = null
        BankingSecurityHostApi.setUp(binding.binaryMessenger, null)
        activityHolder.detach()
        val current = controller
        controller = null
        if (current != null) {
            cleanupScope.launch {
                runCatching { current.disposeAll() }
            }.invokeOnCompletion {
                cleanupScope.cancel()
            }
        } else {
            cleanupScope.cancel()
        }
    }

    override fun onAttachedToActivity(binding: ActivityPluginBinding) {
        activityHolder.attach(binding.activity)
    }

    override fun onDetachedFromActivityForConfigChanges() {
        activityHolder.detach()
    }

    override fun onReattachedToActivityForConfigChanges(binding: ActivityPluginBinding) {
        activityHolder.attach(binding.activity)
    }

    override fun onDetachedFromActivity() {
        activityHolder.detach()
    }
}
