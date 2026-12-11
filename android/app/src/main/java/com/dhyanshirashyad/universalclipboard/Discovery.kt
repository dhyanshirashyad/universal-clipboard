package com.dhyanshirashyad.universalclipboard

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Handler
import android.os.Looper
import com.dhyanshirashyad.universalclipboard.protocol.DEVICE_ID
import com.dhyanshirashyad.universalclipboard.protocol.Endpoint
import java.net.Inet4Address

internal data class Nearby(val id: String, val label: String, val endpoint: Endpoint)

@Suppress("DEPRECATION") // The serialized legacy resolver supports the app's API 29 minimum.
internal class Discovery(private val context: Context, private val render: (List<Nearby>) -> Unit) {
    private val manager = context.getSystemService(NsdManager::class.java)
    private val main = Handler(Looper.getMainLooper())
    private val queue = ArrayDeque<NsdServiceInfo>()
    private val found = linkedMapOf<String, Nearby>()
    private val availableNames = mutableSetOf<String>()
    private var listener: NsdManager.DiscoveryListener? = null
    private var resolving = false

    fun start() {
        if (listener != null || !lanAllowed(context)) return
        val callback = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(type: String) = Unit
            override fun onDiscoveryStopped(type: String) = Unit
            override fun onStopDiscoveryFailed(type: String, error: Int) = Unit

            override fun onStartDiscoveryFailed(type: String, error: Int) {
                main.post { if (listener === this) stop() }
            }

            override fun onServiceFound(service: NsdServiceInfo) {
                main.post {
                    if (listener !== this || availableNames.size >= 32 || !availableNames.add(service.serviceName)) return@post
                    queue.addLast(service)
                    resolveNext()
                }
            }

            override fun onServiceLost(service: NsdServiceInfo) {
                main.post {
                    if (listener !== this) return@post
                    availableNames.remove(service.serviceName)
                    found.remove(service.serviceName)
                    render(found.values.toList())
                }
            }
        }
        listener = callback
        try {
            manager.discoverServices("_uclip._tcp.", NsdManager.PROTOCOL_DNS_SD, callback)
        } catch (_: RuntimeException) {
            stop()
        }
    }

    fun stop() {
        listener?.let { runCatching { manager.stopServiceDiscovery(it) } }
        listener = null
        queue.clear()
        found.clear()
        availableNames.clear()
        render(emptyList())
    }

    private fun resolveNext() {
        val generation = listener ?: return
        if (resolving) return
        while (queue.isNotEmpty()) {
            val service = queue.removeFirst()
            if (service.serviceName !in availableNames) continue
            resolving = true
            val callback = object : NsdManager.ResolveListener {
                override fun onResolveFailed(info: NsdServiceInfo, code: Int) {
                    main.post {
                        resolving = false
                        if (listener === generation) availableNames.remove(info.serviceName)
                        resolveNext()
                    }
                }

                override fun onServiceResolved(info: NsdServiceInfo) {
                    main.post {
                        resolving = false
                        if (listener === generation && info.serviceName in availableNames && lanAllowed(context)) {
                            decode(info)?.let { adapted ->
                                found[info.serviceName] = adapted
                                render(found.values.toList())
                            }
                        }
                        resolveNext()
                    }
                }
            }
            try {
                manager.resolveService(service, callback)
                return
            } catch (_: RuntimeException) {
                resolving = false
            }
        }
    }

    private fun decode(info: NsdServiceInfo): Nearby? = runCatching {
        val address = (info.host as? Inet4Address)?.hostAddress ?: return null
        val id = info.attributes["id"]?.toString(Charsets.US_ASCII) ?: return null
        if (!DEVICE_ID.matches(id) || info.attributes["v"]?.toString(Charsets.US_ASCII) != "1") return null
        val label = info.attributes["name"]?.toString(Charsets.UTF_8).orEmpty()
            .filter { !it.isISOControl() && Character.getType(it) != Character.FORMAT.toInt() }.take(64)
        Nearby(id, label.ifBlank { id.take(12) }, Endpoint(address, info.port))
    }.getOrNull()
}
