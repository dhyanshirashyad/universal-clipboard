package com.dhyanshirashyad.universalclipboard

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import com.dhyanshirashyad.universalclipboard.protocol.DEVICE_ID
import com.dhyanshirashyad.universalclipboard.protocol.DeviceIdentity
import com.dhyanshirashyad.universalclipboard.protocol.Endpoint
import com.dhyanshirashyad.universalclipboard.protocol.TrustedPeer
import com.dhyanshirashyad.universalclipboard.protocol.b64
import com.dhyanshirashyad.universalclipboard.protocol.bytes
import com.dhyanshirashyad.universalclipboard.protocol.checkWire
import com.dhyanshirashyad.universalclipboard.protocol.integer
import com.dhyanshirashyad.universalclipboard.protocol.json
import com.dhyanshirashyad.universalclipboard.protocol.parseObject
import com.dhyanshirashyad.universalclipboard.protocol.string
import com.dhyanshirashyad.universalclipboard.protocol.unb64
import org.json.JSONArray
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal const val MAX_PEERS = 8

internal data class LocalState(
    val identity: DeviceIdentity, val peers: List<TrustedPeer>, val paused: Boolean, val receive: Boolean,
)

internal class Credentials(context: Context) {
    private val statePath = File(context.noBackupFilesDir, "credentials-v1")
    private val stateFile = AtomicFile(statePath)
    private val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private val alias = "universal-clipboard.wrap.v1"
    private val aad = bytes("com.dhyanshirashyad.universalclipboard.credentials.v1")

    fun load(): LocalState {
        if (!statePath.exists() && !File(statePath.path + ".bak").exists()) {
            checkWire(!store.containsAlias(alias) && !File(statePath.path + ".new").exists(), "missing_credentials")
            val state = LocalState(DeviceIdentity.generate(), emptyList(), paused = false, receive = true)
            KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
                init(
                    KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setKeySize(256)
                        .build(),
                )
            }.generateKey()
            save(state)
            return state
        }
        val sealed = stateFile.openRead().use { input ->
            val size = input.channel.size()
            checkWire(size in 29L..32_768L, "invalid_credentials")
            ByteArray(size.toInt()).also { java.io.DataInputStream(input).readFully(it) }
        }
        checkWire(sealed.size in 29..32_768 && sealed[0] == 1.toByte(), "invalid_credentials")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, sealed, 1, 12))
        cipher.updateAAD(aad)
        val clear = cipher.doFinal(sealed, 13, sealed.size - 13)
        val saved = try { parseObject(clear) } finally { clear.fill(0) }
        val identity = DeviceIdentity.restore(unb64(saved.string("key"), 32), unb64(saved.string("cert")))
        val records = saved.getJSONArray("peers")
        checkWire(records.length() <= MAX_PEERS, "invalid_credentials")
        val peers = (0 until records.length()).map { index ->
            val record = records.getJSONObject(index)
            val id = record.string("id")
            val name = record.string("name")
            val port = record.integer("port")
            checkWire(DEVICE_ID.matches(id) && id != identity.certificate.id && name.length <= 64 && port in 1..65535,
                "invalid_credentials")
            TrustedPeer(
                id, name, Endpoint(record.string("host"), port.toInt()),
                unb64(record.string("pin"), 32), unb64(record.string("root"), 32),
            )
        }
        checkWire(peers.map { it.id }.toSet().size == peers.size, "invalid_credentials")
        val paused = saved.opt("paused")
        val receive = saved.opt("receive")
        checkWire(paused is Boolean && receive is Boolean, "invalid_credentials")
        return LocalState(identity, peers, paused as Boolean, receive as Boolean)
    }

    fun save(state: LocalState) {
        val peers = JSONArray(state.peers.map {
            json("id" to it.id, "name" to it.name, "host" to it.endpoint.host, "port" to it.endpoint.port,
                "pin" to b64(it.fingerprint), "root" to b64(it.root))
        })
        val clear = bytes(json(
            "key" to b64(state.identity.seed), "cert" to b64(state.identity.certificate.encoded),
            "peers" to peers, "paused" to state.paused, "receive" to state.receive,
        ).toString())
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key())
        cipher.updateAAD(aad)
        val encrypted = try { cipher.doFinal(clear) } finally { clear.fill(0) }
        checkWire(cipher.iv.size == 12, "invalid_keystore_nonce")
        val output = stateFile.startWrite()
        try {
            output.write(byteArrayOf(1))
            output.write(cipher.iv)
            output.write(encrypted)
            stateFile.finishWrite(output)
        } catch (failure: Exception) {
            stateFile.failWrite(output)
            throw failure
        }
    }

    private fun key(): SecretKey = store.getKey(alias, null) as? SecretKey ?: error("Missing credential key")
}
