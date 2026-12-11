package com.dhyanshirashyad.universalclipboard.protocol

import org.bouncycastle.asn1.edec.EdECObjectIdentifiers
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cert.X509v3CertificateBuilder
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.operator.ContentSigner
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.SecureRandom
import java.util.Date

internal val random = SecureRandom()
private val ed25519 = AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed25519)

internal class DeviceCertificate private constructor(
    val encoded: ByteArray,
    private val publicKey: Ed25519PublicKeyParameters,
) {
    val id = hex(digest(publicKey.encoded))
    val fingerprint = digest(encoded)
    val fingerprintHex = hex(fingerprint)

    fun verify(signature: ByteArray, message: ByteArray): Boolean = Ed25519Signer().run {
        init(false, publicKey)
        update(message, 0, message.size)
        verifySignature(signature)
    }

    companion object {
        fun read(encoded: ByteArray): DeviceCertificate {
            checkWire(encoded.size in 1..4096, "invalid_certificate")
            val holder = X509CertificateHolder(encoded)
            val key = holder.subjectPublicKeyInfo
            checkWire(
                key.algorithm == ed25519 && holder.signatureAlgorithm == ed25519 &&
                    key.publicKeyData.bytes.size == 32 && holder.isValidOn(Date()) &&
                    holder.issuer == holder.subject,
                "invalid_certificate",
            )
            val cert = DeviceCertificate(encoded, Ed25519PublicKeyParameters(key.publicKeyData.bytes, 0))
            val commonName = holder.subject.getRDNs(BCStyle.CN)
            checkWire(
                commonName.size == 1 && commonName[0].first.value.toString() == cert.id &&
                    cert.verify(holder.signature, holder.toASN1Structure().tbsCertificate.encoded),
                "invalid_certificate",
            )
            return cert
        }
    }
}

internal class DeviceIdentity private constructor(
    private val key: Ed25519PrivateKeyParameters,
    val certificate: DeviceCertificate,
) {
    val seed: ByteArray get() = key.encoded

    fun sign(message: ByteArray): ByteArray = sign(key, message)

    companion object {
        fun generate(): DeviceIdentity {
            val key = Ed25519PrivateKeyParameters(random)
            val public = key.generatePublicKey().encoded
            val name = X500Name("CN=${hex(digest(public))}")
            val now = System.currentTimeMillis()
            val signer = object : ContentSigner {
                private val output = ByteArrayOutputStream()
                override fun getAlgorithmIdentifier() = ed25519
                override fun getOutputStream() = output
                override fun getSignature() = sign(key, output.toByteArray())
            }
            val certificate = X509v3CertificateBuilder(
                name, BigInteger(159, random).setBit(158), Date(now - 300_000),
                Date(now + 365L * 4 * 86_400_000), name, SubjectPublicKeyInfo(ed25519, public),
            ).build(signer)
            return DeviceIdentity(key, DeviceCertificate.read(certificate.encoded))
        }

        fun restore(seed: ByteArray, encoded: ByteArray): DeviceIdentity {
            checkWire(seed.size == 32, "invalid_local_identity")
            val key = Ed25519PrivateKeyParameters(seed, 0)
            val cert = DeviceCertificate.read(encoded)
            checkWire(cert.id == hex(digest(key.generatePublicKey().encoded)), "invalid_local_identity")
            return DeviceIdentity(key, cert)
        }

        private fun sign(key: Ed25519PrivateKeyParameters, message: ByteArray): ByteArray = Ed25519Signer().run {
            init(true, key)
            update(message, 0, message.size)
            generateSignature()
        }
    }
}
