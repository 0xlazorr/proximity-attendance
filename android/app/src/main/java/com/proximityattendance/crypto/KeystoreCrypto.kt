package com.proximityattendance.crypto

import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec

/**
 * ECDSA P-256 (secp256r1) SHA-256 ASN.1 DER signing and verification.
 * On Android devices, private keys live inside AndroidKeyStore (StrongBox where supported)
 * and never leave hardware-backed storage.
 */
object KeystoreCrypto {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val ECDSA_ALG = "SHA256withECDSA"

    fun loadSec1PublicKey(sec1: ByteArray): ECPublicKey {
        require(sec1.size == 65 && sec1[0] == 0x04.toByte()) {
            "Public key must be 65-byte uncompressed SEC1"
        }
        val x = BigInteger(1, sec1.copyOfRange(1, 33))
        val y = BigInteger(1, sec1.copyOfRange(33, 65))
        val params = AlgorithmParameters.getInstance("EC")
        params.init(ECGenParameterSpec("secp256r1"))
        val ecSpec = params.getParameterSpec(ECParameterSpec::class.java)
        val pubSpec = ECPublicKeySpec(ECPoint(x, y), ecSpec)
        return KeyFactory.getInstance("EC").generatePublic(pubSpec) as ECPublicKey
    }

    fun exportSec1PublicKey(pub: ECPublicKey): ByteArray {
        val out = ByteArray(65)
        out[0] = 0x04
        val xBytes = pub.w.affineX.toByteArray()
        val yBytes = pub.w.affineY.toByteArray()
        copyFixed32(xBytes, out, 1)
        copyFixed32(yBytes, out, 33)
        return out
    }

    private fun copyFixed32(src: ByteArray, dst: ByteArray, dstOffset: Int) {
        val trimmed = if (src.size > 32 && src[0] == 0.toByte()) src.copyOfRange(src.size - 32, src.size) else src
        require(trimmed.size <= 32)
        val pad = 32 - trimmed.size
        System.arraycopy(trimmed, 0, dst, dstOffset + pad, trimmed.size)
    }

    fun signDer(privateKey: PrivateKey, payload: ByteArray): ByteArray {
        val sig = Signature.getInstance(ECDSA_ALG)
        sig.initSign(privateKey)
        sig.update(payload)
        return sig.sign()
    }

    fun verifyDer(sec1Pubkey: ByteArray, payload: ByteArray, derSignature: ByteArray): Boolean {
        if (derSignature.isEmpty() || derSignature.size > 72) return false
        return try {
            val pub = loadSec1PublicKey(sec1Pubkey)
            val sig = Signature.getInstance(ECDSA_ALG)
            sig.initVerify(pub)
            sig.update(payload)
            sig.verify(derSignature)
        } catch (_: Exception) {
            false
        }
    }

    fun loadKeystorePrivateKey(alias: String): PrivateKey? {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE)
        ks.load(null)
        return ks.getKey(alias, null) as? PrivateKey
    }
}
