package com.example.engine

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Pure JVM/Android ASN.1 DER X.509 v3 self-signed certificate builder.
 * Generates genuine offline RSA-2048 signing keys and certificates with zero
 * BouncyCastle dependency conflicts on Android API 24-37.
 */
object X509CertBuilder {

    // OID: sha256WithRSAEncryption (1.2.840.113549.1.1.11)
    private val OID_SHA256_WITH_RSA = byteArrayOf(
        0x2A, 0x86.toByte(), 0x48, 0x86.toByte(), 0xF7.toByte(), 0x0D, 0x01, 0x01, 0x0B
    )

    // OIDs for X.500 DN attributes
    private val OID_CN = byteArrayOf(0x55, 0x04, 0x03)
    private val OID_OU = byteArrayOf(0x55, 0x04, 0x0B)
    private val OID_O = byteArrayOf(0x55, 0x04, 0x0A)
    private val OID_C = byteArrayOf(0x55, 0x04, 0x06)

    // OID: basicConstraints (2.5.29.19)
    private val OID_BASIC_CONSTRAINTS = byteArrayOf(0x55, 0x1D, 0x13)
    // OID: keyUsage (2.5.29.15)
    private val OID_KEY_USAGE = byteArrayOf(0x55, 0x1D, 0x0F)

    fun generateRsaKeyPairAndCert(
        commonName: String,
        organization: String = "N Ultimate Protection Maker",
        orgUnit: String = "Offline APK Signing",
        country: String = "US",
        validityYears: Int = 25,
        keySize: Int = 2048
    ): Pair<KeyPair, X509Certificate> {
        val kpg = KeyPairGenerator.getInstance("RSA")
        kpg.initialize(keySize, SecureRandom())
        val keyPair = kpg.generateKeyPair()

        val now = Date()
        val cal = Calendar.getInstance(TimeZone.getTimeZone("UTC"))
        cal.time = now
        cal.add(Calendar.DAY_OF_YEAR, -1)
        val notBefore = cal.time
        cal.time = now
        cal.add(Calendar.YEAR, validityYears)
        val notAfter = cal.time

        val serialBytes = ByteArray(16)
        SecureRandom().nextBytes(serialBytes)
        serialBytes[0] = (serialBytes[0].toInt() and 0x7F).toByte()
        if (serialBytes[0].toInt() == 0) serialBytes[0] = 0x01
        val serial = BigInteger(serialBytes)

        val dnBytes = encodeName(commonName, orgUnit, organization, country)
        val sigAlgId = derSequence(
            derOid(OID_SHA256_WITH_RSA),
            derNull()
        )
        val validity = derSequence(
            derTime(notBefore),
            derTime(notAfter)
        )
        val spki = keyPair.public.encoded

        // BasicConstraints (CA:FALSE) & KeyUsage (digitalSignature + nonRepudiation)
        val extensions = derTag(
            0xA3,
            derSequence(
                derSequence(
                    derOid(OID_BASIC_CONSTRAINTS),
                    derOctetString(derSequence())
                ),
                derSequence(
                    derOid(OID_KEY_USAGE),
                    derBooleanTrue(),
                    derOctetString(derBitString(byteArrayOf(0xC0.toByte()), 6))
                )
            )
        )

        val tbsCert = derSequence(
            derTag(0xA0, derInteger(BigInteger.valueOf(2))), // v3 = 2
            derInteger(serial),
            sigAlgId,
            dnBytes,
            validity,
            dnBytes,
            spki,
            extensions
        )

        val signer = Signature.getInstance("SHA256withRSA")
        signer.initSign(keyPair.private)
        signer.update(tbsCert)
        val signatureBytes = signer.sign()

        val certDer = derSequence(
            tbsCert,
            sigAlgId,
            derBitString(signatureBytes, 0)
        )

        val cf = CertificateFactory.getInstance("X.509")
        val cert = cf.generateCertificate(ByteArrayInputStream(certDer)) as X509Certificate
        return keyPair to cert
    }

    private fun encodeName(cn: String, ou: String, o: String, c: String): ByteArray {
        val rdns = listOf(
            encodeRdn(OID_C, c.take(2).uppercase(Locale.US), printable = true),
            encodeRdn(OID_O, o, printable = false),
            encodeRdn(OID_OU, ou, printable = false),
            encodeRdn(OID_CN, cn, printable = false)
        )
        return derSequence(*rdns.toTypedArray())
    }

    private fun encodeRdn(oid: ByteArray, value: String, printable: Boolean): ByteArray {
        val strTag = if (printable) 0x13 else 0x0C // PrintableString vs UTF8String
        val strEncoded = derTag(strTag, value.toByteArray(Charsets.UTF_8))
        return derSet(derSequence(derOid(oid), strEncoded))
    }

    private fun derSequence(vararg elements: ByteArray): ByteArray = derTag(0x30, concat(*elements))
    private fun derSet(vararg elements: ByteArray): ByteArray = derTag(0x31, concat(*elements))
    private fun derOid(oid: ByteArray): ByteArray = derTag(0x06, oid)
    private fun derNull(): ByteArray = byteArrayOf(0x05, 0x00)
    private fun derBooleanTrue(): ByteArray = byteArrayOf(0x01, 0x01, 0xFF.toByte())
    private fun derOctetString(data: ByteArray): ByteArray = derTag(0x04, data)

    private fun derInteger(value: BigInteger): ByteArray = derTag(0x02, value.toByteArray())

    private fun derBitString(bytes: ByteArray, unusedBits: Int): ByteArray {
        val out = ByteArray(bytes.size + 1)
        out[0] = unusedBits.toByte()
        System.arraycopy(bytes, 0, out, 1, bytes.size)
        return derTag(0x03, out)
    }

    private fun derTime(date: Date): ByteArray {
        val cal = Calendar.getInstance(TimeZone.getTimeZone("UTC"))
        cal.time = date
        val year = cal.get(Calendar.YEAR)
        return if (year in 1950..2049) {
            val sdf = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US)
            sdf.timeZone = TimeZone.getTimeZone("UTC")
            derTag(0x17, sdf.format(date).toByteArray(Charsets.US_ASCII)) // UTCTime
        } else {
            val sdf = SimpleDateFormat("yyyyMMddHHmmss'Z'", Locale.US)
            sdf.timeZone = TimeZone.getTimeZone("UTC")
            derTag(0x18, sdf.format(date).toByteArray(Charsets.US_ASCII)) // GeneralizedTime
        }
    }

    private fun derTag(tag: Int, content: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tag)
        writeLength(out, content.size)
        out.write(content)
        return out.toByteArray()
    }

    private fun writeLength(out: ByteArrayOutputStream, len: Int) {
        if (len < 128) {
            out.write(len)
        } else {
            val bytes = mutableListOf<Byte>()
            var temp = len
            while (temp > 0) {
                bytes.add(0, (temp and 0xFF).toByte())
                temp = temp ushr 8
            }
            out.write(0x80 or bytes.size)
            out.write(bytes.toByteArray())
        }
    }

    private fun concat(vararg arrays: ByteArray): ByteArray {
        val total = arrays.sumOf { it.size }
        val result = ByteArray(total)
        var pos = 0
        for (arr in arrays) {
            System.arraycopy(arr, 0, result, pos, arr.size)
            pos += arr.size
        }
        return result
    }
}
