package com.tsinbei.rasp.core.checks

import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest

/**
 * Parses the APK Signing Block (v2 / v3 schemes) straight from the APK file.
 *
 * `PackageManager` is the usual source for signing certificates — and the usual target of
 * signature-bypass hooks (LSPatch `SigBypass`, Shamiko ...). The file itself cannot lie,
 * so the two are cross-checked in [IntegrityCheck].
 */
internal object ApkSigningBlock {
    private const val MAGIC = "APK Sig Block 42"
    private const val V2_BLOCK_ID = 0x7109871aL
    private const val V3_BLOCK_ID = 0xf05368c0L
    private const val V31_BLOCK_ID = 0x1b93ad61L
    private val BLOCK_IDS = setOf(V2_BLOCK_ID, V3_BLOCK_ID, V31_BLOCK_ID)

    /** SHA-256 (lowercase hex) of every signing certificate found, or empty on any parse failure. */
    fun certificateHashes(apk: File): List<String> {
        if (!apk.isFile) return emptyList()
        return runCatching {
            RandomAccessFile(apk, "r").use { raf -> read(raf) }
        }.getOrDefault(emptyList())
    }

    private fun read(raf: RandomAccessFile): List<String> {
        val size = raf.length()
        // Locate the End of Central Directory record (it lives in the last 64 KiB + 22 bytes).
        val tailLen = minOf(size, 65_557L).toInt()
        val tail = ByteArray(tailLen)
        raf.seek(size - tailLen)
        raf.readFully(tail)
        var eocd = -1
        var i = tailLen - 22
        while (i >= 0) {
            if (tail[i] == 'P'.code.toByte() && tail[i + 1] == 'K'.code.toByte() &&
                tail[i + 2] == 5.toByte() && tail[i + 3] == 6.toByte()
            ) {
                eocd = i
                break
            }
            i--
        }
        if (eocd < 0) return emptyList()
        val cdOffset = leUint32(tail, eocd + 16)
        // The signing block (when present) ends right before the central directory:
        //   [uint64 size][pairs...][uint64 size][16-byte magic]  ← ends at cdOffset
        if (cdOffset < 32 || cdOffset > size) return emptyList()
        raf.seek(cdOffset - 24)
        val footer = ByteArray(24)
        raf.readFully(footer)
        if (String(footer, 8, 16, Charsets.US_ASCII) != MAGIC) return emptyList()
        val blockSize = ByteBuffer.wrap(footer, 0, 8).order(ByteOrder.LITTLE_ENDIAN).long
        val blockStart = cdOffset - 8 - blockSize
        if (blockSize < 24 || blockStart < 0) return emptyList()
        val pairsLen = (blockSize - 24).toInt()
        val pairs = ByteArray(pairsLen)
        raf.seek(blockStart + 8)
        raf.readFully(pairs)

        val hashes = LinkedHashSet<String>()
        var pos = 0
        while (pos + 12 <= pairsLen) {
            val pairLen = ByteBuffer.wrap(pairs, pos, 8).order(ByteOrder.LITTLE_ENDIAN).long
            val id = leUint32(pairs, pos + 8)
            if (pairLen < 4 || pos + 8 + pairLen > pairsLen) break
            if (id in BLOCK_IDS) {
                hashes += signers(ByteBuffer.wrap(pairs, pos + 12, (pairLen - 4).toInt()).order(ByteOrder.BIG_ENDIAN))
            }
            pos += 8 + pairLen.toInt()
        }
        return hashes.toList()
    }

    /** v2 / v3 value: length-prefixed sequence of signers, each holding signed data with the certificates. */
    private fun signers(b: ByteBuffer): List<String> {
        val out = mutableListOf<String>()
        val seqEnd = b.position() + readLen(b)
        while (b.position() < seqEnd) {
            val signerEnd = b.position() + readLen(b)
            val signedDataEnd = b.position() + readLen(b)
            val digestsLen = readLen(b)
            b.position(b.position() + digestsLen) // digests: sequence of (algorithmId, digest)
            val certsEnd = b.position() + readLen(b)
            while (b.position() < certsEnd) {
                val cert = ByteArray(readLen(b))
                b.get(cert)
                out += sha256Hex(cert)
            }
            // Additional attributes follow the certificates; skip to the next signer.
            check(signedDataEnd <= signerEnd)
            b.position(signerEnd)
        }
        return out
    }

    private fun readLen(b: ByteBuffer): Int = b.int

    private fun leUint32(bytes: ByteArray, offset: Int): Long =
        ByteBuffer.wrap(bytes, offset, 4).order(ByteOrder.LITTLE_ENDIAN).int.toLong() and 0xFFFFFFFFL

    fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
}
