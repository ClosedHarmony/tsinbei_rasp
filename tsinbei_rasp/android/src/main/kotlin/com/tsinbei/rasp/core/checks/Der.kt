package com.tsinbei.rasp.core.checks

import java.math.BigInteger

/**
 * Minimal DER reader — just enough to walk a Keymaster `KeyDescription` (key attestation
 * extension 1.3.6.1.4.1.11129.2.1.17). Supports long-form tags (context tags ≥ 31 such as
 * `[704] rootOfTrust`) and long-form lengths.
 */
internal class Der private constructor(private val b: ByteArray, private var pos: Int, private val end: Int) {
    constructor(bytes: ByteArray) : this(bytes, 0, bytes.size)

    class Element(val cls: Int, val number: Int, val constructed: Boolean, val start: Int, val end: Int) {
        val isContext: Boolean get() = cls == 2
        val isUniversal: Boolean get() = cls == 0
        val isSequence: Boolean get() = isUniversal && number == 0x10
        override fun toString(): String =
            "${if (isContext) "[$number]" else "cls=$cls/$number"}@$start..$end"
    }

    fun eof(): Boolean = pos >= end

    /** Reads the next TLV header and positions after the element. */
    fun read(): Element? {
        if (pos >= end) return null
        val first = b[pos].toInt() and 0xFF
        pos++
        val cls = first ushr 6
        val constructed = (first and 0x20) != 0
        var number = first and 0x1F
        if (number == 0x1F) {
            number = 0
            while (true) {
                require(pos < end) { "truncated tag" }
                val x = b[pos].toInt() and 0xFF
                pos++
                number = (number shl 7) or (x and 0x7F)
                if (x and 0x80 == 0) break
            }
        }
        require(pos < end) { "truncated length" }
        val len0 = b[pos].toInt() and 0xFF
        pos++
        var length = len0
        if (len0 and 0x80 != 0) {
            val n = len0 and 0x7F
            length = 0
            for (i in 0 until n) {
                require(pos < end) { "truncated length" }
                length = (length shl 8) or (b[pos].toInt() and 0xFF)
                pos++
            }
        }
        val start = pos
        pos += length
        require(pos <= end) { "element overruns buffer" }
        return Element(cls, number, constructed, start, pos)
    }

    /** Content of a primitive element. */
    fun bytes(e: Element): ByteArray = b.copyOfRange(e.start, e.end)

    /** Child reader positioned over a constructed element's content. */
    fun content(e: Element): Der = Der(b, e.start, e.end)

    /** INTEGER / ENUMERATED / BOOLEAN content as a number (BOOLEAN: 0 or non-zero). */
    fun intValue(e: Element): Long {
        val v = bytes(e)
        var r = 0L
        for (x in v) r = (r shl 8) or (x.toLong() and 0xFF)
        return r
    }

    fun bigInteger(e: Element): BigInteger = BigInteger(1, bytes(e))
}
