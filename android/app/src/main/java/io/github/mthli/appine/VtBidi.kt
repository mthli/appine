package io.github.mthli.appine

import java.text.Bidi
import java.text.Normalizer
import kotlin.math.max
import kotlin.math.min
import kotlin.math.round
import kotlin.math.sqrt

/**
 * Right-to-left layout for one terminal row (the android/vtrender map), following
 * alef-term's model: the grid keeps logical order — cells hold exactly what the
 * program wrote, so copying, searching and column arithmetic stay true — and
 * reordering and shaping happen at draw time, per row.
 *
 * A row is cut into fields at reorder barriers (procedural box-drawing glyphs and
 * runs of two or more blanks), so one Arabic word cannot drag a table border or a
 * whole `ls` column across the screen. Inside a field that holds right-to-left
 * text, the Unicode Bidirectional Algorithm (UAX #9, via [Bidi]) resolves runs of
 * uniform direction; the runs are permuted onto the columns the field owns —
 * never a change of column widths — and [VtRenderer] shapes each run whole with
 * Android's text stack, so Arabic letters join across cell boundaries, lam-alef
 * ligatures form, and vowel marks stack on their letter.
 *
 * Pre-shaped Arabic is undone on the way to the shaper: editors such as vim and
 * neovim write Arabic Presentation Forms by default (`'arabicshape'`), and those
 * frozen shapes would stay disconnected if shaped as-is. Each form that maps back
 * to a single base letter is restored; lam-alef becomes a lam carrying its alef in
 * the same cell, so the letter before it can still join.
 *
 * This file is pure JVM code (no Android types) so the layout rules are unit
 * tested directly; measuring and drawing the runs is [VtRenderer]'s work.
 */
internal object VtBidi {
    /** One grid cell as the layout sees it; [span] is 0 for a wide character's spacer. */
    class CellInput(
        val cp: Int,
        val cluster: String?,
        val span: Int,
        /** Drawn procedurally or as an image placeholder: text never reorders across it. */
        val barrier: Boolean,
        /** What a line number is told apart by: the cell's foreground and faint flag. */
        val look: Int,
    ) {
        val blank: Boolean get() = cluster == null && (cp == 0 || cp == ' '.code || cp == 0x00A0)
    }

    /**
     * A run of uniform direction inside one field, in logical order. [text] is what
     * the shaper sees (presentation forms restored); [charCell] maps each of its
     * UTF-16 chars back to the logical cell it came from, so a colour change in the
     * middle of a word can be drawn as a subset of the run without breaking the
     * joining. The run owns the visual columns [visualCol] until
     * `visualCol + columns`.
     */
    class Run(
        val text: String,
        val charCell: IntArray,
        val firstCell: Int,
        val lastCell: Int,
        val visualCol: Int,
        val columns: Int,
        val rtl: Boolean,
        /** The run holds Arabic-script letters, which are drawn enlarged ([VtRenderer]). */
        val arabic: Boolean,
        /** Nothing inked stands to the run's right, or text touches that edge. */
        val leads: Boolean,
        /** Text touches the run's left edge. */
        val heldWest: Boolean,
    ) {
        /** [text] as chars, the form [android.graphics.Canvas.drawTextRun] takes. */
        val chars: CharArray = text.toCharArray()
    }

    /**
     * A piece of an RTL [Run], in logical order: either a cursive word (Arabic and
     * the other joining scripts), which joins a phrase and is shaped whole, or a
     * slot piece — emoji, a wide character, Hebrew, Greek, Cyrillic and the other
     * non-cursive scripts — which keeps its own columns at natural size, each
     * cluster centred in its cells the way alef-term snaps non-cursive groups to
     * the grid. A slot piece never enlarges with the Arabic around it and never
     * condenses the phrase it interrupts.
     */
    class Word(
        val charStart: Int,
        val charEnd: Int,
        /** The visual columns the piece's cells own, [ownLeftCol] until [ownRightCol]. */
        val ownLeftCol: Int,
        val ownRightCol: Int,
        /** Blank cells between this piece and the one before it in logical order. */
        val gapCells: Int,
        /** Cursive pieces join a phrase; slot pieces are snapped to their cells. */
        val cursive: Boolean = true,
    )

    class Layout(
        /** Logical cell occupying each visual column. */
        val visualCells: IntArray,
        /** Leading visual column of each logical cell. */
        val columnOf: IntArray,
        /** Direction of each logical cell; a Latin cell in a mixed row is LTR. */
        val rtlCells: BooleanArray,
        /** Runs keyed by their first visual column, null elsewhere. */
        val runsByVisualCol: Array<Run?>,
        val runs: List<Run>,
        /** Columns each logical cell spans; 0 for a wide character's spacer. */
        val spans: IntArray,
    )

    /** Whether [cp] could be a strong right-to-left character (a cheap range test). */
    fun mayBeRtl(cp: Int): Boolean =
        cp in 0x0590..0x08FF || cp in 0xFB1D..0xFDFF || cp in 0xFE70..0xFEFF ||
            cp in 0x10800..0x10FFF || cp in 0x1E800..0x1EFFF

    fun isRtlStrong(cp: Int): Boolean {
        val d = Character.getDirectionality(cp)
        return d == Character.DIRECTIONALITY_RIGHT_TO_LEFT ||
            d == Character.DIRECTIONALITY_RIGHT_TO_LEFT_ARABIC
    }

    private fun isArabic(cp: Int): Boolean =
        cp in 0x0600..0x06FF || cp in 0x0750..0x077F || cp in 0x0870..0x08FF ||
            cp in 0xFB50..0xFDFF || cp in 0xFE70..0xFEFF || cp in 0x1EE00..0x1EEFF

    /**
     * Whether [cp] belongs to a joining script whose letters must be shaped as
     * one word or the joins tear: Arabic, Syriac, Samaritan, Mandaic, Thaana and
     * N'Ko. (alef-term shapes only its Arabic slot whole and snaps the rest
     * disconnected; Android's shaper joins them, so they stay cursive here.)
     * Everything else letter-like is either a slot ([isSlot]) or neutral
     * punctuation and digits, which attach to the piece beside them.
     */
    fun isCursive(cp: Int): Boolean =
        Character.isLetter(cp) &&
            (isArabic(cp) || cp in 0x0700..0x074F || cp in 0x0780..0x07FF ||
                cp in 0x0800..0x08FF)

    /**
     * Whether [cp] takes its own slot in a phrase: emoji and symbols, and the
     * non-cursive scripts alef-term snaps to the grid cluster by cluster
     * (Latin, Greek, Cyrillic, Armenian, Georgian, Hebrew, Hangul, kana, CJK).
     * Wide characters are slots whatever their script; the caller knows the span.
     * Scripts not listed — Indic, Thai, Mongolian and the like, whose shaping
     * reaches across cells — stay with the phrase rather than risk tearing them.
     */
    fun isSlot(cp: Int): Boolean =
        cp in 0x0041..0x024F || cp in 0x0370..0x03FF || cp in 0x0400..0x052F ||
            cp in 0x0530..0x058F || cp in 0x0590..0x05FF || cp in 0x10A0..0x10FF ||
            cp in 0x1100..0x11FF || cp in 0x2C00..0x2C5F || cp in 0x3040..0x30FF ||
            cp in 0x3130..0x318F || cp in 0x3400..0x4DBF || cp in 0x4E00..0x9FFF ||
            cp in 0xA000..0xAFFF || cp in 0xAC00..0xD7AF || cp in 0xF900..0xFAFF ||
            cp in 0xFF00..0xFF65 || cp in 0x20000..0x2FA1F ||
            // Symbols and emoji: arrows, dingbats, miscellaneous technical and
            // pictographs. The bundled FreeFont subset covers the first ranges.
            cp in 0x2190..0x2BFF || cp in 0x1F000..0x1FAFF ||
            cp == 0x203C || cp == 0x2049 || cp == 0x3030 || cp == 0x303D ||
            cp == 0x3297 || cp == 0x3299

    /** One character extracted from the row, with its provenance. */
    private class Item(
        val cell: Int,
        val columns: Int,
        val text: String,
        val cp: Int,
        val blank: Boolean,
        val barrier: Boolean,
        val look: Int,
    ) {
        /** UTF-16 offset of this item within its field's bidi text. */
        var start = 0
        val end: Int get() = start + text.length
    }

    /** Base-direction policy (alef-term's BidiMode, plus the program opt-out). */
    enum class Mode { AUTO, FORCE_LTR, FORCE_RTL, OFF }

    /**
     * Lays out one row of [cells] (index = logical column), or null when no cell
     * holds strong right-to-left text and the row draws exactly as before.
     */
    fun layout(cells: List<CellInput>, mode: Mode = Mode.AUTO): Layout? {
        if (mode == Mode.OFF) return null
        val cols = cells.size
        val items = ArrayList<Item>(cols)
        var anyRtl = false
        for ((index, cell) in cells.withIndex()) {
            if (cell.span == 0) continue // a wide character's spacer: a column, not a character
            if (!anyRtl && mayBeRtl(cell.cp) && isRtlStrong(cell.cp)) anyRtl = true
            items += Item(
                cell = index,
                // A span of 2 needs its spacer cell after it; without one
                // (a malformed frame) the item owns only its own column,
                // or the field's columns overrun the row.
                columns = if (cell.span == 2 &&
                    (index + 1 >= cols || cells[index + 1].span != 0)
                ) {
                    1
                } else {
                    min(cell.span, cols - index)
                },
                text = cellText(cell),
                cp = cell.cp,
                blank = cell.blank,
                // A tab separates columns like a border does (alef-term).
                barrier = cell.barrier || cell.cp == '\t'.code,
                look = cell.look,
            )
        }
        if (!anyRtl) return null
        // Trailing blanks carry no ink, and feeding them to the UBA lets rule L1
        // pull them into the reordering; they keep their own columns instead.
        while (items.isNotEmpty() && items.last().blank) items.removeAt(items.size - 1)

        val visualCells = IntArray(cols) { it }
        val columnOf = IntArray(cols) { it }
        val rtlCells = BooleanArray(cols)
        val runsByVisualCol = arrayOfNulls<Run>(cols)
        val runs = ArrayList<Run>()

        for ((start, end, reorder) in segments(items, mode)) {
            if (!reorder) continue // barriers and plain fields keep their columns
            layoutField(
                items, start, end, visualCells, columnOf, rtlCells, runsByVisualCol, runs, mode,
            )
        }
        if (runs.isEmpty()) return null
        // What stands beside a run decides where its spare room goes when the
        // phrase is placed: text touching it keeps touching it, and a run that
        // opens the row keeps the margin.
        val inkedAt = BooleanArray(cols)
        for (item in items) {
            if (!item.blank) {
                for (k in 0 until item.columns) inkedAt[columnOf[item.cell + k]] = true
            }
        }
        val placed = runs.map { run ->
            val east = run.visualCol + run.columns
            val leads = (east until cols).none { inkedAt[it] } ||
                (east < cols && inkedAt[east])
            val heldWest = run.visualCol > 0 && inkedAt[run.visualCol - 1]
            Run(
                run.text, run.charCell, run.firstCell, run.lastCell, run.visualCol,
                run.columns, run.rtl, run.arabic, leads, heldWest,
            )
        }
        for (run in placed) runsByVisualCol[run.visualCol] = run
        // A wide cell without its spacer owns one column (see the items
        // above); the spans the renderer snaps by must agree, or a piece at
        // the row's end would claim a column past it.
        val spans = IntArray(cols) { index ->
            val span = cells[index].span
            if (span == 2 && (index + 1 >= cols || cells[index + 1].span != 0)) {
                1
            } else {
                min(span, cols - index)
            }
        }
        return Layout(visualCells, columnOf, rtlCells, runsByVisualCol, placed, spans)
    }

    /** The text a cell contributes to its field: its cluster, unshaped, blank as space. */
    private fun cellText(cell: CellInput): String = when {
        cell.cluster != null -> unshape(cell.cluster)
        cell.cp == 0 -> " "
        else -> unshape(String(Character.toChars(cell.cp)))
    }

    /**
     * Cuts the row into `(start, end, reorder)` fields over [items]. A procedural
     * glyph and any run of two or more blanks are hard barriers; a lone blank at a
     * field's edge is its padding against the barrier, not part of the text, or an
     * RTL field would carry it to the far side and sit flush against the border.
     */
    private fun segments(items: List<Item>, mode: Mode): List<Triple<Int, Int, Boolean>> {
        val out = ArrayList<Triple<Int, Int, Boolean>>()
        val n = items.size
        fun blankRun(from: Int): Int {
            if (!items[from].blank) return 0
            var j = from
            while (j < n && items[j].blank) j++
            return j - from
        }
        var i = 0
        while (i < n) {
            val blanks = blankRun(i)
            if (items[i].barrier || blanks >= 2) {
                val end = if (blanks >= 2) i + blanks else i + 1
                out += Triple(i, end, false)
                i = end
                continue
            }
            val start = i
            while (i < n && !items[i].barrier) {
                val run = blankRun(i)
                if (run >= 2) break
                i += max(1, run)
            }
            var ts = start
            var te = i
            while (ts < te && items[ts].blank) ts++
            while (te > ts && items[te - 1].blank) te--
            if (start < ts) out += Triple(start, ts, false)
            if (ts < te) {
                if ((ts until te).any { isRtlStrong(items[it].cp) }) {
                    // The field opens a row or a pane: nothing but blanks back to
                    // the margin or a border.
                    val leads = (0 until ts).lastOrNull { !items[it].blank }
                        ?.let { items[it].barrier } ?: true
                    structuredFields(items, ts, te, leads, out, mode)
                } else {
                    out += Triple(ts, te, false)
                }
            }
            if (te < i) out += Triple(te, i, false)
        }
        return out
    }

    /**
     * Splits a field holding right-to-left text into reorderable pieces, keeping
     * the parts that are structure rather than text where they were sent:
     *
     * - An editor's line number: digits opening the row or a pane, one blank, then
     *   text in a different look. Left in the paragraph, an Arabic line would
     *   carry its own line number to the far end of the text.
     * - A delimited record, `903,عنوان,مؤلف,2014`: digits and a delimiter with no
     *   blank after it. The delimiters then separate fields the way a table's
     *   borders do, so the columns keep their order and each reorders inside
     *   itself. A delimiter followed by a blank is punctuation and stays text.
     *
     * An Arabic sentence that merely opens with a number — "3 كتب", "1. أولا" —
     * matches neither and remains one right-to-left paragraph.
     */
    private fun structuredFields(
        items: List<Item>,
        from: Int,
        te: Int,
        leads: Boolean,
        out: MutableList<Triple<Int, Int, Boolean>>,
        mode: Mode,
    ) {
        var ts = from
        fun digits(at: Int): Int {
            var count = 0
            while (at + count < te && items[at + count].cp in '0'.code..'9'.code) count++
            return count
        }
        var d = digits(ts)
        if (leads && d > 0 && ts + d + 1 < te && items[ts + d].blank &&
            items[ts].look != items[ts + d + 1].look
        ) {
            out += Triple(ts, ts + d + 1, false)
            ts += d + 1
        }
        d = digits(ts)
        if (d > 0 && ts + d + 1 < te) {
            val delim = items[ts + d].cp
            val next = items[ts + d + 1]
            if (delim in DELIMITERS && next.cp !in '0'.code..'9'.code && !next.blank) {
                out += Triple(ts, ts + d + 1, false)
                ts += d + 1
                // A colon introduces the rest of the line (`grep -n`); the others
                // separate every field of the record.
                if (delim != ':'.code) {
                    var i = ts
                    while (i < te - 1) {
                        if (items[i].cp == delim && !items[i + 1].blank) {
                            if (ts < i) out += Triple(ts, i, true)
                            out += Triple(i, i + 1, false)
                            ts = i + 1
                        }
                        i++
                    }
                }
            }
        }
        if (ts < te) {
            // A prompt or command prefix (`user@host:~$ `, `echo `) is
            // structure, not part of the sentence after it: left in one
            // paragraph it forces a left-to-right base, so an Arabic
            // sentence typed at the prompt keeps its segments in logical
            // order (`اهلا فى` left, `Egypt` right) instead of reading
            // right to left. When the text after the prefix is mostly
            // right-to-left, the prefix stays put and the sentence
            // reorders inside its own columns.
            val firstRtl = (ts until te).firstOrNull { isRtlStrong(items[it].cp) }
            val split = if (mode == Mode.AUTO && firstRtl != null && firstRtl > ts &&
                items[firstRtl - 1].blank &&
                (ts until firstRtl).any {
                    Character.getDirectionality(items[it].cp) ==
                        Character.DIRECTIONALITY_LEFT_TO_RIGHT ||
                        items[it].cp.toChar() in PROMPT_SIGILS
                }
            ) {
                var rtl = 0
                var ltr = 0
                for (i in firstRtl until te) {
                    when (Character.getDirectionality(items[i].cp)) {
                        Character.DIRECTIONALITY_LEFT_TO_RIGHT -> ltr++
                        Character.DIRECTIONALITY_RIGHT_TO_LEFT,
                        Character.DIRECTIONALITY_RIGHT_TO_LEFT_ARABIC -> rtl++
                    }
                }
                if (rtl > ltr) firstRtl else -1
            } else {
                -1
            }
            if (split > ts) {
                out += Triple(ts, split, false)
                out += Triple(split, te, true)
            } else {
                out += Triple(ts, te, true)
            }
        }
    }

    private val DELIMITERS = intArrayOf(','.code, ';'.code, '|'.code, ':'.code)

    /**
     * A terminal field can be prose or shell syntax. Keep recognizable prompt
     * sigils and paths anchored, while applying first-strong to ordinary
     * sentences. An English sentence that merely opens with an Arabic word — a
     * glossary entry — is still an English sentence: the script that carries most
     * of the letters wins, and a tie falls back to first-strong.
     */
    private fun autoBaseIsLtr(text: String): Boolean {
        val first = text.split(WHITESPACE).firstOrNull { it.isNotEmpty() } ?: ""
        val prompt = first.firstOrNull() in PROMPT_SIGILS
        // A purely numeric token is a number, not a path: `1.5 كتب` and
        // `1/2 كوب` are Arabic sentences opening with a quantity.
        val path = first.firstOrNull() in PATH_HEADS ||
            ('/' in first && first.any { it.isLetter() }) ||
            first.substringAfterLast('.', "").let { ext ->
                ext.any { it.isLetter() } &&
                    ext.all { it.isLetterOrDigit() && it.code < 128 }
            }
        if (prompt || path) return true
        var ltr = 0
        var rtl = 0
        var i = 0
        while (i < text.length) {
            val cp = text.codePointAt(i)
            when (Character.getDirectionality(cp)) {
                Character.DIRECTIONALITY_LEFT_TO_RIGHT -> ltr++
                Character.DIRECTIONALITY_RIGHT_TO_LEFT,
                Character.DIRECTIONALITY_RIGHT_TO_LEFT_ARABIC -> rtl++
            }
            i += Character.charCount(cp)
        }
        return ltr > rtl
    }

    /** Explicit bidi controls and isolates; joiners (ZWJ/ZWNJ) are not controls. */
    private fun isBidiControl(cp: Int): Boolean =
        cp == 0x200E || cp == 0x200F || cp == 0x061C ||
            cp in 0x202A..0x202E || cp in 0x2066..0x2069

    private val WHITESPACE = Regex("\\s+")
    private val PROMPT_SIGILS = setOf('$', '%', '#', '>', '❯', '➜')
    private val PATH_HEADS = setOf('/', '~', '.')

    /** Resolves one reorderable field and permutes its cells onto its columns. */
    private fun layoutField(
        items: List<Item>,
        start: Int,
        end: Int,
        visualCells: IntArray,
        columnOf: IntArray,
        rtlCells: BooleanArray,
        runsByVisualCol: Array<Run?>,
        runs: MutableList<Run>,
        mode: Mode,
    ) {
        val text = StringBuilder()
        for (i in start until end) {
            items[i].start = text.length
            text.append(items[i].text)
        }
        val field = text.toString()
        val flags = if (when (mode) {
                Mode.FORCE_LTR -> true
                Mode.FORCE_RTL -> false
                else -> autoBaseIsLtr(field)
            }
        ) {
            Bidi.DIRECTION_LEFT_TO_RIGHT
        } else {
            Bidi.DIRECTION_RIGHT_TO_LEFT
        }
        val bidi = Bidi(field, flags)
        // Runs come back in logical order; reorder them visually by level (L2).
        val levels = ByteArray(bidi.runCount) { bidi.getRunLevel(it).toByte() }
        val order = Array<Any>(bidi.runCount) { it }
        Bidi.reorderVisually(levels, 0, order, 0, order.size)

        var column = items[start].cell
        for (entry in order) {
            val runIndex = entry as Int
            val runStart = bidi.getRunStart(runIndex)
            val runLimit = bidi.getRunLimit(runIndex)
            val rtl = bidi.getRunLevel(runIndex) % 2 == 1
            // An item belongs to exactly one run, the one holding its first
            // character: a cluster mixing directions would otherwise be
            // counted in both runs and overrun the field's columns.
            val runItems = (start until end).filter {
                items[it].start in runStart until runLimit
            }
            if (runItems.isEmpty()) continue
            val columns = runItems.sumOf { items[it].columns }
            val visual = if (rtl) runItems.reversed() else runItems
            var col = column
            for (i in visual) {
                val item = items[i]
                for (k in 0 until item.columns) {
                    visualCells[col + k] = item.cell + k
                    columnOf[item.cell + k] = col + k
                    rtlCells[item.cell + k] = rtl
                }
                col += item.columns
            }
            // Explicit bidi controls take part in resolution but must never
            // reach the shaper, which would apply them a second time or draw
            // boxes for them; the run's text is the field text without them.
            val runText = StringBuilder()
            val charCells = ArrayList<Int>()
            for (i in runItems) {
                val item = items[i]
                for (ch in item.text) {
                    if (isBidiControl(ch.code)) continue
                    runText.append(ch)
                    charCells += item.cell
                }
            }
            runs += Run(
                text = runText.toString(),
                charCell = charCells.toIntArray(),
                firstCell = runItems.minOf { items[it].cell },
                lastCell = runItems.maxOf { items[it].cell },
                visualCol = column,
                columns = columns,
                rtl = rtl,
                arabic = runItems.any { isArabic(items[it].cp) },
                leads = false,
                heldWest = false,
            )
            column += columns
        }
    }

    /**
     * Splits an RTL [run] into pieces in logical order: cursive words and slot
     * pieces ([Word]), cut at blank cells and wherever cursive text meets a
     * slot character — an emoji or a Hebrew word inside an Arabic sentence is
     * its own piece, so the phrases either side of it place without it.
     * Neutral characters (punctuation, digits, marks) attach to the piece
     * they follow, or to the one they precede at a piece's start.
     */
    fun words(run: Run, layout: Layout): List<Word> {
        val out = ArrayList<Word>()
        var gapCells = 0
        var i = 0
        // The piece being built: its char range, kind (null while only neutral
        // characters have been seen) and the blank gap before it.
        var pieceStart = -1
        var pieceCursive: Boolean? = null
        var pieceGap = 0

        fun flush(end: Int) {
            if (pieceStart < 0) return
            var left = Int.MAX_VALUE
            var right = Int.MIN_VALUE
            var lastCell = -1
            for (at in pieceStart until end) {
                val cell = run.charCell[at]
                if (cell != lastCell) {
                    left = min(left, layout.columnOf[cell])
                    right = max(right, layout.columnOf[cell] + max(1, layout.spans[cell]))
                    lastCell = cell
                }
            }
            val cursive = pieceCursive == true
            // Closing punctuation separated by a blank (`مرحبا . عالم`) sits
            // against the word it follows (alef-term), not a full cell away:
            // it joins that word's placement instead of taking its own gap.
            val prev = out.lastOrNull()
            if (prev != null && prev.cursive && pieceCursive == null &&
                (pieceStart until end).all {
                    !Character.isLetterOrDigit(run.text.codePointAt(it))
                }
            ) {
                out[out.size - 1] = Word(
                    prev.charStart, end,
                    min(prev.ownLeftCol, left), max(prev.ownRightCol, right),
                    prev.gapCells, prev.cursive,
                )
            } else {
                out += Word(
                    pieceStart, end, left, right,
                    if (out.isEmpty()) 0 else pieceGap, cursive,
                )
            }
            pieceStart = -1
            pieceCursive = null
        }

        while (i < run.text.length) {
            val ch = run.text[i]
            if (ch == ' ' || ch == '\u00A0') {
                flush(i)
                gapCells++
                i++
                continue
            }
            // Classify the cell starting here by its first codepoint; the rest
            // of the cell (marks, joiners, a ZWJ emoji sequence) follows it.
            val cell = run.charCell[i]
            var cellEnd = i + 1
            while (cellEnd < run.text.length && run.charCell[cellEnd] == cell) cellEnd++
            val cp = run.text.codePointAt(i)
            val kind: Boolean? = when {
                layout.spans[cell] == 2 || isSlot(cp) -> false
                isCursive(cp) -> true
                else -> null
            }
            if (pieceStart >= 0 && kind != null && pieceCursive != null &&
                kind != pieceCursive
            ) {
                flush(i)
            }
            if (pieceStart < 0) {
                pieceStart = i
                pieceGap = gapCells
                gapCells = 0
            }
            if (kind != null && pieceCursive == null) pieceCursive = kind
            i = cellEnd
        }
        flush(run.text.length)
        return out
    }

    /** A placed word: its left edge in pixels and the scale its ink is drawn at. */
    class Placed(val left: Float, val scaleX: Float, val scaleY: Float)

    /**
     * Places a phrase — words separated by single blanks, in logical order —
     * inside the columns it owns, `[boxLeft, boxRight]` in pixels.
     *
     * The grid gives every letter one cell, but ص is far wider than ا. A word of
     * wide letters has more ink than its cells hold while its neighbours have
     * room to spare, so words are not confined to their own cells: they are set
     * close together with a blank between them, the room left over goes to the
     * phrase's ends (or one end, when the other is held), and no word moves more
     * than a cell from the cells it owns, so the pointer and the cursor still land
     * on the word they point at. Only when the whole phrase has more ink than
     * cells is anything made narrower, and then every word by the same factor,
     * shared between size and width: one word at half size beside its neighbours
     * is glaring, a phrase a few percent smaller and a few percent condensed is
     * not noticed.
     *
     * [natural] is each word's shaped width at the base font size, [desiredScale]
     * the enlargement Arabic is drawn at, [ownLeft]/[ownRight] the pixels of the
     * columns each word owns, and [gapCells] the blanks before each word.
     */
    fun placePhrase(
        natural: FloatArray,
        ownLeft: FloatArray,
        ownRight: FloatArray,
        gapCells: IntArray,
        boxLeft: Float,
        boxRight: Float,
        cellWidth: Float,
        desiredScale: Float,
        leads: Boolean,
        heldWest: Boolean,
    ): List<Placed> {
        val count = natural.size
        if (count == 0) return emptyList()
        val boxWidth = boxRight - boxLeft
        // The least blank left between two words. Arabic ink overhangs its
        // advance at both ends, so much less than this reads as one word.
        val gap = FloatArray(count) { gapCells[it] * cellWidth * WORD_GAP }
        var needed = 0f
        for (i in 0 until count) needed += natural[i] * desiredScale + gap[i]
        val wide = if (needed > boxWidth && needed > 0f) boxWidth / needed else 1f
        // Narrowing is shared between size and width. Quantised so a row of
        // condensed words shares cached glyphs.
        val stretch = if (wide < 1f) round(sqrt(wide) * 32f) / 32f else 1f
        val scaleX = desiredScale * wide
        val scaleY = min(desiredScale * wide / stretch, MAX_SCALE_Y)

        val lefts = FloatArray(count)
        var set = 0f
        for (i in 0 until count) {
            set += natural[i] * scaleX + if (gapCells[i] > 0) cellWidth else 0f
        }
        if (set <= boxWidth) {
            var pen = when {
                leads -> boxRight
                heldWest -> boxLeft + set
                else -> boxRight - (boxWidth - set) / 2f
            }
            var shift = 0f
            for (i in 0 until count) {
                pen -= (if (gapCells[i] > 0) cellWidth else 0f) + natural[i] * scaleX
                // A word split by a change of colour stays in one piece: the
                // shift clamp is recomputed only where a blank separates words.
                if (gapCells[i] > 0 || i == 0) {
                    val own = ownLeft[i] + (ownRight[i] - ownLeft[i] - natural[i] * scaleX) / 2f
                    shift = (pen - own).coerceIn(-cellWidth, cellWidth) - (pen - own)
                }
                lefts[i] = pen + shift
            }
        } else {
            // Over-full: push along from the leading edge, then pull back from
            // the trailing one. The phrase never leaves the cells it owns.
            var limit = Float.POSITIVE_INFINITY
            for (i in 0 until count) {
                val edge = min(ownRight[i], limit - gap[i] * wide)
                limit = edge - natural[i] * scaleX
                lefts[i] = limit
            }
            var bound = boxLeft
            for (i in count - 1 downTo 0) {
                lefts[i] = max(lefts[i], bound)
                bound = lefts[i] + natural[i] * scaleX + gap[i] * wide
            }
        }
        return List(count) { Placed(lefts[it], scaleX, scaleY) }
    }

    private const val WORD_GAP = 0.6f

    /** Arabic is enlarged to match the cell, but the row's height is the Latin font's. */
    private const val MAX_SCALE_Y = 1.15f

    /**
     * Restores pre-shaped Arabic in [text] to base letters (see the file header).
     * Forms that still hold several characters after recomposition — ligatures
     * other than lam-alef — keep their single cell, so the editor's following
     * columns do not move.
     */
    fun unshape(text: String): String {
        var changed = false
        val out = StringBuilder(text.length)
        var i = 0
        while (i < text.length) {
            val cp = text.codePointAt(i)
            val restored = unshapeCodepoint(cp)
            if (restored != null) {
                out.append(restored)
                changed = true
            } else {
                out.appendCodePoint(cp)
            }
            i += Character.charCount(cp)
        }
        return if (changed) out.toString() else text
    }

    private val unshaped = HashMap<Int, String?>()

    private fun unshapeCodepoint(cp: Int): String? {
        if (cp !in 0xFB50..0xFDFF && cp !in 0xFE70..0xFEFF) return null
        if (cp in unshaped) return unshaped[cp]
        val restored = when (cp) {
            // Lam-alef: a lam carrying its alef, still one column, but the shaper
            // sees two ordinary letters and joins the word through them.
            0xFEF5, 0xFEF6 -> "لآ"
            0xFEF7, 0xFEF8 -> "لأ"
            0xFEF9, 0xFEFA -> "لإ"
            0xFEFB, 0xFEFC -> "لا"
            else -> {
                // Compatibility decomposition, then canonical recomposition, so
                // hamza and madda letters come back as single letters and their
                // marks are not mistaken for extra letters.
                val normalized = Normalizer.normalize(
                    String(Character.toChars(cp)), Normalizer.Form.NFKC,
                )
                if (normalized.codePointCount(0, normalized.length) == 1) normalized else null
            }
        }
        unshaped[cp] = restored
        return restored
    }

    /**
     * [unshape] for text leaving the terminal — a copy to the clipboard.
     * Drawing keeps a multi-letter ligature in its single cell so the editor's
     * columns do not move, but copied text has no columns: every presentation
     * form expands to the ordinary Arabic it stands for (ﷲ to الله, a lam-alef
     * to two letters), the way alef-term's grid holds ordinary Arabic from the
     * start. Only the presentation-form ranges are decomposed; other
     * compatibility characters (ﬁ, ①, fullwidth Latin) copy as written.
     */
    fun unshapeForCopy(text: String): String {
        var changed = false
        val out = StringBuilder(text.length)
        var i = 0
        while (i < text.length) {
            val cp = text.codePointAt(i)
            if (cp in 0xFB50..0xFDFF || cp in 0xFE70..0xFEFF) {
                out.append(
                    Normalizer.normalize(
                        String(Character.toChars(cp)), Normalizer.Form.NFKC,
                    ),
                )
                changed = true
            } else {
                out.appendCodePoint(cp)
            }
            i += Character.charCount(cp)
        }
        return if (changed) out.toString() else text
    }

    /** Whether [text] holds Arabic Presentation Forms, as vim's `'arabicshape'` writes. */
    fun hasPresentationForms(text: String): Boolean {
        var i = 0
        while (i < text.length) {
            val cp = text.codePointAt(i)
            if (cp in 0xFB50..0xFDFF || cp in 0xFE70..0xFEFF) return true
            i += Character.charCount(cp)
        }
        return false
    }

    /**
     * The presentation-form spelling of an ordinary Arabic search needle, for
     * searching a screen an editor pre-shaped (vim/neovim `'arabicshape'`):
     * the grid holds frozen forms, so an ordinary needle finds nothing there,
     * and the haystack — libghostty-vt's grid — cannot be unshaped the way
     * alef-term unshapes at ingest. Each core Arabic letter takes the form
     * its joining neighbours imply, and lam-alef folds to its ligature cell.
     * Letters outside the core block (0671–06D3 and kin) and everything
     * non-Arabic pass through unchanged, so a needle mixing them may still
     * miss; marks are transparent to joining and stay where they were.
     */
    fun shapeForSearch(text: String): String {
        val cps = ArrayList<Int>()
        var i = 0
        while (i < text.length) {
            val cp = text.codePointAt(i)
            cps += cp
            i += Character.charCount(cp)
        }
        fun transparent(cp: Int): Boolean =
            cp in 0x064B..0x065F || cp == 0x0670 || cp in 0x06D6..0x06ED
        // The nearest joining-relevant neighbour on each side: a ZWJ forces a
        // join, a ZWNJ or anything non-Arabic breaks it, and an Arabic letter
        // outside the core block is assumed dual-joining (most are).
        fun neighbour(from: Int, step: Int): Int? {
            var at = from
            while (at in cps.indices) {
                val cp = cps[at]
                if (!transparent(cp)) return cp
                at += step
            }
            return null
        }
        fun joinsForward(cp: Int?): Boolean = when {
            cp == null -> false
            cp == 0x200D -> true
            cp in 0x0621..0x064A && cp != 0x0640 -> cp !in RIGHT_JOINING && cp != 0x0621
            isArabic(cp) && Character.isLetter(cp) -> true
            else -> false
        }
        fun joinsBackward(cp: Int?): Boolean = when {
            cp == null -> false
            cp == 0x200D -> true
            cp in 0x0621..0x064A && cp != 0x0640 -> cp != 0x0621
            isArabic(cp) && Character.isLetter(cp) -> true
            else -> false
        }
        val out = StringBuilder(text.length)
        var at = 0
        while (at < cps.size) {
            val cp = cps[at]
            when {
                cp == 0x200D || cp == 0x200C -> at++ // consumed by the joining
                cp == 0x0644 && at + 1 < cps.size && cps[at + 1] in LAM_ALEF -> {
                    // One ligature cell, final when the lam joins what precedes.
                    val ligature = LAM_ALEF.getValue(cps[at + 1])
                    out.appendCodePoint(
                        if (joinsForward(neighbour(at - 1, -1))) ligature + 1 else ligature,
                    )
                    at += 2
                }
                cp in 0x0621..0x064A && cp != 0x0640 -> {
                    val prev = joinsForward(neighbour(at - 1, -1))
                    val next = joinsBackward(neighbour(at + 1, 1))
                    out.appendCodePoint(presentationForm(cp, prev, next))
                    at++
                }
                else -> {
                    out.appendCodePoint(cp)
                    at++
                }
            }
        }
        return out.toString()
    }

    /** Lam-alef ligatures by their alef: the isolated form, final is one more. */
    private val LAM_ALEF = mapOf(
        0x0622 to 0xFEF5, 0x0623 to 0xFEF7, 0x0625 to 0xFEF9, 0x0627 to 0xFEFB,
    )

    /** Core Arabic letters that join to the preceding letter only. */
    private val RIGHT_JOINING = setOf(
        0x0622, 0x0623, 0x0624, 0x0625, 0x0627, 0x0629,
        0x062F, 0x0630, 0x0631, 0x0632, 0x0648, 0x0649,
    )

    /**
     * The Presentation Forms-B codepoint for core letter [cp] joining to its
     * predecessor ([prev]) and successor ([next]). The block lays the letters
     * out in codepoint order — 0621–063A then 0641–064A — each with its
     * isolated, final, initial and medial forms in that order, right-joining
     * letters holding only the first two and hamza only the first.
     */
    private fun presentationForm(cp: Int, prev: Boolean, next: Boolean): Int {
        var form = 0xFE80
        var base = 0x0621
        while (base < cp) {
            form += when {
                base == 0x0621 -> 1
                base in RIGHT_JOINING -> 2
                else -> 4
            }
            base++
            if (base == 0x063B) base = 0x0641
        }
        val index = when {
            cp == 0x0621 -> 0
            cp in RIGHT_JOINING -> if (prev) 1 else 0
            prev && next -> 3
            prev -> 1
            next -> 2
            else -> 0
        }
        return form + index
    }
}
