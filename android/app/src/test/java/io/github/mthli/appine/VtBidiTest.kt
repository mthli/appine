package io.github.mthli.appine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The bidi layout rules, ported from alef-term's mixed-text regressions: the
 * English word, punctuation and caret must agree with the visual cell map while
 * the grid stores logical text.
 */
class VtBidiTest {
    /** A row of [text] in a wide grid; [look] paints cells by index, for line numbers. */
    private fun layout(
        text: String,
        cols: Int = 100,
        look: (Int) -> Int = { 0 },
        mode: VtBidi.Mode = VtBidi.Mode.AUTO,
    ): VtBidi.Layout? {
        val cells = ArrayList<VtBidi.CellInput>()
        var index = 0
        var i = 0
        while (i < text.length) {
            val cp = text.codePointAt(i)
            cells += VtBidi.CellInput(
                cp = cp,
                cluster = null,
                span = 1,
                barrier = cp in 0x2500..0x259F || cp in 0xE0B0..0xE0B3,
                look = look(index),
            )
            index++
            i += Character.charCount(cp)
        }
        while (cells.size < cols) {
            cells += VtBidi.CellInput(cp = 0, cluster = null, span = 1, barrier = false, look = 0)
        }
        return VtBidi.layout(cells, mode)
    }

    /** The row as it reads on screen, cell by cell, trimmed of trailing blanks. */
    private fun visual(text: String, cols: Int = 100, look: (Int) -> Int = { 0 }): String {
        val layout = layout(text, cols, look) ?: return text
        for (cell in 0 until cols) {
            assertEquals(cell, layout.visualCells[layout.columnOf[cell]])
        }
        val cps = IntArray(cols)
        var i = 0
        var index = 0
        while (i < text.length) {
            cps[index++] = text.codePointAt(i)
            i += Character.charCount(text.codePointAt(i))
        }
        return buildString {
            for (col in 0 until cols) {
                val cp = cps[layout.visualCells[col]]
                appendCodePoint(if (cp == 0) ' '.code else cp)
            }
        }.trimEnd()
    }

    @Test
    fun plainLatinRowsKeepTheExistingPath() {
        assertNull(layout("hello world, 123"))
        assertNull(layout("│ table │ 123.45 │"))
        assertNull(layout(""))
    }

    @Test
    fun arabicSentenceWithOneEnglishWordKeepsSentenceOrder() {
        assertEquals(
            "تارييغتلا ظفحا مث README فلملا حتفا",
            visual("افتح الملف README ثم احفظ التغييرات"),
        )
    }

    @Test
    fun shellPromptsAndPathsKeepTheirFrame() {
        for (text in listOf(
            "\$ مرحبا README", "% مرحبا README", "❯ مرحبا README", "> مرحبا README",
            "~/مشاريع \$ echo مرحبا", "Read مرحبا in README", "~/مشاريع", "./برنامج",
        )) {
            // The Arabic word reorders inside itself; the frame around it does not.
            val layout = layout(text)!!
            assertEquals(0, layout.columnOf[0])
            assertTrue(visual(text).startsWith(text.substring(0, 1)))
        }
        assertEquals("\$ ابحرم README", visual("\$ مرحبا README"))
        assertEquals("Read ابحرم in README", visual("Read مرحبا in README"))
        // A file name keeps its terminal order: the extension stays after the name.
        assertEquals("ريرقت.pdf", visual("تقرير.pdf"))
        assertEquals("دلجم/README.md", visual("مجلد/README.md"))
    }

    @Test
    fun tableColumnsAndLatinNumbersStayPut() {
        assertEquals(
            "│نآلا README حتفا│  123.45  │abc│",
            visual("│افتح README الآن│  123.45  │abc│"),
        )
    }

    @Test
    fun tableCellPaddingStaysOnItsOwnSideOfAnArabicField() {
        assertEquals(
            "│ ةسناؤم     │ »ةسناؤملاو │",
            visual("│ مؤانسة     │ والمؤانسة» │"),
        )
    }

    @Test
    fun englishSentenceOpeningWithAnArabicWordStaysLeftToRight() {
        val text = "- حفيف (Hafeef): the rustle of leaves and turning pages."
        assertTrue(visual(text).startsWith("- فيفح (Hafeef):"))
    }

    @Test
    fun editorLineNumberStaysInTheGutterOfAnArabicLine() {
        // The gutter is painted in another look than the text.
        assertEquals(
            "  2 انه يبرع صن",
            visual("  2 نص عربي هنا") { if (it < 4) 1 else 0 },
        )
        assertEquals(
            "src │  11 11,رودبلا ردب,يناليك لماك,1,2012",
            visual("src │  11 11,بدر البدور,كامل كيلاني,1,2012") {
                if (it in 5..9) 1 else 0
            },
        )
        // Same look as the text: a sentence that opens with a number.
        assertEquals("ةديدج بتك 3", visual("3 كتب جديدة"))
        assertEquals("الوأ .1", visual("1. أولا"))
    }

    @Test
    fun delimitedRecordKeepsItsColumnsInOrder() {
        assertEquals(
            "903,)ثلاثلا ءزجلا( ةيسدنسلا للحلا,نالسرأ بيكش,1,2014,46",
            visual("903,الحلل السندسية (الجزء الثالث),شكيب أرسلان,1,2014,46"),
        )
        assertEquals("12:يبرع صن", visual("12:نص عربي"))
        // A comma followed by a blank is punctuation inside a sentence.
        assertEquals("3,ايناث مث ,الوأ", visual("3,أولا, ثم ثانيا"))
    }

    @Test
    fun numbersInsideArabicStayLeftToRight() {
        assertEquals("ملاع 123 ابحرم", visual("مرحبا 123 عالم"))
        assertEquals("٢٥ ةحفص", visual("صفحة ٢٥"))
    }

    @Test
    fun hebrewReordersLikeArabic() {
        assertEquals("םלוע םולש", visual("שלום עולם"))
    }

    @Test
    fun cursorDirectionIsLocalToTheCharacter() {
        val layout = layout("مرحبا README عالم", cols = 40)!!
        assertTrue(layout.rtlCells[0])
        for (cell in 6..11) assertFalse("English cell $cell", layout.rtlCells[cell])
        assertTrue(layout.rtlCells[13])
        assertFalse(layout.rtlCells[39])
    }

    @Test
    fun wideCharactersRoundTripInReorderedFields() {
        // مرحبا, a wide emoji over two cells, README, عالم.
        val cells = ArrayList<VtBidi.CellInput>()
        fun add(cp: Int, span: Int = 1) {
            cells += VtBidi.CellInput(cp, null, span, barrier = false, look = 0)
        }
        "مرحبا ".forEach { add(it.code) }
        add(0x1F600, span = 2)
        add(0, span = 0)
        " README عالم".forEach { add(it.code) }
        while (cells.size < 40) add(0)
        val layout = VtBidi.layout(cells)!!
        for (cell in 0 until 40) {
            assertEquals(cell, layout.visualCells[layout.columnOf[cell]])
        }
    }

    @Test
    fun presentationFormsAreRestoredForTheShaper() {
        // vim's 'arabicshape' output for مرحبا, in presentation forms.
        val shaped = "ﻣﺮﺣﺒﺎ"
        val layout = layout(shaped, cols = 20)!!
        val run = layout.runs.single { it.rtl }
        assertEquals("مرحبا", run.text)
        // Hamza and madda letters come back as single letters, not base plus mark.
        assertEquals("إ", VtBidi.unshape("ﺇ"))
        assertEquals("أ", VtBidi.unshape("ﺃ"))
        assertEquals("ؤ", VtBidi.unshape("ﺅ"))
        assertEquals("ئ", VtBidi.unshape("ﺉ"))
        assertEquals("آ", VtBidi.unshape("ﺁ"))
        // Lam-alef becomes a lam carrying its alef in the same cell.
        assertEquals("لا", VtBidi.unshape("ﻻ"))
        assertEquals("لآ", VtBidi.unshape("ﻵ"))
        // A ligature that is still several letters keeps its single cell.
        assertEquals("ﷲ", VtBidi.unshape("ﷲ"))
        // Ordinary text is untouched.
        assertEquals("مرحبا README", VtBidi.unshape("مرحبا README"))
    }

    @Test
    fun lamAlefCellStillJoinsToTheLetterBeforeIt() {
        // بلاد as an editor writes it: ب, the lam-alef ligature, د.
        val layout = layout("بﻻد", cols = 20)!!
        val run = layout.runs.single { it.rtl }
        assertEquals("بلاد", run.text)
        assertEquals(3, run.columns)
        assertEquals(listOf(0, 1, 1, 2), run.charCell.toList())
    }

    @Test
    fun bidiControlsResolveButNeverReachTheShaper() {
        val layout = layout("مرحبا\u200F عالم", cols = 20)!!
        for (run in layout.runs) {
            assertFalse(run.text.contains('\u200F'))
        }
        assertEquals("مرحبا عالم", layout.runs.joinToString("") { it.text }.replace("  ", " "))
    }

    @Test
    fun wordsSplitAtBlanksWithTheirOwnColumns() {
        val layout = layout("افتح الملف README", cols = 40)!!
        val run = layout.runs.first { it.rtl }
        val words = VtBidi.words(run, layout)
        assertEquals(2, words.size)
        assertEquals("افتح", run.text.substring(words[0].charStart, words[0].charEnd).trim())
        assertEquals(0, words[0].gapCells)
        assertEquals(1, words[1].gapCells)
        // The first word owns the rightmost columns of the run.
        assertTrue(words[0].ownLeftCol > words[1].ownLeftCol)
    }

    @Test
    fun phrasePlacementSharesSlackAndCondensesOverflow() {
        val cell = 10f
        // Two words narrower than their cells: set close, slack split, and no
        // word moves more than a cell from the columns it owns.
        val placed = VtBidi.placePhrase(
            natural = floatArrayOf(30f, 30f),
            ownLeft = floatArrayOf(50f, 0f),
            ownRight = floatArrayOf(100f, 40f),
            gapCells = intArrayOf(0, 1),
            boxLeft = 0f,
            boxRight = 100f,
            cellWidth = cell,
            desiredScale = 1f,
            leads = false,
            heldWest = false,
        )
        assertEquals(1f, placed[0].scaleX, 0f)
        assertTrue(placed[0].left > placed[1].left)
        assertTrue(placed[0].left + 30f <= 100f + cell)
        assertTrue(placed[1].left >= -cell)
        // The gap between the words is about a cell.
        val gap = placed[0].left - (placed[1].left + 30f)
        assertTrue("gap $gap", gap in 5f..20f)

        // A phrase with more ink than cells (قصص beside its neighbours) is
        // narrowed by one factor shared between size and width, and stays in
        // its box.
        val condensed = VtBidi.placePhrase(
            natural = floatArrayOf(90f, 90f),
            ownLeft = floatArrayOf(50f, 0f),
            ownRight = floatArrayOf(100f, 40f),
            gapCells = intArrayOf(0, 1),
            boxLeft = 0f,
            boxRight = 100f,
            cellWidth = cell,
            desiredScale = 1.25f,
            leads = true,
            heldWest = false,
        )
        assertTrue(condensed[0].scaleX < 1.25f)
        assertTrue(condensed[0].scaleY > condensed[0].scaleX / 1.25f)
        assertTrue(condensed[0].left + 90f * condensed[0].scaleX <= 100f + 0.01f)
        assertTrue(condensed[1].left >= -0.01f)
    }

    @Test
    fun arabicSentenceOpeningWithANumberIsNotAPath() {
        // A decimal or fraction opening an Arabic sentence belongs at its
        // right edge, not anchored left as a filename would be.
        assertEquals("بتك 1.5", visual("1.5 كتب"))
        assertEquals("بوك 1/2", visual("1/2 كوب"))
    }

    @Test
    fun nbspIndentationBeforeArabicIsKept() {
        val layout = layout("\u00A0\u00A0مرحبا", cols = 20)!!
        // The two NBSP cells keep the first columns; the word reorders
        // inside its own.
        assertEquals(0, layout.columnOf[0])
        assertEquals(1, layout.columnOf[1])
        assertEquals(6, layout.columnOf[2])
    }

    @Test
    fun mixedDirectionClusterIsCountedOnce() {
        // A grapheme cluster holding both directions belongs to one run;
        // counting it in both overran the row and crashed at its end.
        val cells = listOf(
            VtBidi.CellInput(cp = 'a'.code, cluster = "a\u05D0", span = 1, barrier = false, look = 0),
            VtBidi.CellInput(cp = 0x05D0, cluster = null, span = 1, barrier = false, look = 0),
        )
        val layout = VtBidi.layout(cells)!!
        assertEquals(listOf(0, 1), layout.visualCells.sorted())
        for (cell in 0 until 2) {
            assertEquals(cell, layout.visualCells[layout.columnOf[cell]])
        }
    }

    @Test
    fun wideCellInTheLastColumnDoesNotOverrun() {
        val cells = listOf(
            VtBidi.CellInput(cp = 0x0628, cluster = null, span = 1, barrier = false, look = 0),
            VtBidi.CellInput(cp = 0x4E2D, cluster = null, span = 2, barrier = false, look = 0),
        )
        val layout = VtBidi.layout(cells)!!
        assertEquals(listOf(0, 1), layout.visualCells.sorted())
    }

    @Test
    fun arabicSentenceAtAPromptReadsRightToLeft() {
        // The prompt is structure; the Arabic sentence after it is a
        // right-to-left paragraph in its own columns, so Egypt sits
        // between the Arabic words, not at the far right.
        assertEquals("\$ Egypt ىف الها", visual("\$ اهلا فى Egypt"))
        assertEquals(
            "user@host:~\$ مويلا Egypt ىف الها",
            visual("user@host:~\$ اهلا فى Egypt اليوم"),
        )
        assertEquals("echo مويلا Egypt ىف الها", visual("echo اهلا فى Egypt اليوم"))
        // Mostly Latin after the prompt keeps the left-to-right frame.
        assertEquals("\$ ابحرم README", visual("\$ مرحبا README"))
    }

    @Test
    fun tabSeparatesColumns() {
        assertEquals("ابحرم\tملاع", visual("مرحبا\tعالم"))
    }

    @Test
    fun forcedModesAndOptOut() {
        assertNull(layout("مرحبا عالم", mode = VtBidi.Mode.OFF))
        // Forced LTR keeps segment order; forced RTL reorders a Latin-led line.
        val ltr = layout("اهلا فى Egypt", mode = VtBidi.Mode.FORCE_LTR)
        assertTrue(ltr!!.columnOf[8] > ltr.columnOf[0]) // Egypt after the Arabic segment
        val rtl = layout("hello مرحبا", mode = VtBidi.Mode.FORCE_RTL)
        assertTrue(rtl!!.columnOf[0] > rtl.columnOf[6])
    }

    @Test
    fun emojiAndHebrewAreSlotsInsideAnArabicRun() {
        // The emoji interrupts the phrase: cursive, slot, cursive, and the
        // slot keeps exactly its own column.
        val layout = layout("مرحبا\uD83D\uDE00عالم", cols = 20)!!
        val run = layout.runs.first { it.rtl }
        val pieces = VtBidi.words(run, layout)
        assertEquals(listOf(true, false, true), pieces.map { it.cursive })
        assertEquals(1, pieces[1].ownRightCol - pieces[1].ownLeftCol)
        assertEquals(
            "\uD83D\uDE00",
            run.text.substring(pieces[1].charStart, pieces[1].charEnd),
        )
        // Hebrew between Arabic words is a slot piece, snapped per cell,
        // while the Arabic either side stays cursive.
        val hebrew = layout("مرحبا שלום عالم", cols = 30)!!
        val hebrewPieces = VtBidi.words(hebrew.runs.first { it.rtl }, hebrew)
        assertEquals(listOf(true, false, true), hebrewPieces.map { it.cursive })
        assertEquals(
            "שלום",
            hebrew.runs.first { it.rtl }.text
                .substring(hebrewPieces[1].charStart, hebrewPieces[1].charEnd),
        )
        // A wide character resolves to its own run and is snapped there;
        // inside an RTL run a span-2 cell is a slot whatever its script.
        val wide = layout("مرحبا中عالم", cols = 20)!!
        assertTrue(wide.runs.any { !it.rtl && it.text.contains("中") })
        // Greek resolves to its own left-to-right run, snapped by the renderer.
        val greek = layout("مرحبا αβγ عالم", cols = 30)!!
        assertTrue(greek.runs.any { !it.rtl && it.text.contains("αβγ") })
    }

    @Test
    fun slotAtRunEdgesAndClosingPunctuation() {
        // Emoji opening and closing the sentence: slot pieces at both ends.
        val layout = layout("\uD83D\uDE00 مرحبا \uD83D\uDE00", cols = 20)!!
        val pieces = VtBidi.words(layout.runs.first { it.rtl }, layout)
        assertEquals(listOf(false, true, false), pieces.map { it.cursive })
        // Punctuation after a blank still joins the cursive word it closes.
        val punct = layout("مرحبا . عالم", cols = 20)!!
        val punctPieces = VtBidi.words(punct.runs.first { it.rtl }, punct)
        assertEquals(2, punctPieces.size)
        assertTrue(punctPieces.all { it.cursive })
    }

    @Test
    fun copyUnshapesEveryPresentationForm() {
        assertEquals("الله", VtBidi.unshapeForCopy("\uFDF2"))
        assertEquals("لا", VtBidi.unshapeForCopy("\uFEFB"))
        assertEquals("لآ", VtBidi.unshapeForCopy("\uFEF5"))
        assertTrue(VtBidi.unshapeForCopy("\uFDFA").startsWith("صلى"))
        // Other compatibility characters copy as written.
        assertEquals("\uFB01 ①", VtBidi.unshapeForCopy("\uFB01 ①"))
        assertEquals("مرحبا README", VtBidi.unshapeForCopy("مرحبا README"))
    }

    @Test
    fun searchNeedleShapesLikeAnEditor() {
        // سلام: seen initial, lam-alef final, meem isolated.
        assertEquals("\uFEB3\uFEFC\uFEE1", VtBidi.shapeForSearch("سلام"))
        // مرحبا: meem initial, reh final, hah initial, beh medial, alef final.
        assertEquals(
            "\uFEE3\uFEAE\uFEA3\uFE92\uFE8E", VtBidi.shapeForSearch("مرحبا"),
        )
        // Lam-alef folds to one ligature cell, final after a joining letter.
        assertEquals("\uFEFB", VtBidi.shapeForSearch("لا"))
        assertEquals("\uFE91\uFEFC", VtBidi.shapeForSearch("بلا"))
        assertEquals("\uFE8D\uFEDF\uFEE0\uFEEA", VtBidi.shapeForSearch("الله"))
        // Non-Arabic and marks pass through; shaping then unshaping is identity.
        assertEquals("abc 123", VtBidi.shapeForSearch("abc 123"))
        for (word in listOf("سلام", "مرحبا بالعالم", "بلا", "بً", "كتابٌ جديد")) {
            assertEquals(word, VtBidi.unshapeForCopy(VtBidi.shapeForSearch(word)))
        }
        assertTrue(VtBidi.hasPresentationForms("\uFEB3\uFEE0"))
        assertFalse(VtBidi.hasPresentationForms("سلام"))
    }

    @Test
    fun randomRowsKeepLayoutAndPieceInvariants() {
        // Deterministic fuzz over mixed scripts, emoji, wide cells and blanks:
        // the visual map stays a permutation and pieces partition the run's
        // inked chars in order, inside the columns the run owns.
        val random = kotlin.random.Random(20261213)
        val alphabet = intArrayOf(
            0x0627, 0x0628, 0x0633, 0x0644, 0x0645, 0x05D0, 0x05E9, 0x03B1,
            0x0436, 0x0061, 0x0031, 0x002E, 0x0020, 0x1F600, 0x4E2D, 0x2191,
        )
        repeat(2000) {
            val cols = random.nextInt(1, 40)
            val cells = ArrayList<VtBidi.CellInput>()
            while (cells.size < cols) {
                val cp = alphabet[random.nextInt(alphabet.size)]
                val wide = (cp == 0x1F600 || cp == 0x4E2D) && cells.size + 1 < cols
                cells += VtBidi.CellInput(
                    cp = cp, cluster = null, span = if (wide) 2 else 1,
                    barrier = false, look = 0,
                )
                if (wide) {
                    cells += VtBidi.CellInput(
                        cp = 0, cluster = null, span = 0, barrier = false, look = 0,
                    )
                }
            }
            val layout = VtBidi.layout(cells) ?: return@repeat
            assertEquals((0 until cols).toList(), layout.visualCells.sorted())
            for (cell in 0 until cols) {
                assertEquals(cell, layout.visualCells[layout.columnOf[cell]])
            }
            for (run in layout.runs) {
                assertTrue(run.visualCol >= 0)
                assertTrue(run.visualCol + run.columns <= cols)
                if (!run.rtl) continue
                var lastEnd = 0
                for (piece in VtBidi.words(run, layout)) {
                    assertTrue(piece.charStart >= lastEnd)
                    assertTrue(piece.charEnd > piece.charStart)
                    assertTrue(piece.charEnd <= run.text.length)
                    assertTrue(piece.ownLeftCol >= run.visualCol)
                    assertTrue(piece.ownRightCol <= run.visualCol + run.columns)
                    assertTrue(piece.ownRightCol > piece.ownLeftCol)
                    lastEnd = piece.charEnd
                }
            }
        }
    }
}
