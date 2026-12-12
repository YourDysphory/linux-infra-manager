"""Тесты чистых помощников TUI (без curses)."""
from __future__ import annotations

import unittest

from ui.widgets import footer_segments, progress_text, window_offset, wrap_text


class WrapTextTest(unittest.TestCase):
    def test_breaks_by_words(self):
        # «один» 4 символа: «один два» = 8 > 7, а «два три» = 7 помещается
        self.assertEqual(wrap_text("один два три", 7), ["один", "два три"])

    def test_empty_text(self):
        self.assertEqual(wrap_text("", 10), [])

    def test_long_word_split(self):
        self.assertEqual(wrap_text("abcdefgh", 4), ["abcd", "efgh"])

    def test_keeps_existing_lines(self):
        self.assertEqual(wrap_text("a\nb", 10), ["a", "b"])


class FooterSegmentsTest(unittest.TestCase):
    def test_two_hints(self):
        self.assertEqual(
            footer_segments("↑/↓ выбор  q выход"),
            [("↑/↓", "выбор"), ("q", "выход")],
        )

    def test_single_hint(self):
        self.assertEqual(footer_segments("q выход"), [("q", "выход")])

    def test_empty(self):
        self.assertEqual(footer_segments(""), [])


class WindowOffsetTest(unittest.TestCase):
    def test_short_list_never_scrolls(self):
        self.assertEqual(window_offset(3, body=10, total=5), 0)

    def test_index_below_window(self):
        self.assertEqual(window_offset(15, body=10, total=42), 6)

    def test_clamped_to_end(self):
        self.assertEqual(window_offset(41, body=10, total=42), 32)

    def test_goes_back_up(self):
        self.assertEqual(window_offset(2, body=10, total=42), 0)


class ProgressTextTest(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(progress_text(0, 10, 0), "")

    def test_fits_on_one_screen(self):
        self.assertEqual(progress_text(0, 10, 5), "5 строк")

    def test_partial(self):
        self.assertEqual(progress_text(0, 20, 95), "1–20/95 · 21%")

    def test_at_end(self):
        self.assertEqual(progress_text(80, 20, 95), "81–95/95 · 100%")


if __name__ == "__main__":
    unittest.main()
