"""The data-loss scanner analyses long replies in overlapping windows.

Memory stays bounded by the window, and no match may be lost at a window edge.
"""
import re

from mesh.semantic_waf import PresidioAnalyzer


CARD = "4111 1111 1111 1111"


def _covering(text, start, end):
    return [(o, c) for o, c in PresidioAnalyzer.windows(text) if o <= start and end <= o + len(c)]


def test_short_text_is_one_window():
    assert list(PresidioAnalyzer.windows("short text")) == [(0, "short text")]


def test_windows_cover_text_with_overlap_and_bounded_size():
    text = ("word " * 20_000)[:100_000]
    windows = list(PresidioAnalyzer.windows(text))
    assert windows[0][0] == 0 and windows[-1][0] + len(windows[-1][1]) == len(text)
    for (o1, c1), (o2, _c2) in zip(windows, windows[1:]):
        assert o2 < o1 + len(c1)                      # consecutive windows overlap
        assert o1 + len(c1) - o2 >= PresidioAnalyzer.OVERLAP_CHARS
    assert max(len(c) for _, c in windows) <= PresidioAnalyzer.CHUNK_CHARS
    assert all(text[o:o + len(c)] == c for o, c in windows)


def test_every_entity_lies_wholly_inside_some_window_wherever_it_falls():
    filler = "The order was shipped and the invoice is attached. "
    for shift in range(0, 600, 7):
        text = filler * 200
        position = PresidioAnalyzer.CHUNK_CHARS - shift
        text = text[:position] + CARD + text[position:]
        assert _covering(text, position, position + len(CARD)), shift


def test_find_maps_window_offsets_and_drops_duplicates(monkeypatch):
    class Result:
        def __init__(self, kind, start, end):
            self.entity_type, self.start, self.end = kind, start, end

    class Engine:
        def analyze(self, text, entities, language):
            return [Result("CREDIT_CARD", m.start(), m.end()) for m in re.finditer(re.escape(CARD), text)]

    monkeypatch.setattr(PresidioAnalyzer, "_get", lambda self: Engine())
    filler = "x " * 5_000
    text = filler + CARD + " " + filler + CARD
    spans = PresidioAnalyzer().find(text)
    found = [(s.start, s.end) for s in spans]
    expected = [(m.start(), m.end()) for m in re.finditer(re.escape(CARD), text)]
    assert found == expected                           # absolute offsets, each once
