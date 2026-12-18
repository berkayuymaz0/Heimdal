"""Sınıflandırıcı regresyon kümesi: gerçek bülten, CERT ve haber metinlerinden alınmış cümleler.

Yeni bir sömürü kalıbı eklendiğinde ("No exploitation has been reported" hatası gibi) yan etkiler burada yakalanır.
Yeni kaynak eklenirken o kaynağın gerçek olumlu ve olumsuz cümleleri fixtures/classifier_corpus.json'a eklenmeli.
"""
import json
from pathlib import Path

import pytest

from core.textclass import classify

CORPUS = json.loads((Path(__file__).parent / "fixtures" / "classifier_corpus.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", CORPUS, ids=[f"{c['source']}-{i}" for i, c in enumerate(CORPUS)])
def test_real_sentence(case):
    assert classify(case["text"])[0] == case["expected"], case["text"]


def test_corpus_covers_both_directions():
    kinds = {c["expected"] for c in CORPUS}
    assert {"active", "poc", None} <= kinds and len(CORPUS) >= 40
