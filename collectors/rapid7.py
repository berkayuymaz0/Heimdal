"""Rapid7 Labs blogu (Emergent Threat Response ve araştırma yazıları).

Rapid7'nin **kendi gözlemi** ("Rapid7 MDR detected exploitation of CVE-…", "Rapid7 observed active exploitation")
yüksek güvenli aktif sömürü kanıtıdır. Başkasının bulgusunu aktaran cümleler ("Per Ivanti, exploitation…",
"Cisco confirmed active exploitation…") ve PoC ifadeleri düşük güvenli kalır; belirsiz cümleler sayılmaz.
"""
import re

from core.textclass import _around, classify, classify_per_cve, strip_html
from .base import CVE_RE, norm_cve
from .feeds import FeedCollector, news_claim

OWN = re.compile(
    r"\b(?:Rapid7(?:['’]s)?(?: (?:MDR|Managed Detection and Response|Incident Response|IR|Labs|Intelligence"
    r"|researchers?|SOC))?(?: teams?)?|(?:our|the) (?:MDR|IR|incident response|managed detection(?: and response)?|SOC)"
    r"(?: teams?)?|we)\s+(?:has |have |had |also )?(?:observed|detected|confirmed|identified|seen)\b", re.I)


def own_observation(sentence: str) -> tuple[str | None, str | None]:
    """Cümlede Rapid7'nin kendi sömürü gözlemi varsa ('active', cümle)."""
    m = OWN.search(sentence)
    if not m:
        return None, None
    kind, _ = classify(sentence[m.start():], hedge=True)
    return ("active", _around(sentence, m)) if kind == "active" else (None, None)


class Rapid7Collector(FeedCollector):
    name = "rapid7"
    label = "Rapid7 Labs"
    interval_minutes = 60
    feed_url = "https://www.rapid7.com/blog/tag/labs/rss/"
    records_denials = False      # araştırma kaynağı; "sömürü görmedik" vendor beyanı değildir

    def process(self, item):
        text = strip_html(item.get("description", ""))
        cves = {norm_cve(c) for c in CVE_RE.findall(f"{item.get('title', '')} {text}")}
        if not cves:
            self._skipped = True      # yalnızca bağlantı adresinde geçen CVE ("ilgili yazılar") yazının konusu değildir
            return set(), None, None, item.get("link", "")
        own = classify_per_cve(text, cves, fn=own_observation)
        other = classify_per_cve(text, cves, fn=news_claim)
        per = {}
        for c in cves:
            if own[c][0]:
                per[c] = (*own[c], "high")
            elif other[c][0]:
                per[c] = (*other[c], "low")
        return cves, per, None, item.get("link", "")
