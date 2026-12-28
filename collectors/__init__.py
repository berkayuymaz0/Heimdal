from .circl import CirclCollector
from .circl_kev import CirclKevCollector
from .cvelist import CveListCollector
from .cvemon import CvemonCollector
from .epss import EpssCollector
from .euvd import EuvdCollector
from .exploitdb import ExploitDbCollector
from .android import AndroidCollector
from .apple import AppleCollector
from .feeds import (BleepingComputerCollector, CertCcCollector, CertFrCollector, ChromeCollector, CiscoCollector,
                    CisaIcsCollector, FortinetCollector, HackerNewsCollector, IvantiCollector,
                    JpcertCollector, PaloAltoCollector, SecurityWeekCollector)
from .kev import KevCollector
from .metasploit import MetasploitCollector
from .msrc import MsrcCollector
from .nuclei import NucleiCollector
from .nvd import NvdCollector
from .patchstatus import PatchStatusCollector
from .pocgithub import PocGithubCollector
from .poctrust import PocTrustCollector
from .rapid7 import Rapid7Collector
from .trickest import TrickestCollector
from .vulncheck import VulnCheckKevCollector
from .vulnrichment import VulnrichmentCollector
from .ycombinator import YcombinatorCollector
from .zdi import ZdiCollector
from .zeroday_itw import ZeroDayItwCollector

PatchStatusCollector.evidence_sources = ()      # yalnızca bağlam yazar

# Sıra önemli: önce evidence kaynakları; sonra yavaşlar (Collector.slow, bildirimler onlardan önce de gönderilir): PoC güven
# analizi, CVE kayıtları, SSVC arşivi ve NVD, ardından yama durumu (güncel seviyeye göre seçer); en son EPSS (o tur
# izlemeye giren her CVE'nin skorunu yazar)
ALL = [
    KevCollector(), EuvdCollector(), MsrcCollector(), VulnCheckKevCollector(), CirclKevCollector(),
    FortinetCollector(), CiscoCollector(), PaloAltoCollector(), IvantiCollector(),
    AppleCollector(), ChromeCollector(), AndroidCollector(),
    ZeroDayItwCollector(), CertCcCollector(), JpcertCollector(), CertFrCollector(), CisaIcsCollector(),
    Rapid7Collector(),
    MetasploitCollector(), NucleiCollector(), ExploitDbCollector(), PocGithubCollector(), TrickestCollector(),
    HackerNewsCollector(), BleepingComputerCollector(), SecurityWeekCollector(),
    CirclCollector(), YcombinatorCollector(), CvemonCollector(), ZdiCollector(),
    PocTrustCollector(), CveListCollector(), VulnrichmentCollector(), NvdCollector(), PatchStatusCollector(), EpssCollector(),
]
BY_NAME = {c.name: c for c in ALL}
