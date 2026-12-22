from .circl import CirclCollector
from .cvelist import CveListCollector
from .cvemon import CvemonCollector
from .epss import EpssCollector
from .euvd import EuvdCollector
from .exploitdb import ExploitDbCollector
from .android import AndroidCollector
from .apple import AppleCollector
from .feeds import (BleepingComputerCollector, CertCcCollector, CertFrCollector, ChromeCollector, CiscoCollector,
                    CisaIcsCollector, FortinetCollector, HackerNewsCollector, HelpNetCollector, IvantiCollector,
                    JpcertCollector, PaloAltoCollector, SecurityWeekCollector, TheRecordCollector)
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

# Sıra önemli: önce evidence kaynakları, sonra zenginleştirme (yama durumu güncel seviyeye göre seçer), en son EPSS
ALL = [
    KevCollector(), EuvdCollector(), MsrcCollector(), VulnCheckKevCollector(),
    FortinetCollector(), CiscoCollector(), PaloAltoCollector(), IvantiCollector(),
    AppleCollector(), ChromeCollector(), AndroidCollector(),
    ZeroDayItwCollector(), CertCcCollector(), JpcertCollector(), CertFrCollector(), CisaIcsCollector(),
    Rapid7Collector(),
    MetasploitCollector(), NucleiCollector(), ExploitDbCollector(), PocGithubCollector(), TrickestCollector(),
    HackerNewsCollector(), BleepingComputerCollector(), SecurityWeekCollector(), TheRecordCollector(),
    HelpNetCollector(), CirclCollector(), YcombinatorCollector(), CvemonCollector(), PocTrustCollector(), ZdiCollector(),
    CveListCollector(), VulnrichmentCollector(), NvdCollector(), PatchStatusCollector(), EpssCollector(),
]
BY_NAME = {c.name: c for c in ALL}
