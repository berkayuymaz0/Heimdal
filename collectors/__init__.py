from .circl import CirclCollector
from .cvelist import CveListCollector
from .epss import EpssCollector
from .euvd import EuvdCollector
from .exploitdb import ExploitDbCollector
from .feeds import (BleepingComputerCollector, CertCcCollector, CiscoCollector, FortinetCollector,
                    HackerNewsCollector, JpcertCollector, PaloAltoCollector)
from .kev import KevCollector
from .metasploit import MetasploitCollector
from .msrc import MsrcCollector
from .nuclei import NucleiCollector
from .pocgithub import PocGithubCollector
from .poctrust import PocTrustCollector
from .vulncheck import VulnCheckKevCollector
from .zeroday_itw import ZeroDayItwCollector

# Sıra önemli: önce evidence kaynakları, sonra zenginleştirme, en son EPSS
ALL = [
    KevCollector(), EuvdCollector(), MsrcCollector(), VulnCheckKevCollector(),
    FortinetCollector(), CiscoCollector(), PaloAltoCollector(),
    ZeroDayItwCollector(), CertCcCollector(), JpcertCollector(),
    MetasploitCollector(), NucleiCollector(), ExploitDbCollector(), PocGithubCollector(),
    HackerNewsCollector(), BleepingComputerCollector(), CirclCollector(), PocTrustCollector(),
    CveListCollector(), EpssCollector(),
]
BY_NAME = {c.name: c for c in ALL}
