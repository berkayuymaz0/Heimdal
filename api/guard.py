"""Herkese açık sunucu için hız sınırı ve yanıt önbelleği (tek süreç, bellek içi)."""
import ipaddress
import re
import threading
import time
from collections import OrderedDict, deque

from fastapi import Request


_WITH_PORT = re.compile(r"(?:\[(?P<v6>[^\[\]]+)\]|(?P<v4>[0-9.]+))(?::[0-9]{1,5})?")


def _parse_address(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Adres; bazı vekillerin eklediği port ve köşeli ayraç atılır ("1.2.3.4:5678", "[2001:db8::1]:443"). Adres değilse None."""
    m = _WITH_PORT.fullmatch(value)
    try:
        if m and m["v6"]:
            return ipaddress.IPv6Address(m["v6"])
        return ipaddress.ip_address(m["v4"] if m else value)
    except ValueError:
        return None


def client_ip(request: Request, trust_proxy: bool) -> str:
    """Hız sınırı anahtarı. Yalnızca hız sınırı için kullanılır; yetki kararı vermez.

    Railway kenar sunucusu X-Real-IP'yi istemci adresiyle yazar (Railway'in önerisi). Yoksa
    X-Forwarded-For'un en sağdaki girdisi (son vekilin gördüğü adres), o da yoksa bağlantı adresi.
    Başlık yinelenmişse yine en sondaki geçerlidir: öncekiler istemcinin yazdığı olabilir. Adres olmayan bir değer anahtar
    olmaz, bağlantı adresi sayılır; yoksa her istekte başka bir şey uyduran sınıra takılmazdı.
    Yerelde (trust_proxy=False) başlıklar yok sayılır.
    """
    if trust_proxy:
        for name in ("x-real-ip", "x-forwarded-for"):
            value = ",".join(request.headers.getlist(name)).strip()
            if value:
                addr = _parse_address(value.rsplit(",", 1)[-1].strip())
                if addr:
                    return str(addr)
                break
    return request.client.host if request.client else "?"


def rate_key(ip: str) -> str:
    """Hız sınırının saydığı birim: IPv4 adresin kendisi, IPv6 /64 öneki. Bir aboneye en az bir /64 verilir; adres
    başına sayılsaydı her istekte adres değiştiren biri sınıra hiç takılmazdı."""
    addr = _parse_address(ip)
    if addr is None:
        return ip
    if addr.version == 4:
        return str(addr)
    if addr.ipv4_mapped:
        return str(addr.ipv4_mapped)
    return f"{ipaddress.IPv6Address(int(addr) >> 64 << 64)}/64"


class RateLimiter:
    """Kayan pencere: anahtar başına `window` saniyede en fazla `limit` istek. limit=0 kapalı."""

    def __init__(self, limit: int, window: int = 60, max_keys: int = 10000):
        self.limit, self.window, self.max_keys = limit, window, max_keys
        self._hits: dict[str, deque] = {}
        self._lock = threading.Lock()

    def hit(self, key: str, now: float | None = None) -> tuple[bool, int, int]:
        """(izin var mı, kalan, kaç saniye sonra tekrar denenebilir)."""
        now = time.monotonic() if now is None else now
        with self._lock:
            q = self._hits.get(key)
            if q is None:
                if len(self._hits) >= self.max_keys:
                    self._prune(now)
                q = self._hits[key] = deque()
            while q and q[0] <= now - self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False, 0, max(1, int(q[0] + self.window - now) + 1)
            q.append(now)
            return True, self.limit - len(q), 0

    def _prune(self, now: float) -> None:
        for k in [k for k, q in self._hits.items() if not q or q[-1] <= now - self.window]:
            del self._hits[k]
        while len(self._hits) >= self.max_keys:          # hepsi aktifse en eskiyi at
            del self._hits[next(iter(self._hits))]


class ResponseCache:
    """LRU + TTL; adet ve toplam bayt sınırlı. Anahtar tarama nesli içerdiği için tarama bitince eski yanıtlar
    kendiliğinden geçersizleşir; süresi dolanlar her yazmada atılır."""

    def __init__(self, ttl: float = 60, max_items: int = 500, max_bytes: int = 32 * 1024 * 1024,
                 max_item_bytes: int = 256 * 1024):
        self.ttl, self.max_items = ttl, max_items
        self.max_bytes, self.max_item_bytes = max_bytes, max_item_bytes
        self.size = 0                # saklanan yanıtların toplam baytı
        self._d: OrderedDict = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key, now: float | None = None):
        now = time.monotonic() if now is None else now
        with self._lock:
            v = self._d.get(key)
            if v is None:
                return None
            if v[0] < now:
                self._drop(key)
                return None
            self._d.move_to_end(key)
            return v[1]

    def put(self, key, body: bytes, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        with self._lock:
            for k in [k for k, (expires, _) in self._d.items() if expires < now]:
                self._drop(k)
            if key in self._d:
                self._drop(key)
            if len(body) > self.max_item_bytes:
                return
            self._d[key] = (now + self.ttl, body)
            self.size += len(body)
            while len(self._d) > self.max_items or self.size > self.max_bytes:
                self._drop(next(iter(self._d)))

    def _drop(self, key) -> None:
        self.size -= len(self._d.pop(key)[1])
