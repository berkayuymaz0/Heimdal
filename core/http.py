"""HTTP yardımcıları: oturum, GitHub token ve koşullu istek (ETag/Last-Modified).

Koşullu istek, 5 dakikalık taramada değişmeyen büyük dosyaların (Metasploit, Exploit-DB,
Nuclei) tekrar indirilmesini önler. GitHub API'de 304 yanıtları istek limitinden düşmez.

Her isteğin bir toplam süre sınırı vardır (deadline): requests'in `timeout`u yalnızca iki veri parçası arasındaki
sessizliği sınırlar, saniyede bir bayt gönderen sunucu taramayı saatlerce tutabilirdi.
"""
import socket
import threading
import time
from contextlib import contextmanager

import requests
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import ConnectTimeoutError
from urllib3.util import Retry

UA = "heimdal-vuln-radar/0.2"
DEFAULT_DEADLINE = 300          # bir isteğin toplam süresi (sn): 1 MB/s hatta 64 MB'lık en büyük yanıt ~65 sn sürer
# Bağlantı kurma (sn); çağıranın timeout'u yalnızca okumayı uzatır. Sunucunun her adresi için ayrı işler
CONNECT_TIMEOUT = 10
# Bağlantı bu kadar saniyedir kurulamıyorsa yeniden denenmez: paketlerin düşürüldüğü kesintide her kaynak dakikalarca
# bekler, tur 90 dakikayı aşar ve kesinti başarısız tur sayılamadan süreç yeniden başlardı
CONNECT_GIVE_UP = 40


class DeadlineExceeded(requests.Timeout):
    """İstek toplam süre sınırında bitmedi. Ağ hatasıdır: kaynaklar zaman aşımı gibi işler."""


class _Deadline:
    """Bir isteğin toplam süresi: bağlantı, yönlendirmeler, yeniden denemeler ve gövdenin okunması tek süreyi paylaşır.
    Süre dolunca o an kullanılan soket kapatılır; takılmış okuma başka türlü kesilemez."""

    def __init__(self, url: str, seconds: float):
        self.url, self.seconds = url, seconds
        self._end = time.monotonic() + seconds
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._timer = threading.Timer(seconds, self._cut)
        self._timer.daemon = True
        self._timer.start()

    @property
    def left(self) -> float:
        return self._end - time.monotonic()

    @property
    def passed(self) -> bool:
        return self.left <= 0

    @property
    def elapsed(self) -> float:
        return self.seconds - self.left

    def error(self) -> DeadlineExceeded:
        return DeadlineExceeded(f"{self.url}: istek {self.seconds:g} sn içinde bitmedi")

    def watch(self, sock) -> None:
        with self._lock:
            self._sock = sock
        if self.passed:         # zamanlayıcı bu soketi görmeden çalışmış olabilir
            self._cut()

    def unwatch(self) -> None:
        with self._lock:
            self._sock = None

    def _cut(self) -> None:
        with self._lock:
            if self._sock is not None:
                try:
                    # SSLSocket.shutdown değil: o, okuyan iş parçacığının kullandığı TLS nesnesini bırakır
                    socket.socket.shutdown(self._sock, socket.SHUT_RDWR)
                except OSError:
                    pass        # bağlantı zaten kapanmış

    def done(self) -> None:
        """İstek bitti."""
        self.unwatch()
        self._timer.cancel()


_current = threading.local()    # bu iş parçacığında süren isteğin süresi (bağlantı ve yeniden deneme katmanı için)


def _limit() -> _Deadline | None:
    return getattr(_current, "deadline", None)


class _Retry(Retry):
    """Yeniden denemeler isteğin kalan süresini aşmaz."""

    def increment(self, *args, **kw):
        if limit := _limit():
            if limit.passed:
                raise limit.error()
            if isinstance(kw.get("error"), ConnectTimeoutError) and limit.elapsed >= CONNECT_GIVE_UP:
                return Retry.increment(self.new(total=0), *args, **kw)      # hakkı bitmiş gibi: MaxRetryError
        return super().increment(*args, **kw)

    def get_backoff_time(self) -> float:
        wait = super().get_backoff_time()
        return max(0, min(wait, limit.left)) if (limit := _limit()) else wait


class _Watched:
    """Bağlantının soketini, havuza dönene kadar süren isteğin süresine bağlar."""

    watcher: _Deadline | None = None

    def connect(self):
        if limit := _limit():
            if limit.passed:
                raise limit.error()
            self.timeout = limit.left if self.timeout is None else min(self.timeout, limit.left)
        super().connect()

    def getresponse(self):
        if limit := _limit():
            self.watcher = limit
            limit.watch(self.sock)
        return super().getresponse()


class _WatchedHTTP(_Watched, HTTPConnection):
    pass


class _WatchedHTTPS(_Watched, HTTPSConnection):
    pass


class _Releasing:
    """Havuza dönen bağlantıyı başka bir istek kullanabilir: eski isteğin süresi artık onu kesemez. Yönlendirme, 5xx'ten
    sonraki yeniden deneme ve sonuna kadar okunan gövde de buradan geçer; o ana kadar (ör. 5xx gövdesi okunurken) süre işler."""

    def _put_conn(self, conn):
        if conn is not None and conn.watcher:
            conn.watcher.unwatch()
            conn.watcher = None
        super()._put_conn(conn)


class _HTTPPool(_Releasing, HTTPConnectionPool):
    ConnectionCls = _WatchedHTTP


class _HTTPSPool(_Releasing, HTTPSConnectionPool):
    ConnectionCls = _WatchedHTTPS


class _Adapter(requests.adapters.HTTPAdapter):
    def init_poolmanager(self, *args, **kw):
        super().init_poolmanager(*args, **kw)
        self.poolmanager.pool_classes_by_scheme = {"http": _HTTPPool, "https": _HTTPSPool}


# Geçici hatalarda (bağlantı kopması, zaman aşımı, 5xx) birkaç kez yeniden denenir: 2, 4, 8 sn bekleme. Denemeler
# isteğin toplam süresini paylaşır.
# 429 yok: GitHub limitini poctrust.RateLimited yönetiyor. Retry-After'a uyulmaz: saatlik bir bekleme
# tarama döngüsünü kilitlerdi; o kaynak bir sonraki periyotta yeniden denenir.
RETRY = _Retry(total=3, connect=3, read=2, status=3, backoff_factor=2,
               status_forcelist=(500, 502, 503, 504), allowed_methods=frozenset({"GET", "HEAD"}),
               raise_on_status=False, respect_retry_after_header=False)

_session = requests.Session()
_session.headers["User-Agent"] = UA
for _scheme in ("https://", "http://"):
    _session.mount(_scheme, _Adapter(pool_connections=8, pool_maxsize=32, max_retries=RETRY))


class NotModified(Exception):
    """Kaynak son başarılı çalıştırmadan beri değişmedi."""


class ResponseTooLarge(Exception):
    """Yanıt boyut sınırını aştı: indirme kesildi (bellek taşmasını önler; tur hata sayılır)."""


# Yanıt boyutu üst sınırı (açılmış/gzip çözülmüş veri). Toplu listelerin en büyüğü (cvelist deltaLog, Trickest)
# ~30 MB; beklenmedik derecede büyük veya sonsuz bir yanıt Railway'de belleği doldurmasın.
DEFAULT_MAX_BYTES = 64 * 1024 * 1024
# Tek bir advisory, bülten sayfası veya CSAF belgesi için
ITEM_MAX_BYTES = 20 * 1024 * 1024
ITEM_DEADLINE = 60                  # ve süresi (sn): bir kaynak onlarcasını art arda okur, hepsi takılsa tur saatlerce sürmesin
ERROR_MAX_BYTES = 1024 * 1024       # hata yanıtının gövdesi (yalnızca nedeni anlamak için okunur)


def _read_limited(r: requests.Response, max_bytes: int | None) -> requests.Response:
    """Gövdeyi en fazla max_bytes okuyup yanıta yerleştirir; .json()/.text/.content normal çalışır."""
    if not max_bytes:
        return r
    declared = r.headers.get("Content-Length")
    # Content-Length sıkıştırılmış boyuttur; yalnızca açıkça sınırı aşıyorsa erken kesilir
    if declared and declared.isdigit() and int(declared) > max_bytes:
        r.close()
        raise ResponseTooLarge(f"{r.url}: {int(declared)} bayt > {max_bytes} sınırı")
    buf = bytearray()
    for chunk in r.iter_content(1 << 16):
        buf += chunk
        if len(buf) > max_bytes:
            r.close()
            raise ResponseTooLarge(f"{r.url}: {max_bytes} bayt sınırı aşıldı")
    r._content = bytes(buf)
    r._content_consumed = True
    return r


def _headers(url: str, extra: dict | None) -> dict:
    h = dict(extra or {})
    if url.startswith("https://api.github.com/") and "Authorization" not in h:
        from core import settings  # döngüsel import olmasın diye burada
        token = settings.get("GITHUB_TOKEN")
        if token:
            h["Authorization"] = f"Bearer {token}"
    return h


class _TimedBody:
    """Çağıranın kendisinin okuduğu gövde (max_bytes=None): süre, akış kapatılana kadar işler."""

    def __init__(self, raw, limit: _Deadline):
        self._raw, self._limit = raw, limit

    def __getattr__(self, name):
        return getattr(self._raw, name)

    def read(self, *args, **kw):
        with _translated(self._limit):
            return self._raw.read(*args, **kw)

    def close(self):
        self._limit.done()
        self._raw.close()


@contextmanager
def _translated(limit: _Deadline):
    """Süre dolunca kesilen soketin hatası da, gövdenin erken bitmiş görünmesi de DeadlineExceeded olur."""
    try:
        yield
    except Exception as e:
        if limit.passed and not isinstance(e, ResponseTooLarge):
            raise limit.error() from e
        raise
    if limit.passed:
        raise limit.error()


def _open(url: str, headers: dict, deadline: float, kw: dict) -> tuple[requests.Response, _Deadline]:
    """Yanıtın başlıklarını alır; gövde okunmamıştır ve süre işlemeyi sürdürür. Çağıran limit.done() ile bitirir."""
    timeout = kw.get("timeout", 60)
    connect, read = timeout if isinstance(timeout, tuple) else (timeout, timeout)
    kw["timeout"] = min(connect or CONNECT_TIMEOUT, CONNECT_TIMEOUT), read
    limit = _current.deadline = _Deadline(url, deadline)
    try:
        with _translated(limit):
            return _session.get(url, headers=headers, stream=True, **kw), limit
    except BaseException:
        limit.done()
        raise
    finally:
        _current.deadline = None


def _read(r: requests.Response, limit: _Deadline, max_bytes: int | None) -> requests.Response:
    """Hata durumunu fırlatır, gövdeyi süre ve boyut sınırıyla okur."""
    if not r.ok:
        _read_error(r, limit)
        r.raise_for_status()
    if not max_bytes:
        r.raw = _TimedBody(r.raw, limit)
        return r
    try:
        with _translated(limit):
            return _read_limited(r, max_bytes)
    except BaseException:
        r.close()
        raise
    finally:
        limit.done()


def _read_error(r: requests.Response, limit: _Deadline) -> None:
    """Hata yanıtının gövdesi de süreyle okunur: çağıran nedenine bakabilir (r.text), okunamazsa boş kalır."""
    try:
        _read_limited(r, ERROR_MAX_BYTES)
    except Exception:
        r.close()
        r._content, r._content_consumed = b"", True
    finally:
        limit.done()


def get(url: str, headers: dict | None = None, max_bytes: int | None = DEFAULT_MAX_BYTES,
        deadline: float = DEFAULT_DEADLINE, **kw) -> requests.Response:
    """deadline: isteğin toplam süresi (sn); aşılırsa DeadlineExceeded. max_bytes=None: gövdeyi çağıran okur (r.raw),
    süre r.close() çağrılana kadar işler."""
    return _read(*_open(url, _headers(url, headers), deadline, kw), max_bytes)


def get_conditional(conn, url: str, pending: dict, headers: dict | None = None,
                    max_bytes: int | None = DEFAULT_MAX_BYTES, deadline: float = DEFAULT_DEADLINE,
                    **kw) -> requests.Response:
    """Kaydedilmiş ETag ile ister. 304 ise NotModified fırlatır.

    Yeni doğrulayıcılar `pending` sözlüğüne konur; collector başarılı biterse kaydedilir.
    Böylece işlenirken hata alan bir yanıt, sonraki taramada 304 yüzünden atlanmaz.
    """
    h = _headers(url, headers)
    row = conn.execute("SELECT etag, last_modified FROM http_cache WHERE url = ?", (url,)).fetchone()
    if row:
        if row["etag"]:
            h["If-None-Match"] = row["etag"]
        if row["last_modified"]:
            h["If-Modified-Since"] = row["last_modified"]
    r, limit = _open(url, h, deadline, kw)
    if r.status_code == 304:
        limit.done()
        r.close()
        raise NotModified(url)
    _read(r, limit, max_bytes)
    pending[url] = (r.headers.get("ETag"), r.headers.get("Last-Modified"))
    return r


def save_validators(conn, pending: dict) -> None:
    conn.executemany(
        "INSERT INTO http_cache(url, etag, last_modified) VALUES (?,?,?)"
        " ON CONFLICT(url) DO UPDATE SET etag=excluded.etag, last_modified=excluded.last_modified",
        [(u, e, lm) for u, (e, lm) in pending.items()],
    )
