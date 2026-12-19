"""HTTP yardımcıları: oturum, GitHub token ve koşullu istek (ETag/Last-Modified).

Koşullu istek, 5 dakikalık taramada değişmeyen büyük dosyaların (Metasploit, Exploit-DB,
Nuclei) tekrar indirilmesini önler. GitHub API'de 304 yanıtları istek limitinden düşmez.
"""
import requests
from urllib3.util import Retry

UA = "heimdal-vuln-radar/0.2"

# Geçici hatalarda (bağlantı kopması, zaman aşımı, 5xx) birkaç kez yeniden denenir: 2, 4, 8 sn bekleme.
# 429 yok: GitHub limitini poctrust.RateLimited yönetiyor. Retry-After'a uyulmaz: saatlik bir bekleme
# tarama döngüsünü kilitlerdi; o kaynak bir sonraki periyotta yeniden denenir.
RETRY = Retry(total=3, connect=3, read=2, status=3, backoff_factor=2,
              status_forcelist=(500, 502, 503, 504), allowed_methods=frozenset({"GET", "HEAD"}),
              raise_on_status=False, respect_retry_after_header=False)

_session = requests.Session()
_session.headers["User-Agent"] = UA
_session.mount("https://", requests.adapters.HTTPAdapter(pool_connections=8, pool_maxsize=32, max_retries=RETRY))


class NotModified(Exception):
    """Kaynak son başarılı çalıştırmadan beri değişmedi."""


class ResponseTooLarge(Exception):
    """Yanıt boyut sınırını aştı: indirme kesildi (bellek taşmasını önler; tur hata sayılır)."""


# Yanıt boyutu üst sınırı (açılmış/gzip çözülmüş veri). Toplu listelerin en büyüğü (cvelist deltaLog, Trickest)
# ~30 MB; beklenmedik derecede büyük veya sonsuz bir yanıt Railway'de belleği doldurmasın.
DEFAULT_MAX_BYTES = 64 * 1024 * 1024
# Tek bir advisory, bülten sayfası veya CSAF belgesi için
ITEM_MAX_BYTES = 20 * 1024 * 1024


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


def get(url: str, headers: dict | None = None, max_bytes: int | None = DEFAULT_MAX_BYTES, **kw) -> requests.Response:
    kw.setdefault("timeout", 60)
    r = _session.get(url, headers=_headers(url, headers), stream=True, **kw)
    r.raise_for_status()
    return _read_limited(r, max_bytes)


def get_conditional(conn, url: str, pending: dict, headers: dict | None = None,
                    max_bytes: int | None = DEFAULT_MAX_BYTES, **kw) -> requests.Response:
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
    kw.setdefault("timeout", 60)
    r = _session.get(url, headers=h, stream=True, **kw)
    if r.status_code == 304:
        r.close()
        raise NotModified(url)
    r.raise_for_status()
    _read_limited(r, max_bytes)
    pending[url] = (r.headers.get("ETag"), r.headers.get("Last-Modified"))
    return r


def save_validators(conn, pending: dict) -> None:
    conn.executemany(
        "INSERT INTO http_cache(url, etag, last_modified) VALUES (?,?,?)"
        " ON CONFLICT(url) DO UPDATE SET etag=excluded.etag, last_modified=excluded.last_modified",
        [(u, e, lm) for u, (e, lm) in pending.items()],
    )
