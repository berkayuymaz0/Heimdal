"""İnternetten sömürülebilirlik etiketi: dışarıdaki bir IP, kurumun internete açık yüzeylerine (web, VPN, mail
gateway, API) doğrudan istek göndererek bu zafiyeti sömürebilir mi?

  open     🌐 İNTERNETTEN SÖMÜRÜLEBİLİR   ağ üzerinden, giriş gerektirmez, kimsenin tıklaması gerekmez
  account  🌐 İNTERNETTEN · HESAP GEREKİR  aynısı ama sıradan bir kullanıcı hesabı gerekir (ör. müşteri hesabı)

Sırayla:
1. Shadowserver honeypot kanıtı (internetten gerçek sömürü girişimi gözlenmiş) -> open (vektörden güçlü gözlem).
2. CVSS vektörü varsa karar odur: AV:N + UI:N + PR:N -> open, PR:L -> account; iç ağ (AV:A/L/P), phishing
   (UI:R, v4'te UI:P/A) ve yüksek yetki (PR:H) etiket almaz. v2 vektörlerinde PR yerine Au (N/S) kullanılır.
3. Vektör yok ve CISA SSVC "Automatable: yes" -> open.

Aynı kural EXPOSURE_SQL'de SQL olarak tekrar edilir (liste ve filtre); test ikisinin aynı sonucu verdiğini doğrular.
"""

OPEN, ACCOUNT = "open", "account"
LABEL = {OPEN: "İNTERNETTEN SÖMÜRÜLEBİLİR", ACCOUNT: "İNTERNETTEN · HESAP GEREKİR"}
SHORT = {OPEN: "🌐", ACCOUNT: "🌐🔑"}

R_HONEYPOT = "Shadowserver honeypot'larında internetten sömürü girişimi gözlendi"
R_OPEN = "ağ üzerinden · giriş gerektirmez · kullanıcı etkileşimi yok"
R_ACCOUNT = "ağ üzerinden · sıradan bir kullanıcı hesabı yeterli · kullanıcı etkileşimi yok"
R_SSVC = "CISA SSVC: uzaktan otomatik sömürülebilir (CVSS vektörü yok)"

_V2_AU = {"N": "N", "S": "L", "M": "H"}   # v2 Authentication -> v3 Privileges Required karşılığı


def metrics(vector: str | None) -> dict[str, str]:
    """'CVSS:3.1/AV:N/AC:L/PR:N/…' -> {'AV': 'N', 'AC': 'L', 'PR': 'N', …}"""
    out = {}
    for part in (vector or "").split("/"):
        k, sep, v = part.partition(":")
        if sep and k != "CVSS":
            out[k] = v
    return out


def classify(vector: str | None, ssvc_automatable: str | None = None,
             honeypot: bool = False) -> tuple[str | None, str | None]:
    """(etiket, neden): etiket 'open' | 'account' | None."""
    if honeypot:
        return OPEN, R_HONEYPOT
    if vector and vector.strip():
        m = metrics(vector)
        if m.get("AV") != "N" or m.get("UI", "N") != "N":   # v2'de UI yok: etkileşim gerekmez sayılır
            return None, None
        pr = m["PR"] if "PR" in m else _V2_AU.get(m.get("Au", ""))
        if pr == "N":
            return OPEN, R_OPEN
        if pr == "L":
            return ACCOUNT, R_ACCOUNT
        return None, None
    if (ssvc_automatable or "").lower() == "yes":
        return OPEN, R_SSVC
    return None, None


# SQL karşılığı (vulns tablosu 'v' takma adıyla). LIKE büyük/küçük harf duyarsız olduğu için v4'ün ek alanı
# 'AU:N', v2'nin 'Au:N'siyle karışmasın diye Au'ya yalnızca vektörde PR yokken bakılır.
_X = "('/' || v.cvss_vector || '/')"
EXPOSURE_SQL = f"""(CASE
    WHEN EXISTS (SELECT 1 FROM evidence hx WHERE hx.cve_id = v.cve_id AND hx.source = 'shadowserver') THEN 'open'
    WHEN v.cvss_vector IS NOT NULL AND TRIM(v.cvss_vector) != '' THEN
        CASE WHEN {_X} LIKE '%/AV:N/%' AND ({_X} LIKE '%/UI:N/%' OR {_X} NOT LIKE '%/UI:%') THEN
            CASE WHEN {_X} LIKE '%/PR:N/%' OR ({_X} NOT LIKE '%/PR:%' AND {_X} LIKE '%/Au:N/%') THEN 'open'
                 WHEN {_X} LIKE '%/PR:L/%' OR ({_X} NOT LIKE '%/PR:%' AND {_X} LIKE '%/Au:S/%') THEN 'account'
            END
        END
    WHEN LOWER(v.ssvc_automatable) = 'yes' THEN 'open'
END)"""


def for_cve(conn, cve: str) -> tuple[str | None, str | None]:
    """Veritabanındaki kayıt için (etiket, neden)."""
    r = conn.execute("SELECT cvss_vector, ssvc_automatable,"
                     " EXISTS (SELECT 1 FROM evidence WHERE cve_id = ? AND source = 'shadowserver') FROM vulns"
                     " WHERE cve_id = ?", (cve, cve)).fetchone()
    if not r:
        return None, None
    return classify(r[0], r[1], bool(r[2]))
