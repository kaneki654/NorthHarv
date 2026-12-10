import asyncio
import aiohttp
import aiofiles
import re
import sys
import time
from datetime import datetime, timezone
from urllib.parse import urljoin
from dataclasses import dataclass, asdict, field
from itertools import product
from pathlib import Path
from typing import List, Optional
OUTPUT_FILE = "findings.csv"
VERBOSE_FILE = "verbose.log"
CONCURRENT_PASTE_SITES = 30
PASTE_FETCH_CONCURRENT = 60
PASTE_FETCH_CONCURRENT = 60  
REQUEST_TIMEOUT = 15 
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 ...",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) ...",
]
PROXIES = []
PASTE_SITES = [
    ("Pastebin", "https://pastebin.com/archive", "table.maintable a"),
    ("Ghostbin", "https://ghostbin.com/archive", "a.paste-link"),
    ("Dpaste", "https://dpaste.com/archive", "a.list-item-title"),
    ("TxT", "https://txt.fyi/archive", "a[href^='/']"),
    ("Rentry", "https://rentry.co/archive", "a[href^='/']"),
]
_PAN_RE = re.compile(
    r"(?<!\d)"
    r"(?:"
    r"\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}"
    r"|\d{4}[\s-]?\d{6}[\s-]?\d{5}"
    r"|\d{13,19}"
    r")"
    r"(?!\d)",
    re.ASCII,
)
_EXPIRY_LABEL_RE = re.compile(
    r"(?:exp(?:iry)?|expires?|valid\s*(?:thru|through|until)|good\s*(?:thru|through))"
    r"\s*[:=.\-]?\s*"
    r"(0[1-9]|1[0-2])\s*[/\-\s]\s*(\d{2}|\d{4})\b",
    re.IGNORECASE,
)
_CVV_LABEL_RE = re.compile(
    r"(?:cvv2?|cvc2?|csc|card\s*verification(?:\s*(?:value|code))?)"
    r"\s*[:=.\-]?\s*(\d{3,4})\b",
    re.IGNORECASE,
)
class CardFinding:
    card_network: str = "unknown"
    luhn_valid: bool = False
    masked_pan: str = ""
    bin_prefix: str = ""
    issuer: str = ""
    country: str = ""
    funding_type: str = "unknown"
    exp_date_found: bool = False
    exp_date_masked: str = ""
    cvv_found: bool = False
    cvv_masked: bool = ""
    length: int = 0
    source_url: str = ""
    snippet: str = ""
    timestamp_utc: str = ""
    def to_dict(self) -> dict:
        return asdict(self)
def _luhn(digits: str) -> bool:
    if not digits or not digits.isdigit() or len(digits) < 12:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = ord(ch) - 48
        if i & 1:
            n <<= 1
            if n  > 9:
                n -= 9
        total += n
    return total % 10 == 0
def _mask_pan(digits: str) -> str:
    n = len(digits)
    if n < 10:
        return "*" * n
    return digits[:6] + "*" * (n - 10) + digits[-4:]
_BIN_RANGES = [
    (400000, 499999, "Visa",             None,     None, ""),
    (510000, 559999, "Mastercard",       None,     None, ""),
    (222100, 272099, "Mastercard",       None,     None, ""),
    (340000, 349999, "American Express", "credit", None, ""),
    (370000, 379999, "American Express", "credit", None, ""),
    (352800, 358999, "JCB",              None,     None, ""),
    (300000, 305999, "Diners Club",      None,     None, ""),
    (309500, 309599, "Diners Club",      None,     None, ""),
    (360000, 369999, "Diners Club",      None,     None, ""),
    (380000, 389999, "Diners Club",      None,     None, ""),
    (620000, 629999, "UnionPay",         None,     None, ""),
    (601100, 601199, "Discover",         None,     None, ""),
    (622126, 622925, "Discover",         None,     None, ""),
    (644000, 649999, "Discover",         None,     None, ""),
    (650000, 659999, "Discover",         None,     None, ""),
    (500000, 509999, "Maestro",          None,     None, ""),
    (560000, 589999, "Maestro",          None,     None, ""),
    (639000, 639099, "Maestro",          None,     None, ""),
    (670000, 679999, "Maestro",          None,     None, ""),
    (220000, 220499, "Mir",              None,     "RU", ""),
    (600000, 609999, "RuPay",            None,     "IN", ""),
    (652100, 652299, "RuPay",            None,     "IN", ""),
]
_KNOWN_ISSUERS = {
    "414720": ("Chase",            "US", "credit"),
    "424631": ("Citi",             "US", "credit"),
    "480144": ("Bank of America",  "US", "credit"),
    "402400": ("Wells Fargo",      "US", "credit"),
    "378282": ("American Express", "US", "credit"),
    "411111": ("Visa Test",        "US", "credit"),
    "555555": ("Mastercard Test",  "US", "credit"),
}
def _lookup_bin(digits: str) -> dict:
    out = {"network": "Unknown", "funding": "unknown", "country": "", "issuer": ""}
    if len(digits) < 6:
        return out
    iin = int(digits[:6])
    known = _KNOWN_ISSUERS.get(digits[:6])
    if known:
        out["issuer"], out["country"], out["funding"] = known
    for lo, hi, network, funding, country, issuer in _BIN_RANGES:
        if lo <= iin <= hi:
            out["network"] = network
            if funding and out["funding"] == "unknown":
                out["funding"] = funding
            if country and not out["country"]:
                out["country"] = country
            if issuer and not out["issuer"]:
                out["issuer"] = issuer
            break
    return out
def _extract_expiry(ctx: str) -> Optional[str]:
    m = _EXPIRY_LABEL_RE.search(ctx)
    if not m:
        return None
    month = int(m.group(1))
    if not 1 <= month <= 12:
        return None
    return f"{month:02d}/**"
def _extract_cvv(ctx: str) -> Optional[str]:
    m = _CVV_LABEL_RE.search(ctx)
    if not m:
        return None
    return "*" * len(m.group(1))
def scan_banner(banner: str) -> List[CardFinding]:
    if not banner:
        return []
    text = banner if isinstance(banner, str) else banner.decode("latin-1", "ignore")
    now = datetime.now(timezone.utc).isoformat()
    seen = set()
    findings: List[CardFinding] = []
    for m in _PAN_RE.finditer(text):
        raw = m.group(0)
        digits = re.sub(r"\D", "", raw)
        n = len(digits)
        if n < 13 or n > 19:
            continue
        if not _luhn(digits):
            continue
        masked = _mask_pan(digits)
        if masked in seen:
            continue
        seen.add(masked)
        ctx = text[max(0, m.start() - 60):min(len(text), m.end() + 60)]
        exp = _extract_expiry(ctx)
        cvv = _extract_cvv(ctx)
        bin_info = _lookup_bin(digits)
        findings.append(CardFinding(
            card_network=bin_info["network"],
            luhn_valid=True,
            masked_pan=masked,
            bin_prefix=digits[:6],
            issuer=bin_info["issuer"],
            country=bin_info["country"],
            funding_type=bin_info["funding"],
            exp_date_found=exp is not None,
            exp_date_masked=exp or "",
            cvv_found=cvv is not None,
            cvv_masked=cvv or "",
            length=n,
            snippet=ctx.replace("\n", " ").strip(),
            timestamp_utc=now,
        ))
    return findings
def extract_real_candidates(text: str, source_url: str) -> list:
    candidates = []
    for match in _PAN_RE.finditer(text or ""):
        raw = match.group(0)
        digits = re.sub(r"\D", "", raw)
        n = len(digits)
        if n < 13 or n > 19:
            continue
        masked = _mask_pan(digits)
        candidates.append({
            "masked_pan": masked,
            "length": n,
            "raw_digits": digits,
            "source_url": source_url,
            "snippet": text[max(0, match.start() - 20):match.end() + 20].replace("\n", " "),
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        })
    return candidates
def log(msg: str):
    print(f"[{datetime.now().isoformat()}] {msg}", file=sys.stderr)
class PasteScraper:
    def __init__(self):
        self.session = None
        self.output_lock = asyncio.Lock()
    async def init_session(self):
        conn = aiohttp.TCPConnector(limit=PASTE_FETCH_CONCURRENT, ssl=False)
        timeout = aiohttp.ClientTimeout(total=REQUEST_TIMEOUT)
        self.session = aiohttp.ClientSession(connector=conn, timeout=timeout)
    async def close(self):
        if self.session:
            await self.session.close()
    async def fetch(self, url: str) -> str:
        if self.session is None:
            await self.init_session()
        headers = {"User-Agent": USER_AGENTS[0]}
        proxy = PROXIES[0] if PROXIES else None
        try:
            async with self.session.get(url, headers=headers, proxy=proxy) as resp:
                if resp.status == 200:
                    return await resp.text()
        except Exception:
            pass
        return ""
    async def scrape_site(self, name: str, archive_url: str, link_selector: str):
        log(f"[{name}] Fetching archive: {archive_url}")
        html = await self.fetch(archive_url)
        if not html:
            log(f"[{name}] empty archive page, skipping...")
            return
        try:
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(html, "lxml")
            raw_links = [a.get("href", "") for a in soup.select(link_selector)]
            paste_url = [urljoin(archive_url, l) for l in raw_links if l]
        except Exception as e:
            log(f"[{name}] Parse error: {e}")
            return
        log(f"[{name}] Found {len(paste_url)} paste links. Scanning..")
        tasks = [self.scan_paste(url) for url in paste_url[:500]]
        await asyncio.gather(*tasks)
    async def scan_paste(self, paste_url: str):
        text = await self.fetch(paste_url)
        if not text:
            return
        findings = extract_real_candidates(text, paste_url)
        if findings:
            await self.log_findings(findings)
    async def log_findings(self, findings: list):
        async with self.output_lock:
            async with aiofiles.open(OUTPUT_FILE, "a") as csv_out:
                for f in findings:
                    await csv_out.write(
                        f"{f['masked_pan']},{f['length']},"
                        f"{f['source_url']},{f['timestamp_utc']}\n"
                    )
            async with aiofiles.open(VERBOSE_FILE, "a") as verb_out:
                for f in findings:
                    await verb_out.write(
                        f"[{f['timestamp_utc']}] {f['masked_pan']} "
                        f"({f['length']} digits) from {f['source_url']}\n"
                        f"  Snippet: {f['snippet']}\n"
                    )
            for f in findings:
                print(f"PAN {f['masked_pan']},{f['source_url']}")
    async def run_forever(self):
        await self.init_session()
        try:
            while True:
                tasks = [self.scrape_site(*site) for site in PASTE_SITES]
                await asyncio.gather(tasks)
                log("Cycle complete wait 300s")
                await asyncio.sleep(300)
        finally:
            await self.close()