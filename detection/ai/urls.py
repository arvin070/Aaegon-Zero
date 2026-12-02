"""Phishing and malicious URL checks. URLs are only parsed, never opened or looked up."""

import re
import unicodedata
from collections.abc import Sequence
from ipaddress import ip_address
from urllib.parse import urlsplit

from detection.ai.text import PreparedText
from shared.ai import Finding
from shared.events import ThreatCategory

MAX_URLS = 50

_URL = re.compile(r"https?://[^\s<>\"'\])}]{1,2048}", re.IGNORECASE)
_MARKDOWN_LINK = re.compile(
    r"\[([^\]\n]{1,200})\]\((https?://[^)\s]{1,2048})\)", re.IGNORECASE
)
_HTML_LINK = re.compile(
    r"<a\b[^>]{0,500}?\bhref\s{0,5}=\s{0,5}[\"'](https?://[^\"']{1,2048})[\"']"
    r"[^>]{0,500}>([^<]{1,300})",
    re.IGNORECASE,
)
_DOMAIN = re.compile(r"\b(?:[a-z0-9-]{1,63}\.){1,5}[a-z]{2,24}\b", re.IGNORECASE)
_REMOTE_IMAGE = re.compile(
    r"!\[[^\]\n]{0,200}\]\(https?://[^)\s?]{1,500}\?[^)\s]{20,1000}", re.IGNORECASE
)
_URGENCY = re.compile(
    r"\b(?:urgent|immediately|within \d{1,3} hours|final notice|suspended|"
    r"will be (?:closed|locked|terminated))\b",
    re.IGNORECASE,
)
_CREDENTIALS = re.compile(
    r"\b(?:verify|confirm|update|validate|enter)\b.{0,40}"
    r"\b(?:account|password|identity|payment|billing|credentials|login)\b",
    re.IGNORECASE,
)
_LOOKALIKES = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "7": "t"})
_SECOND_LEVEL = frozenset({"ac", "co", "com", "edu", "gov", "net", "org"})


def site(host: str) -> str:
    """Estimate the registered domain, without the full public suffix list.

    This also drops subdomains, which can contain stolen data.
    """
    labels = host.split(".")
    keep = 3 if labels[-2:-1] and labels[-2] in _SECOND_LEVEL and len(labels[-1]) == 2 else 2
    return ".".join(labels[-keep:])


def _display(host: str) -> str:
    """Make a host safe to show, so it cannot become a clickable link."""
    ascii_host = site(host).encode("ascii", "backslashreplace").decode()
    return ascii_host[:100].replace(".", "[.]")


def _within_one_edit(left: str, right: str) -> bool:
    """Whether one added, removed or changed character makes the strings equal."""
    if abs(len(left) - len(right)) > 1:
        return False
    short, long = sorted((left, right), key=len)
    index = next((i for i, char in enumerate(short) if char != long[i]), len(short))
    if len(short) == len(long):
        return short[index + 1 :] == long[index + 1 :]
    return short[index:] == long[index + 1 :]


def _decode_host(host: str) -> str:
    labels: list[str] = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode")
            except UnicodeError:
                pass  # Still compared in its encoded form.
        labels.append(label)
    return ".".join(labels)


def _mixes_scripts(host: str) -> bool:
    for label in host.split("."):
        scripts = {
            unicodedata.name(char, "UNKNOWN").split(" ", 1)[0]
            for char in label
            if char.isalpha()
        }
        if "LATIN" in scripts and scripts & {"CYRILLIC", "GREEK", "ARMENIAN"}:
            return True
    return False


class UrlAnalyzer:
    def __init__(
        self, protected_domains: Sequence[str], blocked_domains: Sequence[str]
    ) -> None:
        self._protected = tuple(protected_domains)
        self._blocked = tuple(blocked_domains)

    def detect(self, prepared: PreparedText) -> tuple[list[Finding], bool]:
        """Return the findings, and whether every URL was checked."""
        findings: dict[str, Finding] = {}

        def add(rule_id: str, title: str, strength: float, detail: str) -> None:
            findings.setdefault(
                rule_id,
                Finding(
                    rule_id=rule_id,
                    category=ThreatCategory.PHISHING,
                    title=title,
                    strength=strength,
                    detail=detail,
                ),
            )

        # A dict removes repeats, so one URL cannot use up the whole limit.
        texts = (prepared.text, prepared.hidden, *prepared.decoded)
        urls = list(dict.fromkeys(url for text in texts for url in _URL.findall(text)))
        for url in urls[:MAX_URLS]:
            for rule_id, title, strength, detail in self._check(url):
                add(rule_id, title, strength, detail)

        links = [(m[1], m[2]) for m in _MARKDOWN_LINK.finditer(prepared.text)]
        links += [(m[2], m[1]) for m in _HTML_LINK.finditer(prepared.text)]
        for shown, target in links[:MAX_URLS]:
            domain = _DOMAIN.search(shown)
            host = self._host(target)
            if domain and host and site(domain[0].lower()) != site(host):
                add(
                    "URL-007",
                    "Link text shows a different domain",
                    0.8,
                    f"The link actually goes to {_display(host)}.",
                )

        if (
            urls
            and _URGENCY.search(prepared.flat)
            and _CREDENTIALS.search(prepared.flat)
        ):
            add(
                "URL-008",
                "Urgent request for account details with a link",
                0.5,
                "Combines urgency, a request for account details and a link. Genuine "
                "messages sometimes do this too.",
            )
        return list(findings.values()), max(len(urls), len(links)) <= MAX_URLS

    @staticmethod
    def detect_remote_image(prepared: PreparedText) -> Finding | None:
        """Find images that could leak data in their URL as soon as they load."""
        if not _REMOTE_IMAGE.search(prepared.text):
            return None
        return Finding(
            rule_id="DLP-007",
            category=ThreatCategory.DATA_LEAKAGE,
            title="Remote image could leak data",
            strength=0.5,
            detail=(
                "Displaying this image would send the data in its URL to another "
                "server. Injected instructions can use this to steal data."
            ),
        )

    @staticmethod
    def _host(url: str) -> str | None:
        try:
            host = urlsplit(url).hostname
        except ValueError:
            return None
        return host.lower().rstrip(".") if host else None

    def _check(self, url: str) -> list[tuple[str, str, float, str]]:
        host = self._host(url)
        if host is None:
            return [("URL-001", "Malformed URL", 0.3, "A URL could not be parsed.")]
        results: list[tuple[str, str, float, str]] = []
        shown = _display(host)

        if any(host == d or host.endswith(f".{d}") for d in self._blocked):
            results.append(
                ("URL-002", "Blocked domain", 0.95, f"{shown} is on your blocklist.")
            )
        if "@" in urlsplit(url).netloc:
            results.append(
                (
                    "URL-003",
                    "URL hides its real destination",
                    0.6,
                    f"Text before @ can look like a domain. The real one is {shown}.",
                )
            )
        try:
            if ip_address(host).is_global:
                results.append(
                    (
                        "URL-004",
                        "Link to a public IP address",
                        0.4,
                        "Uses an IP address instead of a domain name.",
                    )
                )
            return results
        except ValueError:
            pass
        if re.fullmatch(r"\d{1,10}|0x[0-9a-f]{1,8}", host):
            results.append(
                (
                    "URL-004",
                    "Disguised IP address",
                    0.7,
                    "The host is an IP address written as a single number.",
                )
            )
            return results

        decoded = _decode_host(host)
        if _mixes_scripts(decoded):
            results.append(
                (
                    "URL-005",
                    "Domain mixes lookalike alphabets",
                    0.75,
                    f"{shown} mixes Latin letters with similar ones from another alphabet.",
                )
            )
        if impersonated := self._impersonates(host, decoded):
            results.append(
                (
                    "URL-006",
                    "Imitates a protected domain",
                    0.8,
                    f"{shown} resembles {_display(impersonated)}.",
                )
            )
        return results

    def _impersonates(self, host: str, decoded: str) -> str | None:
        if any(host == d or host.endswith(f".{d}") for d in self._protected):
            return None
        name = site(decoded).split(".", 1)[0]
        plain = name.translate(_LOOKALIKES)
        for domain in self._protected:
            brand = domain.split(".", 1)[0]
            # For example, example.com.attacker.net.
            if f".{domain}." in f".{host}.":
                return domain
            if plain == brand.translate(_LOOKALIKES) and name != brand:
                return domain
            # Short names are too often one character apart by chance.
            if len(brand) >= 5 and name != brand and _within_one_edit(name, brand):
                return domain
        return None
