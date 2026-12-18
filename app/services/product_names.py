"""
Product names found by the monthly product sync (app/services/product_sync.py):
which ones are junk, and when two names are the same product.

match_key() is the one near-duplicate rule: case, spacing, punctuation
around words, "(...)" parts, trademark signs and the vendor's own name in
front are ignored, so "FortiOS" / "Fortios" / "Fortinet FortiOS",
"Veeam ONE" / "ONE" and "Cloud Native AOS (CN-AOS)" / "Cloud Native AOS"
match. A vendor name that is the whole product name is kept
("Commvault" stays "commvault").

clean_name() tidies a name found in vendor data (spacing, a trailing
version or "and later"); is_junk() refuses what isn't a product name.
"""

import re

NAME_MAX = 120
WORDS_MAX = 10

# Words a vendor's products may start with besides the vendor's own name
# (lower case; "Aruba" products are HPE's, "Arista" isn't here on purpose).
VENDOR_ALIASES: dict[str, tuple[str, ...]] = {
    "hpe": ("hpe", "hp", "hewlett packard enterprise", "aruba"),
    "palo alto networks": ("palo alto networks", "palo alto", "paloalto"),
    "trend micro": ("trend micro", "trendmicro"),
    "vmware": ("vmware", "broadcom", "vmware by broadcom"),
    "ruckus": ("ruckus", "commscope"),
    "manageengine": ("manageengine", "zoho manageengine", "zoho"),
    "microsoft": ("microsoft",),
    "citrix": ("citrix", "cloud software group"),
}

# Whole names that are never a product.
GENERIC = frozenset({
    "all", "all products", "all versions", "any", "none", "n/a", "na", "not applicable",
    "other", "others", "product", "products", "software", "multiple", "multiple products",
    "various", "various products", "unknown", "see below", "see above", "tbd", "and",
    "or", "versions", "version", "affected", "affected products", "not affected",
    "under investigation", "fixed", "firmware", "hardware", "platform", "platforms",
    "server", "client", "agent", "appliance", "module", "component", "components",
    "prior to", "before", "up to", "through", "from", "earlier", "later", "and later",
})

# A chunk that's only a version / build / range: "5.2.x", "v1.2", "h5.3.x",
# "build 20240101", "prior to 3.0", "< 2.1", "2.8.2 and later". Leading
# qualifier words are removed first (_VERSION_WORDS), then the rest must
# be a single version token.
_VERSION_WORDS = re.compile(
    r"^(?:versions?|builds?|release|prior to|before|up to|through|from|all|[<>=≤≥]+)\s*",
    re.IGNORECASE,
)
_VERSION_TOKEN = re.compile(
    r"^[a-z]?\d[\w.\-*/]*(?:\s*\([^)]*\))?(?:\s+(?:and|or)\s+(?:later|earlier|above|below|before))?$",
    re.IGNORECASE,
)


# Where a trailing version starts: " 5.2.x", " version 3", " v12", " prior to 4".
_VERSION_TAIL = re.compile(
    r"\s+(?:(?:versions?|builds?|release|v(?=\d))\s*\d.*|"
    r"(?:prior to|before|up to|through|earlier than|older than|<=?|>=?)\s*.*|"
    r"[a-z]?\d+(?:\.(?:\d+|x))+\S*.*|"
    r"\((?:[^)]*\d[^)]*|all versions?|any versions?|all|versions?)\)\s*$)$",
    re.IGNORECASE,
)

# Text that reads as a sentence, not a name.
_SENTENCE = re.compile(
    r"[.!?:;]\s|[.!?]$|\b(?:is|are|was|were|has|have|may|could|would|should|allows?|"
    r"affects?|affected by|vulnerab\w*|fixed in|update to|upgrade|please|following|"
    r"customers should|users should|refer to|see (?:the|below|above)|https?)\b",
    re.IGNORECASE,
)

# Not one product: "All QNAP x86-based NAS models", "and 3 more".
_NOT_A_NAME = re.compile(r"^(?:all|any|every|some|most|each|and \d+ more)\b", re.IGNORECASE)

_TRADEMARKS = re.compile(r"[®™©]")


def squash(text: str) -> str:
    return " ".join(_TRADEMARKS.sub("", text or "").replace("\xa0", " ").split())


def clean_name(name: str) -> str:
    """A name from vendor data, tidied: spacing, trademark signs, a
    trailing version ("QuMagie 2.4.x" -> "QuMagie") and surrounding
    punctuation removed."""
    name = squash(name).strip(" ,;:-–*•·")
    previous = None
    while previous != name:
        previous = name
        name = _VERSION_TAIL.sub("", name).strip(" ,;:-–*•·")
    return name


def is_junk(name: str) -> bool:
    """Not a product name: empty, a version, a generic word, a sentence,
    no letters, or too long."""
    text = squash(name)
    if not text or len(text) > NAME_MAX or len(text.split()) > WORDS_MAX:
        return True
    if not re.search(r"[A-Za-z]", text) or len(re.sub(r"[^A-Za-z]", "", text)) < 2:
        return True
    if text.lower() in GENERIC:
        return True
    rest = text
    for _ in range(3):
        rest = _VERSION_WORDS.sub("", rest)
    if _VERSION_TOKEN.match(rest):
        return True
    if _SENTENCE.search(text) or _NOT_A_NAME.search(text):
        return True
    return False


def candidate(raw: str) -> str | None:
    """The cleaned name if raw names a product, else None (junk before
    or after cleaning: "prior to 3.0" is a version, not "prior to")."""
    name = clean_name(raw)
    if is_junk(raw) or is_junk(name):
        return None
    return name


def _prefixes(vendor: str) -> tuple[str, ...]:
    vendor_key = squash(vendor).lower()
    return tuple(sorted(
        set(VENDOR_ALIASES.get(vendor_key, ())) | {vendor_key},
        key=len,
        reverse=True,
    ))


def _words(text: str) -> str:
    """Lower case, without "(...)" (abbreviations, editions: "Cloud
    Native AOS (CN-AOS)" = "Cloud Native AOS"), punctuation between
    words as spaces, single spaces."""
    text = _TRADEMARKS.sub("", text or "").lower()
    text = re.sub(r"\([^)]*\)", " ", text)
    text = re.sub(r"[\s_/,;:()\[\]\"'`]+", " ", text)
    text = re.sub(r"(?<=\s)-|-(?=\s)", " ", text)
    return " ".join(text.split())


def match_key(vendor: str, name: str) -> str:
    """The key two names of one vendor's products share when they're the
    same product. Spaces are dropped last, so "Forti OS" = "FortiOS"."""
    words = _words(name)
    for prefix in _prefixes(vendor):
        prefix = _words(prefix)
        if prefix and words.startswith(prefix + " ") and len(words) > len(prefix) + 1:
            words = words[len(prefix) + 1:]
            break
    return words.replace(" ", "").replace("-", "")
