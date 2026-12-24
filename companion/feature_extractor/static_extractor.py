
from __future__ import annotations

import ipaddress
import math
import re
import socket
from collections import Counter
from functools import lru_cache
from urllib.parse import parse_qs, unquote, urljoin, urlparse

import requests
import tldextract
from bs4 import BeautifulSoup


# ============================================================
# CONFIGURATION
# ============================================================
MAX_REDIRECTS = 5
MAX_HTML_BYTES = 3 * 1024 * 1024
REQUEST_TIMEOUT = (5, 12)

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64) "
        "AppleWebKit/537.36 Chrome/120.0 Safari/537.36"
    )
}

SUSPICIOUS_WORDS = [
    "login", "verify", "verification", "account", "update",
    "secure", "signin", "banking", "password", "confirm",
    "authenticate", "wallet", "credential", "payment",
    "suspended", "limited", "unlock", "recover",
]

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at",
}

FREE_HOSTING_DOMAINS = {
    "000webhostapp.com", "wixsite.com", "weebly.com",
    "blogspot.com", "wordpress.com", "sites.google.com",
    "web.app", "firebaseapp.com", "netlify.app",
    "vercel.app", "pages.dev", "github.io",
}

KNOWN_TLDS = {
    "com", "org", "net", "edu", "gov", "mil", "int",
    "info", "biz", "name", "pro", "aero", "coop",
    "io", "ai", "app", "dev", "uk", "co", "us",
    "ca", "de", "fr", "jp", "cn", "in", "au",
    "ru", "br", "it", "es", "nl", "ch", "se",
    "no", "fi", "dk", "be", "at", "nz", "za",
    "xyz", "online", "site", "top", "club", "store",
    "tech", "cloud", "me", "tv", "ly", "gg",
}

HIGH_RISKY_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".pif",
    ".jse", ".vbs", ".vbe", ".wsf", ".hta",
    ".jar", ".msi", ".dll", ".ps1", ".sh",
}

WORD_RE = re.compile(r"[a-zA-Z0-9]+")

PATH_EXTENSION_RE = re.compile(
    r"(\.[a-zA-Z0-9]{1,10})$"
)

HIDDEN_SELECTORS = (
    '[hidden], [aria-hidden="true"], '
    '[style*="display:none"], [style*="visibility:hidden"]'
)

EVENT_ATTRIBUTES = {
    "onclick", "onload", "onerror", "onmouseover", "onfocus",
}

BASE64_RE = re.compile(
    r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}"
)

DATA_URI_RE = re.compile(
    r"data:[^,;]+;base64,", re.I
)

PASSWORD_RE = re.compile(
    r"^password$", re.I
)

META_REFRESH_RE = re.compile(
    r"^refresh$", re.I
)

JS_PATTERNS = {
    "js_atob_btoa_count": re.compile(
        r"\b(?:atob|btoa)\s*\(", re.I
    ),
    "js_hex_string_count": re.compile(
        r"\\x[0-9a-fA-F]{2}"
    ),
    "js_innerhtml_count": re.compile(
        r"\.innerHTML\b", re.I
    ),
    "js_websocket_count": re.compile(
        r"\bWebSocket\s*\(", re.I
    ),
    "js_worker_count": re.compile(
        r"\bnew\s+Worker\s*\(", re.I
    ),
    "js_wasm_count": re.compile(
        r"\bWebAssembly\b", re.I
    ),
    "js_timer_count": re.compile(
        r"\b(?:setTimeout|setInterval)\s*\(", re.I
    ),
    "js_vm_detection_strings": re.compile(
        r"\b(?:webdriver|phantom|selenium|headless)\b", re.I
    ),
    "js_service_worker_count": re.compile(
        r"\bserviceWorker\b", re.I
    ),
    "js_blob_object_url_count": re.compile(
        r"\b(?:Blob|createObjectURL)\s*\(", re.I
    ),
}

EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=()
)


# ============================================================
# EXACT 82-FEATURE SCHEMA
# ============================================================

EXPECTED_FEATURES = [
    "hostname_length",
    "path_length",
    "query_length",
    "fragment_length",
    "hostname_is_punycode",
    "has_username_password",
    "port_number",
    "num_dots",
    "num_hyphens",
    "num_underscores",
    "num_at",
    "num_question",
    "num_percent",
    "num_slashes",
    "num_digits",
    "digit_ratio",
    "num_letters",
    "num_url_parameters",
    "num_path_segments",
    "num_suspicious_words",
    "has_shortener_domain",
    "no_of_dollar",
    "no_of_semicolon",
    "no_of_space",
    "no_of_colon",
    "dots_path",
    "url_entropy",
    "total_words_url",
    "average_length_of_words",
    "longest_word_length",
    "shortest_word_length",
    "fake_tld",
    "url_has_high_risk_extension",
    "presence_of_free_hosting",
    "qty_scripts",
    "qty_iframes",
    "qty_hidden_iframes",
    "qty_hidden_elements",
    "qty_forms",
    "qty_password_inputs",
    "form_action_external",
    "qty_meta_refresh",
    "qty_onclick_onload",
    "qty_base64",
    "qty_data_uri",
    "dom_obfuscated_classnames",
    "hidden_text_ratio",
    "text_length",
    "urgency_score",
    "credential_request_score",
    "sensitive_keyword_density",
    "has_favicon_external",
    "link_out_ratio",
    "no_of_Images",
    "no_of_external_links",
    "no_of_null_links",
    "no_of_empty_links",
    "Risky_extensions_In_Html",
    "presence_of_shorten_url_html",
    "js_atob_btoa_count",
    "js_hex_string_count",
    "js_innerhtml_count",
    "js_websocket_count",
    "js_worker_count",
    "js_wasm_count",
    "js_timer_count",
    "js_vm_detection_strings",
    "js_service_worker_count",
    "js_blob_object_url_count",
    "domain_length",
    "subdomain_length",
    "suffix_length",
    "html_length",
    "qty_tags",
    "qty_div",
    "qty_span",
    "qty_style",
    "qty_objects",
    "qty_embeds",
    "qty_inputs",
    "qty_meta",
    "js_entropy",
]


# ============================================================
# EXCEPTIONS
# ============================================================

class FeatureExtractionError(RuntimeError):
    """Raised when URL or HTML feature extraction fails."""


# ============================================================
# PROCESS-LOCAL HTTP SESSION
# ============================================================

_WORKER_SESSION = None


def get_worker_session():
    """
    Mỗi process có HTTP Session riêng.
    Không chia sẻ Session giữa các process.
    """

    global _WORKER_SESSION

    if _WORKER_SESSION is None:

        session = requests.Session()
        session.trust_env = False
        session.headers.update(HEADERS)

        adapter = requests.adapters.HTTPAdapter(
            pool_connections=4,
            pool_maxsize=4,
            max_retries=0,
        )

        session.mount("http://", adapter)
        session.mount("https://", adapter)

        _WORKER_SESSION = session

    return _WORKER_SESSION


# ============================================================
# URL NORMALIZATION
# ============================================================

def normalize_url(url: str) -> str:

    if not isinstance(url, str) or not url.strip():
        raise FeatureExtractionError(
            "URL is empty or invalid."
        )

    url = url.strip()

    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url

    parsed = urlparse(url)

    if parsed.scheme.lower() not in {"http", "https"}:
        raise FeatureExtractionError(
            "Only HTTP and HTTPS URLs are supported."
        )

    if not parsed.hostname:
        raise FeatureExtractionError(
            "URL does not contain a valid hostname."
        )

    if parsed.username or parsed.password:
        raise FeatureExtractionError(
            "URLs containing username/password credentials "
            "are not fetched."
        )

    try:
        _ = parsed.port
    except ValueError as exc:
        raise FeatureExtractionError(
            "URL contains an invalid port."
        ) from exc

    if parsed.path == "/":
        url = parsed._replace(path="").geturl()

    return url


# ============================================================
# ENTROPY
# ============================================================

def calculate_entropy(text: str) -> float:

    if not text:
        return 0.0

    counts = Counter(text)
    total = len(text)

    return -sum(
        (count / total) * math.log2(count / total)
        for count in counts.values()
    )


# ============================================================
# DNS CACHE AND PUBLIC IP VALIDATION
# ============================================================

@lru_cache(maxsize=4096)
def resolve_public_host(hostname: str) -> tuple[str, ...]:

    try:

        addresses = socket.getaddrinfo(
            hostname,
            None,
            type=socket.SOCK_STREAM,
        )

    except socket.gaierror as exc:

        raise FeatureExtractionError(
            f"DNS resolution failed for {hostname}: {exc}"
        ) from exc

    if not addresses:
        raise FeatureExtractionError(
            "Hostname did not resolve."
        )

    public_addresses = set()

    for item in addresses:

        address = item[4][0].split("%")[0]

        try:
            ip = ipaddress.ip_address(address)
        except ValueError as exc:
            raise FeatureExtractionError(
                "Invalid IP address returned by DNS."
            ) from exc

        if not ip.is_global:
            raise FeatureExtractionError(
                f"Blocked non-public destination: {address}"
            )

        public_addresses.add(address)

    return tuple(sorted(public_addresses))


# ============================================================
# DOMAIN CACHE
# ============================================================

@lru_cache(maxsize=4096)
def get_domain_parts(hostname: str):

    return EXTRACTOR(
        (hostname or "").lower().strip(".")
    )


@lru_cache(maxsize=4096)
def get_registered_domain(hostname: str) -> str:

    ext = get_domain_parts(hostname)

    return ".".join(
        part
        for part in (ext.domain, ext.suffix)
        if part
    )


# ============================================================
# EXTERNAL URL
# ============================================================

def is_external_url(
    link: str,
    original_host: str,
) -> bool:

    try:

        parsed = urlparse(link)

        if not parsed.hostname:
            return False

        link_host = parsed.hostname.lower()
        original_host = original_host.lower()

        link_domain = get_registered_domain(
            link_host
        )

        original_domain = get_registered_domain(
            original_host
        )

        if not link_domain or not original_domain:

            return link_host != original_host

        return link_domain != original_domain

    except Exception:

        return False


# ============================================================
# SAFE HTML FETCHING
# ============================================================

def safe_fetch_html(
    url: str,
) -> tuple[bytes, str, list[str]]:

    session = get_worker_session()

    current_url = url
    redirect_history = []

    for redirect_number in range(MAX_REDIRECTS + 1):

        hostname = urlparse(
            current_url
        ).hostname

        if not hostname:

            raise FeatureExtractionError(
                "Invalid redirect hostname."
            )

        # Kiểm tra IP public trước mỗi request
        resolve_public_host(hostname)

        try:

            response = session.get(
                current_url,
                timeout=REQUEST_TIMEOUT,
                allow_redirects=False,
                stream=True,
                verify=True,
            )

        except requests.RequestException as exc:

            raise FeatureExtractionError(
                f"Website request failed: {exc}"
            ) from exc

        try:

            if response.status_code in {
                301, 302, 303, 307, 308
            }:

                location = response.headers.get(
                    "Location"
                )

                if not location:

                    raise FeatureExtractionError(
                        "Redirect response has no Location header."
                    )

                if redirect_number >= MAX_REDIRECTS:

                    raise FeatureExtractionError(
                        "Maximum redirect count exceeded."
                    )

                current_url = normalize_url(
                    urljoin(current_url, location)
                )

                redirect_history.append(
                    current_url
                )

                continue

            if response.status_code >= 400:

                raise FeatureExtractionError(
                    f"Website returned HTTP "
                    f"{response.status_code}."
                )

            content_type = response.headers.get(
                "Content-Type", ""
            ).lower()

            if content_type and not (
                "text/html" in content_type
                or "application/xhtml+xml" in content_type
            ):

                raise FeatureExtractionError(
                    f"Unsupported content type: {content_type}"
                )

            content_length = response.headers.get(
                "Content-Length"
            )

            if content_length:

                try:

                    if int(content_length) > MAX_HTML_BYTES:

                        raise FeatureExtractionError(
                            "HTML response exceeds size limit."
                        )

                except ValueError:
                    pass

            chunks = []
            total_size = 0

            for chunk in response.iter_content(
                chunk_size=65536
            ):

                if not chunk:
                    continue

                total_size += len(chunk)

                if total_size > MAX_HTML_BYTES:

                    raise FeatureExtractionError(
                        "HTML response exceeds size limit."
                    )

                chunks.append(chunk)

            html_bytes = b"".join(chunks)

            if not html_bytes:

                raise FeatureExtractionError(
                    "Website returned an empty response."
                )

            return (
                html_bytes,
                current_url,
                redirect_history,
            )

        finally:
            response.close()

    raise FeatureExtractionError(
        "Redirect processing failed."
    )


# ============================================================
# URL FEATURES
# ============================================================

def extract_url_features(
    url: str,
) -> dict[str, float]:

    parsed = urlparse(url)

    hostname = (
        parsed.hostname or ""
    ).lower()

    ext = get_domain_parts(hostname)

    decoded_url = unquote(url)
    lower_url = decoded_url.lower()

    words = WORD_RE.findall(decoded_url)
    word_lengths = [
        len(word) for word in words
    ]

    digit_count = sum(
        char.isdigit() for char in url
    )

    letter_count = sum(
        char.isalpha() for char in url
    )

    subdomain = ext.subdomain or ""
    domain = ext.domain or ""
    suffix = ext.suffix or ""

    path_extension = ""

    if parsed.path:

        match = PATH_EXTENSION_RE.search(
            parsed.path
        )

        if match:
            path_extension = match.group(1).lower()

    query_parameters = parse_qs(
        parsed.query,
        keep_blank_values=True,
    )

    suspicious_count = sum(
        lower_url.count(word)
        for word in SUSPICIOUS_WORDS
    )

    shortener = int(
        any(
            hostname == domain_name
            or hostname.endswith("." + domain_name)
            for domain_name in SHORTENER_DOMAINS
        )
    )

    free_hosting = int(
        any(
            hostname == domain_name
            or hostname.endswith("." + domain_name)
            for domain_name in FREE_HOSTING_DOMAINS
        )
    )

    try:
        port_number = parsed.port or 0
    except ValueError:
        port_number = 0

    return {
        "hostname_length": len(hostname),
        "path_length": len(parsed.path),
        "query_length": len(parsed.query),
        "fragment_length": len(parsed.fragment),
        "hostname_is_punycode": int(
            "xn--" in hostname
        ),
        "has_username_password": int(
            parsed.username is not None
            or parsed.password is not None
        ),
        "port_number": port_number,
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_underscores": url.count("_"),
        "num_at": url.count("@"),
        "num_question": url.count("?"),
        "num_percent": url.count("%"),
        "num_slashes": url.count("/"),
        "num_digits": digit_count,
        "digit_ratio": digit_count / max(len(url), 1),
        "num_letters": letter_count,
        "num_url_parameters": len(query_parameters),
        "num_path_segments": len([
            p for p in parsed.path.split("/") if p
        ]),
        "num_suspicious_words": suspicious_count,
        "has_shortener_domain": shortener,
        "no_of_dollar": url.count("$"),
        "no_of_semicolon": url.count(";"),
        "no_of_space": url.count(" "),
        "no_of_colon": url.count(":"),
        "dots_path": parsed.path.count("."),
        "url_entropy": calculate_entropy(url),
        "total_words_url": len(words),
        "average_length_of_words": (
            sum(word_lengths) / len(word_lengths)
            if word_lengths else 0.0
        ),
        "longest_word_length": max(
            word_lengths, default=0
        ),
        "shortest_word_length": min(
            word_lengths, default=0
        ),
        "fake_tld": int(
            bool(suffix)
            and suffix.split(".")[-1].lower()
            not in KNOWN_TLDS
        ),
        "url_has_high_risk_extension": int(
            path_extension in HIGH_RISKY_EXTENSIONS
        ),
        "presence_of_free_hosting": free_hosting,
        "domain_length": len(domain),
        "subdomain_length": len(subdomain),
        "suffix_length": len(suffix),
    }


# ============================================================
# HTML / DOM / JAVASCRIPT FEATURES
# ============================================================

def extract_html_features(
    html_bytes: bytes,
    page_url: str,
) -> dict[str, float]:

    try:

        html = html_bytes.decode(
            "utf-8",
            errors="replace",
        )

        soup = BeautifulSoup(
            html,
            "lxml",
        )

    except Exception as exc:

        raise FeatureExtractionError(
            f"HTML parsing failed: {exc}"
        ) from exc

    original_host = (
        urlparse(page_url).hostname or ""
    )

    all_nodes = soup.find_all(True)

    tag_counts = Counter(
        node.name for node in all_nodes
    )

    scripts = soup.find_all("script")
    iframes = soup.find_all("iframe")
    forms = soup.find_all("form")
    anchors = soup.find_all("a", href=True)

    hidden_elements = soup.select(
        HIDDEN_SELECTORS
    )

    hidden_iframes = [
        iframe
        for iframe in iframes
        if (
            iframe.has_attr("hidden")
            or iframe.get("aria-hidden") == "true"
        )
    ]

    js_parts = []

    for script in scripts:

        script_text = (
            script.string
            or script.get_text(" ", strip=False)
        )

        if script_text:
            js_parts.append(script_text)

    qty_onclick_onload = 0

    for node in all_nodes:

        if (
            node.has_attr("onclick")
            or node.has_attr("onload")
        ):

            qty_onclick_onload += 1

        for attribute in EVENT_ATTRIBUTES:

            value = node.get(attribute)

            if value:
                js_parts.append(str(value))

    js_text = "\n".join(js_parts)

    js_counts = {
        name: len(pattern.findall(js_text))
        for name, pattern in JS_PATTERNS.items()
    }

    qty_base64 = len(
        BASE64_RE.findall(html)
    )

    qty_data_uri = len(
        DATA_URI_RE.findall(html)
    )

    password_inputs = soup.find_all(
        "input",
        attrs={"type": PASSWORD_RE},
    )

    external_links = []
    null_links = []
    empty_links = []

    for anchor in anchors:

        href = anchor.get("href", "").strip()
        href_lower = href.lower()

        if not href:

            empty_links.append(anchor)
            continue

        if href_lower in {
            "#",
            "javascript:void(0)",
            "javascript:;",
        }:

            null_links.append(anchor)

        if is_external_url(
            href,
            original_host,
        ):

            external_links.append(anchor)

    form_action_external = 0

    for form in forms:

        action = form.get(
            "action", ""
        ).strip()

        if action and is_external_url(
            urljoin(page_url, action),
            original_host,
        ):

            form_action_external = 1
            break

    favicon_external = 0

    for link in soup.find_all(
        "link",
        href=True,
    ):

        rel = link.get("rel", [])

        rel_text = (
            " ".join(rel).lower()
            if isinstance(rel, list)
            else str(rel).lower()
        )

        if "icon" in rel_text and is_external_url(
            urljoin(page_url, link["href"]),
            original_host,
        ):

            favicon_external = 1
            break

    qty_meta_refresh = len(
        soup.find_all(
            "meta",
            attrs={"http-equiv": META_REFRESH_RE},
        )
    )

    hidden_text_length = sum(
        len(element.get_text(" ", strip=True))
        for element in hidden_elements
    )

    visible_soup = BeautifulSoup(
        html,
        "lxml",
    )

    for tag in visible_soup(
        ["script", "style", "noscript", "template"]
    ):

        tag.decompose()

    visible_text_raw = visible_soup.get_text(
        " ",
        strip=True,
    )

    text_length = len(visible_text_raw)

    hidden_text_ratio = (
        hidden_text_length
        / max(hidden_text_length + text_length, 1)
    )

    visible_text = visible_text_raw.lower()

    urgency_words = [
        "urgent", "immediately", "suspended", "limited",
        "expire", "expired", "verify now", "act now",
        "within 24 hours", "account locked",
    ]

    credential_words = [
        "password", "username", "login", "sign in",
        "credit card", "cvv", "bank account",
        "social security", "one-time password", "otp",
    ]

    sensitive_words = [
        "password", "bank", "credit card", "cvv",
        "ssn", "social security", "wallet",
        "private key", "seed phrase",
    ]

    urgency_score = sum(
        visible_text.count(word)
        for word in urgency_words
    )

    credential_request_score = sum(
        visible_text.count(word)
        for word in credential_words
    )

    sensitive_keyword_density = (
        sum(
            visible_text.count(word)
            for word in sensitive_words
        )
        / max(len(visible_text.split()), 1)
    )

    link_out_ratio = (
        len(external_links)
        / max(len(anchors), 1)
    )

    html_lower = html.lower()

    Risky_extensions_In_Html = sum(
        html_lower.count(extension)
        for extension in HIGH_RISKY_EXTENSIONS
    )

    presence_of_shorten_url_html = int(
        any(
            domain in html_lower
            for domain in SHORTENER_DOMAINS
        )
    )

    dom_obfuscated_classnames = 0

    for node in all_nodes:

        for class_name in node.get("class", []):

            if (
                len(class_name) >= 20
                or re.search(
                    r"[0-9]{4,}",
                    class_name,
                )
            ):

                dom_obfuscated_classnames += 1

    return {
        "qty_scripts": len(scripts),
        "qty_iframes": len(iframes),
        "qty_hidden_iframes": len(hidden_iframes),
        "qty_hidden_elements": len(hidden_elements),
        "qty_forms": len(forms),
        "qty_password_inputs": len(password_inputs),
        "form_action_external": form_action_external,
        "qty_meta_refresh": qty_meta_refresh,
        "qty_onclick_onload": qty_onclick_onload,
        "qty_base64": qty_base64,
        "qty_data_uri": qty_data_uri,
        "dom_obfuscated_classnames": dom_obfuscated_classnames,
        "hidden_text_ratio": hidden_text_ratio,
        "text_length": text_length,
        "urgency_score": urgency_score,
        "credential_request_score": credential_request_score,
        "sensitive_keyword_density": sensitive_keyword_density,
        "has_favicon_external": favicon_external,
        "link_out_ratio": link_out_ratio,
        "no_of_Images": tag_counts.get("img", 0),
        "no_of_external_links": len(external_links),
        "no_of_null_links": len(null_links),
        "no_of_empty_links": len(empty_links),
        "Risky_extensions_In_Html": Risky_extensions_In_Html,
        "presence_of_shorten_url_html": presence_of_shorten_url_html,
        "js_atob_btoa_count": js_counts["js_atob_btoa_count"],
        "js_hex_string_count": js_counts["js_hex_string_count"],
        "js_innerhtml_count": js_counts["js_innerhtml_count"],
        "js_websocket_count": js_counts["js_websocket_count"],
        "js_worker_count": js_counts["js_worker_count"],
        "js_wasm_count": js_counts["js_wasm_count"],
        "js_timer_count": js_counts["js_timer_count"],
        "js_vm_detection_strings": js_counts["js_vm_detection_strings"],
        "js_service_worker_count": js_counts["js_service_worker_count"],
        "js_blob_object_url_count": js_counts["js_blob_object_url_count"],
        "html_length": len(html),
        "qty_tags": len(all_nodes),
        "qty_div": tag_counts.get("div", 0),
        "qty_span": tag_counts.get("span", 0),
        "qty_style": tag_counts.get("style", 0),
        "qty_objects": tag_counts.get("object", 0),
        "qty_embeds": tag_counts.get("embed", 0),
        "qty_inputs": tag_counts.get("input", 0),
        "qty_meta": tag_counts.get("meta", 0),
        "js_entropy": calculate_entropy(js_text),
    }


# ============================================================
# SHARED EXTRACTION API
# ============================================================
def _extract_static_data(url: str) -> dict:
    """
    Extract and validate exactly 82 static features.
    """

    normalized_url = normalize_url(url)

    html_bytes, final_url, redirect_history = (
        safe_fetch_html(normalized_url)
    )

    features = {}

    features.update(
        extract_url_features(normalized_url)
    )

    features.update(
        extract_html_features(
            html_bytes,
            final_url,
        )
    )

    missing = [
        name for name in EXPECTED_FEATURES
        if name not in features
    ]

    unexpected = [
        name for name in features
        if name not in EXPECTED_FEATURES
    ]

    if missing or unexpected:
        raise FeatureExtractionError(
            "Feature schema mismatch. "
            f"Missing={missing}; unexpected={unexpected}"
        )

    ordered_features = {
        name: float(features[name])
        for name in EXPECTED_FEATURES
    }

    for name, value in ordered_features.items():
        if not math.isfinite(value):
            raise FeatureExtractionError(
                f"Feature {name} is not finite."
            )

    return {
        "features": ordered_features,
        "html_bytes": html_bytes,
        "original_url": normalized_url,
        "final_url": final_url,
        "redirect_history": redirect_history,
    }

def extract_static_analysis_data(
    url: str,
) -> dict:
    """
    Return 82 features plus HTML and URL metadata.
    """

    return _extract_static_data(url)


# ============================================================
# COMMAND LINE TEST
# ============================================================

if __name__ == "__main__":

    import argparse

    parser = argparse.ArgumentParser(
        description=(
            "Optimized static URL feature extractor "
            "with 82 features."
        )
    )

    parser.add_argument(
        "url",
        help="Website URL to analyze",
    )

    args = parser.parse_args()

    try:

        result = extract_static_analysis_data(
            args.url
        )

        features = result["features"]

        print(
            f"Extracted {len(features)} features successfully."
        )

        print(
            f"Final URL: {result['final_url']}"
        )

        print(
            f"HTML size: {len(result['html_bytes'])} bytes"
        )

        for index, (name, value) in enumerate(
            features.items(),
            start=1,
        ):

            print(
                f"{index:02d}. {name}: {value}"
            )

    except FeatureExtractionError as exc:

        raise SystemExit(
            f"Feature extraction failed: {exc}"
        )
