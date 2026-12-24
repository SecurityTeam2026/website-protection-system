from __future__ import annotations

import ast
import json
import re
import socket
import ipaddress
import multiprocessing
import os
from concurrent.futures import ThreadPoolExecutor
import time
from collections import Counter

try:
    import lxml
    DEFAULT_HTML_PARSER = "lxml"
except ImportError:
    DEFAULT_HTML_PARSER = "html.parser"

from urllib.parse import urljoin, urlparse
import requests
from bs4 import BeautifulSoup


# ============================================================
# MODEL SCHEMA — DO NOT CHANGE ORDER
# ============================================================

DYNAMIC_FEATURE_NAMES = [
    "eval_intent",
    "function_ctor_intent",
    "timer_intent",
    "encoding_intent",
    "eval_calls",
    "function_ctor_calls",
    "indirect_eval_calls",
    "string_timer_calls",
    "dynamic_import_calls",
    "script_injection_calls",
    "base64_decode_calls",
    "hex_decode_intent",
    "string_fromcharcode_calls",
    "unescape_calls",
    "atob_calls",
    "btoa_calls",
    "charcode_obfuscation",
    "long_string_count",
    "encoded_string_ratio",
    "obfuscation_score",
    "xhr_calls",
    "websocket_calls",
    "sendbeacon_calls",
    "external_script_domains",
    "post_request_calls",
    "data_exfiltration_intent",
    "fingerprint_api_calls",
    "navigator_access_count",
    "screen_access_count",
    "document_access_count",
    "visibility_api_calls",
    "canvas_fingerprint_intent",
    "webgl_fingerprint_intent",
    "storage_access_count",
    "cookie_access_count",
    "browser_fingerprint_intent",
    "total_scripts_loaded",
    "external_script_count",
    "unique_api_count",
    "observation_count",
]

MODEL_FEATURE_COUNT = 40

MAX_HTML_SIZE = 3 * 1024 * 1024
MAX_SCRIPT_SIZE = 1 * 1024 * 1024
MAX_TOTAL_JS_SIZE = 6 * 1024 * 1024
MAX_SCRIPTS = 30
MAX_EXTERNAL_SCRIPTS = 15
MAX_REDIRECTS = 2

CONNECT_TIMEOUT = 5
READ_TIMEOUT = 12
JSDET_TIMEOUT = 10_000

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0.0.0 Safari/537.36"
)


# ============================================================
# PRE-COMPILED REGEX PATTERNS (Performance Optimization)
# ============================================================
RE_EVAL_CALL = re.compile(r"\beval\s*\(", re.IGNORECASE)
RE_EVAL_API = re.compile(r"(^|\.)(eval)$", re.IGNORECASE)
RE_FUNCTION_CALL = re.compile(r"\bFunction\s*\(", re.IGNORECASE)
RE_FUNCTION_API = re.compile(r"(^|\.)(function|function\.constructor|function_ctor)$", re.IGNORECASE)
RE_INDIRECT_EVAL = re.compile(r"\beval\s*\.\s*(call|apply|bind)\s*\(", re.IGNORECASE)
RE_TIMER_CALL = re.compile(r"\b(setTimeout|setInterval)\s*\(", re.IGNORECASE)
RE_TIMER_API = re.compile(r"(settimeout|setinterval)$", re.IGNORECASE)
RE_STRING_TIMER = re.compile(r"""(?:setTimeout|setInterval)\s*\(\s*['"`]""", re.IGNORECASE)
RE_DYNAMIC_IMPORT = re.compile(r"\bimport\s*\(", re.IGNORECASE)
RE_CREATE_ELEMENT_SCRIPT = re.compile(r"""createElement\s*\(\s*['"]script['"]\s*\)""", re.IGNORECASE)
RE_SRC_ATTR = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
RE_ATOB = re.compile(r"\batob\s*\(", re.IGNORECASE)
RE_ATOB_API = re.compile(r"(^|\.)atob$", re.IGNORECASE)
RE_BTOA = re.compile(r"\bbtoa\s*\(", re.IGNORECASE)
RE_BTOA_API = re.compile(r"(^|\.)btoa$", re.IGNORECASE)
RE_UNESCAPE = re.compile(r"\bunescape\s*\(", re.IGNORECASE)
RE_UNESCAPE_API = re.compile(r"(^|\.)unescape$", re.IGNORECASE)
RE_FROMCHARCODE = re.compile(r"\bString\s*\.\s*fromCharCode\s*\(", re.IGNORECASE)
RE_HEX_INTENT = re.compile(r"\\x[0-9a-f]{2}|\\u[0-9a-f]{4}", re.IGNORECASE)
RE_HEX_LITERAL = re.compile(r"\b0x[0-9a-f]+\b", re.IGNORECASE)
RE_LONG_STRING = re.compile(r"""(['"])(?:(?=(\\?))\2.)*?\1""", re.DOTALL)
RE_LITERAL_VALUES = re.compile(r"""(['"])(.*?)\1""", re.DOTALL)
RE_BASE64_LITERAL = re.compile(r"^[A-Za-z0-9+/]{20,}={0,2}$")
RE_POST_METHOD = re.compile(r"""['"]POST['"]""", re.IGNORECASE)
RE_FETCH_POST = re.compile(r"""fetch\s*\([^)]*['"]POST['"]""", re.IGNORECASE)
RE_SENSITIVE_TERMS = re.compile(
    r"password|passwd|token|authorization|cookie|session|"
    r"credit.?card|card.?number|email|phone|user.?info|credential",
    re.IGNORECASE
)
RE_VISIBILITY = re.compile(r"visibilitychange|document\.hidden", re.IGNORECASE)
RE_CANVAS_2D = re.compile(r"""getContext\s*\(\s*['"]2d['"]""", re.IGNORECASE)
RE_WEBGL = re.compile(r"""getContext\s*\(\s*['"]webgl2?['"]""", re.IGNORECASE)
RE_STORAGE = re.compile(r"\b(localStorage|sessionStorage)\b", re.IGNORECASE)


# ============================================================
# URL SAFETY
# ============================================================
def _validate_public_url(url: str) -> str:
    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are allowed")

    if not parsed.hostname:
        raise ValueError("URL has no hostname")

    if parsed.username or parsed.password:
        raise ValueError("URLs containing credentials are not allowed")

    try:
        addresses = socket.getaddrinfo(
            parsed.hostname,
            parsed.port or (443 if parsed.scheme == "https" else 80),
            type=socket.SOCK_STREAM,
        )
    except socket.gaierror as exc:
        raise ValueError(f"Unable to resolve hostname: {parsed.hostname}") from exc

    if not addresses:
        raise ValueError("Hostname did not resolve")

    for address in addresses:
        ip = ipaddress.ip_address(address[4][0])
        if not ip.is_global:
            raise ValueError(f"Non-public destination blocked: {parsed.hostname}")

    return url


def _safe_get(url: str, max_size: int, session=None):
    current_url = url
    history = []
    owns_session = session is None

    if session is None:
        session = requests.Session()
        session.trust_env = False

    headers = {"User-Agent": USER_AGENT}

    try:
        for _ in range(MAX_REDIRECTS + 1):
            _validate_public_url(current_url)

            response = session.get(
                current_url,
                headers=headers,
                timeout=(CONNECT_TIMEOUT, READ_TIMEOUT),
                allow_redirects=False,
                stream=True,
                verify=True,
            )

            if response.is_redirect or response.is_permanent_redirect:
                location = response.headers.get("Location")
                response.close()

                if not location:
                    raise ValueError("Redirect without Location header")

                current_url = urljoin(current_url, location)
                history.append(current_url)
                continue

            response.raise_for_status()

            content_type = response.headers.get("Content-Type", "").lower()

            if not any(
                item in content_type
                for item in (
                    "text/",
                    "javascript",
                    "ecmascript",
                    "application/x-javascript",
                    "application/json",
                    "application/octet-stream",
                )
            ):
                response.close()
                raise ValueError(f"Unsupported content type: {content_type}")

            content_length = response.headers.get("Content-Length")

            if content_length:
                try:
                    if int(content_length) > max_size:
                        response.close()
                        raise ValueError("Response exceeded size limit")
                except ValueError as exc:
                    if str(exc) == "Response exceeded size limit":
                        raise

            content = bytearray()

            try:
                for chunk in response.iter_content(chunk_size=65536):
                    if not chunk:
                        continue

                    if len(content) + len(chunk) > max_size:
                        raise ValueError("Response exceeded size limit")

                    content.extend(chunk)

                final_url = response.url

            finally:
                response.close()

            return bytes(content), final_url, history

        raise ValueError("Too many redirects")

    finally:
        if owns_session:
            session.close()


# ============================================================
# SCRIPT COLLECTION
# ============================================================
def collect_scripts(html_bytes: bytes, page_url: str, session=None) -> dict:
    if not isinstance(html_bytes, bytes):
        raise TypeError("html_bytes must be bytes")

    if len(html_bytes) > MAX_HTML_SIZE:
        raise ValueError("HTML exceeds configured size limit")

    html = html_bytes.decode("utf-8", errors="replace")
    soup = BeautifulSoup(html, DEFAULT_HTML_PARSER)

    all_script_tags = soup.find_all("script")
    tags = all_script_tags[:MAX_SCRIPTS]

    scripts = []
    warnings = []
    external_hosts = set()
    records = []

    for index, tag in enumerate(tags):
        src = tag.get("src")
        is_inline = not bool(src)

        record = {
            "id": index,
            "url": None,
            "code": "",
            "source_type": "inline" if is_inline else "external",
            "execution_type": "module" if tag.get("type") == "module" else "classic",
            "order": index,
            "async": bool(tag.has_attr("async")),
            "defer": bool(tag.has_attr("defer")),
            "imports": [],
        }

        if is_inline:
            code = tag.string or tag.get_text() or ""
            encoded = code.encode("utf-8", errors="replace")

            if len(encoded) > MAX_SCRIPT_SIZE:
                warnings.append(f"Inline script {index} exceeded size limit")
                continue

            record["code"] = code
            records.append({
                "index": index,
                "record": record,
                "size": len(encoded),
                "type": "inline",
            })
        else:
            script_url = urljoin(page_url, src)
            parsed = urlparse(script_url)

            if parsed.scheme not in ("http", "https"):
                warnings.append(f"Unsupported script URL: {script_url}")
                continue

            records.append({
                "index": index,
                "record": record,
                "url": script_url,
                "type": "external",
            })

    all_external_records = [
        item for item in records
        if item["type"] == "external"
    ]
    external_records = all_external_records[:MAX_EXTERNAL_SCRIPTS]

    if len(all_external_records) > MAX_EXTERNAL_SCRIPTS:
        warnings.append(
            f"External script limit reached: maximum {MAX_EXTERNAL_SCRIPTS} scripts"
        )

    def download_script(item):
        try:
            content, final_url, _ = _safe_get(
                item["url"],
                MAX_SCRIPT_SIZE,
                session=session,
            )
            return {
                "success": True,
                "content": content,
                "final_url": final_url,
                "error": None,
            }
        except Exception as exc:
            return {
                "success": False,
                "content": None,
                "final_url": None,
                "error": str(exc),
            }

    download_results = {}

    if external_records:
        with ThreadPoolExecutor(
            max_workers=4,
            thread_name_prefix="script-download",
        ) as pool:
            results = pool.map(download_script, external_records)

            for item, result in zip(external_records, results):
                download_results[item["index"]] = result

    total_bytes = 0

    for item in records:
        record = item["record"]
        index = item["index"]

        if item["type"] == "inline":
            size = item["size"]
        else:
            result = download_results[index]

            if not result["success"]:
                warnings.append(
                    f"Unable to collect external script "
                    f"{item['url']}: {result['error']}"
                )
                continue

            content = result["content"]

            if total_bytes + len(content) > MAX_TOTAL_JS_SIZE:
                warnings.append("Total JavaScript size limit reached")
                break

            record["url"] = result["final_url"]
            record["code"] = content.decode("utf-8", errors="replace")
            size = len(content)

            host = urlparse(result["final_url"]).hostname
            if host:
                external_hosts.add(host.lower())

        if total_bytes + size > MAX_TOTAL_JS_SIZE:
            warnings.append("Total JavaScript size limit reached")
            break

        total_bytes += size
        scripts.append(record)

        if total_bytes >= MAX_TOTAL_JS_SIZE:
            warnings.append("Total JavaScript size limit reached")
            break

    if len(all_script_tags) > MAX_SCRIPTS:
        warnings.append("Maximum script count reached")

    return {
        "html": html,
        "final_url": page_url,
        "scripts": scripts,
        "warnings": warnings,
        "external_hosts": sorted(external_hosts),
        "inline_script_count": sum(
            1 for item in scripts
            if item["source_type"] == "inline"
        ),
        "external_script_count": sum(
            1 for item in scripts
            if item["source_type"] == "external"
        ),
    }
# ============================================================
# JSDET EXECUTION
# ============================================================
def _jsdet_worker(send_conn, page_url, html, script_codes):
    try:
        import jsdet

        result = jsdet.detonate(
            url=page_url,
            html=html,
            scripts=script_codes,
            timeout_ms=JSDET_TIMEOUT,
        )

        observations = []
        raw_json = getattr(result, "observations_json", None)

        if isinstance(raw_json, str) and raw_json.strip():
            try:
                parsed = json.loads(raw_json)
                if isinstance(parsed, list):
                    observations = parsed
            except (json.JSONDecodeError, TypeError):
                pass

        if not observations:
            native = getattr(result, "observations", None) or []
            for item in native:
                observations.append({
                    "kind": getattr(item, "kind", ""),
                    "api": getattr(item, "api", ""),
                    "args": getattr(item, "args", []),
                    "result": getattr(item, "result", None),
                })

        payload = {
            "success": True,
            "timed_out": bool(getattr(result, "timed_out", False)),
            "scripts_executed": int(getattr(result, "scripts_executed", 0) or 0),
            "risk_score": getattr(result, "risk_score", None),
            "duration_us": getattr(result, "duration_us", None),
            "observations": observations,
            "findings": getattr(result, "findings", []) or [],
            "errors": getattr(result, "errors", []) or [],
        }

        payload = json.loads(json.dumps(payload, default=str))
        send_conn.send(payload)

    except BaseException as exc:
        try:
            send_conn.send({
                "success": False,
                "error": f"{type(exc).__name__}: {exc}",
            })
        except Exception:
            pass
    finally:
        send_conn.close()


def run_jsdet(html_bytes: bytes, page_url: str, session=None) -> dict:
    collected = collect_scripts(html_bytes, page_url, session=session,)

    script_codes = [item["code"] for item in collected["scripts"] if item["code"].strip()]

    context = multiprocessing.get_context("fork")
    receive_conn, send_conn = context.Pipe(duplex=False)

    worker = context.Process(
        target=_jsdet_worker,
        args=(send_conn, page_url, collected["html"], script_codes),
        name="JSDetWorker",
    )

    worker.start()
    send_conn.close()

    worker_timeout = (JSDET_TIMEOUT / 1000) + 15
    deadline = time.monotonic() + worker_timeout

    result = None
    received = False
    pipe_closed = False

    while worker.is_alive() and time.monotonic() < deadline:
        if not received and not pipe_closed:
            try:
                if receive_conn.poll(0.05):
                    result = receive_conn.recv()
                    received = True
            except EOFError:
                pipe_closed = True
        else:
            time.sleep(0.01)
        
    if worker.is_alive():
        worker.terminate()
        worker.join(timeout=3)

        if worker.is_alive():
            worker.kill()
            worker.join(timeout=2)

        receive_conn.close()
        raise TimeoutError(
            f"JSDet worker exceeded {worker_timeout:.1f} seconds"
        )

    # Worker đã kết thúc. Nếu chưa nhận được dữ liệu,
    # kiểm tra Pipe thêm một lần.
    if not received and not pipe_closed:
        try:
            if receive_conn.poll(1):
                result = receive_conn.recv()
                received = True
        except EOFError:
            pipe_closed = True

    receive_conn.close()

    if not received:
        raise RuntimeError(
            "JSDet worker exited without a result "
            f"(exit code: {worker.exitcode})"
        )


    if not isinstance(result, dict) or result.get("success") is not True:
        error = result.get("error", "Unknown JSDet worker error") if isinstance(result, dict) else "Invalid JSDet worker response"
        raise RuntimeError(error)

    result.update({
        "scripts": collected["scripts"],
        "warnings": collected["warnings"],
        "inline_script_count": collected["inline_script_count"],
        "external_script_count": collected["external_script_count"],
        "external_hosts": collected["external_hosts"],
    })

    return result
# ============================================================
# OBSERVATION NORMALIZATION
# ============================================================
def decode_tagged(value):
    if isinstance(value, dict):
        for key in ("String", "Json", "Int", "Float", "Bool", "Boolean"):
            if key in value:
                inner = value[key]
                if isinstance(inner, list):
                    inner = inner[0] if inner else None
                if key == "Json" and isinstance(inner, str):
                    try:
                        return json.loads(inner)
                    except (json.JSONDecodeError, TypeError):
                        return inner
                return decode_tagged(inner)
        return {key: decode_tagged(item) for key, item in value.items()}

    if isinstance(value, list):
        return [decode_tagged(item) for item in value]

    if isinstance(value, str):
        if value in ("Null", "Undefined"):
            return None
        try:
            decoded = json.loads(value)
            if decoded != value:
                return decoded
        except (json.JSONDecodeError, TypeError):
            pass

    return value


def walk(value):
    yield value
    if isinstance(value, dict):
        for item in value.values():
            yield from walk(item)
    elif isinstance(value, list):
        for item in value:
            yield from walk(item)


def flatten_to_text(value):
    parts = []
    for item in walk(decode_tagged(value)):
        if isinstance(item, (str, int, float, bool)):
            parts.append(str(item))
    return " ".join(parts)


def _normalize_observation(item):
    if not isinstance(item, dict):
        return {}

    normalized = {}
    for key, value in item.items():
        normalized[str(key)] = decode_tagged(value)

    for wrapper in ("ApiCall", "CookieAccess", "Error", "Exception"):
        if wrapper in normalized and isinstance(normalized[wrapper], dict):
            inner = normalized[wrapper].copy()
            inner["_observation_type"] = wrapper
            return inner

    return normalized


def get_observations(obj):
    found = []
    seen = set()

    def visit(value):
        if isinstance(value, dict):
            for key, item in value.items():
                normalized_key = str(key).lower()
                if normalized_key in ("observations", "observation", "events", "event_log"):
                    candidates = item if isinstance(item, list) else [item]
                    for candidate in candidates:
                        marker = id(candidate)
                        if marker not in seen:
                            seen.add(marker)
                            found.append(candidate)
                visit(item)
        elif isinstance(value, list):
            for item in value:
                visit(item)

    visit(obj)

    if not found and isinstance(obj, list):
        found = obj

    return [_normalize_observation(item) for item in found]


def parse_api_observations(observations):
    calls = []
    for index, item in enumerate(observations):
        if not isinstance(item, dict):
            continue

        kind = str(item.get("_observation_type", item.get("type", item.get("kind", "")))).lower()
        api = item.get("api") or item.get("name") or item.get("method") or item.get("function")

        if not api and len(item) == 1:
            key = next(iter(item))
            if str(key).lower() in ("apicall", "api_call", "api-call"):
                nested = item[key]
                if isinstance(nested, dict):
                    api = nested.get("api") or nested.get("name") or nested.get("method")
                    item = nested

        if api:
            calls.append({
                "index": index,
                "api": str(api).lower(),
                "args": decode_tagged(item.get("args") or item.get("arguments") or item.get("params") or item.get("parameters") or []),
                "result": decode_tagged(item.get("result") or item.get("return") or item.get("return_value")),
                "kind": kind,
                "raw": item,
            })

    return calls


# ============================================================
# SCRIPT SOURCE EXTRACTION
# ============================================================
SOURCE_FIELDS = {
    "code", "source", "script_source", "script_content", "script_code",
    "content", "javascript", "js", "js_code", "source_code", "raw_source",
    "code_text", "script_text",
}


def extract_script_sources(obj):
    sources = []
    seen = set()

    def visit(value, script_context=False):
        if isinstance(value, dict):
            for key, item in value.items():
                key_lower = str(key).lower()
                if key_lower in SOURCE_FIELDS and isinstance(item, str):
                    text = item.strip()
                    if text and text not in seen:
                        seen.add(text)
                        sources.append(text)
                elif key_lower in ("script", "scripts", "script_contents"):
                    visit(item, True)
                elif key_lower in ("body", "text") and script_context:
                    if isinstance(item, str):
                        text = item.strip()
                        if text and text not in seen:
                            seen.add(text)
                            sources.append(text)
                    else:
                        visit(item, script_context)
                else:
                    visit(item, script_context)
        elif isinstance(value, list):
            for item in value:
                visit(item, script_context)

    visit(obj)
    return sources


def extract_script_file_records(obj):
    records = []
    seen = set()
    containers = {"scripts", "script", "script_contents", "script_files", "loaded_scripts", "resources", "script_resources"}

    def visit(value, in_container=False):
        if isinstance(value, dict):
            lower_keys = {str(key).lower() for key in value}
            if in_container or (lower_keys & {"size", "path", "url", "src", "code", "source"}):
                marker = json.dumps(value, sort_keys=True, default=str)
                if marker not in seen:
                    seen.add(marker)
                    records.append(value)
            for key, item in value.items():
                visit(item, str(key).lower() in containers)
        elif isinstance(value, list):
            for item in value:
                visit(item, in_container)

    visit(obj)
    return records


# ============================================================
# FEATURE EXTRACTION HELPERS (Optimized with Pre-compiled Regex)
# ============================================================
def regex_count(pattern: re.Pattern, text: str) -> int:
    return len(pattern.findall(text or ""))


def normalize_host(url):
    try:
        parsed = urlparse(str(url))
        if parsed.scheme not in ("http", "https"):
            return None
        return (parsed.hostname or "").lower() or None
    except Exception:
        return None


def _api_count(calls, pattern: re.Pattern):
    return sum(1 for call in calls if pattern.search(call["api"]))


def _args_text(call):
    return flatten_to_text(call.get("args", []))


def _source_strings(scripts):
    return "\n".join(item.get("code", "") for item in scripts if isinstance(item, dict))


def _unique_observation_count(calls, token):
    return len({call["index"] for call in calls if token in (call["api"] + " " + _args_text(call)).lower()})


def _extract_script_injection(calls, source):
    confirmed = 0
    injected_urls = set()
    created = set()
    src_set = set()

    for call in calls:
        api = call["api"]
        args = _args_text(call)
        result = flatten_to_text(call.get("result"))

        if "createelement" in api and "script" in args.lower():
            identifier = result.strip()
            if identifier:
                created.add(identifier)

        if "setattribute" in api and "src" in args.lower():
            for url in RE_SRC_ATTR.findall(args):
                src_set.add(url)

        if any(token in api for token in ("appendchild", "insertbefore")):
            if created:
                confirmed += 1
                injected_urls.update(src_set)
                created.clear()
                src_set.clear()

    source_count = regex_count(RE_CREATE_ELEMENT_SCRIPT, source)
    return max(confirmed, source_count), injected_urls


def _script_metadata(jsdet_result):
    scripts = jsdet_result.get("scripts", [])
    inline_count = jsdet_result.get("inline_script_count", 0)
    external_count = jsdet_result.get("external_script_count", 0)
    hosts = set(jsdet_result.get("external_hosts", []))

    for record in scripts:
        if not isinstance(record, dict):
            continue
        url = record.get("url") or record.get("src") or record.get("path")
        host = normalize_host(url) if url else None
        if host:
            hosts.add(host)

    return len(scripts), inline_count, external_count, hosts


# ============================================================
# 40-FEATURE EXTRACTION
# ============================================================
def extract_dynamic_features(jsdet_result: dict) -> dict:
    if not isinstance(jsdet_result, dict):
        raise TypeError("jsdet_result must be a dictionary")

    observations = get_observations(jsdet_result.get("observations", []))
    calls = parse_api_observations(observations)
    scripts = jsdet_result.get("scripts", [])
    source = _source_strings(scripts)

    extra_sources = extract_script_sources(observations)
    if extra_sources:
        source += "\n" + "\n".join(extra_sources)

    api_names = [call["api"] for call in calls]
    api_set = set(api_names)

    # Eval / Function constructor
    eval_api = _api_count(calls, RE_EVAL_API)
    eval_source = regex_count(RE_EVAL_CALL, source)
    eval_calls = max(eval_api, eval_source)

    function_api = _api_count(calls, RE_FUNCTION_API)
    function_source = regex_count(RE_FUNCTION_CALL, source)
    function_calls = max(function_api, function_source)

    indirect_eval = regex_count(RE_INDIRECT_EVAL, source)

    timer_api = _api_count(calls, RE_TIMER_API)
    timer_source = regex_count(RE_TIMER_CALL, source)
    timer_calls = max(timer_api, timer_source)

    string_timer_calls = regex_count(RE_STRING_TIMER, source)

    dynamic_import = max(
        _api_count(calls, RE_DYNAMIC_IMPORT), # Simplified pattern match for import
        regex_count(RE_DYNAMIC_IMPORT, source),
    )

    injection_calls, injected_urls = _extract_script_injection(calls, source)

    # Encoding and obfuscation
    atob_calls = max(_api_count(calls, RE_ATOB_API), regex_count(RE_ATOB, source))
    btoa_calls = max(_api_count(calls, RE_BTOA_API), regex_count(RE_BTOA, source))
    unescape_calls = max(_api_count(calls, RE_UNESCAPE_API), regex_count(RE_UNESCAPE, source))
    fromcharcode_calls = regex_count(RE_FROMCHARCODE, source)

    hex_intent = int(bool(RE_HEX_INTENT.search(source)) or regex_count(RE_HEX_LITERAL, source) > 3)

    long_string_count = len([match for match in RE_LONG_STRING.finditer(source) if len(match.group(0)) > 500])

    literal_values = RE_LITERAL_VALUES.findall(source)
    literal_texts = [item[1] for item in literal_values]
    encoded_count = sum(bool(RE_BASE64_LITERAL.fullmatch(value)) for value in literal_texts)

    encoded_ratio = (encoded_count / len(literal_texts)) if literal_texts else 0.0
    charcode_obfuscation = int(fromcharcode_calls > 0)

    obfuscation_score = sum([
        hex_intent,
        charcode_obfuscation,
        int(long_string_count > 0),
        int(encoded_ratio > 0.1),
        int(atob_calls > 0),
        int(unescape_calls > 0),
    ])

    # Network APIs
    xhr_calls = sum(1 for call in calls if "xmlhttprequest" in call["api"] or call["api"].endswith(".xhr.open") or call["api"].endswith(".xhr.send"))
    websocket_calls = _api_count(calls, re.compile(r"websocket", re.IGNORECASE))
    sendbeacon_calls = _api_count(calls, re.compile(r"sendbeacon", re.IGNORECASE))
    fetch_calls = _api_count(calls, re.compile(r"(^|\.)fetch$", re.IGNORECASE))

    post_request_calls = 0
    data_exfiltration_intent = 0

    for call in calls:
        api = call["api"]
        args = _args_text(call)
        raw = call.get("raw", {})
        
        method = str(raw.get("method", "")) if isinstance(raw, dict) else ""
        
        # OPTIMIZATION: Cache regex search result
        is_post_match = RE_POST_METHOD.search(args)
        is_post = (
            method.upper() == "POST"
            or bool(is_post_match)
            or ("xhr.open" in api and bool(is_post_match))
        )

        if is_post:
            post_request_calls += 1
            if RE_SRC_ATTR.search(args) and RE_SENSITIVE_TERMS.search(args):
                data_exfiltration_intent = 1

    source_post_count = regex_count(RE_POST_METHOD, source)
    post_request_calls = max(post_request_calls, source_post_count)

    fetch_post_count = regex_count(RE_FETCH_POST, source)
    if fetch_post_count:
        post_request_calls = max(post_request_calls, fetch_post_count)

    if post_request_calls > 0 and RE_SENSITIVE_TERMS.search(source):
        data_exfiltration_intent = 1

    web_request_api_calls = fetch_calls + xhr_calls + websocket_calls + sendbeacon_calls

    # Browser fingerprinting
    fingerprint_api_calls = _api_count(calls, re.compile(r"fingerprint|canvas|webgl", re.IGNORECASE))
    navigator_access_count = max(_unique_observation_count(calls, "navigator"), regex_count(re.compile(r"\bnavigator\b", re.IGNORECASE), source))
    screen_access_count = max(_unique_observation_count(calls, "screen"), regex_count(re.compile(r"\bscreen\b", re.IGNORECASE), source))
    document_access_count = max(_unique_observation_count(calls, "document"), regex_count(re.compile(r"\bdocument\b", re.IGNORECASE), source))
    
    visibility_api_calls = max(
        _api_count(calls, re.compile(r"visibility", re.IGNORECASE)),
        regex_count(RE_VISIBILITY, source)
    )

    canvas_intent = int(bool(RE_CANVAS_2D.search(source)) or _api_count(calls, re.compile(r"canvas", re.IGNORECASE)))
    webgl_intent = int(bool(RE_WEBGL.search(source)) or _api_count(calls, re.compile(r"webgl", re.IGNORECASE)))

    storage_access_count = max(
        _api_count(calls, re.compile(r"localstorage|sessionstorage|storage\.(get|set)", re.IGNORECASE)),
        regex_count(RE_STORAGE, source)
    )

    cookie_access_count = max(
        sum(1 for item in observations if "cookie" in str(item).lower()),
        _api_count(calls, re.compile(r"cookie", re.IGNORECASE))
    )

    browser_fingerprint_intent = int(
        fingerprint_api_calls > 0 or navigator_access_count > 0 or screen_access_count > 0 
        or canvas_intent > 0 or webgl_intent > 0
    )

    # Script metadata
    total_scripts, inline_count, external_count, hosts = _script_metadata(jsdet_result)
    hosts.update(host for url in injected_urls if (host := normalize_host(url)))

    unique_api_count = len(api_set)
    observation_count = len(observations)

    features = {
        "eval_intent": int(eval_calls > 0),
        "function_ctor_intent": int(function_calls > 0),
        "timer_intent": int(timer_calls > 0),
        "encoding_intent": int(atob_calls > 0 or btoa_calls > 0 or unescape_calls > 0 or fromcharcode_calls > 0 or hex_intent > 0),
        "eval_calls": eval_calls,
        "function_ctor_calls": function_calls,
        "indirect_eval_calls": indirect_eval,
        "string_timer_calls": string_timer_calls,
        "dynamic_import_calls": dynamic_import,
        "script_injection_calls": injection_calls,
        "base64_decode_calls": atob_calls,
        "hex_decode_intent": hex_intent,
        "string_fromcharcode_calls": fromcharcode_calls,
        "unescape_calls": unescape_calls,
        "atob_calls": atob_calls,
        "btoa_calls": btoa_calls,
        "charcode_obfuscation": charcode_obfuscation,
        "long_string_count": long_string_count,
        "encoded_string_ratio": float(encoded_ratio),
        "obfuscation_score": obfuscation_score,
        "xhr_calls": xhr_calls,
        "websocket_calls": websocket_calls,
        "sendbeacon_calls": sendbeacon_calls,
        "external_script_domains": len(hosts),
        "post_request_calls": post_request_calls,
        "data_exfiltration_intent": data_exfiltration_intent,
        "web_request_api_calls": web_request_api_calls,
        "fingerprint_api_calls": fingerprint_api_calls,
        "navigator_access_count": navigator_access_count,
        "screen_access_count": screen_access_count,
        "document_access_count": document_access_count,
        "visibility_api_calls": visibility_api_calls,
        "canvas_fingerprint_intent": canvas_intent,
        "webgl_fingerprint_intent": webgl_intent,
        "storage_access_count": storage_access_count,
        "cookie_access_count": cookie_access_count,
        "browser_fingerprint_intent": browser_fingerprint_intent,
        "total_scripts_loaded": total_scripts,
        "inline_script_count": inline_count,
        "external_script_count": external_count,
        "unique_api_count": unique_api_count,
        "observation_count": observation_count,
    }

    ordered_features = {name: features[name] for name in DYNAMIC_FEATURE_NAMES}

    if len(ordered_features) != MODEL_FEATURE_COUNT:
        raise RuntimeError("Dynamic feature count does not match model")

    missing_features = [name for name, value in ordered_features.items() if value is None]
    for name in missing_features:
        ordered_features[name] = 0

    return {
        "features": ordered_features,
        "feature_names": list(DYNAMIC_FEATURE_NAMES),
        "feature_count": len(ordered_features),
        "missing_features": missing_features,
        "is_complete": (
            not missing_features
            and observation_count > 0
            and not jsdet_result.get("timed_out", False)
            and bool(jsdet_result.get("success", False))
        ),
        "observation_count": observation_count,
    }


# ============================================================
# PUBLIC ENTRY POINT
# ============================================================
def analyze_dynamic(html_bytes: bytes, page_url: str, session=None) -> dict:
    try:
        jsdet_result = run_jsdet(
            html_bytes,
            page_url,
            session=session,
        )

        extracted = extract_dynamic_features(jsdet_result)

        errors = jsdet_result.get("errors", [])
        warnings = jsdet_result.get("warnings", [])

        complete = (
            extracted["is_complete"]
            and not errors
            and not jsdet_result.get("timed_out", False)
        )

        return {
            "success": True,
            "stage": "dynamic_complete" if complete else "dynamic_incomplete",
            "is_complete": complete,
            "features": extracted["features"],
            "feature_names": extracted["feature_names"],
            "feature_count": extracted["feature_count"],
            "missing_features": extracted["missing_features"],
            "observation_count": extracted["observation_count"],
            "jsdet": {
                "timed_out": jsdet_result["timed_out"],
                "scripts_executed": jsdet_result["scripts_executed"],
                "risk_score": jsdet_result["risk_score"],
                "findings": jsdet_result["findings"],
                "errors": errors,
                "warnings": warnings,
            },
        }

    except Exception as exc:
        return {
            "success": False,
            "stage": "dynamic_failed",
            "is_complete": False,
            "features": None,
            "feature_names": list(DYNAMIC_FEATURE_NAMES),
            "feature_count": MODEL_FEATURE_COUNT,
            "missing_features": list(DYNAMIC_FEATURE_NAMES),
            "observation_count": 0,
            "error": str(exc),
        }
# ============================================================
# TWO-CORE BATCH API (Optimized for Concurrency & Session Reuse)
# ============================================================
def _analyze_dynamic_batch_item(item):
    html_bytes, page_url, shared_session = item
    return analyze_dynamic(html_bytes, page_url, session=shared_session)


def analyze_dynamic_batch(items, max_workers=None):
    items = list(items)
    if not items:
        return []

    # OPTIMIZATION: Auto-scale workers based on CPU cores for I/O bound tasks
    if max_workers is None:
        max_workers = min(16, (os.cpu_count() or 1) * 4)

    # OPTIMIZATION: Share a single requests.Session across the entire batch 
    # to leverage HTTP Keep-Alive and connection pooling.
    with requests.Session() as shared_session:
        shared_session.trust_env = False
        shared_session.headers.update({"User-Agent": USER_AGENT})
        
        enriched_items = [(html, url, shared_session) for html, url in items]

        with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="dynamic-analysis") as pool:
            return list(pool.map(_analyze_dynamic_batch_item, enriched_items))
