
"""
Human-readable English explanations for Static ML features.

Descriptions explain observable characteristics only.
TreeSHAP determines whether each feature increases the selected
threat class raw score.
"""

STATIC_FEATURE_EXPLANATIONS = {
    # URL structure (1-31)
    "hostname_length": "The hostname has an unusual length.",
    "query_length": "The URL contains an unusually long query string.",
    "fragment_length": "The URL contains an unusually long fragment.",
    "has_ip_hostname": "The website uses an IP address instead of a domain name.",
    "hostname_is_punycode": "The domain name uses Punycode encoding.",
    "has_username_password": "The URL contains username or password information.",
    "port_number": "The URL uses a non-standard or explicitly specified port.",
    "num_dots": "The URL contains an unusual number of dots.",
    "num_hyphens": "The URL contains an unusual number of hyphens.",
    "num_underscores": "The URL contains an unusual number of underscores.",
    "num_at": "The URL contains an unusual number of @ characters.",
    "num_question": "The URL contains an unusual number of question marks.",
    "num_percent": "The URL contains an unusual number of percent-encoded characters.",
    "num_digits": "The URL contains an unusual number of numeric characters.",
    "digit_ratio": "Numeric characters make up an unusual proportion of the URL.",
    "num_url_parameters": "The URL contains an unusual number of parameters.",
    "num_suspicious_words": "The URL contains words commonly associated with suspicious websites.",
    "has_shortener_domain": "The website uses a URL shortening service.",
    "has_cross_domain_redirect": "The URL redirects across different domains.",
    "no_of_comma": "The URL contains an unusual number of commas.",
    "no_of_dollar": "The URL contains an unusual number of dollar signs.",
    "no_of_semicolon": "The URL contains an unusual number of semicolons.",
    "no_of_space": "The URL contains whitespace characters.",
    "no_of_colon": "The URL contains an unusual number of colons.",
    "has_asterisk": "The URL contains an asterisk character.",
    "has_or": "The URL contains a pattern detected by the OR-character feature.",
    "dots_path": "The URL path contains an unusual number of dot characters.",
    "url_entropy": "The URL contains an unusual level of character randomness.",
    "average_length_of_words": "Words in the URL have an unusual average length.",
    "longest_word_length": "The URL contains an unusually long word.",
    "shortest_word_length": "The URL contains an unusually short word.",

    # Domain and brand characteristics (32-37, 74-75)
    "brand_subdomain": "The subdomain contains a recognizable brand name.",
    "brand_in_path_query": "A recognizable brand name appears in the URL path or query.",
    "brand_typo_dom": "The domain resembles a recognizable brand name with possible spelling variations.",
    "fake_tld": "The domain uses a top-level domain identified by the feature extractor as suspicious.",
    "url_has_high_risk_extension": "The URL uses a file extension associated with potentially risky content.",
    "presence_of_free_hosting": "The website appears to use a free hosting service.",
    "domain_length": "The registered domain name has an unusual length.",
    "suffix_length": "The domain suffix has an unusual length.",

    # HTML structure and forms (38-60, 76-83)
    "qty_iframes": "The page contains an unusual number of embedded frames.",
    "qty_hidden_iframes": "The page contains hidden embedded frames.",
    "qty_hidden_elements": "The page contains an unusual number of hidden HTML elements.",
    "qty_forms": "The page contains an unusual number of forms.",
    "qty_password_inputs": "The page contains password input fields.",
    "form_action_external": "A form submits data to an external domain.",
    "qty_meta_refresh": "The page contains automatic refresh or redirect instructions.",
    "qty_onclick_onload": "The page contains numerous click or load event handlers.",
    "qty_base64": "The page contains Base64-encoded content.",
    "qty_data_uri": "The page contains embedded data URIs.",
    "dom_obfuscated_classnames": "The page contains unusual or obfuscated HTML class names.",
    "hidden_text_ratio": "A relatively large proportion of the page text is hidden.",
    "urgency_score": "The page contains language patterns associated with urgency.",
    "credential_request_score": "The page contains patterns associated with requests for login credentials.",
    "sensitive_keyword_density": "The page contains a high density of sensitive keywords.",
    "has_favicon_external": "The website loads its favicon from an external domain.",
    "link_out_ratio": "The page contains a notable proportion of outbound links.",
    "no_of_Images": "The page contains an unusual number of images.",
    "no_of_external_links": "The page contains numerous links to external domains.",
    "no_of_null_links": "The page contains links with null or placeholder destinations.",
    "no_of_empty_links": "The page contains links with empty destinations.",
    "Risky_extensions_In_Html": "The HTML contains references to file extensions identified as potentially risky.",
    "presence_of_shorten_url_html": "The HTML contains URLs from shortening services.",
    "qty_div": "The page contains an unusual number of div elements.",
    "qty_span": "The page contains an unusual number of span elements.",
    "qty_style": "The page contains an unusual number of style elements or references.",
    "qty_objects": "The page contains embedded object elements.",
    "qty_embeds": "The page contains embedded content elements.",
    "qty_audio": "The page contains audio elements.",
    "qty_video": "The page contains video elements.",
    "qty_inputs": "The page contains an unusual number of input fields.",

    # JavaScript characteristics (61-73, 84)
    "js_atob_btoa_count": "JavaScript contains Base64 encoding or decoding operations.",
    "js_hex_string_count": "JavaScript contains hexadecimal string patterns.",
    "js_innerhtml_count": "JavaScript frequently modifies page content through innerHTML.",
    "js_websocket_count": "JavaScript uses WebSocket communication.",
    "js_worker_count": "JavaScript creates background workers.",
    "js_wasm_count": "The page uses WebAssembly modules.",
    "js_timer_count": "JavaScript contains numerous timer operations.",
    "js_vm_detection_strings": "JavaScript contains strings associated with virtual machine or sandbox detection.",
    "js_crypto_mining_strings": "JavaScript contains strings associated with cryptocurrency mining.",
    "js_download_trigger": "JavaScript contains patterns that may trigger file downloads.",
    "js_dynamic_import_count": "JavaScript dynamically imports additional modules.",
    "js_service_worker_count": "The page registers or uses service workers.",
    "js_blob_object_url_count": "JavaScript creates Blob objects or object URLs.",
    "js_entropy": "JavaScript contains an unusual level of character randomness.",
}


def get_feature_description(feature_name):
    """
    Return the English explanation for a Static feature.

    Unknown features receive a neutral fallback rather than
    an invented security interpretation.
    """
    return STATIC_FEATURE_EXPLANATIONS.get(
        feature_name,
        "This feature contributed to the model's risk assessment.",
    )

# ============================================================
# Dynamic ML feature explanations (42 features)
# ============================================================

DYNAMIC_FEATURE_EXPLANATIONS = {
    # Dynamic code execution
    "eval_intent": (
        "JavaScript contains patterns indicating an intention to execute "
        "code dynamically using eval."
    ),
    "function_ctor_intent": (
        "JavaScript contains patterns indicating an intention to create "
        "functions dynamically through the Function constructor."
    ),
    "timer_intent": (
        "JavaScript contains timer operations that may schedule code "
        "for later or repeated execution."
    ),
    "encoding_intent": (
        "JavaScript contains patterns associated with encoding or decoding "
        "data."
    ),
    "eval_calls": (
        "The observed scripts contain calls to eval or equivalent "
        "dynamic evaluation APIs."
    ),
    "function_ctor_calls": (
        "The observed scripts contain calls to the Function constructor."
    ),
    "indirect_eval_calls": (
        "The observed scripts invoke eval indirectly through call, apply, "
        "or bind."
    ),
    "string_timer_calls": (
        "The observed scripts pass string expressions to timer APIs."
    ),
    "dynamic_import_calls": (
        "The observed scripts dynamically import additional JavaScript modules."
    ),
    "script_injection_calls": (
        "The observed scripts create and insert script elements into the page."
    ),

    # Encoding and obfuscation
    "base64_decode_calls": (
        "The observed scripts contain Base64 decoding operations."
    ),
    "hex_decode_intent": (
        "The observed scripts contain hexadecimal or Unicode escape patterns."
    ),
    "string_fromcharcode_calls": (
        "The observed scripts use String.fromCharCode to construct strings "
        "from character codes."
    ),
    "unescape_calls": (
        "The observed scripts call unescape to decode escaped strings."
    ),
    "atob_calls": (
        "The observed scripts call atob to decode Base64 data."
    ),
    "btoa_calls": (
        "The observed scripts call btoa to encode data as Base64."
    ),
    "charcode_obfuscation": (
        "The observed scripts contain patterns that construct text "
        "from character codes."
    ),
    "long_string_count": (
        "The observed scripts contain unusually long string literals."
    ),
    "encoded_string_ratio": (
        "A proportion of the observed JavaScript string literals matches "
        "Base64-like encoded patterns."
    ),
    "obfuscation_score": (
        "The observed scripts contain multiple patterns associated "
        "with code obfuscation."
    ),

    # Network communication and data transmission
    "xhr_calls": (
        "The observed scripts use XMLHttpRequest APIs for network communication."
    ),
    "websocket_calls": (
        "The observed scripts establish or use WebSocket communication."
    ),
    "sendbeacon_calls": (
        "The observed scripts use the sendBeacon API to transmit data."
    ),
    "external_script_domains": (
        "The page loads or injects JavaScript from multiple external domains."
    ),
    "post_request_calls": (
        "The observed scripts perform HTTP POST requests."
    ),
    "data_exfiltration_intent": (
        "The observed network operations contain patterns associated with "
        "transmitting potentially sensitive information."
    ),
    "web_request_api_calls": (
        "The observed scripts make network requests through browser "
        "communication APIs."
    ),

    # Browser fingerprinting and information access
    "fingerprint_api_calls": (
        "The observed scripts use APIs associated with browser or device "
        "fingerprinting."
    ),
    "navigator_access_count": (
        "The observed scripts access browser navigator properties."
    ),
    "screen_access_count": (
        "The observed scripts access screen and display properties."
    ),
    "document_access_count": (
        "The observed scripts access document properties or DOM information."
    ),
    "visibility_api_calls": (
        "The observed scripts access page visibility information."
    ),
    "canvas_fingerprint_intent": (
        "The observed scripts use Canvas APIs in patterns associated "
        "with browser fingerprinting."
    ),
    "webgl_fingerprint_intent": (
        "The observed scripts use WebGL APIs in patterns associated "
        "with graphics-based fingerprinting."
    ),
    "storage_access_count": (
        "The observed scripts access browser storage mechanisms."
    ),
    "cookie_access_count": (
        "The observed scripts access browser cookies."
    ),
    "browser_fingerprint_intent": (
        "The observed scripts access multiple browser characteristics "
        "that may be used for browser fingerprinting."
    ),

    # Script and observation metadata
    "total_scripts_loaded": (
        "The analysis detected or executed a number of JavaScript scripts "
        "on the page."
    ),
    "inline_script_count": (
        "The page contains or executes JavaScript embedded directly "
        "in its HTML."
    ),
    "external_script_count": (
        "The page contains or executes JavaScript loaded from external files."
    ),
    "unique_api_count": (
        "The analysis observed a number of distinct JavaScript APIs."
    ),
    "observation_count": (
        "The dynamic analysis recorded a number of JavaScript behavior events."
    ),
}


def get_dynamic_feature_description(feature_name):
    """
    Return the English explanation for a Dynamic feature.

    Unknown features receive a neutral fallback rather than
    an invented security interpretation.
    """
    return DYNAMIC_FEATURE_EXPLANATIONS.get(
        feature_name,
        "This feature contributed to the dynamic model's risk assessment.",
    )