"""
Human-readable explanations for the Static and Dynamic ML features.

Descriptions state what the feature extractor measures or detects.
TreeSHAP determines the direction and magnitude of each feature's
contribution to the selected class score.
"""

STATIC_FEATURE_EXPLANATIONS = {
    # URL characteristics
    "hostname_length": "The number of characters in the URL hostname.",
    "path_length": "The number of characters in the URL path.",
    "query_length": "The number of characters in the URL query string.",
    "fragment_length": "The number of characters in the URL fragment.",
    "hostname_is_punycode": "Whether the hostname contains a Punycode-encoded label.",
    "has_username_password": "Whether the URL contains username or password information.",
    "port_number": "The port number specified in the URL, or the default value used by the extractor.",
    "num_dots": "The number of dot characters in the URL.",
    "num_hyphens": "The number of hyphen characters in the URL.",
    "num_underscores": "The number of underscore characters in the URL.",
    "num_at": "The number of @ characters in the URL.",
    "num_question": "The number of question-mark characters in the URL.",
    "num_percent": "The number of percent signs used in the URL.",
    "num_slashes": "The number of slash characters in the URL.",
    "num_digits": "The number of numeric characters in the URL.",
    "digit_ratio": "The proportion of URL characters that are numeric.",
    "num_letters": "The number of alphabetic characters in the URL.",
    "num_url_parameters": "The number of query parameters in the URL.",
    "num_path_segments": "The number of segments in the URL path.",
    "num_suspicious_words": "The number of words in the URL that match the extractor's suspicious-word list.",
    "has_shortener_domain": "Whether the hostname matches a domain in the extractor's URL-shortener list.",
    "no_of_dollar": "The number of dollar-sign characters in the URL.",
    "no_of_semicolon": "The number of semicolon characters in the URL.",
    "no_of_space": "The number of whitespace characters in the URL.",
    "no_of_colon": "The number of colon characters in the URL.",
    "dots_path": "The number of dot characters in the URL path.",
    "url_entropy": "The character entropy of the URL, representing how varied its characters are.",
    "total_words_url": "The total number of words or word-like tokens extracted from the URL.",
    "average_length_of_words": "The average length of the words extracted from the URL.",
    "longest_word_length": "The length of the longest word extracted from the URL.",
    "shortest_word_length": "The length of the shortest word extracted from the URL.",
    "fake_tld": "Whether the domain suffix is classified as unrecognized or suspicious by the extractor's predefined TLD list.",
    "url_has_high_risk_extension": "Whether the URL path ends with a file extension included in the extractor's high-risk extension list.",
    "presence_of_free_hosting": "Whether the hostname matches a provider in the extractor's free-hosting list.",

    # HTML and DOM characteristics
    "qty_scripts": "The number of script elements detected in the HTML.",
    "qty_iframes": "The number of iframe elements detected in the HTML.",
    "qty_hidden_iframes": "The number of iframe elements identified as hidden by the extractor's HTML or style checks.",
    "qty_hidden_elements": "The number of HTML elements identified as hidden by the extractor's attribute or style checks.",
    "qty_forms": "The number of form elements detected in the HTML.",
    "qty_password_inputs": "The number of password-type input fields detected in the HTML.",
    "form_action_external": "Whether at least one form action points to a host different from the page host.",
    "qty_meta_refresh": "The number of meta-refresh instructions detected in the HTML.",
    "qty_onclick_onload": "The number of onclick and onload event-handler attributes detected in the HTML.",
    "qty_base64": "The number of Base64-like content patterns detected in the HTML.",
    "qty_data_uri": "The number of data URI patterns detected in the HTML.",
    "dom_obfuscated_classnames": "The number or presence of class-name patterns identified by the extractor as obfuscated.",
    "hidden_text_ratio": "The proportion of extracted page text classified as hidden.",
    "text_length": "The length of the text extracted from the page.",
    "urgency_score": "A score based on the occurrence of urgency-related terms in the extracted page text.",
    "credential_request_score": "A score based on terms or patterns associated with requests for login credentials.",
    "sensitive_keyword_density": "The density of sensitive terms in the extracted page text.",
    "has_favicon_external": "Whether the favicon URL points to a host different from the page host.",
    "link_out_ratio": "The proportion of extracted links that point outside the page's host.",
    "no_of_images": "The number of image elements or image references detected by the extractor.",
    "no_of_external_links": "The number of links identified as pointing to external hosts.",
    "no_of_null_links": "The number of links whose destination is null or a placeholder value.",
    "no_of_empty_links": "The number of links with an empty destination.",
    "risky_extensions_in_html": "The number of references in the HTML that match the extractor's potentially risky file-extension list.",
    "presence_of_shorten_url_html": "Whether the HTML contains a URL matching the extractor's URL-shortener list.",

    # JavaScript source characteristics
    "js_atob_btoa_count": "The number of atob and btoa patterns detected in the JavaScript source.",
    "js_hex_string_count": "The number of hexadecimal string patterns detected in the JavaScript source.",
    "js_innerhtml_count": "The number of innerHTML references or assignments detected in the JavaScript source.",
    "js_websocket_count": "The number of WebSocket references or construction patterns detected in the JavaScript source.",
    "js_worker_count": "The number of Web Worker-related patterns detected in the JavaScript source.",
    "js_wasm_count": "The number of WebAssembly-related patterns detected in the JavaScript source.",
    "js_timer_count": "The number of timer-related patterns detected in the JavaScript source.",
    "js_vm_detection_strings": "The number of strings or patterns associated with virtual-machine or sandbox detection found in the JavaScript source.",
    "js_service_worker_count": "The number of Service Worker-related patterns detected in the JavaScript source.",
    "js_blob_object_url_count": "The number of Blob or object-URL-related patterns detected in the JavaScript source.",

    # Domain and document characteristics
    "domain_length": "The length of the registered domain name as parsed by the extractor.",
    "subdomain_length": "The length of the subdomain portion as parsed by the extractor.",
    "suffix_length": "The length of the domain suffix as parsed by the extractor.",
    "html_length": "The length of the HTML source.",
    "qty_tags": "The total number of HTML tags detected in the page.",
    "qty_div": "The number of div elements detected in the HTML.",
    "qty_span": "The number of span elements detected in the HTML.",
    "qty_style": "The number of style elements or style references counted by the extractor.",
    "qty_objects": "The number of object elements detected in the HTML.",
    "qty_embeds": "The number of embed elements detected in the HTML.",
    "qty_inputs": "The number of input elements detected in the HTML.",
    "qty_meta": "The number of meta elements detected in the HTML.",
    "js_entropy": "The character entropy of the collected JavaScript source and inline event-handler code.",
}


DYNAMIC_FEATURE_EXPLANATIONS = {
    # Dynamic code execution
    "eval_intent": "Whether JavaScript source or runtime observations contain patterns associated with eval-based dynamic code execution.",
    "function_ctor_intent": "Whether JavaScript source or runtime observations contain patterns associated with dynamically creating functions using the Function constructor.",
    "timer_intent": "Whether JavaScript contains timer-related patterns that may schedule callbacks or string-based code for later execution.",
    "encoding_intent": "Whether JavaScript contains patterns associated with data encoding or decoding.",
    "eval_calls": "The estimated number of eval-related calls, based on runtime observations and source-pattern detection.",
    "function_ctor_calls": "The estimated number of Function-constructor calls, based on runtime observations and source-pattern detection.",
    "indirect_eval_calls": "The number of indirect eval invocation patterns detected through call, apply, or bind.",
    "string_timer_calls": "The number of timer patterns in which a string expression is supplied as the callback.",
    "dynamic_import_calls": "The estimated number of dynamic import patterns detected in the observed scripts or source.",
    "script_injection_calls": "The estimated number of patterns associated with creating or inserting script elements.",

    # Encoding and obfuscation
    "base64_decode_calls": "The number of Base64-decoding patterns detected; this feature is based on atob-related detection.",
    "hex_decode_intent": "Whether hexadecimal or Unicode escape patterns associated with encoded strings are detected.",
    "string_fromcharcode_calls": "The number of String.fromCharCode patterns detected in the JavaScript source.",
    "unescape_calls": "The estimated number of unescape calls detected through observations or source patterns.",
    "atob_calls": "The estimated number of atob calls detected through observations or source patterns.",
    "btoa_calls": "The estimated number of btoa calls detected through observations or source patterns.",
    "charcode_obfuscation": "Whether patterns that construct strings from character codes are detected.",
    "long_string_count": "The number of JavaScript string literals longer than the extractor's configured length threshold.",
    "encoded_string_ratio": "The proportion of extracted JavaScript string literals that match the extractor's Base64-like pattern.",
    "obfuscation_score": "A combined score based on the presence of selected encoding and obfuscation indicators.",

    # Network communication and data transmission
    "xhr_calls": "The estimated number of XMLHttpRequest-related calls detected through runtime observations or source patterns.",
    "websocket_calls": "The estimated number of WebSocket-related calls detected through runtime observations or source patterns.",
    "sendbeacon_calls": "The estimated number of navigator.sendBeacon-related calls detected through runtime observations or source patterns.",
    "external_script_domains": "The number of distinct external hostnames associated with collected or detected external scripts.",
    "post_request_calls": "The estimated number of HTTP POST request patterns detected through observations or source analysis.",
    "data_exfiltration_intent": "Whether network-request patterns and sensitive-data indicators jointly suggest possible transmission of sensitive information.",

    # Browser fingerprinting and information access
    "fingerprint_api_calls": "The number of observed API events whose names match the extractor's browser-fingerprinting-related patterns.",
    "navigator_access_count": "The estimated number of accesses to navigator-related properties or APIs.",
    "screen_access_count": "The estimated number of accesses to screen-related properties or APIs.",
    "document_access_count": "The estimated number of accesses to document properties or DOM-related APIs.",
    "visibility_api_calls": "The estimated number of Page Visibility API-related patterns or observations.",
    "canvas_fingerprint_intent": "Whether source patterns or observations indicate Canvas use associated with browser fingerprinting.",
    "webgl_fingerprint_intent": "Whether source patterns or observations indicate WebGL use associated with graphics-based fingerprinting.",
    "storage_access_count": "The estimated number of accesses to browser storage mechanisms.",
    "cookie_access_count": "The estimated number of accesses to browser cookies.",
    "browser_fingerprint_intent": "Whether the collected source or observations indicate access to multiple browser characteristics commonly used for fingerprinting.",

    # Script and observation metadata
    "total_scripts_loaded": "The number of scripts collected by the dynamic-analysis pipeline; this does not necessarily mean every script executed successfully.",
    "external_script_count": "The number of external scripts successfully collected by the dynamic-analysis pipeline.",
    "unique_api_count": "The number of distinct API names present in the parsed runtime observations.",
    "observation_count": "The total number of runtime observations extracted by the dynamic-analysis pipeline.",
}


def get_feature_description(feature_name):
    """Return the explanation for a Static feature, with a neutral fallback."""
    return STATIC_FEATURE_EXPLANATIONS.get(
        feature_name,
        "This feature contributed to the model's risk assessment.",
    )


def get_dynamic_feature_description(feature_name):
    """Return the explanation for a Dynamic feature, with a neutral fallback."""
    return DYNAMIC_FEATURE_EXPLANATIONS.get(
        feature_name,
        "This feature contributed to the dynamic model's risk assessment.",
    )
