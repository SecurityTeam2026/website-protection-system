import importlib.util
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]

ORIGINAL_FILE = (
    PROJECT_ROOT
    / "companion/feature_extractor/static_extractor.py.backup"
)

OPTIMIZED_FILE = (
    PROJECT_ROOT
    / "companion/feature_extractor/static_extractor.py"
)

HTML_SAMPLE = b"""
<html>
<head>
    <title>Security Test</title>
    <style>.hidden { display: none; }</style>
    <script>var x = atob("dGVzdA==");</script>
</head>
<body>
    <div class="container">
        <span>Welcome</span>
        <img src="logo.png">
        <iframe hidden src="frame.html"></iframe>
        <form action="/login">
            <input type="password">
            <input type="text">
        </form>
        <a href="#">Empty link</a>
        <a href="https://example.org">External link</a>
        <object></object>
        <embed>
        <audio></audio>
        <video></video>
        <noscript>JavaScript required</noscript>
        <template><div>Template</div></template>
    </div>
</body>
</html>
"""

PAGE_URL = "https://example.com"


def load_extractor(path, module_name):
    from importlib.machinery import SourceFileLoader

    loader = SourceFileLoader(module_name, str(path))

    spec = importlib.util.spec_from_loader(
        module_name,
        loader,
    )

    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    loader.exec_module(module)

    return module


original = load_extractor(
    ORIGINAL_FILE,
    "original_static_extractor",
)

optimized = load_extractor(
    OPTIMIZED_FILE,
    "optimized_static_extractor",
)

original_features = original.extract_html_features(
    HTML_SAMPLE,
    PAGE_URL,
)

optimized_features = optimized.extract_html_features(
    HTML_SAMPLE,
    PAGE_URL,
)

original_names = list(original_features.keys())
optimized_names = list(optimized_features.keys())

print("Original feature count:", len(original_names))
print("Optimized feature count:", len(optimized_names))
print("Feature order identical:", original_names == optimized_names)

differences = []

for name in original_names:
    if name not in optimized_features:
        differences.append(
            (name, original_features[name], "MISSING")
        )
    elif original_features[name] != optimized_features[name]:
        differences.append(
            (
                name,
                original_features[name],
                optimized_features[name],
            )
        )

for name in optimized_names:
    if name not in original_features:
        differences.append(
            (name, "MISSING", optimized_features[name])
        )

if differences:
    print("\nDIFFERENCES FOUND:")
    for item in differences:
        print(item)

    print("\nRESULT: FAIL")
    sys.exit(1)

print("Different values: 0")
print("\nRESULT: PASS")
