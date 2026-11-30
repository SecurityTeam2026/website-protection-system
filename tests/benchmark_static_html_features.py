
import importlib.util
import sys
import time
import statistics
from pathlib import Path
from importlib.machinery import SourceFileLoader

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
    <title>Benchmark Test</title>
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
RUNS = 100


def load_extractor(path, module_name):
    loader = SourceFileLoader(module_name, str(path))
    spec = importlib.util.spec_from_loader(module_name, loader)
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

# Warm-up
for _ in range(5):
    original.extract_html_features(HTML_SAMPLE, PAGE_URL)
    optimized.extract_html_features(HTML_SAMPLE, PAGE_URL)


def benchmark(function):
    timings = []

    for _ in range(RUNS):
        start = time.perf_counter()
        function(HTML_SAMPLE, PAGE_URL)
        elapsed = time.perf_counter() - start
        timings.append(elapsed * 1000)

    return statistics.mean(timings), min(timings)


original_avg, original_min = benchmark(
    original.extract_html_features
)

optimized_avg, optimized_min = benchmark(
    optimized.extract_html_features
)

original_result = original.extract_html_features(
    HTML_SAMPLE, PAGE_URL
)

optimized_result = optimized.extract_html_features(
    HTML_SAMPLE, PAGE_URL
)

same_features = (
    list(original_result.keys()) == list(optimized_result.keys())
    and original_result == optimized_result
)

improvement = (
    (original_avg - optimized_avg) / original_avg * 100
    if original_avg > 0 else 0
)

print("\n========== STATIC HTML BENCHMARK ==========")
print(f"Runs per version: {RUNS}")
print(f"Original average: {original_avg:.4f} ms")
print(f"Optimized average: {optimized_avg:.4f} ms")
print(f"Original minimum: {original_min:.4f} ms")
print(f"Optimized minimum: {optimized_min:.4f} ms")
print(f"Speed improvement: {improvement:.2f}%")
print(f"Feature count: {len(optimized_result)}")
print(f"Feature values identical: {same_features}")

print("\nRESULT:", "PASS" if same_features else "FAIL")
