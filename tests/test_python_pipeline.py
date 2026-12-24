import sys
import json
import struct
import subprocess
import threading
import time
from pathlib import Path
from datetime import datetime

ROOT = Path(__file__).resolve().parent
HOST = ROOT / "companion/native_messaging/host.py"
OUTPUT = ROOT / "python_pipeline_results1.json"

TIMEOUT = 300


def log(message):
    print(
        f"[{datetime.now().strftime('%H:%M:%S')}] {message}",
        flush=True
    )


def make_frame(data):
    payload = json.dumps(data).encode("utf-8")
    return struct.pack("<I", len(payload)) + payload


def read_exact(stream, size):
    chunks = []
    remaining = size

    while remaining:
        chunk = stream.read(remaining)
        if not chunk:
            if not chunks:
                return None
            raise EOFError("Incomplete Native Messaging frame")

        chunks.append(chunk)
        remaining -= len(chunk)

    return b"".join(chunks)


def read_message(stream):
    header = read_exact(stream, 4)

    if header is None:
        return None

    size = struct.unpack("<I", header)[0]

    if size <= 0 or size > 1024 * 1024:
        raise ValueError(f"Invalid message size: {size}")

    payload = read_exact(stream, size)

    if payload is None:
        raise EOFError("Missing message payload")

    return json.loads(payload.decode("utf-8"))


def print_prediction(name, prediction):
    if not prediction:
        log(f"{name}: SKIPPED")
        return

    log(f"{name} RESULT")

    for key in (
        "label",
        "decision",
        "static_risk",
        "dynamic_risk",
        "confidence",
    ):
        if key in prediction:
            log(f"  {key}: {prediction[key]}")

    probabilities = prediction.get("probabilities")

    if probabilities:
        log("  Probabilities:")

        for label, probability in probabilities.items():
            log(f"    {label}: {probability:.6f}")


def print_stage(message):
    stage = message.get("stage", "unknown")

    log("=" * 55)
    log(f"STAGE: {stage}")

    if stage == "static_complete":
        log(f"Feature count: {message.get('feature_count')}")
        log(f"Static decision: {message.get('decision')}")
        print_prediction("STATIC", message.get("static"))

    elif stage == "dynamic_started":
        log("Dynamic Analysis started")

    elif stage == "dynamic_complete":
        log(f"Dynamic feature count: {message.get('feature_count')}")
        print_prediction("STATIC", message.get("static"))
        print_prediction("DYNAMIC", message.get("dynamic"))

    elif stage == "analysis_complete":
        log(f"FINAL DECISION: {message.get('decision')}")
        print_prediction("STATIC", message.get("static"))
        print_prediction("DYNAMIC", message.get("dynamic"))
        print_prediction("META", message.get("meta"))

        if message.get("message"):
            log(message["message"])

    elif not message.get("success"):
        log(f"ERROR: {message.get('error')}")

    log("=" * 55)


def test_url(url):
    log("")
    log("#" * 65)
    log(f"TEST URL: {url}")
    log("#" * 65)

    process = subprocess.Popen(
        [sys.executable, "-u", str(HOST)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
    )

    stderr_lines = []

    def collect_stderr():
        for line in iter(process.stderr.readline, b""):
            text = line.decode("utf-8", errors="replace").rstrip()

            if text:
                stderr_lines.append(text)
                log(f"[HOST] {text}")

    stderr_thread = threading.Thread(
        target=collect_stderr,
        daemon=True,
    )
    stderr_thread.start()

    results = []
    start = time.monotonic()

    try:
        process.stdin.write(
            make_frame({
                "action": "analyze_static",
                "url": url,
            })
        )
        process.stdin.flush()
        process.stdin.close()

        while True:
            if time.monotonic() - start > TIMEOUT:
                raise TimeoutError(
                    f"Pipeline timeout after {TIMEOUT} seconds"
                )

            message = read_message(process.stdout)

            if message is None:
                break

            results.append(message)
            print_stage(message)

            if message.get("stage") in (
                "analysis_complete",
                "static_failed",
                "static_extraction",
                "static_inference",
                "model_initialization",
                "dynamic_failed",
                "meta_failed",
                "validation",
            ):
                if not message.get("success"):
                    break

        process.wait(timeout=10)
        stderr_thread.join(timeout=2)

        final = next(
            (
                item for item in reversed(results)
                if item.get("stage") == "analysis_complete"
            ),
            results[-1] if results else {},
        )

        success = (
            final.get("success", False)
            and final.get("stage") == "analysis_complete"
        )

        result = {
            "url": url,
            "success": success,
            "stages": [
                item.get("stage") for item in results
            ],
            "decision": final.get("decision"),
            "static": final.get("static"),
            "dynamic": final.get("dynamic"),
            "meta": final.get("meta"),
            "error": final.get("error"),
            "duration_seconds": round(
                time.monotonic() - start, 2
            ),
        }

        log(f"TOTAL TIME: {result['duration_seconds']} seconds")
        log(f"PIPELINE STATUS: {'PASS' if success else 'FAIL'}")

        return result

    except Exception as exc:
        process.kill()
        process.wait()
        stderr_thread.join(timeout=2)

        log(f"PIPELINE ERROR: {exc}")

        return {
            "url": url,
            "success": False,
            "error": str(exc),
            "stages": [
                item.get("stage") for item in results
            ],
            "host_logs": stderr_lines,
        }

    finally:
        if process.poll() is None:
            process.kill()


def main():
    if len(sys.argv) > 1:
        urls = sys.argv[1:]
    else:
        urls = ["https://example.com"]

    all_results = []

    for index, url in enumerate(urls, 1):
        log(f"URL {index}/{len(urls)}")
        result = test_url(url)
        all_results.append(result)

        with OUTPUT.open("w", encoding="utf-8") as file:
            json.dump(
                all_results,
                file,
                indent=2,
                ensure_ascii=False,
            )

    successful = sum(
        item["success"] for item in all_results
    )

    log("")
    log("=" * 65)
    log("FINAL PIPELINE SUMMARY")
    log("=" * 65)
    log(f"Total URLs: {len(all_results)}")
    log(f"Successful: {successful}")
    log(f"Failed: {len(all_results) - successful}")
    log(f"Results saved: {OUTPUT}")
    log("=" * 65)


if __name__ == "__main__":
    main()