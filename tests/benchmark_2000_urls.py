import json
import os
import select
import shutil
import struct
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOST = ROOT / "companion/native_messaging/host.py"
URL_FILE = ROOT / "benchmark_2000_urls.txt"
RESULTS = ROOT / "results"
CSV_FILE = RESULTS / "performance_2000_urls_detailed.csv"
ERROR_LOG = RESULTS / "benchmark_2000_urls_stderr.log"

TIMEOUT_SECONDS = 900
FINAL_STAGES = {"high_static_risk", "analysis_complete"}


def read_exact(fd, size, timeout=TIMEOUT_SECONDS):
    data = bytearray()
    deadline = time.monotonic() + timeout

    while len(data) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Waiting for Companion response timed out.")

        ready, _, _ = select.select([fd], [], [], remaining)
        if not ready:
            raise TimeoutError("Waiting for Companion response timed out.")

        chunk = os.read(fd, size - len(data))
        if not chunk:
            raise EOFError("Python Companion closed its output.")

        data.extend(chunk)

    return bytes(data)


def is_final(message):
    return (
        message.get("stage") in FINAL_STAGES
        or (
            message.get("stage") == "static_complete"
            and message.get("decision") == "static_only"
        )
        or message.get("success") is False
    )


def main():
    if not URL_FILE.exists():
        raise FileNotFoundError(f"Missing URL file: {URL_FILE}")

    urls = [
        line.strip()
        for line in URL_FILE.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ][:2000]

    if len(urls) != 2000:
        raise ValueError(f"Expected 2000 URLs, found {len(urls)}")

    if not HOST.exists():
        raise FileNotFoundError(f"Missing Companion host: {HOST}")

    RESULTS.mkdir(parents=True, exist_ok=True)

    if CSV_FILE.exists():
        backup = RESULTS / (
            "performance_2000_urls_previous_"
            + datetime.now().strftime("%Y%m%d_%H%M%S")
            + ".csv"
        )
        shutil.move(str(CSV_FILE), str(backup))
        print(f"Previous CSV backed up to: {backup}")

    print("Starting Python Companion...")
    start = time.monotonic()
    completed = 0
    failed = 0

    with ERROR_LOG.open("w", encoding="utf-8") as error_file:
        process = subprocess.Popen(
            [sys.executable, "-u", str(HOST)],
            cwd=ROOT,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=error_file,
            bufsize=0,
        )

        try:
            output_fd = process.stdout.fileno()

            for index, url in enumerate(urls, start=1):
                payload = json.dumps(
                    {"action": "analyze_static", "url": url},
                    ensure_ascii=False,
                ).encode("utf-8")

                if len(payload) > 1024 * 1024:
                    raise ValueError(f"Message too large at URL {index}")

                process.stdin.write(struct.pack("<I", len(payload)) + payload)
                process.stdin.flush()

                stages = []

                while True:
                    header = read_exact(output_fd, 4)
                    length = struct.unpack("<I", header)[0]

                    if length <= 0 or length > 1024 * 1024:
                        raise ValueError(
                            f"Invalid response length at URL {index}: {length}"
                        )

                    response = json.loads(
                        read_exact(output_fd, length).decode("utf-8")
                    )

                    if not isinstance(response, dict):
                        raise ValueError(
                            f"Invalid response at URL {index}"
                        )

                    stages.append(response.get("stage", "unknown"))

                    if is_final(response):
                        if response.get("success") is True:
                            completed += 1
                        else:
                            failed += 1
                        break

                if index % 10 == 0 or index == len(urls):
                    elapsed = time.monotonic() - start
                    print(
                        f"Progress: {index}/2000 | "
                        f"Success: {completed} | Errors: {failed} | "
                        f"Elapsed: {elapsed / 60:.1f} min",
                        flush=True,
                    )

        except Exception:
            process.kill()
            raise

        finally:
            if process.stdin and not process.stdin.closed:
                process.stdin.close()

        return_code = process.wait(timeout=10)

    elapsed = time.monotonic() - start

    print("\nBenchmark process finished.")
    print(f"Companion exit code: {return_code}")
    print(f"Completed successfully: {completed}")
    print(f"Failed analyses: {failed}")
    print(f"Total elapsed: {elapsed / 60:.2f} minutes")
    print(f"Metrics CSV: {CSV_FILE}")
    print(f"Companion error log: {ERROR_LOG}")


if __name__ == "__main__":
    main()