import csv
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
FAILURE_FILE = RESULTS / "benchmark_failures.csv"
ERROR_LOG = RESULTS / "benchmark_2000_urls_stderr.log"

TARGET_SUCCESS = 2000
TIMEOUT_SECONDS = 900
MAX_MESSAGE_SIZE = 1024 * 1024
FINAL_STAGES = {"analysis_complete", "high_static_risk", "static_complete"}


def read_exact(fd, size, deadline):
    data = bytearray()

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


def is_terminal(message):
    return (
        message.get("stage") in FINAL_STAGES
        or message.get("success") is False
    )


def start_companion(stderr_file):
    return subprocess.Popen(
        [sys.executable, "-u", str(HOST)],
        cwd=ROOT,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=stderr_file,
        bufsize=0,
    )


def stop_companion(process):
    if process is None:
        return

    if process.poll() is None:
        process.kill()

    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass

    for stream in (process.stdin, process.stdout):
        if stream and not stream.closed:
            stream.close()


def main():
    if not URL_FILE.exists():
        raise FileNotFoundError(f"Missing URL file: {URL_FILE}")

    urls = [
        line.strip()
        for line in URL_FILE.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    if len(urls) < TARGET_SUCCESS:
        raise ValueError(
            f"Need at least {TARGET_SUCCESS} URLs, found {len(urls)}."
        )

    if not HOST.exists():
        raise FileNotFoundError(f"Missing Companion host: {HOST}")

    RESULTS.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    for output_file in (CSV_FILE, FAILURE_FILE):
        if output_file.exists():
            backup = output_file.with_name(
                output_file.stem + "_previous_" + timestamp + output_file.suffix
            )
            shutil.move(str(output_file), str(backup))
            print(f"Previous file backed up to: {backup}")

    completed = 0
    failed = 0
    attempted = 0
    start = time.monotonic()
    process = None

    print(f"Available URLs: {len(urls)}")
    print(f"Target successful analyses: {TARGET_SUCCESS}")
    print("Only analysis_complete will count as success.")
    print("Starting Python Companion...")

    with ERROR_LOG.open("w", encoding="utf-8") as error_file, \
         FAILURE_FILE.open("w", newline="", encoding="utf-8") as failure_file:

        failure_writer = csv.DictWriter(
            failure_file,
            fieldnames=["attempt", "url", "timestamp", "stages", "reason"],
        )
        failure_writer.writeheader()

        process = start_companion(error_file)

        try:
            for index, url in enumerate(urls, start=1):
                if completed >= TARGET_SUCCESS:
                    break

                attempted += 1
                stages = []
                failure_reason = None

                try:
                    if process.poll() is not None:
                        process = start_companion(error_file)

                    payload = json.dumps(
                        {"action": "analyze_static", "url": url},
                        ensure_ascii=False,
                    ).encode("utf-8")

                    if len(payload) > MAX_MESSAGE_SIZE:
                        raise ValueError("Native Messaging request is too large.")

                    process.stdin.write(
                        struct.pack("<I", len(payload)) + payload
                    )
                    process.stdin.flush()

                    deadline = time.monotonic() + TIMEOUT_SECONDS

                    while True:
                        header = read_exact(process.stdout.fileno(), 4, deadline)
                        length = struct.unpack("<I", header)[0]

                        if length <= 0 or length > MAX_MESSAGE_SIZE:
                            raise ValueError(
                                f"Invalid response length: {length}"
                            )

                        response = json.loads(
                            read_exact(
                                process.stdout.fileno(), length, deadline
                            ).decode("utf-8")
                        )

                        if not isinstance(response, dict):
                            raise ValueError("Invalid Companion response.")

                        stage = response.get("stage", "unknown")
                        stages.append(stage)

                        if not is_terminal(response):
                            continue

                        if (
                            response.get("success") is True
                            and stage == "analysis_complete"
                        ):
                            completed += 1
                        else:
                            failure_reason = (
                                response.get("error")
                                or f"Incomplete pipeline terminal stage: {stage}"
                            )
                        break

                except Exception as exc:
                    failure_reason = f"{type(exc).__name__}: {exc}"
                    stop_companion(process)
                    process = start_companion(error_file)

                if failure_reason is not None:
                    failed += 1
                    failure_writer.writerow({
                        "attempt": index,
                        "url": url,
                        "timestamp": datetime.now().astimezone().isoformat(),
                        "stages": json.dumps(stages),
                        "reason": failure_reason,
                    })
                    failure_file.flush()

                if attempted % 10 == 0 or completed >= TARGET_SUCCESS:
                    elapsed = time.monotonic() - start
                    print(
                        f"Attempted: {attempted} | "
                        f"Success: {completed}/{TARGET_SUCCESS} | "
                        f"Errors: {failed} | "
                        f"Elapsed: {elapsed / 60:.1f} min",
                        flush=True,
                    )

            elapsed = time.monotonic() - start

            print("\nBenchmark finished.")
            print(f"URLs attempted: {attempted}")
            print(f"Complete successful analyses: {completed}")
            print(f"Failed/incomplete analyses: {failed}")
            print(f"Elapsed: {elapsed / 60:.2f} minutes")
            print(f"Metrics CSV: {CSV_FILE}")
            print(f"Failure CSV: {FAILURE_FILE}")
            print(f"Companion stderr: {ERROR_LOG}")

            if completed < TARGET_SUCCESS:
                print(
                    f"WARNING: URL list exhausted before reaching "
                    f"{TARGET_SUCCESS} successful analyses."
                )
                sys.exit(1)

        finally:
            stop_companion(process)


if __name__ == "__main__":
    main()
