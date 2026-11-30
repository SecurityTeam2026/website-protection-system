
import json
import struct
import sys
import traceback
import time
import psutil
import threading
import csv
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

MAX_MESSAGE_SIZE = 1024 * 1024
_predictor = None
# Performance measurement configuration
BENCHMARK_MODE = True

METRICS_DIR = PROJECT_ROOT / "results"
METRICS_FILE = METRICS_DIR / "performance_2000_urls_detailed.csv"

class ResourceMonitor:
    def __init__(self):
        self.process = psutil.Process()
        self.start_time = time.perf_counter()

        self._process_cpu = {}
        self._process_cpu_baseline = {}

        # Record CPU time at the beginning of this URL analysis.
        for process in self._get_process_tree():
            try:
                identity = (process.pid, process.create_time())
                cpu_times = process.cpu_times()
                cpu_seconds = sum(cpu_times[:2])

                self._process_cpu_baseline[identity] = cpu_seconds
                self._process_cpu[identity] = cpu_seconds
            except psutil.Error:
                continue

        self.start_ram_mb = self._current_tree_ram_mb()
        self.peak_ram_mb = self.start_ram_mb

        self._stop_event = threading.Event()
        self._thread = threading.Thread(
            target=self._sample_resources,
            daemon=True,
        )
        self._thread.start()

    def _get_process_tree(self):
        processes = [self.process]

        try:
            processes.extend(self.process.children(recursive=True))
        except psutil.Error:
            pass

        return processes

    def _current_tree_ram_mb(self):
        total_bytes = 0

        for process in self._get_process_tree():
            try:
                total_bytes += process.memory_info().rss
            except psutil.Error:
                continue

        return total_bytes / (1024 ** 2)

    def _sample_resources(self):
        while not self._stop_event.wait(0.05):
            total_ram = 0

            for process in self._get_process_tree():
                try:
                    identity = (process.pid, process.create_time())
                    cpu_times = process.cpu_times()
                    cpu_seconds = sum(cpu_times[:2])

                    # New child processes start with a zero baseline.
                    self._process_cpu_baseline.setdefault(identity, 0.0)

                    self._process_cpu[identity] = max(
                        self._process_cpu.get(identity, 0.0),
                        cpu_seconds,
                    )

                    total_ram += process.memory_info().rss

                except psutil.Error:
                    continue

            ram_mb = total_ram / (1024 ** 2)
            self.peak_ram_mb = max(self.peak_ram_mb, ram_mb)

    def stop_without_logging(self):
        self._stop_event.set()
        self._thread.join(timeout=1)

    def finish(self):
        elapsed = time.perf_counter() - self.start_time

        self._stop_event.set()
        self._thread.join(timeout=1)

        end_ram_bytes = 0

        for process in self._get_process_tree():
            try:
                identity = (process.pid, process.create_time())
                cpu_times = process.cpu_times()
                cpu_seconds = sum(cpu_times[:2])

                self._process_cpu_baseline.setdefault(identity, 0.0)

                self._process_cpu[identity] = max(
                    self._process_cpu.get(identity, 0.0),
                    cpu_seconds,
                )

                end_ram_bytes += process.memory_info().rss

            except psutil.Error:
                continue

        total_cpu_seconds = sum(
            max(
                0.0,
                cpu_seconds - self._process_cpu_baseline.get(identity, 0.0),
            )
            for identity, cpu_seconds in self._process_cpu.items()
        )

        end_ram_mb = end_ram_bytes / (1024 ** 2)
        self.peak_ram_mb = max(self.peak_ram_mb, end_ram_mb)

        cpu_percent = (
            total_cpu_seconds / elapsed * 100
            if elapsed > 0 else 0
        )

        return {
            "total_latency_ms": round(elapsed * 1000, 2),
            "start_ram_mb": round(self.start_ram_mb, 2),
            "end_ram_mb": round(end_ram_mb, 2),
            "peak_ram_mb": round(self.peak_ram_mb, 2),
            "peak_ram_delta_mb": round(
                max(0, self.peak_ram_mb - self.start_ram_mb), 2
            ),
            "avg_cpu_percent": round(cpu_percent, 2),
        }

def read_exact(size):
    chunks = []
    remaining = size

    while remaining:
        chunk = sys.stdin.buffer.read(remaining)

        if not chunk:
            raise ValueError("Incomplete Native Messaging message")

        chunks.append(chunk)
        remaining -= len(chunk)

    return b"".join(chunks)


_pending_monitor = None


def read_message():
    global _pending_monitor

    _pending_monitor = None

    raw_length = sys.stdin.buffer.read(4)

    if not raw_length:
        return None

    if len(raw_length) != 4:
        raw_length += read_exact(4 - len(raw_length))

    message_length = struct.unpack("<I", raw_length)[0]

    if message_length <= 0 or message_length > MAX_MESSAGE_SIZE:
        raise ValueError("Invalid message size")

    monitor = ResourceMonitor() if BENCHMARK_MODE else None

    try:
        raw_message = read_exact(message_length)
        message = json.loads(raw_message.decode("utf-8"))
        _pending_monitor = monitor
        return message
    except Exception:
        if monitor is not None:
            monitor.stop_without_logging()
        raise


_active_monitor = None
_active_url = None
_active_stage_timings = {}



def send_message(message):
    global _active_monitor, _active_url, _active_stage_timings

    encoded = json.dumps(
        message,
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")

    sys.stdout.buffer.write(struct.pack("<I", len(encoded)))
    sys.stdout.buffer.write(encoded)
    sys.stdout.buffer.flush()

    if not BENCHMARK_MODE or _active_monitor is None:
        return

    stage = message.get("stage")
    is_final = (
        stage in ("high_static_risk", "analysis_complete")
        or (
            stage == "static_complete"
            and message.get("decision") == "static_only"
        )
        or message.get("success") is False
    )

    if not is_final:
        return

    monitor = _active_monitor
    url = _active_url

    try:
        metrics = monitor.finish()

        METRICS_DIR.mkdir(parents=True, exist_ok=True)

        row = {
            "url": url,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "final_stage": stage,
            "status": "success" if message.get("success") else "error",
            **_active_stage_timings,
            **metrics,
        }

        file_exists = METRICS_FILE.exists()

        with METRICS_FILE.open(
            "a",
            newline="",
            encoding="utf-8",
        ) as file:
            fieldnames = [
                "url",
                "timestamp",
                "final_stage",
                "status",
                "static_extraction_ms",
                "static_prediction_ms",
                "dynamic_extraction_ms",
                "dynamic_prediction_ms",
                "meta_prediction_ms",
                "total_latency_ms",
                "start_ram_mb",
                "end_ram_mb",
                "peak_ram_mb",
                "peak_ram_delta_mb",
                "avg_cpu_percent",
            ]

            writer = csv.DictWriter(
                file,
                fieldnames=fieldnames,
                extrasaction="ignore",
            )

            if not file_exists:
                writer.writeheader()

            writer.writerow(row)

    except Exception as exc:
        print(
            f"Performance metrics logging failed: {exc}",
            file=sys.stderr,
            flush=True,
        )

    finally:
        _active_monitor = None
        _active_url = None
        _active_stage_timings = {}

def get_predictor():
    global _predictor

    if _predictor is None:
        from companion.inference.predictor import WebsitePredictor
        _predictor = WebsitePredictor()

    return _predictor


def send_error(stage, error, static=None):
    response = {
        "success": False,
        "stage": stage,
        "decision": "unknown",
        "error": str(error),
    }

    if static is not None:
        response["static"] = static

    send_message(response)

def analyze_static(message):
    global _active_stage_timings
    stage_timings = _active_stage_timings
    url = message.get("url")

    if not isinstance(url, str) or not url.strip():
        send_error("validation", "A valid URL is required.")
        return

    if len(url) > 2048:
        send_error("validation", "URL exceeds the maximum length.")
        return

    # Stage 1: Fetch HTML and extract Static features.
    try:
        from companion.feature_extractor.static_extractor import (
            extract_static_analysis_data,
        )

        stage_start = time.perf_counter()

        static_data = extract_static_analysis_data(url)

        stage_timings["static_extraction_ms"] = round(
            (time.perf_counter() - stage_start) * 1000, 2
        )

    except Exception as exc:
        print(
            f"Static extraction failed: {exc}",
            file=sys.stderr,
            flush=True,
        )
        send_error("static_extraction", exc)
        return

    # Stage 2: Run Static ML.
    try:
        predictor = get_predictor()
        static_features = static_data["features"]

        stage_start = time.perf_counter()

        static_prediction = predictor.predict_static(static_features)

        stage_timings["static_prediction_ms"] = round(
            (time.perf_counter() - stage_start) * 1000, 2
        )

    except Exception as exc:
        print(
            f"Static inference failed: {exc}",
            file=sys.stderr,
            flush=True,
        )
        send_error("static_inference", exc)
        return

    static_decision = static_prediction.get("decision")

    static_response = {
        "success": True,
        "stage": (
            "benchmark_static_complete"
            if BENCHMARK_MODE
            else "static_complete"
        ),
        "decision": (
            "continue_dynamic"
            if BENCHMARK_MODE
            else static_decision
        ),
        "static": static_prediction,
        "feature_count": len(static_features),
    }

    # Production keeps the original Static Risk thresholds.
    # Benchmark Mode forces Dynamic Analysis for valid Static results.
    if not BENCHMARK_MODE:
        if static_decision == "static_only":
            send_message(static_response)
            return

        if static_decision == "high_risk_block_dynamic":
            send_message({
                **static_response,
                "stage": "high_static_risk",
                "decision": "ask_user",
            })
            return

    # Only recognized Static decisions may continue.
    valid_decisions = {
        "static_only",
        "high_risk_block_dynamic",
        "continue_dynamic",
    }

    if static_decision not in valid_decisions:
        send_error(
            "static_failed",
            f"Unexpected Static decision: {static_decision}",
            static_prediction,
        )
        return

    # Send Static result before starting Dynamic Analysis.
    send_message(static_response)

    # Stage 4: Notify Extension that Dynamic Analysis has started.
    send_message({
        "success": True,
        "stage": "dynamic_started",
        "decision": "pending_dynamic",
        "message": "Dynamic Analysis is in progress.",
    })

    # Stage 5: Run JSDet and extract the 42 Dynamic features.
    try:
        from companion.feature_extractor.dynamic_extractor import (
            analyze_dynamic,
        )

        stage_start = time.perf_counter()

        dynamic_analysis = analyze_dynamic(
            static_data["html_bytes"],
            static_data["final_url"],
        )

        stage_timings["dynamic_extraction_ms"] = round(
            (time.perf_counter() - stage_start) * 1000, 2
        )

    except Exception as exc:
        print(
            f"Dynamic Analysis failed: {exc}",
            file=sys.stderr,
            flush=True,
        )
        send_error("dynamic_failed", exc, static_prediction)
        return

    if not isinstance(dynamic_analysis, dict):
        send_error(
            "dynamic_failed",
            "Dynamic Analysis returned an invalid result.",
            static_prediction,
        )
        return

    if (
        dynamic_analysis.get("success") is not True
        or dynamic_analysis.get("is_complete") is not True
    ):
        send_error(
            "dynamic_failed",
            dynamic_analysis.get(
                "error",
                "Dynamic Analysis is incomplete. Prediction was skipped.",
            ),
            static_prediction,
        )
        return

    # Stage 6: Strictly validate the original Dynamic model schema.
    try:
        expected_names = list(predictor.dynamic_features)
        actual_names = list(dynamic_analysis["feature_names"])
        dynamic_features = dynamic_analysis["features"]

        if actual_names != expected_names:
            raise ValueError(
                "Dynamic feature names or order do not match the model."
            )

        if not isinstance(dynamic_features, dict):
            raise ValueError("Dynamic features must be a dictionary.")

        if list(dynamic_features.keys()) != expected_names:
            raise ValueError(
                "Dynamic feature dictionary does not match model schema."
            )

        if len(expected_names) != 42:
            raise ValueError(
                f"Expected 42 Dynamic features, got {len(expected_names)}."
            )

        if dynamic_analysis.get("feature_count") != 42:
            raise ValueError("Dynamic feature count is not 42.")

        if dynamic_analysis.get("missing_features"):
            raise ValueError("Dynamic Analysis has missing features.")

    except Exception as exc:
        send_error("dynamic_failed", exc, static_prediction)
        return

    # Stage 7: Run Dynamic ML only with complete, validated features.
    try:
        stage_start = time.perf_counter()

        dynamic_prediction = predictor.predict_dynamic(dynamic_features)

        stage_timings["dynamic_prediction_ms"] = round(
            (time.perf_counter() - stage_start) * 1000, 2
        )

    except Exception as exc:
        print(
            f"Dynamic inference failed: {exc}",
            file=sys.stderr,
            flush=True,
        )
        send_error("dynamic_failed", exc, static_prediction)
        return

    send_message({
        "success": True,
        "stage": "dynamic_complete",
        "decision": "pending_meta",
        "static": static_prediction,
        "dynamic": dynamic_prediction,
        "feature_count": 42,
    })

    # Stage 8: Meta-Classifier runs only when both predictions exist.
    try:
        stage_start = time.perf_counter()

        meta_prediction = predictor.predict_meta(
            static_prediction,
            dynamic_prediction,
        )

        stage_timings["meta_prediction_ms"] = round(
            (time.perf_counter() - stage_start) * 1000, 2
        )

    except Exception as exc:
        print(
            f"Meta inference failed: {exc}",
            file=sys.stderr,
            flush=True,
        )
        send_error("meta_failed", exc, static_prediction)
        return

    # Stage 9: Final decision.
    threat_classes = set(predictor.THREAT_CLASSES)
    final_label = meta_prediction.get("label")

    if final_label not in threat_classes and final_label != "benign":
        send_error(
            "meta_failed",
            f"Unexpected Meta-Classifier label: {final_label}",
            static_prediction,
        )
        return

    final_decision = (
        "dangerous"
        if final_label in threat_classes
        else "benign"
    )

    send_message({
        "success": True,
        "stage": "analysis_complete",
        "decision": final_decision,
        "static": static_prediction,
        "dynamic": dynamic_prediction,
        "meta": meta_prediction,
    })


def handle_message(message):
    if not isinstance(message, dict):
        return {
            "success": False,
            "stage": "validation",
            "decision": "unknown",
            "error": "Message must be a JSON object.",
        }

    action = message.get("action")

    if action == "ping":
        return {
            "success": True,
            "message": "Python Companion is running.",
        }

    if action == "analyze_static":
        analyze_static(message)
        return None

    return {
        "success": False,
        "stage": "validation",
        "decision": "unknown",
        "error": f"Unsupported action: {action}",
    }


def main():
    global _active_monitor, _active_url, _pending_monitor, _active_stage_timings

    while True:
        try:
            message = read_message()
            pending_monitor = _pending_monitor
            _pending_monitor = None

            if message is None:
                if pending_monitor is not None:
                    pending_monitor.stop_without_logging()
                break

            if (
                BENCHMARK_MODE
                and isinstance(message, dict)
                and message.get("action") == "analyze_static"
            ):
                url = message.get("url")

                if isinstance(url, str) and url.strip() and len(url) <= 2048:
                    _active_monitor = pending_monitor
                    _active_url = url
                    _active_stage_timings = {}
                else:
                    if pending_monitor is not None:
                        pending_monitor.stop_without_logging()
                    _active_monitor = None
                    _active_url = None
                    _active_stage_timings = {}
            else:
                if pending_monitor is not None:
                    pending_monitor.stop_without_logging()

            response = handle_message(message)

            # analyze_static sends its own streaming responses.
            if response is not None:
                send_message(response)

        except Exception as exc:
            if _pending_monitor is not None:
                _pending_monitor.stop_without_logging()
                _pending_monitor = None

            print(
                f"Native Messaging error: {exc}",
                file=sys.stderr,
                flush=True,
            )
            traceback.print_exc(file=sys.stderr)

            try:
                send_message({
                    "success": False,
                    "stage": "unknown",
                    "decision": "unknown",
                    "error": "Invalid or failed Native Messaging request.",
                })
            except Exception:
                break


if __name__ == "__main__":
    main()