
import json
import struct
import sys
import traceback
import multiprocessing
from pathlib import Path

# Native Messaging protocol must use the original stdout buffer.
PROTOCOL_OUT = sys.stdout.buffer
sys.stdout = sys.stderr

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

MAX_MESSAGE_SIZE = 1024 * 1024
_predictor = None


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


def read_message():
    """Read one Chrome Native Messaging frame."""
    raw_length = sys.stdin.buffer.read(4)

    if not raw_length:
        return None

    if len(raw_length) != 4:
        raw_length += read_exact(4 - len(raw_length))

    message_length = struct.unpack("<I", raw_length)[0]

    if message_length <= 0 or message_length > MAX_MESSAGE_SIZE:
        raise ValueError("Invalid message size")

    raw_message = read_exact(message_length)
    return json.loads(raw_message.decode("utf-8"))


def send_message(message):
    """Write one Native Messaging frame."""
    encoded = json.dumps(
        message,
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")

    PROTOCOL_OUT.write(struct.pack("<I", len(encoded)))
    PROTOCOL_OUT.write(encoded)
    PROTOCOL_OUT.flush()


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


def _dynamic_analysis_worker(html_bytes, final_url, result_pipe):
    """
    Run Dynamic Analysis inside a fresh Python process.
    JSDet will be initialized in this child process.
    """
    try:
        from companion.feature_extractor.dynamic_extractor import (
            analyze_dynamic,
        )

        result = analyze_dynamic(html_bytes, final_url)

        result_pipe.send({
            "success": True,
            "result": result,
        })

    except Exception as exc:
        result_pipe.send({
            "success": False,
            "error": str(exc),
            "traceback": traceback.format_exc(),
        })

    finally:
        result_pipe.close()


def run_dynamic_in_new_process(html_bytes, final_url):
    """
    Create a fresh process for every Dynamic Analysis.
    Wait for it to finish before returning.
    """
    ctx = multiprocessing.get_context("spawn")

    receive_pipe, send_pipe = ctx.Pipe(duplex=False)

    process = ctx.Process(
        target=_dynamic_analysis_worker,
        args=(html_bytes, final_url, send_pipe),
        name="dynamic-jsdet-process",
    )

    process.start()
    send_pipe.close()

    try:
        if not receive_pipe.poll(900):
            process.terminate()
            process.join(timeout=5)

            raise TimeoutError(
                "Dynamic Analysis process timed out after 900 seconds."
            )

        response = receive_pipe.recv()

        process.join(timeout=10)

        if process.is_alive():
            process.terminate()
            process.join(timeout=5)

        if process.exitcode != 0:
            raise RuntimeError(
                f"Dynamic process exited with code {process.exitcode}."
            )

        if response.get("success") is not True:
            raise RuntimeError(
                response.get("error", "Dynamic process failed.")
            )

        return response["result"]

    finally:
        receive_pipe.close()

        if process.is_alive():
            process.terminate()
            process.join(timeout=5)


def analyze_static(message):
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

        static_data = extract_static_analysis_data(url)

    except Exception as exc:
        print(
            f"Static extraction failed: {exc}",
            file=sys.stderr,
            flush=True,
        )
        send_error("static_extraction", exc)
        return

    # Stage 2: Initialize models.
    try:
        predictor = get_predictor()

    except Exception as exc:
        print(
            f"Model initialization failed: {exc}",
            file=sys.stderr,
            flush=True,
        )
        send_error("model_initialization", exc)
        return

    # Stage 3: Run Static ML.
    try:
        static_features = static_data["features"]
        static_prediction = predictor.predict_static(static_features)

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
        "stage": "static_complete",
        "decision": static_decision,
        "static": static_prediction,
        "feature_count": len(static_features),
    }

    send_message(static_response)

    # Static-only decision: stop the pipeline.
    if static_decision == "static_only":
        final_label = static_prediction.get("label")

        final_decision = (
            "dangerous"
            if final_label in predictor.THREAT_CLASSES
            else "benign"
        )

        send_message({
            "success": True,
            "stage": "analysis_complete",
            "decision": final_decision,
            "static": static_prediction,
            "dynamic": None,
            "meta": None,
            "message": "Analysis completed using Static Model only.",
        })
        return

    # High-risk decision: stop Dynamic Analysis.
    if static_decision == "high_risk_block_dynamic":
        send_message({
            "success": True,
            "stage": "analysis_complete",
            "decision": "dangerous",
            "static": static_prediction,
            "dynamic": None,
            "meta": None,
            "message": "Dynamic Analysis skipped due to high Static risk.",
        })
        return

    if static_decision != "continue_dynamic":
        send_error(
            "static_failed",
            f"Unexpected Static decision: {static_decision}",
            static_prediction,
        )
        return
        
    send_message({
        "success": True,
        "stage": "dynamic_started",
        "decision": "pending_dynamic",
        "message": "Dynamic Analysis is in progress.",
    })

    # Stage 4: Run Dynamic Analysis in a fresh process.
    try:
        dynamic_analysis = run_dynamic_in_new_process(
            static_data["html_bytes"],
            static_data["final_url"],
        )

    except Exception as exc:
        print(
            f"Dynamic Analysis failed: {exc}",
            file=sys.stderr,
            flush=True,
        )
        send_error("dynamic_failed", exc, static_prediction)
        return

    # Stage 5: Strictly validate the original Dynamic model schema.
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

        expected_count = len(expected_names)

        if dynamic_analysis.get("feature_count") != expected_count:
            raise ValueError(
                f"Expected {expected_count} Dynamic features, "
                f"got {dynamic_analysis.get('feature_count')}."
            )

        if dynamic_analysis.get("missing_features"):
            raise ValueError("Dynamic Analysis has missing features.")

    except Exception as exc:
        send_error("dynamic_failed", exc, static_prediction)
        return

    # Stage 6: Run Dynamic ML only with complete, validated features.
    try:
        dynamic_prediction = predictor.predict_dynamic(dynamic_features)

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
        "feature_count": len(expected_names),
    })

    # Stage 7: Meta-Classifier runs only when both predictions exist.
    try:
        meta_prediction = predictor.predict_meta(
            static_prediction,
            dynamic_prediction,
        )

    except Exception as exc:
        print(
            f"Meta inference failed: {exc}",
            file=sys.stderr,
            flush=True,
        )
        send_error("meta_failed", exc, static_prediction)
        return

    # Stage 8: Final decision.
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
        "dangerous" if final_label in threat_classes else "benign"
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
    while True:
        try:
            message = read_message()

            if message is None:
                break

            response = handle_message(message)

            # analyze_static sends its own streaming responses.
            if response is not None:
                send_message(response)

        except Exception as exc:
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
