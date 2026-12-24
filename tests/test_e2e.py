
import json
import sys
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent

EXTENSION_ID = "pdapmkmlkdgenfokekaggcnbjpceaoil"
EXTENSION_PATH = str(ROOT / "extension")
TEST_URL = "https://example.com/"
PROFILE_PATH = "/tmp/wps-native-test-profile-fresh"


def print_json(title, data):
    print("\n" + "=" * 70)
    print(title)
    print("=" * 70)
    print(json.dumps(data, indent=4, ensure_ascii=False, default=str))
    sys.stdout.flush()


def print_prediction(result):
    print("\n" + "=" * 70)
    print("PREDICTION RESULT")
    print("=" * 70)

    for key in ("success", "stage", "decision", "message", "error"):
        print(f"{key}: {result.get(key)}")

    static = result.get("static")

    if isinstance(static, dict):
        print("\nSTATIC PREDICTION")
        print("Label:", static.get("label"))
        print("Risk:", static.get("static_risk"))
        print("Explanation class:", static.get("explanation_class"))

        print("\nPROBABILITIES")
        for name, value in static.get("probabilities", {}).items():
            print(f"{name}: {value}")

    print_json("DYNAMIC RESULT", result.get("dynamic"))
    print_json("META RESULT", result.get("meta"))


def main():
    print("Starting E2E diagnostic...")
    print("Extension:", EXTENSION_PATH)
    print("URL:", TEST_URL)
    print("Profile:", PROFILE_PATH)

    with sync_playwright() as p:
        context = p.chromium.launch_persistent_context(
            user_data_dir=PROFILE_PATH,
            channel="chromium",
            headless=True,
            args=[
                f"--disable-extensions-except={EXTENSION_PATH}",
                f"--load-extension={EXTENSION_PATH}",
            ],
        )

        try:
            page = context.new_page()
            page.goto(
                TEST_URL,
                wait_until="domcontentloaded",
                timeout=60000,
            )
            page.bring_to_front()

            workers = context.service_workers

            if not workers:
                worker = context.wait_for_event(
                    "serviceworker",
                    timeout=20000,
                )
            else:
                worker = workers[0]

            print("\nService Worker:", worker.url)

            if not worker.url.startswith(
                f"chrome-extension://{EXTENSION_ID}/"
            ):
                raise RuntimeError("Unexpected Service Worker")

            # Inspect the actual runtime functions.
            runtime = worker.evaluate("""
                () => ({
                    workerUrl: self.location.href,
                    connectToPython:
                        typeof connectToPython === "function"
                        ? connectToPython.toString()
                        : "NOT_FOUND",
                    analyzeTab:
                        typeof analyzeTab === "function"
                        ? analyzeTab.toString()
                        : "NOT_FOUND",
                    terminalStages:
                        typeof connectToPython === "function"
                        ? connectToPython.toString().includes(
                            '"analysis_complete"'
                          )
                        : false
                })
            """)

            print_json("LIVE SERVICE WORKER RUNTIME", runtime)

            # Run analysis and capture progress messages.
            output = worker.evaluate("""
                async () => {
                    const progress = [];

                    await saveProtectionState(true);

                    const tabs = await chrome.tabs.query({
                        active: true,
                        currentWindow: true
                    });

                    const tab = tabs[0];

                    if (!tab || !tab.url.startsWith("http")) {
                        throw new Error("Active HTTP tab not found");
                    }

                    const result = await analyzeTab(
                        tab.id,
                        tab.url,
                        message => {
                            progress.push({
                                receivedAt: Date.now(),
                                message: message
                            });
                        }
                    );

                    return {
                        url: tab.url,
                        result: result,
                        progress: progress
                    };
                }
            """)

            print("\nAnalyzed URL:", output.get("url"))

            print_json(
                "ALL RECEIVED PROGRESS MESSAGES",
                output.get("progress"),
            )

            result = output.get("result") or {}

            print_prediction(result)

            print_json("FINAL SERVICE WORKER RESPONSE", result)

            stage = result.get("stage")

            print("\n" + "=" * 70)
            print("VALIDATION")
            print("=" * 70)

            if stage == "analysis_complete":
                print("FINAL ANALYSIS: PASS")
                print("E2E PIPELINE: PASS")

            elif stage == "static_complete":
                print("STATIC ANALYSIS: RECEIVED")
                print("FINAL ANALYSIS: NOT RECEIVED")
                print("E2E PIPELINE: INCOMPLETE")

            else:
                print("E2E PIPELINE: FAIL")
                print("Stage:", stage)
                print("Error:", result.get("error"))

        finally:
            context.close()


if __name__ == "__main__":
    main()
