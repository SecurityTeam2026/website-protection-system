from pathlib import Path
from playwright.sync_api import sync_playwright, TimeoutError as PlaywrightTimeoutError

extension_id = "pdapmkmlkdgenfokekaggcnbjpceaoil"
extension_path = str(Path("extension").resolve())

with sync_playwright() as p:
    context = p.chromium.launch_persistent_context(
        user_data_dir="/tmp/wps-native-test-profile",
        channel="chromium",
        headless=True,
        args=[
            f"--disable-extensions-except={extension_path}",
            f"--load-extension={extension_path}",
        ],
    )

    try:
        page = context.new_page()
        popup_url = f"chrome-extension://{extension_id}/popup/popup.html"

        print("Opening popup...")
        page.goto(popup_url, wait_until="domcontentloaded", timeout=30000)
        page.locator("#status-text").wait_for(timeout=15000)

        try:
            page.wait_for_function(
                """() => {
                    const text = document.querySelector('#status-text')?.textContent || '';
                    return text.includes('đang hoạt động')
                        || text.includes('Không thể kết nối');
                }""",
                timeout=20000,
            )
        except PlaywrightTimeoutError:
            print("Connection check timed out.")

        print("Status:", page.locator("#status-text").inner_text())
        print("Message:", page.locator("#message").inner_text())

        page.locator("#check-button").click()
        page.wait_for_timeout(3000)

        status = page.locator("#status-text").inner_text()
        message = page.locator("#message").inner_text()

        print("\n========== RESULT ==========")
        print("Status:", status)
        print("Message:", message)
        print(
            "NATIVE MESSAGING: PASS"
            if "đang hoạt động" in status
            else "NATIVE MESSAGING: NOT CONNECTED"
        )

    finally:
        context.close()