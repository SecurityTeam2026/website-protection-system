
const NATIVE_HOST_NAME = "com.website_protection.companion";
const ANALYSIS_TIMEOUT_MS = 180000;

let protectionEnabled = false;
const activeAnalyses = new Map();

// Restore protection state when the MV3 service worker starts.
const protectionStateReady = chrome.storage.local
    .get("protectionEnabled")
    .then((data) => {
        protectionEnabled = data.protectionEnabled === true;
    })
    .catch((error) => {
        console.error("Cannot restore protection state:", error);
        protectionEnabled = false;
    });

async function saveProtectionState(enabled) {
    protectionEnabled = Boolean(enabled);

    await chrome.storage.local.set({
        protectionEnabled
    });

    if (!protectionEnabled) {
        // Ignore progress from analyses already in progress.
        activeAnalyses.clear();
    }

    return protectionEnabled;
}

function connectToPython(action, payload = {}, onProgress = null) {
    return new Promise((resolve, reject) => {
        let port;

        try {
            port = chrome.runtime.connectNative(NATIVE_HOST_NAME);
        } catch (error) {
            reject(error);
            return;
        }

        let settled = false;

        const timeout = setTimeout(() => {
            finish(new Error("Python Companion analysis timeout"));
        }, action === "ping" ? 10000 : ANALYSIS_TIMEOUT_MS);

        function finish(error, response) {
            if (settled) return;

            settled = true;
            clearTimeout(timeout);

            try {
                port.disconnect();
            } catch (_) {}

            if (error) {
                reject(error);
            } else {
                resolve(response);
            }
        }

        port.onMessage.addListener((response) => {
            if (settled) return;

            if (!response || typeof response !== "object") {
                finish(new Error("Invalid response from Python Companion"));
                return;
            }

            if (action === "ping") {
                finish(null, response);
                return;
            }

            if (typeof onProgress === "function") {
                try {
                    onProgress(response);
                } catch (error) {
                    console.error("Progress callback error:", error);
                }
            }

            const terminalStages = [
                "analysis_complete",
                "high_static_risk",
                "dynamic_failed",
                "meta_failed",
                "static_failed",
                "static_extraction",
                "static_inference",
                "validation"
            ];

            if (terminalStages.includes(response.stage)) {
                finish(null, response);
            }
        });

        port.onDisconnect.addListener(() => {
            if (settled) return;

            const error = chrome.runtime.lastError;

            finish(
                new Error(
                    error?.message ||
                    "Python Companion disconnected unexpectedly"
                )
            );
        });

        try {
            port.postMessage({
                action,
                ...payload
            });
        } catch (error) {
            finish(error);
        }
    });
}

async function getActiveHttpTab() {
    const tabs = await chrome.tabs.query({
        active: true,
        currentWindow: true
    });

    const tab = tabs[0];

    if (!tab?.url) {
        throw new Error("Cannot get current tab URL.");
    }

    const url = new URL(tab.url);

    if (!["http:", "https:"].includes(url.protocol)) {
        throw new Error(
            "Only HTTP and HTTPS websites can be analyzed."
        );
    }

    return tab;
}

async function analyzeTab(tabId, url, sendProgress = null) {
    await protectionStateReady;

    if (!protectionEnabled) {
        return {
            success: false,
            stage: "protection_disabled",
            decision: "unknown"
        };
    }

    // Reuse an existing analysis for the same tab and URL.
    const existing = activeAnalyses.get(tabId);

    if (existing && existing.url === url) {
        return existing.promise;
    }

    const analysisId = `${tabId}:${Date.now()}:${Math.random()}`;

    const analysisPromise = (async () => {
        try {
            const response = await connectToPython(
                "analyze_static",
                { url },
                (message) => {
                    const current = activeAnalyses.get(tabId);

                    if (!current || current.id !== analysisId) {
                        return;
                    }

                    if (!protectionEnabled) {
                        return;
                    }

                    if (typeof sendProgress === "function") {
                        sendProgress(message);
                    }
                }
            );

            const current = activeAnalyses.get(tabId);

            if (!current || current.id !== analysisId) {
                return {
                    success: false,
                    stage: "superseded",
                    decision: "unknown"
                };
            }

            return response;

        } catch (error) {
            return {
                success: false,
                stage: "companion_error",
                decision: "unknown",
                error: error.message
            };

        } finally {
            const current = activeAnalyses.get(tabId);

            if (current && current.id === analysisId) {
                activeAnalyses.delete(tabId);
            }
        }
    })();

    activeAnalyses.set(tabId, {
        id: analysisId,
        url,
        promise: analysisPromise
    });

    return analysisPromise;
}

chrome.runtime.onMessage.addListener(
    (message, sender, sendResponse) => {

        if (message.action === "CHECK_COMPANION") {
            connectToPython("ping")
                .then(sendResponse)
                .catch((error) => {
                    sendResponse({
                        success: false,
                        error: error.message
                    });
                });

            return true;
        }

        if (message.action === "SET_PROTECTION") {
            saveProtectionState(message.enabled)
                .then((enabled) => {
                    sendResponse({
                        success: true,
                        enabled
                    });
                })
                .catch((error) => {
                    sendResponse({
                        success: false,
                        error: error.message
                    });
                });

            return true;
        }

        if (message.action === "ANALYZE_CURRENT_PAGE") {
            (async () => {
                try {
                    await protectionStateReady;
                    await saveProtectionState(true);

                    const tab = await getActiveHttpTab();

                    const result = await analyzeTab(
                        tab.id,
                        tab.url,
                        (progress) => {
                            chrome.runtime.sendMessage({
                                action: "ANALYSIS_PROGRESS",
                                tabId: tab.id,
                                result: progress
                            }).catch(() => {});
                        }
                    );

                    sendResponse(result);

                } catch (error) {
                    sendResponse({
                        success: false,
                        stage: "unknown",
                        decision: "unknown",
                        error: error.message
                    });
                }
            })();

            return true;
        }
    }
);

// Automatically analyze completed HTTP/HTTPS pages
// only while protection is enabled.
chrome.tabs.onUpdated.addListener(
    async (tabId, changeInfo, tab) => {
        await protectionStateReady;

        if (!protectionEnabled) return;
        if (changeInfo.status !== "complete") return;
        if (!tab.url) return;

        try {
            const url = new URL(tab.url);

            if (!["http:", "https:"].includes(url.protocol)) {
                return;
            }

            await analyzeTab(tabId, tab.url, (progress) => {
                chrome.runtime.sendMessage({
                    action: "ANALYSIS_PROGRESS",
                    tabId,
                    result: progress
                }).catch(() => {});
            });

        } catch (error) {
            console.error("Website analysis failed:", error);
        }
    }
);
