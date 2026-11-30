
const checkButton = document.getElementById("check-button");
const statusIndicator = document.getElementById("status-indicator");
const statusText = document.getElementById("status-text");
const message = document.getElementById("message");

const protectionToggle = document.getElementById("protection-toggle");
const protectionDescription = document.getElementById("protection-description");

const analysisStatus = document.getElementById("analysis-status");
const analysisResults = document.getElementById("analysis-results");

const staticResult = document.getElementById("static-result");
const dynamicResult = document.getElementById("dynamic-result");
const metaResult = document.getElementById("meta-result");
const riskResult = document.getElementById("risk-result");

let currentTabId = null;
let updatingToggle = false;

const CLASS_NAMES = {
    benign: "An toàn",
    defacement: "Defacement",
    malware: "Malware",
    phishing: "Phishing"
};

function formatPercent(value) {
    const number = Number(value);

    if (!Number.isFinite(number)) {
        return "Không xác định";
    }

    return `${(number * 100).toFixed(2)}%`;
}

function formatPrediction(prediction) {
    if (!prediction) {
        return "Chưa có kết quả";
    }

    const label = CLASS_NAMES[prediction.label] || prediction.label;
    const probabilities = prediction.probabilities || {};

    const probabilityText = Object.entries(probabilities)
        .map(([name, value]) => {
            const className = CLASS_NAMES[name] || name;
            return `${className}: ${formatPercent(value)}`;
        })
        .join(" | ");

    return `${label}${probabilityText ? ` (${probabilityText})` : ""}`;
}

function displayAnalysis(result) {
    if (!result || typeof result !== "object") {
        analysisStatus.textContent = "Không nhận được kết quả hợp lệ.";
        return;
    }

    const stage = result.stage || "unknown";

    if (result.static) {
        analysisResults.hidden = false;

        staticResult.textContent =
            `Static ML: ${formatPrediction(result.static)}`;

        riskResult.textContent =
            `Static Risk: ${formatPercent(result.static.static_risk)}`;
    }

    if (result.dynamic) {
        analysisResults.hidden = false;

        dynamicResult.textContent =
            `Dynamic ML: ${formatPrediction(result.dynamic)}`;
    }

    if (result.meta) {
        analysisResults.hidden = false;

        metaResult.textContent =
            `Meta-Classifier: ${formatPrediction(result.meta)}`;
    }

    switch (stage) {
        case "static_complete":
            if (result.decision === "static_only") {
                analysisStatus.textContent =
                    "Hoàn tất Static Analysis. Không cần Dynamic Analysis.";
            } else {
                analysisStatus.textContent =
                    "Static Analysis hoàn tất. Đang tiếp tục phân tích động...";
            }
            break;
        case "benchmark_static_complete":
            analysisStatus.textContent =
                "Benchmark: Static Analysis hoàn tất. Đang tiếp tục phân tích động...";
            break;

        case "dynamic_started":
            analysisStatus.textContent =
                "JSDet đang thu thập hành vi JavaScript...";
            break;

        case "dynamic_complete":
            analysisStatus.textContent =
                "Dynamic ML hoàn tất. Đang chạy Meta-Classifier...";
            break;

        case "high_static_risk":
            analysisStatus.textContent =
                "Cảnh báo: Static Risk rất cao. Cần quyết định trước khi tiếp tục.";
            break;

        case "analysis_complete":
            analysisStatus.textContent =
                result.decision === "dangerous"
                    ? "CẢNH BÁO: Meta-Classifier phát hiện website nguy hiểm."
                    : "Meta-Classifier đánh giá website là benign.";
            break;

        case "dynamic_failed":
        case "meta_failed":
        case "static_failed":
        case "static_extraction":
        case "static_inference":
        case "companion_error":
        case "unknown":
            analysisStatus.textContent =
                `Không thể xác minh website: ${result.error || "Lỗi phân tích."}`;
            break;

        default:
            analysisStatus.textContent =
                `Trạng thái: ${stage}`;
    }
}

async function getCurrentTabId() {
    const tabs = await chrome.tabs.query({
        active: true,
        currentWindow: true
    });

    return tabs[0]?.id ?? null;
}

async function checkCompanion() {
    checkButton.disabled = true;
    statusText.textContent = "Đang kết nối...";
    message.textContent = "";

    try {
        const response = await chrome.runtime.sendMessage({
            action: "CHECK_COMPANION"
        });

        if (!response?.success) {
            throw new Error(
                response?.error || "Không nhận được phản hồi hợp lệ."
            );
        }

        statusIndicator.className = "online";
        statusText.textContent = "Python Companion đang hoạt động";
        message.textContent = response.message || "Kết nối thành công.";

    } catch (error) {
        statusIndicator.className = "offline";
        statusText.textContent = "Không thể kết nối Python Companion";
        message.textContent = error.message;

    } finally {
        checkButton.disabled = false;
    }
}

async function setProtection(enabled) {
    if (updatingToggle) return;

    updatingToggle = true;
    protectionToggle.disabled = true;
    protectionDescription.textContent = "Đang cập nhật...";

    try {
        const response = await chrome.runtime.sendMessage({
            action: "SET_PROTECTION",
            enabled
        });

        if (!response?.success) {
            throw new Error(
                response?.error || "Không thể thay đổi Protection."
            );
        }

        await chrome.storage.local.set({
            protectionEnabled: enabled
        });

        protectionToggle.checked = enabled;

        protectionDescription.textContent = enabled
            ? "Đang bảo vệ các website được truy cập"
            : "Protection đang tắt";

        if (enabled) {
            analysisResults.hidden = true;
            analysisStatus.textContent = "Đang phân tích website hiện tại...";

            const result = await chrome.runtime.sendMessage({
                action: "ANALYZE_CURRENT_PAGE"
            });

            displayAnalysis(result);

        } else {
            analysisStatus.textContent =
                "Protection đã tắt. Website sẽ không được phân tích.";
            analysisResults.hidden = true;
        }

    } catch (error) {
        protectionToggle.checked = !enabled;

        protectionDescription.textContent =
            "Không thể cập nhật Protection.";

        message.textContent = error.message;

    } finally {
        protectionToggle.disabled = false;
        updatingToggle = false;
    }
}

// Receive streaming analysis updates from Service Worker.
chrome.runtime.onMessage.addListener((request) => {
    if (request?.action !== "ANALYSIS_PROGRESS") return;

    if (
        currentTabId !== null &&
        request.tabId !== currentTabId
    ) {
        return;
    }

    displayAnalysis(request.result);
});

protectionToggle.addEventListener("change", () => {
    setProtection(protectionToggle.checked);
});

checkButton.addEventListener("click", checkCompanion);

// Initialize popup.
async function initializePopup() {
    currentTabId = await getCurrentTabId();

    const stored = await chrome.storage.local.get("protectionEnabled");
    const enabled = stored.protectionEnabled === true;

    protectionToggle.checked = enabled;

    protectionDescription.textContent = enabled
        ? "Đang bảo vệ các website được truy cập"
        : "Protection đang tắt";

    await checkCompanion();

    if (enabled) {
        analysisStatus.textContent =
            "Protection đang bật. Đang chờ kết quả phân tích.";
    }
}

initializePopup().catch((error) => {
    message.textContent = error.message;
});