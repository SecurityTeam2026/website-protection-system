const protectionToggle = document.getElementById("protection-toggle");
const protectionDescription = document.getElementById("protection-description");
const analysisStatus = document.getElementById("analysis-status");
const analysisResults = document.getElementById("analysis-results");
const verdict = document.getElementById("verdict");
const staticResult = document.getElementById("static-result");
const dynamicResult = document.getElementById("dynamic-result");
const metaResult = document.getElementById("meta-result");
const riskResult = document.getElementById("risk-result");
const dynamicSection = document.getElementById("dynamic-section");
const metaSection = document.getElementById("meta-section");
const explanationResults = document.getElementById("explanation-results");
const staticExplanation = document.getElementById("static-explanation");
const dynamicExplanation = document.getElementById("dynamic-explanation");

let currentTabId = null;
let updatingToggle = false;

const CLASS_NAMES = {
    benign: "Benign",
    defacement: "Defacement",
    malware: "Malware",
    phishing: "Phishing"
};

function formatPercent(value) {
    const number = Number(value);
    return Number.isFinite(number) ? `${(number * 100).toFixed(2)}%` : "Unknown";
}

function formatProbabilities(prediction) {
    if (!prediction) return "No result available";

    const probabilities = prediction.probabilities || {};
    return Object.entries(probabilities)
        .map(([name, value]) => `${CLASS_NAMES[name] || name}: ${formatPercent(value)}`)
        .join(" | ");
}

function renderExplanation(container, prediction, title) {
    container.replaceChildren();

    if (!prediction || prediction.label === "benign") return false;

    const features = prediction.explanation?.features;
    if (!Array.isArray(features) || features.length === 0) return false;

    const section = document.createElement("section");
    section.className = "explanation-model";

    const heading = document.createElement("h5");
    heading.textContent = title;
    section.appendChild(heading);

    features.slice(0, 4).forEach((feature) => {
        const card = document.createElement("div");
        card.className = "explanation-feature";

        const header = document.createElement("div");
        header.className = "explanation-feature-header";

        const percent = document.createElement("span");
        percent.className = "explanation-feature-percent";

        const value = Number(feature.contribution_percent);
        percent.textContent = Number.isFinite(value)
            ? `${value.toFixed(2)}%`
            : "Unknown";

        header.append(percent);

        const description = document.createElement("div");
        description.className = "explanation-feature-description";
        description.textContent = feature.description || "No explanation available.";

        card.append(header, description);
        section.appendChild(card);
    });

    container.appendChild(section);
    return true;
}

function displayAnalysis(result) {
    if (!result || typeof result !== "object") {
        analysisStatus.textContent = "No valid analysis result received.";
        return;
    }

    const stage = result.stage || "unknown";

    if (result.static) {
        analysisResults.hidden = false;
        staticResult.textContent = formatProbabilities(result.static);

        const risk = Number(result.static.static_risk);
        const label = CLASS_NAMES[result.static.label] || result.static.label || "Unknown";

        riskResult.textContent =
            `Static Risk: ${formatPercent(risk)} (${label})`;
    }

    dynamicSection.hidden = !result.dynamic;
    metaSection.hidden = !result.meta;

    if (result.dynamic) {
        analysisResults.hidden = false;
        dynamicResult.textContent = formatProbabilities(result.dynamic);
    }

    if (result.meta) {
        analysisResults.hidden = false;
        metaResult.textContent = formatProbabilities(result.meta);
    }

    if (result.static || result.dynamic || result.meta) {
        const hasFinalDecision = ["dangerous", "benign"].includes(result.decision);
        const modelPredictsThreat = [result.static, result.dynamic]
            .some(prediction => prediction?.label && prediction.label !== "benign");

        const isDangerous = hasFinalDecision
            ? result.decision === "dangerous"
            : modelPredictsThreat || result.decision === "ask_user";

        verdict.className = `verdict ${isDangerous ? "dangerous" : "safe"}`;
        verdict.textContent = isDangerous ? "DANGEROUS" : "SAFE";

        const hasStaticExplanation = renderExplanation(
            staticExplanation,
            result.static,
            "Static Analysis — Top 4 Risk Factors"
        );

        renderExplanation(
            dynamicExplanation,
            result.dynamic,
            "Dynamic Analysis — Top 4 Risk Factors"
        );

        explanationResults.hidden = !hasStaticExplanation;
    }

    switch (stage) {
        case "static_complete":
            analysisStatus.textContent =
                result.decision === "static_only"
                    ? "Website analysis completed."
                    : "Static analysis completed. Continuing with dynamic analysis...";
            break;

        case "benchmark_static_complete":
            analysisStatus.textContent =
                "Static analysis completed. Continuing with dynamic analysis...";
            break;

        case "dynamic_started":
            analysisStatus.textContent =
                "Collecting JavaScript behavior...";
            break;

        case "dynamic_complete":
            analysisStatus.textContent =
                "Dynamic analysis completed. Running Meta-Classifier...";
            break;

        case "high_static_risk":
            analysisStatus.textContent =
                "High static risk detected. Evaluating website threat level...";
            break;

        case "analysis_complete":
            analysisStatus.textContent = "Website analysis completed.";
            break;

        case "dynamic_failed":
        case "meta_failed":
        case "static_failed":
        case "static_extraction":
        case "static_inference":
        case "companion_error":
        case "unknown":
            analysisStatus.textContent =
                `Unable to verify website: ${result.error || "Analysis error."}`;
            break;

        default:
            analysisStatus.textContent = `Trạng thái: ${stage}`;
    }
}

async function getCurrentTabId() {
    const tabs = await chrome.tabs.query({
        active: true,
        currentWindow: true
    });
    return tabs[0]?.id ?? null;
}

async function setProtection(enabled) {
    if (updatingToggle) return;

    updatingToggle = true;
    protectionToggle.disabled = true;
    protectionDescription.textContent = "Updating...";

    try {
        const response = await chrome.runtime.sendMessage({
            action: "SET_PROTECTION",
            enabled
        });

        if (!response?.success) {
            throw new Error(response?.error || "Unable to change protection settings.");
        }

        await chrome.storage.local.set({ protectionEnabled: enabled });
        protectionToggle.checked = enabled;

        protectionDescription.textContent = enabled
            ? "Protection is enabled for visited websites."
            : "Protection is disabled.";

        if (enabled) {
            analysisResults.hidden = true;
            dynamicSection.hidden = true;
            metaSection.hidden = true;
            explanationResults.hidden = true;
            staticResult.textContent = "";
            dynamicResult.textContent = "";
            metaResult.textContent = "";
            riskResult.textContent = "";
            verdict.textContent = "";
            verdict.className = "verdict";
            staticExplanation.replaceChildren();
            dynamicExplanation.replaceChildren();
            analysisStatus.textContent = "Analyzing the current website...";

            const result = await chrome.runtime.sendMessage({
                action: "ANALYZE_CURRENT_PAGE"
            });

            displayAnalysis(result);
        } else {
            analysisStatus.textContent =
                "Protection is disabled. Websites will not be analyzed.";
            analysisResults.hidden = true;
        }
    } catch (error) {
        protectionToggle.checked = !enabled;
        protectionDescription.textContent = "Unable to update protection settings.";
        analysisStatus.textContent = error.message;
    } finally {
        protectionToggle.disabled = false;
        updatingToggle = false;
    }
}

chrome.runtime.onMessage.addListener((request) => {
    if (request?.action !== "ANALYSIS_PROGRESS") return;

    if (currentTabId !== null && request.tabId !== currentTabId) return;

    displayAnalysis(request.result);
});

protectionToggle.addEventListener("change", () => {
    setProtection(protectionToggle.checked);
});

async function initializePopup() {
    currentTabId = await getCurrentTabId();

    const stored = await chrome.storage.local.get("protectionEnabled");
    const enabled = stored.protectionEnabled === true;

    protectionToggle.checked = enabled;
    protectionDescription.textContent = enabled
        ? "Protection is enabled for visited websites."
        : "Protection is disabled.";

    if (enabled) {
        analysisStatus.textContent =
            "Protection is enabled. Waiting for analysis results.";
    }
}

initializePopup().catch((error) => {
    analysisStatus.textContent = error.message;
});
