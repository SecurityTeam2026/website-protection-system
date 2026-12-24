function collectPageData() {
    return {
        url: window.location.href,
        title: document.title,
        html: document.documentElement.outerHTML,
        text: document.body?.innerText || "",
        timestamp: Date.now()
    };
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.action === "COLLECT_PAGE_DATA") {
        try {
            const pageData = collectPageData();

            sendResponse({
                success: true,
                data: pageData
            });
        } catch (error) {
            sendResponse({
                success: false,
                error: error.message
            });
        }
    }
});
