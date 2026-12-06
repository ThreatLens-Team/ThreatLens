
const API_URL = import.meta.env.VITE_API_URL;

async function reportRequest(path, options = {}) {
  const { method = "GET", body, signal } = options;

  const response = await fetch(`${API_URL}${path}`, {
    method,
    credentials: "include",
    cache: "no-store",
    headers: body
      ? { "Content-Type": "application/json" }
      : undefined,
    body: body ? JSON.stringify(body) : undefined,
    signal,
  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    const error = new Error(
      typeof data.detail === "string"
        ? data.detail
        : `Assessment request failed (HTTP ${response.status})`
    );

    error.status = response.status;
    throw error;
  }

  return data;
}

function reportPath(clientId, caseId) {
  return (
    `/api/clients/${encodeURIComponent(clientId)}` +
    `/cases/${encodeURIComponent(caseId)}/report`
  );
}

// Retrieve the saved report and current revision information.
export function getAssessmentReport(clientId, caseId, signal) {
  return reportRequest(reportPath(clientId, caseId), {
    signal,
  });
}

// Save analyst edits without submitting for review.
export function saveAssessmentDraft(clientId, caseId, draft) {
  return reportRequest(reportPath(clientId, caseId), {
    method: "PATCH",
    body: draft,
  });
}

// Submit the current saved draft to the administrator.
export function submitAssessmentReport(clientId, caseId) {
  return reportRequest(
    `${reportPath(clientId, caseId)}/submit`,
    {
      method: "POST",
    }
  );
}



// Unresolved review feedback for this authenticated analyst only.
export function getMyRevisionRequests(signal) {
  return reportRequest("/api/clients/revision-requests", { signal });
}
