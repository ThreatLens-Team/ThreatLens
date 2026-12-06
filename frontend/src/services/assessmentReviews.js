
const API_URL = import.meta.env.VITE_API_URL;

async function request(path, options = {}) {
  const response = await fetch(`${API_URL}${path}`, {
    ...options,
    credentials: "include",
    cache: "no-store",
    headers: {
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...options.headers,
    },
  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(
      typeof data.detail === "string"
        ? data.detail
        : `Request failed (HTTP ${response.status})`
    );
  }

  return data;
}

export function getPendingAssessments(signal) {
  return request("/api/admin/assessments?view=pending", {
    signal,
  });
}

export function getAssessmentHistory() {
  return request("/api/admin/assessments?view=history");
}

export function getAssessmentDetails(reportId) {
  return request(
    `/api/admin/assessments/${encodeURIComponent(reportId)}`
  );
}

export function approveAssessment(reportId) {
  return request(
    `/api/admin/assessments/${encodeURIComponent(reportId)}/approve`,
    {
      method: "POST",
      body: JSON.stringify({ feedback: "" }),
    }
  );
}

export function requestAssessmentRevision(reportId, feedback) {
  return request(
    `/api/admin/assessments/${encodeURIComponent(reportId)}/request-revision`,
    {
      method: "POST",
      body: JSON.stringify({ feedback }),
    }
  );
}

