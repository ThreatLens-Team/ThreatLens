const API_URL = import.meta.env.VITE_API_URL || "";

export async function openDetectionCase(clientId, detectionId) {
  const response = await fetch(
    `${API_URL}/api/clients/${encodeURIComponent(clientId)}/detections/${encodeURIComponent(detectionId)}/cases`,
    {
      method: "POST",
      credentials: "include",
      cache: "no-store",
    }
  );

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(
      typeof data.detail === "string"
        ? data.detail
        : "Unable to open detection investigation."
    );
  }

  return data;
}
