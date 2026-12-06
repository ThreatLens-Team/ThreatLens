const API_URL = import.meta.env.VITE_API_URL || "";

export async function getDetectionEvidence(
  clientId,
  detectionId,
  signal
) {
  const events = [];
  let offset = 0;
  let total = 0;

  const base =
    `${API_URL}/api/clients/${encodeURIComponent(clientId)}` +
    `/detections/${encodeURIComponent(detectionId)}/evidence`;

  while (true) {
    const response = await fetch(
      `${base}?limit=500&offset=${offset}`,
      {
        credentials: "include",
        cache: "no-store",
        signal,
      }
    );

    const data = await response.json().catch(() => ({}));

    if (!response.ok) {
      throw new Error(
        typeof data.detail === "string"
          ? data.detail
          : "Unable to retrieve correlated evidence."
      );
    }

    if (
      !Array.isArray(data.events) ||
      !Number.isInteger(data.total) ||
      data.total < 0
    ) {
      throw new Error("Invalid detection evidence response.");
    }

    total = data.total;

    if (total > 2000) {
      throw new Error(
        "Detection contains more evidence than this view supports."
      );
    }

    events.push(...data.events);

    if (!data.has_more) {
      if (events.length !== total) {
        throw new Error(
          "Incomplete detection evidence response."
        );
      }

      return { events, total };
    }

    if (data.events.length === 0) {
      throw new Error(
        "Evidence pagination stopped unexpectedly."
      );
    }

    offset += data.events.length;
  }
}
