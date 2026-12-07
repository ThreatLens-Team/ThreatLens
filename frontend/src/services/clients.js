
const API_URL = import.meta.env.VITE_API_URL;

async function clientRequest(path, signal) {
  const response = await fetch(`${API_URL}${path}`, {
    method: "GET",
    credentials: "include",
    cache: "no-store",
    signal,
  });

  const data = await response.json();

  if (!response.ok) {
    const error = new Error(
      typeof data.detail === "string"
        ? data.detail
        : "Unable to retrieve client information."
    );

    error.status = response.status;
    throw error;
  }

  return data;
}

export function getClients(signal) {
  return clientRequest("/api/clients", signal);
}

export async function getClientEvents(clientId, signal) {
  const base = `/api/clients/${encodeURIComponent(clientId)}`;

  const [result, detectionResult] = await Promise.all([
    clientRequest(`${base}/events`, signal),
    clientRequest(`${base}/detections`, signal).catch((error) => {
      if (signal?.aborted || error.name === "AbortError") {
        throw error;
      }
      return null;
    }),
  ]);

  const detections = Array.isArray(detectionResult?.detections)
    ? detectionResult.detections
    : [];

  return {
    ...result,

    // Preserve raw IAM events as observations.
    // Detection severity must never be assigned to an IAM event.
    events: result.events || [],

    // Rule-based detections are separate investigable alerts.
    attack_alerts: detections
      .filter(
        (detection) =>
          detection.detection_type !== "AI_SUSPICIOUS_ACTIVITY"
      )
      .map((detection) => ({
        ...detection,
        record_kind: "detection",
      })),

    // Preliminary AI findings are not confirmed attack patterns.
    preliminary_ai_findings: detections.filter(
      (detection) =>
        detection.detection_type === "AI_SUSPICIOUS_ACTIVITY"
    ),

    detection_unavailable: detectionResult === null,
  };
}


export function getClientAssignments(signal) {
    return clientRequest("/api/clients/assignments", signal);
  }
  
  export async function createClient(name) {
    const response = await fetch(`${API_URL}/api/clients`, {
      method: "POST",
      credentials: "include",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ name }),
    });
  
    const data = await response.json();
  
    if (!response.ok) {
      throw new Error(
        typeof data.detail === "string"
          ? data.detail
          : "Unable to create client."
      );
    }
  
    return data;
  }


  export function getActiveAnalysts(signal) {
    return clientRequest("/api/clients/analysts", signal);
  }
  
  export async function assignAnalystToClient(userId, clientId) {
    const response = await fetch(
      `${API_URL}/api/clients/assignments`,
      {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          user_id: Number(userId),
          client_id: Number(clientId),
        }),
      }
    );
  
    const data = await response.json();
  
    if (!response.ok) {
      throw new Error(
        typeof data.detail === "string"
          ? data.detail
          : "Unable to assign analyst."
      );
    }
  
    return data;
  }


export async function removeAnalystFromClient(userId, clientId) {
  const response = await fetch(
    `${API_URL}/api/clients/assignments/${encodeURIComponent(userId)}/${encodeURIComponent(clientId)}`,
    {
      method: "DELETE",
      credentials: "include",
      cache: "no-store",
    }
  );

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    const error = new Error(
      typeof data.detail === "string"
        ? data.detail
        : "Unable to remove analyst access."
    );

    error.status = response.status;
    throw error;
  }

  return data;
}

