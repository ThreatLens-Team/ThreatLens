
import { afterEach, describe, expect, it, vi } from "vitest";
import { getClientEvents } from "./clients";

describe("ThreatLens Client Access Service", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("getClientEvents_validClient_returnsEvents", async () => {
    const mockEvents = [
      {
        event_id: "EVT-001",
        client_id: "company-b",
        event_type: "LOGIN_FAILURE",
      },
    ];

    const attack = { detection_id: "DET-001", detection_type: "REPEATED_FAILED_LOGIN", severity: "HIGH" };
    const preliminary = { detection_id: "AI-001", detection_type: "AI_SUSPICIOUS_ACTIVITY" };

    // Sprint 2 queries raw IAM events and detections separately.
    const response = (data) => ({ ok: true, status: 200, json: async () => data });
    vi.stubGlobal("fetch", vi.fn(async (url) => {
      if (url.endsWith("/company-b/events")) return response({ events: mockEvents });
      if (url.endsWith("/company-b/detections")) return response({ detections: [attack, preliminary] });
      throw new Error(`Unexpected request: ${url}`);
    }));

    const result = await getClientEvents("company-b");

    expect(result).toEqual({
      events: mockEvents,
      attack_alerts: [{ ...attack, record_kind: "detection" }],
      preliminary_ai_findings: [preliminary],
      detection_unavailable: false,
    });
    expect(fetch).toHaveBeenCalledTimes(2);
    for (const endpoint of ["events", "detections"]) {
      expect(fetch).toHaveBeenCalledWith(
        `${import.meta.env.VITE_API_URL}/api/clients/company-b/${endpoint}`,
        expect.objectContaining({ method: "GET", credentials: "include" })
      );
    }
  });

  it("getClientEvents_unauthorizedClient_returns403", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: false,
        status: 403,
        json: async () => ({
          detail: "Access denied to this client.",
        }),
      })
    );

    await expect(
      getClientEvents("restricted-company")
    ).rejects.toMatchObject({
      message: "Access denied to this client.",
      status: 403,
    });

    expect(fetch).toHaveBeenCalledWith(
      `${import.meta.env.VITE_API_URL}/api/clients/restricted-company/events`,
      expect.objectContaining({
        method: "GET",
        credentials: "include",
      })
    );
  });
});
