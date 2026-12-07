// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import Investigations from "./Investigations";
import { investigateClientEvent } from "../services/investigations";
import { getAssessmentReport } from "../services/assessmentReports";

// Keep external calls isolated: no live API, OpenAI request or database write.
vi.mock("../services/investigations", () => ({ investigateClientEvent: vi.fn() }));
vi.mock("../services/detectionEvidence", () => ({ getDetectionEvidence: vi.fn() }));
vi.mock("../services/assessmentReports", () => ({
  getAssessmentReport: vi.fn(),
  saveAssessmentDraft: vi.fn(),
  submitAssessmentReport: vi.fn(),
}));

const selectedEvent = {
  id: "EVT-001", clientId: "company-a", timestamp: "2026-10-25 14:32:18",
  eventType: "UNAUTHORIZED_ACCESS", username: "noah.wells", sourceIP: "198.51.100.42",
  severity: "High", status: "Unresolved",
};
const relatedEvents = [
  selectedEvent,
  { ...selectedEvent, id: "EVT-002", timestamp: "2026-10-25 14:29:03", eventType: "LOGIN_FAILURE", status: "Investigating" },
  { ...selectedEvent, id: "EVT-003", clientId: "company-b", timestamp: "2026-10-25 14:21:45", eventType: "ACCOUNT_CREATED", severity: "Medium", status: "Review" },
];
// The original regression scenarios use historical event-based cases.
const readOnlyCase = { id: 101, status: "investigating", can_edit: false, ai_result: "", ai_state: "idle" };
const editableCase = { ...readOnlyCase, can_edit: true };

async function renderInvestigation(overrides = {}) {
  render(<Investigations event={selectedEvent} events={relatedEvents} onBack={vi.fn()} caseRecord={readOnlyCase} {...overrides} />);
  await screen.findByLabelText("Assessment Summary");
}

describe("ThreatLens Investigation Page", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    vi.mocked(getAssessmentReport).mockResolvedValue({ report: null, case_status: "investigating", latest_review: null });
  });
  afterEach(() => cleanup());

  it("investigation_selectedEvent_displaysCorrectDetails", async () => {
    await renderInvestigation();
    const details = screen.getByRole("heading", { name: "Selected Event" }).parentElement;
    expect(within(details).getByText("EVT-001")).toBeTruthy();
    expect(within(details).getByText("UNAUTHORIZED_ACCESS")).toBeTruthy();
    expect(within(details).getByText("noah.wells")).toBeTruthy();
    expect(within(details).getByText("198.51.100.42")).toBeTruthy();
    expect(within(details).getByText("High")).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Run analysis again/i })).toBeNull();
    expect(investigateClientEvent).not.toHaveBeenCalled();
  });

  it("investigation_noSelectedEvent_displaysMessage", () => {
    render(<Investigations event={null} events={[]} onBack={vi.fn()} />);
    expect(screen.getByText("Select an investigation to view its security evidence.")).toBeTruthy();
    expect(investigateClientEvent).not.toHaveBeenCalled();
  });

  it("investigation_relatedEvents_filtersByClient", async () => {
    await renderInvestigation();
    const timeline = screen.getByRole("heading", { name: "Related User Activity" }).parentElement;
    expect(within(timeline).getByText("LOGIN_FAILURE")).toBeTruthy();
    expect(within(timeline).queryByText("ACCOUNT_CREATED")).toBeNull();
    expect(within(timeline).getAllByRole("button").map((button) => button.getAttribute("aria-label"))).toEqual([
      "View details for event EVT-001", "View details for event EVT-002",
    ]);
  });

  it("investigation_backButton_returnsToInvestigations", async () => {
    const onBack = vi.fn();
    await renderInvestigation({ onBack });
    fireEvent.click(screen.getByRole("button", { name: /Back to Investigations/i }));
    expect(onBack).toHaveBeenCalledTimes(1);
  });

  it("investigation_generateAI_displaysResult", async () => {
    vi.mocked(investigateClientEvent).mockResolvedValue({
      investigation: "Assessment: Suspicious login activity detected.\nKey Findings: Multiple failed logins.\nRecommended Next Steps: Review account activity.",
    });
    await renderInvestigation({ caseRecord: editableCase });
    expect(await screen.findByText("Suspicious login activity detected.")).toBeTruthy();
    expect(screen.getByText("Multiple failed logins.")).toBeTruthy();
    expect(screen.getByText("Review account activity.")).toBeTruthy();
    expect(investigateClientEvent).toHaveBeenCalledTimes(1);
    expect(investigateClientEvent).toHaveBeenCalledWith("company-a", "EVT-001", undefined, false);
  });

  it("investigation_generateAI_failureDisplaysErrorAndAllowsRetry", async () => {
    vi.mocked(investigateClientEvent)
      .mockRejectedValueOnce(new Error("Investigation service unavailable"))
      .mockResolvedValueOnce({ investigation: "Assessment: Analysis recovered." });
    await renderInvestigation({ caseRecord: editableCase });
    expect((await screen.findByRole("alert")).textContent).toContain("Investigation service unavailable");
    expect(investigateClientEvent).toHaveBeenNthCalledWith(1, "company-a", "EVT-001", undefined, false);
    fireEvent.click(screen.getByRole("button", { name: /Run analysis again/i }));
    expect(await screen.findByText("Analysis recovered.")).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
    await waitFor(() => expect(investigateClientEvent).toHaveBeenCalledTimes(2));
    expect(investigateClientEvent).toHaveBeenNthCalledWith(2, "company-a", "EVT-001", undefined, true);
  });
});
