// @vitest-environment jsdom

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import EventTable from "./EventTable";

// Keep the six Gate 3 scenarios, but model Sprint 2's distinction
// between raw IAM observations and confirmed, investigable detections.
const base = { timestamp: "2026-10-25 14:32:18", sourceIP: "198.51.100.42", status: "Open" };
const mockEvents = [
  { ...base, id: "EVT-001", eventType: "UNAUTHORIZED_ACCESS", username: "noah.wells", severity: "High", recordKind: "detection", detectionId: "DET-001" },
  { ...base, id: "EVT-002", eventType: "LOGIN_FAILURE", username: "noah.wells", severity: "High", recordKind: "detection", detectionId: "DET-002" },
  { ...base, id: "EVT-003", eventType: "LOGIN_SUCCESS", username: "maya.chen", severity: "Low", recordKind: "event" },
  { ...base, id: "EVT-004", eventType: "ACCOUNT_CREATED", username: "svc.deploy", severity: "Medium", recordKind: "event" },
  { ...base, id: "EVT-005", eventType: "LOGIN_FAILURE", username: "elena.ortiz", severity: "High", recordKind: "event" },
  { ...base, id: "EVT-006", eventType: "LOGOUT", username: "liam.brooks", severity: "Low", recordKind: "event" },
];

function renderTable(events = mockEvents) {
  const onInvestigate = vi.fn();
  render(<EventTable events={events} onInvestigate={onInvestigate} source="demo" />);
  return { onInvestigate };
}

function expectVisibleIds(ids) {
  expect(screen.getByText(`${ids.length} records`)).toBeTruthy();
  const rows = screen.getAllByRole("row").slice(1);
  expect(rows.map((row) => within(row).getAllByRole("cell")[1].textContent)).toEqual(ids);
}

describe("ThreatLens Security Event Table", () => {
  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it("eventTable_initialLoad_displaysAllEvents", () => {
    renderTable();
    expectVisibleIds(mockEvents.map((event) => event.id));
  });

  it("eventTable_searchUsername_returnsMatchingEvents", () => {
    renderTable();
    fireEvent.change(screen.getByRole("searchbox", { name: "Search security events" }), { target: { value: "noah.wells" } });
    expectVisibleIds(["EVT-001", "EVT-002"]);
    expect(screen.queryByText("maya.chen")).toBeNull();
  });

  it("eventTable_filterSeverity_returnsHighRiskDetectionsOnly", () => {
    renderTable();
    fireEvent.change(screen.getByLabelText("Severity:"), { target: { value: "High" } });
    expectVisibleIds(["EVT-001", "EVT-002"]);
    // The raw IAM observation has a High fixture value but must not be treated as a detection.
    expect(screen.queryByText("EVT-005")).toBeNull();
    expect(screen.queryByText("maya.chen")).toBeNull();
  });

  it("eventTable_filterEventType_returnsLoginFailures", () => {
    renderTable();
    fireEvent.change(screen.getByLabelText("Event Type:"), { target: { value: "LOGIN_FAILURE" } });
    expectVisibleIds(["EVT-002", "EVT-005"]);
    expect(screen.queryByText("svc.deploy")).toBeNull();
  });

  it("eventTable_noMatchingEvents_displaysEmptyMessage", () => {
    renderTable();
    fireEvent.change(screen.getByRole("searchbox", { name: "Search security events" }), { target: { value: "unknown.user" } });
    expectVisibleIds([]);
    expect(screen.getByText("No events match your search or filter.")).toBeTruthy();
  });

  it("eventTable_investigateClick_passesSelectedDetectionOnly", () => {
    const { onInvestigate } = renderTable();
    const detectionRow = screen.getByText("EVT-001").closest("tr");
    const rawRow = screen.getByText("EVT-005").closest("tr");
    expect(within(rawRow).queryByRole("button", { name: "Investigate" })).toBeNull();
    expect(within(rawRow).getByText("None")).toBeTruthy();
    expect(screen.getAllByRole("button", { name: "Investigate" })).toHaveLength(2);
    fireEvent.click(within(detectionRow).getByRole("button", { name: "Investigate" }));
    expect(onInvestigate).toHaveBeenCalledTimes(1);
    expect(onInvestigate).toHaveBeenCalledWith(mockEvents[0]);
  });
});
