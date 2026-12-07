import { useEffect, useRef, useState } from "react";

import Sidebar from "./components/Sidebar";
import ThreatLensSecurityAnalytics from "./ThreatLensSecurityAnalytics";
import StatCard from "./components/StatCard";
import EventTable from "./components/EventTable";
import Investigations from "./pages/Investigations";
import InvestigationList from "./pages/InvestigationList";
import Login from "./pages/Login";

import { getCurrentUser, logout } from "./services/auth";
import { getClients, getClientEvents } from "./services/clients";
import { getClientCases } from "./services/cases";
import { openDetectionCase } from "./services/detectionCases";

import ClientManagement from "./pages/ClientManagement";

import UserManagement from "./pages/UserManagement";
import AssessmentReviews from "./pages/AssessmentReviews";
import { getPendingAssessments } from "./services/assessmentReviews";
import { getMyRevisionRequests } from "./services/assessmentReports";

import "./App.css";

// Keep the event shape expected by EventTable and Investigations.
// Unknown risk must not be mislabeled as Low.
function normalizeEvent(event, clientId) {
  const risk = String(
    event.risk_level || "unknown"
  ).toLowerCase();

  const severity =
    risk === "high"
      ? "High"
      : risk === "medium"
        ? "Medium"
        : risk === "low"
          ? "Low"
          : "Unknown";
  return {
    id: event.id,
    clientId,
    timestamp: event.timestamp || "Not available",
    eventType: event.event_type || "UNKNOWN",
    username: event.username || "Unknown",
    sourceIP: event.source_ip || "Not available",
    severity,
    // This is the original event outcome (e.g. FAILURE), not case workflow status.
    status: event.status || "Not provided",
    description: event.description || "",
    detectedPatterns: Array.isArray(event.detected_patterns)
      ? event.detected_patterns.filter(
          (finding) => finding && typeof finding.type === "string"
        )
      : [],
  };
}

function App() {
  const [user, setUser] = useState(null);

  const [pendingAssessmentCount, setPendingAssessmentCount] =
    useState(null);

  const [assessmentRefreshVersion, setAssessmentRefreshVersion] =
    useState(0);
  const [revisionRequests, setRevisionRequests] = useState([]);
  const [revisionRequestError, setRevisionRequestError] = useState("");
  const [authLoading, setAuthLoading] = useState(true);
  const [logoutLoading, setLogoutLoading] = useState(false);
  const [authError, setAuthError] = useState("");

  const [apiStatus, setApiStatus] = useState("Checking...");
  const [currentPage, setCurrentPage] = useState("overview");

  const [eventTableRequest, setEventTableRequest] = useState(null);
  const eventTableRef = useRef(null);
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [selectedCase, setSelectedCase] = useState(null);

  const [clients, setClients] = useState([]);
  const [selectedClientId, setSelectedClientId] = useState("");
  const [clientsLoading, setClientsLoading] = useState(false);
  const [clientsError, setClientsError] = useState("");

  const [events, setEvents] = useState([]);
  const [attackAlerts, setAttackAlerts] = useState([]);
  const [eventsLoading, setEventsLoading] = useState(false);
  const [eventsError, setEventsError] = useState("");
  const [eventSource, setEventSource] = useState("");
  const [detectionUnavailable, setDetectionUnavailable] = useState(false);

  const [cases, setCases] = useState([]);
  const [casesLoading, setCasesLoading] = useState(false);
  const [casesError, setCasesError] = useState("");
  const [openingCase, setOpeningCase] = useState(false);
  const [caseActionError, setCaseActionError] = useState("");

  // Prevent a delayed case request from opening under a different workspace.
  const activeClientRef = useRef("");

  // Restore an existing authenticated session.
  useEffect(() => {
    let active = true;

    getCurrentUser()
      .then((currentUser) => {
        if (active) setUser(currentUser);
      })
      .catch(() => {
        if (active) setUser(null);
      })
      .finally(() => {
        if (active) setAuthLoading(false);
      });

    return () => {
      active = false;
    };
  }, []);

  // Refresh the administrator's pending assessment counter.
  useEffect(() => {
    setPendingAssessmentCount(null);

    if (user?.role !== "admin") return;

    const controller = new AbortController();
    let requesting = false;

    async function refreshPendingCount() {
      if (requesting || controller.signal.aborted) return;

      requesting = true;

      try {
        const data = await getPendingAssessments(
          controller.signal
        );

        if (controller.signal.aborted) return;

        if (!Array.isArray(data.assessments)) {
          throw new Error("Invalid assessment response");
        }

        setPendingAssessmentCount(data.assessments.length);
      } catch {
        if (!controller.signal.aborted) {
          setPendingAssessmentCount(null);
        }
      } finally {
        requesting = false;
      }
    }

    refreshPendingCount();

    const intervalId = setInterval(
      refreshPendingCount,
      15000
    );

    return () => {
      clearInterval(intervalId);
      controller.abort();
    };
  }, [user, assessmentRefreshVersion]);

  // Keep analyst revision requests separate from the shared case list.
  // The backend only returns requests submitted by this authenticated analyst.
  useEffect(() => {
    setRevisionRequests([]);
    setRevisionRequestError("");
    if (user?.role !== "analyst") return;

    const controller = new AbortController();
    let requesting = false;

    async function refreshRevisions() {
      if (requesting || controller.signal.aborted) return;
      requesting = true;
      try {
        const data = await getMyRevisionRequests(controller.signal);
        if (!controller.signal.aborted) {
          if (!Array.isArray(data.revisions)) {
            throw new Error("Invalid revision response");
          }
          setRevisionRequests(data.revisions);
          setRevisionRequestError("");
        }
      } catch (error) {
        if (!controller.signal.aborted) {
          setRevisionRequestError(error.message);
        }
      } finally {
        requesting = false;
      }
    }

    refreshRevisions();
    const timer = setInterval(refreshRevisions, 15000);
    return () => {
      clearInterval(timer);
      controller.abort();
    };
  }, [user]);

  const handleAssessmentReviewed = () => {
    setAssessmentRefreshVersion((version) => version + 1);
  };

  // Preserve the existing backend health check.
  useEffect(() => {
    const controller = new AbortController();

    fetch(`${import.meta.env.VITE_API_URL}/api/health`, {
      signal: controller.signal,
    })
      .then((response) => {
        if (!response.ok) throw new Error("Backend health check failed");
        return response.json();
      })
      .then((data) => setApiStatus(data.status))
      .catch(() => {
        if (!controller.signal.aborted) setApiStatus("offline");
      });

    return () => controller.abort();
  }, []);

  // Load only the client workspaces this user is authorized to access.
  useEffect(() => {
    if (!user) {
      setClients([]);
      setSelectedClientId("");
      activeClientRef.current = "";
      setClientsError("");
      return;
    }

    const controller = new AbortController();
    setClientsLoading(true);
    setClientsError("");
    setClients([]);
    setSelectedClientId("");
    activeClientRef.current = "";

    getClients(controller.signal)
      .then((data) => {
        if (controller.signal.aborted) return;

        const availableClients = data.clients || [];
        setClients(availableClients);

        if (availableClients.length > 0) {
          const firstId = String(availableClients[0].id);
          activeClientRef.current = firstId;
          setSelectedClientId(firstId);
        }
      })
      .catch((error) => {
        if (!controller.signal.aborted) setClientsError(error.message);
      })
      .finally(() => {
        if (!controller.signal.aborted) setClientsLoading(false);
      });

    return () => controller.abort();
  }, [user]);

  // Load IAM events for the selected client, preserving Splunk authorization.
  useEffect(() => {
    setEvents([]);
    setAttackAlerts([]);
    setEventsError("");
    setEventSource("");
    setDetectionUnavailable(false);

    if (!user || !selectedClientId) {
      setEventsLoading(false);
      return;
    }

    const controller = new AbortController();
    setEventsLoading(true);

    getClientEvents(selectedClientId, controller.signal)
      .then((data) => {
        if (controller.signal.aborted) return;
        setEvents(
          (data.events || []).map((event) =>
            normalizeEvent(event, Number(selectedClientId))
          )
        );

        setAttackAlerts(
          (data.attack_alerts || []).map((detection) => {
            const updatedAt = String(detection.updated_at || "");
            const timestamp =
              /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(updatedAt)
                ? `${updatedAt.replace(" ", "T")}Z`
                : updatedAt;

            const risk = String(
              detection.severity || "UNKNOWN"
            ).toLowerCase();

            return {
              id: `ALERT-${detection.detection_id}`,
              detectionId: detection.detection_id,
              recordKind: "detection",
              clientId: Number(selectedClientId),
              timestamp,
              eventType: detection.detection_type,
              username: "—",
              sourceIP: "—",
              status: "DETECTED",
              severity:
                risk === "high"
                  ? "High"
                  : risk === "medium"
                    ? "Medium"
                    : risk === "low"
                      ? "Low"
                      : "Unknown",
              description: detection.explanation || "",
              evidenceCount: detection.event_count || 0,
            };
          })
        );
        setEventSource(data.source || "unknown");
        setDetectionUnavailable(Boolean(data.detection_unavailable));
      })
      .catch((error) => {
        if (!controller.signal.aborted) setEventsError(error.message);
      })
      .finally(() => {
        if (!controller.signal.aborted) setEventsLoading(false);
      });

    return () => controller.abort();
  }, [user, selectedClientId]);

  // Shared cases appear for every authorized analyst in the client workspace.
  // Poll only the case list; never regenerate AI output during this refresh.
  useEffect(() => {
    setCases([]);
    setCasesError("");

    if (!user || !selectedClientId) {
      setCasesLoading(false);
      return;
    }

    const controller = new AbortController();
    let requesting = false;
    setCasesLoading(true);

    async function refreshCases() {
      if (requesting || controller.signal.aborted) return;
      requesting = true;

      try {
        const data = await getClientCases(selectedClientId, controller.signal);
        if (!controller.signal.aborted) {
          setCases(data.cases || []);
          setCasesError("");
        }
      } catch (error) {
        if (!controller.signal.aborted) setCasesError(error.message);
      } finally {
        requesting = false;
        if (!controller.signal.aborted) setCasesLoading(false);
      }
    }

    refreshCases();
    const intervalId = setInterval(refreshCases, 15000);

    return () => {
      clearInterval(intervalId);
      controller.abort();
    };
  }, [user, selectedClientId]);

  const handleLogin = (authenticatedUser) => {
    setPendingAssessmentCount(null);
    setRevisionRequests([]);
    setRevisionRequestError("");
    setEventTableRequest(null);
    setUser(authenticatedUser);
    setAuthError("");
    setCurrentPage("overview");
    setSelectedEvent(null);
    setSelectedCase(null);
  };

  const handleLogout = async () => {
    setLogoutLoading(true);
    setAuthError("");

    try {
      await logout();
      setPendingAssessmentCount(null);
      setRevisionRequests([]);
      setRevisionRequestError("");
      setEventTableRequest(null);
      activeClientRef.current = "";
      setUser(null);
      setClients([]);
      setSelectedClientId("");
      setEvents([]);
      setCases([]);
      setSelectedEvent(null);
      setSelectedCase(null);
      setCurrentPage("overview");
    } catch {
      setAuthError("Unable to confirm logout. Please try again.");
    } finally {
      setLogoutLoading(false);
    }
  };

  const handleClientChange = (event) => {
    setEventTableRequest(null);
    const nextId = event.target.value;
    activeClientRef.current = nextId;
    setSelectedClientId(nextId);
    setSelectedEvent(null);
    setSelectedCase(null);
    setCaseActionError("");
    setCurrentPage("overview");
  };

  // Open a saved case in the existing investigation details component.
  const handleOpenCase = (caseRecord) => {
    if (String(caseRecord.client_id) !== activeClientRef.current) return;

    setCases((current) => [
      caseRecord,
      ...current.filter((item) => item.id !== caseRecord.id),
    ]);

    setEventTableRequest(null);
    setSelectedCase(caseRecord);
    setSelectedEvent(
      normalizeEvent(caseRecord.event, Number(caseRecord.client_id))
    );
    setCurrentPage("investigations");
  };

  // Follow a revision request, including one from a different client workspace.
  // Always reload the case through the authorized client API before opening it.
  const handleOpenRevision = async (revision) => {
    const targetClientId = String(revision.client_id);
    if (!clients.some((client) => String(client.id) === targetClientId)) {
      throw new Error("You are not assigned to this client workspace.");
    }

    const data = await getClientCases(targetClientId);
    const targetCase = (data.cases || []).find(
      (item) => Number(item.id) === Number(revision.case_id)
    );
    if (!targetCase || !targetCase.is_owner) {
      throw new Error("This investigation is unavailable to your account.");
    }

    activeClientRef.current = targetClientId;
    setSelectedClientId(targetClientId);
    setSelectedCase(targetCase);
    setSelectedEvent(
      normalizeEvent(targetCase.event, Number(targetClientId))
    );
    setCurrentPage("investigations");
  };

  // Overview's Investigate action now CREATES or retrieves a database case.
  const handleInvestigate = async (event) => {
    if (
      event?.recordKind !== "detection" ||
      !event.detectionId
    ) {
      return;
    }

    const clientId = String(selectedClientId);
    if (!clientId || openingCase || String(event.clientId) !== clientId) return;

    setOpeningCase(true);
    setCaseActionError("");

    try {
      const result = await openDetectionCase(clientId, event.detectionId);
      if (activeClientRef.current === clientId) {
        handleOpenCase(result.case);
      }
    } catch (error) {
      if (activeClientRef.current === clientId) {
        setCaseActionError(error.message);
      }
    } finally {
      setOpeningCase(false);
    }
  };

  const handleBack = () => {
    setSelectedEvent(null);
    setSelectedCase(null);
    setCurrentPage("investigations");
  };

  const handleOverviewCard = (severity) => {
    setEventTableRequest((previous) => ({
      severity,
      revision: (previous?.revision || 0) + 1,
    }));
  };

  useEffect(() => {
    if (!eventTableRequest || currentPage !== "overview") return;

    const reducedMotion = window.matchMedia(
      "(prefers-reduced-motion: reduce)"
    ).matches;

    eventTableRef.current?.scrollIntoView({
      behavior: reducedMotion ? "instant" : "smooth",
      block: "start",
    });
  }, [eventTableRequest, currentPage]);

  const handleNavigate = (page) => {
    const allowedPages = ["overview", "analytics", "investigations"];

    if (user?.role === "admin") {
      allowedPages.push("client-management", "user-management", "assessment-reviews");
    }

    if (!allowedPages.includes(page)) return;

    setEventTableRequest(null);

    setSelectedEvent(null);
    setSelectedCase(null);
    setCurrentPage(page);
  };

  const selectedClient = clients.find(
    (client) => String(client.id) === selectedClientId
  );

  const visibleCases = cases.filter(
    (item) => String(item.client_id) === selectedClientId
  );

  const activeInvestigationsCount = visibleCases.filter(
    (item) => item.status === "investigating" || item.status === "review"
  ).length;

  // Count distinct displayed IAM events linked to stored detections.
  const suspiciousCount = attackAlerts.length;
  // Workflow status is separate from the event's original SUCCESS/FAILURE.
  const overviewEvents = events.map((event) => {
    const caseRecord = visibleCases.find((item) => item.event_id === event.id);

    let workflowStatus = "Open";
    if (casesLoading) workflowStatus = "Loading...";
    else if (casesError) workflowStatus = "Unavailable";
    else if (caseRecord?.status === "verified") workflowStatus = "Verified";
    else if (caseRecord?.status === "review") workflowStatus = "Review";
    else if (caseRecord) workflowStatus = "Pending";

    return { ...event, status: workflowStatus };
  });
  const isAdminPage = [
    "client-management",
    "user-management",
    "assessment-reviews",
  ].includes(currentPage);

  if (authLoading) {
    return (
      <div className="auth-loading">
        <h2>ThreatLens</h2>
        <p>Checking your session...</p>
      </div>
    );
  }

  if (!user) return <Login onLogin={handleLogin} />;

  return (
    <div className="app-layout">
      <Sidebar
        user={user}
        pendingAssessmentCount={
          user.role === "admin"
            ? pendingAssessmentCount
            : null
        }
        pendingRevisionCount={
          user.role === "analyst" ? revisionRequests.length : null
        }
        currentPage={currentPage}
        onNavigate={handleNavigate}
        onLogout={handleLogout}
        logoutLoading={logoutLoading}
      />

      <main className="main-content" style={{ minWidth: 0, flex: 1 }}>
        <header
          className="topbar"
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            padding: "18px 24px",
            borderBottom: "1px solid #303030",
          }}
        >
          <h2 style={{ margin: 0, fontSize: 20, fontWeight: 700 }}>
          {currentPage === "overview"
            ? "Security Overview"
            : currentPage === "client-management"
            ? "Client Management"
            : currentPage === "user-management"
            ? "User Management"
            : currentPage === "assessment-reviews"
            ? "Assessment Reviews"
             : currentPage === "analytics"
             ? "Security Analytics"
            : "Security Investigations"}
          </h2>
        </header>

        <section className="dashboard-content" style={{ padding: 24 }}>
          {currentPage === "analytics" ? (
            <>
              {eventsLoading && (
                <p role="status">Loading IAM security activity...</p>
              )}

              {eventsError && (
                <p role="alert">{eventsError}</p>
              )}

              {detectionUnavailable && (
                <p role="status">
                  Detection data is unavailable. Alert counts may be incomplete.
                </p>
              )}

              <ThreatLensSecurityAnalytics
                events={events}
                attackAlerts={attackAlerts}
              />
            </>
          ) : (
            <>

          {authError && (
            <p className="client-message" role="alert">
              {authError}
            </p>
          )}

          {!isAdminPage && (
          <div
            className="client-workspace"
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              gap: 20,
              flexWrap: "wrap",
              padding: "16px 18px",
              marginBottom: 24,
              background: "#1b1b1b",
              border: "1px solid #383838",
              borderRadius: 8,
            }}
          >
            <div>
              <strong style={{ color: "#f3f3f3" }}>Client </strong>
            </div>
            <select
              value={selectedClientId}
              onChange={handleClientChange}
              disabled={clientsLoading || clients.length === 0}
              aria-label="Client workspace"
              style={{
                minWidth: 170,
                padding: "9px 12px",
                borderRadius: 6,
                border: "1px solid #555",
                background: "#292929",
                color: "#f4f4f4",
              }}
            >
              {clients.length === 0 && <option value="">No clients available</option>}
              {clients.map((client) => (
                <option key={client.id} value={String(client.id)}>
                  {client.name}
                </option>
              ))}
            </select>
          </div>
          )}

          {!isAdminPage && clientsLoading && (
              <p className="client-message" role="status">
                Loading client workspaces...
              </p>
            )}

          {!isAdminPage && clientsError && (
              <p className="client-message" role="alert">
                Unable to load clients: {clientsError}
              </p>
            )}
          {!isAdminPage &&
            !clientsLoading &&
            !clientsError &&
            clients.length === 0 && (
              <p className="client-message">
                No client workspaces are assigned to your account.
              </p>
            )}

          {currentPage === "client-management" &&
            user.role === "admin" ? (
            <ClientManagement />
          ) : currentPage === "user-management" &&
            user.role === "admin" ? (
            <UserManagement currentUser={user}/>
          ) : currentPage === "assessment-reviews" &&
            user.role === "admin" ? (
            <AssessmentReviews
              onAssessmentReviewed={handleAssessmentReviewed}
            />
          ) : currentPage === "overview" ? (
            <>
              <h2 className="tl-overview-section-title">
                IAM Activity Overview
              </h2>
              <p>
                {selectedClient
                  ? `Security activity for ${selectedClient.name}.`
                  : "Select a client workspace to view its activity."}
              </p>

              {eventsLoading && (
                <p className="client-message" role="status">
                  Loading client security events...
                </p>
              )}
              {eventsError && (
                <p className="client-message" role="alert">
                  {eventsError}
                </p>
              )}

              {detectionUnavailable && !eventsLoading && !eventsError && (
                <p className="client-message" role="status">
                  Detection classifications are temporarily unavailable.
                  Raw IAM events are still displayed.
                </p>
              )}

              {selectedClient && !eventsLoading && !eventsError && (
                <>
                  <div className="stats-grid">
                    <StatCard
                      title="Total IAM Events"
                      value={String(events.length)}
                      subtitle="Events returned by this client API"
                      onClick={() => handleOverviewCard("All")}
                      actionLabel="View all events"
                    />
                    <StatCard
		      title="Detected Attack Alerts"
                      value={detectionUnavailable ? "—" : String(suspiciousCount)}
                      subtitle="Rule-based security detections"
                      onClick={() => handleOverviewCard("Detected")}
                      actionLabel="View attack alerts"
                      variant="default"
                    />
                    <StatCard
                      title="Active Investigations"
                      value={
                        casesLoading || casesError
                          ? "—"
                          : String(activeInvestigationsCount)
                      }
                      subtitle="Investigating or awaiting review"
                      onClick={() => handleNavigate("investigations")}
                      actionLabel="View investigations"
                    />
                  </div>

                  <p className="demo-note">
                    {eventSource === "demo"
                      ? "Demonstration data — not live security evidence."
                      : `Event source: ${eventSource}`}
                  </p>

                  {openingCase && (
                    <p role="status">Opening investigation...</p>
                  )}
                  {caseActionError && (
                    <p className="client-message" role="alert">
                      Unable to open investigation: {caseActionError}
                    </p>
                  )}
                  {casesError && (
                    <p className="client-message" role="alert">
                      Unable to load investigation statuses: {casesError}
                    </p>
                  )}

                  <div
                    ref={eventTableRef}
                    style={{ scrollMarginTop: 24 }}
                  >
                    <EventTable
                      key={`${selectedClientId}:${eventTableRequest?.revision || 0}`}
                      events={[...overviewEvents, ...attackAlerts].sort(
                        (a, b) =>
                          (Date.parse(b.timestamp) || 0) -
                          (Date.parse(a.timestamp) || 0)
                      )}
                      onInvestigate={handleInvestigate}
                      source={eventSource}
                      initialSeverity={eventTableRequest?.severity || "All"}
                    />
                  </div>
                </>
              )}
            </>
          ) : selectedEvent ? (
            <Investigations
              key={`${selectedClientId}:${selectedEvent.id}`}
              event={selectedEvent}
              events={events}
              caseRecord={selectedCase}
              onBack={() => {
                setSelectedEvent(null);
                setSelectedCase(null);
                setCurrentPage("investigations");
              }}
            />
          ) : (
            <InvestigationList
              key={selectedClientId}
              clientId={selectedClientId}
              clientName={selectedClient?.name}
              attackAlerts={attackAlerts}
              canCreate={user.role === "analyst"}
              alertsLoading={eventsLoading}
              detectionUnavailable={detectionUnavailable}
              onOpenCase={handleOpenCase}
              revisions={user.role === "analyst" ? revisionRequests : []}
              revisionError={user.role === "analyst" ? revisionRequestError : ""}
              onOpenRevision={handleOpenRevision}
            />
          )}

            </>
          )}
</section>
      </main>
    </div>
  );
}

export default App;
