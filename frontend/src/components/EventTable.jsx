import { formatSecurityTimestamp } from "../utils/formatTimestamp";
import { useMemo, useState } from "react";
import "./EventTable.css";

function EventTable({
  events = [],
  onInvestigate,
  source = "",
  initialSeverity = "All",
}) {
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState(initialSeverity);
  const [eventType, setEventType] = useState("All");

  const eventTypes = [
    "All",
    ...new Set(events.map((event) => event.eventType)),
  ];

  const filteredEvents = useMemo(() => {
    return events.filter((event) => {
      const searchText = search.trim().toLowerCase();

      const matchesSearch =
        String(event.username).toLowerCase().includes(searchText) ||
        String(event.eventType).toLowerCase().includes(searchText) ||
        String(event.sourceIP).toLowerCase().includes(searchText) ||
        String(event.id).toLowerCase().includes(searchText);

      const matchesSeverity =
        severity === "All" ||
        (severity === "Detected"
          ? event.recordKind === "detection"
          : severity === "None"
            ? event.recordKind !== "detection"
            : event.recordKind === "detection" &&
              event.severity === severity);

      const matchesEventType =
        eventType === "All" || event.eventType === eventType;

      return (
        matchesSearch &&
        matchesSeverity &&
        matchesEventType
      );
    });
  }, [events, search, severity, eventType]);

  return (
    <section className="events-panel">
      <div className="events-header">
        <div>
          <h3>Recent Security Activity</h3>
          <p>
            {source === "demo"
              ? "Demonstration IAM activity — sample events"
              : "IAM events and detected attack patterns for the selected client"}
          </p>
        </div>

        <input
          className="events-search"
          type="search"
          placeholder="Search events..."
          aria-label="Search security events"
          value={search}
          onChange={(event) => setSearch(event.target.value)}
        />
      </div>

      <div className="events-toolbar">

        <label htmlFor="event-type-filter">
          Event Type:
        </label>

        <select
          id="event-type-filter"
          value={eventType}
          onChange={(event) => setEventType(event.target.value)}
        >
          {eventTypes.map((type) => (
            <option key={type} value={type}>
              {type === "All" ? "All event types" : type}
            </option>
          ))}
        </select>

        <label htmlFor="severity-filter">
          Severity:
        </label>

        <select
          id="severity-filter"
          value={severity}
          onChange={(event) => setSeverity(event.target.value)}
        >
          <option value="All">All severities</option>
          <option value="Detected">Detected attacks</option>
          <option value="None">None</option>
          <option value="Low">Low</option>
          <option value="Medium">Medium</option>
          <option value="High">High</option>
        </select>

        <span>{filteredEvents.length} records</span>
      </div>

      <div className="events-table-scroll">
        <table className="events-table">
          <thead>
            <tr>
              <th>Timestamp</th>
	      <th>Event ID</th>
              <th>Event Type</th>
              <th>Username</th>
              <th>Source IP</th>
              <th>Status</th>
              <th>Severity</th>
              <th>Action</th>
            </tr>
          </thead>

          <tbody>
            {filteredEvents.map((event) => (
              <tr key={event.id}>
                <td>{formatSecurityTimestamp(event.timestamp)}</td>
		<td className="event-id-cell">
  		  {event.id || "N/A"}
		</td>
                <td className="event-type">
                  {event.eventType}
                </td>

                <td>{event.username}</td>

                <td>{event.sourceIP}</td>
                <td>
        <span
          className={`tl-event-status tl-event-status-${String(
              event.status || "Open"
          ).toLowerCase().replace(/[^a-z]/g, "-")}`}
          >
          <span
              className="tl-event-status-dot"
              aria-hidden="true"
          />
          {event.status || "Open"}
        </span>
    </td>
                <td>
                  {event.recordKind === "detection" ? (
                    <span
                      className={`severity-badge severity-${String(
                        event.severity
                      ).toLowerCase()}`}
                    >
                      {event.severity}
                    </span>
                  ) : (
                    "None"
                  )}
                </td>

                <td>
                  {event.recordKind === "detection" &&
                  event.detectionId ? (
                    <button
                      type="button"
                      className="event-investigate-button"
                      onClick={() => onInvestigate?.(event)}
                    >
                      Investigate
                    </button>
                  ) : (
                    "—"
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>

        {filteredEvents.length === 0 && (
          <p className="events-empty">
            {events.length === 0
              ? "No events were returned for this client."
              : "No events match your search or filter."}
          </p>
        )}
      </div>
    </section>
  );
}

export default EventTable;
