import { useMemo, useState } from "react";
import "./ThreatLensSecurityAnalytics.css";

const FIVE_MINUTES = 5 * 60 * 1000;
const HOUR = 60 * 60 * 1000;
const RISK_COLORS = { Low: "#88a6c3", Medium: "#d6aa5c", High: "#de6570" };
const ORDER = ["Low", "Medium", "High"];

function epoch(value) {
  if (typeof value === "number") return value < 1e12 ? value * 1000 : value;
  if (!value) return NaN;
  const text = String(value).trim();
  if (/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(text)) {
    return Date.parse(text.replace(" ", "T") + "Z");
  }
  return Date.parse(text);
}

function eventTime(item) {
  return epoch(item.timestamp ?? item.event_time ?? item.eventTime ?? item.time);
}

function riskValue(value) {
  const normalized = String(value ?? "").toLowerCase();
  return ORDER.find((name) => name.toLowerCase() === normalized) ?? null;
}


function uniqueAlerts(items) {
  const seen = new Set();
  return items.filter((item) => {
    if (item.recordKind && item.recordKind !== "detection") return false;
    const id = item.detectionId ?? item.detection_id ?? item.id;
    if (!id || seen.has(String(id))) return false;
    seen.add(String(id));
    return Boolean(riskValue(item.severity));
  });
}

function makeAnalytics(events, attackAlerts, period, now) {
  const step = period === "24h" ? FIVE_MINUTES : HOUR;
  const total = period === "24h" ? 288 : 168;

  const end = Math.ceil(now / step) * step;
  const start = end - total * step;

  const bins = Array.from({ length: total }, (_, i) => ({
    time: start + i * step,
    totalAlerts: 0,
    baseline: 0,
    alerts: [],
  }));

  const alerts = uniqueAlerts(attackAlerts).filter((item) => {
    const time = eventTime(item);
    return Number.isFinite(time) && time >= start && time < end;
  });

  for (const alert of alerts) {
    const index = Math.floor((eventTime(alert) - start) / step);

    if (index >= 0 && index < bins.length) {
      bins[index].totalAlerts += 1;
      bins[index].alerts.push(alert);
    }
  }

  const referenceWindow = period === "24h" ? 12 : 24;

  bins.forEach((bin, i) => {
    const history = bins.slice(
      Math.max(0, i - referenceWindow),
      i
    );

    bin.baseline = history.length
      ? history.reduce(
          (sum, value) => sum + value.totalAlerts,
          0
        ) / history.length
      : 0;
  });

  const counts = Object.fromEntries(
    ORDER.map((risk) => [risk, 0])
  );

  for (const alert of alerts) {
    counts[riskValue(alert.severity)] += 1;
  }

  return {
    bins,
    counts,
    alerts,
    start,
    end,
    step,
  };
}

function formatTime(time, period) {
  return new Date(time).toLocaleString(undefined, {
    month: period === "7d" ? "short" : undefined,
    day: period === "7d" ? "numeric" : undefined,
    hour: "numeric",
    minute: period === "24h" ? "2-digit" : undefined,
  });
}

function ActivityChart({ data, period }) {
  const width = 900;
  const height = 280;

  const left = 50;
  const right = 20;
  const top = 20;
  const bottom = 36;

  const plotWidth = width - left - right;
  const plotHeight = height - top - bottom;

  const observedMax = Math.max(
    1,
    ...data.bins.map((bin) =>
      Math.max(bin.totalAlerts, bin.baseline)
    )
  );

  const tickStep = Math.max(1, Math.ceil(observedMax / 5));
  const yMax = Math.ceil(observedMax / tickStep) * tickStep;

  const ticks = Array.from(
    { length: Math.round(yMax / tickStep) + 1 },
    (_, i) => i * tickStep
  );

  const x = (i) =>
    left + (i / Math.max(1, data.bins.length - 1)) * plotWidth;

  const y = (value) =>
    top + plotHeight - (value / yMax) * plotHeight;

  const path = (key) =>
    data.bins
      .map(
        (bin, i) =>
          `${i ? "L" : "M"}${x(i).toFixed(2)},${y(
            bin[key]
          ).toFixed(2)}`
      )
      .join(" ");

  return (
    <svg
      className="tl-analytics-svg"
      viewBox={`0 0 ${width} ${height}`}
      role="img"
      aria-label="Attack alerts over time with rolling alert baseline and severity markers"
    >
      {ticks.map((value) => (
        <g key={value}>
          <line
            x1={left}
            y1={y(value)}
            x2={width - right}
            y2={y(value)}
            stroke="#363636"
            strokeWidth="1"
          />

          <text
            x={left - 12}
            y={y(value) + 5}
            fill="#c7c7c7"
            fontSize="14"
            textAnchor="end"
          >
            {value}
          </text>
        </g>
      ))}

      <path
        d={path("baseline")}
        fill="none"
        stroke="#64b99e"
        strokeWidth="2.5"
        strokeDasharray="7 5"
      />

      <path
        d={path("totalAlerts")}
        fill="none"
        stroke="#d8dee6"
        strokeWidth="3"
      />

      {data.bins.flatMap((bin, i) =>
        bin.alerts.map((alert, j) => {
          const risk = riskValue(alert.severity);

          const offset =
            (j - (bin.alerts.length - 1) / 2) * 12;

          return (
            <circle
              key={`${i}-${j}`}
              cx={x(i) + offset}
              cy={y(bin.totalAlerts)}
              r={7}
              fill={RISK_COLORS[risk]}
              stroke="#161616"
              strokeWidth="2"
            >
              <title>
                {`${risk} alert: ${
                  alert.eventType ??
                  alert.detection_type ??
                  "Detection"
                } · ${formatTime(bin.time, period)}`}
              </title>
            </circle>
          );
        })
      )}

      {[0, 1, 2, 3, 4].map((tick) => {
        const i = Math.round(
          (tick * (data.bins.length - 1)) / 4
        );

        return (
          <text
            key={tick}
            x={x(i)}
            y={height - 8}
            fill="#c7c7c7"
            fontSize="14"
            textAnchor="middle"
          >
            {formatTime(data.bins[i].time, period)}
          </text>
        );
      })}
    </svg>
  );
}

function SeverityChart({ counts }) {
  const max = Math.max(1, ...ORDER.map((risk) => counts[risk]));
  return (
    <div className="tl-severity-bars" role="img"
      aria-label={`Alert counts: Low ${counts.Low}, Medium ${counts.Medium}, High ${counts.High}`}>
      {ORDER.map((risk) => (
        <div key={risk} className="tl-severity-column">
          <strong>{counts[risk]}</strong>
          <div className="tl-severity-track">
            <div className="tl-severity-fill" style={{
              background: RISK_COLORS[risk],
              height: `${(counts[risk] / max) * 100}%`,
            }} />
          </div>
          <span>{risk}</span>
        </div>
      ))}
    </div>
  );
}

/** Receives the same normalized `events` and `attackAlerts` arrays used by App.jsx's Overview. */
export default function ThreatLensSecurityAnalytics({ events = [], attackAlerts = [] }) {
  const [period, setPeriod] = useState("24h");
  const data = useMemo(() => makeAnalytics(events, attackAlerts, period, Date.now()), [events, attackAlerts, period]);
  return (
    <section className="tl-analytics-page">
      <header className="tl-analytics-heading">
        <label className="tl-analytics-filter">Time range
          <select value={period} onChange={(e) => setPeriod(e.target.value)}>
            <option value="24h">Last 24 hours</option>
            <option value="7d">Last 7 days</option>
          </select>
        </label>
      </header>
      <div className="tl-analytics-grid">
        <article className="tl-analytics-panel tl-analytics-panel-wide">
          <h3>Risk Monitoring</h3>
          <ActivityChart data={data} period={period} />
          <div className="tl-analytics-legend">
            <span><i style={{ background: "#d8dee6" }} />Total Alerts</span>
            <span><i style={{ background: "#64b99e" }} />Alert Baseline</span>
            {ORDER.map((risk) => <span key={risk}><i style={{ background: RISK_COLORS[risk] }} />{risk} alert</span>)}
          </div>
        </article>
        <article className="tl-analytics-panel">
          <h3>Attack Alerts by Severity</h3>
          <SeverityChart counts={data.counts} />
        </article>
      </div>
    </section>
  );
}
