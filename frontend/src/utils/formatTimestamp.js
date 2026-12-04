// Shared ThreatLens timestamp presentation utility.
// Formatting must never modify the original security evidence.

export function formatTimestamp(
  value,
  {
    seconds = false,
    timezone = false,
    assumeUTC = true,
    fallback = "Not available",
  } = {}
) {
  if (value === null || value === undefined) {
    return fallback;
  }

  if (typeof value !== "string") {
    return fallback;
  }

  const raw = value.trim();

  if (!raw) {
    return fallback;
  }

  // Normalize SQLite and ISO timestamps without an explicit timezone.
  const naiveTimestamp =
    /^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?$/;

  // Do not guess the timezone of security evidence.
  if (naiveTimestamp.test(raw) && !assumeUTC) {
    return `${raw} (timezone unspecified)`;
  }

  let normalized = raw;

  if (naiveTimestamp.test(raw) && assumeUTC) {
    normalized = raw.replace(" ", "T") + "Z";
  }

  // Normalize timestamps that already contain a UTC offset.
  normalized = normalized.replace(
    /^(\d{4}-\d{2}-\d{2}) /,
    "$1T"
  );

  const date = new Date(normalized);

  if (Number.isNaN(date.getTime())) {
    return fallback;
  }

  const options = {
    month: "short",
    day: "numeric",
    year: "numeric",
    hour: "numeric",
    minute: "2-digit",
    hour12: true,
  };

  if (seconds) {
    options.second = "2-digit";
  }

  if (timezone) {
    options.timeZoneName = "short";
  }

  return new Intl.DateTimeFormat(
    "en-US",
    options
  ).format(date);
}

// Security events may originate from different external systems.
// Only convert them when the source supplies timezone information.
export function formatSecurityTimestamp(value) {
  return formatTimestamp(value, {
    seconds: true,
    timezone: true,
    assumeUTC: false,
    fallback: typeof value === "string" && value.trim()
      ? value
      : "Not available",
  });
}
