
import "./StatCard.css";

function StatCard({
  title,
  value,
  subtitle,
  variant = "default",
  onClick,
  actionLabel,
}) {
  if (onClick) {
    return (
      <button
        type="button"
        className={`stat-card stat-card--${variant} stat-card--interactive`}
        onClick={onClick}
      >
        <span className="stat-card-title">{title}</span>
        <span className="stat-card-value">{value}</span>
        <span className="stat-card-action">
          {actionLabel || "View details"}
          <span aria-hidden="true">→</span>
        </span>
      </button>
    );
  }

  return (
    <div className={`stat-card stat-card--${variant}`}>
      <span className="stat-card-title">{title}</span>
      <h2 className="stat-card-value">{value}</h2>
      <p className="stat-card-subtitle">{subtitle}</p>
    </div>
  );
}

export default StatCard;
