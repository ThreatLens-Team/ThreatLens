import "./Sidebar.css";
import threatLensLogo from "../assets/threatlens-logo.png";

function Sidebar({
  currentPage,
  onNavigate,
  user,
  onLogout,
  logoutLoading,
  pendingAssessmentCount = null,
}) {
  const userEmail = user?.email || "Unknown user";
  const userRole = user?.role || "analyst";

  const initials = userEmail
    .split("@")[0]
    .slice(0, 2)
    .toUpperCase();

  return (
    <aside className="sidebar">
      <div className="sidebar-brand">
        <img
          src={threatLensLogo}
          alt="ThreatLens"
          className="sidebar-brand-image"
        />
      </div>


      <div className="sidebar-section">
        <p className="sidebar-label">WORKSPACE</p>

        <nav className="sidebar-nav">
          <button
            type="button"
            className={`nav-item ${
              currentPage === "overview" ? "active" : ""
            }`}
            onClick={() => onNavigate("overview")}
          >
            Overview
          </button>

          <button
            type="button"
            className="nav-item nav-item--planned"
            disabled
            title="Planned for a future milestone"
          >
            <span>Security Analytics</span>
            <span className="nav-planned-label">Planned</span>
          </button>

          <button
            type="button"
            className={`nav-item ${
              currentPage === "investigations" ? "active" : ""
            }`}
            onClick={() => onNavigate("investigations")}
          >
            Investigations
          </button>

          <button
            type="button"
            className="nav-item nav-item--planned"
            disabled
            title="Planned for a future milestone"
          >
            <span>Settings</span>
            <span className="nav-planned-label">Planned</span>
          </button>
        </nav>
      </div>
      {userRole === "admin" && (
        <div className="sidebar-section">
          <p className="sidebar-label">ADMINISTRATION</p>

          <nav className="sidebar-nav">
            <button
              type="button"
              className={`nav-item ${
                currentPage === "client-management" ? "active" : ""
              }`}
              onClick={() => onNavigate("client-management")}
            >
              Client Management
            </button>

            <button
              type="button"
              className={`nav-item ${
                currentPage === "user-management" ? "active" : ""
              }`}
              onClick={() => onNavigate("user-management")}
            >
              User Management
            </button>


            <button
              type="button"
              className={`nav-item nav-item--counter ${
                currentPage === "assessment-reviews" ? "active" : ""
              }`}
              onClick={() => onNavigate("assessment-reviews")}
            >
              <span>Assessment Reviews</span>

              {pendingAssessmentCount > 0 && (
                <span
                  className="nav-pending-count"
                  aria-label={`${pendingAssessmentCount} pending assessments`}
                  title={`${pendingAssessmentCount} assessments awaiting review`}
                >
                  {pendingAssessmentCount > 99
                    ? "99+"
                    : pendingAssessmentCount}
                </span>
              )}
            </button>



          </nav>
        </div>
      )}

      <div className="sidebar-user">
        <div className="user-avatar">
          {initials}
        </div>

        <div className="sidebar-user-info">
          <p className="user-name">{userEmail}</p>
          <p className="user-role">
            {userRole === "admin"
              ? "ThreatLens Administrator"
              : "Security Analyst"}
          </p>
        </div>
      </div>

      <div className="sidebar-logout">
        <button
          type="button"
          className="logout-button"
          onClick={onLogout}
          disabled={logoutLoading}
        >
          {logoutLoading ? "Signing Out..." : "Sign Out"}
        </button>
      </div>
    </aside>
  );
}

export default Sidebar;
