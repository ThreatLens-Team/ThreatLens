import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.jsx'
import ActivateAccount from './pages/ActivateAccount.jsx'

// Handle invitation links before restoring any login session.
const isActivationPage =
  window.location.pathname.replace(/\/+$/, "") ===
  "/activate-account"

let invitationToken = null

if (isActivationPage) {
  const fragment = new URLSearchParams(
    window.location.hash.slice(1)
  )

  const candidate = fragment.get("token")

  if (
    candidate &&
    /^[A-Za-z0-9_-]{43}$/.test(candidate)
  ) {
    invitationToken = candidate
  }

  // Remove invitation credentials from the visible URL.
  // Do this once, outside React StrictMode rendering.
  window.history.replaceState(
    null,
    "",
    window.location.pathname
  )
}

createRoot(document.getElementById('root')).render(
  <StrictMode>
    {isActivationPage
      ? <ActivateAccount invitationToken={invitationToken} />
      : <App />}
  </StrictMode>,
)
