const API_URL = import.meta.env.VITE_API_URL;

async function invitationRequest(
  path,
  { method = "GET", body, signal } = {}
) {
  const response = await fetch(
    `${API_URL}${path}`,
    {
      method,
      credentials: "include",
      cache: "no-store",
      signal,
      ...(body !== undefined
        ? {
            headers: {
              "Content-Type": "application/json",
            },
            body: JSON.stringify(body),
          }
        : {}),
    }
  );

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    const error = new Error(
      typeof data.detail === "string"
        ? data.detail
        : "Unable to complete invitation request."
    );

    error.status = response.status;

    throw error;
  }

  return data;
}

export function getInvitations(signal) {
  return invitationRequest(
    "/api/admin/invitations",
    { signal }
  );
}

export function createInvitation(email) {
  return invitationRequest(
    "/api/admin/invitations",
    {
      method: "POST",
      body: { email },
    }
  );
}

export function resendInvitation(invitationId) {
  return invitationRequest(
    `/api/admin/invitations/${encodeURIComponent(invitationId)}/resend`,
    { method: "POST" }
  );
}

export function revokeInvitation(invitationId) {
  return invitationRequest(
    `/api/admin/invitations/${encodeURIComponent(invitationId)}`,
    { method: "DELETE" }
  );
}


// Account activation does not require an existing session.
async function activationRequest(path, body, signal) {
  const response = await fetch(
    `${API_URL}${path}`,
    {
      method: "POST",
      credentials: "omit",
      cache: "no-store",
      referrerPolicy: "no-referrer",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify(body),
      signal,
    }
  );

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    const error = new Error(
      typeof data.detail === "string"
        ? data.detail
        : "Unable to complete account activation."
    );

    error.status = response.status;
    throw error;
  }

  return data;
}

export function validateInvitation(token, signal) {
  return activationRequest(
    "/api/auth/invitations/validate",
    { token },
    signal
  );
}

export function activateAccount(
  token,
  password,
  confirmPassword
) {
  return activationRequest(
    "/api/auth/invitations/activate",
    {
      token,
      password,
      confirm_password: confirmPassword,
    }
  );
}
