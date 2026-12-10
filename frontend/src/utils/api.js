/**
 * Centralized DFIS API Client with Bearer Token Injection & Interceptors.
 *
 * Automatically attaches Authorization headers from sessionStorage.
 * Intercepts HTTP 401 to clear session state and return to login.
 * Preserves HTTP 403 authorization failures without triggering logout.
 */

export const TOKEN_STORAGE_KEY = "dfis_session_token";

export function getStoredToken() {
  try {
    return sessionStorage.getItem(TOKEN_STORAGE_KEY) || null;
  } catch {
    return null;
  }
}

export function setStoredToken(token) {
  try {
    if (token) {
      sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
    } else {
      sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {}
}

export function clearStoredToken() {
  try {
    sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  } catch {}
}

// Global callback triggered on HTTP 401 Unauthorized
let unauthorizedHandler = null;

export function registerUnauthorizedHandler(callback) {
  unauthorizedHandler = callback;
}

export async function api(path, opts = {}) {
  const token = getStoredToken();
  const headers = new Headers(opts.headers || {});

  // Automatically attach Bearer token if present and not a public login endpoint
  if (token && !headers.has("Authorization") && !path.includes("/api/auth/login")) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  // Extract the actual token attached to this request for precise 401 correlation
  const authHeader = headers.get("Authorization") || "";
  const requestToken = authHeader.startsWith("Bearer ")
    ? authHeader.slice(7).trim()
    : (token || null);

  let response;
  try {
    response = await fetch(path, {
      ...opts,
      headers,
    });
  } catch (networkError) {
    // Network or server unreachable
    return Promise.reject(networkError);
  }

  // Handle 401 Unauthorized (session expired or invalid)
  if (response.status === 401 && !path.includes("/api/auth/login")) {
    const currentToken = getStoredToken();
    // Only clear storage and trigger logout if this 401 corresponds to the currently active token
    // (prevents stale in-flight requests from invalidating a newer authenticated session)
    if (requestToken && currentToken === requestToken) {
      clearStoredToken();
      if (typeof unauthorizedHandler === "function") {
        unauthorizedHandler();
      }
    }
    return Promise.reject(response);
  }

  // Preserve 403 Forbidden without logging out (caller handles authorization denial)
  if (!response.ok) {
    return Promise.reject(response);
  }

  return response;
}
