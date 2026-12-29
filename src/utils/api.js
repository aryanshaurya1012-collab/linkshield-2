const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/+$/, '');

let authTokenGetter = null;

export const setAuthTokenGetter = (fn) => {
  authTokenGetter = typeof fn === 'function' ? fn : null;
};

const getHeaders = async () => {
  const headers = { 'Content-Type': 'application/json' };
  if (authTokenGetter) {
    try {
      const token = await authTokenGetter();
      if (token) {
        headers['Authorization'] = `Bearer ${token}`;
      }
    } catch {
      // Proceed without Authorization header if token retrieval fails
    }
  }
  return headers;
};

export const api = {
  // Real-Time Scanning
  async scanUrl(url) {
    const res = await fetch(`${API_BASE_URL}/api/scan`, {
      method: 'POST',
      headers: await getHeaders(),
      body: JSON.stringify({ url })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Scan failed');
    return data;
  },

  // Scan History
  async getScans({ q, risk } = {}) {
    const params = new URLSearchParams();
    if (q) params.append('q', q);
    if (risk) params.append('risk', risk);

    const queryString = params.toString();
    const res = await fetch(`${API_BASE_URL}/api/scans${queryString ? `?${queryString}` : ''}`, {
      headers: await getHeaders()
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to fetch history');
    return data.scans || [];
  },

  async deleteScan(scanId) {
    const res = await fetch(`${API_BASE_URL}/api/scans/${encodeURIComponent(scanId)}`, {
      method: 'DELETE',
      headers: await getHeaders()
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to delete scan');
    return data;
  },

  async clearScans() {
    const res = await fetch(`${API_BASE_URL}/api/scans/clear`, {
      method: 'POST',
      headers: await getHeaders(),
      body: JSON.stringify({})
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to clear scans');
    return data;
  },

  // Threat Intel Feed
  async getThreats() {
    const res = await fetch(`${API_BASE_URL}/api/threats`, {
      headers: await getHeaders()
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to fetch threats');
    return data.threats || [];
  },

  // Dashboard Telemetry
  async getStats() {
    const res = await fetch(`${API_BASE_URL}/api/stats`, {
      headers: await getHeaders()
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to fetch statistics');
    return data;
  }
};
