const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/+$/, '');

let authTokenGetter = null;

export const setAuthTokenGetter = (fn) => {
  authTokenGetter = typeof fn === 'function' ? fn : null;
};

const getHeaders = async (extra = {}) => {
  const headers = { 'Content-Type': 'application/json', ...extra };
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
  // Real-Time Single Scan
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

  // Bulk Scan via Server-Sent Events (SSE)
  async bulkScanStream(urls, { onProgress, onResult, onDone, signal } = {}) {
    const res = await fetch(`${API_BASE_URL}/api/scan/bulk`, {
      method: 'POST',
      headers: await getHeaders({ Accept: 'text/event-stream' }),
      body: JSON.stringify({ urls }),
      signal
    });

    if (!res.ok) {
      let msg = 'Bulk scan failed';
      try {
        const errData = await res.json();
        msg = errData.error || msg;
      } catch {
        // Ignore JSON parse fallback
      }
      throw new Error(msg);
    }

    if (!res.body) {
      const jsonFallback = await res.json();
      if (Array.isArray(jsonFallback.results)) {
        jsonFallback.results.forEach((r) => onResult?.(r));
      }
      onDone?.(jsonFallback);
      return jsonFallback;
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    let donePayload = null;

    const dispatchBlock = (block) => {
      const lines = block.split(/\r?\n/);
      let eventName = 'message';
      const dataLines = [];

      for (const line of lines) {
        if (line.startsWith('event:')) {
          eventName = line.slice(6).trim();
        } else if (line.startsWith('data:')) {
          dataLines.push(line.slice(5).trim());
        }
      }

      if (dataLines.length === 0) return;
      const rawData = dataLines.join('\n');
      try {
        const payload = JSON.parse(rawData);
        if (eventName === 'progress') onProgress?.(payload);
        else if (eventName === 'result') onResult?.(payload);
        else if (eventName === 'done') {
          donePayload = payload;
          onDone?.(payload);
        }
      } catch {
        // Ignore malformed SSE JSON payload
      }
    };

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });

      const blocks = buffer.split('\n\n');
      buffer = blocks.pop() || '';
      for (const block of blocks) {
        if (block.trim()) dispatchBlock(block);
      }
    }

    if (buffer.trim()) {
      dispatchBlock(buffer);
    }

    return donePayload;
  },

  // Scan History & Share Permalinks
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

  async shareScan(scanId, isPublic) {
    const res = await fetch(`${API_BASE_URL}/api/scans/${encodeURIComponent(scanId)}/share`, {
      method: 'POST',
      headers: await getHeaders(),
      body: JSON.stringify({ isPublic })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to update report share status');
    return data;
  },

  async getSharedReport(shareToken) {
    const res = await fetch(`${API_BASE_URL}/api/reports/${encodeURIComponent(shareToken)}`, {
      headers: { 'Content-Type': 'application/json' }
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Shared report not found');
    return data.report;
  },

  // Developer API Keys
  async getApiKeys() {
    const res = await fetch(`${API_BASE_URL}/api/keys`, {
      headers: await getHeaders()
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to fetch API keys');
    return data.keys || [];
  },

  async createApiKey(name) {
    const res = await fetch(`${API_BASE_URL}/api/keys`, {
      method: 'POST',
      headers: await getHeaders(),
      body: JSON.stringify({ name })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to create API key');
    return data.apiKey;
  },

  async revokeApiKey(keyId) {
    const res = await fetch(`${API_BASE_URL}/api/keys/${encodeURIComponent(keyId)}`, {
      method: 'DELETE',
      headers: await getHeaders()
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to revoke API key');
    return data;
  },

  // Watchlist & Escalation Alerts
  async getWatchlist() {
    const res = await fetch(`${API_BASE_URL}/api/watchlist`, {
      headers: await getHeaders()
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to fetch watchlist');
    return data.items || [];
  },

  async addWatchlistItem({ url, label, intervalMinutes, webhookUrl }) {
    const res = await fetch(`${API_BASE_URL}/api/watchlist`, {
      method: 'POST',
      headers: await getHeaders(),
      body: JSON.stringify({ url, label, intervalMinutes, webhookUrl })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to add watchlist target');
    return data.item;
  },

  async deleteWatchlistItem(id) {
    const res = await fetch(`${API_BASE_URL}/api/watchlist/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: await getHeaders()
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to remove watchlist target');
    return data;
  },

  async checkWatchlistItem(id) {
    const res = await fetch(`${API_BASE_URL}/api/watchlist/${encodeURIComponent(id)}/check`, {
      method: 'POST',
      headers: await getHeaders(),
      body: JSON.stringify({})
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to run watchlist check');
    return data;
  },

  async getAlerts() {
    const res = await fetch(`${API_BASE_URL}/api/alerts`, {
      headers: await getHeaders()
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to fetch alerts');
    return data;
  },

  async markAlertRead(id) {
    const res = await fetch(`${API_BASE_URL}/api/alerts/${encodeURIComponent(id)}/read`, {
      method: 'POST',
      headers: await getHeaders(),
      body: JSON.stringify({})
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to mark alert read');
    return data;
  },

  async markAllAlertsRead() {
    const res = await fetch(`${API_BASE_URL}/api/alerts/read-all`, {
      method: 'POST',
      headers: await getHeaders(),
      body: JSON.stringify({})
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to mark all alerts read');
    return data;
  },

  // Threat Intel Feed & Telemetry
  async getThreats() {
    const res = await fetch(`${API_BASE_URL}/api/threats`, {
      headers: await getHeaders()
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to fetch threats');
    return data.threats || [];
  },

  async getStats() {
    const res = await fetch(`${API_BASE_URL}/api/stats`, {
      headers: await getHeaders()
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to fetch statistics');
    return data;
  }
};
