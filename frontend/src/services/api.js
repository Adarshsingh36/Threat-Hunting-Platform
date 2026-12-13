
import axios from "axios";

const api = axios.create({
  baseURL: "http://127.0.0.1:8000",
  timeout: 15000,
  headers: {
    "Content-Type": "application/json",
  },
});

export const getEvents = async () => {
  const response = await api.get("/api/v1/events", {
    params: { limit: 100 },
  });
  return response.data;
};

export const getAlerts = async () => {
  const response = await api.get("/api/v1/alerts", {
    params: { limit: 100 },
  });
  return response.data;
};

export const runHunt = async () => {
  const response = await api.post("/api/v1/hunting/run");
  return response.data;
};

export const updateAlertStatus = async (alertId, status) => {
  const response = await api.patch(
    `/api/v1/alerts/${alertId}/status`,
    { status }
  );
  return response.data;
};

export const updateAlertNotes = async (alertId, analystNotes) => {
  const response = await api.patch(
    `/api/v1/alerts/${alertId}/notes`,
    { analyst_notes: analystNotes }
  );
  return response.data;
};

export const lookupIPIntelligence = async (ip) => {
  const response = await api.get(
    `/api/v1/intelligence/ip/${encodeURIComponent(ip.trim())}`
  );
  return response.data;
};

export const getIntelligenceStatus = async () => {
  const response = await api.get(
    "/api/v1/intelligence/status"
  );
  return response.data;
};

export const getIOCs = async (params = {}) => {
  const response = await api.get("/api/v1/iocs", {
    params: {
      limit: 500,
      ...params,
    },
  });

  return response.data;
};

export const getIOCById = async (iocId) => {
  const response = await api.get(
    `/api/v1/iocs/${iocId}`
  );

  return response.data;
};

export const updateIOCWatchlist = async (
  iocId,
  isWatchlisted
) => {
  const response = await api.patch(
    `/api/v1/iocs/${iocId}/watchlist`,
    {
      is_watchlisted: isWatchlisted,
    }
  );

  return response.data;
};

export const updateIOCNotes = async (
  iocId,
  analystNotes
) => {
  const response = await api.patch(
    `/api/v1/iocs/${iocId}/notes`,
    {
      analyst_notes: analystNotes,
    }
  );

  return response.data;
};

export default api;

export const getWazuhStatus = async () => {
  const response = await api.get("/api/v1/wazuh/status", {
    timeout: 30000,
  });

  return response.data;
};

export const getWazuhWorkerStatus = async () => {
  const response = await api.get(
    "/api/v1/wazuh/worker/status"
  );

  return response.data;
};

export const syncWazuhEvents = async (limit = 500) => {
  const response = await api.post(
    "/api/v1/wazuh/sync",
    null,
    {
      params: { limit },
      timeout: 60000,
    }
  );

  return response.data;
};
export const executeCustomHunt = async (query) => {
  const response = await api.post(
    "/api/v1/hunting/query",
    query,
    { timeout: 30000 }
  );

  return response.data;
};
export const generateSecurityReport = async (
  type,
  { days = 30, alertId, query = {} } = {},
  format = "json"
) => {
  const config = {
    params: { format },
    timeout: 120000,
    responseType: format === "json" ? "json" : "blob",
  };

  let response;

  if (type === "hunting") {
    response = await api.post(
      "/api/v1/reports/hunting",
      query,
      config
    );
  } else {
    const endpoint =
      type === "incident"
        ? `/api/v1/reports/incident/${encodeURIComponent(alertId)}`
        : `/api/v1/reports/${type}`;

    if (type !== "incident") {
      config.params.days = days;
    }

    response = await api.get(endpoint, config);
  }

  return response.data;
};