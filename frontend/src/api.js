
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

export default api;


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


export const updateAlertNotes = async (alertId, analystNotes) => {
  const response = await api.patch(
    `/api/v1/alerts/${alertId}/notes`,
    { analyst_notes: analystNotes }
  );
  return response.data;
};